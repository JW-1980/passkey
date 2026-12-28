<?php

declare(strict_types=1);

namespace Jw1980\Passkey\Laravel;

use Illuminate\Cache\RateLimiting\Limit;
use Illuminate\Contracts\Config\Repository;
use Illuminate\Contracts\Debug\ExceptionHandler;
use Illuminate\Contracts\Events\Dispatcher;
use Illuminate\Contracts\Foundation\Application;
use Illuminate\Database\DatabaseManager;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Routing\Router;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Support\ServiceProvider;
use InvalidArgumentException;
use Jw1980\Passkey\AlgorithmPolicy;
use Jw1980\Passkey\AuthenticatorNames;
use Jw1980\Passkey\Contracts\ChallengeStore;
use Jw1980\Passkey\Contracts\CredentialStore;
use Jw1980\Passkey\Contracts\PasskeyNotifier;
use Jw1980\Passkey\Firebase\AccountNames;
use Jw1980\Passkey\Firebase\AdminClient;
use Jw1980\Passkey\Firebase\ApiKeyUserCheck;
use Jw1980\Passkey\Firebase\CustomTokenIssuer;
use Jw1980\Passkey\Firebase\FactorProofVerifier;
use Jw1980\Passkey\Firebase\FileKeyCache;
use Jw1980\Passkey\Firebase\FirebaseException;
use Jw1980\Passkey\Firebase\FirebasePasskeys;
use Jw1980\Passkey\Firebase\GoogleKeySource;
use Jw1980\Passkey\Firebase\Http\AuthHub;
use Jw1980\Passkey\Firebase\Http\HubRejection;
use Jw1980\Passkey\Firebase\IdTokenVerifier;
use Jw1980\Passkey\Firebase\ProjectId;
use Jw1980\Passkey\Firebase\ResolvesAccountName;
use Jw1980\Passkey\Firebase\ServiceAccount;
use Jw1980\Passkey\Handoff\HandoffServer;
use Jw1980\Passkey\Laravel\Contracts\CompletesHandoff;
use Jw1980\Passkey\Laravel\Contracts\CompletesLogin;
use Jw1980\Passkey\Laravel\Contracts\ResolvesPasskeyUser;
use Jw1980\Passkey\Laravel\Events\PasskeyHubRejected;
use Jw1980\Passkey\Laravel\Http\Middleware\VerifyFirebaseToken;
use Jw1980\Passkey\PasskeyException;
use Jw1980\Passkey\PasskeyServer;
use Jw1980\Passkey\RelyingParty;
use Jw1980\Passkey\Storage\PdoChallengeStore;
use Jw1980\Passkey\Storage\PdoCredentialStore;
use Jw1980\Passkey\WellKnown;
use LogicException;
use PDO;

final class PasskeyServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->mergeConfigFrom(__DIR__.'/../../config/passkey.php', 'passkey');

        $this->app->singleton(RelyingParty::class, static function (Application $app): RelyingParty {
            $config = (array) self::config($app)->get('passkey.relying_party');
            $url = (string) self::config($app)->get('app.url');
            $firebase = self::config($app)->get('passkey.firebase.enabled') === true;
            $origins = [];
            foreach ((array) ($config['origins'] ?? []) as $origin) {
                if (is_string($origin) && trim($origin) !== '') {
                    $origins[] = $origin;
                }
            }
            $hasOrigins = $origins !== [];
            foreach ((array) self::config($app)->get('passkey.android.fingerprints') as $fingerprint) {
                $origins[] = WellKnown::androidOrigin((string) $fingerprint);
            }
            $id = $config['id'] ?? null;
            $hasId = is_string($id) && trim($id) !== '';
            if ($firebase) {
                // The hub is the relying party of other sites and apps. Deriving who it is from
                // APP_URL would silently bind every passkey to whatever that happens to hold.
                if (! $hasId) {
                    throw FirebaseException::configuration('Firebase mode needs PASSKEY_RP_ID (passkey.relying_party.id); the host of APP_URL is not used.');
                }
                if ($origins === []) {
                    throw FirebaseException::configuration('Firebase mode needs PASSKEY_ORIGINS (passkey.relying_party.origins) or an Android app; APP_URL is not used.');
                }
            } elseif (! $hasOrigins) {
                array_unshift($origins, $url);
            }

            return new RelyingParty(
                $hasId ? trim((string) $id) : strtolower((string) parse_url($url, PHP_URL_HOST)),
                (string) ($config['name'] ?? self::config($app)->get('app.name')),
                $origins,
                array_values(array_map('strval', (array) ($config['related_origins'] ?? []))),
                array_values(array_map('strval', (array) ($config['embedding_origins'] ?? []))),
            );
        });

        $this->app->singleton(CredentialStore::class, static fn (Application $app): CredentialStore => new PdoCredentialStore(
            self::pdo($app), self::table($app, 'passkeys'),
        ));
        $this->app->singleton(ChallengeStore::class, static fn (Application $app): ChallengeStore => new PdoChallengeStore(
            self::pdo($app), self::table($app, 'challenges'),
        ));

        $this->app->singleton(PasskeyServer::class, static fn (Application $app): PasskeyServer => new PasskeyServer(
            $app->make(RelyingParty::class),
            $app->make(CredentialStore::class),
            $app->make(ChallengeStore::class),
            self::userHandleSecret($app),
            (int) self::config($app)->get('passkey.ceremony_ttl'),
            (int) self::config($app)->get('passkey.max_passkeys'),
            algorithms: self::algorithms($app),
            registrationEnabled: self::config($app)->get('passkey.registration.enabled') === true,
            authenticators: self::authenticatorNames($app),
        ));

        $this->app->singleton(HandoffServer::class, static fn (Application $app): HandoffServer => new HandoffServer(
            $app->make(ChallengeStore::class),
            (string) self::config($app)->get('passkey.handoff.callback_path'),
            (int) self::config($app)->get('passkey.handoff.code_ttl'),
            (array) self::config($app)->get('passkey.handoff.clients'),
            (array) self::config($app)->get('passkey.handoff.native_clients'),
        ));

        $this->registerFirebase();

        $this->app->bind(ResolvesPasskeyUser::class, static fn (Application $app) => $app->make((string) self::config($app)->get('passkey.user_resolver')));
        $this->app->bind(CompletesLogin::class, static fn (Application $app) => $app->make((string) self::config($app)->get('passkey.login')));
        $this->app->bind(CompletesHandoff::class, static function (Application $app) {
            $completer = self::config($app)->get('passkey.handoff.completer');
            if (! is_string($completer) || $completer === '') {
                throw new LogicException('The desktop handoff is enabled without passkey.handoff.completer.');
            }

            return $app->make($completer);
        });
    }

    /**
     * The switches of the configuration, with their defaults. Each must hold a boolean, or a text
     * that means one (see {@see switchValue}); {@see boot} replaces the text by the boolean.
     */
    private const SWITCHES = [
        'passkey.registration.enabled' => true,
        'passkey.registration.notifier_failure_blocks' => true,
        'passkey.registration.automatic' => false,
        'passkey.handoff.enabled' => false,
        'passkey.step_up.enabled' => true,
        'passkey.firebase.enabled' => false,
        'passkey.firebase.account_name.email' => true,
        'passkey.firebase.account_name.from_request' => false,
        'passkey.firebase.first_passkey_after_sign_in' => false,
        'passkey.firebase.automatic_without_proof' => false,
    ];

    /**
     * The boolean a switch holds. `null` (a configuration published before the key existed) is
     * the default; a boolean is itself; an integer or a text is read as PHP's boolean filter
     * reads it (`1`, `true`, `on`, `yes` and `0`, `false`, `off`, `no`, in any letter case; an
     * empty text is false). Anything else is a configuration error: a switch that guards
     * registration or the handoff is not guessed from a typing error.
     *
     * @throws LogicException
     */
    public static function switchValue(mixed $value, bool $default, string $key): bool
    {
        if ($value === null) {
            return $default;
        }
        if (is_bool($value)) {
            return $value;
        }
        $read = is_int($value) || is_string($value)
            ? filter_var($value, FILTER_VALIDATE_BOOL, FILTER_NULL_ON_FAILURE)
            : null;
        if ($read === null) {
            throw new LogicException("The configuration value {$key} must be true or false (also accepted: 1, 0, on, off, yes, no).");
        }

        return $read;
    }

    public function boot(): void
    {
        // First of all: everything below, and every route, reads the switches as booleans.
        $config = self::config($this->app);
        foreach (self::SWITCHES as $key => $default) {
            $config->set($key, self::switchValue($config->get($key), $default, $key));
        }

        // A wrong return address of a handoff client stops the application at start-up, not at the
        // first sign-in (the HandoffServer itself is only built when it is used).
        HandoffServer::validateNativeClients(
            (array) $config->get('passkey.handoff.native_clients'),
            HandoffServer::validateClients((array) $config->get('passkey.handoff.clients')),
        );

        $this->publishes([__DIR__.'/../../config/passkey.php' => $this->app->configPath('passkey.php')], 'passkey-config');
        $this->publishesMigrations([__DIR__.'/../../database/migrations' => $this->app->databasePath('migrations')], 'passkey-migrations');
        // The drop-in browser script as a static file, for applications that serve assets from a CDN.
        $this->publishes([__DIR__.'/../../resources/dist/passkey.js' => $this->app->publicPath('vendor/passkey/passkey.js')], 'passkey-assets');
        if (config('passkey.load_migrations') !== false) {
            $this->loadMigrationsFrom(__DIR__.'/../../database/migrations');
        }

        RateLimiter::for('passkey', static function (Request $request): array {
            $perAddress = max(1, (int) config('passkey.rate_limit'));
            $perAccount = max(1, (int) config('passkey.rate_limit_account'));
            $limits = [Limit::perMinute($perAddress)->by('ip:'.$request->ip())];
            // A signed-in account also counts per account (X37, PK-09): reads with the higher limit.
            $user = $request->user();
            if ($user !== null) {
                $limits[] = $request->isMethodSafe()
                    ? Limit::perMinute($perAddress)->by('read:'.$user->getAuthIdentifier())
                    : Limit::perMinute($perAccount)->by('user:'.$user->getAuthIdentifier());
            }
            // No count per passkey owner for a sign-in that is not verified yet: anyone who knows a
            // credential ID could lock the holder out, and the 429 would tell it exists (PK-09).

            return $limits;
        });

        $handler = $this->app->make(ExceptionHandler::class);
        if (method_exists($handler, 'renderable')) {
            $handler->renderable(static fn (PasskeyException $refusal): JsonResponse => new JsonResponse($refusal->toArray(), $refusal->httpStatus));
        }
        if (method_exists($handler, 'dontReport')) {
            // A refusal is an answer, not a fault; applications audit them through PasskeyRejected.
            $handler->dontReport(PasskeyException::class);
        }

        if (method_exists($handler, 'renderable')) {
            $handler->renderable(static function (FirebaseException $refusal): JsonResponse {
                if ($refusal->errorCode === FirebaseException::CONFIGURATION) {
                    error_log('passkey: Firebase configuration error: '.$refusal->getMessage());
                }

                return new JsonResponse($refusal->toArray(), $refusal->httpStatus);
            });
        }
        $this->app->make(Router::class)->aliasMiddleware('firebase', VerifyFirebaseToken::class);

        if (config('passkey.routes.enabled') === true) {
            $this->loadRoutesFrom(__DIR__.'/../../routes/'.(config('passkey.firebase.enabled') === true ? 'firebase.php' : 'passkey.php'));
        }
    }

    /**
     * Firebase mode (docs/functional-design.md). The verifier and the middleware are available
     * whenever a project ID is set, so that any Laravel application can verify ID tokens; the hub
     * itself needs `passkey.firebase.enabled`.
     */
    private function registerFirebase(): void
    {
        $emulator = static function (Application $app): ?string {
            $host = self::config($app)->get('passkey.firebase.emulator_host');

            return is_string($host) && $host !== '' && ProjectId::isDemo(self::projectId($app)) ? $host : null;
        };

        $this->app->singleton(IdTokenVerifier::class, static function (Application $app) use ($emulator): IdTokenVerifier {
            $project = self::projectId($app);
            $tenant = self::config($app)->get('passkey.firebase.tenant_id');
            $tenant = is_string($tenant) && $tenant !== '' ? $tenant : null;
            if ($emulator($app) !== null) {
                return IdTokenVerifier::forEmulator($project, tenantId: $tenant);
            }
            $cache = self::config($app)->get('passkey.firebase.key_cache');

            return IdTokenVerifier::forProject($project, new GoogleKeySource(
                cache: is_string($cache) && $cache !== '' ? new FileKeyCache($cache) : new LaravelKeyCache($app->make(\Illuminate\Contracts\Cache\Repository::class)),
            ), tenantId: $tenant);
        });

        $this->app->singleton(ServiceAccount::class, static function (Application $app) use ($emulator): ServiceAccount {
            $path = self::config($app)->get('passkey.firebase.credentials');
            if (is_string($path) && $path !== '') {
                $account = ServiceAccount::fromFile($path);
                if ($account->projectId !== self::projectId($app)) {
                    throw FirebaseException::configuration('FIREBASE_CREDENTIALS belongs to another project than FIREBASE_PROJECT_ID.');
                }

                return $account;
            }
            if ($emulator($app) !== null) {
                return ServiceAccount::forEmulator(self::projectId($app));
            }
            throw FirebaseException::configuration('Set FIREBASE_CREDENTIALS to the service account JSON file.');
        });

        $this->app->singleton(AdminClient::class, static function (Application $app) use ($emulator): AdminClient {
            $host = $emulator($app);

            return $host !== null
                ? AdminClient::forEmulator(self::projectId($app), $host)
                : AdminClient::forServiceAccount($app->make(ServiceAccount::class));
        });

        $this->app->singleton(VerifyFirebaseToken::class, static function (Application $app): VerifyFirebaseToken {
            $hasAdmin = self::config($app)->get('passkey.firebase.credentials') || self::config($app)->get('passkey.firebase.emulator_host');

            $key = self::config($app)->get('passkey.firebase.web_api_key');

            return new VerifyFirebaseToken(
                $app->make(IdTokenVerifier::class),
                $hasAdmin ? $app->make(AdminClient::class) : null,
                ! $hasAdmin && is_string($key) && $key !== '' ? new ApiKeyUserCheck($key) : null,
            );
        });

        $this->app->singleton(FirebasePasskeys::class, static fn (Application $app): FirebasePasskeys => new FirebasePasskeys(
            $app->make(PasskeyServer::class),
            $app->make(HandoffServer::class),
            new CustomTokenIssuer($app->make(ServiceAccount::class), (int) self::config($app)->get('passkey.firebase.custom_token_ttl')),
            $app->make(IdTokenVerifier::class),
            // Registration always needs the admin client (existing second factor, NIST SP 800-63B-4).
            $app->make(AdminClient::class),
            (int) self::config($app)->get('passkey.firebase.recent_sign_in'),
            // Without a notifier registration refuses (NIST SP 800-63B-4).
            self::notifier($app),
            self::config($app)->get('passkey.firebase.check_user_exists') === true,
            $app->make(AccountNames::class),
            notifierFailureBlocksRegistration: self::config($app)->get('passkey.firebase.notifier_failure_blocks_registration') !== false,
            apiKeyCheck: is_string($webKey = self::config($app)->get('passkey.firebase.web_api_key')) && $webKey !== '' ? new ApiKeyUserCheck($webKey) : null,
            factorProof: self::factorProof($app),
            firstPasskeyAfterSignIn: self::config($app)->get('passkey.firebase.first_passkey_after_sign_in') === true,
            automaticRegistration: self::config($app)->get('passkey.registration.automatic') === true,
            automaticWithoutProof: self::config($app)->get('passkey.firebase.automatic_without_proof') === true,
            factorLimiter: self::rateLimiter($app),
        ));

        $this->app->singleton(AccountNames::class, static function (Application $app): AccountNames {
            $config = (array) self::config($app)->get('passkey.firebase.account_name');
            $resolver = $config['resolver'] ?? null;
            $default = $config['default'] ?? null;
            if ($resolver !== null && (! is_string($resolver) || ! is_subclass_of($resolver, ResolvesAccountName::class))) {
                throw FirebaseException::configuration('passkey.firebase.account_name.resolver must be a class implementing ResolvesAccountName.');
            }
            try {
                return new AccountNames(
                    ($config['email'] ?? null) === true,
                    ($config['from_request'] ?? false) === true,
                    $resolver === null ? null : $app->make($resolver),
                    is_string($default) && $default !== '' ? $default : null,
                );
            } catch (InvalidArgumentException $invalid) {
                throw FirebaseException::configuration('passkey.firebase.account_name.default: '.$invalid->getMessage(), $invalid);
            }
        });

        $this->app->singleton(AuthHub::class, static fn (Application $app): AuthHub => new AuthHub(
            $app->make(FirebasePasskeys::class),
            '/'.trim((string) self::config($app)->get('passkey.routes.prefix'), '/'),
            array_values(array_map('strval', (array) self::config($app)->get('passkey.firebase.cors_origins'))),
            self::rateLimiter($app),
            max(1, (int) self::config($app)->get('passkey.rate_limit')),
            handoff: self::config($app)->get('passkey.handoff.enabled') === true,
            limitPerAccountPerMinute: max(1, (int) self::config($app)->get('passkey.rate_limit_account')),
            onRejected: static function (HubRejection $rejection) use ($app): void {
                $app->make(Dispatcher::class)->dispatch(new PasskeyHubRejected($rejection));
            },
        ));
    }

    /**
     * A `PasskeyNotifier` bound in the container wins; otherwise the class in
     * `passkey.firebase.notifier` (default {@see EventNotifier}). Set that to null to run without a
     * notifier: passkey registration then refuses.
     */
    private static function notifier(Application $app): ?PasskeyNotifier
    {
        if ($app->bound(PasskeyNotifier::class)) {
            $notifier = $app->make(PasskeyNotifier::class);
        } else {
            $class = self::config($app)->get('passkey.firebase.notifier', EventNotifier::class);
            if ($class === null) {
                return null;
            }
            $notifier = is_string($class) ? $app->make($class) : null;
        }
        if (! $notifier instanceof PasskeyNotifier) {
            throw FirebaseException::configuration('passkey.firebase.notifier must name a class implementing '.PasskeyNotifier::class.'.');
        }

        return $notifier;
    }

    /**
     * A `FactorProofVerifier` bound in the container wins; otherwise the class in
     * `passkey.firebase.factor_proof` (default none: only a passkey or Firebase multi-factor counts).
     */
    private static function factorProof(Application $app): ?FactorProofVerifier
    {
        if ($app->bound(FactorProofVerifier::class)) {
            $verifier = $app->make(FactorProofVerifier::class);
        } else {
            $class = self::config($app)->get('passkey.firebase.factor_proof');
            if ($class === null || $class === '') {
                return null;
            }
            $verifier = is_string($class) ? $app->make($class) : null;
        }
        if (! $verifier instanceof FactorProofVerifier) {
            throw FirebaseException::configuration('passkey.firebase.factor_proof must name a class implementing '.FactorProofVerifier::class.'.');
        }

        return $verifier;
    }

    private static function projectId(Application $app): string
    {
        $project = self::config($app)->get('passkey.firebase.project_id');
        if (! is_string($project) || ! ProjectId::isValid($project)) {
            throw FirebaseException::configuration('Set FIREBASE_PROJECT_ID to the Firebase project ID.');
        }

        return $project;
    }

    private static function config(Application $app): Repository
    {
        return $app->make(Repository::class);
    }

    /** @return \Closure(): PDO */
    private static function pdo(Application $app): \Closure
    {
        return static fn (): PDO => $app->make(DatabaseManager::class)
            ->connection(self::config($app)->get('passkey.connection'))
            ->getPdo();
    }

    private static function table(Application $app, string $which): string
    {
        $prefix = $app->make(DatabaseManager::class)->connection(self::config($app)->get('passkey.connection'))->getTablePrefix();

        return $prefix.self::config($app)->get("passkey.tables.{$which}");
    }

    private static function authenticatorNames(Application $app): ?AuthenticatorNames
    {
        $class = self::config($app)->get('passkey.authenticator_names');
        if ($class === null || $class === '') {
            return null;
        }
        if (! is_string($class) || ! is_subclass_of($class, AuthenticatorNames::class)) {
            throw new LogicException('passkey.authenticator_names must be a class implementing '.AuthenticatorNames::class.'.');
        }

        return $app->make($class);
    }

    /**
     * `passkey.algorithms` as a policy. Numeric strings (from PASSKEY_ALGORITHMS) become integers;
     * anything else is a configuration error, as is an identifier this runtime cannot verify.
     */
    private static function algorithms(Application $app): AlgorithmPolicy
    {
        $configured = self::config($app)->get('passkey.algorithms');
        if (! is_array($configured)) {
            throw new InvalidArgumentException('passkey.algorithms must be a list of COSE identifiers.');
        }
        $identifiers = [];
        foreach ($configured as $value) {
            if (is_string($value) && preg_match('/^-?[0-9]{1,10}$/', trim($value)) === 1) {
                $value = (int) trim($value);
            }
            if (! is_int($value)) {
                throw new InvalidArgumentException('passkey.algorithms must be a list of COSE identifiers, got '.get_debug_type($value).'.');
            }
            $identifiers[] = $value;
        }

        return new AlgorithmPolicy($identifiers);
    }

    private static function userHandleSecret(Application $app): string
    {
        $secret = self::config($app)->get('passkey.user_handle_secret');
        if (is_string($secret) && $secret !== '') {
            return $secret;
        }
        if (self::config($app)->get('passkey.firebase.enabled') === true && ! $app->environment('local', 'testing')) {
            // The handle is the `user.id` every authenticator keeps; tying it to APP_KEY would make it
            // change with a key rotation of the application (L25). No silent fallback in production.
            throw FirebaseException::configuration('Set PASSKEY_USER_HANDLE_SECRET (at least 32 bytes): the Firebase hub does not fall back on APP_KEY outside a local or testing environment.');
        }
        $key = (string) self::config($app)->get('app.key');
        if ($key === '') {
            throw new LogicException('Set PASSKEY_USER_HANDLE_SECRET or APP_KEY.');
        }

        return hash_hmac('sha256', 'passkey-user-handle-secret', $key);
    }

    /** On the same cache store as Laravel's own limiter, for the lock the file store needs. */
    private static function rateLimiter(Application $app): LaravelRateLimiter
    {
        $config = $app->make('config');

        return new LaravelRateLimiter(
            $app->make(\Illuminate\Cache\RateLimiter::class),
            $app->make('cache')->store($config->get('cache.limiter')),
        );
    }
}
