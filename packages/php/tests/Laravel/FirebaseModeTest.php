<?php

declare(strict_types=1);

namespace Jw1980\Passkey\Tests\Laravel;

use Illuminate\Cache\FileStore;
use Illuminate\Cache\Repository;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Event;
use Jw1980\Passkey\Contracts\PasskeyNotifier;
use Jw1980\Passkey\Firebase\AdminClient;
use Jw1980\Passkey\Firebase\FactorProofVerifier;
use Jw1980\Passkey\Firebase\FirebaseIdentity;
use Jw1980\Passkey\Firebase\HttpResponse;
use Jw1980\Passkey\Firebase\IdTokenVerifier;
use Jw1980\Passkey\Firebase\Jwt;
use Jw1980\Passkey\Laravel\Events\PasskeyHubRejected;
use Jw1980\Passkey\Laravel\Events\PasskeyRegistered;
use Jw1980\Passkey\Laravel\Http\ClientScriptController;
use Jw1980\Passkey\Laravel\Http\Middleware\VerifyFirebaseToken;
use Jw1980\Passkey\Laravel\PasskeyServiceProvider;
use Jw1980\Passkey\Tests\Support\FakeHttp;
use Jw1980\Passkey\Tests\Support\FirebaseKeys;
use Jw1980\Passkey\Tests\Support\RecordingNotifier;
use Jw1980\Passkey\Tests\Support\SoftPasskey;

class FirebaseModeTest extends TestCase
{
    private string $credentials;

    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);
        $this->credentials = (string) tempnam(sys_get_temp_dir(), 'sa');
        file_put_contents($this->credentials, FirebaseKeys::serviceAccountJson());
        $app['config']->set('passkey.firebase.enabled', true);
        // Firebase mode takes nothing from APP_URL (FirebaseConfigurationTest).
        $app['config']->set('passkey.relying_party.id', 'app.example');
        $app['config']->set('passkey.relying_party.origins', [self::ORIGIN]);
        $app['config']->set('passkey.firebase.project_id', FirebaseKeys::PROJECT);
        $app['config']->set('passkey.firebase.credentials', $this->credentials);
        $app['config']->set('passkey.firebase.check_user_exists', false);
        // These tests start from a password sign-in; the closed default has its own test (PK-01).
        $app['config']->set('passkey.firebase.first_passkey_after_sign_in', true);
        $app['config']->set('passkey.handoff.enabled', $this->handoffEnabled());
        $app['config']->set('passkey.firebase.cors_origins', ['https://shop.example']);
        $app['config']->set('passkey.relying_party.related_origins', ['https://shop.example']);
        $app->singleton(AdminClient::class, static fn () => AdminClient::forServiceAccount(FirebaseKeys::serviceAccount(), new FakeHttp(
            static fn (string $method, string $url) => str_contains($url, 'oauth2')
                ? new HttpResponse(200, [], '{"access_token":"t","expires_in":3600}')
                : new HttpResponse(200, [], '{"users":[{"localId":"firebase-uid-1"}]}'),
        )));
        // No notifier is bound: the configured default (EventNotifier) is used.
        // Google's keys are the test's stand-in key.
        $app->singleton(IdTokenVerifier::class, static fn () => IdTokenVerifier::forProject(FirebaseKeys::PROJECT, new FirebaseKeys));
    }

    protected function handoffEnabled(): bool
    {
        return true;
    }

    /** Without its cache the limiter takes no lock on a file store and counts too few. */
    public function test_the_provider_gives_the_limiter_the_cache_it_locks_on(): void
    {
        $config = $this->app->make('config');
        $config->set('cache.stores.limits', ['driver' => 'file', 'path' => sys_get_temp_dir().'/passkey-limits']);
        $config->set('cache.limiter', 'limits');
        $limiter = (new \ReflectionMethod(PasskeyServiceProvider::class, 'rateLimiter'))->invoke(null, $this->app);
        $cache = (new \ReflectionProperty($limiter, 'cache'))->getValue($limiter);

        self::assertInstanceOf(Repository::class, $cache);
        self::assertInstanceOf(FileStore::class, $cache->getStore());
    }

    protected function defineRoutes($router): void
    {
        $router->post('/session', static function (Request $request) {
            $identity = $request->attributes->get(VerifyFirebaseToken::ATTRIBUTE);
            assert($identity instanceof FirebaseIdentity);

            return ['uid' => $identity->uid, 'method' => $identity->method()];
        })->middleware('firebase:mfa');
        $router->post('/typo', static fn () => ['ok' => true])->middleware('firebase:mfa, recnt=300');
    }

    public function test_an_unknown_middleware_option_refuses_instead_of_switching_a_check_off(): void
    {
        $this->postJson('/typo', [], $this->bearer(['login_method' => 'passkey', 'login_mfa' => true, 'firebase' => ['sign_in_provider' => 'custom']]))
            ->assertStatus(500)->assertJsonPath('error.code', 'configuration')
            ->assertJsonPath('error.message', 'The sign-in service is not available.');
    }

    protected function tearDown(): void
    {
        @unlink($this->credentials);
        parent::tearDown();
    }

    /** @return array<string, string> */
    private function bearer(array $overrides = []): array
    {
        return ['Authorization' => 'Bearer '.FirebaseKeys::idToken(time(), $overrides)];
    }

    public function test_a_refusal_at_the_hub_dispatches_an_event(): void
    {
        Event::fake([PasskeyHubRejected::class]);
        $this->postJson('/passkey/register/options', [], ['Authorization' => 'Bearer not.a.token'])->assertUnauthorized();
        Event::assertDispatched(PasskeyHubRejected::class, fn (PasskeyHubRejected $e): bool => $e->rejection->errorCode === 'unauthenticated' && $e->rejection->route === 'register/options');
    }

    public function test_register_with_a_firebase_token_then_sign_in_for_a_custom_token(): void
    {
        Event::fake([PasskeyRegistered::class]);
        $device = new SoftPasskey;
        $options = $this->postJson('/passkey/register/options', [], $this->bearer())->assertOk()->json();
        self::assertSame(['method' => 'reauthentication'], $options['proof']);
        $response = [
            'ceremony' => $options['ceremony'],
            'credential' => $device->register($options['publicKey'], self::ORIGIN),
        ];
        // Without proof of a fresh sign-in the passkey is not added, and the ceremony is used up.
        $this->postJson('/passkey/register/verify', $response, $this->bearer())
            ->assertForbidden()->assertJsonPath('error.code', 'reauthentication_required');
        $options = $this->postJson('/passkey/register/options', [], $this->bearer())->assertOk()->json();
        $this->postJson('/passkey/register/verify', [
            'ceremony' => $options['ceremony'],
            'credential' => $device->register($options['publicKey'], self::ORIGIN),
            'proof' => ['idToken' => FirebaseKeys::idToken(time(), ['auth_time' => time()])],
        ], $this->bearer())->assertCreated();
        Event::assertDispatched(PasskeyRegistered::class, fn (PasskeyRegistered $e): bool => $e->passkey->credentialId === $device->credentialId && $e->proof === 'reauthentication');

        $login = $this->postJson('/passkey/login/options')->assertOk()->json();
        $answer = $this->postJson('/passkey/login/verify', [
            'ceremony' => $login['ceremony'],
            'credential' => $device->assert($login['publicKey'], self::ORIGIN),
        ])->assertOk()->assertHeader('Cache-Control')->json();

        $token = Jwt::decode($answer['firebase']['customToken']);
        self::assertSame('firebase-uid-1', $token['payload']['uid']);
        self::assertSame('passkey', $token['payload']['claims']['login_method']);
        $this->assertGuest();
    }

    /** The provider hands the hub a limiter beside a factor proof; without it the hub would not even be built. */
    public function test_a_bound_factor_proof_is_limited_by_the_provider(): void
    {
        $this->app->instance(FactorProofVerifier::class, new class implements FactorProofVerifier
        {
            public function verify(FirebaseIdentity $identity, string $action, ?string $credentialId, array $proof): bool
            {
                return false;
            }
        });
        config(['passkey.firebase.first_passkey_after_sign_in' => false, 'passkey.rate_limit_account' => 100]);
        $statuses = [];
        for ($i = 0; $i < 6; $i++) {
            $options = $this->postJson('/passkey/register/options', [], $this->bearer())->assertOk()->json();
            $statuses[] = $this->postJson('/passkey/register/verify', [
                'ceremony' => $options['ceremony'],
                'credential' => (new SoftPasskey)->register($options['publicKey'], self::ORIGIN),
                'proof' => ['idToken' => FirebaseKeys::idToken(time(), ['auth_time' => time()]), 'code' => '000000'],
            ], $this->bearer())->status();
        }

        self::assertSame([403, 403, 403, 403, 403, 429], $statuses);
    }

    public function test_a_notifier_bound_in_the_container_wins_over_the_configured_one(): void
    {
        $notifier = new RecordingNotifier;
        $this->app->instance(PasskeyNotifier::class, $notifier);
        Event::fake([PasskeyRegistered::class]);
        $options = $this->postJson('/passkey/register/options', [], $this->bearer())->assertOk()->json();
        $this->postJson('/passkey/register/verify', [
            'ceremony' => $options['ceremony'],
            'credential' => (new SoftPasskey)->register($options['publicKey'], self::ORIGIN),
            'proof' => ['idToken' => FirebaseKeys::idToken(time(), ['auth_time' => time()])],
        ], $this->bearer())->assertCreated();
        self::assertSame([['added', 'firebase-uid-1', 'reauthentication']], $notifier->events);
        Event::assertNotDispatched(PasskeyRegistered::class);
    }

    public function test_without_a_notifier_registration_refuses(): void
    {
        $this->app['config']->set('passkey.firebase.notifier', null);
        $this->postJson('/passkey/register/options', [], $this->bearer())
            ->assertStatus(500)->assertJsonPath('error.code', 'configuration');
    }

    public function test_no_bearer_no_registration_and_no_session_routes(): void
    {
        $this->postJson('/passkey/register/options')->assertUnauthorized()->assertJsonPath('error.code', 'unauthenticated');
        $this->postJson('/passkey/register/options', [], $this->bearer(['auth_time' => time() - 3600, 'iat' => time() - 10]))
            ->assertForbidden()->assertJsonPath('error.code', 'reauthentication_required');
    }

    public function test_cors_and_related_origins(): void
    {
        $this->call('OPTIONS', '/passkey/login/options', [], [], [], ['HTTP_ORIGIN' => 'https://shop.example'])
            ->assertNoContent()->assertHeader('Access-Control-Allow-Origin', 'https://shop.example');
        $this->postJson('/passkey/login/options', [], ['Origin' => 'https://evil.example'])->assertForbidden();
        $this->getJson('/.well-known/webauthn')->assertOk()->assertExactJson(['origins' => [self::ORIGIN, 'https://shop.example']]);
    }

    public function test_the_drop_in_script_is_served_next_to_the_hub_without_a_token(): void
    {
        $script = file_get_contents(ClientScriptController::PATH);

        $response = $this->get('/passkey/client.js')->assertOk()
            ->assertHeader('X-Content-Type-Options', 'nosniff')
            ->assertHeader('ETag', '"'.hash('sha256', (string) $script).'"');
        self::assertSame($script, $response->getContent());
        self::assertSame('/passkey/client.js', route('passkey.client', [], false));
        // The hub's own route is not what answered, and still refuses what it does not know.
        $response->assertHeaderMissing('Access-Control-Allow-Origin');
        $this->get('/passkey/client.js', ['If-None-Match' => (string) $response->headers->get('ETag')])->assertStatus(304);
        $this->get('/passkey/other.js')->assertNotFound();
        $this->postJson('/passkey/register/options')->assertUnauthorized();
    }

    public function test_middleware_requires_a_multi_factor_sign_in(): void
    {
        $this->postJson('/session')->assertUnauthorized();
        $this->postJson('/session', [], $this->bearer())->assertForbidden()->assertJsonPath('error.code', 'mfa_required');
        $this->postJson('/session', [], $this->bearer(['login_method' => 'passkey', 'login_mfa' => true, 'firebase' => ['sign_in_provider' => 'custom']]))
            ->assertOk()->assertExactJson(['uid' => 'firebase-uid-1', 'method' => 'passkey']);
    }

    public function test_handoff_is_available_in_firebase_mode_when_it_is_enabled(): void
    {
        $redirect = $this->postJson('/passkey/handoff/authorize', [
            'challenge' => 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM', 'port' => 50000, 'state' => str_repeat('s', 43),
        ], $this->bearer())->assertOk()->json('redirect');
        parse_str((string) parse_url((string) $redirect, PHP_URL_QUERY), $query);
        $this->postJson('/passkey/handoff/exchange', ['code' => $query['code'], 'code_verifier' => 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk'])
            ->assertOk()->assertJsonStructure(['firebase' => ['customToken', 'expiresIn']]);
    }
}
