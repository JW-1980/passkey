<?php

declare(strict_types=1);

namespace Jw1980\Passkey\Firebase\Http;

use Closure;
use InvalidArgumentException;
use JsonException;
use Jw1980\Passkey\Firebase\FirebaseException;
use Jw1980\Passkey\Firebase\FirebaseIdentity;
use Jw1980\Passkey\Firebase\FirebasePasskeys;
use Jw1980\Passkey\PasskeyException;
use Throwable;

/**
 * The auth hub's HTTP contract (`docs/protocol.md`, `docs/functional-design.md` §9) without a
 * framework: give it a {@see HubRequest}, send the {@see HubResponse}. Requests outside its paths
 * answer null, so the application can route them itself.
 *
 * Signed-in routes take the Firebase ID token in `Authorization: Bearer …` and never read cookies;
 * browsers on other listed origins may call the hub (CORS without credentials).
 */
final class AuthHub
{
    /** Per-IP limited routes; the signed-in ones also count per account (X37). */
    private const LIMITED = ['login/options', 'login/verify', 'handoff/exchange', 'register/options', 'register/verify', 'handoff/authorize'];

    /** @var list<string> */
    private readonly array $allowedOrigins;

    /**
     * @param  (Closure(HubRejection): void)|null  $onRejected  Told about every refused request on a hub route (PK-03).
     * @param  list<string>  $allowedOrigins  Web origins (`https://host[:port]`) whose pages may call the hub.
     * @param  array<string, mixed>  $wellKnown  Path (`/.well-known/…`) → JSON document to serve.
     * @param  bool  $handoff  Serve the desktop handoff routes; when false they answer 404 like an unknown route.
     */
    public function __construct(
        private readonly FirebasePasskeys $passkeys,
        private readonly string $basePath = '/passkey',
        array $allowedOrigins = [],
        private readonly ?RateLimiter $limiter = null,
        private readonly int $limitPerMinute = 30,
        private readonly array $wellKnown = [],
        private readonly bool $handoff = true,
        private readonly int $limitPerAccountPerMinute = 10,
        private readonly ?Closure $onRejected = null,
    ) {
        if ($limitPerAccountPerMinute < 1) {
            throw new InvalidArgumentException('The per-account limit must be at least 1 per minute.');
        }
        if (preg_match('#^(/[A-Za-z0-9_-]+)*$#', $basePath) !== 1) {
            throw new InvalidArgumentException('The base path must look like "/passkey" (or be empty).');
        }
        foreach ($allowedOrigins as $origin) {
            if (preg_match('#^https?://[a-z0-9.-]+(:\d{1,5})?$#', $origin) !== 1) {
                throw new InvalidArgumentException("The origin '{$origin}' must be scheme://host[:port].");
            }
        }
        foreach (array_keys($wellKnown) as $path) {
            if (! str_starts_with($path, '/.well-known/')) {
                throw new InvalidArgumentException('Well-known documents must live under /.well-known/.');
            }
        }
        $this->allowedOrigins = array_values($allowedOrigins);
    }

    public function handle(HubRequest $request): ?HubResponse
    {
        if ($request->method === 'GET' && array_key_exists($request->path, $this->wellKnown)) {
            return HubResponse::json($this->wellKnown[$request->path], 200, ['Cache-Control' => 'public, max-age=3600']);
        }
        $prefix = $this->basePath.'/';
        if (! str_starts_with($request->path, $prefix)) {
            return null;
        }
        $route = substr($request->path, strlen($prefix));
        if (! $this->handoff && str_starts_with($route, 'handoff/')) {
            // Before CORS, the rate limit and the token: a route that is off answers like no route.
            return self::unknownRoute();
        }

        $origin = $request->header('origin');
        $cors = [];
        if ($origin !== null) {
            if (! in_array($origin, $this->allowedOrigins, true)) {
                if ($this->firstOfWindow('origin:'.$request->clientIp)) {
                    $this->rejected($request, $route, 'origin_not_allowed', 403, 'origin not on the list', null);
                }

                return HubResponse::json(['error' => ['code' => 'origin_not_allowed', 'message' => 'This site may not use the sign-in service.']], 403);
            }
            $cors = ['Access-Control-Allow-Origin' => $origin, 'Vary' => 'Origin'];
        }
        if ($request->method === 'OPTIONS') {
            return new HubResponse(204, $cors + [
                'Access-Control-Allow-Methods' => 'GET, POST, PATCH, DELETE',
                'Access-Control-Allow-Headers' => 'Authorization, Content-Type',
                'Access-Control-Max-Age' => '600',
            ], '');
        }

        $uid = null;
        try {
            $limitedRoute = match (true) {
                in_array($route, self::LIMITED, true) => $route,
                $route === 'passkeys' && $request->method === 'GET' => 'passkeys:GET',
                str_starts_with($route, 'passkeys/') && in_array($request->method, ['PATCH', 'DELETE'], true) => 'passkeys:'.$request->method,
                default => null,
            };
            if ($this->limiter !== null && $limitedRoute !== null
                && ! $this->limiter->attempt('hub:'.$limitedRoute.':'.$request->clientIp, $this->limitPerMinute, 60)) {
                if ($this->firstOfWindow('address:'.$limitedRoute.':'.$request->clientIp)) {
                    $this->rejected($request, $route, 'too_many_requests', 429, 'limit per address', null);
                }

                return HubResponse::json(['error' => ['code' => 'too_many_requests', 'message' => 'Too many attempts. Please wait a minute.']], 429, $cors + ['Retry-After' => '60']);
            }
            $response = $this->route($request, $route, $uid);
            if ($response->status === 429 && $this->firstOfWindow('account:'.$uid.':'.self::named($route))) {
                $this->rejected($request, $route, 'too_many_requests', 429, 'limit per account', $uid);
            }
        } catch (PasskeyException $refusal) {
            $this->rejected($request, $route, $refusal->errorCode, $refusal->httpStatus, HubRejection::reason($refusal), $uid);
            $response = HubResponse::json($refusal->toArray(), $refusal->httpStatus);
        } catch (FirebaseException $refusal) {
            if ($refusal->httpStatus !== 429 || $this->firstOfWindow('account:'.$uid.':'.self::named($route))) {
                $this->rejected($request, $route, $refusal->errorCode, $refusal->httpStatus, HubRejection::reason($refusal), $uid);
            }
            if ($refusal->errorCode === FirebaseException::CONFIGURATION) {
                error_log('passkey hub: configuration error: '.$refusal->getMessage());
            }
            $response = HubResponse::json($refusal->toArray(), $refusal->httpStatus, match ($refusal->httpStatus) {
                401 => ['WWW-Authenticate' => 'Bearer'],
                429 => ['Retry-After' => (string) ($refusal->retryAfter ?? 900)],
                default => [],
            });
        } catch (Throwable $failure) {
            $this->rejected($request, $route, 'server', 500, $failure::class, $uid);
            error_log('passkey hub: '.$failure::class.': '.$failure->getMessage());
            $response = HubResponse::json(['error' => ['code' => 'server', 'message' => 'Something went wrong. Please try again.']], 500);
        }

        return $response->withHeaders($cors);
    }

    /**
     * The refusals a stranger can repeat for free (another origin, a used-up limit) are reported
     * once a minute, so that they cannot flood the security log: another origin per address, the
     * limit per address also per route, and a limit of an account per account and route (so that
     * one account's refusals never hide another's). Without a limiter there is nothing to remember
     * it in: every one is reported, and the application combines them.
     */
    private function firstOfWindow(string $what): bool
    {
        if ($this->onRejected === null || $this->limiter === null) {
            return true;
        }
        try {
            return $this->limiter->attempt('hub-report:'.$what, 1, 60);
        } catch (Throwable $failure) {
            // Better reported twice than lost.
            error_log('passkey hub: the rate limiter failed: '.$failure::class);

            return true;
        }
    }

    /** A callback that fails never changes the answer of the refused request. */
    private function rejected(HubRequest $request, string $route, string $code, int $status, string $reason, ?string $uid): void
    {
        if ($this->onRejected === null) {
            return;
        }
        $route = self::named($route);
        try {
            ($this->onRejected)(new HubRejection($route, substr($request->method, 0, 8), $code, $status, $reason, $uid, $request->clientIp));
        } catch (Throwable $failure) {
            error_log('passkey hub: the rejection callback failed: '.$failure::class);
        }
    }

    /** The route without the passkey's ID, and never longer than a log line needs. */
    private static function named(string $route): string
    {
        return str_starts_with($route, 'passkeys/') ? 'passkeys/{id}' : substr($route, 0, 64);
    }

    /** @param-out string|null $uid  the verified account, once there is one */
    private function route(HubRequest $request, string $route, ?string &$uid): HubResponse
    {
        $method = $request->method;
        if ($method === 'POST') {
            switch ($route) {
                case 'login/options':
                    // A bearer token means re-confirmation of that member (L18): the header is checked,
                    // and a wrong one is refused instead of falling back to a discoverable sign-in.
                    $body = self::body($request);
                    $identity = $request->header('authorization') === null ? null : $this->identity($request);
                    $uid = $identity?->uid;
                    if ($identity !== null && ($limited = $this->accountLimited($identity->uid, 'login-options'))) {
                        return $limited;
                    }
                    $purpose = self::purpose($body);
                    if ($purpose !== null && $identity === null) {
                        throw PasskeyException::invalidRequest('A purpose needs a signed-in account.');
                    }

                    return HubResponse::json($this->passkeys->beginSignIn($identity, $purpose)->toArray());
                case 'login/verify':
                    $body = self::body($request);
                    $ceremony = self::string($body, 'ceremony');
                    $credential = self::object($body, 'credential');
                    // Limited per address only: a count per passkey owner, before the signature is
                    // checked, would let anyone who knows a credential ID lock the holder out, and
                    // would tell by its 429 that the passkey exists (PK-09).

                    $grant = $this->passkeys->finishSignIn($ceremony, $credential);

                    // `signal` is additive: input for the browser's signalAllAcceptedCredentials.
                    return HubResponse::json($grant->toArray() + ['signal' => $this->passkeys->signals($grant->uid)]);
                case 'register/options':
                    $identity = $this->identity($request);
                    $uid = $identity->uid;
                    if ($limited = $this->accountLimited($identity->uid, 'register')) {
                        return $limited;
                    }
                    [$accountName, $displayName] = self::accountName(self::body($request));

                    // `automatic: true`: WebAuthn conditional create right after a password sign-in.
                    $start = (self::body($request)['automatic'] ?? false) === true
                        ? $this->passkeys->beginAutomaticRegistration(...)
                        : $this->passkeys->beginRegistration(...);

                    return HubResponse::json($start($identity, $accountName, $displayName, self::purpose(self::body($request)))->toArray());
                case 'register/verify':
                    $identity = $this->identity($request);
                    $uid = $identity->uid;
                    if ($limited = $this->accountLimited($identity->uid, 'register')) {
                        return $limited;
                    }
                    $body = self::body($request);
                    $name = $body['name'] ?? null;
                    if ($name !== null && ! is_string($name)) {
                        throw PasskeyException::invalidRequest('The name must be text.');
                    }
                    $proof = $body['proof'] ?? [];
                    if (! is_array($proof)) {
                        throw PasskeyException::invalidRequest('The proof must be an object.');
                    }
                    $passkey = $this->passkeys->finishRegistration($identity, self::string($body, 'ceremony'), self::object($body, 'credential'), $name, $proof);

                    return HubResponse::json(['passkey' => $passkey->toSummary()], 201);
                case 'handoff/authorize':
                    if (! $this->handoff) {
                        break;
                    }
                    $identity = $this->identity($request);
                    $uid = $identity->uid;
                    if ($limited = $this->accountLimited($identity->uid, 'handoff')) {
                        return $limited;
                    }
                    $body = self::body($request);
                    $port = $body['port'] ?? null;
                    if (! is_int($port)) {
                        throw PasskeyException::invalidRequest('The port must be a number.');
                    }
                    $redirect = $this->passkeys->authorizeHandoff($identity, self::string($body, 'challenge'), $port, self::string($body, 'state'));

                    return HubResponse::json(['redirect' => $redirect]);
                case 'handoff/exchange':
                    if (! $this->handoff) {
                        break;
                    }
                    $body = self::body($request);

                    return HubResponse::json($this->passkeys->exchangeHandoff(self::string($body, 'code'), self::string($body, 'code_verifier'))->toArray());
            }
        }
        if ($route === 'passkeys' && $method === 'GET') {
            $identity = $this->identity($request);
            $uid = $identity->uid;
            // Reads follow every change of the list (signals), so they have the higher limit.
            if ($limited = $this->accountLimited($identity->uid, 'list', $this->limitPerMinute)) {
                return $limited;
            }

            $purpose = $request->query['purpose'] ?? null;
            if ($purpose !== null && preg_match('/^[a-z][a-z0-9_-]{0,31}$/D', $purpose) !== 1) {
                throw PasskeyException::invalidRequest('A purpose is 1 to 32 characters: lower-case letters, digits, - and _, starting with a letter.');
            }

            return HubResponse::json([
                'passkeys' => array_map(static fn ($p) => $p->toSummary(), $this->passkeys->passkeys($identity, $purpose)),
                'signal' => $this->passkeys->accountSignal($identity, $purpose),
            ]);
        }
        if (preg_match('#^passkeys/([A-Za-z0-9_-]{1,1400})$#', $route, $match) === 1) {
            if ($method === 'PATCH') {
                $identity = $this->identity($request);
                $uid = $identity->uid;
                if ($limited = $this->accountLimited($identity->uid, 'passkeys')) {
                    return $limited;
                }
                $passkey = $this->passkeys->rename($identity, $match[1], self::string(self::body($request), 'name'));

                return HubResponse::json(['passkey' => $passkey->toSummary()]);
            }
            if ($method === 'DELETE') {
                $identity = $this->identity($request);
                $uid = $identity->uid;
                if ($limited = $this->accountLimited($identity->uid, 'passkeys')) {
                    return $limited;
                }
                // Optional `proof` for the application's FactorProofVerifier (PK-01).
                $proof = self::body($request)['proof'] ?? [];
                if (! is_array($proof)) {
                    throw PasskeyException::invalidRequest('The proof must be an object.');
                }
                $this->passkeys->delete($identity, $match[1], $proof);

                return new HubResponse(204, ['Cache-Control' => 'no-store'], '');
            }
        }

        return self::unknownRoute();
    }

    /** The per-account limit, next to the per-IP one: one uid cannot spread over addresses. */
    private function accountLimited(string $uid, string $group, ?int $limit = null): ?HubResponse
    {
        if ($this->limiter === null || $this->limiter->attempt('hub-uid:'.$group.':'.$uid, $limit ?? $this->limitPerAccountPerMinute, 60)) {
            return null;
        }

        return HubResponse::json(['error' => ['code' => 'too_many_requests', 'message' => 'Too many attempts. Please wait a minute.']], 429, ['Retry-After' => '60']);
    }

    private static function unknownRoute(): HubResponse
    {
        return HubResponse::json(['error' => ['code' => 'not_found', 'message' => 'Unknown sign-in route.']], 404);
    }

    /**
     * The optional `user` object of `register/options`: `{ "name": "…", "displayName": "…" }`.
     *
     * @param  array<string, mixed>  $body
     * @return array{?string, ?string}
     */
    private static function accountName(array $body): array
    {
        $user = $body['user'] ?? null;
        if ($user === null) {
            return [null, null];
        }
        $name = is_array($user) ? ($user['name'] ?? null) : null;
        $displayName = is_array($user) ? ($user['displayName'] ?? null) : null;
        if (! is_string($name) || ($displayName !== null && ! is_string($displayName))) {
            throw PasskeyException::invalidRequest("The field 'user' must be an object with a name.");
        }

        return [$name, $displayName];
    }

    /**
     * The optional `purpose` of a request (L19): text, checked by the server.
     *
     * @param  array<string, mixed>  $body
     */
    private static function purpose(array $body): ?string
    {
        $purpose = $body['purpose'] ?? null;
        if ($purpose !== null && ! is_string($purpose)) {
            throw PasskeyException::invalidRequest('The purpose must be text.');
        }

        return $purpose;
    }

    private function identity(HubRequest $request): FirebaseIdentity
    {
        return $this->passkeys->identify($request->header('authorization'));
    }

    /** @return array<string, mixed> */
    private static function body(HubRequest $request): array
    {
        try {
            $data = json_decode($request->body === '' ? '{}' : $request->body, true, 64, JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            throw PasskeyException::invalidRequest('The body must be JSON.');
        }
        if (! is_array($data) || (array_is_list($data) && $data !== [])) {
            throw PasskeyException::invalidRequest('The body must be a JSON object.');
        }

        /** @var array<string, mixed> $data */
        return $data;
    }

    /** @param array<string, mixed> $body */
    private static function string(array $body, string $field): string
    {
        $value = $body[$field] ?? null;
        if (! is_string($value) || $value === '') {
            throw PasskeyException::invalidRequest("The field '{$field}' is required.");
        }

        return $value;
    }

    /**
     * @param  array<string, mixed>  $body
     * @return array<array-key, mixed>
     */
    private static function object(array $body, string $field): array
    {
        $value = $body[$field] ?? null;
        if (! is_array($value)) {
            throw PasskeyException::invalidRequest("The field '{$field}' is required.");
        }

        return $value;
    }
}
