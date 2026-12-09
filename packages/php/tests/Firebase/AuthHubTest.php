<?php

declare(strict_types=1);

namespace Jw1980\Passkey\Tests\Firebase;

use Jw1980\Passkey\Base64Url;
use Jw1980\Passkey\Firebase\AdminClient;
use Jw1980\Passkey\Firebase\CustomTokenIssuer;
use Jw1980\Passkey\Firebase\FirebasePasskeys;
use Jw1980\Passkey\Firebase\Http\AuthHub;
use Jw1980\Passkey\Firebase\Http\HubRequest;
use Jw1980\Passkey\Firebase\Http\HubResponse;
use Jw1980\Passkey\Firebase\HttpResponse;
use Jw1980\Passkey\Firebase\IdTokenVerifier;
use Jw1980\Passkey\Firebase\Jwt;
use Jw1980\Passkey\Handoff\HandoffServer;
use Jw1980\Passkey\Storage\PdoRateLimiter;
use Jw1980\Passkey\Tests\Support\FakeHttp;
use Jw1980\Passkey\Tests\Support\FirebaseKeys;
use Jw1980\Passkey\Tests\Support\Fixture;
use Jw1980\Passkey\Tests\Support\RecordingNotifier;
use Jw1980\Passkey\Tests\Support\SoftPasskey;
use PHPUnit\Framework\TestCase;

final class AuthHubTest extends TestCase
{
    private const WEB = 'https://shop.example';

    private const VERIFIER = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';

    private const CHALLENGE = 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM';

    private const STATE = 'c3RhdGUtb2YtNDMtY2hhcmFjdGVycy1iYXNlNjR1cmw';

    private Fixture $fixture;

    private AuthHub $hub;

    private RecordingNotifier $notifier;

    /** @var list<array{int, string}> Answers of the fake Identity Toolkit. */
    private array $toolkit = [];

    /** Registration needs an admin client and a notifier (NIST SP 800-63B-4), so the hub always has both. */
    private function makeHub(int $limit = 30, bool $withNotifier = true, bool $handoff = true): AuthHub
    {
        $this->passkeys = $this->makePasskeys($withNotifier);
        foreach (PdoRateLimiter::statements('sqlite') as $statement) {
            $this->fixture->pdo->exec($statement);
        }

        return new AuthHub($this->passkeys, '/passkey', [self::WEB, Fixture::ORIGIN], new PdoRateLimiter($this->fixture->pdo, clock: $this->fixture->clock), $limit, [
            '/.well-known/webauthn' => ['origins' => [self::WEB]],
        ], $handoff);
    }

    private FirebasePasskeys $passkeys;

    private function makePasskeys(bool $withNotifier): FirebasePasskeys
    {
        // Without queued answers the fake Identity Toolkit knows an active user without MFA.
        $admin = AdminClient::forServiceAccount(FirebaseKeys::serviceAccount(), new FakeHttp(function (string $method, string $url) {
            if (str_contains($url, 'oauth2')) {
                return new HttpResponse(200, [], '{"access_token":"t","expires_in":3600}');
            }
            [$status, $body] = array_shift($this->toolkit) ?? [200, '{"users":[{"localId":"firebase-uid-1"}]}'];

            return new HttpResponse($status, [], $body);
        }), $this->fixture->clock);

        return new FirebasePasskeys(
            $this->fixture->server,
            new HandoffServer($this->fixture->challenges),
            new CustomTokenIssuer(FirebaseKeys::serviceAccount(), 300, $this->fixture->clock),
            IdTokenVerifier::forProject(FirebaseKeys::PROJECT, new FirebaseKeys, $this->fixture->clock),
            $admin,
            600,
            $withNotifier ? $this->notifier : null,
        );
    }

    protected function setUp(): void
    {
        $this->fixture = new Fixture;
        $this->notifier = new RecordingNotifier;
        $this->hub = $this->makeHub();
    }

    private function now(): int
    {
        return $this->fixture->clock->now()->getTimestamp();
    }

    /** @param array<string, mixed> $overrides */
    private function idToken(array $overrides = []): string
    {
        return FirebaseKeys::idToken($this->now(), $overrides);
    }

    /**
     * @param  array<string, mixed>|null  $body
     * @param  array<string, string>  $headers
     */
    private function call(string $method, string $path, ?array $body = null, ?string $token = null, array $headers = [], string $ip = '203.0.113.5'): HubResponse
    {
        if ($token !== null) {
            $headers['Authorization'] = 'Bearer '.$token;
        }
        $response = $this->hub->handle(new HubRequest($method, $path, $headers, $body === null ? '' : (string) json_encode($body), $ip));
        self::assertNotNull($response, "{$method} {$path} was not handled");

        return $response;
    }

    /** @return array<string, mixed> */
    private static function json(HubResponse $response): array
    {
        $data = json_decode($response->body, true);
        self::assertIsArray($data, $response->body);

        return $data;
    }

    /**
     * Adds a passkey with the proof the hub asks for: the ID token of a Firebase sign-in at the
     * moment of the ceremony, or a confirmation by `$confirmWith`.
     */
    /** @param array<string, mixed> $claims for the bearer token (when none is given) and the proof */
    private function register(SoftPasskey $device, ?string $token = null, ?SoftPasskey $confirmWith = null, array $claims = []): HubResponse
    {
        $token ??= $this->idToken($claims);
        $options = self::json($this->call('POST', '/passkey/register/options', [], $token));
        $proof = match ($options['proof']['method'] ?? null) {
            'passkey' => ['ceremony' => $options['proof']['ceremony'], 'credential' => $confirmWith?->assert($options['proof']['publicKey'], Fixture::ORIGIN)],
            default => ['idToken' => $this->idToken(['auth_time' => $this->now()] + $claims)],
        };

        return $this->call('POST', '/passkey/register/verify', [
            'ceremony' => $options['ceremony'],
            'credential' => $device->register($options['publicKey'], Fixture::ORIGIN),
            'name' => 'Laptop',
            'proof' => $proof,
        ], $token);
    }

    private function signIn(SoftPasskey $device): HubResponse
    {
        $options = self::json($this->call('POST', '/passkey/login/options'));

        return $this->call('POST', '/passkey/login/verify', [
            'ceremony' => $options['ceremony'],
            'credential' => $device->assert($options['publicKey'], Fixture::ORIGIN),
        ]);
    }

    public function test_firebase_user_registers_a_passkey_and_signs_in_with_it_as_the_same_uid(): void
    {
        $device = new SoftPasskey;
        $registered = $this->register($device);
        self::assertSame(201, $registered->status, $registered->body);
        self::assertSame('Laptop', self::json($registered)['passkey']['name']);

        $signedIn = $this->signIn($device);
        self::assertSame(200, $signedIn->status, $signedIn->body);
        self::assertSame('no-store', $signedIn->headers['Cache-Control']);
        $answer = self::json($signedIn);
        self::assertSame(300, $answer['firebase']['expiresIn']);
        self::assertSame(['firebase', 'signal'], array_keys($answer), 'the answer reveals nothing else');
        // Input for signalAllAcceptedCredentials: the account's handle and passkeys, never the uid.
        self::assertSame([
            'rpId' => 'app.example',
            'userId' => Base64Url::encode($device->userHandle ?? ''),
            'allAcceptedCredentialIds' => [Base64Url::encode($device->credentialId)],
        ], $answer['signal']);
        self::assertStringNotContainsString('firebase-uid-1', $signedIn->body);

        $token = Jwt::decode($answer['firebase']['customToken']);
        self::assertSame('firebase-uid-1', $token['payload']['uid']);
        self::assertSame(['login_method' => 'passkey', 'login_mfa' => true], $token['payload']['claims']);
        self::assertTrue(Jwt::verifyRs256($token['input'], $token['signature'], FirebaseKeys::pair('service-account')['public']));
    }

    public function test_a_first_passkey_needs_a_firebase_sign_in_made_after_the_registration_started(): void
    {
        $token = $this->idToken();
        $attempt = function (?array $proof) use ($token): HubResponse {
            $options = self::json($this->call('POST', '/passkey/register/options', [], $token));
            self::assertSame(['method' => 'reauthentication'], $options['proof']);
            $body = ['ceremony' => $options['ceremony'], 'credential' => (new SoftPasskey)->register($options['publicKey'], Fixture::ORIGIN)];
            if ($proof !== null) {
                $body['proof'] = $proof;
            }

            return $this->call('POST', '/passkey/register/verify', $body, $token);
        };
        $refusals = [
            'no proof' => null,
            'empty proof' => [],
            'the bearer token, signed in before the ceremony' => ['idToken' => $token],
            'a fresh sign-in of another user' => ['idToken' => $this->idToken(['auth_time' => $this->now(), 'sub' => 'mallory', 'user_id' => 'mallory'])],
            'a forged token' => ['idToken' => FirebaseKeys::idToken($this->now(), ['auth_time' => $this->now()], ['alg' => 'RS256', 'kid' => FirebaseKeys::KID], 'service-account')],
            'a passkey confirmation instead' => ['ceremony' => 'x', 'credential' => []],
        ];
        foreach ($refusals as $case => $proof) {
            $response = $attempt($proof);
            self::assertSame(403, $response->status, $case);
            self::assertSame('reauthentication_required', self::json($response)['error']['code'], $case);
        }
        self::assertSame(403, $attempt(['idToken' => 'not a token'])->status, 'an unreadable token is no proof');
        $options = self::json($this->call('POST', '/passkey/register/options', [], $token));
        self::assertSame(422, $this->call('POST', '/passkey/register/verify', ['ceremony' => $options['ceremony'], 'credential' => [], 'proof' => 'text'], $token)->status);
        self::assertSame([], $this->fixture->server->passkeys('firebase-uid-1'), 'nothing was stored');
        self::assertSame([], $this->notifier->events);

        $response = $attempt(['idToken' => $this->idToken(['auth_time' => $this->now()])]);
        self::assertSame(201, $response->status, $response->body);
        self::assertSame([['added', 'firebase-uid-1', 'reauthentication']], $this->notifier->events);

        // From now on the account's own passkey is the proof that is asked for, and the session
        // itself must have used a second factor (NIST SP 800-63B-4, SR-15).
        self::assertSame(403, $this->call('POST', '/passkey/register/options', [], $token)->status, 'a password session no longer suffices');
        $viaPasskey = $this->idToken(['firebase' => ['sign_in_provider' => 'custom'], 'login_method' => 'passkey']);
        $options = self::json($this->call('POST', '/passkey/register/options', [], $viaPasskey));
        self::assertSame('passkey', $options['proof']['method'], 'the account has a passkey now');
    }

    public function test_a_fresh_sign_in_with_a_second_factor_is_reported_as_such(): void
    {
        $token = $this->idToken();
        $options = self::json($this->call('POST', '/passkey/register/options', [], $token));
        $fresh = $this->idToken(['auth_time' => $this->now(), 'firebase' => ['sign_in_provider' => 'password', 'sign_in_second_factor' => 'totp']]);
        $response = $this->call('POST', '/passkey/register/verify', [
            'ceremony' => $options['ceremony'],
            'credential' => (new SoftPasskey)->register($options['publicKey'], Fixture::ORIGIN),
            'proof' => ['idToken' => $fresh],
        ], $token);
        self::assertSame(201, $response->status, $response->body);
        self::assertSame([['added', 'firebase-uid-1', 'reauthentication-mfa']], $this->notifier->events);
    }

    public function test_an_account_with_a_passkey_confirms_with_it_before_adding_another(): void
    {
        $first = new SoftPasskey;
        self::assertSame(201, $this->register($first)->status);
        $stranger = new SoftPasskey;
        self::assertSame(201, $this->register($stranger, claims: ['sub' => 'mallory', 'user_id' => 'mallory'])->status);
        $this->notifier->events = [];
        // The account has a second factor now, so the session must have used one (SR-15).
        $token = $this->idToken(['firebase' => ['sign_in_provider' => 'custom'], 'login_method' => 'passkey']);

        $start = function () use ($token): array {
            $options = self::json($this->call('POST', '/passkey/register/options', [], $token));
            self::assertSame('passkey', $options['proof']['method']);

            return $options;
        };
        $finish = fn (array $options, array $proof): HubResponse => $this->call('POST', '/passkey/register/verify', [
            'ceremony' => $options['ceremony'],
            'credential' => (new SoftPasskey)->register($options['publicKey'], Fixture::ORIGIN),
            'proof' => $proof,
        ], $token);

        $options = $start();
        self::assertSame([Base64Url::encode($first->credentialId)], array_column($options['proof']['publicKey']['allowCredentials'], 'id'));
        self::assertSame('required', $options['proof']['publicKey']['userVerification']);

        // A fresh Firebase sign-in is not enough once the account has a passkey: its factor comes first.
        self::assertSame(403, $finish($options, ['idToken' => $this->idToken(['auth_time' => $this->now()])])->status);

        // Another account's passkey does not confirm.
        $options = $start();
        $response = $finish($options, ['ceremony' => $options['proof']['ceremony'], 'credential' => $stranger->assert($options['proof']['publicKey'], Fixture::ORIGIN)]);
        self::assertSame(401, $response->status);
        self::assertSame('invalid_passkey', self::json($response)['error']['code']);

        // The confirmation of another registration ceremony does not count.
        $other = $start();
        $options = $start();
        self::assertSame(403, $finish($options, ['ceremony' => $other['proof']['ceremony'], 'credential' => $first->assert($other['proof']['publicKey'], Fixture::ORIGIN)])->status);

        // Without user verification the confirmation fails.
        $options = $start();
        self::assertSame(401, $finish($options, ['ceremony' => $options['proof']['ceremony'], 'credential' => $first->assert($options['proof']['publicKey'], Fixture::ORIGIN, SoftPasskey::UP)])->status);
        self::assertCount(1, $this->fixture->server->passkeys('firebase-uid-1'));
        self::assertSame([], $this->notifier->events);

        $options = $start();
        $response = $finish($options, ['ceremony' => $options['proof']['ceremony'], 'credential' => $first->assert($options['proof']['publicKey'], Fixture::ORIGIN)]);
        self::assertSame(201, $response->status, $response->body);
        self::assertCount(2, $this->fixture->server->passkeys('firebase-uid-1'));
        self::assertSame([['added', 'firebase-uid-1', 'passkey']], $this->notifier->events);

        // The confirmation ceremony cannot be turned into a sign-in.
        $options = $start();
        $signIn = $this->call('POST', '/passkey/login/verify', ['ceremony' => $options['proof']['ceremony'], 'credential' => $first->assert($options['proof']['publicKey'], Fixture::ORIGIN)]);
        self::assertSame(400, $signIn->status);
    }

    public function test_no_passkey_is_kept_when_the_notification_fails(): void
    {
        $this->notifier->fail = true;
        $device = new SoftPasskey;
        $response = $this->register($device);
        self::assertSame(503, $response->status, $response->body);
        self::assertSame([], $this->fixture->server->passkeys('firebase-uid-1'));
        self::assertSame(401, $this->signIn($device)->status);
    }

    public function test_removing_a_passkey_is_notified_and_a_failed_notification_does_not_undo_it(): void
    {
        $first = new SoftPasskey;
        $id = self::json($this->register($first))['passkey']['id'];
        self::assertSame(204, $this->call('DELETE', "/passkey/passkeys/{$id}", null, $this->idToken())->status);
        self::assertSame(['removed', 'firebase-uid-1', $id], $this->notifier->events[1]);

        $second = new SoftPasskey;
        $id = self::json($this->register($second))['passkey']['id'];
        $this->notifier->fail = true;
        self::assertSame(204, $this->call('DELETE', "/passkey/passkeys/{$id}", null, $this->idToken())->status);
        self::assertSame([], $this->fixture->server->passkeys('firebase-uid-1'));
    }

    public function test_the_passkey_prompt_shows_the_email_and_never_the_uid(): void
    {
        $options = self::json($this->call('POST', '/passkey/register/options', [], $this->idToken()));
        self::assertSame('ann@example.com', $options['publicKey']['user']['name']);
        self::assertStringNotContainsString('firebase-uid-1', (string) json_encode($options));
    }

    public function test_signed_in_routes_need_a_valid_bearer_token(): void
    {
        foreach ([
            ['POST', '/passkey/register/options'],
            ['POST', '/passkey/register/verify'],
            ['GET', '/passkey/passkeys'],
            ['PATCH', '/passkey/passkeys/AAAA'],
            ['DELETE', '/passkey/passkeys/AAAA'],
            ['POST', '/passkey/handoff/authorize'],
        ] as [$method, $path]) {
            $none = $this->call($method, $path, []);
            self::assertSame(401, $none->status, "{$method} {$path}");
            self::assertSame('unauthenticated', self::json($none)['error']['code']);
            self::assertSame('Bearer', $none->headers['WWW-Authenticate']);

            $forged = $this->call($method, $path, [], FirebaseKeys::idToken($this->now(), [], ['alg' => 'RS256', 'kid' => FirebaseKeys::KID], 'service-account'));
            self::assertSame(401, $forged->status, "{$method} {$path} with a forged token");

            $otherProject = $this->call($method, $path, [], $this->idToken(['aud' => 'other-project']));
            self::assertSame(401, $otherProject->status);
        }
    }

    public function test_token_in_the_query_string_or_cookie_is_ignored(): void
    {
        $token = $this->idToken();
        $response = $this->call('GET', '/passkey/passkeys?token='.$token, null, null, ['Cookie' => 'token='.$token]);
        self::assertSame(401, $response->status);
    }

    public function test_registering_needs_a_recent_sign_in(): void
    {
        $stale = $this->idToken(['auth_time' => $this->now() - 601]);
        $response = $this->call('POST', '/passkey/register/options', [], $stale);
        self::assertSame(403, $response->status);
        self::assertSame('reauthentication_required', self::json($response)['error']['code']);

        // A token refreshed a minute ago, but signed in long ago, is not recent either.
        $refreshed = $this->idToken(['auth_time' => $this->now() - 7200, 'iat' => $this->now() - 60]);
        self::assertSame(403, $this->call('POST', '/passkey/register/options', [], $refreshed)->status);
    }

    public function test_a_registration_cannot_be_finished_by_another_user(): void
    {
        $options = self::json($this->call('POST', '/passkey/register/options', [], $this->idToken()));
        $mallory = $this->idToken(['sub' => 'mallory', 'user_id' => 'mallory']);
        $response = $this->call('POST', '/passkey/register/verify', [
            'ceremony' => $options['ceremony'],
            'credential' => (new SoftPasskey)->register($options['publicKey'], Fixture::ORIGIN),
        ], $mallory);
        self::assertSame(400, $response->status);
        self::assertSame('ceremony_expired', self::json($response)['error']['code']);
    }

    public function test_listing_renaming_and_deleting_only_touch_own_passkeys(): void
    {
        $device = new SoftPasskey;
        $id = self::json($this->register($device))['passkey']['id'];
        $mallory = $this->idToken(['sub' => 'mallory', 'user_id' => 'mallory']);

        self::assertSame([], self::json($this->call('GET', '/passkey/passkeys', null, $mallory))['passkeys']);
        self::assertSame(404, $this->call('PATCH', "/passkey/passkeys/{$id}", ['name' => 'x'], $mallory)->status);
        self::assertSame(404, $this->call('DELETE', "/passkey/passkeys/{$id}", null, $mallory)->status);

        $list = self::json($this->call('GET', '/passkey/passkeys', null, $this->idToken()))['passkeys'];
        self::assertSame([$id], array_column($list, 'id'));
        self::assertSame('Phone', self::json($this->call('PATCH', "/passkey/passkeys/{$id}", ['name' => 'Phone'], $this->idToken()))['passkey']['name']);

        $stale = $this->idToken(['auth_time' => $this->now() - 3600]);
        self::assertSame(403, $this->call('DELETE', "/passkey/passkeys/{$id}", null, $stale)->status, 'delete needs a recent sign-in');
        self::assertSame(204, $this->call('DELETE', "/passkey/passkeys/{$id}", null, $this->idToken())->status);
        self::assertSame(401, $this->signIn($device)->status, 'a deleted passkey no longer signs in');
    }

    public function test_handoff_gives_the_desktop_a_custom_token_with_the_browser_method(): void
    {
        $authorize = $this->call('POST', '/passkey/handoff/authorize', ['challenge' => self::CHALLENGE, 'port' => 51234, 'state' => self::STATE], $this->idToken());
        self::assertSame(200, $authorize->status, $authorize->body);
        $redirect = (string) self::json($authorize)['redirect'];
        self::assertStringStartsWith('http://127.0.0.1:51234/callback?code=', $redirect);
        parse_str((string) parse_url($redirect, PHP_URL_QUERY), $query);

        $wrong = $this->call('POST', '/passkey/handoff/exchange', ['code' => $query['code'], 'code_verifier' => str_repeat('a', 43)]);
        self::assertSame(400, $wrong->status);
        self::assertSame(400, $this->call('POST', '/passkey/handoff/exchange', ['code' => $query['code'], 'code_verifier' => self::VERIFIER])->status, 'the code is spent after a failure');

        $authorize = $this->call('POST', '/passkey/handoff/authorize', ['challenge' => self::CHALLENGE, 'port' => 51234, 'state' => self::STATE], $this->idToken());
        parse_str((string) parse_url((string) self::json($authorize)['redirect'], PHP_URL_QUERY), $query);
        $exchange = $this->call('POST', '/passkey/handoff/exchange', ['code' => $query['code'], 'code_verifier' => self::VERIFIER]);
        self::assertSame(200, $exchange->status, $exchange->body);
        $token = Jwt::decode(self::json($exchange)['firebase']['customToken']);
        self::assertSame('firebase-uid-1', $token['payload']['uid']);
        self::assertSame(['login_method' => 'handoff', 'login_via' => 'password', 'login_mfa' => false, 'login_auth_time' => $this->now() - 30], $token['payload']['claims']);
    }

    public function test_handoff_from_a_passkey_session_stays_multi_factor(): void
    {
        $token = $this->idToken(['login_method' => 'passkey', 'login_mfa' => true, 'firebase' => ['sign_in_provider' => 'custom']]);
        $authorize = $this->call('POST', '/passkey/handoff/authorize', ['challenge' => self::CHALLENGE, 'port' => 51234, 'state' => self::STATE], $token);
        parse_str((string) parse_url((string) self::json($authorize)['redirect'], PHP_URL_QUERY), $query);
        $claims = Jwt::decode(self::json($this->call('POST', '/passkey/handoff/exchange', ['code' => $query['code'], 'code_verifier' => self::VERIFIER]))['firebase']['customToken'])['payload']['claims'];
        self::assertSame(['login_method' => 'handoff', 'login_via' => 'passkey', 'login_mfa' => true, 'login_auth_time' => $this->now() - 30], $claims);
    }

    public function test_a_handoff_keeps_the_browser_sign_in_time_so_recency_cannot_be_laundered(): void
    {
        // The browser signed in 500 s ago: recent enough to authorize, not much longer.
        $browser = $this->idToken(['auth_time' => $this->now() - 500]);
        $authorize = $this->call('POST', '/passkey/handoff/authorize', ['challenge' => self::CHALLENGE, 'port' => 51234, 'state' => self::STATE], $browser);
        parse_str((string) parse_url((string) self::json($authorize)['redirect'], PHP_URL_QUERY), $query);
        $claims = Jwt::decode(self::json($this->call('POST', '/passkey/handoff/exchange', ['code' => $query['code'], 'code_verifier' => self::VERIFIER]))['firebase']['customToken'])['payload']['claims'];
        self::assertSame($this->now() - 500, $claims['login_auth_time']);

        // Firebase would issue the app an ID token with auth_time = now and these claims.
        $this->fixture->clock->sleep(200);
        $appToken = $this->idToken(['auth_time' => $this->now(), 'firebase' => ['sign_in_provider' => 'custom']] + $claims);
        $again = $this->call('POST', '/passkey/handoff/authorize', ['challenge' => self::CHALLENGE, 'port' => 51234, 'state' => self::STATE], $appToken);
        self::assertSame(403, $again->status, 'the handed-off token is 700 s old in sign-in terms');
        self::assertSame(403, $this->call('POST', '/passkey/register/options', [], $appToken)->status);
    }

    public function test_handoff_needs_a_recent_sign_in(): void
    {
        $response = $this->call('POST', '/passkey/handoff/authorize', ['challenge' => self::CHALLENGE, 'port' => 51234, 'state' => self::STATE], $this->idToken(['auth_time' => $this->now() - 3600]));
        self::assertSame(403, $response->status);
    }

    public function test_cors_only_for_listed_origins_and_without_credentials(): void
    {
        $preflight = $this->call('OPTIONS', '/passkey/login/options', null, null, ['Origin' => self::WEB]);
        self::assertSame(204, $preflight->status);
        self::assertSame(self::WEB, $preflight->headers['Access-Control-Allow-Origin']);
        self::assertStringContainsString('Authorization', $preflight->headers['Access-Control-Allow-Headers']);
        self::assertArrayNotHasKey('Access-Control-Allow-Credentials', $preflight->headers);

        $allowed = $this->call('POST', '/passkey/login/options', null, null, ['Origin' => self::WEB]);
        self::assertSame(200, $allowed->status);
        self::assertSame(self::WEB, $allowed->headers['Access-Control-Allow-Origin']);
        self::assertSame('Origin', $allowed->headers['Vary']);

        $other = $this->call('POST', '/passkey/login/options', null, null, ['Origin' => 'https://evil.example']);
        self::assertSame(403, $other->status);
        self::assertSame('origin_not_allowed', self::json($other)['error']['code']);
        self::assertArrayNotHasKey('Access-Control-Allow-Origin', $other->headers);

        $native = $this->call('POST', '/passkey/login/options');
        self::assertSame(200, $native->status, 'apps send no Origin');
    }

    public function test_sign_in_routes_are_rate_limited_per_ip(): void
    {
        $this->hub = $this->makeHub(limit: 3);
        for ($i = 0; $i < 3; $i++) {
            self::assertSame(200, $this->call('POST', '/passkey/login/options')->status);
        }
        $limited = $this->call('POST', '/passkey/login/options');
        self::assertSame(429, $limited->status);
        self::assertSame('60', $limited->headers['Retry-After']);
        self::assertSame(200, $this->call('POST', '/passkey/login/options', ip: '198.51.100.7')->status, 'another IP is not limited');
        $this->fixture->clock->sleep(61);
        self::assertSame(200, $this->call('POST', '/passkey/login/options')->status, 'the next window is open again');
    }

    public function test_with_the_admin_client_a_deleted_firebase_user_cannot_sign_in_and_loses_its_passkeys(): void
    {
        $device = new SoftPasskey;
        $this->register($device);

        $this->toolkit = [[200, '{"users":[{"localId":"firebase-uid-1","disabled":true}]}']];
        self::assertSame(401, $this->signIn($device)->status, 'disabled');

        $this->toolkit = [[200, '{"users":[{"localId":"firebase-uid-1"}]}']];
        self::assertSame(200, $this->signIn($device)->status, 'enabled again');

        $this->toolkit = [[200, '{}']];
        self::assertSame(401, $this->signIn($device)->status, 'deleted');
        self::assertSame([], $this->fixture->server->passkeys('firebase-uid-1'));
    }

    public function test_bad_requests(): void
    {
        $response = $this->hub->handle(new HubRequest('POST', '/passkey/login/verify', [], '{not json', '1.2.3.4'));
        self::assertNotNull($response);
        self::assertSame(422, $response->status);
        self::assertSame(422, $this->call('POST', '/passkey/login/verify', ['ceremony' => 'x'])->status);
        self::assertSame(422, $this->call('POST', '/passkey/handoff/authorize', ['challenge' => self::CHALLENGE, 'port' => '51234', 'state' => self::STATE], $this->idToken())->status);
        self::assertSame(400, $this->call('POST', '/passkey/login/verify', ['ceremony' => 'unknown', 'credential' => []])->status);
        self::assertSame(404, $this->call('GET', '/passkey/nope')->status);
        self::assertNull($this->hub->handle(new HubRequest('GET', '/somewhere-else', [], '', '')));
    }

    public function test_well_known_documents_are_served(): void
    {
        $response = $this->call('GET', '/.well-known/webauthn');
        self::assertSame(200, $response->status);
        self::assertSame(['origins' => [self::WEB]], self::json($response));
    }

    public function test_every_new_passkey_is_announced_to_the_holder(): void
    {
        self::assertSame(201, $this->register(new SoftPasskey)->status);
        self::assertSame(['added:firebase-uid-1:Laptop'], $this->notifier->sent);
    }

    public function test_a_passkey_that_could_not_be_announced_is_removed_again(): void
    {
        $this->notifier->fail = true;
        $device = new SoftPasskey;
        $response = $this->register($device);
        self::assertSame(503, $response->status, $response->body);
        self::assertSame([], $this->fixture->server->passkeys('firebase-uid-1'));
        self::assertSame(401, $this->signIn($device)->status, 'an unannounced passkey never signs in');
    }

    public function test_a_password_session_cannot_add_a_second_passkey(): void
    {
        $first = new SoftPasskey;
        self::assertSame(201, $this->register($first)->status);

        $response = $this->call('POST', '/passkey/register/options', [], $this->idToken());
        self::assertSame(403, $response->status);
        self::assertSame('second_factor_required', self::json($response)['error']['code']);

        // A session that signed in with the existing passkey may add one (confirming with it, FR-4a).
        $viaPasskey = $this->idToken(['firebase' => ['sign_in_provider' => 'custom'], 'login_method' => 'passkey']);
        self::assertSame(201, $this->register(new SoftPasskey, $viaPasskey, $first)->status);
    }

    public function test_with_firebase_mfa_the_second_factor_is_asked_first(): void
    {
        $this->toolkit = [[200, '{"users":[{"localId":"firebase-uid-1","mfaInfo":[{"mfaEnrollmentId":"e1"}]}]}']];
        $response = $this->call('POST', '/passkey/register/options', [], $this->idToken());
        self::assertSame(403, $response->status);
        self::assertSame('second_factor_required', self::json($response)['error']['code']);

        $withTotp = $this->idToken(['firebase' => ['sign_in_provider' => 'password', 'sign_in_second_factor' => 'totp']]);
        self::assertSame(201, $this->register(new SoftPasskey, $withTotp)->status);
    }

    public function test_the_second_factor_rule_is_checked_again_when_finishing(): void
    {
        $token = $this->idToken();
        $options = self::json($this->call('POST', '/passkey/register/options', [], $token));
        // Meanwhile MFA was enrolled.
        $this->toolkit = [[200, '{"users":[{"localId":"firebase-uid-1","mfaInfo":[{"mfaEnrollmentId":"e1"}]}]}']];
        $response = $this->call('POST', '/passkey/register/verify', [
            'ceremony' => $options['ceremony'],
            'credential' => (new SoftPasskey)->register($options['publicKey'], Fixture::ORIGIN),
        ], $token);
        self::assertSame(403, $response->status);
        self::assertSame([], $this->fixture->server->passkeys('firebase-uid-1'));
    }

    public function test_a_session_with_firebase_mfa_may_add_a_passkey_next_to_an_existing_one(): void
    {
        $first = new SoftPasskey;
        self::assertSame(201, $this->register($first)->status);
        $withTotp = $this->idToken(['firebase' => ['sign_in_provider' => 'password', 'sign_in_second_factor' => 'totp']]);
        self::assertSame(201, $this->register(new SoftPasskey, $withTotp, $first)->status);
        self::assertCount(2, $this->notifier->sent);
        self::assertSame(['added', 'firebase-uid-1', 'passkey'], $this->notifier->events[1]);
    }

    public function test_registration_for_a_deleted_or_disabled_firebase_user_is_refused(): void
    {
        $this->toolkit = [[200, '{}']];
        self::assertSame(401, $this->call('POST', '/passkey/register/options', [], $this->idToken())->status, 'deleted');
        $this->toolkit = [[200, '{"users":[{"localId":"firebase-uid-1","disabled":true}]}']];
        self::assertSame(401, $this->call('POST', '/passkey/register/options', [], $this->idToken())->status, 'disabled');
        self::assertSame([], $this->notifier->sent);
    }

    public function test_registration_refuses_without_a_notifier(): void
    {
        $this->hub = $this->makeHub(withNotifier: false);
        $response = $this->call('POST', '/passkey/register/options', [], $this->idToken());
        self::assertSame(500, $response->status);
        self::assertSame([], $this->notifier->sent);
    }

    public function test_account_recovery_revokes_every_passkey_and_tells_the_holder(): void
    {
        $device = new SoftPasskey;
        $this->register($device);
        self::assertSame(1, $this->passkeys->revokeAfterRecovery('firebase-uid-1'));
        self::assertSame('revoked:firebase-uid-1:1', $this->notifier->sent[1]);
        self::assertSame(401, $this->signIn($device)->status);
    }

    public function test_with_the_handoff_switched_off_its_routes_do_not_exist(): void
    {
        $this->hub = $this->makeHub(handoff: false);
        $authorize = $this->call('POST', '/passkey/handoff/authorize', ['challenge' => self::CHALLENGE, 'port' => 51234, 'state' => self::STATE], $this->idToken());
        self::assertSame(404, $authorize->status);
        self::assertSame(404, $this->call('POST', '/passkey/handoff/exchange', ['code' => 'x', 'code_verifier' => self::VERIFIER])->status);
    }
}
