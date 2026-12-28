<?php

declare(strict_types=1);

namespace Jw1980\Passkey\Tests\Firebase;

use Closure;
use Jw1980\Passkey\AuthenticatorNames;
use Jw1980\Passkey\Base64Url;
use Jw1980\Passkey\Firebase\AccountName;
use Jw1980\Passkey\Firebase\AccountNames;
use Jw1980\Passkey\Firebase\AdminClient;
use Jw1980\Passkey\Firebase\CustomTokenIssuer;
use Jw1980\Passkey\Firebase\FactorProofVerifier;
use Jw1980\Passkey\Firebase\FirebaseException;
use Jw1980\Passkey\Firebase\FirebaseIdentity;
use Jw1980\Passkey\Firebase\FirebasePasskeys;
use Jw1980\Passkey\Firebase\Http\AuthHub;
use Jw1980\Passkey\Firebase\Http\HubRejection;
use Jw1980\Passkey\Firebase\Http\HubRequest;
use Jw1980\Passkey\Firebase\Http\HubResponse;
use Jw1980\Passkey\Firebase\HttpResponse;
use Jw1980\Passkey\Firebase\IdTokenVerifier;
use Jw1980\Passkey\Firebase\Jwt;
use Jw1980\Passkey\Firebase\ResolvesAccountName;
use Jw1980\Passkey\Handoff\HandoffServer;
use Jw1980\Passkey\PasskeyServer;
use Jw1980\Passkey\PasskeyUser;
use Jw1980\Passkey\RelyingParty;
use Jw1980\Passkey\Storage\PdoRateLimiter;
use Jw1980\Passkey\StoredPasskey;
use Jw1980\Passkey\Tests\Support\FakeHttp;
use Jw1980\Passkey\Tests\Support\FirebaseKeys;
use Jw1980\Passkey\Tests\Support\Fixture;
use Jw1980\Passkey\Tests\Support\RecordingNotifier;
use Jw1980\Passkey\Tests\Support\SoftPasskey;
use PHPUnit\Framework\Attributes\DataProvider;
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

    /** The account record the fake Identity Toolkit answers when nothing is queued. */
    private string $account = '{"users":[{"localId":"firebase-uid-1"}]}';

    /** Registration needs an admin client and a notifier (NIST SP 800-63B-4), so the hub always has both. */
    private function makeHub(int $limit = 30, bool $withNotifier = true, bool $handoff = true, ?AccountNames $names = null, int $perAccount = 1000, bool $firstAfterSignIn = true, ?FactorProofVerifier $factor = null, bool $automatic = true, bool $automaticWithoutProof = true, ?Closure $onRejected = null): AuthHub
    {
        $this->passkeys = $this->makePasskeys($withNotifier, $names, $firstAfterSignIn, $factor, $automatic, $automaticWithoutProof);
        foreach (PdoRateLimiter::statements('sqlite') as $statement) {
            $this->fixture->pdo->exec($statement);
        }

        return new AuthHub($this->passkeys, '/passkey', [self::WEB, Fixture::ORIGIN], new PdoRateLimiter($this->fixture->pdo, clock: $this->fixture->clock), $limit, [
            '/.well-known/webauthn' => ['origins' => [self::WEB]],
        ], $handoff, $perAccount, $onRejected);
    }

    private FirebasePasskeys $passkeys;

    /**
     * `$firstAfterSignIn` is on here so that the tests of everything else can start from a password
     * sign-in; the closed default and the factor itself are tested with it off (PK-01).
     */
    private function makePasskeys(bool $withNotifier, ?AccountNames $names = null, bool $firstAfterSignIn = true, ?FactorProofVerifier $factor = null, bool $automatic = true, bool $automaticWithoutProof = true): FirebasePasskeys
    {
        // Without queued answers the fake Identity Toolkit knows an active user without MFA.
        $admin = AdminClient::forServiceAccount(FirebaseKeys::serviceAccount(), new FakeHttp(function (string $method, string $url) {
            if (str_contains($url, 'oauth2')) {
                return new HttpResponse(200, [], '{"access_token":"t","expires_in":3600}');
            }
            [$status, $body] = array_shift($this->toolkit) ?? [200, $this->account];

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
            names: $names,
            clock: $this->fixture->clock,
            factorProof: $factor,
            firstPasskeyAfterSignIn: $firstAfterSignIn,
            automaticRegistration: $automatic,
            automaticWithoutProof: $automaticWithoutProof,
            factorLimiter: new PdoRateLimiter($this->fixture->pdo, clock: $this->fixture->clock),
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

    /** A session that signed in with a passkey: a second factor, so it may add more passkeys (SR-15). */
    private function multiFactorToken(): string
    {
        return $this->idToken(['firebase' => ['sign_in_provider' => 'custom'], 'login_method' => 'passkey']);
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
     *
     * @param  array<string, mixed>  $claims  for the bearer token (when none is given) and the proof
     */
    private function register(SoftPasskey $device, ?string $token = null, ?SoftPasskey $confirmWith = null, array $claims = []): HubResponse
    {
        $token ??= $this->idToken($claims);
        $options = self::json($this->call('POST', '/passkey/register/options', [], $token));

        return $this->call('POST', '/passkey/register/verify', [
            'ceremony' => $options['ceremony'],
            'credential' => $device->register($options['publicKey'], Fixture::ORIGIN),
            'name' => 'Laptop',
            'proof' => $this->proof($options, $confirmWith, $claims),
        ], $token);
    }

    /**
     * The proof that `$options` (an answer of `register/options`) asks for.
     *
     * @param  array<string, mixed>  $options
     * @param  array<string, mixed>  $claims  for the fresh ID token
     * @return array<string, mixed>
     */
    private function proof(array $options, ?SoftPasskey $confirmWith = null, array $claims = []): array
    {
        return match ($options['proof']['method'] ?? null) {
            'passkey' => ['ceremony' => $options['proof']['ceremony'], 'credential' => $confirmWith?->assert($options['proof']['publicKey'], Fixture::ORIGIN)],
            default => ['idToken' => $this->idToken(['auth_time' => $this->now()] + $claims)],
        };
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
        self::assertSame(['login_method' => 'passkey', 'login_mfa' => true, 'login_auth_time' => $this->now()], $token['payload']['claims'], 'the assertion time travels in the token (L24)');
        self::assertTrue(Jwt::verifyRs256($token['input'], $token['signature'], FirebaseKeys::pair('service-account')['public']));
    }

    /** L7 (X1, Q14): the prompt shows the e-mail address, an empty display name and a handle without personal data. */
    public function test_the_prompt_holds_the_email_an_empty_display_name_and_a_pseudonymous_user_id(): void
    {
        $options = self::json($this->call('POST', '/passkey/register/options', [], $this->idToken()));
        $user = $options['publicKey']['user'];
        self::assertSame('ann@example.com', $user['name']);
        self::assertSame('', $user['displayName'], 'no fallback on the e-mail address or the uid');
        $handle = (string) Base64Url::decode($user['id']);
        self::assertMatchesRegularExpression('/^[0-9a-f]{64}$/', $handle);
        self::assertStringNotContainsString('firebase-uid-1', $handle.$user['id']);
        self::assertStringNotContainsString('ann@example.com', $handle.$user['id']);
        self::assertSame($this->fixture->server->userHandle('firebase-uid-1'), $handle, 'the HMAC of the handle secret and the uid');
        self::assertNotSame($this->fixture->server->userHandle('firebase-uid-2'), $handle);
    }

    /** L19: a purpose gives its own user.id, its own exclusion list and its own list of passkeys. */
    public function test_a_purpose_gives_its_own_user_id_and_keeps_the_passkeys_of_other_purposes_apart(): void
    {
        // A multi-factor session: more than one passkey is registered below (SR-15).
        $token = $this->multiFactorToken();
        $default = self::json($this->call('POST', '/passkey/register/options', [], $token))['publicKey']['user']['id'];
        $hubOptions = self::json($this->call('POST', '/passkey/register/options', ['purpose' => 'hub'], $token));
        $lockOptions = self::json($this->call('POST', '/passkey/register/options', ['purpose' => 'app-lock'], $token));
        $ids = [$default, $hubOptions['publicKey']['user']['id'], $lockOptions['publicKey']['user']['id']];
        self::assertCount(3, array_unique($ids), 'default, hub and app-lock never share a user.id');
        self::assertSame($this->fixture->server->userHandle('firebase-uid-1', 'hub'), Base64Url::decode($ids[1]));

        $hub = new SoftPasskey;
        // Adding a first passkey needs the proof of a fresh Firebase sign-in, whatever its purpose.
        $registered = $this->call('POST', '/passkey/register/verify', ['ceremony' => $hubOptions['ceremony'], 'credential' => $hub->register($hubOptions['publicKey'], Fixture::ORIGIN), 'proof' => $this->proof($hubOptions)], $token);
        self::assertSame(201, $registered->status, $registered->body);

        // Another purpose is not excluded by the hub passkey (the authenticator would refuse otherwise).
        $againOptions = self::json($this->call('POST', '/passkey/register/options', ['purpose' => 'app-lock'], $token));
        $again = $againOptions['publicKey'];
        self::assertSame([], $again['excludeCredentials']);
        // A passkey of any purpose is the account's existing factor: it confirms the next one.
        self::assertSame('passkey', $againOptions['proof']['method']);
        self::assertSame([Base64Url::encode($hub->credentialId)], array_column($againOptions['proof']['publicKey']['allowCredentials'], 'id'));
        $sameAgain = self::json($this->call('POST', '/passkey/register/options', ['purpose' => 'hub'], $token))['publicKey'];
        self::assertCount(1, $sameAgain['excludeCredentials'], 'the same purpose excludes its own passkey');

        $listed = static fn (HubResponse $r): int => count(self::json($r)['passkeys']);
        self::assertSame(1, $listed($this->call('GET', '/passkey/passkeys?purpose=hub', null, $token)));
        self::assertSame(0, $listed($this->call('GET', '/passkey/passkeys?purpose=app-lock', null, $token)));
        self::assertSame(1, $listed($this->call('GET', '/passkey/passkeys', null, $token)), 'without a purpose every passkey of the account');
    }

    /** Signal API input of the passkey list, with the purposes of L19 and the account names of L7. */
    public function test_the_passkey_list_signals_the_handle_of_the_purpose_and_only_names_the_server_decides(): void
    {
        $token = $this->multiFactorToken();
        $hubOptions = self::json($this->call('POST', '/passkey/register/options', ['purpose' => 'hub'], $token));
        $hub = new SoftPasskey;
        self::assertSame(201, $this->call('POST', '/passkey/register/verify', ['ceremony' => $hubOptions['ceremony'], 'credential' => $hub->register($hubOptions['publicKey'], Fixture::ORIGIN), 'proof' => $this->proof($hubOptions)], $token)->status);
        $plain = new SoftPasskey;
        self::assertSame(201, $this->register($plain, $token, $hub)->status);
        $all = [Base64Url::encode($hub->credentialId), Base64Url::encode($plain->credentialId)];

        $signal = self::json($this->call('GET', '/passkey/passkeys', null, $token))['signal'];
        self::assertSame(Base64Url::encode($this->fixture->server->userHandle('firebase-uid-1')), $signal['userId']);
        self::assertEqualsCanonicalizing($all, $signal['allAcceptedCredentialIds'], 'every passkey of the account, so none is ever hidden');
        self::assertSame(['ann@example.com', ''], [$signal['name'], $signal['displayName']], 'the prompt texts: the e-mail address and an empty display name (L7)');

        $hubSignal = self::json($this->call('GET', '/passkey/passkeys?purpose=hub', null, $token))['signal'];
        self::assertSame(Base64Url::encode($this->fixture->server->userHandle('firebase-uid-1', 'hub')), $hubSignal['userId']);
        self::assertSame(Base64Url::encode($hub->userHandle ?? ''), $hubSignal['userId'], 'the handle the authenticator keeps for that purpose');
        self::assertEqualsCanonicalizing($all, $hubSignal['allAcceptedCredentialIds']);

        // The client chose the name: the server does not know it, so it signals no details.
        $this->hub = $this->makeHub(names: new AccountNames(fromRequest: true));
        self::assertArrayNotHasKey('name', self::json($this->call('GET', '/passkey/passkeys', null, $token))['signal']);
        // The e-mail address is excluded and nothing else is known: no details either.
        $this->hub = $this->makeHub(names: new AccountNames(useEmail: false));
        self::assertArrayNotHasKey('name', self::json($this->call('GET', '/passkey/passkeys', null, $token))['signal']);
        $this->hub = $this->makeHub(names: new AccountNames(useEmail: false, default: 'Example account'));
        self::assertSame('Example account', self::json($this->call('GET', '/passkey/passkeys', null, $token))['signal']['name']);
    }

    public function test_a_purpose_is_checked(): void
    {
        $token = $this->idToken();
        foreach (['Hub', 'a b', '1hub', str_repeat('a', 33), ''] as $bad) {
            $response = $this->call('POST', '/passkey/register/options', ['purpose' => $bad], $token);
            self::assertSame(422, $response->status, "purpose '{$bad}'");
        }
        self::assertSame(422, $this->call('POST', '/passkey/register/options', ['purpose' => ['hub']], $token)->status);
        self::assertSame(422, $this->call('GET', '/passkey/passkeys?purpose=Hub', null, $token)->status);
        self::assertSame(422, $this->call('POST', '/passkey/login/options', ['purpose' => 'hub'])->status, 'a purpose needs a signed-in account');
    }

    /** L18: re-confirmation with a bearer token lists the member's own passkeys and refuses another member's. */
    public function test_a_bearer_token_makes_the_sign_in_a_reconfirmation_of_that_member(): void
    {
        $ann = new SoftPasskey;
        $bob = new SoftPasskey;
        self::assertSame(201, $this->register($ann)->status);
        self::assertSame(201, $this->register($bob, claims: ['user_id' => 'firebase-uid-2', 'sub' => 'firebase-uid-2', 'email' => 'bob@example.com'])->status);

        $options = self::json($this->call('POST', '/passkey/login/options', [], $this->idToken()));
        self::assertCount(1, $options['publicKey']['allowCredentials'], 'never empty: the member\'s own passkey');
        self::assertSame(Base64Url::encode($ann->credentialId), $options['publicKey']['allowCredentials'][0]['id']);

        // Bob's passkey on Ann's ceremony: refused.
        $refused = $this->call('POST', '/passkey/login/verify', ['ceremony' => $options['ceremony'], 'credential' => $bob->assert($options['publicKey'], Fixture::ORIGIN)]);
        self::assertSame(401, $refused->status, $refused->body);
        self::assertSame('invalid_passkey', self::json($refused)['error']['code']);

        $again = self::json($this->call('POST', '/passkey/login/options', [], $this->idToken()));
        $ok = $this->call('POST', '/passkey/login/verify', ['ceremony' => $again['ceremony'], 'credential' => $ann->assert($again['publicKey'], Fixture::ORIGIN)]);
        self::assertSame(200, $ok->status, $ok->body);
        self::assertSame('firebase-uid-1', Jwt::decode(self::json($ok)['firebase']['customToken'])['payload']['uid']);
    }

    public function test_a_reconfirmation_with_a_bad_token_or_without_passkeys_is_refused_and_never_falls_back(): void
    {
        $bad = $this->call('POST', '/passkey/login/options', [], 'not-a-token');
        self::assertSame(401, $bad->status, 'a wrong bearer token is not ignored');
        $none = $this->call('POST', '/passkey/login/options', [], $this->idToken());
        self::assertSame(401, $none->status, 'a member without a passkey gets no empty allowCredentials');
        self::assertSame('invalid_passkey', self::json($none)['error']['code']);
        // Without a header it is still the discoverable sign-in.
        self::assertSame([], self::json($this->call('POST', '/passkey/login/options'))['publicKey']['allowCredentials']);
    }

    public function test_a_reconfirmation_with_a_purpose_lists_only_the_passkeys_of_that_purpose(): void
    {
        $token = $this->multiFactorToken();
        $hub = new SoftPasskey;
        $options = self::json($this->call('POST', '/passkey/register/options', ['purpose' => 'hub'], $token));
        self::assertSame(201, $this->call('POST', '/passkey/register/verify', ['ceremony' => $options['ceremony'], 'credential' => $hub->register($options['publicKey'], Fixture::ORIGIN), 'proof' => $this->proof($options)], $token)->status);
        $other = new SoftPasskey;
        // The hub passkey confirms the passkey of the other purpose.
        self::assertSame(201, $this->register($other, $token, $hub)->status);

        $hubOnly = self::json($this->call('POST', '/passkey/login/options', ['purpose' => 'hub'], $token));
        self::assertCount(1, $hubOnly['publicKey']['allowCredentials']);
        $refused = $this->call('POST', '/passkey/login/verify', ['ceremony' => $hubOnly['ceremony'], 'credential' => $other->assert($hubOnly['publicKey'], Fixture::ORIGIN)]);
        self::assertSame(401, $refused->status, 'a passkey of another purpose does not answer');
        self::assertSame(401, $this->call('POST', '/passkey/login/options', ['purpose' => 'app-lock'], $token)->status, 'no passkey of that purpose');
    }

    /** L20: a passkey registered without a name. */
    public function test_a_passkey_without_a_name_is_named_after_its_provider_or_the_date(): void
    {
        $names = new class implements AuthenticatorNames
        {
            public ?string $answer = null;

            public function nameFor(string $aaguid): ?string
            {
                return $this->answer;
            }
        };
        $fixture = new Fixture;
        $server = new PasskeyServer(
            new RelyingParty('app.example', 'Example App', [Fixture::ORIGIN]),
            $fixture->credentials, $fixture->challenges, Fixture::SECRET, clock: $fixture->clock, authenticators: $names,
        );
        $cases = [[null, 'Passkey 2026-11-20'], ['Example Keychain', 'Example Keychain'], ["Bad\x00 Name ".str_repeat('x', 200), 'Passkey 2026-11-20']];
        foreach ($cases as $i => [$answer, $expected]) {
            $user = new PasskeyUser("u-{$i}", 'ann@example.com', '');
            $names->answer = $answer;
            $ceremony = $server->beginRegistration($user);
            $stored = $server->finishRegistration($ceremony->id, (new SoftPasskey)->register($ceremony->publicKey, Fixture::ORIGIN), $user);
            self::assertSame($expected, $stored->name);
        }
    }

    /** The hub finishes a registration with the uid in the place of the account's names. */
    public function test_the_stored_passkey_holds_the_uid_only_as_its_owner(): void
    {
        $device = new SoftPasskey;
        $token = $this->idToken();
        $options = self::json($this->call('POST', '/passkey/register/options', [], $token));
        $registered = $this->call('POST', '/passkey/register/verify', [
            'ceremony' => $options['ceremony'],
            'credential' => $device->register($options['publicKey'], Fixture::ORIGIN),
            'proof' => $this->proof($options),
        ], $token);
        self::assertSame(201, $registered->status, $registered->body);
        self::assertMatchesRegularExpression('/^Passkey \d{4}-\d{2}-\d{2}$/', self::json($registered)['passkey']['name'], 'a passkey without a name is called Passkey and the date (L20)');

        $rows = $this->fixture->pdo->query('SELECT * FROM passkeys')->fetchAll(\PDO::FETCH_ASSOC);
        self::assertCount(1, $rows);
        self::assertSame('firebase-uid-1', $rows[0]['user_id']);
        self::assertSame('Passkey 2026-11-20', $rows[0]['name']);
        unset($rows[0]['user_id']);
        $rest = json_encode($rows, JSON_INVALID_UTF8_SUBSTITUTE);
        self::assertIsString($rest);
        self::assertStringNotContainsString('firebase-uid-1', $rest, 'no other column holds the uid');
        self::assertStringNotContainsString('firebase-uid-1', $registered->body);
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

    /** Starts an automatic passkey (conditional create) with `$token`; returns the options. */
    private function automaticOptions(string $token): HubResponse
    {
        return $this->call('POST', '/passkey/register/options', ['automatic' => true], $token);
    }

    public function test_an_automatic_passkey_right_after_a_password_sign_in_needs_no_presence_or_verification(): void
    {
        $token = $this->idToken(['auth_time' => $this->now() - 10]);
        $options = self::json($this->automaticOptions($token));
        self::assertSame(['method' => 'none'], $options['proof']);
        self::assertSame('preferred', $options['publicKey']['authenticatorSelection']['userVerification']);

        // Chrome returns such a passkey with neither user presence nor user verification set.
        $response = $this->call('POST', '/passkey/register/verify', [
            'ceremony' => $options['ceremony'],
            'credential' => (new SoftPasskey)->register($options['publicKey'], Fixture::ORIGIN, SoftPasskey::BE | SoftPasskey::BS),
        ], $token);
        self::assertSame(201, $response->status, $response->body);
        self::assertSame([['added', 'firebase-uid-1', 'password-automatic']], $this->notifier->events, 'the holder is told');
        self::assertCount(1, $this->fixture->server->passkeys('firebase-uid-1'));

        // A second automatic passkey is never offered: a password session no longer suffices once the
        // account has a passkey.
        self::assertSame(403, $this->automaticOptions($token)->status);
        self::assertCount(1, $this->fixture->server->passkeys('firebase-uid-1'));
    }

    public function test_two_parallel_automatic_ceremonies_with_a_second_factor_leave_one_passkey(): void
    {
        $token = $this->idToken(['auth_time' => $this->now() - 10, 'firebase' => ['sign_in_provider' => 'password', 'sign_in_second_factor' => 'totp']]);
        $first = self::json($this->automaticOptions($token));
        $second = self::json($this->automaticOptions($token));
        $finish = fn (array $options): HubResponse => $this->call('POST', '/passkey/register/verify', [
            'ceremony' => $options['ceremony'],
            'credential' => (new SoftPasskey)->register($options['publicKey'], Fixture::ORIGIN, SoftPasskey::BE | SoftPasskey::BS),
        ], $token);

        self::assertSame(201, $finish($first)->status);
        self::assertNotSame(201, $finish($second)->status, 'the account already has a passkey');
        self::assertCount(1, $this->fixture->server->passkeys('firebase-uid-1'));
    }

    /** @return iterable<string, array{string}> */
    public static function otherCreationTimes(): iterable
    {
        yield 'the other is older' => ['-1 minute'];
        yield 'the other is newer' => ['+1 minute'];
        yield 'the same second' => ['+0 seconds'];
    }

    #[DataProvider('otherCreationTimes')]
    public function test_an_automatic_passkey_removes_its_own_when_another_was_stored_meanwhile(string $shift): void
    {
        $token = $this->idToken(['auth_time' => $this->now() - 10]);
        $options = self::json($this->automaticOptions($token));
        $other = random_bytes(32);
        $this->notifier->whileTold = function (StoredPasskey $new) use ($other, $shift): void {
            $this->fixture->credentials->add(new StoredPasskey(
                $other, $new->userId, $new->userHandle, $new->publicKey, 0, [], $new->aaguid, false, false,
                'none', 'Other', $new->createdAt->modify($shift), null, $new->algorithm,
            ));
        };

        $response = $this->call('POST', '/passkey/register/verify', [
            'ceremony' => $options['ceremony'],
            'credential' => (new SoftPasskey)->register($options['publicKey'], Fixture::ORIGIN, 0),
        ], $token);

        self::assertSame(403, $response->status, $response->body);
        self::assertSame('second_factor_required', self::json($response)['error']['code']);
        $left = $this->fixture->server->passkeys('firebase-uid-1');
        self::assertSame(['Other'], array_map(static fn (StoredPasskey $p): string => $p->name, $left));
    }

    public function test_an_automatic_passkey_is_only_for_a_recent_password_sign_in(): void
    {
        $refusals = [
            'a password sign-in of more than five minutes ago' => $this->idToken(['auth_time' => $this->now() - 301]),
            'a passkey sign-in' => $this->multiFactorToken(),
            'a Google sign-in' => $this->idToken(['auth_time' => $this->now(), 'firebase' => ['sign_in_provider' => 'google.com']]),
            'a handoff of a password sign-in elsewhere' => $this->idToken([
                'auth_time' => $this->now(), 'firebase' => ['sign_in_provider' => 'custom'],
                'login_method' => 'handoff', 'login_via' => 'password', 'login_mfa' => false, 'login_auth_time' => $this->now(),
            ]),
        ];
        foreach ($refusals as $case => $token) {
            $response = $this->automaticOptions($token);
            self::assertSame(403, $response->status, $case);
            self::assertSame('reauthentication_required', self::json($response)['error']['code'], $case);
        }
        self::assertSame([], $this->fixture->server->passkeys('firebase-uid-1'));
    }

    public function test_an_automatic_ceremony_expires_with_its_window_and_is_tied_to_its_sign_in(): void
    {
        $token = $this->idToken(['auth_time' => $this->now() - 290]);
        $options = self::json($this->automaticOptions($token));
        $credential = (new SoftPasskey)->register($options['publicKey'], Fixture::ORIGIN, 0);
        // Another password sign-in of the same user does not count for this ceremony.
        $other = $this->idToken(['auth_time' => $this->now() - 5]);
        $response = $this->call('POST', '/passkey/register/verify', ['ceremony' => $options['ceremony'], 'credential' => $credential], $other);
        self::assertSame(403, $response->status, 'another sign-in');

        $options = self::json($this->automaticOptions($token));
        $credential = (new SoftPasskey)->register($options['publicKey'], Fixture::ORIGIN, 0);
        $this->fixture->clock->sleep(20);
        $response = $this->call('POST', '/passkey/register/verify', ['ceremony' => $options['ceremony'], 'credential' => $credential], $token);
        self::assertSame(403, $response->status, 'the five minutes are over');
        self::assertSame([], $this->fixture->server->passkeys('firebase-uid-1'));
        self::assertSame([], $this->notifier->events);
    }

    private function startAutomatic(string $token): HubResponse
    {
        return $this->call('POST', '/passkey/register/options', ['automatic' => true], $token);
    }

    /** PK-02: off by default, and switched on still not on the strength of a password alone. */
    public function test_automatic_passkeys_are_off_by_default_and_need_a_factor_when_switched_on(): void
    {
        $this->hub = $this->makeHub(automatic: false, automaticWithoutProof: false);
        $this->assertRefused403('automatic_registration_refused', $this->startAutomatic($this->idToken()));

        $this->hub = $this->makeHub(automaticWithoutProof: false);
        $this->assertRefused403('automatic_registration_refused', $this->startAutomatic($this->idToken()));

        // Firebase multi-factor beside the password is such a factor.
        $mfa = $this->idToken(['firebase' => ['sign_in_provider' => 'password', 'sign_in_second_factor' => 'totp']]);
        $options = self::json($this->startAutomatic($mfa));
        $response = $this->call('POST', '/passkey/register/verify', [
            'ceremony' => $options['ceremony'],
            'credential' => (new SoftPasskey)->register($options['publicKey'], Fixture::ORIGIN, 0),
        ], $mfa);
        self::assertSame(201, $response->status, $response->body);
    }

    public function test_an_automatic_passkey_is_refused_at_the_finish_without_an_accepted_factor(): void
    {
        $factor = new class implements FactorProofVerifier
        {
            public bool $accept = false;

            public int $asked = 0;

            public function verify(FirebaseIdentity $identity, string $action, ?string $credentialId, array $proof): bool
            {
                $this->asked++;

                return $this->accept;
            }
        };
        $this->hub = $this->makeHub(automaticWithoutProof: false, factor: $factor);
        $token = $this->idToken();
        $finish = function () use ($token): HubResponse {
            $options = self::json($this->startAutomatic($token));

            return $this->call('POST', '/passkey/register/verify', [
                'ceremony' => $options['ceremony'],
                'credential' => (new SoftPasskey)->register($options['publicKey'], Fixture::ORIGIN, 0),
                'proof' => ['code' => '123456'],
            ], $token);
        };
        $this->assertRefused403('automatic_registration_refused', $finish());
        self::assertSame([], $this->fixture->server->passkeys('firebase-uid-1'));
        self::assertSame([], $this->notifier->events);
        self::assertSame(1, $factor->asked, 'the verifier is not asked at the start');

        $factor->accept = true;
        self::assertSame(201, $finish()->status);
    }

    public function test_an_ordinary_registration_still_requires_presence_and_verification(): void
    {
        $token = $this->idToken();
        $options = self::json($this->call('POST', '/passkey/register/options', [], $token));
        self::assertSame('required', $options['publicKey']['authenticatorSelection']['userVerification']);
        foreach (['no presence' => SoftPasskey::UV, 'no verification' => SoftPasskey::UP] as $case => $flags) {
            $options = self::json($this->call('POST', '/passkey/register/options', [], $token));
            $response = $this->call('POST', '/passkey/register/verify', [
                'ceremony' => $options['ceremony'],
                'credential' => (new SoftPasskey)->register($options['publicKey'], Fixture::ORIGIN, $flags),
                'proof' => $this->proof($options),
            ], $token);
            self::assertSame(400, $response->status, $case);
            self::assertSame('invalid_registration', self::json($response)['error']['code'], $case);
        }
        self::assertSame([], $this->fixture->server->passkeys('firebase-uid-1'));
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
        self::assertSame(204, $this->call('DELETE', "/passkey/passkeys/{$id}", null, $this->multiFactorToken())->status);
        self::assertSame(['removed', 'firebase-uid-1', $id], $this->notifier->events[1]);

        $second = new SoftPasskey;
        $id = self::json($this->register($second))['passkey']['id'];
        $this->notifier->fail = true;
        self::assertSame(204, $this->call('DELETE', "/passkey/passkeys/{$id}", null, $this->multiFactorToken())->status);
        self::assertSame([], $this->fixture->server->passkeys('firebase-uid-1'));
    }

    private function assertRefused403(string $code, HubResponse $response): void
    {
        self::assertSame(403, $response->status, $response->body);
        self::assertSame($code, self::json($response)['error']['code']);
    }

    /** PK-01: the password alone cannot take the passkey away and put another one in its place. */
    public function test_a_password_session_can_neither_remove_a_passkey_nor_fill_an_empty_account(): void
    {
        $this->hub = $this->makeHub(firstAfterSignIn: false);
        $totp = ['firebase' => ['sign_in_provider' => 'password', 'sign_in_second_factor' => 'totp']];
        $first = new SoftPasskey;
        $id = self::json($this->register($first, claims: $totp))['passkey']['id'];

        $this->assertRefused403('second_factor_required', $this->call('DELETE', "/passkey/passkeys/{$id}", null, $this->idToken()));
        // A proof nothing verifies changes nothing.
        $this->assertRefused403('second_factor_required', $this->call('DELETE', "/passkey/passkeys/{$id}", ['proof' => ['code' => '123456']], $this->idToken()));
        self::assertCount(1, $this->fixture->server->passkeys('firebase-uid-1'));

        // A re-confirmation with the passkey (a custom token) or Firebase MFA does count.
        self::assertSame(204, $this->call('DELETE', "/passkey/passkeys/{$id}", null, $this->multiFactorToken())->status);
        // The list is empty now: a password session still cannot add one, not even start.
        $this->assertRefused403('second_factor_required', $this->call('POST', '/passkey/register/options', [], $this->idToken()));
        self::assertSame([], $this->fixture->server->passkeys('firebase-uid-1'));
    }

    public function test_a_stale_second_factor_does_not_remove_a_passkey(): void
    {
        $id = self::json($this->register(new SoftPasskey))['passkey']['id'];
        $stale = $this->idToken(['auth_time' => $this->now() - 601, 'firebase' => ['sign_in_provider' => 'password', 'sign_in_second_factor' => 'totp']]);
        $this->assertRefused403('reauthentication_required', $this->call('DELETE', "/passkey/passkeys/{$id}", null, $stale));
        self::assertCount(1, $this->fixture->server->passkeys('firebase-uid-1'));
    }

    public function test_the_applications_own_factor_is_accepted_for_the_action_and_passkey_it_was_given_for(): void
    {
        $factor = new class implements FactorProofVerifier
        {
            /** @var list<array{string, string, ?string}> */
            public array $calls = [];

            public function verify(FirebaseIdentity $identity, string $action, ?string $credentialId, array $proof): bool
            {
                $this->calls[] = [$identity->uid, $action, $credentialId];

                return ($proof['code'] ?? null) === 'for-'.$action;
            }
        };
        $this->hub = $this->makeHub(firstAfterSignIn: false, factor: $factor);
        $device = new SoftPasskey;
        $options = self::json($this->call('POST', '/passkey/register/options', [], $this->idToken()));
        $finish = fn (array $options, string $code): HubResponse => $this->call('POST', '/passkey/register/verify', [
            'ceremony' => $options['ceremony'],
            'credential' => $device->register($options['publicKey'], Fixture::ORIGIN),
            'proof' => $this->proof($options) + ['code' => $code],
        ], $this->idToken());
        // The proof for removing does not add.
        $this->assertRefused403('second_factor_required', $finish($options, 'for-delete'));
        self::assertSame([], $this->fixture->server->passkeys('firebase-uid-1'));
        self::assertSame([], $this->notifier->events, 'nothing is announced for a refused passkey');

        $options = self::json($this->call('POST', '/passkey/register/options', [], $this->idToken()));
        $registered = $finish($options, 'for-register');
        self::assertSame(201, $registered->status, $registered->body);
        $id = self::json($registered)['passkey']['id'];

        // A wrong ID never reaches the verifier: a single-use proof is not spent on it.
        self::assertSame(404, $this->call('DELETE', '/passkey/passkeys/AAAA', ['proof' => ['code' => 'for-delete']], $this->idToken())->status);
        self::assertCount(2, $factor->calls);
        $this->assertRefused403('second_factor_required', $this->call('DELETE', "/passkey/passkeys/{$id}", ['proof' => ['code' => 'for-register']], $this->idToken()));
        self::assertSame(204, $this->call('DELETE', "/passkey/passkeys/{$id}", ['proof' => ['code' => 'for-delete']], $this->idToken())->status);
        self::assertSame(['firebase-uid-1', 'delete', $id], $factor->calls[3]);
        self::assertSame([], $this->fixture->server->passkeys('firebase-uid-1'));
    }

    public function test_a_verifier_that_cannot_decide_changes_nothing(): void
    {
        $factor = new class implements FactorProofVerifier
        {
            public function verify(FirebaseIdentity $identity, string $action, ?string $credentialId, array $proof): bool
            {
                throw new \RuntimeException('authenticator service down');
            }
        };
        $id = self::json($this->register(new SoftPasskey))['passkey']['id'];
        $this->hub = $this->makeHub(factor: $factor);
        $response = $this->call('DELETE', "/passkey/passkeys/{$id}", ['proof' => ['code' => '123456']], $this->idToken());
        self::assertSame(503, $response->status, $response->body);
        self::assertCount(1, $this->fixture->server->passkeys('firebase-uid-1'));
    }

    /** PK-03: every refusal reaches the application, without a token or an e-mail address. */
    public function test_every_refused_request_is_reported_without_token_or_email(): void
    {
        /** @var list<HubRejection> $seen */
        $seen = [];
        $this->hub = $this->makeHub(limit: 3, onRejected: function (HubRejection $rejection) use (&$seen): void {
            $seen[] = $rejection;
        });
        $token = $this->idToken(['auth_time' => $this->now() - 7200]);
        $this->call('POST', '/passkey/register/options', [], $token);
        $this->call('POST', '/passkey/register/options', [], 'not.a.token');
        $this->call('POST', '/passkey/login/verify', ['ceremony' => 'nope', 'credential' => ['id' => 'x']]);
        $this->call('GET', '/passkey/passkeys', null, $token, ['Origin' => 'https://evil.example']);
        $this->call('PATCH', '/passkey/passkeys/AAAA', ['name' => 'x'], $token);
        for ($i = 0; $i < 4; $i++) {
            $this->call('POST', '/passkey/login/options', []);
        }

        self::assertSame(
            ['reauthentication_required', 'unauthenticated', 'ceremony_expired', 'origin_not_allowed', 'not_found', 'too_many_requests'],
            array_map(static fn (HubRejection $r): string => $r->errorCode, $seen),
        );
        self::assertSame(['register/options', 'register/options', 'login/verify', 'passkeys', 'passkeys/{id}', 'login/options'], array_map(static fn (HubRejection $r): string => $r->route, $seen));
        self::assertSame(['firebase-uid-1', null], [$seen[0]->uid, $seen[1]->uid]);
        self::assertSame(429, $seen[5]->status);
        $all = json_encode($seen, JSON_THROW_ON_ERROR);
        self::assertStringNotContainsString($token, $all);
        self::assertStringNotContainsString('ann@example.com', $all);
    }

    public function test_a_reason_is_redacted(): void
    {
        $reason = HubRejection::reason(new \RuntimeException('user ann@example.com sent eyJhbGciOiJSUzI1NiIsImtpZCI6ImsxIn0.abc'));
        self::assertSame('user [email] sent [redacted]', $reason);
    }

    public function test_a_failing_rejection_callback_does_not_change_the_answer(): void
    {
        $this->hub = $this->makeHub(onRejected: static function (): void {
            throw new \RuntimeException('log store down');
        });
        $log = (string) tempnam(sys_get_temp_dir(), 'hublog');
        $previous = ini_set('error_log', $log);
        try {
            $response = $this->call('POST', '/passkey/register/options', [], 'not.a.token');
        } finally {
            ini_set('error_log', (string) $previous);
        }
        self::assertSame(401, $response->status);
        self::assertStringContainsString('rejection callback failed', (string) file_get_contents($log));
        unlink($log);
    }

    public function test_the_hub_refuses_to_be_built_for_a_tenant(): void
    {
        $this->expectException(FirebaseException::class);
        $this->expectExceptionMessage('does not support Identity Platform tenants');
        new FirebasePasskeys(
            $this->fixture->server,
            new HandoffServer($this->fixture->challenges),
            new CustomTokenIssuer(FirebaseKeys::serviceAccount(), 300, $this->fixture->clock),
            IdTokenVerifier::forProject(FirebaseKeys::PROJECT, new FirebaseKeys, $this->fixture->clock, 'shop-a'),
        );
    }

    public function test_the_passkey_prompt_shows_the_email_and_never_the_uid(): void
    {
        $options = self::json($this->call('POST', '/passkey/register/options', [], $this->idToken()));
        self::assertSame('ann@example.com', $options['publicKey']['user']['name']);
        self::assertStringNotContainsString('firebase-uid-1', (string) json_encode($options));
    }

    /** @return array{name: string, displayName: string} */
    private function promptUser(?array $body, array $tokenClaims = []): array
    {
        $response = $this->call('POST', '/passkey/register/options', $body, $this->idToken($tokenClaims));
        self::assertSame(200, $response->status, $response->body);
        $user = self::json($response)['publicKey']['user'];

        return ['name' => $user['name'], 'displayName' => $user['displayName']];
    }

    private function refusal(?array $body, array $tokenClaims = []): string
    {
        $response = $this->call('POST', '/passkey/register/options', $body, $this->idToken($tokenClaims));
        self::assertContains($response->status, [403, 422], $response->body);

        return $response->status.' '.self::json($response)['error']['code'];
    }

    public function test_by_default_a_name_in_the_request_is_refused_and_the_prompt_keeps_the_email(): void
    {
        self::assertSame('422 invalid_request', $this->refusal(['user' => ['name' => 'Ann']]));
        self::assertSame(['name' => 'ann@example.com', 'displayName' => ''], $this->promptUser([], ['name' => 'Ann Example']));
        self::assertSame(['name' => 'ann@example.com', 'displayName' => ''], $this->promptUser(null));
    }

    public function test_the_application_names_the_passkey_in_the_request_within_bounds(): void
    {
        $this->hub = $this->makeHub(names: new AccountNames(fromRequest: true));
        self::assertSame(['name' => 'Ann de Vries', 'displayName' => ''], $this->promptUser(['user' => ['name' => 'Ann de Vries']]));
        self::assertSame(['name' => 'klant-1042', 'displayName' => "Zoë O'Brien (werk)"], $this->promptUser(['user' => ['name' => 'klant-1042', 'displayName' => "Zoë O'Brien (werk)"]]));
        self::assertSame(['name' => str_repeat('é', 64), 'displayName' => ''], $this->promptUser(['user' => ['name' => str_repeat('é', 64)]]));
        // Without a name in the request the other sources apply.
        self::assertSame('ann@example.com', $this->promptUser([])['name']);

        foreach ([
            'too long' => ['name' => str_repeat('a', 65)],
            'empty' => ['name' => ''],
            'only spaces' => ['name' => '   '],
            'leading space' => ['name' => ' Ann'],
            'markup' => ['name' => '<b>Ann</b>'],
            'control character' => ['name' => "Ann\u{0007}"],
            'line break' => ['name' => "Ann\n"],
            'direction override' => ['name' => "Ann\u{202E}nnA"],
            'emoji' => ['name' => 'Ann 🔑'],
            'not text' => ['name' => 12],
            'display name not text' => ['name' => 'Ann', 'displayName' => ['x']],
            'display name too long' => ['name' => 'Ann', 'displayName' => str_repeat('b', 65)],
            'display name without name' => ['displayName' => 'Ann'],
        ] as $case => $user) {
            self::assertSame('422 invalid_request', $this->refusal(['user' => $user]), $case);
        }
        self::assertSame('422 invalid_request', $this->refusal(['user' => 'Ann']), 'user must be an object');
    }

    public function test_the_stored_ceremony_keeps_the_requested_name_until_verification(): void
    {
        $this->hub = $this->makeHub(names: new AccountNames(fromRequest: true));
        $device = new SoftPasskey;
        $token = $this->idToken();
        $options = self::json($this->call('POST', '/passkey/register/options', ['user' => ['name' => 'Ann']], $token));
        $done = $this->call('POST', '/passkey/register/verify', [
            'ceremony' => $options['ceremony'], 'credential' => $device->register($options['publicKey'], Fixture::ORIGIN),
            'proof' => $this->proof($options),
        ], $token);
        self::assertSame(201, $done->status, $done->body);
        self::assertSame(200, $this->signIn($device)->status);
    }

    public function test_with_the_email_excluded_no_source_puts_an_email_address_in_the_prompt(): void
    {
        // Nothing else known: refused, never the e-mail address and never the uid.
        $this->hub = $this->makeHub(names: new AccountNames(useEmail: false));
        self::assertSame('422 account_name_required', $this->refusal([]));
        // The token's name, unless it is an address itself.
        self::assertSame(['name' => 'Ann Example', 'displayName' => ''], $this->promptUser([], ['name' => 'Ann Example']));
        self::assertSame('422 account_name_required', $this->refusal([], ['name' => 'ann@example.com']));

        // A fixed text as the last source.
        $this->hub = $this->makeHub(names: new AccountNames(useEmail: false, default: 'Example account'));
        self::assertSame(['name' => 'Example account', 'displayName' => ''], $this->promptUser([]));
        self::assertSame('Example account', $this->promptUser([], ['name' => 'ann@example.com'])['name']);

        // A client may not bring the address back in.
        $this->hub = $this->makeHub(names: new AccountNames(useEmail: false, fromRequest: true));
        self::assertSame('422 invalid_request', $this->refusal(['user' => ['name' => 'ann@example.com']]));
        self::assertSame('422 invalid_request', $this->refusal(['user' => ['name' => 'Ann', 'displayName' => 'ann@example.com']]));
        self::assertSame('Ann', $this->promptUser(['user' => ['name' => 'Ann']])['name']);

        // Nor may the application's own resolver.
        $resolver = new class implements ResolvesAccountName
        {
            public ?AccountName $answer = null;

            public function resolve(FirebaseIdentity $identity): ?AccountName
            {
                return $this->answer;
            }
        };
        $this->hub = $this->makeHub(names: new AccountNames(useEmail: false, resolver: $resolver, default: 'Example account'));
        $resolver->answer = new AccountName('ann@example.com', 'Ann');
        self::assertSame('Example account', $this->promptUser([])['name']);
        $resolver->answer = new AccountName('ann-42', 'ann@example.com');
        self::assertSame(['name' => 'ann-42', 'displayName' => ''], $this->promptUser([]));
    }

    public function test_a_default_name_that_breaks_the_rules_is_a_construction_error(): void
    {
        new AccountNames(default: 'info@example.com');
        $this->expectException(\InvalidArgumentException::class);
        new AccountNames(useEmail: false, default: 'info@example.com');
    }

    public function test_the_resolver_names_the_passkey_and_its_text_is_bounded(): void
    {
        $resolver = new class implements ResolvesAccountName
        {
            public ?AccountName $answer = null;

            /** @var list<string> */
            public array $asked = [];

            public function resolve(FirebaseIdentity $identity): ?AccountName
            {
                $this->asked[] = $identity->uid;

                return $this->answer;
            }
        };
        $this->hub = $this->makeHub(names: new AccountNames(resolver: $resolver));

        self::assertSame('ann@example.com', $this->promptUser([])['name'], 'no answer: the next source');
        $resolver->answer = new AccountName('klant 1042', 'Ann de Vries');
        self::assertSame(['name' => 'klant 1042', 'displayName' => 'Ann de Vries'], $this->promptUser([]));
        $resolver->answer = new AccountName("  <b>Ann</b>\u{202E}\n de   Vries ".str_repeat('x', 80));
        $user = $this->promptUser([]);
        self::assertSame(64, mb_strlen($user['name']));
        self::assertStringStartsWith('b Ann b de Vries xxx', $user['name']);
        $resolver->answer = new AccountName("\u{0007}\n");
        self::assertSame('ann@example.com', $this->promptUser([])['name'], 'nothing left: the next source');
        self::assertSame(['firebase-uid-1', 'firebase-uid-1', 'firebase-uid-1', 'firebase-uid-1'], $resolver->asked);
    }

    public function test_registration_can_be_switched_off_while_existing_passkeys_keep_working(): void
    {
        $device = new SoftPasskey;
        self::assertSame(201, $this->register($device)->status);
        // Multi-factor: the account already has a passkey, so a password session could not add one anyway (SR-15).
        $token = $this->multiFactorToken();
        $pending = self::json($this->call('POST', '/passkey/register/options', [], $token));

        // The same database and clock, with the switch off.
        $open = $this->fixture;
        $closed = new PasskeyServer(
            new RelyingParty('app.example', 'Example App', [Fixture::ORIGIN]),
            $open->credentials, $open->challenges, Fixture::SECRET, clock: $open->clock, registrationEnabled: false,
        );
        $this->hub = new AuthHub(new FirebasePasskeys(
            $closed, new HandoffServer($open->challenges),
            new CustomTokenIssuer(FirebaseKeys::serviceAccount(), 300, $open->clock),
            IdTokenVerifier::forProject(FirebaseKeys::PROJECT, new FirebaseKeys, $open->clock),
        ), '/passkey', [Fixture::ORIGIN]);

        $options = $this->call('POST', '/passkey/register/options', [], $token);
        self::assertSame(403, $options->status);
        self::assertSame(['error' => ['code' => 'registration_disabled', 'message' => 'Adding a passkey is not available.']], self::json($options));
        // A registration that began before the switch does not finish either.
        $verify = $this->call('POST', '/passkey/register/verify', [
            'ceremony' => $pending['ceremony'], 'credential' => (new SoftPasskey)->register($pending['publicKey'], Fixture::ORIGIN),
        ], $token);
        self::assertSame('registration_disabled', self::json($verify)['error']['code']);
        self::assertCount(1, $open->credentials->forUser('firebase-uid-1'));
        // The switch is reported before the recency check and never without a token.
        $stale = $this->call('POST', '/passkey/register/options', [], $this->idToken(['auth_time' => $this->now() - 7200]));
        self::assertSame('registration_disabled', self::json($stale)['error']['code']);
        self::assertSame(401, $this->call('POST', '/passkey/register/options', [])->status);

        self::assertSame(200, $this->signIn($device)->status);
        self::assertCount(1, self::json($this->call('GET', '/passkey/passkeys', null, $token))['passkeys']);
    }

    public function test_the_handoff_routes_do_not_exist_when_the_hub_has_it_switched_off(): void
    {
        $this->hub = $this->makeHub(handoff: false);
        $body = ['challenge' => self::CHALLENGE, 'port' => 51234, 'state' => self::STATE];
        foreach ([
            $this->call('POST', '/passkey/handoff/authorize', $body, $this->idToken()),
            $this->call('POST', '/passkey/handoff/authorize', $body),
            $this->call('POST', '/passkey/handoff/exchange', ['code' => 'x', 'code_verifier' => self::VERIFIER]),
            $this->call('OPTIONS', '/passkey/handoff/exchange', null, null, ['Origin' => self::WEB]),
        ] as $response) {
            self::assertSame(404, $response->status, $response->body);
            self::assertSame('not_found', self::json($response)['error']['code']);
        }
        self::assertSame(0, (int) $this->fixture->pdo->query('SELECT COUNT(*) FROM passkey_challenges')->fetchColumn(), 'no code was stored');
        // The rest of the hub is untouched.
        self::assertSame(200, $this->call('POST', '/passkey/login/options')->status);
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
        $this->assertRefused403('second_factor_required', $this->call('DELETE', "/passkey/passkeys/{$id}", null, $this->idToken()));
        self::assertSame(204, $this->call('DELETE', "/passkey/passkeys/{$id}", null, $this->multiFactorToken())->status);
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

    public function test_a_failing_notifier_does_not_stop_a_registration_when_the_application_allows_it(): void
    {
        $this->passkeys = new FirebasePasskeys(
            $this->fixture->server,
            new HandoffServer($this->fixture->challenges),
            new CustomTokenIssuer(FirebaseKeys::serviceAccount(), 300, $this->fixture->clock),
            IdTokenVerifier::forProject(FirebaseKeys::PROJECT, new FirebaseKeys, $this->fixture->clock),
            AdminClient::forServiceAccount(FirebaseKeys::serviceAccount(), new FakeHttp(static fn (string $m, string $url) => str_contains($url, 'oauth2')
                ? new HttpResponse(200, [], '{"access_token":"t","expires_in":3600}')
                : new HttpResponse(200, [], '{"users":[{"localId":"firebase-uid-1"}]}')), $this->fixture->clock),
            600,
            $this->notifier,
            clock: $this->fixture->clock,
            notifierFailureBlocksRegistration: false,
            firstPasskeyAfterSignIn: true,
        );
        foreach (PdoRateLimiter::statements('sqlite') as $statement) {
            $this->fixture->pdo->exec($statement);
        }
        $this->hub = new AuthHub($this->passkeys, '/passkey', [Fixture::ORIGIN], null, 30, [], true, 1000);
        $this->notifier->fail = true;
        $log = tempnam(sys_get_temp_dir(), 'hublog');
        $previous = ini_set('error_log', (string) $log);
        try {
            $device = new SoftPasskey;
            $response = $this->register($device);
        } finally {
            ini_set('error_log', (string) $previous);
        }
        self::assertSame(201, $response->status, $response->body);
        self::assertCount(1, $this->fixture->server->passkeys('firebase-uid-1'));
        self::assertSame(200, $this->signIn($device)->status);
        $logged = (string) file_get_contents((string) $log);
        unlink((string) $log);
        self::assertStringContainsString('could not be delivered', $logged);
        self::assertStringNotContainsString('ann@example.com', $logged);
        self::assertStringNotContainsString('firebase-uid-1', $logged);
        self::assertStringNotContainsString('mail server down', $logged);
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
        $mfa = [200, '{"users":[{"localId":"firebase-uid-1","mfaInfo":[{"mfaEnrollmentId":"e1"}]}]}'];
        // One answer for the sign-in check of every signed-in route, one for the binding check.
        $this->toolkit = [$mfa, $mfa];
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
        $this->factors(['e1' => -86400]);
        self::assertSame(201, $this->register(new SoftPasskey, $this->totpToken('e1'), $first)->status);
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

    /** @return array<string, array{int, string}> The answers of the fake Identity Toolkit for a user that must be refused. */
    private static function refusedUsers(int $validSince): array
    {
        return [
            'disabled' => [200, '{"users":[{"localId":"firebase-uid-1","disabled":true}]}'],
            'deleted' => [200, '{}'],
            'revoked' => [200, '{"users":[{"localId":"firebase-uid-1","validSince":"'.$validSince.'"}]}'],
        ];
    }

    /** @return list<array{string, string, array<string, mixed>|null}> Every signed-in route of the hub (X33). */
    private static function signedInRoutes(): array
    {
        return [
            ['POST', '/passkey/login/options', []],
            ['POST', '/passkey/register/options', []],
            ['POST', '/passkey/register/verify', ['ceremony' => 'x', 'credential' => []]],
            ['POST', '/passkey/handoff/authorize', ['challenge' => self::CHALLENGE, 'port' => 51234, 'state' => self::STATE]],
            ['GET', '/passkey/passkeys', null],
            ['PATCH', '/passkey/passkeys/abc', ['name' => 'x']],
            ['DELETE', '/passkey/passkeys/abc', null],
        ];
    }

    public function test_every_signed_in_route_refuses_a_deleted_disabled_or_revoked_user(): void
    {
        foreach (self::refusedUsers($this->now() + 10) as $why => $answer) {
            foreach (self::signedInRoutes() as [$method, $path, $body]) {
                foreach ([$this->idToken(), $this->multiFactorToken()] as $token) {
                    $this->toolkit = [$answer];
                    $response = $this->call($method, $path, $body, $token);
                    self::assertSame(401, $response->status, "{$why}: {$method} {$path}: ".$response->body);
                    self::assertSame('unauthenticated', self::json($response)['error']['code']);
                }
            }
        }
    }

    public function test_every_signed_in_route_answers_503_when_firebase_cannot_be_asked(): void
    {
        foreach (self::signedInRoutes() as [$method, $path, $body]) {
            $this->toolkit = [[503, '{"error":{"message":"UNAVAILABLE"}}']];
            self::assertSame(503, $this->call($method, $path, $body, $this->idToken())->status, "{$method} {$path}");
        }
    }

    public function test_an_active_user_is_not_refused_by_the_status_check(): void
    {
        // Positive control: the same routes with the default (active) answer get past the check.
        self::assertSame(200, $this->call('GET', '/passkey/passkeys', null, $this->idToken())->status);
        // Without a passkey, a re-confirmation is refused for another reason than the status check.
        $confirm = $this->call('POST', '/passkey/login/options', [], $this->idToken());
        self::assertNotSame('unauthenticated', self::json($confirm)['error']['code'] ?? null);
    }

    public function test_the_binding_check_asks_firebase_again_also_for_a_multi_factor_session(): void
    {
        // The first answer is for the sign-in check, the second for the binding check.
        $this->toolkit = [[200, '{"users":[{"localId":"firebase-uid-1"}]}'], [200, '{"users":[{"localId":"firebase-uid-1","disabled":true}]}']];
        $response = $this->call('POST', '/passkey/register/options', [], $this->multiFactorToken());
        self::assertSame(401, $response->status, $response->body);
    }

    public function test_a_handoff_code_of_a_user_deleted_or_disabled_since_the_approval_is_refused(): void
    {
        foreach (self::refusedUsers($this->now() + 10) as $why => $answer) {
            $authorize = $this->call('POST', '/passkey/handoff/authorize', ['challenge' => self::CHALLENGE, 'port' => 51234, 'state' => self::STATE], $this->idToken());
            parse_str((string) parse_url((string) self::json($authorize)['redirect'], PHP_URL_QUERY), $query);
            $this->toolkit = [$answer];
            $exchange = $this->call('POST', '/passkey/handoff/exchange', ['code' => $query['code'], 'code_verifier' => self::VERIFIER]);
            self::assertSame(401, $exchange->status, $why.': '.$exchange->body);
            self::assertArrayNotHasKey('firebase', self::json($exchange), 'no custom token for a refused user');
        }
        // Control: an active user still gets the token.
        $authorize = $this->call('POST', '/passkey/handoff/authorize', ['challenge' => self::CHALLENGE, 'port' => 51234, 'state' => self::STATE], $this->idToken());
        parse_str((string) parse_url((string) self::json($authorize)['redirect'], PHP_URL_QUERY), $query);
        self::assertSame(200, $this->call('POST', '/passkey/handoff/exchange', ['code' => $query['code'], 'code_verifier' => self::VERIFIER])->status);
    }

    public function test_a_passkey_session_is_as_old_as_the_assertion_not_as_the_token_exchange(): void
    {
        // The app exchanged its custom token just now (auth_time = now), but the assertion was 700 s ago.
        $stale = $this->idToken(['firebase' => ['sign_in_provider' => 'custom'], 'login_method' => 'passkey', 'login_auth_time' => $this->now() - 700]);
        $response = $this->call('POST', '/passkey/register/options', [], $stale);
        self::assertSame(403, $response->status, $response->body);
        self::assertSame('reauthentication_required', self::json($response)['error']['code']);
        self::assertSame(403, $this->call('POST', '/passkey/handoff/authorize', ['challenge' => self::CHALLENGE, 'port' => 51234, 'state' => self::STATE], $stale)->status);
        self::assertSame(403, $this->call('DELETE', '/passkey/passkeys/abc', null, $stale)->status);

        // An assertion within the window counts; a later token exchange does not push it out.
        $fresh = $this->idToken(['firebase' => ['sign_in_provider' => 'custom'], 'login_method' => 'passkey', 'login_auth_time' => $this->now() - 100]);
        self::assertSame(200, $this->call('POST', '/passkey/register/options', [], $fresh)->status);
        // A claim in the future never makes a session look older than the token says (min).
        $future = $this->idToken(['auth_time' => $this->now() - 700, 'firebase' => ['sign_in_provider' => 'custom'], 'login_method' => 'passkey', 'login_auth_time' => $this->now()]);
        self::assertSame(403, $this->call('POST', '/passkey/register/options', [], $future)->status);
        // Only the hub's own custom tokens are trusted for the claim: a password session ignores it.
        $password = $this->idToken(['login_auth_time' => $this->now() - 700]);
        self::assertSame(200, $this->call('POST', '/passkey/register/options', [], $password)->status);
    }

    public function test_the_hub_issues_a_passkey_token_that_is_recent_for_at_most_the_assertion_window(): void
    {
        // FO-§11: custom_token_ttl is 300 s, so the 600 s window is not 600 s from the exchange.
        $device = new SoftPasskey;
        self::assertSame(201, $this->register($device)->status);
        $grant = self::json($this->signIn($device));
        $claims = Jwt::decode($grant['firebase']['customToken'])['payload']['claims'];
        self::assertSame($this->now(), $claims['login_auth_time']);
        $this->fixture->clock->sleep(290);
        // Exchanged at the end of the token's life: Firebase sets auth_time = now.
        $exchanged = $this->idToken(['auth_time' => $this->now(), 'firebase' => ['sign_in_provider' => 'custom']] + $claims);
        self::assertSame(200, $this->call('POST', '/passkey/register/options', [], $exchanged)->status);
        $this->fixture->clock->sleep(320);
        $later = $this->idToken(['auth_time' => $this->now(), 'firebase' => ['sign_in_provider' => 'custom']] + $claims);
        self::assertSame(403, $this->call('POST', '/passkey/register/options', [], $later)->status, '610 s after the assertion is not recent');
    }

    public function test_a_passkey_cannot_be_added_to_an_account_with_an_unverified_email(): void
    {
        $unverified = $this->idToken(['email_verified' => false]);
        $response = $this->call('POST', '/passkey/register/options', [], $unverified);
        self::assertSame(403, $response->status, $response->body);
        self::assertSame('email_not_verified', self::json($response)['error']['code']);
        // Also finishing, also with a passkey session.
        $options = self::json($this->call('POST', '/passkey/register/options', [], $this->idToken()));
        $finish = $this->call('POST', '/passkey/register/verify', [
            'ceremony' => $options['ceremony'],
            'credential' => (new SoftPasskey)->register($options['publicKey'], Fixture::ORIGIN),
            'proof' => $this->proof($options),
        ], $unverified);
        self::assertSame('email_not_verified', self::json($finish)['error']['code']);
        self::assertSame([], $this->fixture->server->passkeys('firebase-uid-1'));
        $viaPasskey = $this->idToken(['email_verified' => false, 'firebase' => ['sign_in_provider' => 'custom'], 'login_method' => 'passkey']);
        self::assertSame('email_not_verified', self::json($this->call('POST', '/passkey/register/options', [], $viaPasskey))['error']['code']);

        // Controls: a verified address, and an account without an address, may register.
        self::assertSame(201, $this->register(new SoftPasskey)->status);
        $this->fixture->pdo->exec('DELETE FROM passkeys');
        self::assertSame(201, $this->register(new SoftPasskey, null, null, ['email' => null, 'email_verified' => null])->status);
        // Managing existing passkeys does not need the address.
        self::assertSame(200, $this->call('GET', '/passkey/passkeys', null, $unverified)->status);
    }

    public function test_the_mutating_routes_are_limited_per_account_next_to_the_ip(): void
    {
        $this->hub = $this->makeHub(perAccount: 3);
        $token = $this->idToken();
        $handoff = ['challenge' => self::CHALLENGE, 'port' => 51234, 'state' => self::STATE];
        $calls = [
            'register' => fn (string $ip) => $this->call('POST', '/passkey/register/options', [], $token, [], $ip),
            'handoff' => fn (string $ip) => $this->call('POST', '/passkey/handoff/authorize', $handoff, $token, [], $ip),
            'rename' => fn (string $ip) => $this->call('PATCH', '/passkey/passkeys/abc', ['name' => 'x'], $token, [], $ip),
            'delete' => fn (string $ip) => $this->call('DELETE', '/passkey/passkeys/abc', null, $token, [], $ip),
        ];
        // One uid spread over addresses: the per-account counter still stops it (rename and delete share one).
        $perGroup = ['register' => 3, 'handoff' => 3, 'rename' => 3, 'delete' => 0];
        foreach ($perGroup as $name => $allowed) {
            for ($i = 0; $i < $allowed; $i++) {
                self::assertNotSame(429, $calls[$name]('203.0.113.'.(10 + $i))->status, "{$name} {$i}");
            }
            $limited = $calls[$name]('198.51.100.99');
            self::assertSame(429, $limited->status, $name);
            self::assertSame('60', $limited->headers['Retry-After']);
        }
        // Another account is not affected; reading has its own, higher limit (PK-09, below).
        $other = $this->idToken(['sub' => 'firebase-uid-2', 'user_id' => 'firebase-uid-2']);
        self::assertSame(200, $this->call('POST', '/passkey/register/options', [], $other)->status);
        for ($i = 0; $i < 6; $i++) {
            self::assertSame(200, $this->call('GET', '/passkey/passkeys', null, $token)->status);
        }
        $this->fixture->clock->sleep(61);
        self::assertSame(200, $this->call('POST', '/passkey/register/options', [], $token)->status, 'the next window is open again');
    }

    /** PK-09: the list is limited per address and per account. */
    public function test_reading_the_list_is_limited_per_address_and_per_account(): void
    {
        $this->hub = $this->makeHub(limit: 3);
        $token = $this->idToken();
        $list = fn (string $token, string $ip): int => $this->call('GET', '/passkey/passkeys', null, $token, [], $ip)->status;
        for ($i = 0; $i < 3; $i++) {
            self::assertSame(200, $list($token, '203.0.113.'.(10 + $i)));
        }
        self::assertSame(429, $list($token, '198.51.100.1'), 'per account, from any address');
        $other = $this->idToken(['sub' => 'firebase-uid-2', 'user_id' => 'firebase-uid-2']);
        for ($i = 0; $i < 3; $i++) {
            self::assertSame(200, $list($other, '198.51.100.2'));
        }
        $third = $this->idToken(['sub' => 'firebase-uid-3', 'user_id' => 'firebase-uid-3']);
        self::assertSame(429, $list($third, '198.51.100.2'), 'per address, for any account');
    }

    /**
     * The Firebase second factors of the account from now on: enrollment ID to the moment of
     * enrollment, in seconds from now (a string is sent as `enrolledAt` unchanged, null leaves it out).
     *
     * @param  array<string, int|string|null>  $factors
     */
    private function factors(array $factors): void
    {
        $list = [];
        foreach ($factors as $id => $when) {
            $list[] = ['mfaEnrollmentId' => (string) $id] + ($when === null ? [] : [
                'enrolledAt' => is_int($when) ? gmdate('Y-m-d\TH:i:s.123456\Z', $this->now() + $when) : $when,
            ]);
        }
        $this->account = (string) json_encode(['users' => [['localId' => 'firebase-uid-1', 'mfaInfo' => $list]]]);
    }

    /** A password sign-in completed with a Firebase second factor; `$id` as `second_factor_identifier`. */
    private function totpToken(?string $id): string
    {
        return $this->idToken(['firebase' => ['sign_in_provider' => 'password', 'sign_in_second_factor' => 'totp']
            + ($id === null ? [] : ['second_factor_identifier' => $id])]);
    }

    private function addPasskey(SoftPasskey $device): string
    {
        $response = $this->register($device, $this->multiFactorToken(), $this->added);
        self::assertSame(201, $response->status, $response->body);
        $this->added ??= $device;

        return (string) self::json($response)['passkey']['id'];
    }

    private ?SoftPasskey $added = null;

    private function remove(string $id, string $token): HubResponse
    {
        return $this->call('DELETE', "/passkey/passkeys/{$id}", null, $token);
    }

    /** @return iterable<string, array{array<string, int|string|null>, ?string}> */
    public static function factorsThatDoNotCount(): iterable
    {
        yield 'enrolled after the first passkey' => [['e1' => 60], 'e1'];
        yield 'enrolled within the clock margin before it' => [['e1' => -30], 'e1'];
        yield 'no enrollment date' => [['e1' => null], 'e1'];
        yield 'an unreadable date' => [['e1' => 'yesterday'], 'e1'];
        yield 'a date without a time zone' => [['e1' => '2020-01-01T00:00:00'], 'e1'];
        yield 'an impossible date' => [['e1' => '2020-13-45T00:00:00Z'], 'e1'];
        yield 'the factor used is not on the account' => [['e1' => -86400], 'other'];
        yield 'the new factor was used beside an old one' => [['e1' => -86400, 'e2' => 60], 'e2'];
        yield 'factor unnamed and one is new' => [['e1' => -86400, 'e2' => 60], null];
        yield 'factor unnamed and none listed' => [[], null];
        yield 'the factor was removed again' => [[], 'e1'];
    }

    /**
     * PK-01: someone with the password can enrol an authenticator of their own at Firebase. That
     * factor may neither remove the holder's passkey nor add one.
     *
     * @param  array<string, int|string|null>  $factors
     */
    #[DataProvider('factorsThatDoNotCount')]
    public function test_a_firebase_factor_that_is_not_older_than_the_first_passkey_changes_nothing(array $factors, ?string $used): void
    {
        $id = $this->addPasskey(new SoftPasskey);
        $this->factors($factors);
        $token = $this->totpToken($used);

        $this->assertRefused403('second_factor_required', $this->remove($id, $token));
        $this->assertRefused403('second_factor_required', $this->call('POST', '/passkey/register/options', [], $token));
        self::assertCount(1, $this->fixture->server->passkeys('firebase-uid-1'));
    }

    /** @return iterable<string, array{array<string, int|string|null>, ?string}> */
    public static function factorsThatCount(): iterable
    {
        yield 'older than the first passkey' => [['e1' => -86400], 'e1'];
        yield 'the old factor was used, a newer one exists' => [['e1' => -86400, 'e2' => -600, 'e3' => 0], 'e1'];
        yield 'an offset instead of Z' => [['e1' => '2020-01-01T02:00:00+02:00'], 'e1'];
        yield 'factor unnamed and all are old' => [['e1' => -86400, 'e2' => -600], null];
    }

    /** @param array<string, int|string|null> $factors */
    #[DataProvider('factorsThatCount')]
    public function test_a_firebase_factor_older_than_the_first_passkey_still_manages_passkeys(array $factors, ?string $used): void
    {
        $first = new SoftPasskey;
        $this->addPasskey($first);
        $id = $this->addPasskey(new SoftPasskey);
        $this->factors($factors);
        $token = $this->totpToken($used);

        self::assertSame(201, $this->register(new SoftPasskey, $token, $first)->status);
        $this->factors(array_filter($factors, static fn ($when) => ! is_int($when) || $when < -100));
        self::assertSame(204, $this->remove($id, $token)->status);
    }

    public function test_a_handoff_counts_for_passkey_changes_only_when_the_browser_used_a_passkey(): void
    {
        $id = $this->addPasskey(new SoftPasskey);
        $handoff = fn (string $via): string => $this->idToken(['firebase' => ['sign_in_provider' => 'custom'],
            'login_method' => 'handoff', 'login_via' => $via, 'login_mfa' => true, 'login_auth_time' => $this->now()]);

        $this->assertRefused403('second_factor_required', $this->remove($id, $handoff('password')));
        self::assertSame(204, $this->remove($id, $handoff('passkey'))->status);
    }

    /** Only the hub's own passkeys count: a passkey kept by Firebase itself is not in this store. */
    public function test_a_sign_in_with_a_passkey_of_firebase_itself_does_not_count(): void
    {
        $id = $this->addPasskey(new SoftPasskey);
        $foreign = ['firebase' => ['sign_in_provider' => 'passkey']];

        $this->assertRefused403('second_factor_required', $this->remove($id, $this->idToken($foreign)));
        // Nor through a handoff of such a browser session.
        $redirect = self::json($this->call('POST', '/passkey/handoff/authorize', ['challenge' => self::CHALLENGE, 'port' => 51234, 'state' => self::STATE], $this->idToken($foreign)));
        parse_str((string) parse_url($redirect['redirect'], PHP_URL_QUERY), $query);
        $grant = self::json($this->call('POST', '/passkey/handoff/exchange', ['code' => $query['code'], 'code_verifier' => self::VERIFIER]));
        $claims = Jwt::decode($grant['firebase']['customToken'])['payload']['claims'];
        self::assertNotSame('passkey', $claims['login_via']);
        self::assertCount(1, $this->fixture->server->passkeys('firebase-uid-1'));
    }

    /** Removing passkeys must never turn a factor that does not count into one that does. */
    public function test_a_removal_never_makes_a_newer_firebase_factor_count(): void
    {
        $old = $this->addPasskey(new SoftPasskey);
        $this->fixture->clock->sleep(7200);
        $recent = $this->addPasskey(new SoftPasskey);
        $this->factors(['mallory' => -3600]);

        // Removing the oldest would move the first passkey past the newer factor.
        $this->assertRefused403('newer_second_factor', $this->remove($old, $this->multiFactorToken()));
        // A newer passkey can go: the measure stays the same.
        self::assertSame(204, $this->remove($recent, $this->multiFactorToken())->status);
        // Removing the last one would leave an account that the newer factor could fill.
        $this->assertRefused403('newer_second_factor', $this->remove($old, $this->multiFactorToken()));
        self::assertCount(1, $this->fixture->server->passkeys('firebase-uid-1'));

        $this->factors([]);
        self::assertSame(204, $this->remove($old, $this->multiFactorToken())->status);
    }

    /** A passkey stored while a registration was under way is not passed by without it (PK-01). */
    public function test_a_registration_started_on_an_empty_account_does_not_join_a_passkey_stored_meanwhile(): void
    {
        $token = $this->idToken(['firebase' => ['sign_in_provider' => 'custom'], 'login_method' => 'passkey']);
        $options = self::json($this->call('POST', '/passkey/register/options', [], $token));
        self::assertSame(['method' => 'reauthentication'], $options['proof']);
        $this->addPasskey(new SoftPasskey);

        $this->assertRefused403('second_factor_required', $this->call('POST', '/passkey/register/verify', [
            'ceremony' => $options['ceremony'],
            'credential' => (new SoftPasskey)->register($options['publicKey'], Fixture::ORIGIN),
            'proof' => $this->proof($options),
        ], $token));
        self::assertCount(1, $this->fixture->server->passkeys('firebase-uid-1'));
        self::assertCount(1, $this->notifier->sent, 'refused before the holder is told of a passkey');
    }

    private function codeVerifier(string $good = '123456'): FactorProofVerifier
    {
        return new class($good) implements FactorProofVerifier
        {
            public int $calls = 0;

            public function __construct(private readonly string $good) {}

            public function verify(FirebaseIdentity $identity, string $action, ?string $credentialId, array $proof): bool
            {
                $this->calls++;

                return ($proof['code'] ?? null) === $this->good;
            }
        };
    }

    public function test_the_applications_factor_also_covers_a_newer_firebase_factor(): void
    {
        $first = new SoftPasskey;
        $this->addPasskey($first);
        $this->hub = $this->makeHub(factor: $this->codeVerifier());
        $this->factors(['e1' => 60]);
        $token = $this->totpToken('e1');
        $finish = function (array $proof) use ($token, $first): HubResponse {
            $options = self::json($this->call('POST', '/passkey/register/options', [], $token));

            return $this->call('POST', '/passkey/register/verify', [
                'ceremony' => $options['ceremony'],
                'credential' => (new SoftPasskey)->register($options['publicKey'], Fixture::ORIGIN),
                'proof' => $proof + $this->proof($options, $first),
            ], $token);
        };

        $this->assertRefused403('second_factor_required', $finish([]));
        self::assertSame(201, $finish(['code' => '123456'])->status);
    }

    /** One counter per account over adding and removing, so guesses cannot spread over the two. */
    public function test_guesses_at_the_applications_factor_are_limited_per_account_over_both_actions(): void
    {
        $first = new SoftPasskey;
        $id = $this->addPasskey($first);
        $verifier = $this->codeVerifier();
        $this->hub = $this->makeHub(factor: $verifier, firstAfterSignIn: false);
        $guess = fn (string $code, ?string $token = null): HubResponse => $this->call('DELETE', "/passkey/passkeys/{$id}", ['proof' => ['code' => $code]], $token ?? $this->idToken());
        $add = function (): HubResponse {
            $token = $this->idToken(['sub' => 'firebase-uid-1', 'user_id' => 'firebase-uid-1', 'firebase' => ['sign_in_provider' => 'password']]);
            $options = self::json($this->call('POST', '/passkey/register/options', [], $token));

            return $this->call('POST', '/passkey/register/verify', [
                'ceremony' => $options['ceremony'],
                'credential' => (new SoftPasskey)->register($options['publicKey'], Fixture::ORIGIN),
                'proof' => $this->proof($options) + ['code' => '000000'],
            ], $token);
        };
        for ($i = 0; $i < 3; $i++) {
            $this->assertRefused403('second_factor_required', $guess('000000'));
        }
        // Adding, on the same account once it is empty, spends the same counter.
        $this->fixture->server->delete('firebase-uid-1', $id);
        $this->assertRefused403('second_factor_required', $add());
        $this->assertRefused403('second_factor_required', $add());
        $limited = $add();
        self::assertSame(429, $limited->status, $limited->body);
        self::assertSame('too_many_requests', self::json($limited)['error']['code']);
        self::assertSame(5, $verifier->calls, 'the verifier is not asked once the counter is used up');

        // The lock gets longer: 20 guesses a day, however patient.
        for ($window = 0; $window < 3; $window++) {
            $this->fixture->clock->sleep(901);
            for ($i = 0; $i < 5; $i++) {
                $this->assertRefused403('second_factor_required', $add());
            }
        }
        $this->fixture->clock->sleep(901);
        self::assertSame(429, $add()->status, 'the daily limit');
        self::assertSame(20, $verifier->calls);
    }

    public function test_the_guess_counter_never_stands_between_a_holder_and_their_passkey(): void
    {
        $first = new SoftPasskey;
        $id = $this->addPasskey($first);
        $this->hub = $this->makeHub(factor: $this->codeVerifier());
        for ($i = 0; $i < 6; $i++) {
            $this->call('DELETE', "/passkey/passkeys/{$id}", ['proof' => ['code' => '000000']], $this->idToken());
        }
        self::assertSame(204, $this->remove($id, $this->multiFactorToken())->status);
    }

    public function test_an_application_factor_without_a_limiter_is_a_construction_error(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        new FirebasePasskeys(
            $this->fixture->server,
            new HandoffServer($this->fixture->challenges),
            new CustomTokenIssuer(FirebaseKeys::serviceAccount(), 300, $this->fixture->clock),
            IdTokenVerifier::forProject(FirebaseKeys::PROJECT, new FirebaseKeys, $this->fixture->clock),
            factorProof: $this->codeVerifier(),
        );
    }

    /** A stranger who knows a credential ID cannot keep its holder from signing in (PK-09). */
    public function test_failed_sign_ins_from_one_address_do_not_lock_the_holder_out(): void
    {
        $this->hub = $this->makeHub(perAccount: 3);
        $device = new SoftPasskey;
        $this->register($device);
        $forged = function (SoftPasskey $with, string $ip): HubResponse {
            $login = self::json($this->call('POST', '/passkey/login/options', [], null, [], $ip));
            $answer = $with->assert($login['publicKey'], Fixture::ORIGIN);
            $answer['response']['signature'] = Base64Url::encode('not a signature');

            return $this->call('POST', '/passkey/login/verify', ['ceremony' => $login['ceremony'], 'credential' => $answer], null, [], $ip);
        };
        for ($i = 0; $i < 12; $i++) {
            self::assertSame(401, $forged($device, '198.51.100.66')->status, 'known passkey, attempt '.$i);
        }
        self::assertSame(200, $this->signIn($device)->status);
    }

    /** Without storage the refusals that a stranger can repeat at will would flood the log (PK-03). */
    public function test_repeated_rate_limit_and_origin_refusals_are_reported_once_per_window(): void
    {
        /** @var list<HubRejection> $seen */
        $seen = [];
        $this->hub = $this->makeHub(limit: 1, onRejected: function (HubRejection $rejection) use (&$seen): void {
            $seen[] = $rejection;
        });
        $flood = function (string $ip): void {
            for ($i = 0; $i < 5; $i++) {
                self::assertSame(403, $this->call('POST', '/passkey/login/options', [], null, ['Origin' => 'https://evil.example'], $ip)->status);
            }
            for ($i = 0; $i < 5; $i++) {
                $this->call('POST', '/passkey/login/options', [], null, [], $ip);
            }
        };
        $flood('203.0.113.5');
        self::assertSame(['origin_not_allowed', 'too_many_requests'], array_map(static fn (HubRejection $r): string => $r->errorCode, $seen));
        $flood('198.51.100.7');
        self::assertCount(4, $seen, 'another address is reported as well');
        $this->fixture->clock->sleep(61);
        $flood('203.0.113.5');
        self::assertCount(6, $seen, 'and the next window again');
    }

    /** @return array<string, array{array<string, mixed>}> */
    public static function sessionsOnAnEmptyAccount(): array
    {
        return [
            'password and Firebase MFA' => [['firebase' => ['sign_in_provider' => 'password', 'sign_in_second_factor' => 'totp']]],
            'a passkey session of passkeys that are gone' => [['firebase' => ['sign_in_provider' => 'custom'], 'login_method' => 'passkey']],
        ];
    }

    /**
     * With a verifier its proof is all that fills an empty account: anyone with the password can
     * enrol a Firebase factor.
     *
     * @param  array<string, mixed>  $claims
     */
    #[DataProvider('sessionsOnAnEmptyAccount')]
    public function test_with_a_verifier_only_its_proof_adds_the_first_passkey(array $claims): void
    {
        $this->hub = $this->makeHub(factor: $this->codeVerifier(), firstAfterSignIn: false);
        $finish = function (array $extra) use ($claims): HubResponse {
            $token = $this->idToken($claims);
            $options = self::json($this->call('POST', '/passkey/register/options', [], $token));

            return $this->call('POST', '/passkey/register/verify', [
                'ceremony' => $options['ceremony'],
                'credential' => (new SoftPasskey)->register($options['publicKey'], Fixture::ORIGIN),
                'proof' => $extra + $this->proof($options, claims: $claims),
            ], $token);
        };

        $this->assertRefused403('second_factor_required', $finish([]));
        $this->assertRefused403('second_factor_required', $finish(['code' => '000000']));
        self::assertSame([], $this->fixture->server->passkeys('firebase-uid-1'));
        self::assertSame(201, $finish(['code' => '123456'])->status);
    }

    public function test_with_a_verifier_an_automatic_passkey_needs_its_proof_also_with_firebase_mfa(): void
    {
        $this->hub = $this->makeHub(factor: $this->codeVerifier(), firstAfterSignIn: false, automaticWithoutProof: false);
        $token = $this->idToken(['auth_time' => $this->now() - 10, 'firebase' => ['sign_in_provider' => 'password', 'sign_in_second_factor' => 'totp']]);
        $finish = function (array $proof) use ($token): HubResponse {
            $options = self::json($this->automaticOptions($token));

            return $this->call('POST', '/passkey/register/verify', [
                'ceremony' => $options['ceremony'],
                'credential' => (new SoftPasskey)->register($options['publicKey'], Fixture::ORIGIN, 0),
            ] + ($proof === [] ? [] : ['proof' => $proof]), $token);
        };

        $this->assertRefused403('automatic_registration_refused', $finish([]));
        self::assertSame(201, $finish(['code' => '123456'])->status);
    }

    public function test_a_request_without_the_applications_proof_is_refused_without_counting(): void
    {
        $id = $this->addPasskey(new SoftPasskey);
        $verifier = $this->codeVerifier();
        $this->hub = $this->makeHub(factor: $verifier, firstAfterSignIn: false);
        for ($i = 0; $i < 8; $i++) {
            $this->assertRefused403('second_factor_required', $this->call('DELETE', "/passkey/passkeys/{$id}", null, $this->idToken()));
        }
        // Adding: the fields the hub itself asked for are not the application's proof.
        $this->fixture->server->delete('firebase-uid-1', $id);
        for ($i = 0; $i < 8; $i++) {
            $options = self::json($this->call('POST', '/passkey/register/options', [], $this->idToken()));
            $this->assertRefused403('second_factor_required', $this->call('POST', '/passkey/register/verify', [
                'ceremony' => $options['ceremony'],
                'credential' => (new SoftPasskey)->register($options['publicKey'], Fixture::ORIGIN),
                'proof' => $this->proof($options),
            ], $this->idToken()));
        }
        self::assertSame(0, $verifier->calls);
    }

    public function test_retry_after_names_the_time_until_the_counter_is_open_again(): void
    {
        $id = $this->addPasskey(new SoftPasskey);
        $this->hub = $this->makeHub(factor: $this->codeVerifier());
        $guess = fn (): HubResponse => $this->call('DELETE', "/passkey/passkeys/{$id}", ['proof' => ['code' => '000000']], $this->idToken());
        for ($i = 0; $i < 5; $i++) {
            $guess();
        }
        $window = 900 - $this->now() % 900;
        $this->fixture->clock->sleep(100);
        self::assertSame((string) ($window - 100), $guess()->headers['Retry-After']);

        for ($round = 0; $round < 3; $round++) {
            $this->fixture->clock->sleep(901);
            for ($i = 0; $i < 5; $i++) {
                $guess();
            }
        }
        // Both counters are used up now: the day decides, also while the short window is named first.
        $limited = $guess();
        self::assertSame(429, $limited->status);
        self::assertSame((string) (86400 - $this->now() % 86400), $limited->headers['Retry-After']);
    }

    /** The check after storing, for registrations that are not automatic (the automatic one has its own test). */
    public function test_a_passkey_stored_while_another_first_one_is_finishing_leaves_only_that_one(): void
    {
        $token = $this->totpToken(null);
        $options = self::json($this->call('POST', '/passkey/register/options', [], $token));
        $other = random_bytes(32);
        $this->notifier->whileTold = function (StoredPasskey $new) use ($other): void {
            $this->fixture->credentials->add(new StoredPasskey(
                $other, $new->userId, $new->userHandle, $new->publicKey, 0, [], $new->aaguid, false, false,
                'none', 'Other', $new->createdAt->modify('+1 minute'), null, $new->algorithm,
            ));
        };

        $this->assertRefused403('second_factor_required', $this->call('POST', '/passkey/register/verify', [
            'ceremony' => $options['ceremony'],
            'credential' => (new SoftPasskey)->register($options['publicKey'], Fixture::ORIGIN),
            'proof' => $this->proof($options),
        ], $token));
        $left = $this->fixture->server->passkeys('firebase-uid-1');
        self::assertSame(['Other'], array_map(static fn (StoredPasskey $p): string => $p->name, $left));
    }

    /** Once a minute per account and route: one account's refusals never hide another's. */
    public function test_limit_refusals_are_reported_per_account_and_route(): void
    {
        /** @var list<HubRejection> $seen */
        $seen = [];
        $this->hub = $this->makeHub(perAccount: 1, onRejected: function (HubRejection $rejection) use (&$seen): void {
            $seen[] = $rejection;
        });
        $calls = function (string $uid, string $ip): void {
            $token = $this->idToken(['sub' => $uid, 'user_id' => $uid]);
            for ($i = 0; $i < 4; $i++) {
                $this->call('POST', '/passkey/register/options', [], $token, [], $ip);
                $this->call('PATCH', '/passkey/passkeys/abc', ['name' => 'x'], $token, [], $ip);
            }
        };
        $limited = function () use (&$seen): array {
            return array_values(array_map(
                static fn (HubRejection $r): string => "{$r->uid} {$r->route}",
                array_filter($seen, static fn (HubRejection $r): bool => $r->status === 429),
            ));
        };

        $calls('firebase-uid-1', '203.0.113.5');
        $calls('firebase-uid-2', '203.0.113.5');
        // Another address does not open a new report for the same account.
        $calls('firebase-uid-1', '198.51.100.7');

        self::assertSame([
            'firebase-uid-1 register/options', 'firebase-uid-1 passkeys/{id}',
            'firebase-uid-2 register/options', 'firebase-uid-2 passkeys/{id}',
        ], $limited());
    }

    public function test_refusals_of_the_guess_counter_are_reported_once_a_window(): void
    {
        $id = $this->addPasskey(new SoftPasskey);
        $seen = 0;
        $this->hub = $this->makeHub(factor: $this->codeVerifier(), onRejected: function (HubRejection $rejection) use (&$seen): void {
            $seen += $rejection->status === 429 ? 1 : 0;
        });
        for ($i = 0; $i < 12; $i++) {
            $this->call('DELETE', "/passkey/passkeys/{$id}", ['proof' => ['code' => '000000']], $this->idToken());
        }
        self::assertSame(1, $seen);
    }

    public function test_the_mutating_routes_are_also_limited_per_ip(): void
    {
        $this->hub = $this->makeHub(limit: 2);
        foreach ([['POST', '/passkey/register/options', []], ['POST', '/passkey/register/verify', ['ceremony' => 'x', 'credential' => []]], ['POST', '/passkey/handoff/authorize', ['challenge' => self::CHALLENGE, 'port' => 51234, 'state' => self::STATE]], ['PATCH', '/passkey/passkeys/abc', ['name' => 'x']], ['DELETE', '/passkey/passkeys/abc', null]] as [$method, $path, $body]) {
            $this->call($method, $path, $body);
            $this->call($method, $path, $body);
            self::assertSame(429, $this->call($method, $path, $body)->status, "{$method} {$path}");
            self::assertNotSame(429, $this->call($method, $path, $body, null, [], '198.51.100.7')->status, 'another IP');
        }
    }
}
