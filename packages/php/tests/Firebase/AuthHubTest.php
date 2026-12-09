<?php

declare(strict_types=1);

namespace Jw1980\Passkey\Tests\Firebase;

use Jw1980\Passkey\AuthenticatorNames;
use Jw1980\Passkey\Base64Url;
use Jw1980\Passkey\Firebase\AccountName;
use Jw1980\Passkey\Firebase\AccountNames;
use Jw1980\Passkey\Firebase\AdminClient;
use Jw1980\Passkey\Firebase\CustomTokenIssuer;
use Jw1980\Passkey\Firebase\FirebaseIdentity;
use Jw1980\Passkey\Firebase\FirebasePasskeys;
use Jw1980\Passkey\Firebase\Http\AuthHub;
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

    private RecordingNotifier $notifier;

    private AuthHub $hub;

    /** @var list<array{int, string}> Answers of the fake Identity Toolkit. */
    private array $toolkit = [];

    /** Registration needs an admin client and a notifier (NIST SP 800-63B-4), so the hub always has both. */
    private function makeHub(int $limit = 30, bool $withNotifier = true, bool $handoff = true, ?AccountNames $names = null): AuthHub
    {
        $this->passkeys = $this->makePasskeys($withNotifier, $names);
        foreach (PdoRateLimiter::statements('sqlite') as $statement) {
            $this->fixture->pdo->exec($statement);
        }

        return new AuthHub($this->passkeys, '/passkey', [self::WEB, Fixture::ORIGIN], new PdoRateLimiter($this->fixture->pdo, clock: $this->fixture->clock), $limit, [
            '/.well-known/webauthn' => ['origins' => [self::WEB]],
        ], $handoff);
    }

    private FirebasePasskeys $passkeys;

    private function makePasskeys(bool $withNotifier, ?AccountNames $names = null): FirebasePasskeys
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
            names: $names,
            clock: $this->fixture->clock,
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

    private function register(SoftPasskey $device, ?string $token = null): HubResponse
    {
        $token ??= $this->idToken();
        $options = self::json($this->call('POST', '/passkey/register/options', [], $token));

        return $this->call('POST', '/passkey/register/verify', [
            'ceremony' => $options['ceremony'],
            'credential' => $device->register($options['publicKey'], Fixture::ORIGIN),
            'name' => 'Laptop',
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
        self::assertSame(['firebase'], array_keys($answer), 'the answer reveals nothing else');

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
        $registered = $this->call('POST', '/passkey/register/verify', ['ceremony' => $hubOptions['ceremony'], 'credential' => $hub->register($hubOptions['publicKey'], Fixture::ORIGIN)], $token);
        self::assertSame(201, $registered->status, $registered->body);

        // Another purpose is not excluded by the hub passkey (the authenticator would refuse otherwise).
        $again = self::json($this->call('POST', '/passkey/register/options', ['purpose' => 'app-lock'], $token))['publicKey'];
        self::assertSame([], $again['excludeCredentials']);
        $sameAgain = self::json($this->call('POST', '/passkey/register/options', ['purpose' => 'hub'], $token))['publicKey'];
        self::assertCount(1, $sameAgain['excludeCredentials'], 'the same purpose excludes its own passkey');

        $listed = static fn (HubResponse $r): int => count(self::json($r)['passkeys']);
        self::assertSame(1, $listed($this->call('GET', '/passkey/passkeys?purpose=hub', null, $token)));
        self::assertSame(0, $listed($this->call('GET', '/passkey/passkeys?purpose=app-lock', null, $token)));
        self::assertSame(1, $listed($this->call('GET', '/passkey/passkeys', null, $token)), 'without a purpose every passkey of the account');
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
        $bobToken = $this->idToken(['user_id' => 'firebase-uid-2', 'sub' => 'firebase-uid-2', 'email' => 'bob@example.com']);
        self::assertSame(201, $this->register($bob, $bobToken)->status);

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
        self::assertSame(201, $this->call('POST', '/passkey/register/verify', ['ceremony' => $options['ceremony'], 'credential' => $hub->register($options['publicKey'], Fixture::ORIGIN)], $token)->status);
        $other = new SoftPasskey;
        self::assertSame(201, $this->register($other, $token)->status);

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
        self::assertSame(201, $this->register(new SoftPasskey)->status);

        $response = $this->call('POST', '/passkey/register/options', [], $this->idToken());
        self::assertSame(403, $response->status);
        self::assertSame('second_factor_required', self::json($response)['error']['code']);

        // A session that signed in with the existing passkey may add one.
        $viaPasskey = $this->idToken(['firebase' => ['sign_in_provider' => 'custom'], 'login_method' => 'passkey']);
        self::assertSame(201, $this->register(new SoftPasskey, $viaPasskey)->status);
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
        self::assertSame(201, $this->register(new SoftPasskey)->status);
        $withTotp = $this->idToken(['firebase' => ['sign_in_provider' => 'password', 'sign_in_second_factor' => 'totp']]);
        self::assertSame(201, $this->register(new SoftPasskey, $withTotp)->status);
        self::assertCount(2, $this->notifier->sent);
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
}
