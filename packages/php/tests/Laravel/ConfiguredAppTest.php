<?php

declare(strict_types=1);

namespace Jw1980\Passkey\Tests\Laravel;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Http\Request;
use InvalidArgumentException;
use Jw1980\Passkey\Handoff\HandoffGrant;
use Jw1980\Passkey\Laravel\Contracts\CompletesHandoff;
use Jw1980\Passkey\Laravel\PasskeyServiceProvider;
use Jw1980\Passkey\PasskeyException;
use Jw1980\Passkey\Tests\Support\SoftPasskey;
use Jw1980\Passkey\WellKnown;

/** An application with a table prefix, native apps and the desktop handoff switched on. */
final class ConfiguredAppTest extends TestCase
{
    private const FINGERPRINT = 'FA:C6:17:45:DC:09:03:78:6F:B9:ED:E6:2A:96:2B:39:9F:73:48:F0:BB:6F:89:9B:83:32:66:75:91:03:3B:9C';

    private const VERIFIER = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';

    private const CHALLENGE = 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM';

    private const STATE = 'c3RhdGUtb2YtNDMtY2hhcmFjdGVycy1iYXNlNjR1cmw';

    protected static function tablePrefix(): string
    {
        return 'px_';
    }

    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);
        $app['config']->set('passkey.android', ['package' => 'nl.example.app', 'fingerprints' => [self::FINGERPRINT]]);
        $app['config']->set('passkey.apple.app_ids', ['A1B2C3D4E5.nl.example.app']);
        $app['config']->set('passkey.handoff.enabled', true);
        $app['config']->set('passkey.handoff.completer', TestHandoff::class);
        $app['config']->set('passkey.handoff.clients', ['web' => 'https://web.example/done']);
        $app['config']->set('passkey.handoff.native_clients', ['android']);
        $app['config']->set('passkey.endpoints', ['enroll' => 'https://app.example/passkeys/add', 'manage' => 'https://app.example/passkeys']);
        $app['config']->set('passkey.algorithms', [-7, -257]);
    }

    public function test_the_passkey_endpoints_document_is_served(): void
    {
        $this->get('/.well-known/passkey-endpoints')->assertOk()
            ->assertHeader('Content-Type', 'application/json')
            ->assertExactJson([
                'enroll' => 'https://app.example/passkeys/add',
                'manage' => 'https://app.example/passkeys',
                'capabilities' => ['pubKeyCredParams' => [['type' => 'public-key', 'alg' => -7], ['type' => 'public-key', 'alg' => -257]]],
            ]);
    }

    public function test_the_stores_use_the_prefixed_tables(): void
    {
        $user = $this->user();
        $device = $this->enroll($user);
        $this->signOut();

        $this->signIn($device)->assertOk();
        $this->assertAuthenticatedAs($user);
        self::assertSame(1, (int) $this->app['db']->connection()->getPdo()->query('SELECT COUNT(*) FROM px_passkeys')->fetchColumn());
    }

    public function test_the_android_app_origin_is_allowed_and_its_association_is_served(): void
    {
        $this->getJson('/.well-known/assetlinks.json')->assertOk()
            ->assertJsonPath('0.target.package_name', 'nl.example.app')
            ->assertJsonPath('0.target.sha256_cert_fingerprints.0', self::FINGERPRINT)
            ->assertJsonPath('0.relation', ['delegate_permission/common.get_login_creds']);
        $this->getJson('/.well-known/apple-app-site-association')->assertOk()
            ->assertExactJson(['webcredentials' => ['apps' => ['A1B2C3D4E5.nl.example.app']]]);

        $user = $this->user();
        $device = new SoftPasskey;
        $origin = WellKnown::androidOrigin(self::FINGERPRINT);
        $options = $this->actingAs($user)->postJson('/passkey/register/options')->json();
        $this->actingAs($user)->postJson('/passkey/register/verify', [
            'ceremony' => $options['ceremony'],
            'credential' => $device->register($options['publicKey'], $origin),
        ])->assertCreated();
    }

    public function test_the_desktop_handoff_issues_a_code_and_redeems_it_once(): void
    {
        $user = $this->user();

        $redirect = $this->actingAs($user)
            ->postJson('/passkey/handoff/authorize', ['challenge' => self::CHALLENGE, 'port' => 51234, 'state' => self::STATE])
            ->assertOk()->json('redirect');
        self::assertStringStartsWith('http://127.0.0.1:51234/callback?code=', $redirect);
        parse_str((string) parse_url($redirect, PHP_URL_QUERY), $query);
        self::assertSame(self::STATE, $query['state']);
        $this->signOut();

        // The desktop app has no session: the code and the verifier are all it presents.
        $this->postJson('/passkey/handoff/exchange', ['code' => $query['code'], 'code_verifier' => self::VERIFIER])
            ->assertOk()
            ->assertHeader('Cache-Control', 'no-store, private')
            ->assertExactJson(['token' => "desktop-session-of-{$user->id}", 'approvedBy' => 'ada@example.com']);

        $this->postJson('/passkey/handoff/exchange', ['code' => $query['code'], 'code_verifier' => self::VERIFIER])
            ->assertStatus(400)->assertJsonPath('error.code', 'invalid_handoff');
    }

    public function test_a_web_client_gets_its_code_at_the_configured_address_and_redeems_it_with_its_name(): void
    {
        $user = $this->user();

        $redirect = $this->actingAs($user)
            ->postJson('/passkey/handoff/authorize', ['challenge' => self::CHALLENGE, 'client' => 'web', 'state' => self::STATE])
            ->assertOk()->json('redirect');
        self::assertStringStartsWith('https://web.example/done?code=', $redirect);
        parse_str((string) parse_url($redirect, PHP_URL_QUERY), $query);
        self::assertSame(self::STATE, $query['state']);
        $this->signOut();

        // The completer is told whom the code is for, when it approves and when it issues.
        $this->postJson('/passkey/handoff/exchange', ['code' => $query['code'], 'code_verifier' => self::VERIFIER, 'client' => 'web'])
            ->assertOk()->assertJsonPath('token', "web-session-of-{$user->id}")->assertJsonPath('approvedFor', 'web');
        $this->postJson('/passkey/handoff/exchange', ['code' => $query['code'], 'code_verifier' => self::VERIFIER, 'client' => 'web'])
            ->assertStatus(400)->assertJsonPath('error.code', 'invalid_handoff');
    }

    public function test_a_native_client_gets_the_code_itself_and_redeems_it_once_with_its_name(): void
    {
        $user = $this->user();
        TestHandoff::$approvals = [];

        $response = $this->actingAs($user)
            ->postJson('/passkey/handoff/authorize', ['challenge' => self::CHALLENGE, 'client' => 'android'])
            ->assertOk()->assertHeader('Cache-Control', 'no-store, private');
        $code = (string) $response->json('code');
        $response->assertExactJson(['code' => $code]);
        self::assertSame(['android'], TestHandoff::$approvals);
        $this->signOut();

        $this->postJson('/passkey/handoff/exchange', ['code' => $code, 'code_verifier' => self::VERIFIER, 'client' => 'android'])
            ->assertOk()->assertJsonPath('token', "android-session-of-{$user->id}")->assertJsonPath('approvedFor', 'android');
        $this->postJson('/passkey/handoff/exchange', ['code' => $code, 'code_verifier' => self::VERIFIER, 'client' => 'android'])
            ->assertStatus(400)->assertJsonPath('error.code', 'invalid_handoff');
    }

    public function test_a_native_code_is_no_web_or_loopback_code_and_the_reverse(): void
    {
        $user = $this->user();
        $issue = function (array $target) use ($user): string {
            $answer = $this->actingAs($user)
                ->postJson('/passkey/handoff/authorize', ['challenge' => self::CHALLENGE] + $target)->assertOk()->json();
            $this->signOut();
            if (isset($answer['code'])) {
                return (string) $answer['code'];
            }
            parse_str((string) parse_url($answer['redirect'], PHP_URL_QUERY), $query);

            return (string) $query['code'];
        };
        $refused = function (string $code, ?string $client, string $verifier = self::VERIFIER): void {
            $this->postJson('/passkey/handoff/exchange', array_filter(['code' => $code, 'code_verifier' => $verifier, 'client' => $client]))
                ->assertStatus(400)->assertJsonPath('error.code', 'invalid_handoff');
        };

        foreach ([null, 'web', 'nobody'] as $client) {
            $native = $issue(['client' => 'android']);
            $refused($native, $client);
            // Spent by the failed attempt.
            $refused($native, 'android');
        }
        $refused($issue(['client' => 'android']), 'android', str_repeat('a', 43));
        $refused($issue(['client' => 'web', 'state' => self::STATE]), 'android');
        $refused($issue(['port' => 51234, 'state' => self::STATE]), 'android');
    }

    public function test_a_native_client_takes_no_port_and_no_state(): void
    {
        $user = $this->user();
        TestHandoff::$approvals = [];
        foreach ([
            ['port' => 51234],
            ['state' => self::STATE],
            ['challenge' => 'short'],
            ['challenge' => ['x']],
        ] as $extra) {
            $this->actingAs($user)
                ->postJson('/passkey/handoff/authorize', $extra + ['challenge' => self::CHALLENGE, 'client' => 'android'])
                ->assertStatus(422)->assertJsonPath('error.code', 'invalid_request');
        }
        $this->actingAs($user)->postJson('/passkey/handoff/deny', ['client' => 'android', 'state' => self::STATE])
            ->assertStatus(422);
        self::assertSame([], TestHandoff::$approvals);
        $this->assertDatabaseCount('passkey_challenges', 0);
    }

    public function test_a_wrong_native_client_list_stops_the_application(): void
    {
        config()->set('passkey.handoff.native_clients', ['web']);

        $this->expectException(InvalidArgumentException::class);
        (new PasskeyServiceProvider($this->app))->boot();
    }

    public function test_a_code_is_bound_to_the_client_it_was_issued_for(): void
    {
        $user = $this->user();
        $code = function (array $target) use ($user): string {
            $redirect = $this->actingAs($user)
                ->postJson('/passkey/handoff/authorize', ['challenge' => self::CHALLENGE, 'state' => self::STATE] + $target)
                ->assertOk()->json('redirect');
            $this->signOut();
            parse_str((string) parse_url($redirect, PHP_URL_QUERY), $query);

            return (string) $query['code'];
        };
        $refused = function (array $body): void {
            $this->postJson('/passkey/handoff/exchange', $body)
                ->assertStatus(400)->assertJsonPath('error.code', 'invalid_handoff');
        };

        $web = $code(['client' => 'web']);
        $refused(['code' => $web, 'code_verifier' => self::VERIFIER]);
        $refused(['code' => $web, 'code_verifier' => self::VERIFIER, 'client' => 'web']);

        $loopback = $code(['port' => 51234]);
        $refused(['code' => $loopback, 'code_verifier' => self::VERIFIER, 'client' => 'web']);
        $refused(['code' => $loopback, 'code_verifier' => self::VERIFIER]);

        $notText = $code(['client' => 'web']);
        $refused(['code' => $notText, 'code_verifier' => self::VERIFIER, 'client' => ['web']]);
    }

    public function test_handoff_authorization_needs_exactly_one_of_port_and_client(): void
    {
        $user = $this->user();
        foreach ([
            'both' => ['port' => 51234, 'client' => 'web'],
            'neither' => [],
            'an unknown client' => ['client' => 'nobody'],
            'a client that is not text' => ['client' => ['web']],
            'an address as client' => ['client' => 'https://web.example/done'],
        ] as $label => $target) {
            $this->actingAs($user)
                ->postJson('/passkey/handoff/authorize', ['challenge' => self::CHALLENGE, 'state' => self::STATE] + $target)
                ->assertStatus(422)->assertJsonPath('error.code', 'invalid_request');
        }
        $this->assertDatabaseCount('passkey_challenges', 0);
    }

    public function test_the_application_is_not_asked_about_a_request_that_gets_no_code(): void
    {
        $user = $this->user();
        TestHandoff::$approvals = [];
        foreach ([
            ['client' => 'nobody'],
            ['port' => 80],
            ['port' => 65536],
            ['port' => 51234, 'challenge' => 'short'],
        ] as $body) {
            $this->actingAs($user)
                ->postJson('/passkey/handoff/authorize', $body + ['challenge' => self::CHALLENGE, 'state' => self::STATE])
                ->assertStatus(422);
        }
        self::assertSame([], TestHandoff::$approvals);

        $this->actingAs($user)->postJson('/passkey/handoff/authorize', ['challenge' => self::CHALLENGE, 'client' => 'web', 'state' => self::STATE])->assertOk();
        $this->actingAs($user)->postJson('/passkey/handoff/authorize', ['challenge' => self::CHALLENGE, 'port' => 51234, 'state' => self::STATE])->assertOk();
        self::assertSame(['web', null], TestHandoff::$approvals);
    }

    public function test_a_declined_web_client_is_sent_to_its_configured_address_without_a_code(): void
    {
        $user = $this->user();

        $this->actingAs($user)
            ->postJson('/passkey/handoff/deny', ['client' => 'web', 'state' => self::STATE, 'redirect' => 'https://evil.example/'])
            ->assertOk()->assertExactJson(['redirect' => 'https://web.example/done?error=denied&state='.self::STATE]);

        foreach ([
            ['client' => 'nobody', 'state' => self::STATE],
            ['client' => ['web'], 'state' => self::STATE],
            ['client' => 'web'],
            ['client' => 'web', 'state' => 'short'],
            ['state' => self::STATE],
        ] as $body) {
            $this->actingAs($user)->postJson('/passkey/handoff/deny', $body)
                ->assertStatus(422)->assertJsonPath('error.code', 'invalid_request');
        }
        $this->assertDatabaseCount('passkey_challenges', 0);
    }

    public function test_a_guest_cannot_ask_for_the_refusal_address(): void
    {
        $this->postJson('/passkey/handoff/deny', ['client' => 'web', 'state' => self::STATE])->assertUnauthorized();
    }

    public function test_a_return_address_sent_by_the_caller_is_ignored(): void
    {
        $redirect = $this->actingAs($this->user())
            ->postJson('/passkey/handoff/authorize', [
                'challenge' => self::CHALLENGE, 'client' => 'web', 'state' => self::STATE,
                'redirect_uri' => 'https://evil.example/', 'redirect' => 'https://evil.example/',
            ])->assertOk()->json('redirect');

        self::assertStringStartsWith('https://web.example/done?code=', $redirect);
    }

    public function test_the_application_does_not_start_with_a_wrong_return_address(): void
    {
        config()->set('passkey.handoff.clients', ['web' => 'http://web.example/done']);

        $this->expectException(InvalidArgumentException::class);
        (new PasskeyServiceProvider($this->app))->boot();
    }

    public function test_a_code_is_worthless_without_the_verifier(): void
    {
        $redirect = $this->actingAs($this->user())
            ->postJson('/passkey/handoff/authorize', ['challenge' => self::CHALLENGE, 'port' => 51234, 'state' => self::STATE])
            ->json('redirect');
        parse_str((string) parse_url($redirect, PHP_URL_QUERY), $query);

        $this->postJson('/passkey/handoff/exchange', ['code' => $query['code'], 'code_verifier' => str_repeat('a', 43)])->assertStatus(400);
        $this->postJson('/passkey/handoff/exchange', ['code' => $query['code']])->assertStatus(400);
        $this->postJson('/passkey/handoff/exchange', ['code' => $query['code'], 'code_verifier' => self::VERIFIER])->assertStatus(400);
    }

    public function test_a_guest_gets_no_handoff_code(): void
    {
        $this->postJson('/passkey/handoff/authorize', ['challenge' => self::CHALLENGE, 'port' => 51234, 'state' => self::STATE])
            ->assertUnauthorized();
        $this->assertDatabaseCount('passkey_challenges', 0);
    }

    public function test_the_application_can_refuse_to_hand_over_and_bad_requests_get_no_code(): void
    {
        $blocked = $this->user('Blocked');
        $this->actingAs($blocked)
            ->postJson('/passkey/handoff/authorize', ['challenge' => self::CHALLENGE, 'port' => 51234, 'state' => self::STATE])
            ->assertStatus(401);

        $user = $this->user();
        foreach ([
            ['challenge' => self::CHALLENGE, 'port' => '51234', 'state' => self::STATE],
            ['challenge' => self::CHALLENGE, 'port' => 80, 'state' => self::STATE],
            ['challenge' => 'short', 'port' => 51234, 'state' => self::STATE],
            ['challenge' => self::CHALLENGE, 'port' => 51234],
        ] as $body) {
            $this->actingAs($user)->postJson('/passkey/handoff/authorize', $body)->assertStatus(422);
        }
        $this->assertDatabaseCount('passkey_challenges', 0);
    }
}

final class TestHandoff implements CompletesHandoff
{
    /** @var list<string|null> The client of every approval that reached the application. */
    public static array $approvals = [];

    public function approve(Request $request, Authenticatable $user, ?string $client = null): array
    {
        if ($user->name === 'Blocked') {
            throw PasskeyException::invalidPasskey();
        }
        self::$approvals[] = $client;

        return ['approvedBy' => $user->email] + ($client === null ? [] : ['approvedFor' => $client]);
    }

    public function complete(Request $request, HandoffGrant $grant): array
    {
        // The kind of session follows from whom the code was issued for.
        $kind = $grant->client ?? 'desktop';

        return ['token' => "{$kind}-session-of-{$grant->userId}", 'approvedBy' => $grant->context['approvedBy']]
            + ($grant->client === null ? [] : ['approvedFor' => $grant->context['approvedFor']]);
    }
}
