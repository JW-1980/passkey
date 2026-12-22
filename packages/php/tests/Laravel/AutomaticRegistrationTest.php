<?php

declare(strict_types=1);

namespace Jw1980\Passkey\Tests\Laravel;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Testing\TestResponse;
use Jw1980\Passkey\Contracts\CredentialStore;
use Jw1980\Passkey\Contracts\PasskeyNotifier;
use Jw1980\Passkey\Laravel\Contracts\AllowsAutomaticPasskey;
use Jw1980\Passkey\Laravel\EventNotifier;
use Jw1980\Passkey\Laravel\Events\PasskeyRegistered;
use Jw1980\Passkey\PasskeyServer;
use Jw1980\Passkey\PasskeyUser;
use Jw1980\Passkey\StoredPasskey;
use Jw1980\Passkey\Tests\Support\RecordingNotifier;
use Jw1980\Passkey\Tests\Support\SoftPasskey;
use Jw1980\Passkey\Tests\Support\TestUser;
use PHPUnit\Framework\Attributes\DataProvider;

/** Automatic passkeys (WebAuthn conditional create) on the session routes. */
final class AutomaticRegistrationTest extends TestCase
{
    /** What the application answers; null: this sign-in does not allow it. */
    private ?string $signIn = 'session-1@1000';

    private int $asked = 0;

    private RecordingNotifier $notifier;

    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);
        $app['config']->set('passkey.registration.automatic', true);
    }

    protected function setUp(): void
    {
        parent::setUp();
        $this->notifier = new RecordingNotifier;
        $this->app->instance(PasskeyNotifier::class, $this->notifier);
        $this->app->instance(AllowsAutomaticPasskey::class, new class(function (): ?string {
            $this->asked++;

            return $this->signIn;
        }) implements AllowsAutomaticPasskey
        {

            public function __construct(private readonly \Closure $answer) {}

            public function automaticPasskeyProof(Request $request, Authenticatable $account): ?string
            {
                return ($this->answer)();
            }
        });
    }

    private function startAutomatic(TestUser $user): TestResponse
    {
        return $this->actingAs($user)->postJson('/passkey/register/options', ['automatic' => true]);
    }

    /** @param array<string, mixed> $options */
    private function finishAutomatic(TestUser $user, array $options, int $flags = 0): TestResponse
    {
        return $this->actingAs($user)->postJson('/passkey/register/verify', [
            'ceremony' => $options['ceremony'],
            'credential' => (new SoftPasskey)->register($options['publicKey'], self::ORIGIN, $flags),
        ]);
    }

    private static function assertRefused(TestResponse $response): void
    {
        $response->assertForbidden()->assertExactJson(['error' => [
            'code' => 'automatic_registration_refused',
            'message' => 'A passkey cannot be added automatically.',
        ]]);
    }

    public function test_an_automatic_passkey_needs_neither_presence_nor_verification(): void
    {
        $user = $this->user();

        $options = $this->startAutomatic($user)->assertOk()->json();
        self::assertSame('preferred', $options['publicKey']['authenticatorSelection']['userVerification']);
        self::assertArrayNotHasKey('proof', $options);

        $this->finishAutomatic($user, $options)->assertCreated();

        $this->assertDatabaseCount('passkeys', 1);
        self::assertSame([['added', (string) $user->id, 'password-automatic']], $this->notifier->events);
        self::assertSame(2, $this->asked);
    }

    public function test_the_registered_event_says_password_automatic(): void
    {
        Event::fake([PasskeyRegistered::class]);
        $user = $this->user();

        $this->finishAutomatic($user, $this->startAutomatic($user)->json())->assertCreated();

        Event::assertDispatched(PasskeyRegistered::class, fn (PasskeyRegistered $e): bool => $e->proof === 'password-automatic');
    }

    public function test_the_event_notifier_gets_password_automatic(): void
    {
        $this->app->singleton(PasskeyNotifier::class, EventNotifier::class);
        $seen = [];
        Event::listen(PasskeyRegistered::class, function (PasskeyRegistered $e) use (&$seen): void {
            $seen[] = [DB::table('passkeys')->count(), $e->proof];
        });
        $user = $this->user();

        $this->finishAutomatic($user, $this->startAutomatic($user)->json())->assertCreated();

        self::assertSame([[0, 'password-automatic']], $seen);
    }

    public function test_it_is_refused_when_switched_off_which_is_the_default(): void
    {
        self::assertFalse((require __DIR__.'/../../config/passkey.php')['registration']['automatic']);
        config()->set('passkey.registration.automatic', false);

        self::assertRefused($this->startAutomatic($this->user()));
        self::assertSame(0, $this->asked);
        $this->assertDatabaseCount('passkey_challenges', 0);
    }

    public function test_it_is_refused_without_a_bound_contract(): void
    {
        unset($this->app[AllowsAutomaticPasskey::class]);

        self::assertRefused($this->startAutomatic($this->user()));
        $this->assertDatabaseCount('passkey_challenges', 0);
    }

    public function test_a_wrong_binding_is_a_configuration_error(): void
    {
        $this->app->instance(AllowsAutomaticPasskey::class, new \stdClass);

        $this->errorLogOf(function (): void {
            $this->startAutomatic($this->user())->assertStatus(500)->assertJsonPath('error.code', 'configuration');
        });
    }

    public function test_it_is_refused_when_the_application_has_no_proof(): void
    {
        $user = $this->user();
        foreach ([null, ''] as $none) {
            $this->signIn = $none;
            self::assertRefused($this->startAutomatic($user));
        }
        $this->assertDatabaseCount('passkey_challenges', 0);
    }

    public function test_registration_switched_off_wins(): void
    {
        config()->set('passkey.registration.enabled', false);
        $this->app->forgetInstance(PasskeyServer::class);

        $this->startAutomatic($this->user())->assertForbidden()->assertJsonPath('error.code', 'registration_disabled');
    }

    public function test_an_account_with_a_passkey_is_refused(): void
    {
        $user = $this->user();
        $this->enroll($user);

        $this->startAutomatic($user)->assertStatus(422)->assertJsonPath('error.code', 'invalid_request');
    }

    public function test_the_automatic_field_must_be_a_boolean(): void
    {
        $user = $this->user();
        foreach (['true', 1, 'yes', []] as $value) {
            $this->actingAs($user)->postJson('/passkey/register/options', ['automatic' => $value])
                ->assertStatus(422)->assertJsonPath('error.code', 'invalid_request');
        }
        $this->actingAs($user)->postJson('/passkey/register/options', ['automatic' => false])
            ->assertOk()->assertJsonPath('publicKey.authenticatorSelection.userVerification', 'required');
    }

    public function test_a_proof_that_expired_before_verify_stores_nothing(): void
    {
        $user = $this->user();
        $options = $this->startAutomatic($user)->assertOk()->json();
        $this->signIn = null;

        self::assertRefused($this->finishAutomatic($user, $options));

        $this->assertDatabaseCount('passkeys', 0);
        self::assertSame([], $this->notifier->events);
        // The ceremony is used up.
        $this->signIn = 'session-1@1000';
        $this->finishAutomatic($user, $options)->assertStatus(400)->assertJsonPath('error.code', 'ceremony_expired');
        $this->assertDatabaseCount('passkeys', 0);
    }

    public function test_the_proof_of_another_sign_in_does_not_finish_the_ceremony(): void
    {
        $user = $this->user();
        $options = $this->startAutomatic($user)->assertOk()->json();
        $this->signIn = 'session-2@1001';

        self::assertRefused($this->finishAutomatic($user, $options));
        $this->assertDatabaseCount('passkeys', 0);
    }

    public function test_switching_off_between_options_and_verify_stores_nothing(): void
    {
        $user = $this->user();
        $options = $this->startAutomatic($user)->assertOk()->json();
        config()->set('passkey.registration.automatic', false);

        self::assertRefused($this->finishAutomatic($user, $options));
        $this->assertDatabaseCount('passkeys', 0);
    }

    public function test_a_passkey_added_between_options_and_verify_refuses(): void
    {
        $user = $this->user();
        $options = $this->startAutomatic($user)->assertOk()->json();
        $this->enroll($user);

        $this->finishAutomatic($user, $options)->assertStatus(422)->assertJsonPath('error.code', 'invalid_request');
        $this->assertDatabaseCount('passkeys', 1);
    }

    /** @return iterable<string, array{string}> */
    public static function otherCreationTimes(): iterable
    {
        yield 'the other is older' => ['-1 minute'];
        yield 'the other is newer' => ['+1 minute'];
        yield 'the same second' => ['+0 seconds'];
    }

    #[DataProvider('otherCreationTimes')]
    public function test_of_two_parallel_registrations_the_automatic_one_removes_its_own(string $shift): void
    {
        $user = $this->user();
        // Another request stores its passkey after this one's last check, while the holder is told.
        $store = $this->app->make(CredentialStore::class);
        $this->app->instance(PasskeyNotifier::class, new class($store, $shift) implements PasskeyNotifier
        {
            public function __construct(private readonly CredentialStore $store, private readonly string $shift) {}

            public function passkeyAdded(string $userId, StoredPasskey $passkey, string $proof): void
            {
                $this->store->add(new StoredPasskey(
                    random_bytes(32), $userId, $passkey->userHandle, $passkey->publicKey, 0, [],
                    $passkey->aaguid, false, false, 'none', 'Other', $passkey->createdAt->modify($this->shift), null, $passkey->algorithm,
                ));
            }

            public function passkeyRemoved(string $userId, string $credentialId): void {}

            public function passkeysRevoked(string $userId, int $count): void {}
        });

        $this->finishAutomatic($user, $this->startAutomatic($user)->json())->assertStatus(422);

        self::assertSame(['Other'], DB::table('passkeys')->pluck('name')->all());
    }

    public function test_without_a_notifier_it_is_refused(): void
    {
        unset($this->app[PasskeyNotifier::class]);

        self::assertRefused($this->startAutomatic($this->user()));
        $this->assertDatabaseCount('passkey_challenges', 0);
    }

    public function test_a_notifier_gone_between_options_and_verify_stores_nothing(): void
    {
        $user = $this->user();
        $options = $this->startAutomatic($user)->assertOk()->json();
        unset($this->app[PasskeyNotifier::class]);

        self::assertRefused($this->finishAutomatic($user, $options));
        $this->assertDatabaseCount('passkeys', 0);
    }

    public function test_a_failing_notice_blocks_an_automatic_passkey_also_when_failures_may_pass(): void
    {
        config()->set('passkey.registration.notifier_failure_blocks', false);
        $this->notifier->fail = true;
        $user = $this->user();
        $options = $this->startAutomatic($user)->assertOk()->json();

        $this->errorLogOf(function () use ($user, $options): void {
            $this->finishAutomatic($user, $options)->assertStatus(503)->assertJsonPath('error.code', 'unavailable');
        });
        $this->assertDatabaseCount('passkeys', 0);
    }

    public function test_an_exception_of_the_application_at_verify_uses_up_the_ceremony_and_stores_nothing(): void
    {
        $user = $this->user();
        $options = $this->startAutomatic($user)->assertOk()->json();
        $fail = true;
        $this->app->instance(AllowsAutomaticPasskey::class, new class($fail) implements AllowsAutomaticPasskey
        {
            public function __construct(private bool &$fail) {}

            public function automaticPasskeyProof(Request $request, Authenticatable $account): ?string
            {
                if ($this->fail) {
                    throw new \RuntimeException('directory down');
                }

                return 'session-1@1000';
            }
        });

        $this->finishAutomatic($user, $options)->assertStatus(500);
        $this->assertDatabaseCount('passkeys', 0);
        $fail = false;
        $this->finishAutomatic($user, $options)->assertStatus(400)->assertJsonPath('error.code', 'ceremony_expired');
    }

    public function test_a_user_or_a_purpose_is_refused_on_the_session_routes(): void
    {
        $user = $this->user();
        foreach ([['user' => ['name' => 'ann']], ['user' => null], ['purpose' => 'hub'], ['purpose' => '']] as $extra) {
            foreach ([[], ['automatic' => true]] as $variant) {
                $this->actingAs($user)->postJson('/passkey/register/options', $extra + $variant)
                    ->assertStatus(422)->assertJsonPath('error.code', 'invalid_request');
            }
        }
        $this->assertDatabaseCount('passkey_challenges', 0);
    }

    public function test_an_ordinary_registration_still_requires_user_verification_and_presence(): void
    {
        $user = $this->user();
        foreach ([0, SoftPasskey::UP, SoftPasskey::UV] as $flags) {
            $options = $this->actingAs($user)->postJson('/passkey/register/options')->assertOk()->json();
            // Claiming `automatic` at verify changes nothing: the server's ceremony decides.
            $this->actingAs($user)->postJson('/passkey/register/verify', [
                'ceremony' => $options['ceremony'],
                'credential' => (new SoftPasskey)->register($options['publicKey'], self::ORIGIN, $flags),
                'automatic' => true,
            ])->assertStatus(400)->assertJsonPath('error.code', 'invalid_registration');
        }
        $this->assertDatabaseCount('passkeys', 0);
    }

    public function test_an_automatic_ceremony_started_without_a_proof_does_not_finish_on_the_routes(): void
    {
        $user = $this->user();
        $ceremony = $this->app->make(PasskeyServer::class)->beginRegistration(
            new PasskeyUser((string) $user->id, 'ada@example.com', 'Ada'), automatic: true,
        );

        self::assertRefused($this->finishAutomatic($user, $ceremony->toArray()));
        $this->assertDatabaseCount('passkeys', 0);
    }

    public function test_a_sign_in_with_the_automatic_passkey_still_requires_verification(): void
    {
        $user = $this->user();
        $device = new SoftPasskey;
        $options = $this->startAutomatic($user)->json();
        $this->actingAs($user)->postJson('/passkey/register/verify', [
            'ceremony' => $options['ceremony'],
            'credential' => $device->register($options['publicKey'], self::ORIGIN, 0),
        ])->assertCreated();
        $this->signOut();

        $login = $this->postJson('/passkey/login/options')->assertOk()->json();
        $this->postJson('/passkey/login/verify', [
            'ceremony' => $login['ceremony'],
            'credential' => $device->assert($login['publicKey'], self::ORIGIN, SoftPasskey::UP),
        ])->assertUnauthorized();
    }
}
