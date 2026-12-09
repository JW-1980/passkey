<?php

declare(strict_types=1);

namespace Jw1980\Passkey\Tests\Laravel;

use Illuminate\Support\Facades\Event;
use Jw1980\Passkey\Contracts\ChallengeStore;
use Jw1980\Passkey\Contracts\CredentialStore;
use Jw1980\Passkey\Laravel\Contracts\ResolvesPasskeyUser;
use Jw1980\Passkey\Laravel\Events\PasskeyRejected;
use Jw1980\Passkey\PasskeyServer;
use Jw1980\Passkey\RelyingParty;
use Jw1980\Passkey\Tests\Support\SoftPasskey;

/** Session mode with `passkey.registration.enabled` off. */
final class RegistrationSwitchTest extends TestCase
{
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);
        $app['config']->set('passkey.registration.enabled', $this->name() === 'test_any_value_other_than_true_switches_registration_off' ? 'true ' : false);
    }

    public function test_registration_is_refused_with_the_documented_code_and_nothing_is_stored(): void
    {
        Event::fake([PasskeyRejected::class]);
        $user = $this->user();

        $this->actingAs($user)->postJson('/passkey/register/options')
            ->assertForbidden()->assertExactJson(['error' => ['code' => 'registration_disabled', 'message' => 'Adding a passkey is not available.']]);
        $this->actingAs($user)->postJson('/passkey/register/verify', ['ceremony' => 'x', 'credential' => ['id' => 'x']])
            ->assertForbidden()->assertJsonPath('error.code', 'registration_disabled');

        self::assertSame(0, $this->app['db']->table('passkey_challenges')->count());
        self::assertSame(0, $this->app['db']->table('passkeys')->count());
        Event::assertDispatchedTimes(PasskeyRejected::class, 2);
    }

    public function test_a_guest_learns_nothing_about_the_switch(): void
    {
        $this->postJson('/passkey/register/options')->assertUnauthorized();
    }

    public function test_passkeys_that_exist_keep_signing_in_and_can_be_managed(): void
    {
        // Registered while registration was still allowed: an open server on the same stores.
        $user = $this->user();
        $open = new PasskeyServer(
            $this->app->make(RelyingParty::class), $this->app->make(CredentialStore::class),
            $this->app->make(ChallengeStore::class), str_repeat('s', 32),
        );
        $account = $this->app->make(ResolvesPasskeyUser::class)->resolve($user);
        $device = new SoftPasskey;
        $ceremony = $open->beginRegistration($account);
        $open->finishRegistration($ceremony->id, $device->register($ceremony->publicKey, self::ORIGIN), $account);

        $this->signIn($device)->assertOk();
        $id = $this->actingAs($user)->getJson('/passkey/passkeys')->assertOk()->json('passkeys.0.id');
        $this->actingAs($user)->patchJson("/passkey/passkeys/{$id}", ['name' => 'Renamed'])->assertOk();
        $this->actingAs($user)->postJson('/passkey/register/options')->assertForbidden();
        $this->actingAs($user)->deleteJson("/passkey/passkeys/{$id}")->assertNoContent();
    }

    public function test_any_value_other_than_true_switches_registration_off(): void
    {
        $this->actingAs($this->user())->postJson('/passkey/register/options')->assertForbidden()->assertJsonPath('error.code', 'registration_disabled');
    }
}
