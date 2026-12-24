<?php

declare(strict_types=1);

namespace Jw1980\Passkey\Tests\Laravel;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Event;
use Jw1980\Passkey\Contracts\PasskeyNotifier;
use Jw1980\Passkey\Laravel\Contracts\ConfirmsStepUp;
use Jw1980\Passkey\Laravel\Events\PasskeyDeleted;
use Jw1980\Passkey\Laravel\SessionLogin;
use Jw1980\Passkey\PasskeyServer;
use Jw1980\Passkey\Tests\Support\RecordingNotifier;
use Jw1980\Passkey\Tests\Support\SoftPasskey;
use Jw1980\Passkey\Tests\Support\TestUser;

/** PK-04: the session routes add and remove only after a fresh confirmation. */
class StepUpTest extends TestCase
{
    private function passkeyCount(TestUser $user): int
    {
        return count($this->app->make(PasskeyServer::class)->passkeys((string) $user->getAuthIdentifier()));
    }

    /** @param array<string, mixed> $session */
    private function signedInWith(TestUser $user, array $session): static
    {
        $this->flushSession();
        $this->be($user);

        return $this->withSession($session);
    }

    private function passwordConfirmed(int $ago = 0): array
    {
        return ['auth.password_confirmed_at' => time() - $ago];
    }

    private function passkeyConfirmed(string $userId, int $ago = 0): array
    {
        return [SessionLogin::CONFIRMED_AT => time() - $ago, SessionLogin::CONFIRMED_BY => $userId];
    }

    public function test_a_session_without_confirmation_cannot_add_a_passkey(): void
    {
        $user = $this->user();
        foreach ([[], $this->passwordConfirmed(601), $this->passkeyConfirmed('999')] as $session) {
            $this->signedInWith($user, $session)->postJson('/passkey/register/options')
                ->assertForbidden()->assertJsonPath('error.code', 'reauthentication_required');
        }
        $this->signedInWith($user, $this->passwordConfirmed())->postJson('/passkey/register/options')->assertOk();
    }

    public function test_the_confirmation_is_checked_again_when_the_passkey_is_stored(): void
    {
        $user = $this->user();
        $device = new SoftPasskey;
        $options = $this->signedInWith($user, $this->passwordConfirmed())->postJson('/passkey/register/options')->assertOk()->json();
        $this->signedInWith($user, [])->postJson('/passkey/register/verify', [
            'ceremony' => $options['ceremony'],
            'credential' => $device->register($options['publicKey'], self::ORIGIN),
        ])->assertForbidden()->assertJsonPath('error.code', 'reauthentication_required');
        self::assertSame(0, $this->passkeyCount($user));
    }

    public function test_the_password_alone_neither_removes_nor_adds_beside_an_existing_passkey(): void
    {
        $user = $this->user();
        $this->enroll($user);
        $id = $this->app->make(PasskeyServer::class)->passkeys((string) $user->getAuthIdentifier())[0]->id();

        foreach ([[], $this->passwordConfirmed(), $this->passkeyConfirmed((string) $user->getAuthIdentifier(), 601)] as $session) {
            $this->signedInWith($user, $session)->deleteJson("/passkey/passkeys/{$id}")
                ->assertForbidden()->assertJsonPath('error.code', 'reauthentication_required');
            $this->signedInWith($user, $session)->postJson('/passkey/register/options')->assertForbidden();
        }
        self::assertSame(1, $this->passkeyCount($user));
    }

    public function test_a_passkey_confirmation_allows_removal_and_the_holder_is_told_once(): void
    {
        $notifier = new RecordingNotifier;
        $this->app->instance(PasskeyNotifier::class, $notifier);
        $user = $this->user();
        $device = $this->enroll($user);
        $this->signOut();
        $this->flushSession();
        // A real passkey sign-in leaves the confirmation; nothing is put into the session by hand.
        $this->signIn($device)->assertOk();
        Event::fake([PasskeyDeleted::class]);
        $notifier->events = [];
        $id = $this->app->make(PasskeyServer::class)->passkeys((string) $user->getAuthIdentifier())[0]->id();

        $this->deleteJson("/passkey/passkeys/{$id}")->assertNoContent();

        self::assertSame(0, $this->passkeyCount($user));
        self::assertCount(1, $notifier->events);
        Event::assertDispatchedTimes(PasskeyDeleted::class, 1);
    }

    public function test_the_application_may_bring_its_own_rule(): void
    {
        $rule = new class implements ConfirmsStepUp
        {
            /** @var list<string> */
            public array $asked = [];

            public function confirmed(Request $request, Authenticatable $account, string $action): bool
            {
                $this->asked[] = $action;

                return $action === self::REGISTER;
            }
        };
        $this->app->instance(ConfirmsStepUp::class, $rule);
        $user = $this->user();
        $this->signedInWith($user, [])->postJson('/passkey/register/options')->assertOk();
        $this->signedInWith($user, $this->passwordConfirmed())->deleteJson('/passkey/passkeys/AAAA')->assertForbidden();
        self::assertSame(['register', 'delete'], $rule->asked);
    }

    public function test_switched_off_the_session_is_enough(): void
    {
        config(['passkey.step_up.enabled' => false]);
        $this->signedInWith($this->user(), [])->postJson('/passkey/register/options')->assertOk();
    }
}
