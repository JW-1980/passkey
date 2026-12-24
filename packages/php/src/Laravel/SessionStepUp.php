<?php

declare(strict_types=1);

namespace Jw1980\Passkey\Laravel;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Http\Request;
use Jw1980\Passkey\Laravel\Contracts\ConfirmsStepUp;
use Jw1980\Passkey\Laravel\Contracts\ResolvesPasskeyUser;
use Jw1980\Passkey\PasskeyServer;

/**
 * The default step-up of the session routes, within `passkey.step_up.seconds`:
 *
 * - an account **with** a passkey must have signed in or re-confirmed with one of its passkeys;
 *   the password alone never replaces a passkey;
 * - an account **without** one may also have confirmed its password (Laravel's
 *   `auth.password_confirmed_at`, the `password.confirm` screen).
 */
final class SessionStepUp implements ConfirmsStepUp
{
    public function __construct(
        private readonly PasskeyServer $server,
        private readonly ResolvesPasskeyUser $users,
    ) {}

    public function confirmed(Request $request, Authenticatable $account, string $action): bool
    {
        if (! $request->hasSession()) {
            return false;
        }
        $session = $request->session();
        $userId = $this->users->resolve($account)->id;
        $seconds = max(1, (int) config('passkey.step_up.seconds', 600));
        $fresh = static fn (mixed $at): bool => is_int($at) && $at <= time() && time() - $at <= $seconds;
        if ($session->get(SessionLogin::CONFIRMED_BY) === $userId && $fresh($session->get(SessionLogin::CONFIRMED_AT))) {
            return true;
        }

        return $this->server->passkeys($userId) === [] && $fresh($session->get('auth.password_confirmed_at'));
    }
}
