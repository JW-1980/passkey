<?php

declare(strict_types=1);

namespace Jw1980\Passkey\Laravel\Contracts;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Http\Request;
use Jw1980\Passkey\Laravel\SessionLogin;

/**
 * Whether the signed-in person has just shown who they are, so that the session routes may add or
 * remove a passkey (PK-04). Bind your own in the container when the application knows other proofs
 * than the default, for example the code of its own authenticator app, or has a custom
 * `passkey.login` (the default reads what {@see SessionLogin} records).
 */
interface ConfirmsStepUp
{
    public const REGISTER = 'register';

    public const DELETE = 'delete';

    /**
     * False refuses with `reauthentication_required`.
     *
     * @param  self::REGISTER|self::DELETE  $action
     */
    public function confirmed(Request $request, Authenticatable $account, string $action): bool;
}
