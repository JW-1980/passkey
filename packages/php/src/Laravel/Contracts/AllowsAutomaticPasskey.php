<?php

declare(strict_types=1);

namespace Jw1980\Passkey\Laravel\Contracts;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Http\Request;

/**
 * The application's proof for an automatic passkey (WebAuthn conditional create) on the session
 * routes. Such a passkey is made without a prompt and may carry neither user presence nor user
 * verification, so the sign-in before it is the only proof, and only the application knows what it
 * was. Bind an implementation in the container; without one, `automatic` is refused.
 *
 * Asked on `register/options` and again on `register/verify`, before anything is stored.
 */
interface AllowsAutomaticPasskey
{
    /**
     * Identifies the sign-in that allows this account an automatic passkey now, or null when none
     * does. Allow only a password sign-in of this browser session of a few minutes ago at most (not
     * a passkey, a handoff or an account recovery), and nothing else the application's own rules
     * forbid. Check that the sign-in you remember is one of `$account` (a session can outlive a
     * change of account), and return null when `$request->hasSession()` is false if your proof lives
     * in the session.
     *
     * The value names that one sign-in, for example the session ID, the account and the time of the
     * password sign-in: `register/verify` needs the same value as `register/options` had, so a
     * ceremony cannot be finished on the proof of another sign-in. It is stored only as a SHA-256
     * digest and never sent to the client. Throwing refuses the request; on `register/verify` the
     * ceremony is used up then and nothing is stored.
     */
    public function automaticPasskeyProof(Request $request, Authenticatable $account): ?string;
}
