<?php

declare(strict_types=1);

namespace Jw1980\Passkey\Firebase;

/**
 * A proof of a second factor that the application knows and the library does not, for example the
 * code of the application's own authenticator app (PK-01).
 *
 * The hub demands a fresh second factor before it deletes a passkey and before it adds a passkey to
 * an account that has none. A passkey sign-in counts by itself, as does Firebase multi-factor
 * authentication on an account with a factor older than its first passkey. Any other factor counts
 * only when this verifier says so.
 *
 * **With a verifier, its proof alone adds the first passkey of an account** (not Firebase MFA, not
 * `first_passkey_after_sign_in`): anyone with the password can enrol a Firebase factor. Return false
 * for an account for which the application knows no factor; the request then answers
 * `second_factor_required`, and the application has to offer a way to set one up that a password
 * alone does not allow. `verify()` is not asked when the request carries no field of its own (at
 * the registration: beside `idToken`, `ceremony` and `credential`).
 *
 * **Guesses must be counted per uid, over {@see REGISTER} and {@see DELETE} together, with a lock
 * that gets longer**: a six-digit code falls to someone with the password who may keep trying.
 * {@see FirebasePasskeys} enforces this with the rate limiter it requires beside a verifier (5 calls
 * in 15 minutes, 20 in a day, then `too_many_requests`). A verifier that is also used elsewhere
 * keeps its own counter over all of its uses.
 *
 * `verify()` is called once, at the moment the change takes effect: after the new credential is
 * verified and before it is stored, or just before the passkey is removed. A single-use proof can
 * therefore be consumed inside it. Return true only for a proof that is fresh, issued for this uid
 * and for this action; a proof for adding must not remove, and the reverse. When the verifier cannot
 * decide (its service is down) it throws: the request then answers 503 and nothing changes.
 */
interface FactorProofVerifier
{
    public const REGISTER = 'register';

    public const DELETE = 'delete';

    /**
     * @param  self::REGISTER|self::DELETE  $action
     * @param  string|null  $credentialId  base64url of the passkey to remove; null when adding one
     * @param  array<array-key, mixed>  $proof  the `proof` object of the request, as the client sent it
     */
    public function verify(FirebaseIdentity $identity, string $action, ?string $credentialId, array $proof): bool;
}
