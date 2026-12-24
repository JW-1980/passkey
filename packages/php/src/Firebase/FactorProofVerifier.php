<?php

declare(strict_types=1);

namespace Jw1980\Passkey\Firebase;

/**
 * A proof of a second factor that the application knows and the library does not, for example the
 * code of the application's own authenticator app (PK-01).
 *
 * The hub demands a fresh second factor before it deletes a passkey and before it adds a passkey to
 * an account that has none. A passkey sign-in (also a re-confirmation) and Firebase multi-factor
 * authentication count by themselves. Any other factor counts only when this verifier says so.
 * Without a verifier nothing else counts.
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
