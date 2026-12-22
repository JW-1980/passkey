<?php

declare(strict_types=1);

namespace Jw1980\Passkey\Contracts;

use Jw1980\Passkey\StoredPasskey;

/**
 * Tells the account holder, through a channel independent of the request (an e-mail, an audit
 * entry), that a passkey was added or removed. NIST SP 800-63B-4 §4.1.2 requires such a
 * notification when an authenticator is bound; boekhouderv3 decisions PK-AUDIT-B1 and PK-AUDIT-B4
 * require an e-mail and an audit entry.
 *
 * Implementations should hand the work to a queue: {@see passkeyAdded()} runs inside the
 * registration request, after the credential and the proof are verified and **before** the passkey
 * is stored. When it throws, nothing is stored and the registration fails (503), so a passkey never
 * counts as a factor without its notification. Never put the credential's public key in the
 * message; the name and time are enough.
 */
interface PasskeyNotifier
{
    /**
     * @param  string  $proof  How the person proved themselves before adding it: `passkey` (an
     *                         existing passkey of the account), `reauthentication` (a fresh
     *                         sign-in), `password-automatic` (an automatic passkey right after a password
     *                         sign-in, WebAuthn conditional create; Firebase hub and session routes),
     *                         `reauthentication-mfa` (a fresh sign-in with a second factor) or `session`
     *                         (the Laravel session routes: the application's own middleware decided).
     */
    public function passkeyAdded(string $userId, StoredPasskey $passkey, string $proof): void;

    /**
     * Runs after the passkey was removed. A failure here is logged, not reported to the client:
     * the removal itself has happened.
     *
     * @param  string  $credentialId  base64url
     */
    public function passkeyRemoved(string $userId, string $credentialId): void;

    /** Every passkey of `$userId` was revoked after an account recovery; `$count` may be 0. */
    public function passkeysRevoked(string $userId, int $count): void;
}
