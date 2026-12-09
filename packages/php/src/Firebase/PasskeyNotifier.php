<?php

declare(strict_types=1);

namespace Jw1980\Passkey\Firebase;

use Jw1980\Passkey\StoredPasskey;

/**
 * Tells the account holder, out of band (normally by e-mail), that a passkey was added or that
 * their passkeys were revoked. NIST SP 800-63B-4 asks for such a notification whenever an
 * authenticator is bound to an account; the hub sends it on every registration.
 *
 * An implementation throws when the message could not be handed over. The hub then removes the
 * new passkey again, so a passkey never counts as a factor without the holder having been told.
 * Never put the credential's public key or ID in the message; the name and time are enough.
 */
interface PasskeyNotifier
{
    /** A passkey was bound to the account of `$identity`. */
    public function passkeyAdded(FirebaseIdentity $identity, StoredPasskey $passkey): void;

    /** Every passkey of `$uid` was revoked after an account recovery; `$count` may be 0. */
    public function passkeysRevoked(string $uid, int $count): void;
}
