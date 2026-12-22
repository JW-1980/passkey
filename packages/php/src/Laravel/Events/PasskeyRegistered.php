<?php

declare(strict_types=1);

namespace Jw1980\Passkey\Laravel\Events;

use Jw1980\Passkey\Laravel\EventNotifier;
use Jw1980\Passkey\StoredPasskey;

/**
 * A passkey was added to an account. `proof` says how the person proved themselves first in
 * Firebase mode (`passkey`, `reauthentication`, `reauthentication-mfa`, `password-automatic`); null on the session routes,
 * where the application's own middleware decides that (`session` when the bound PasskeyNotifier is
 * the {@see EventNotifier}).
 */
final class PasskeyRegistered
{
    public function __construct(public readonly StoredPasskey $passkey, public readonly ?string $proof = null) {}
}
