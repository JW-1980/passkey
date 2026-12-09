<?php

declare(strict_types=1);

namespace Jw1980\Passkey\Laravel\Events;

/** Every passkey of an account was revoked after an account recovery; `count` may be 0. */
final class PasskeysRevoked
{
    public function __construct(public readonly string $userId, public readonly int $count) {}
}
