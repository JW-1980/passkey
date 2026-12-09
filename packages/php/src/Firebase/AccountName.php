<?php

declare(strict_types=1);

namespace Jw1980\Passkey\Firebase;

/** What a {@see ResolvesAccountName} answers: the two texts of the passkey prompt. */
final class AccountName
{
    /**
     * @param  string  $name  What tells accounts apart in the passkey picker (`user.name`).
     * @param  string|null  $displayName  The person's name (`user.displayName`); null: the same as `$name`.
     */
    public function __construct(
        public readonly string $name,
        public readonly ?string $displayName = null,
    ) {}
}
