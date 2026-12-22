<?php

declare(strict_types=1);

namespace Jw1980\Passkey\Handoff;

/**
 * A redeemed handoff code: the account that approved, what the application attached when it did,
 * and for whom the code was issued.
 */
final class HandoffGrant
{
    /**
     * @param  array<string, mixed>  $context
     * @param  string|null  $client  The configured web or native client the code was issued for;
     *                               null for the desktop app (loopback). Issue the session for this
     *                               one only.
     */
    public function __construct(
        public readonly string $userId,
        public readonly array $context,
        public readonly ?string $client = null,
    ) {}
}
