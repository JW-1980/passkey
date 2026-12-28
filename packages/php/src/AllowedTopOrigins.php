<?php

declare(strict_types=1);

namespace Jw1980\Passkey;

use InvalidArgumentException;
use Webauthn\CeremonyStep\TopOriginValidator;

/**
 * The pages that may embed a passkey ceremony in a cross-origin frame (PK-07).
 *
 * @internal
 */
final class AllowedTopOrigins implements TopOriginValidator
{
    /** @param list<string> $origins */
    public function __construct(private readonly array $origins) {}

    public function validate(string $topOrigin): void
    {
        if (! in_array($topOrigin, $this->origins, true)) {
            throw new InvalidArgumentException('This page may not embed a passkey prompt.');
        }
    }
}
