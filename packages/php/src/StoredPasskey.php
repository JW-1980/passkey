<?php

declare(strict_types=1);

namespace Jw1980\Passkey;

use DateTimeImmutable;
use DateTimeZone;

/** One registered passkey: the public half only. All binary fields are raw bytes. */
final class StoredPasskey
{
    /** @param list<string> $transports */
    public function __construct(
        public readonly string $credentialId,
        public readonly string $userId,
        public readonly string $userHandle,
        public readonly string $publicKey,
        public readonly int $counter,
        public readonly array $transports,
        public readonly string $aaguid,
        public readonly bool $backupEligible,
        public readonly bool $backedUp,
        public readonly string $attestationType,
        public readonly string $name,
        public readonly DateTimeImmutable $createdAt,
        public readonly ?DateTimeImmutable $lastUsedAt,
        /**
         * The COSE signature algorithm of the key (-7 ES256, -257 RS256, -49 ML-DSA-65, ...). Null for a
         * passkey stored before the algorithm was recorded: unknown, not a default.
         */
        public readonly ?int $algorithm = null,
    ) {}

    /** The credential ID as clients address it (base64url). */
    public function id(): string
    {
        return Base64Url::encode($this->credentialId);
    }

    /**
     * What a client may know about the passkey. No key material.
     *
     * `aaguid` identifies the authenticator model or passkey provider (for example a password manager),
     * so the interface can show a provider name and icon; null when the authenticator sent the nil
     * AAGUID (all zeros), which says nothing. The library ships no AAGUID-to-name list: no maintained
     * list is available offline, and a stale list would show wrong names.
     *
     * @return array{id: string, name: string, createdAt: string, lastUsedAt: ?string, synced: bool, transports: list<string>, aaguid: ?string}
     */
    public function toSummary(): array
    {
        $utc = new DateTimeZone('UTC');

        return [
            'id' => $this->id(),
            'name' => $this->name,
            'createdAt' => $this->createdAt->setTimezone($utc)->format('Y-m-d\TH:i:s\Z'),
            'lastUsedAt' => $this->lastUsedAt?->setTimezone($utc)->format('Y-m-d\TH:i:s\Z'),
            'synced' => $this->backupEligible,
            'transports' => $this->transports,
            'aaguid' => $this->providerAaguid(),
        ];
    }

    /** The AAGUID in lower-case RFC 4122 form, or null for the nil AAGUID or an unreadable value. */
    public function providerAaguid(): ?string
    {
        $aaguid = strtolower($this->aaguid);
        if (preg_match('/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/', $aaguid) !== 1
            || $aaguid === '00000000-0000-0000-0000-000000000000') {
            return null;
        }

        return $aaguid;
    }
}
