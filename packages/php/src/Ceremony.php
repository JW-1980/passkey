<?php

declare(strict_types=1);

namespace Jw1980\Passkey;

/** A started registration or sign-in: what the server sends to the client. */
final class Ceremony
{
    /**
     * @param  array<string, mixed>  $publicKey  WebAuthn options in their JSON form.
     * @param  array<string, mixed>|null  $proof  What the client must prove before the registration is
     *                                            accepted (see `docs/protocol.md`), or null.
     */
    public function __construct(
        public readonly string $id,
        public readonly array $publicKey,
        public readonly ?array $proof = null,
    ) {}

    /** @param array<string, mixed> $proof */
    public function withProof(array $proof): self
    {
        return new self($this->id, $this->publicKey, $proof);
    }

    /** @return array{ceremony: string, publicKey: array<string, mixed>, proof?: array<string, mixed>} */
    public function toArray(): array
    {
        $answer = ['ceremony' => $this->id, 'publicKey' => $this->publicKey];
        if ($this->proof !== null) {
            $answer['proof'] = $this->proof;
        }

        return $answer;
    }
}
