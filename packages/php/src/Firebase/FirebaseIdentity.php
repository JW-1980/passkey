<?php

declare(strict_types=1);

namespace Jw1980\Passkey\Firebase;

/**
 * A verified Firebase ID token: who signed in, how and when. Built only by {@see IdTokenVerifier}.
 */
final class FirebaseIdentity
{
    /** @param array<string, mixed> $claims All claims of the token. */
    public function __construct(
        public readonly string $uid,
        public readonly ?string $email,
        public readonly bool $emailVerified,
        public readonly ?string $name,
        public readonly ?string $picture,
        public readonly string $signInProvider,
        public readonly ?string $secondFactor,
        public readonly int $authTime,
        public readonly int $issuedAt,
        public readonly int $expiresAt,
        public readonly array $claims,
        private readonly int $now,
    ) {}

    /**
     * How the hub authenticated a custom-token sign-in (`passkey` or `handoff`), or null for a
     * Firebase method. Trusted only for `sign_in_provider = custom`, because only the holder of the
     * service account key can mint custom tokens.
     */
    public function loginMethod(): ?string
    {
        if ($this->signInProvider !== 'custom') {
            return null;
        }
        $method = $this->claims['login_method'] ?? null;

        return is_string($method) ? $method : null;
    }

    /**
     * The method behind the sign-in, the same vocabulary for every route: `passkey`, `password`,
     * `google.com`, `emailLink`, … For a desktop handoff, the method used in the browser.
     */
    public function method(): string
    {
        $login = $this->loginMethod();
        if ($login === 'passkey') {
            return 'passkey';
        }
        if ($login === 'handoff' && is_string($this->claims['login_via'] ?? null)) {
            return $this->claims['login_via'];
        }

        return $this->signInProvider;
    }

    /**
     * True for a sign-in with a passkey of the hub, also handed off: the only passkeys that count as
     * the account's own factor (PK-01). A passkey Firebase keeps itself is not one of them.
     */
    public function signedInWithHubPasskey(): bool
    {
        $login = $this->loginMethod();

        return $login === 'passkey' || ($login === 'handoff' && ($this->claims['login_via'] ?? null) === 'passkey');
    }

    /**
     * The enrollment ID of the Firebase second factor this sign-in used
     * (`firebase.second_factor_identifier`, the `mfaEnrollmentId` of the account record), or null
     * when the token names none.
     */
    public function secondFactorId(): ?string
    {
        $firebase = $this->claims['firebase'] ?? null;
        $id = is_array($firebase) ? ($firebase['second_factor_identifier'] ?? null) : null;

        return is_string($id) && $id !== '' ? $id : null;
    }

    /**
     * True when the sign-in proved more than one factor: a passkey (possession plus biometric or
     * PIN), Firebase multi-factor authentication, or a handoff from such a browser session.
     */
    public function isMultiFactor(): bool
    {
        if ($this->secondFactor !== null) {
            return true;
        }
        $login = $this->loginMethod();

        return $login === 'passkey' || ($login === 'handoff' && ($this->claims['login_mfa'] ?? false) === true);
    }

    /**
     * When the person really signed in. For a passkey sign-in this is the moment of the assertion and
     * for a desktop/Android handoff the time of the browser sign-in (`login_auth_time`), not the
     * time the app exchanged its custom token: a token exchange must never make an old sign-in look
     * recent again, so the recency window holds from the real sign-in and not from the exchange.
     */
    public function effectiveAuthTime(): int
    {
        $original = $this->claims['login_auth_time'] ?? null;
        // Passkey and handoff custom tokens carry the moment of the real sign-in; the ID token's own
        // `auth_time` is the later moment the app exchanged the custom token (L24, X32).
        if (in_array($this->loginMethod(), ['passkey', 'handoff'], true) && is_int($original)) {
            return min($this->authTime, $original);
        }

        return $this->authTime;
    }

    /** True when the person signed in (not refreshed, not handed off) at most this many seconds ago. */
    public function isRecent(int $seconds): bool
    {
        return $this->now - $this->effectiveAuthTime() <= $seconds;
    }

    /**
     * The default name for the passkey prompt: the email address, else the name, else the uid.
     * {@see AccountNames} decides whether it is used.
     */
    public function label(): string
    {
        return $this->email ?? $this->name ?? $this->uid;
    }
}
