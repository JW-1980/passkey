<?php

declare(strict_types=1);

namespace Jw1980\Passkey\Firebase;

use InvalidArgumentException;
use Jw1980\Passkey\PasskeyException;
use Jw1980\Passkey\PasskeyServer;
use Jw1980\Passkey\PasskeyUser;

/**
 * Decides what the passkey prompt shows for a Firebase user (`user.name` and `user.displayName` of
 * the registration options). The authenticator stores both texts with the passkey and shows them in
 * its picker, also to someone who only holds the device, so a deployment may not want the e-mail
 * address there.
 *
 * Sources, in this order:
 *
 * 1. the name the client sent with `register/options` (only with `$fromRequest`; refused otherwise);
 * 2. the application's {@see ResolvesAccountName};
 * 3. with `$useEmail` (the default, and the behaviour before this class existed): the e-mail address
 *    of the ID token, else its `name` claim, else the uid;
 *    without `$useEmail`: the `name` claim of the ID token, else `$default`, else the registration
 *    is refused with `account_name_required`. The e-mail address is never used, and no source may
 *    supply text with an `@` in it.
 *
 * `user.displayName` is an empty text unless the client or the resolver supplies one explicitly: it
 * never falls back to the e-mail address, the token's name or the uid (L7). `user.id` is the opaque
 * handle of {@see PasskeyServer::userHandle()}, an HMAC that holds no personal data.
 *
 * A name from the client must be 1 to 64 characters out of letters, digits, spaces and `.,'_()&+@-`;
 * anything else is refused. Text of the application and of the token is cleaned to the same
 * alphabet and length instead (in mode 3 with `$useEmail` the token's values pass unchanged, as before).
 */
final class AccountNames
{
    public const MAX_LENGTH = 64;

    private const ALLOWED = "\\p{L}\\p{M}\\p{N} .,'_()&+@\\-";

    private readonly ?string $default;

    public function __construct(
        private readonly bool $useEmail = true,
        private readonly bool $fromRequest = false,
        private readonly ?ResolvesAccountName $resolver = null,
        ?string $default = null,
    ) {
        if ($default !== null && ! $this->acceptable($default)) {
            throw new InvalidArgumentException('The default account name must be 1 to 64 letters, digits, spaces or .,\'_()&+@- (and no e-mail address when that is excluded).');
        }
        $this->default = $default;
    }

    /**
     * @param  string|null  $name  `user.name` as the client sent it, null when it sent none.
     * @param  string|null  $displayName  `user.displayName` as the client sent it.
     *
     * @throws PasskeyException `invalid_request` for a refused client name, `account_name_required`
     *                          when no source has a name
     */
    public function user(FirebaseIdentity $identity, ?string $name = null, ?string $displayName = null): PasskeyUser
    {
        if ($name !== null || $displayName !== null) {
            if (! $this->fromRequest) {
                throw PasskeyException::invalidRequest('This service does not take the account name from the request.');
            }
            if ($name === null || ! $this->acceptable($name) || ($displayName !== null && ! $this->acceptable($displayName))) {
                throw PasskeyException::invalidRequest($this->useEmail
                    ? 'The account name must be 1 to 64 letters, digits, spaces or .,\'_()&+@-'
                    : 'The account name must be 1 to 64 letters, digits, spaces or .,\'_()&+- and no e-mail address.');
            }

            return new PasskeyUser($identity->uid, $name, $displayName ?? '');
        }

        $resolved = $this->resolver?->resolve($identity);
        $resolvedName = $resolved === null ? null : $this->clean($resolved->name);
        if ($resolved !== null && $resolvedName !== null) {
            return new PasskeyUser($identity->uid, $resolvedName, $this->clean($resolved->displayName) ?? '');
        }

        if ($this->useEmail) {
            $label = $identity->label();

            return new PasskeyUser($identity->uid, $label, '');
        }

        $fallback = $this->clean($identity->name) ?? $this->default;
        if ($fallback === null) {
            throw PasskeyException::accountNameRequired();
        }

        return new PasskeyUser($identity->uid, $fallback, '');
    }

    /**
     * The texts for WebAuthn's `signalCurrentUserDetails`: what {@see user()} gives without a name
     * from the client. Null when the client may supply the name (`$fromRequest`; the server does not
     * know which name the passkey holds) or when no source has a name.
     */
    public function forSignal(FirebaseIdentity $identity): ?PasskeyUser
    {
        if ($this->fromRequest) {
            return null;
        }
        try {
            return $this->user($identity);
        } catch (PasskeyException) {
            return null;
        }
    }

    private function acceptable(string $text): bool
    {
        return preg_match('/^['.self::ALLOWED.']{1,'.self::MAX_LENGTH.'}$/Du', $text) === 1
            && trim($text) === $text
            && ($this->useEmail || ! str_contains($text, '@'));
    }

    /** Text of the application or the token, reduced to what a client name may hold; null when nothing is left. */
    private function clean(?string $text): ?string
    {
        if ($text === null || ($text !== '' && preg_match('//u', $text) !== 1)) {
            return null;
        }
        if (! $this->useEmail && str_contains($text, '@')) {
            return null;
        }
        $text = (string) preg_replace('/[^'.self::ALLOWED.']+/u', ' ', $text);
        $text = trim((string) preg_replace('/ {2,}/', ' ', $text));
        if (preg_match('/^.{1,'.self::MAX_LENGTH.'}/us', $text, $match) !== 1) {
            return null;
        }
        $text = rtrim($match[0]);

        return $text === '' ? null : $text;
    }
}
