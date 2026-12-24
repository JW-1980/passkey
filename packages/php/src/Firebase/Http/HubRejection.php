<?php

declare(strict_types=1);

namespace Jw1980\Passkey\Firebase\Http;

use Jw1980\Passkey\Firebase\FirebaseException;
use Throwable;

/**
 * One refused request at the hub, for the application's security log (PK-03). It never holds a
 * token or an e-mail address: `reason` is redacted, and for an unexpected failure it is the class
 * name only. `uid` is the Firebase uid when a token had been verified before the refusal.
 */
final class HubRejection
{
    public function __construct(
        /** The route behind the base path, such as `login/verify` or `passkeys/{id}`. */
        public readonly string $route,
        public readonly string $method,
        public readonly string $errorCode,
        public readonly int $status,
        public readonly string $reason,
        public readonly ?string $uid,
        public readonly string $clientIp,
    ) {}

    /** Why it was refused, from the server's own exception, without anything that identifies or signs in. */
    public static function reason(Throwable $refusal): string
    {
        $cause = $refusal->getPrevious() ?? $refusal;
        $text = $cause->getMessage();
        if ($refusal instanceof FirebaseException && $refusal->reason !== '') {
            $text = $refusal->reason;
        }
        // Addresses first, then anything long enough to be a token, key or credential.
        $text = (string) preg_replace('/[^\s@<>"\']+@[^\s@<>"\']+/', '[email]', $text);
        $text = (string) preg_replace('#[A-Za-z0-9_+/=.-]{24,}#', '[redacted]', $text);

        return substr($text, 0, 300);
    }
}
