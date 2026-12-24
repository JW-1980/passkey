<?php

declare(strict_types=1);

namespace Jw1980\Passkey;

use RuntimeException;
use Throwable;

/**
 * A refusal the client may see. `errorCode` is stable and meant for programs; the message is meant
 * for people and never holds internals. The underlying cause stays in `getPrevious()` for the
 * server's own log.
 */
final class PasskeyException extends RuntimeException
{
    public const CEREMONY_EXPIRED = 'ceremony_expired';

    public const INVALID_REQUEST = 'invalid_request';

    public const INVALID_REGISTRATION = 'invalid_registration';

    public const INVALID_PASSKEY = 'invalid_passkey';

    public const ALREADY_REGISTERED = 'already_registered';

    public const TOO_MANY_PASSKEYS = 'too_many_passkeys';

    public const NOT_FOUND = 'not_found';

    public const INVALID_HANDOFF = 'invalid_handoff';

    /** The deployment has switched registering new passkeys off. */
    public const REGISTRATION_DISABLED = 'registration_disabled';

    /** The account may not have an automatic passkey here (switched off, or no proof for it). */
    public const AUTOMATIC_REGISTRATION_REFUSED = 'automatic_registration_refused';

    /** No name for the passkey prompt is available and the e-mail address may not be used. */
    public const ACCOUNT_NAME_REQUIRED = 'account_name_required';

    /** The action needs a fresh confirmation of who the person is. */
    public const REAUTHENTICATION_REQUIRED = 'reauthentication_required';

    /** Something the request depends on failed; nothing was done. */
    public const UNAVAILABLE = 'unavailable';

    /** The application is set up wrongly. Never caused by a client. */
    public const CONFIGURATION = 'configuration';

    private function __construct(
        public readonly string $errorCode,
        public readonly int $httpStatus,
        string $message,
        ?Throwable $previous = null,
        /**
         * Only for `invalid_passkey`: the credential the client sent is not stored for this relying
         * party (never registered, or deleted). The client may then tell its passkey provider with
         * WebAuthn's `signalUnknownCredential`. It reveals nothing the client did not send: it holds
         * the credential ID itself. False for every other reason, including a passkey of another
         * account during a re-confirmation, so a valid passkey is never reported as unknown.
         */
        public readonly bool $unknownCredential = false,
    ) {
        parent::__construct($message, 0, $previous);
    }

    public static function ceremonyExpired(): self
    {
        return new self(self::CEREMONY_EXPIRED, 400, 'This passkey request has expired. Please try again.');
    }

    public static function invalidRequest(string $message): self
    {
        return new self(self::INVALID_REQUEST, 422, $message);
    }

    public static function invalidRegistration(?Throwable $previous = null): self
    {
        return new self(self::INVALID_REGISTRATION, 400, 'This passkey could not be registered.', $previous);
    }

    /** One message for every reason a sign-in fails, so a caller learns nothing about accounts. */
    public static function invalidPasskey(?Throwable $previous = null, bool $unknownCredential = false): self
    {
        return new self(self::INVALID_PASSKEY, 401, 'This passkey is not valid.', $previous, $unknownCredential);
    }

    public static function alreadyRegistered(?Throwable $previous = null): self
    {
        return new self(self::ALREADY_REGISTERED, 409, 'This passkey is already registered.', $previous);
    }

    public static function tooManyPasskeys(int $maximum): self
    {
        return new self(self::TOO_MANY_PASSKEYS, 409, "An account can hold at most {$maximum} passkeys.");
    }

    public static function notFound(): self
    {
        return new self(self::NOT_FOUND, 404, 'This passkey does not exist.');
    }

    public static function invalidHandoff(): self
    {
        return new self(self::INVALID_HANDOFF, 400, 'This sign-in handoff is not valid or has expired.');
    }

    /** Registering new passkeys is switched off for this deployment; existing passkeys keep working. */
    public static function registrationDisabled(): self
    {
        return new self(self::REGISTRATION_DISABLED, 403, 'Adding a passkey is not available.');
    }

    public static function automaticRegistrationRefused(): self
    {
        return new self(self::AUTOMATIC_REGISTRATION_REFUSED, 403, 'A passkey cannot be added automatically.');
    }

    public static function accountNameRequired(): self
    {
        return new self(self::ACCOUNT_NAME_REQUIRED, 422, 'A name for the passkey is required.');
    }

    /** The same answer as the Firebase hub's. It carries no cause: the caller logs what is safe to log. */
    public static function reauthenticationRequired(): self
    {
        return new self(self::REAUTHENTICATION_REQUIRED, 403, 'Please confirm it is you by signing in again.');
    }

    public static function unavailable(string $what): self
    {
        return new self(self::UNAVAILABLE, 503, "The sign-in service is not reachable ({$what}). Please try again.");
    }

    /** The detail of a configuration error belongs in the server's log, not in the answer. */
    public static function configuration(): self
    {
        return new self(self::CONFIGURATION, 500, 'The sign-in service is not available.');
    }

    /** @return array{error: array{code: string, message: string, unknownCredential?: true}} */
    public function toArray(): array
    {
        $error = ['code' => $this->errorCode, 'message' => $this->getMessage()];
        if ($this->unknownCredential) {
            $error['unknownCredential'] = true;
        }

        return ['error' => $error];
    }
}
