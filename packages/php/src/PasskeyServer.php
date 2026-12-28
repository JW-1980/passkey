<?php

declare(strict_types=1);

namespace Jw1980\Passkey;

use CBOR\Decoder;
use CBOR\Normalizable;
use Closure;
use Cose\Key\Key;
use Cose\Key\RsaKey;
use Cose\Key\RsaKeyValidator;
use InvalidArgumentException;
use Jw1980\Passkey\Contracts\ChallengeStore;
use Jw1980\Passkey\Contracts\CredentialStore;
use Psr\Clock\ClockInterface;
use Symfony\Component\Clock\NativeClock;
use Symfony\Component\Serializer\Normalizer\DenormalizerInterface;
use Symfony\Component\Uid\Uuid;
use Throwable;
use Webauthn\AttestationStatement\AttestationStatementSupportManager;
use Webauthn\AttestationStatement\NoneAttestationStatementSupport;
use Webauthn\AuthenticatorAssertionResponse;
use Webauthn\AuthenticatorAssertionResponseValidator;
use Webauthn\AuthenticatorAttestationResponse;
use Webauthn\AuthenticatorAttestationResponseValidator;
use Webauthn\AuthenticatorSelectionCriteria;
use Webauthn\CeremonyStep\CeremonyStepManagerFactory;
use Webauthn\CollectedClientData;
use Webauthn\CredentialRecord;
use Webauthn\Denormalizer\WebauthnSerializerFactory;
use Webauthn\PublicKeyCredential;
use Webauthn\PublicKeyCredentialCreationOptions;
use Webauthn\PublicKeyCredentialDescriptor;
use Webauthn\PublicKeyCredentialParameters;
use Webauthn\PublicKeyCredentialRequestOptions;
use Webauthn\PublicKeyCredentialRpEntity;
use Webauthn\PublicKeyCredentialUserEntity;
use Webauthn\StringStream;
use Webauthn\TrustPath\EmptyTrustPath;

/**
 * The passkey relying party: starts and verifies registrations and sign-ins.
 *
 * Verification is done by web-auth/webauthn-lib; this class fixes the policy and keeps the state:
 *
 * - user verification is **required** (a passkey proves possession and a biometric or PIN);
 * - passkeys are **discoverable** (`residentKey: required`), so sign-in needs no username and the
 *   server reveals nothing about which accounts exist;
 * - no attestation is requested (`none`): the server learns nothing about the device model;
 * - the signature algorithms of an ordered allow-list ({@see AlgorithmPolicy}), ES256 and RS256 by
 *   default; the same list governs the options, the registration check and the sign-in verifier;
 * - every challenge is random, single-use, bound to its purpose and expires;
 * - the signature counter must increase when the authenticator uses one (clone detection).
 */
final class PasskeyServer
{
    private const NAME_MAX = 100;

    /** The longest a started registration or sign-in may stay valid, in seconds. */
    public const CEREMONY_TTL_MAX = 600;

    private readonly ClockInterface $clock;

    private readonly AlgorithmPolicy $algorithms;

    /**
     * @param  string  $userHandleSecret  At least 32 bytes, kept on the server. The opaque user handle
     *                                    of an account is derived from it. Existing passkeys keep
     *                                    working when it changes, because each one stores its handle.
     * @param  AlgorithmPolicy|null  $algorithms  The accepted signature algorithms, most preferred first
     *                                            (null: ES256, RS256). A passkey whose algorithm is not
     *                                            on the list can neither register nor sign in.
     * @param  bool  $registrationEnabled  False refuses every new registration with
     *                                     `registration_disabled`; signing in with and managing
     *                                     the passkeys that exist is not affected.
     * @param  AuthenticatorNames|null  $authenticators  Names an authenticator by its AAGUID, for a
     *                                                   passkey registered without a name (L20).
     *
     * The handle of a passkey is the HMAC of the account and its purpose (L19), so passkeys of
     * different purposes are told apart by it. A change of the secret therefore makes passkeys
     * registered before it count as another purpose: they still sign in (each stores its handle),
     * but they no longer exclude, and are no longer listed under, the passkeys registered after it.
     */
    public function __construct(
        private readonly RelyingParty $relyingParty,
        private readonly CredentialStore $credentials,
        private readonly ChallengeStore $challenges,
        private readonly string $userHandleSecret,
        private readonly int $ceremonyTtlSeconds = 300,
        private readonly int $maxPasskeysPerUser = 10,
        ?ClockInterface $clock = null,
        ?AlgorithmPolicy $algorithms = null,
        private readonly bool $registrationEnabled = true,
        private readonly ?AuthenticatorNames $authenticators = null,
    ) {
        if (strlen($userHandleSecret) < 32) {
            throw new InvalidArgumentException('The user handle secret must be at least 32 bytes.');
        }
        // WebAuthn Level 3 (§15.1) recommends a ceremony timeout of 300 000 to 600 000 ms; a challenge
        // that lives longer only widens the window for a relayed or stolen ceremony.
        if ($ceremonyTtlSeconds < 30 || $ceremonyTtlSeconds > self::CEREMONY_TTL_MAX) {
            throw new InvalidArgumentException("The ceremony lifetime must be 30 to 600 seconds, got {$ceremonyTtlSeconds}.");
        }
        if ($maxPasskeysPerUser < 1) {
            throw new InvalidArgumentException('The passkey limit must be at least 1.');
        }
        $this->clock = $clock ?? new NativeClock;
        $this->algorithms = $algorithms ?? new AlgorithmPolicy;
    }

    /**
     * The opaque, stable handle the authenticator stores for an account: 64 hexadecimal characters,
     * the longest WebAuthn allows. It is ASCII on purpose. laravel/passkeys reported (fix of
     * 10 November 2026) that iOS Safari returns a handle of arbitrary bytes altered, after which a
     * sign-in no longer matches; an ASCII handle survives that.
     */
    public function userHandle(string $userId, ?string $purpose = null): string
    {
        if ($purpose === null) {
            return hash_hmac('sha256', "passkey-user-handle\0".$userId, $this->userHandleSecret);
        }

        // A purpose is part of the input, under a prefix the default handle cannot have, so two
        // purposes (and the default) never give the same `user.id` for one account (L19).
        return hash_hmac('sha256', "passkey-user-handle-purpose\0".self::purpose($purpose)."\0".$userId, $this->userHandleSecret);
    }

    /**
     * The purpose of a passkey (L19): what the application uses it for, such as `hub` or `app-lock`.
     * An authenticator keeps one passkey per relying party and `user.id`; a purpose gives each use
     * its own `user.id`, so that registering one does not replace another.
     *
     * @throws PasskeyException `invalid_request`
     */
    private static function purpose(string $purpose): string
    {
        if (preg_match('/^[a-z][a-z0-9_-]{0,31}$/D', $purpose) !== 1) {
            throw PasskeyException::invalidRequest('A purpose is 1 to 32 characters: lower-case letters, digits, - and _, starting with a letter.');
        }

        return $purpose;
    }

    public function registrationEnabled(): bool
    {
        return $this->registrationEnabled;
    }

    /**
     * Starts registering a passkey for an account that is already signed in.
     *
     * @param  array<string, scalar>  $context  Kept with the ceremony and handed to the `$authorize`
     *                                          check of {@see finishRegistration()}, for example which
     *                                          proof the caller demands. Never sent to the client.
     * @param  string|null  $purpose  What the passkey is for (L19): each purpose gets its own `user.id`.
     * @param  bool  $automatic  Conditional create (WebAuthn `mediation: "conditional"`): the browser makes the
     *                           passkey without a prompt right after a password sign-in. Such a response may
     *                           carry neither user presence nor user verification, so the options ask for
     *                           `userVerification: "preferred"` and {@see finishRegistration()} skips both
     *                           checks for this ceremony only. The caller must demand its own proof (the
     *                           recent password sign-in) through `$context`.
     */
    public function beginRegistration(PasskeyUser $user, array $context = [], ?string $purpose = null, bool $automatic = false): Ceremony
    {
        $this->requireRegistration();
        $all = $this->credentials->forUser($user->id);
        if (count($all) >= $this->maxPasskeysPerUser) {
            throw PasskeyException::tooManyPasskeys($this->maxPasskeysPerUser);
        }
        $challenge = random_bytes(32);
        // The handle is the HMAC of the account (and the purpose, L19). Only the passkeys with that
        // handle exclude a new one: a passkey of another purpose is another account to the
        // authenticator, which would otherwise refuse the registration.
        $handle = $this->userHandle($user->id, $purpose);
        $existing = self::ofHandle($all, $handle);

        $id = $this->remember([
            'purpose' => 'register',
            'userHandle' => Base64Url::encode($handle),
            'challenge' => Base64Url::encode($challenge),
            'userId' => $user->id,
            'name' => $user->name,
            'displayName' => $user->displayName,
            'startedAt' => $this->clock->now()->getTimestamp(),
            'context' => $context,
            'automatic' => $automatic,
        ]);

        return new Ceremony($id, [
            'rp' => ['id' => $this->relyingParty->id, 'name' => $this->relyingParty->name],
            'user' => ['id' => Base64Url::encode($handle), 'name' => $user->name, 'displayName' => $user->displayName],
            'challenge' => Base64Url::encode($challenge),
            'pubKeyCredParams' => array_map(static fn (int $alg): array => ['type' => 'public-key', 'alg' => $alg], $this->algorithms->identifiers()),
            'timeout' => $this->ceremonyTtlSeconds * 1000,
            // The authenticator refuses to create a second passkey for the same account.
            'excludeCredentials' => array_map(self::descriptor(...), $existing),
            'authenticatorSelection' => ['residentKey' => 'required', 'requireResidentKey' => true, 'userVerification' => $automatic ? 'preferred' : 'required'],
            'attestation' => 'none',
            'extensions' => ['credProps' => true],
        ]);
    }

    /**
     * Verifies a registration and stores the passkey.
     *
     * `$authorize` runs after the ceremony is consumed and before anything is verified or stored. It
     * receives the context given to {@see beginRegistration()}, the start time of the ceremony
     * (Unix seconds) and whether the ceremony is an automatic one (then user presence and user
     * verification are not checked), and refuses by throwing; the ceremony is then used up. An
     * automatic ceremony needs it: without `$authorize` it is refused.
     *
     * `$beforeStore` runs after the credential is verified and before it is stored; when it throws,
     * nothing is stored (used to notify the holder first, NIST SP 800-63B-4).
     *
     * @param  array<array-key, mixed>  $credential  The client's `RegistrationResponseJSON`.
     * @param  PasskeyUser  $user  The signed-in account; must be the one that started.
     * @param  (Closure(array<string, mixed>, int, bool): void)|null  $authorize  Optional step-up check (see above).
     * @param  (Closure(StoredPasskey): void)|null  $beforeStore  Optional last step before storing (see above).
     */
    public function finishRegistration(string $ceremonyId, array $credential, PasskeyUser $user, ?string $name = null, ?Closure $authorize = null, ?Closure $beforeStore = null): StoredPasskey
    {
        // Checked before the ceremony is read: a registration started before the switch does not finish.
        $this->requireRegistration();
        $name = $name === null ? null : self::cleanName($name);
        $state = $this->recall($ceremonyId, 'register');
        if (! hash_equals((string) ($state['userId'] ?? ''), $user->id)) {
            throw PasskeyException::ceremonyExpired();
        }
        $automatic = ($state['automatic'] ?? false) === true;
        // Without user presence and verification the caller's own proof is all there is.
        if ($automatic && $authorize === null) {
            throw PasskeyException::automaticRegistrationRefused();
        }
        if ($authorize !== null) {
            $context = is_array($state['context'] ?? null) ? $state['context'] : [];
            /** @var array<string, mixed> $context */
            $authorize($context, is_int($state['startedAt'] ?? null) ? $state['startedAt'] : 0, $automatic);
        }

        try {
            $handle = self::bytes($state['userHandle'] ?? null);
            $response = $this->parse($credential)->response;
            if (! $response instanceof AuthenticatorAttestationResponse) {
                throw new InvalidArgumentException('Not a registration response.');
            }
            $this->requireAllowedFrame($response->clientDataJSON);
            $options = PublicKeyCredentialCreationOptions::create(
                PublicKeyCredentialRpEntity::create($this->relyingParty->name, $this->relyingParty->id),
                PublicKeyCredentialUserEntity::create((string) $state['name'], $handle, (string) $state['displayName']),
                self::bytes($state['challenge'] ?? null),
                array_map(static fn (int $alg): PublicKeyCredentialParameters => PublicKeyCredentialParameters::createPk($alg), $this->algorithms->identifiers()),
                AuthenticatorSelectionCriteria::create(
                    null,
                    $automatic ? AuthenticatorSelectionCriteria::USER_VERIFICATION_REQUIREMENT_PREFERRED : AuthenticatorSelectionCriteria::USER_VERIFICATION_REQUIREMENT_REQUIRED,
                    AuthenticatorSelectionCriteria::RESIDENT_KEY_REQUIREMENT_REQUIRED,
                ),
                PublicKeyCredentialCreationOptions::ATTESTATION_CONVEYANCE_PREFERENCE_NONE,
                [],
                max(1, $this->ceremonyTtlSeconds * 1000),
            );
            // Conditional create: user presence is not checked (the library skips it for this mediation),
            // and user verification is only "preferred" above. Every later sign-in still requires it.
            $steps = $automatic ? $this->steps()->conditionalCreateCeremony() : $this->steps()->creationCeremony();
            if ($automatic) {
                $options->mediation = PublicKeyCredentialCreationOptions::MEDIATION_CONDITIONAL;
            }
            $record = (new AuthenticatorAttestationResponseValidator($steps))
                ->check($response, $options, $this->relyingParty->id);
            // The library already refuses an algorithm that is not in the options; checked again here
            // so that a change in the library can never store a passkey outside the policy.
            $algorithm = self::algorithmOf($record->credentialPublicKey);
            if (! $this->algorithms->allows($algorithm)) {
                throw new InvalidArgumentException("The passkey algorithm {$algorithm} is not accepted.");
            }
        } catch (Throwable $failure) {
            throw PasskeyException::invalidRegistration($failure);
        }

        if ($this->credentials->countForUser($user->id) >= $this->maxPasskeysPerUser) {
            throw PasskeyException::tooManyPasskeys($this->maxPasskeysPerUser);
        }
        $aaguid = $record->aaguid->toRfc4122();
        $name ??= $this->defaultName($aaguid);
        $passkey = new StoredPasskey(
            credentialId: $record->publicKeyCredentialId,
            userId: $user->id,
            userHandle: $handle,
            publicKey: $record->credentialPublicKey,
            counter: $record->counter,
            transports: self::transports($record->transports),
            aaguid: $aaguid,
            backupEligible: $record->backupEligible === true,
            backedUp: $record->backupStatus === true,
            attestationType: $record->attestationType,
            name: $name,
            createdAt: $this->clock->now(),
            lastUsedAt: null,
            algorithm: $algorithm,
        );
        if ($beforeStore !== null) {
            $beforeStore($passkey);
        }
        $this->credentials->add($passkey);

        return $passkey;
    }

    private function requireRegistration(): void
    {
        if (! $this->registrationEnabled) {
            throw PasskeyException::registrationDisabled();
        }
    }

    /**
     * Starts a sign-in. Without an account every discoverable passkey of this relying party may
     * answer. With an account (re-confirming someone who is already signed in) only that account's
     * passkeys are accepted, and with a purpose as well (L19) only that account's passkeys of it.
     */
    public function beginAuthentication(?string $userId = null, ?string $purposeOfPasskey = null): Ceremony
    {
        if ($purposeOfPasskey !== null && $userId === null) {
            throw PasskeyException::invalidRequest('A purpose needs an account.');
        }

        return $this->beginAssertion('login', $userId, $purposeOfPasskey);
    }

    /**
     * Starts a confirmation: the signed-in account proves again, with one of its own passkeys, that
     * the person is present (a step-up, for example before adding a passkey). Its ceremony can only
     * be finished by {@see finishConfirmation()}, never by a sign-in, and the reverse.
     */
    public function beginConfirmation(string $userId): Ceremony
    {
        return $this->beginAssertion('confirm', $userId, null);
    }

    /**
     * Verifies a confirmation for exactly this account and records the use of the passkey.
     *
     * @param  array<array-key, mixed>  $credential  The client's `AuthenticationResponseJSON`.
     */
    public function finishConfirmation(string $ceremonyId, array $credential, string $userId): AuthenticationResult
    {
        return $this->finishAssertion('confirm', $ceremonyId, $credential, $userId);
    }

    private function beginAssertion(string $purpose, ?string $userId, ?string $purposeOfPasskey): Ceremony
    {
        $challenge = random_bytes(32);
        $allowed = $userId === null ? [] : $this->credentials->forUser($userId);
        $handle = null;
        if ($userId !== null && $purposeOfPasskey !== null) {
            $handle = $this->userHandle($userId, $purposeOfPasskey);
            $allowed = self::ofHandle($allowed, $handle);
        }
        if ($userId !== null && $allowed === []) {
            throw PasskeyException::invalidPasskey();
        }
        $id = $this->remember([
            'purpose' => $purpose,
            'challenge' => Base64Url::encode($challenge),
            'userId' => $userId,
            'userHandle' => $handle === null ? null : Base64Url::encode($handle),
        ]);

        return new Ceremony($id, [
            'challenge' => Base64Url::encode($challenge),
            'timeout' => $this->ceremonyTtlSeconds * 1000,
            'rpId' => $this->relyingParty->id,
            'allowCredentials' => array_map(self::descriptor(...), $allowed),
            'userVerification' => 'required',
        ]);
    }

    /**
     * Verifies a sign-in and records the use of the passkey.
     *
     * @param  array<array-key, mixed>  $credential  The client's `AuthenticationResponseJSON`.
     */
    public function finishAuthentication(string $ceremonyId, array $credential): AuthenticationResult
    {
        return $this->finishAssertion('login', $ceremonyId, $credential, null);
    }

    /** @param array<array-key, mixed> $credential */
    private function finishAssertion(string $purpose, string $ceremonyId, array $credential, ?string $requiredUser): AuthenticationResult
    {
        $state = $this->recall($ceremonyId, $purpose);
        $expectedUser = isset($state['userId']) ? (string) $state['userId'] : null;
        if ($requiredUser !== null && ($expectedUser === null || ! hash_equals($expectedUser, $requiredUser))) {
            throw PasskeyException::ceremonyExpired();
        }
        $unknown = false;

        try {
            $public = $this->parse($credential);
            $response = $public->response;
            if (! $response instanceof AuthenticatorAssertionResponse) {
                throw new InvalidArgumentException('Not a sign-in response.');
            }
            $this->requireAllowedFrame($response->clientDataJSON);
            $stored = $this->credentials->find($public->rawId);
            $unknown = $stored === null;
            if ($stored === null || ($expectedUser !== null && ! hash_equals($stored->userId, $expectedUser))) {
                throw new InvalidArgumentException('Unknown passkey.');
            }
            $expectedHandle = isset($state['userHandle']) && is_string($state['userHandle']) ? self::bytes($state['userHandle']) : null;
            if ($expectedHandle !== null && ! hash_equals($expectedHandle, $stored->userHandle)) {
                throw new InvalidArgumentException('A passkey of another purpose.');
            }
            $options = PublicKeyCredentialRequestOptions::create(
                self::bytes($state['challenge'] ?? null),
                $this->relyingParty->id,
                [],
                PublicKeyCredentialRequestOptions::USER_VERIFICATION_REQUIREMENT_REQUIRED,
                max(1, $this->ceremonyTtlSeconds * 1000),
            );
            // Without a known account the response must carry the user handle of the passkey.
            $record = (new AuthenticatorAssertionResponseValidator($this->steps()->requestCeremony()))->check(
                self::record($stored),
                $response,
                $options,
                $this->relyingParty->id,
                $expectedUser === null ? null : $stored->userHandle,
            );
        } catch (Throwable $failure) {
            throw PasskeyException::invalidPasskey($failure, $unknown);
        }

        $now = $this->clock->now();
        $backedUp = $record->backupStatus === true;
        $this->credentials->recordUse($stored->credentialId, $record->counter, $backedUp, $now);

        return new AuthenticationResult($stored->userId, new StoredPasskey(
            $stored->credentialId, $stored->userId, $stored->userHandle, $stored->publicKey, $record->counter,
            $stored->transports, $stored->aaguid, $stored->backupEligible, $backedUp, $stored->attestationType,
            $stored->name, $stored->createdAt, $now, $stored->algorithm,
        ));
    }

    /**
     * The account a presented passkey answer belongs to, or null. Verifies nothing, so anyone who
     * knows a credential ID gets an answer: never refuse or count on it alone, or a stranger can
     * lock the holder out and learn that the passkey exists (PK-09).
     *
     * @param  array<array-key, mixed>  $credential  `AuthenticationResponseJSON`
     */
    public function accountOfCredential(array $credential): ?string
    {
        try {
            $rawId = $this->parse($credential)->rawId;
        } catch (Throwable) {
            // Not an answer at all: the verification refuses it.
            return null;
        }

        return $this->credentials->find($rawId)?->userId;
    }

    /** @return list<StoredPasskey> */
    public function passkeys(string $userId): array
    {
        return $this->credentials->forUser($userId);
    }

    /**
     * The passkeys of one purpose (L19); without a purpose, every passkey of the account.
     *
     * @return list<StoredPasskey>
     */
    public function passkeysForPurpose(string $userId, ?string $purpose): array
    {
        $all = $this->credentials->forUser($userId);

        return $purpose === null ? $all : self::ofHandle($all, $this->userHandle($userId, $purpose));
    }

    /**
     * @param  list<StoredPasskey>  $passkeys
     * @return list<StoredPasskey>
     */
    private static function ofHandle(array $passkeys, string $handle): array
    {
        return array_values(array_filter($passkeys, static fn (StoredPasskey $p): bool => hash_equals($handle, $p->userHandle)));
    }

    /**
     * What a signed-in client needs for WebAuthn's Signal API: the relying-party ID, the account's
     * user handle (base64url, as the authenticator stores it) and the IDs of every passkey the server
     * still accepts for the account. Passing it to `signalAllAcceptedCredentials` lets the passkey
     * provider hide passkeys deleted here. Only for the account itself, never for a guest.
     *
     * The user handle is the one of `$purpose` (L19; null: the default handle). The list always holds
     * every passkey of the account, of every purpose: a provider only compares it with the passkeys
     * it keeps under that handle, so a longer list can never hide a passkey the server accepts.
     *
     * @return array{rpId: string, userId: string, allAcceptedCredentialIds: list<string>}
     */
    public function signals(string $userId, ?string $purpose = null): array
    {
        $passkeys = $this->credentials->forUser($userId);
        $handle = $this->userHandle($userId, $purpose);

        return [
            'rpId' => $this->relyingParty->id,
            'userId' => Base64Url::encode($handle),
            'allAcceptedCredentialIds' => array_map(static fn (StoredPasskey $p): string => $p->id(), $passkeys),
        ];
    }

    /** @param string $id The credential ID as the client knows it (base64url). */
    public function rename(string $userId, string $id, string $name): StoredPasskey
    {
        $credentialId = Base64Url::decode($id);
        $name = self::cleanName($name);
        if ($credentialId === null || ! $this->credentials->rename($userId, $credentialId, $name)) {
            throw PasskeyException::notFound();
        }
        $passkey = $this->credentials->find($credentialId);

        return $passkey ?? throw PasskeyException::notFound();
    }

    /** @param string $id The credential ID as the client knows it (base64url). */
    public function delete(string $userId, string $id): void
    {
        $credentialId = Base64Url::decode($id);
        if ($credentialId === null || ! $this->credentials->delete($userId, $credentialId)) {
            throw PasskeyException::notFound();
        }
    }

    /**
     * The name of a passkey registered without one (L20): the provider the authenticator's AAGUID
     * stands for, when the application's {@see AuthenticatorNames} knows it, else "Passkey" and the
     * date (UTC). A name from the resolver goes through the same cleaning as one from the user.
     */
    private function defaultName(string $aaguid): string
    {
        $provider = $this->authenticators?->nameFor($aaguid);
        if ($provider !== null) {
            try {
                return self::cleanName($provider);
            } catch (PasskeyException) {
                // An unusable name from the resolver: the date name below is still correct.
            }
        }

        return 'Passkey '.$this->clock->now()->setTimezone(new \DateTimeZone('UTC'))->format('Y-m-d');
    }

    private static function cleanName(string $name): string
    {
        $name = trim((string) preg_replace('/[\p{C}\s]+/u', ' ', $name));
        if ($name === '' || mb_strlen($name) > self::NAME_MAX) {
            throw PasskeyException::invalidRequest('A passkey name must be 1 to '.self::NAME_MAX.' characters.');
        }

        return $name;
    }

    /** @param array<string, mixed> $state */
    private function remember(array $state): string
    {
        $id = Base64Url::encode(random_bytes(32));
        $this->challenges->put(self::key($id), json_encode($state, JSON_THROW_ON_ERROR), $this->ceremonyTtlSeconds);

        return $id;
    }

    /** @return array<string, mixed> */
    private function recall(string $ceremonyId, string $purpose): array
    {
        $payload = $ceremonyId === '' ? null : $this->challenges->pull(self::key($ceremonyId));
        $state = $payload === null ? null : json_decode($payload, true);
        if (! is_array($state) || ($state['purpose'] ?? null) !== $purpose) {
            throw PasskeyException::ceremonyExpired();
        }

        /** @var array<string, mixed> $state */
        return $state;
    }

    /** The store never sees a ceremony ID, only its hash. */
    private static function key(string $ceremonyId): string
    {
        return 'ceremony:'.hash('sha256', $ceremonyId);
    }

    private static function bytes(mixed $text): string
    {
        $bytes = is_string($text) ? Base64Url::decode($text) : null;

        return $bytes ?? throw new InvalidArgumentException('Unreadable stored challenge.');
    }

    /** @return array{type: string, id: string, transports?: list<string>} */
    private static function descriptor(StoredPasskey $passkey): array
    {
        $descriptor = ['type' => 'public-key', 'id' => $passkey->id()];
        if ($passkey->transports !== []) {
            $descriptor['transports'] = $passkey->transports;
        }

        return $descriptor;
    }

    /**
     * @param  array<array-key, mixed>  $transports
     * @return list<string>
     */
    private static function transports(array $transports): array
    {
        $known = ['ble', 'cable', 'hybrid', 'internal', 'nfc', 'smart-card', 'usb'];

        return array_values(array_unique(array_filter($transports, static fn (mixed $t): bool => in_array($t, $known, true))));
    }

    /** The COSE algorithm (label 3) of a verified credential public key. */
    private static function algorithmOf(string $coseKey): int
    {
        // A raw P-256 point (an old U2F key), which the library itself reads as ES256.
        if (strlen($coseKey) === 65 && $coseKey[0] === "\x04") {
            return AlgorithmPolicy::ES256;
        }
        $stream = new StringStream($coseKey);
        $object = Decoder::create()->decode($stream);
        $data = $object instanceof Normalizable ? $object->normalize() : null;
        if (! is_array($data)) {
            throw new InvalidArgumentException('The credential public key is not a COSE key.');
        }

        /** @var array<int|string, mixed> $data */
        $key = Key::create($data);
        // Attestation `none` verifies no signature, so a weak RSA key is refused here, before it is
        // stored (PK-06; RFC 8230 §6.1: 2048 bits or more).
        if ((int) $key->type() === Key::TYPE_RSA) {
            RsaKeyValidator::create()->check(RsaKey::create($data));
        }

        return $key->alg();
    }

    private static function record(StoredPasskey $passkey): CredentialRecord
    {
        return CredentialRecord::create(
            $passkey->credentialId,
            PublicKeyCredentialDescriptor::CREDENTIAL_TYPE_PUBLIC_KEY,
            $passkey->transports,
            $passkey->attestationType,
            EmptyTrustPath::create(),
            Uuid::fromString($passkey->aaguid),
            $passkey->publicKey,
            $passkey->userHandle,
            $passkey->counter,
            null,
            $passkey->backupEligible,
            $passkey->backedUp,
            true,
        );
    }

    /** @param array<array-key, mixed> $credential */
    private function parse(array $credential): PublicKeyCredential
    {
        $serializer = (new WebauthnSerializerFactory($this->attestations()))->create();
        if (! $serializer instanceof DenormalizerInterface) {
            throw new InvalidArgumentException('The WebAuthn serializer cannot denormalize.');
        }
        $public = $serializer->denormalize($credential, PublicKeyCredential::class, 'json');
        if (! $public instanceof PublicKeyCredential || $public->type !== 'public-key') {
            throw new InvalidArgumentException('Not a public-key credential.');
        }

        return $public;
    }

    private function attestations(): AttestationStatementSupportManager
    {
        return new AttestationStatementSupportManager([new NoneAttestationStatementSupport]);
    }

    /**
     * The library accepts `crossOrigin: true` without a `topOrigin` (older browsers send it so) and
     * then asks no validator: refused, as is any frame when no page may embed it (PK-07).
     */
    private function requireAllowedFrame(CollectedClientData $clientData): void
    {
        if ($clientData->crossOrigin
            && ($this->relyingParty->embeddingOrigins === [] || $clientData->topOrigin === null)) {
            throw new InvalidArgumentException('A cross-origin ceremony is not allowed here.');
        }
    }

    private function steps(): CeremonyStepManagerFactory
    {
        $factory = new CeremonyStepManagerFactory;
        $factory->setAllowedOrigins($this->relyingParty->allowedOrigins());
        $factory->setAlgorithmManager($this->algorithms->manager());
        $factory->setAttestationStatementSupportManager($this->attestations());
        if ($this->relyingParty->embeddingOrigins !== []) {
            $factory->enableTopOriginValidator(new AllowedTopOrigins($this->relyingParty->embeddingOrigins));
        }

        return $factory;
    }
}
