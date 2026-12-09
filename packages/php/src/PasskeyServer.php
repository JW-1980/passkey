<?php

declare(strict_types=1);

namespace Jw1980\Passkey;

use CBOR\Decoder;
use CBOR\Normalizable;
use Closure;
use Cose\Key\Key;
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
    public function userHandle(string $userId): string
    {
        return hash_hmac('sha256', "passkey-user-handle\0".$userId, $this->userHandleSecret);
    }

    /**
     * Starts registering a passkey for an account that is already signed in.
     *
     * @param  array<string, scalar>  $context  Kept with the ceremony and handed to the `$authorize`
     *                                          check of {@see finishRegistration()}, for example which
     *                                          proof the caller demands. Never sent to the client.
     */
    public function beginRegistration(PasskeyUser $user, array $context = []): Ceremony
    {
        $existing = $this->credentials->forUser($user->id);
        if (count($existing) >= $this->maxPasskeysPerUser) {
            throw PasskeyException::tooManyPasskeys($this->maxPasskeysPerUser);
        }
        $challenge = random_bytes(32);
        // An account keeps the handle of its first passkey, so the authenticator sees one account.
        $handle = $existing === [] ? $this->userHandle($user->id) : $existing[0]->userHandle;

        $id = $this->remember([
            'purpose' => 'register',
            'userHandle' => Base64Url::encode($handle),
            'challenge' => Base64Url::encode($challenge),
            'userId' => $user->id,
            'name' => $user->name,
            'displayName' => $user->displayName,
            'startedAt' => $this->clock->now()->getTimestamp(),
            'context' => $context,
        ]);

        return new Ceremony($id, [
            'rp' => ['id' => $this->relyingParty->id, 'name' => $this->relyingParty->name],
            'user' => ['id' => Base64Url::encode($handle), 'name' => $user->name, 'displayName' => $user->displayName],
            'challenge' => Base64Url::encode($challenge),
            'pubKeyCredParams' => array_map(static fn (int $alg): array => ['type' => 'public-key', 'alg' => $alg], $this->algorithms->identifiers()),
            'timeout' => $this->ceremonyTtlSeconds * 1000,
            // The authenticator refuses to create a second passkey for the same account.
            'excludeCredentials' => array_map(self::descriptor(...), $existing),
            'authenticatorSelection' => ['residentKey' => 'required', 'requireResidentKey' => true, 'userVerification' => 'required'],
            'attestation' => 'none',
            'extensions' => ['credProps' => true],
        ]);
    }

    /**
     * Verifies a registration and stores the passkey.
     *
     * `$authorize` runs after the ceremony is consumed and before anything is verified or stored. It
     * receives the context given to {@see beginRegistration()} and the start time of the ceremony
     * (Unix seconds), and refuses by throwing; the ceremony is then used up.
     *
     * `$beforeStore` runs after the credential is verified and before it is stored; when it throws,
     * nothing is stored (used to notify the holder first, NIST SP 800-63B-4).
     *
     * @param  array<array-key, mixed>  $credential  The client's `RegistrationResponseJSON`.
     * @param  PasskeyUser  $user  The signed-in account; must be the one that started.
     * @param  (Closure(array<string, mixed>, int): void)|null  $authorize  Optional step-up check (see above).
     * @param  (Closure(StoredPasskey): void)|null  $beforeStore  Optional last step before storing (see above).
     */
    public function finishRegistration(string $ceremonyId, array $credential, PasskeyUser $user, ?string $name = null, ?Closure $authorize = null, ?Closure $beforeStore = null): StoredPasskey
    {
        $name = self::cleanName($name ?? 'Passkey');
        $state = $this->recall($ceremonyId, 'register');
        if (! hash_equals((string) ($state['userId'] ?? ''), $user->id)) {
            throw PasskeyException::ceremonyExpired();
        }
        if ($authorize !== null) {
            $context = is_array($state['context'] ?? null) ? $state['context'] : [];
            /** @var array<string, mixed> $context */
            $authorize($context, is_int($state['startedAt'] ?? null) ? $state['startedAt'] : 0);
        }

        try {
            $handle = self::bytes($state['userHandle'] ?? null);
            $response = $this->parse($credential)->response;
            if (! $response instanceof AuthenticatorAttestationResponse) {
                throw new InvalidArgumentException('Not a registration response.');
            }
            $options = PublicKeyCredentialCreationOptions::create(
                PublicKeyCredentialRpEntity::create($this->relyingParty->name, $this->relyingParty->id),
                PublicKeyCredentialUserEntity::create((string) $state['name'], $handle, (string) $state['displayName']),
                self::bytes($state['challenge'] ?? null),
                array_map(static fn (int $alg): PublicKeyCredentialParameters => PublicKeyCredentialParameters::createPk($alg), $this->algorithms->identifiers()),
                AuthenticatorSelectionCriteria::create(
                    null,
                    AuthenticatorSelectionCriteria::USER_VERIFICATION_REQUIREMENT_REQUIRED,
                    AuthenticatorSelectionCriteria::RESIDENT_KEY_REQUIREMENT_REQUIRED,
                ),
                PublicKeyCredentialCreationOptions::ATTESTATION_CONVEYANCE_PREFERENCE_NONE,
                [],
                max(1, $this->ceremonyTtlSeconds * 1000),
            );
            $record = (new AuthenticatorAttestationResponseValidator($this->steps()->creationCeremony()))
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
        $passkey = new StoredPasskey(
            credentialId: $record->publicKeyCredentialId,
            userId: $user->id,
            userHandle: $handle,
            publicKey: $record->credentialPublicKey,
            counter: $record->counter,
            transports: self::transports($record->transports),
            aaguid: $record->aaguid->toRfc4122(),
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

    /**
     * Starts a sign-in. Without an account every discoverable passkey of this relying party may
     * answer. With an account (re-confirming someone who is already signed in) only that account's
     * passkeys are accepted.
     */
    public function beginAuthentication(?string $userId = null): Ceremony
    {
        return $this->beginAssertion('login', $userId);
    }

    /**
     * Starts a confirmation: the signed-in account proves again, with one of its own passkeys, that
     * the person is present (a step-up, for example before adding a passkey). Its ceremony can only
     * be finished by {@see finishConfirmation()}, never by a sign-in, and the reverse.
     */
    public function beginConfirmation(string $userId): Ceremony
    {
        return $this->beginAssertion('confirm', $userId);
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

    private function beginAssertion(string $purpose, ?string $userId): Ceremony
    {
        $challenge = random_bytes(32);
        $allowed = $userId === null ? [] : $this->credentials->forUser($userId);
        if ($userId !== null && $allowed === []) {
            throw PasskeyException::invalidPasskey();
        }
        $id = $this->remember([
            'purpose' => $purpose,
            'challenge' => Base64Url::encode($challenge),
            'userId' => $userId,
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
            $stored = $this->credentials->find($public->rawId);
            $unknown = $stored === null;
            if ($stored === null || ($expectedUser !== null && ! hash_equals($stored->userId, $expectedUser))) {
                throw new InvalidArgumentException('Unknown passkey.');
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

    /** @return list<StoredPasskey> */
    public function passkeys(string $userId): array
    {
        return $this->credentials->forUser($userId);
    }

    /**
     * What a signed-in client needs for WebAuthn's Signal API: the relying-party ID, the account's
     * user handle (base64url, as the authenticator stores it) and the IDs of every passkey the server
     * still accepts for the account. Passing it to `signalAllAcceptedCredentials` lets the passkey
     * provider hide passkeys deleted here. Only for the account itself, never for a guest.
     *
     * @return array{rpId: string, userId: string, allAcceptedCredentialIds: list<string>}
     */
    public function signals(string $userId): array
    {
        $passkeys = $this->credentials->forUser($userId);
        $handle = $passkeys === [] ? $this->userHandle($userId) : $passkeys[0]->userHandle;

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
        return Key::create($data)->alg();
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

    private function steps(): CeremonyStepManagerFactory
    {
        $factory = new CeremonyStepManagerFactory;
        $factory->setAllowedOrigins($this->relyingParty->allowedOrigins());
        $factory->setAlgorithmManager($this->algorithms->manager());
        $factory->setAttestationStatementSupportManager($this->attestations());

        return $factory;
    }
}
