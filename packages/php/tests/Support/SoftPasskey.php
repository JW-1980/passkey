<?php

declare(strict_types=1);

namespace Jw1980\Passkey\Tests\Support;

use CBOR\ByteStringObject;
use CBOR\MapObject;
use CBOR\NegativeIntegerObject;
use CBOR\TextStringObject;
use CBOR\UnsignedIntegerObject;
use Cose\Algorithm\Signature\MLDSA\MLDSA;
use Cose\Algorithm\Signature\MLDSA\MLDSA44;
use Cose\Algorithm\Signature\MLDSA\MLDSA65;
use Cose\Algorithm\Signature\MLDSA\MLDSA87;
use Cose\Key\AkpKey;
use InvalidArgumentException;
use Jw1980\Passkey\Base64Url;
use OpenSSLAsymmetricKey;
use stdClass;

/**
 * A passkey authenticator in software for the tests: ES256 (default) or RS256 through OpenSSL, or
 * ML-DSA-44/65/87 through web-auth/cose-lib where the runtime supports it. It answers WebAuthn
 * options the way a real authenticator and browser do: `clientDataJSON` with the challenge and
 * origin, authenticator data with the hash of the relying-party ID, the flags and the signature
 * counter, attestation format `none`, and a signature over the authenticator data and client data.
 */
final class SoftPasskey
{
    /** User present. */
    public const UP = 0x01;

    /** User verified. */
    public const UV = 0x04;

    /** Backup eligible (a synced passkey). */
    public const BE = 0x08;

    /** Backed up. */
    public const BS = 0x10;

    private const ATTESTED = 0x40;

    public readonly string $credentialId;

    /** Members that replace or add to `clientDataJSON`, such as `crossOrigin` and `topOrigin`. */
    public array $clientDataExtra = [];

    public int $counter = 0;

    /** The 16 raw bytes of the AAGUID sent at registration (all zeros: unknown provider). */
    public string $aaguid = "\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0";

    /** The user handle a discoverable credential stores at registration. */
    public ?string $userHandle = null;

    private OpenSSLAsymmetricKey|AkpKey $key;

    /** @param int $algorithm COSE identifier: -7 ES256, -35 ES384, -257 RS256, -48/-49/-50 ML-DSA */
    public function __construct(?string $credentialId = null, public readonly int $algorithm = -7, int $rsaBits = 2048)
    {
        $this->key = match ($algorithm) {
            -7 => openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']),
            -35 => openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'secp384r1']),
            -257 => openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => $rsaBits]),
            -48, -49, -50 => self::mldsa($algorithm)->keyPairFromSeed(random_bytes(32)),
            default => throw new InvalidArgumentException("No software authenticator for algorithm {$algorithm}."),
        } ?: throw new InvalidArgumentException('OpenSSL could not create a key.');
        $this->credentialId = $credentialId ?? random_bytes(32);
    }

    /** Throws on a runtime without ML-DSA (PHP before 8.4 or OpenSSL before 3.5). */
    private static function mldsa(int $algorithm): MLDSA
    {
        return match ($algorithm) {
            -48 => MLDSA44::create(),
            -49 => MLDSA65::create(),
            default => MLDSA87::create(),
        };
    }

    /**
     * @param  array<string, mixed>  $options  The `publicKey` creation options.
     * @return array<string, mixed> `RegistrationResponseJSON`
     */
    public function register(array $options, string $origin, int $flags = self::UP | self::UV, ?string $type = null): array
    {
        $this->userHandle = Base64Url::decode($options['user']['id']);
        $clientData = $this->clientData($type ?? 'webauthn.create', $options['challenge'], $origin);
        $authData = hash('sha256', $options['rp']['id'], true).chr($flags | self::ATTESTED).pack('N', $this->counter)
            .$this->aaguid.pack('n', strlen($this->credentialId)).$this->credentialId.$this->coseKey();
        $attestation = (string) MapObject::create()
            ->add(TextStringObject::create('fmt'), TextStringObject::create('none'))
            ->add(TextStringObject::create('attStmt'), MapObject::create())
            ->add(TextStringObject::create('authData'), ByteStringObject::create($authData));

        return [
            'id' => Base64Url::encode($this->credentialId),
            'rawId' => Base64Url::encode($this->credentialId),
            'type' => 'public-key',
            'response' => [
                'clientDataJSON' => Base64Url::encode($clientData),
                'attestationObject' => Base64Url::encode($attestation),
                'transports' => ['internal', 'hybrid'],
            ],
            'clientExtensionResults' => new stdClass,
            'authenticatorAttachment' => 'platform',
        ];
    }

    /**
     * @param  array<string, mixed>  $options  The `publicKey` request options.
     * @return array<string, mixed> `AuthenticationResponseJSON`
     */
    public function assert(
        array $options,
        string $origin,
        int $flags = self::UP | self::UV,
        bool $sendUserHandle = true,
        ?string $rpId = null,
        ?string $type = null,
    ): array {
        $this->counter++;
        $clientData = $this->clientData($type ?? 'webauthn.get', $options['challenge'], $origin);
        $authData = hash('sha256', $rpId ?? $options['rpId'], true).chr($flags).pack('N', $this->counter);
        $signature = $this->sign($authData.hash('sha256', $clientData, true));

        return [
            'id' => Base64Url::encode($this->credentialId),
            'rawId' => Base64Url::encode($this->credentialId),
            'type' => 'public-key',
            'response' => [
                'clientDataJSON' => Base64Url::encode($clientData),
                'authenticatorData' => Base64Url::encode($authData),
                'signature' => Base64Url::encode($signature),
                'userHandle' => $sendUserHandle && $this->userHandle !== null ? Base64Url::encode($this->userHandle) : null,
            ],
            'clientExtensionResults' => new stdClass,
            'authenticatorAttachment' => 'platform',
        ];
    }

    private function clientData(string $type, string $challenge, string $origin): string
    {
        return json_encode(
            $this->clientDataExtra + ['type' => $type, 'challenge' => $challenge, 'origin' => $origin, 'crossOrigin' => false],
            JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES,
        );
    }

    private function sign(string $data): string
    {
        if ($this->key instanceof AkpKey) {
            return self::mldsa($this->algorithm)->sign($data, $this->key);
        }
        openssl_sign($data, $signature, $this->key, $this->algorithm === -35 ? OPENSSL_ALGO_SHA384 : OPENSSL_ALGO_SHA256);

        return (string) $signature;
    }

    private function coseKey(): string
    {
        if ($this->key instanceof AkpKey) {
            return (string) MapObject::create()
                ->add(UnsignedIntegerObject::create(1), UnsignedIntegerObject::create(7))
                ->add(UnsignedIntegerObject::create(3), NegativeIntegerObject::create($this->algorithm))
                ->add(NegativeIntegerObject::create(-1), ByteStringObject::create($this->key->pub()));
        }
        $details = openssl_pkey_get_details($this->key);
        assert(is_array($details));
        if ($this->algorithm === -257) {
            return (string) MapObject::create()
                ->add(UnsignedIntegerObject::create(1), UnsignedIntegerObject::create(3))
                ->add(UnsignedIntegerObject::create(3), NegativeIntegerObject::create(-257))
                ->add(NegativeIntegerObject::create(-1), ByteStringObject::create($details['rsa']['n']))
                ->add(NegativeIntegerObject::create(-2), ByteStringObject::create($details['rsa']['e']));
        }
        // P-256 (curve 1, 32-byte coordinates) or P-384 (curve 2, 48-byte coordinates).
        $size = $this->algorithm === -35 ? 48 : 32;
        $x = str_pad($details['ec']['x'], $size, "\0", STR_PAD_LEFT);
        $y = str_pad($details['ec']['y'], $size, "\0", STR_PAD_LEFT);

        return (string) MapObject::create()
            ->add(UnsignedIntegerObject::create(1), UnsignedIntegerObject::create(2))
            ->add(UnsignedIntegerObject::create(3), NegativeIntegerObject::create($this->algorithm))
            ->add(NegativeIntegerObject::create(-1), UnsignedIntegerObject::create($this->algorithm === -35 ? 2 : 1))
            ->add(NegativeIntegerObject::create(-2), ByteStringObject::create($x))
            ->add(NegativeIntegerObject::create(-3), ByteStringObject::create($y));
    }
}
