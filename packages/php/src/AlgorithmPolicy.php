<?php

declare(strict_types=1);

namespace Jw1980\Passkey;

use Cose\Algorithm\Manager;
use Cose\Algorithm\Signature\ECDSA\ES256;
use Cose\Algorithm\Signature\ECDSA\ES384;
use Cose\Algorithm\Signature\RSA\RS256;
use Cose\Algorithm\Signature\Signature;
use Cose\Key\RsaKeyValidator;
use InvalidArgumentException;
use Throwable;

/**
 * The passkey signature algorithms the relying party accepts, as an ordered list of COSE identifiers.
 *
 * The order is the order of `pubKeyCredParams`: an authenticator takes the first entry it supports, so
 * the list is a preference. The same list is used for the registration options, for the registration
 * check and for the verifier of sign-ins, so the server never advertises an algorithm it cannot
 * verify and never verifies one it does not accept.
 *
 * Only identifiers this process can really verify may be listed. ES256, ES384 and RS256 always can. ML-DSA
 * (RFC 9964) can only when web-auth/cose-lib provides it and its runtime probe passes: PHP 8.4 or
 * later and an OpenSSL library of 3.5 or later. Any other identifier, or an ML-DSA identifier on a
 * runtime without support, is a configuration error at construction, never a silently dropped entry.
 *
 * Recommended production order ({@see self::recommended()}): ML-DSA-65 first only where this runtime
 * verifies it, then ES384, ES256, RS256. ES256 must stay: Apple, Google Password Manager and Windows
 * Hello create ES256 keys, and an authenticator that supports none of the offered algorithms cannot
 * register at all. EdDSA (-8) is deliberately not offered, although WebAuthn Level 3 lists it for
 * coverage: no mainstream authenticator is EdDSA-only, and the OWASP Passkey cheat sheet (December
 * 2026) advises to stop offering EdDSA and P-256 where users have a tested replacement, so adding it
 * would widen the set of curve-based algorithms without gaining a single authenticator.
 */
final class AlgorithmPolicy
{
    public const ES256 = -7;

    public const ES384 = -35;

    public const RS256 = -257;

    public const ML_DSA_44 = -48;

    public const ML_DSA_65 = -49;

    public const ML_DSA_87 = -50;

    /** The list used when nothing is configured: the behaviour of every earlier version. */
    public const DEFAULT = [self::ES256, self::RS256];

    /**
     * The recommended production list for this runtime: ML-DSA-65 when it can be verified here,
     * then ES384, ES256 and RS256. Not the default, so that nothing changes for existing users;
     * switch to it after testing registration on the platforms your users have.
     *
     * @return list<int>
     */
    public static function recommended(): array
    {
        $list = self::isSupported(self::ML_DSA_65) ? [self::ML_DSA_65] : [];

        return [...$list, self::ES384, self::ES256, self::RS256];
    }

    /** COSE identifier => [name, algorithm class]. Nothing outside this map can be configured. */
    private const KNOWN = [
        self::ES256 => ['ES256', ES256::class],
        self::ES384 => ['ES384', ES384::class],
        self::RS256 => ['RS256', RS256::class],
        self::ML_DSA_44 => ['ML-DSA-44', 'Cose\\Algorithm\\Signature\\MLDSA\\MLDSA44'],
        self::ML_DSA_65 => ['ML-DSA-65', 'Cose\\Algorithm\\Signature\\MLDSA\\MLDSA65'],
        self::ML_DSA_87 => ['ML-DSA-87', 'Cose\\Algorithm\\Signature\\MLDSA\\MLDSA87'],
    ];

    /** @var list<int> */
    private readonly array $identifiers;

    /** @var list<Signature> */
    private readonly array $algorithms;

    /**
     * @param  array<array-key, mixed>  $identifiers  COSE identifiers, most preferred first.
     *
     * @throws InvalidArgumentException when the list is empty, holds a duplicate, a value that is not
     *                                  an integer, an identifier this library does not offer, or one
     *                                  this runtime cannot verify
     */
    public function __construct(array $identifiers = self::DEFAULT)
    {
        if ($identifiers === []) {
            throw new InvalidArgumentException('The passkey algorithm list must name at least one algorithm.');
        }
        $list = [];
        $algorithms = [];
        foreach ($identifiers as $identifier) {
            if (! is_int($identifier)) {
                throw new InvalidArgumentException('A passkey algorithm must be a COSE identifier (an integer), got '.get_debug_type($identifier).'.');
            }
            if (in_array($identifier, $list, true)) {
                throw new InvalidArgumentException("The passkey algorithm {$identifier} is listed twice.");
            }
            $algorithms[] = self::create($identifier);
            $list[] = $identifier;
        }
        $this->identifiers = $list;
        $this->algorithms = $algorithms;
    }

    /**
     * Whether an identifier may be configured in this process: it is one this library offers and the
     * runtime can verify it.
     */
    public static function isSupported(int $identifier): bool
    {
        if (! isset(self::KNOWN[$identifier])) {
            return false;
        }
        $class = self::KNOWN[$identifier][1];
        if (! class_exists($class)) {
            return false;
        }

        return ! method_exists($class, 'isSupported') || $class::isSupported() === true;
    }

    /** @return list<int> most preferred first */
    public function identifiers(): array
    {
        return $this->identifiers;
    }

    public function allows(int $identifier): bool
    {
        return in_array($identifier, $this->identifiers, true);
    }

    /** The verifier's algorithm manager: exactly the listed algorithms. */
    public function manager(): Manager
    {
        return Manager::create()->add(...$this->algorithms);
    }

    private static function create(int $identifier): Signature
    {
        if (! isset(self::KNOWN[$identifier])) {
            throw new InvalidArgumentException(
                "The passkey algorithm {$identifier} is not supported: configure ES256 (-7), ES384 (-35), RS256 (-257) or, where the runtime supports it, ML-DSA-44 (-48), ML-DSA-65 (-49) or ML-DSA-87 (-50)."
            );
        }
        [$name, $class] = self::KNOWN[$identifier];
        if (! self::isSupported($identifier)) {
            throw new InvalidArgumentException(
                "The passkey algorithm {$name} ({$identifier}) cannot be verified on this runtime: it needs web-auth/cose-lib 4.9 or later, PHP 8.4 or later and an OpenSSL library of 3.5 or later. Remove it from the list."
            );
        }
        try {
            // RFC 8230 §6.1: RSA keys of 2048 bits or more. An explicit validator makes cose-lib
            // refuse a smaller key; its default only warns (PK-06).
            $algorithm = $class === RS256::class ? RS256::create(RsaKeyValidator::create()) : $class::create();
        } catch (Throwable $failure) {
            throw new InvalidArgumentException("The passkey algorithm {$name} ({$identifier}) cannot be used here: ".$failure->getMessage(), 0, $failure);
        }
        if (! $algorithm instanceof Signature) {
            throw new InvalidArgumentException("The passkey algorithm {$name} ({$identifier}) is not a signature algorithm.");
        }

        return $algorithm;
    }
}
