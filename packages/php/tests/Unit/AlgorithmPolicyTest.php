<?php

declare(strict_types=1);

namespace Jw1980\Passkey\Tests\Unit;

use Cose\Algorithm\Signature\MLDSA\MLDSA65;
use Cose\Algorithm\Signature\Signature;
use Cose\Key\RsaKey;
use InvalidArgumentException;
use Jw1980\Passkey\AlgorithmPolicy;
use Jw1980\Passkey\Base64Url;
use Jw1980\Passkey\PasskeyException;
use Jw1980\Passkey\PasskeyServer;
use Jw1980\Passkey\Tests\Support\Fixture;
use Jw1980\Passkey\Tests\Support\SoftPasskey;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/** The ordered algorithm allow-list: configuration, registration, sign-in and ML-DSA where available. */
final class AlgorithmPolicyTest extends TestCase
{
    private Fixture $fixture;

    protected function setUp(): void
    {
        $this->fixture = new Fixture;
    }

    private function refused(string $code, callable $action): void
    {
        try {
            $action();
        } catch (PasskeyException $refusal) {
            self::assertSame($code, $refusal->errorCode);

            return;
        }
        self::fail("Expected the refusal '{$code}'.");
    }

    /** @param list<int> $identifiers */
    private function server(array $identifiers): PasskeyServer
    {
        return $this->fixture->server(new AlgorithmPolicy($identifiers));
    }

    public function test_the_default_is_es256_then_rs256(): void
    {
        self::assertSame([-7, -257], (new AlgorithmPolicy)->identifiers());
        self::assertSame([-7, -257], AlgorithmPolicy::DEFAULT);
        $options = $this->fixture->server(null)->beginRegistration(Fixture::user())->publicKey;
        self::assertSame([['type' => 'public-key', 'alg' => -7], ['type' => 'public-key', 'alg' => -257]], $options['pubKeyCredParams']);
    }

    public function test_the_default_accepts_es256_and_rs256_and_records_the_algorithm(): void
    {
        $es256 = $this->fixture->enroll('user-1');
        $rs256 = $this->fixture->enroll('user-2', device: new SoftPasskey(algorithm: -257));

        self::assertSame(-7, $this->fixture->credentials->find($es256->credentialId)?->algorithm);
        self::assertSame(-257, $this->fixture->credentials->find($rs256->credentialId)?->algorithm);
        self::assertSame([-257 => 1, -7 => 1], $this->fixture->credentials->countByAlgorithm());

        foreach (['user-1' => $es256, 'user-2' => $rs256] as $user => $device) {
            $ceremony = $this->fixture->server->beginAuthentication();
            $result = $this->fixture->server->finishAuthentication($ceremony->id, $device->assert($ceremony->publicKey, Fixture::ORIGIN));
            self::assertSame($user, $result->userId);
            self::assertSame($device->algorithm, $result->passkey->algorithm);
        }
    }

    /** PK-06: an RSA passkey under 2048 bits is never stored. */
    public function test_a_1024_bit_rsa_passkey_is_refused_at_registration(): void
    {
        $this->refused(PasskeyException::INVALID_REGISTRATION, fn () => $this->fixture->enroll('user-1', device: new SoftPasskey(algorithm: -257, rsaBits: 1024)));
        self::assertSame([], $this->fixture->server->passkeys('user-1'));
        // One bit short of the minimum is refused too.
        $this->refused(PasskeyException::INVALID_REGISTRATION, fn () => $this->fixture->enroll('user-1', device: new SoftPasskey(algorithm: -257, rsaBits: 2047)));
    }

    /** A weak key stored by an earlier version no longer verifies: the verifier itself refuses it. */
    public function test_the_verifier_refuses_a_signature_of_a_1024_bit_rsa_key(): void
    {
        $verifier = (new AlgorithmPolicy)->manager()->get(-257);
        self::assertInstanceOf(Signature::class, $verifier);
        foreach ([1024 => false, 2048 => true] as $bits => $accepted) {
            $private = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => $bits]);
            self::assertNotFalse($private);
            openssl_sign('data', $signature, $private, OPENSSL_ALGO_SHA256);
            $details = openssl_pkey_get_details($private);
            self::assertIsArray($details);
            $key = RsaKey::create([1 => 3, -1 => $details['rsa']['n'], -2 => $details['rsa']['e']]);
            self::assertSame($accepted, $verifier->verify('data', $key, $signature), "{$bits} bits");
        }
    }

    public function test_the_options_follow_the_configured_order(): void
    {
        $options = $this->server([-257, -7])->beginRegistration(Fixture::user())->publicKey;

        self::assertSame([['type' => 'public-key', 'alg' => -257], ['type' => 'public-key', 'alg' => -7]], $options['pubKeyCredParams']);
    }

    /** @return iterable<string, array{list<int>, int}> */
    public static function unlisted(): iterable
    {
        yield 'ES256 when only RS256 is accepted' => [[-257], -7];
        yield 'RS256 when only ES256 is accepted' => [[-7], -257];
        yield 'ES384 when only ES256 and RS256 are accepted' => [[-7, -257], -35];
        yield 'ES256 when only ES384 is accepted' => [[-35], -7];
    }

    /** @param list<int> $accepted */
    #[DataProvider('unlisted')]
    public function test_a_correctly_signed_passkey_with_an_unlisted_algorithm_is_refused(array $accepted, int $algorithm): void
    {
        $server = $this->server($accepted);
        $device = new SoftPasskey(algorithm: $algorithm);
        $ceremony = $server->beginRegistration(Fixture::user());

        $this->refused('invalid_registration', fn () => $server->finishRegistration(
            $ceremony->id, $device->register($ceremony->publicKey, Fixture::ORIGIN), Fixture::user(),
        ));
        self::assertNull($this->fixture->credentials->find($device->credentialId));
        self::assertSame([], $this->fixture->credentials->countByAlgorithm());

        // The same authenticator registers where its algorithm is listed: the refusal is the policy.
        $this->fixture->enroll(device: $device, server: $this->server([$algorithm]));
        self::assertSame($algorithm, $this->fixture->credentials->find($device->credentialId)?->algorithm);
    }

    public function test_a_passkey_whose_algorithm_was_removed_from_the_list_cannot_sign_in(): void
    {
        $device = $this->fixture->enroll();
        $server = $this->server([-257]);
        $ceremony = $server->beginAuthentication();

        $this->refused('invalid_passkey', fn () => $server->finishAuthentication($ceremony->id, $device->assert($ceremony->publicKey, Fixture::ORIGIN)));

        // Still accepted by a server that lists it.
        $ceremony = $this->fixture->server->beginAuthentication();
        self::assertSame('user-1', $this->fixture->server->finishAuthentication($ceremony->id, $device->assert($ceremony->publicKey, Fixture::ORIGIN))->userId);
    }

    /** @return iterable<string, array{array<array-key, mixed>, string}> */
    public static function badLists(): iterable
    {
        yield 'empty' => [[], 'at least one'];
        yield 'EdDSA, not offered' => [[-7, -8], 'not supported'];
        yield 'ES512, not offered' => [[-36], 'not supported'];
        yield 'reserved zero' => [[0], 'not supported'];
        yield 'duplicate' => [[-7, -257, -7], 'twice'];
        yield 'a string' => [['-7'], 'integer'];
        yield 'null' => [[null], 'integer'];
    }

    /** @param array<array-key, mixed> $identifiers */
    #[DataProvider('badLists')]
    public function test_a_bad_list_is_a_configuration_error(array $identifiers, string $message): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage($message);

        new AlgorithmPolicy($identifiers);
    }

    public function test_an_es384_passkey_registers_and_signs_in_and_es256_still_registers_as_fallback(): void
    {
        self::assertTrue(AlgorithmPolicy::isSupported(AlgorithmPolicy::ES384));
        $server = $this->server([-35, -7, -257]);
        self::assertSame(-35, $server->beginRegistration(Fixture::user('probe'))->publicKey['pubKeyCredParams'][0]['alg']);

        $device = $this->fixture->enroll(device: new SoftPasskey(algorithm: -35), server: $server);
        self::assertSame(-35, $this->fixture->credentials->find($device->credentialId)?->algorithm);

        $ceremony = $server->beginAuthentication();
        self::assertSame('user-1', $server->finishAuthentication($ceremony->id, $device->assert($ceremony->publicKey, Fixture::ORIGIN))->userId);

        // A changed signature byte is refused: the library really verifies the P-384 signature.
        $ceremony = $server->beginAuthentication();
        $response = $device->assert($ceremony->publicKey, Fixture::ORIGIN);
        $signature = (string) Base64Url::decode($response['response']['signature']);
        $signature[12] = chr(ord($signature[12]) ^ 0x01);
        $response['response']['signature'] = Base64Url::encode($signature);
        $this->refused('invalid_passkey', fn () => $server->finishAuthentication($ceremony->id, $response));

        // An ES256-only authenticator (Apple, Google Password Manager) takes the next entry.
        $this->fixture->enroll('user-2', server: $server);
        self::assertSame([-35 => 1, -7 => 1], $this->fixture->credentials->countByAlgorithm());

        // The default list does not accept the ES384 passkey.
        $ceremony = $this->fixture->server->beginAuthentication();
        $this->refused('invalid_passkey', fn () => $this->fixture->server->finishAuthentication($ceremony->id, $device->assert($ceremony->publicKey, Fixture::ORIGIN)));
    }

    public function test_the_recommended_list_puts_es384_before_es256_and_never_offers_eddsa(): void
    {
        $expected = AlgorithmPolicy::isSupported(AlgorithmPolicy::ML_DSA_65) ? [-49, -35, -7, -257] : [-35, -7, -257];
        self::assertSame($expected, AlgorithmPolicy::recommended());
        self::assertNotContains(-8, AlgorithmPolicy::recommended());
        self::assertFalse(AlgorithmPolicy::isSupported(-8));
        self::assertSame($expected, (new AlgorithmPolicy(AlgorithmPolicy::recommended()))->identifiers());
    }

    /** @return iterable<string, array{int}> */
    public static function mldsa(): iterable
    {
        yield 'ML-DSA-44' => [-48];
        yield 'ML-DSA-65' => [-49];
        yield 'ML-DSA-87' => [-50];
    }

    /**
     * Runs on every runtime: without ML-DSA support the identifier is refused at construction, never
     * dropped; with it the identifier is accepted and reaches the verifier.
     */
    #[DataProvider('mldsa')]
    public function test_ml_dsa_is_accepted_only_where_this_runtime_verifies_it(int $identifier): void
    {
        $runtime = PHP_VERSION_ID >= 80400 && class_exists('Cose\\Algorithm\\Signature\\MLDSA\\MLDSA65')
            && MLDSA65::isSupported();
        self::assertSame($runtime, AlgorithmPolicy::isSupported($identifier));

        if (! $runtime) {
            try {
                new AlgorithmPolicy([$identifier, -7, -257]);
                self::fail('An ML-DSA identifier was accepted on a runtime that cannot verify it.');
            } catch (InvalidArgumentException $error) {
                self::assertStringContainsString('cannot be verified on this runtime', $error->getMessage());
            }

            return;
        }
        $policy = new AlgorithmPolicy([$identifier, -7, -257]);
        self::assertSame([$identifier, -7, -257], $policy->identifiers());
        self::assertTrue($policy->manager()->has($identifier));
    }

    /** PK-10: every parameter set of the opt-in list works end to end, and fits the stored columns. */
    #[DataProvider('mldsa')]
    public function test_each_ml_dsa_parameter_set_registers_and_signs_in_where_the_runtime_supports_it(int $identifier): void
    {
        if (! AlgorithmPolicy::isSupported($identifier)) {
            self::markTestSkipped('ML-DSA needs web-auth/cose-lib 4.9+, PHP 8.4+ and OpenSSL 3.5+.');
        }
        $server = $this->server([$identifier, -7]);
        $device = $this->fixture->enroll(device: new SoftPasskey(algorithm: $identifier), server: $server);
        $stored = $this->fixture->credentials->find($device->credentialId);
        self::assertNotNull($stored);
        self::assertSame($identifier, $stored->algorithm);
        // MySQL's TEXT column holds 65535 bytes; the largest key stays far below it.
        self::assertLessThan(65535, strlen(base64_encode($stored->publicKey)));

        $ceremony = $server->beginAuthentication();
        self::assertSame('user-1', $server->finishAuthentication($ceremony->id, $device->assert($ceremony->publicKey, Fixture::ORIGIN))->userId);
    }

    public function test_an_ml_dsa_65_passkey_registers_and_signs_in_where_the_runtime_supports_it(): void
    {
        if (! AlgorithmPolicy::isSupported(AlgorithmPolicy::ML_DSA_65)) {
            self::markTestSkipped(sprintf(
                'ML-DSA-65 cannot be verified here (PHP %s, %s): web-auth/cose-lib needs PHP 8.4+ and OpenSSL 3.5+.',
                PHP_VERSION,
                OPENSSL_VERSION_TEXT,
            ));
        }
        $server = $this->server([-49, -7, -257]);
        self::assertSame(-49, $server->beginRegistration(Fixture::user('probe'))->publicKey['pubKeyCredParams'][0]['alg']);

        $device = $this->fixture->enroll(device: new SoftPasskey(algorithm: -49), server: $server);
        self::assertSame(-49, $this->fixture->credentials->find($device->credentialId)?->algorithm);

        $ceremony = $server->beginAuthentication();
        self::assertSame('user-1', $server->finishAuthentication($ceremony->id, $device->assert($ceremony->publicKey, Fixture::ORIGIN))->userId);

        // A changed signature byte is refused.
        $ceremony = $server->beginAuthentication();
        $response = $device->assert($ceremony->publicKey, Fixture::ORIGIN);
        $signature = (string) Base64Url::decode($response['response']['signature']);
        $signature[10] = chr(ord($signature[10]) ^ 0x01);
        $response['response']['signature'] = Base64Url::encode($signature);
        $this->refused('invalid_passkey', fn () => $server->finishAuthentication($ceremony->id, $response));

        // A classical authenticator still registers against the same list (fallback).
        $this->fixture->enroll('user-2', server: $server);
        self::assertSame([-49 => 1, -7 => 1], $this->fixture->credentials->countByAlgorithm());

        // A server without ML-DSA on its list does not let the ML-DSA passkey sign in.
        $classical = $this->fixture->server;
        $ceremony = $classical->beginAuthentication();
        $this->refused('invalid_passkey', fn () => $classical->finishAuthentication($ceremony->id, $device->assert($ceremony->publicKey, Fixture::ORIGIN)));
    }
}
