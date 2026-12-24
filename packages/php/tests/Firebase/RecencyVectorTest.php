<?php

declare(strict_types=1);

namespace Jw1980\Passkey\Tests\Firebase;

use Jw1980\Passkey\Firebase\IdTokenVerifier;
use Jw1980\Passkey\Tests\Support\FirebaseKeys;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Clock\MockClock;

/** PK-08: PHP and Rust measure recency alike, on the same vector (the Rust side is in tests/verify.rs). */
final class RecencyVectorTest extends TestCase
{
    public function test_recency_follows_the_shared_vector(): void
    {
        $vector = json_decode((string) file_get_contents(__DIR__.'/../../../firebase/tests/fixtures/recency.json'), true, 16, JSON_THROW_ON_ERROR);
        $clock = new MockClock('2026-12-24 12:00:00', 'UTC');
        $now = $clock->now()->getTimestamp();
        $verifier = IdTokenVerifier::forProject(FirebaseKeys::PROJECT, new FirebaseKeys, $clock);
        self::assertGreaterThanOrEqual(8, count($vector['cases']));
        foreach ($vector['cases'] as $case) {
            $claims = ['auth_time' => $now + $case['auth_time'], 'firebase' => ['sign_in_provider' => $case['provider']]];
            if (isset($case['login_method'])) {
                $claims['login_method'] = $case['login_method'];
            }
            if (isset($case['login_auth_time'])) {
                $claims['login_auth_time'] = $now + $case['login_auth_time'];
            }
            $identity = $verifier->verify(FirebaseKeys::idToken($now, $claims));

            self::assertSame($now + $case['effective'], $identity->effectiveAuthTime(), $case['name']);
            self::assertSame($case['recent'], $identity->isRecent($vector['window']), $case['name']);
        }
    }
}
