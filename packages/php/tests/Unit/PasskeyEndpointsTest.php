<?php

declare(strict_types=1);

namespace Jw1980\Passkey\Tests\Unit;

use InvalidArgumentException;
use Jw1980\Passkey\WellKnown;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class PasskeyEndpointsTest extends TestCase
{
    public function test_document_lists_pages_and_algorithms_in_order(): void
    {
        self::assertSame([
            'enroll' => 'https://app.example/account/passkeys?add',
            'manage' => 'https://app.example/account/passkeys',
            'capabilities' => ['pubKeyCredParams' => [
                ['type' => 'public-key', 'alg' => -35],
                ['type' => 'public-key', 'alg' => -7],
            ]],
        ], WellKnown::passkeyEndpoints('https://app.example/account/passkeys?add', 'https://app.example/account/passkeys', [-35, -7]));
    }

    public function test_empty_members_are_left_out(): void
    {
        self::assertSame(['manage' => 'https://app.example/m'], WellKnown::passkeyEndpoints(null, 'https://app.example/m'));
        self::assertSame([], WellKnown::passkeyEndpoints('', null));
    }

    /** @return iterable<string, array{string}> */
    public static function badUrls(): iterable
    {
        yield 'http' => ['http://app.example/m'];
        yield 'relative' => ['/account/passkeys'];
        yield 'javascript' => ['javascript:alert(1)'];
        yield 'credentials' => ['https://u:p@app.example/m'];
    }

    #[DataProvider('badUrls')]
    public function test_refuses_a_url_that_is_not_absolute_https(string $url): void
    {
        $this->expectException(InvalidArgumentException::class);
        WellKnown::passkeyEndpoints($url, null);
    }
}
