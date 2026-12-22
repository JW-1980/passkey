<?php

declare(strict_types=1);

namespace Jw1980\Passkey\Tests\Unit;

use InvalidArgumentException;
use Jw1980\Passkey\Base64Url;
use Jw1980\Passkey\Handoff\HandoffServer;
use Jw1980\Passkey\PasskeyException;
use Jw1980\Passkey\Tests\Support\Fixture;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class HandoffServerTest extends TestCase
{
    /** RFC 7636 Appendix B. */
    private const VERIFIER = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';

    private const CHALLENGE = 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM';

    private const STATE = 'c3RhdGUtb2YtNDMtY2hhcmFjdGVycy1iYXNlNjR1cmw';

    private const WEB = 'https://web.example/sign-in/done';

    private Fixture $fixture;

    private HandoffServer $handoff;

    protected function setUp(): void
    {
        $this->fixture = new Fixture;
        $this->handoff = new HandoffServer($this->fixture->challenges, clients: ['web' => self::WEB, 'other' => 'https://other.example:8443/done']);
    }

    private function webCode(string $client = 'web'): string
    {
        return $this->code($this->handoff->authorizeClient('user-1', self::CHALLENGE, $client, self::STATE, ['audience' => 'hub']));
    }

    private function code(string $redirect): string
    {
        parse_str((string) parse_url($redirect, PHP_URL_QUERY), $query);

        return (string) $query['code'];
    }

    private function refusedExchange(string $code, string $verifier, ?string $client = null): void
    {
        try {
            $this->handoff->exchange($code, $verifier, $client);
            self::fail('Expected a refusal.');
        } catch (PasskeyException $refusal) {
            self::assertSame(PasskeyException::INVALID_HANDOFF, $refusal->errorCode);
            self::assertSame(400, $refusal->httpStatus);
        }
    }

    public function test_the_code_goes_to_the_loopback_address_and_redeems_with_the_verifier(): void
    {
        $redirect = $this->handoff->authorize('user-1', self::CHALLENGE, 51234, self::STATE, ['secondFactor' => true]);

        self::assertMatchesRegularExpression(
            '#^http://127\.0\.0\.1:51234/callback\?code=[A-Za-z0-9_-]{43}&state='.self::STATE.'$#',
            $redirect,
        );
        $grant = $this->handoff->exchange($this->code($redirect), self::VERIFIER);
        self::assertSame('user-1', $grant->userId);
        self::assertSame(['secondFactor' => true], $grant->context);
    }

    public function test_a_native_client_code_has_no_address_and_is_bound_to_name_and_verifier(): void
    {
        $handoff = new HandoffServer($this->fixture->challenges, clients: ['web' => self::WEB], nativeClients: ['android', 'ios']);
        $issue = static fn (): string => $handoff->authorizeNative('user-1', self::CHALLENGE, 'android', ['audience' => 'hub']);
        $refused = static function (\Closure $action): void {
            try {
                $action();
                self::fail('Expected a refusal.');
            } catch (PasskeyException $refusal) {
                self::assertSame(PasskeyException::INVALID_HANDOFF, $refusal->errorCode);
            }
        };

        $code = $issue();
        self::assertMatchesRegularExpression('/^[A-Za-z0-9_-]{43}$/D', $code);
        $grant = $handoff->exchangeNative($code, self::VERIFIER, 'android');
        self::assertSame(['user-1', 'android', ['audience' => 'hub']], [$grant->userId, $grant->client, $grant->context]);
        $refused(static fn () => $handoff->exchangeNative($code, self::VERIFIER, 'android'));

        $refused(static fn () => $handoff->exchangeNative($issue(), self::VERIFIER, 'ios'));
        $refused(static fn () => $handoff->exchangeNative($issue(), str_repeat('a', 43), 'android'));
        foreach ([null, 'web', 'android'] as $asWebOrLoopback) {
            $refused(static fn () => $handoff->exchange($issue(), self::VERIFIER, $asWebOrLoopback));
        }
        $loopback = $this->code($handoff->authorize('user-1', self::CHALLENGE, 51234, self::STATE));
        $refused(static fn () => $handoff->exchangeNative($loopback, self::VERIFIER, 'android'));
        $web = $this->code($handoff->authorizeClient('user-1', self::CHALLENGE, 'web', self::STATE));
        $refused(static fn () => $handoff->exchangeNative($web, self::VERIFIER, 'web'));
        $refused(static fn () => $handoff->exchangeNative($issue(), self::VERIFIER, 'nobody'));
    }

    public function test_a_native_exchange_spends_the_code_also_for_an_unknown_name(): void
    {
        $configured = new HandoffServer($this->fixture->challenges, nativeClients: ['android']);
        $removed = new HandoffServer($this->fixture->challenges, nativeClients: ['other']);
        foreach ([[$configured, 'nobody'], [$removed, 'android']] as [$exchanger, $name]) {
            $code = $configured->authorizeNative('user-1', self::CHALLENGE, 'android');
            foreach ([[$exchanger, $name], [$configured, 'android']] as [$server, $client]) {
                try {
                    $server->exchangeNative($code, self::VERIFIER, $client);
                    self::fail("The code redeemed as {$client}.");
                } catch (PasskeyException $refusal) {
                    self::assertSame(PasskeyException::INVALID_HANDOFF, $refusal->errorCode);
                }
            }
        }
    }

    public function test_native_codes_are_only_issued_for_configured_names(): void
    {
        $handoff = new HandoffServer($this->fixture->challenges, clients: ['web' => self::WEB], nativeClients: ['android']);
        foreach (['web', 'ios', ''] as $name) {
            try {
                $handoff->authorizeNative('user-1', self::CHALLENGE, $name);
                self::fail("A code for {$name}.");
            } catch (PasskeyException $refusal) {
                self::assertSame(PasskeyException::INVALID_REQUEST, $refusal->errorCode);
            }
        }
        foreach ([[['web'], ['web' => self::WEB]], [['a', 'a'], []], [['b c'], []], [['x' => 'android'], []], [[5], []]] as [$names, $web]) {
            try {
                new HandoffServer($this->fixture->challenges, clients: $web, nativeClients: $names);
                self::fail('Expected a configuration error.');
            } catch (InvalidArgumentException) {
                $this->addToAssertionCount(1);
            }
        }
    }

    public function test_every_code_is_different(): void
    {
        $a = $this->code($this->handoff->authorize('user-1', self::CHALLENGE, 51234, self::STATE));
        $b = $this->code($this->handoff->authorize('user-1', self::CHALLENGE, 51234, self::STATE));

        self::assertNotSame($a, $b);
    }

    public function test_a_code_redeems_only_once(): void
    {
        $code = $this->code($this->handoff->authorize('user-1', self::CHALLENGE, 51234, self::STATE));
        $this->handoff->exchange($code, self::VERIFIER);

        $this->refusedExchange($code, self::VERIFIER);
    }

    public function test_a_wrong_verifier_is_refused_and_spends_the_code(): void
    {
        $code = $this->code($this->handoff->authorize('user-1', self::CHALLENGE, 51234, self::STATE));

        $this->refusedExchange($code, str_repeat('a', 43));
        $this->refusedExchange($code, self::VERIFIER);
    }

    public function test_a_code_expires(): void
    {
        $code = $this->code($this->handoff->authorize('user-1', self::CHALLENGE, 51234, self::STATE));
        $this->fixture->clock->sleep(60);

        $this->refusedExchange($code, self::VERIFIER);
    }

    public function test_an_unknown_or_malformed_code_or_verifier_is_refused(): void
    {
        $code = $this->code($this->handoff->authorize('user-1', self::CHALLENGE, 51234, self::STATE));

        $this->refusedExchange(Base64Url::encode(random_bytes(32)), self::VERIFIER);
        $this->refusedExchange('', self::VERIFIER);
        $this->refusedExchange($code.'x', self::VERIFIER);
        $this->refusedExchange($code, 'too-short');
        $this->refusedExchange($code, str_repeat('a', 129));
        $this->refusedExchange($code, self::VERIFIER.'%');
        // None of those reached the store, so the real pair still works.
        self::assertSame('user-1', $this->handoff->exchange($code, self::VERIFIER)->userId);
    }

    public function test_a_passkey_ceremony_id_is_not_a_handoff_code(): void
    {
        $ceremony = $this->fixture->server->beginAuthentication();

        $this->refusedExchange($ceremony->id, self::VERIFIER);
    }

    /** @return array<string, array{string, string, int, string}> */
    public static function badRequests(): array
    {
        return [
            'no account' => ['', self::CHALLENGE, 51234, self::STATE],
            'a short challenge' => ['user-1', 'short', 51234, self::STATE],
            'a challenge with other characters' => ['user-1', str_repeat('+', 43), 51234, self::STATE],
            'a state that breaks out of the query' => ['user-1', self::CHALLENGE, 51234, substr(self::STATE, 0, 38).'&x=1#'],
            'a privileged port' => ['user-1', self::CHALLENGE, 1023, self::STATE],
            'a port out of range' => ['user-1', self::CHALLENGE, 65536, self::STATE],
            'a negative port' => ['user-1', self::CHALLENGE, -1, self::STATE],
        ];
    }

    #[DataProvider('badRequests')]
    public function test_an_invalid_request_gets_no_code(string $userId, string $challenge, int $port, string $state): void
    {
        try {
            $this->handoff->authorize($userId, $challenge, $port, $state);
            self::fail('Expected a refusal.');
        } catch (PasskeyException $refusal) {
            self::assertSame(PasskeyException::INVALID_REQUEST, $refusal->errorCode);
        }
        self::assertSame(0, (int) $this->fixture->pdo->query('SELECT COUNT(*) FROM passkey_challenges')->fetchColumn());
    }

    public function test_a_client_code_goes_to_the_configured_address_exactly_and_redeems_with_the_client_name(): void
    {
        $redirect = $this->handoff->authorizeClient('user-1', self::CHALLENGE, 'web', self::STATE, ['audience' => 'hub']);

        self::assertMatchesRegularExpression('#^https://web\.example/sign-in/done\?code=[A-Za-z0-9_-]{43}&state='.self::STATE.'$#D', $redirect);
        $grant = $this->handoff->exchange($this->code($redirect), self::VERIFIER, 'web');
        self::assertSame('user-1', $grant->userId);
        self::assertSame(['audience' => 'hub'], $grant->context);
        self::assertSame('web', $grant->client);
    }

    public function test_a_grant_names_who_the_code_was_issued_for(): void
    {
        $loopback = $this->code($this->handoff->authorize('user-1', self::CHALLENGE, 51234, self::STATE));
        $other = $this->webCode('other');

        self::assertNull($this->handoff->exchange($loopback, self::VERIFIER)->client);
        self::assertSame('other', $this->handoff->exchange($other, self::VERIFIER, 'other')->client);
    }

    public function test_a_line_break_after_a_value_is_not_part_of_it(): void
    {
        $refused = function (callable $call, string $code = PasskeyException::INVALID_REQUEST): void {
            try {
                $call();
                self::fail('Expected a refusal.');
            } catch (PasskeyException $refusal) {
                self::assertSame($code, $refusal->errorCode);
            }
        };
        $refused(fn () => $this->handoff->authorize('user-1', self::CHALLENGE, 51234, self::STATE."\n"));
        $refused(fn () => $this->handoff->authorize('user-1', self::CHALLENGE."\n", 51234, self::STATE));
        $refused(fn () => $this->handoff->authorizeClient('user-1', self::CHALLENGE, 'web', self::STATE."\n"));
        $refused(fn () => $this->handoff->checkRequest(self::CHALLENGE, self::STATE."\n", null, 'web'));
        $refused(fn () => $this->handoff->denyClient('web', self::STATE."\n"));
        $refused(fn () => $this->handoff->denyClient("web\n", self::STATE));
        self::assertSame(0, (int) $this->fixture->pdo->query('SELECT COUNT(*) FROM passkey_challenges')->fetchColumn());

        // Refused on its form, before the code is read: the code stays for the right verifier.
        $code = $this->webCode();
        $refused(fn () => $this->handoff->exchange($code, self::VERIFIER."\n", 'web'), PasskeyException::INVALID_HANDOFF);
        $refused(fn () => $this->handoff->exchange($code."\n", self::VERIFIER, 'web'), PasskeyException::INVALID_HANDOFF);
        self::assertSame('user-1', $this->handoff->exchange($code, self::VERIFIER, 'web')->userId);
    }

    /** @return array<string, array{int|null, string|null}> */
    public static function badTargets(): array
    {
        return [
            'neither port nor client' => [null, null],
            'both' => [51234, 'web'],
            'a privileged port' => [1023, null],
            'a port out of range' => [65536, null],
            'an unknown client' => [null, 'nobody'],
        ];
    }

    #[DataProvider('badTargets')]
    public function test_a_request_is_checked_for_exactly_one_usable_target(?int $port, ?string $client): void
    {
        $this->expectException(PasskeyException::class);

        $this->handoff->checkRequest(self::CHALLENGE, self::STATE, $port, $client);
    }

    public function test_a_refusal_goes_to_the_configured_address_without_a_code(): void
    {
        self::assertSame(self::WEB.'?error=denied&state='.self::STATE, $this->handoff->denyClient('web', self::STATE));
        self::assertSame(0, (int) $this->fixture->pdo->query('SELECT COUNT(*) FROM passkey_challenges')->fetchColumn());
    }

    public function test_a_refusal_for_an_unknown_client_or_a_malformed_state_is_refused(): void
    {
        foreach ([['nobody', self::STATE], [self::WEB, self::STATE], ['web', 'short'], ['web', substr(self::STATE, 0, 38).'&x=1#']] as [$client, $state]) {
            try {
                $this->handoff->denyClient($client, $state);
                self::fail('Expected a refusal.');
            } catch (PasskeyException $refusal) {
                self::assertSame(PasskeyException::INVALID_REQUEST, $refusal->errorCode);
                self::assertSame(422, $refusal->httpStatus);
            }
        }
    }

    public function test_a_client_code_redeems_only_once(): void
    {
        $code = $this->webCode();
        $this->handoff->exchange($code, self::VERIFIER, 'web');

        $this->refusedExchange($code, self::VERIFIER, 'web');
    }

    /** @return array<string, array{string|null}> */
    public static function otherClients(): array
    {
        return [
            'the loopback app' => [null],
            'another configured client' => ['other'],
            'an unknown client' => ['nobody'],
            'an empty name' => [''],
            'another letter case' => ['WEB'],
        ];
    }

    #[DataProvider('otherClients')]
    public function test_a_client_code_is_not_redeemable_by_anyone_else_and_is_spent(?string $client): void
    {
        $code = $this->webCode();

        $this->refusedExchange($code, self::VERIFIER, $client);
        $this->refusedExchange($code, self::VERIFIER, 'web');
    }

    public function test_a_loopback_code_is_not_redeemable_with_a_client_name_and_is_spent(): void
    {
        $code = $this->code($this->handoff->authorize('user-1', self::CHALLENGE, 51234, self::STATE));

        $this->refusedExchange($code, self::VERIFIER, 'web');
        $this->refusedExchange($code, self::VERIFIER);
    }

    public function test_a_client_code_with_a_wrong_verifier_is_spent(): void
    {
        $code = $this->webCode();

        $this->refusedExchange($code, str_repeat('a', 43), 'web');
        $this->refusedExchange($code, self::VERIFIER, 'web');
    }

    /** @return array<string, array{string, string, string, string}> */
    public static function badClientRequests(): array
    {
        return [
            'an unknown client' => ['user-1', self::CHALLENGE, 'nobody', self::STATE],
            'a client address instead of a name' => ['user-1', self::CHALLENGE, self::WEB, self::STATE],
            'no account' => ['', self::CHALLENGE, 'web', self::STATE],
            'a short challenge' => ['user-1', 'short', 'web', self::STATE],
            'a state that breaks out of the query' => ['user-1', self::CHALLENGE, 'web', substr(self::STATE, 0, 38).'&x=1#'],
        ];
    }

    #[DataProvider('badClientRequests')]
    public function test_a_client_request_that_is_not_valid_gets_no_code(string $userId, string $challenge, string $client, string $state): void
    {
        try {
            $this->handoff->authorizeClient($userId, $challenge, $client, $state);
            self::fail('Expected a refusal.');
        } catch (PasskeyException $refusal) {
            self::assertSame(PasskeyException::INVALID_REQUEST, $refusal->errorCode);
        }
        self::assertSame(0, (int) $this->fixture->pdo->query('SELECT COUNT(*) FROM passkey_challenges')->fetchColumn());
    }

    /** @return array<string, array{array<array-key, mixed>}> */
    public static function badClients(): array
    {
        $address = static fn (mixed $value): array => [['web' => $value]];

        return [
            'http' => $address('http://web.example/done'),
            'http loopback' => $address('http://127.0.0.1:8000/done'),
            'another scheme' => $address('javascript:alert(1)'),
            'upper case scheme' => $address('HTTPS://web.example/done'),
            'a query' => $address('https://web.example/done?next=x'),
            'an empty query' => $address('https://web.example/done?'),
            'a fragment' => $address('https://web.example/done#x'),
            'an empty fragment' => $address('https://web.example/done#'),
            'user info' => $address('https://user:pw@web.example/done'),
            'a user without password' => $address('https://web.example@evil.example/done'),
            'no host' => $address('https:///done'),
            'a backslash' => $address('https://web.example\\@evil.example/done'),
            'a space' => $address('https://web.example/do ne'),
            'a line break' => $address("https://web.example/done\n"),
            'not a text' => $address(['https://web.example/done']),
            'nothing' => $address(null),
            'a list instead of a map' => [['https://web.example/done']],
            'a name with other characters' => [['we b' => 'https://web.example/done']],
            'a name that is too long' => [[str_repeat('a', 65) => 'https://web.example/done']],
        ];
    }

    /** @param array<array-key, mixed> $clients */
    #[DataProvider('badClients')]
    public function test_a_wrong_client_configuration_is_refused(array $clients): void
    {
        $this->expectException(InvalidArgumentException::class);

        new HandoffServer($this->fixture->challenges, clients: $clients);
    }

    public function test_a_client_name_of_digits_only_is_refused_with_the_reason(): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('a name of digits only');

        new HandoffServer($this->fixture->challenges, clients: ['123' => 'https://web.example/done']);
    }

    public function test_good_client_configurations_are_accepted_as_written(): void
    {
        $clients = ['web' => 'https://web.example/done', 'hub-web.2_x' => 'https://[::1]:8443/a/b', 'bare' => 'https://web.example'];

        self::assertSame($clients, HandoffServer::validateClients($clients));
        self::assertSame([], HandoffServer::validateClients([]));
    }

    public function test_the_callback_path_is_configurable_but_cannot_carry_a_host_or_query(): void
    {
        $custom = new HandoffServer($this->fixture->challenges, '/terug');
        self::assertStringStartsWith('http://127.0.0.1:1024/terug?code=', $custom->authorize('user-1', self::CHALLENGE, 1024, self::STATE));

        foreach (['callback', '/cb?x=1', '/cb#f', '@evil.example/', '/a b', "/cb\n"] as $path) {
            try {
                new HandoffServer($this->fixture->challenges, $path);
                self::fail("'{$path}' must be refused.");
            } catch (InvalidArgumentException) {
                $this->addToAssertionCount(1);
            }
        }
    }
}
