<?php

declare(strict_types=1);

namespace Jw1980\Passkey\Tests\Firebase;

use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Jw1980\Passkey\Firebase\ApiKeyUserCheck;
use Jw1980\Passkey\Firebase\FirebaseException;
use Jw1980\Passkey\Firebase\HttpResponse;
use Jw1980\Passkey\Firebase\IdTokenVerifier;
use Jw1980\Passkey\Laravel\Http\Middleware\VerifyFirebaseToken;
use Jw1980\Passkey\Tests\Support\FakeHttp;
use Jw1980\Passkey\Tests\Support\FirebaseKeys;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpFoundation\Response;

/** L23: the `active` check without a service account. */
final class ApiKeyUserCheckTest extends TestCase
{
    private const KEY = 'AIzaTestKeyWithEnoughLength-1234567';

    private int $now;

    protected function setUp(): void
    {
        $this->now = time();
    }

    /** @param array<string, mixed> $user */
    private static function users(array $user = []): string
    {
        return (string) json_encode(['users' => [array_merge(['localId' => 'firebase-uid-1', 'validSince' => '1700000000'], $user)]]);
    }

    private function middleware(HttpResponse|\Closure $answer): array
    {
        $http = new FakeHttp($answer instanceof HttpResponse ? static fn () => $answer : $answer);
        $middleware = new VerifyFirebaseToken(
            IdTokenVerifier::forProject(FirebaseKeys::PROJECT, new FirebaseKeys),
            null,
            new ApiKeyUserCheck(self::KEY, $http),
        );

        return [$middleware, $http];
    }

    private function call(VerifyFirebaseToken $middleware, string $option = 'active'): Response
    {
        $request = Request::create('/x', 'POST');
        $request->headers->set('Authorization', 'Bearer '.FirebaseKeys::idToken($this->now));

        return $middleware->handle($request, static fn () => new JsonResponse(['ok' => true]), $option);
    }

    public function test_an_existing_enabled_user_whose_tokens_were_not_revoked_passes_and_the_call_is_the_documented_one(): void
    {
        [$middleware, $http] = $this->middleware(new HttpResponse(200, [], self::users()));
        self::assertSame(200, $this->call($middleware)->getStatusCode());
        self::assertCount(1, $http->requests);
        self::assertSame('POST', $http->requests[0]['method']);
        self::assertSame('https://identitytoolkit.googleapis.com/v1/accounts:lookup?key='.self::KEY, $http->requests[0]['url']);
        $body = json_decode((string) $http->requests[0]['body'], true);
        self::assertSame(['idToken'], array_keys($body));
        self::assertSame(FirebaseKeys::idToken($this->now), $body['idToken']);
    }

    /** @return iterable<string, array{HttpResponse, int}> */
    public static function refusals(): iterable
    {
        yield 'disabled user' => [new HttpResponse(200, [], self::users(['disabled' => true])), 401];
        yield 'tokens revoked after the sign-in' => [new HttpResponse(200, [], self::users(['validSince' => (string) (time() + 100)])), 401];
        yield 'no user in the answer' => [new HttpResponse(200, [], '{}'), 401];
        yield 'empty user list' => [new HttpResponse(200, [], '{"users":[]}'), 401];
        yield 'another user than the token names' => [new HttpResponse(200, [], self::users(['localId' => 'someone-else'])), 401];
        yield 'firebase refuses the token' => [new HttpResponse(400, [], '{"error":{"message":"INVALID_ID_TOKEN"}}'), 401];
        yield 'user deleted' => [new HttpResponse(400, [], '{"error":{"message":"USER_NOT_FOUND"}}'), 401];
        yield 'firebase refuses the key' => [new HttpResponse(400, [], '{"error":{"message":"API key not valid. Please pass a valid API key."}}'), 503];
        yield 'server error' => [new HttpResponse(500, [], '{"error":{"message":"INTERNAL"}}'), 503];
        yield 'not json' => [new HttpResponse(200, [], '<html>'), 503];
        yield 'unexpected validSince' => [new HttpResponse(200, [], self::users(['validSince' => 'soon'])), 503];
    }

    #[DataProvider('refusals')]
    public function test_every_doubt_refuses_fail_closed(HttpResponse $answer, int $status): void
    {
        [$middleware] = $this->middleware($answer);
        $response = $this->call($middleware);
        self::assertSame($status, $response->getStatusCode(), (string) $response->getContent());
    }

    public function test_an_unreachable_service_refuses_with_unavailable(): void
    {
        [$middleware] = $this->middleware(static function (): HttpResponse {
            throw FirebaseException::unavailable('network');
        });
        $response = $this->call($middleware);
        self::assertSame(503, $response->getStatusCode());
        self::assertStringContainsString('unavailable', (string) $response->getContent());
    }

    public function test_without_credentials_and_without_a_key_the_check_is_a_configuration_error_not_a_pass(): void
    {
        $middleware = new VerifyFirebaseToken(IdTokenVerifier::forProject(FirebaseKeys::PROJECT, new FirebaseKeys));
        $response = $this->call($middleware);
        self::assertSame(500, $response->getStatusCode());
    }

    public function test_the_key_is_checked_at_construction(): void
    {
        $this->expectException(FirebaseException::class);
        new ApiKeyUserCheck('short');
    }

    public function test_a_valid_since_at_the_sign_in_second_still_passes(): void
    {
        [$middleware] = $this->middleware(new HttpResponse(200, [], self::users(['validSince' => (string) ($this->now - 30)])));
        self::assertSame(200, $this->call($middleware)->getStatusCode(), 'auth_time equal to validSince is not revoked');
    }
}
