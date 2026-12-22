<?php

declare(strict_types=1);

namespace Jw1980\Passkey\Tests\Laravel;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Route;
use Jw1980\Passkey\Handoff\HandoffGrant;
use Jw1980\Passkey\Handoff\HandoffServer;
use Jw1980\Passkey\Laravel\Contracts\CompletesHandoff;
use Jw1980\Passkey\Laravel\Contracts\ResolvesPasskeyUser;
use Jw1980\Passkey\Tests\Support\TestUser;
use Symfony\Component\HttpKernel\Exception\HttpException;

/**
 * The setup of docs/integration.md for a native app, with the CSRF check really on (outside the
 * testing environment Laravel does not skip it): the app's own token route calls HandoffServer.
 */
final class NativeHandoffCsrfTest extends TestCase
{
    private const VERIFIER = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';

    private const CHALLENGE = 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM';

    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);
        $app['env'] = 'production';
        $app['config']->set('passkey.handoff.enabled', true);
        $app['config']->set('passkey.handoff.completer', NativeAppCompleter::class);
        $app['config']->set('passkey.handoff.native_clients', ['android-app']);
        $app['config']->set('auth.guards.app-token', ['driver' => 'app-token', 'provider' => 'users']);
    }

    protected function setUp(): void
    {
        parent::setUp();
        Auth::viaRequest('app-token', static fn (Request $request): ?TestUser => $request->bearerToken() === 'app-token-of-ada'
            ? TestUser::query()->where('name', 'Ada')->first()
            : null);
        Route::post('app/handoff-code', function (Request $request, HandoffServer $handoff, ResolvesPasskeyUser $users, CompletesHandoff $completer) {
            $account = $request->user();
            $challenge = $request->input('challenge');
            abort_unless($account !== null && is_string($challenge), 422);
            $handoff->checkNativeRequest($challenge, 'android-app');
            $context = $completer->approve($request, $account, 'android-app');

            return response()->json(['code' => $handoff->authorizeNative($users->resolve($account)->id, $challenge, 'android-app', $context)])
                ->header('Cache-Control', 'no-store');
        })->middleware(['auth:app-token', 'throttle:passkey']);
    }

    public function test_the_session_route_answers_419_to_a_client_without_a_csrf_token(): void
    {
        $this->actingAs($this->user())
            ->postJson('/passkey/handoff/authorize', ['challenge' => self::CHALLENGE, 'client' => 'android-app'])
            ->assertStatus(419);
        $this->assertDatabaseCount('passkey_challenges', 0);
    }

    public function test_the_apps_own_token_route_issues_a_code_that_redeems_without_a_csrf_token(): void
    {
        $user = $this->user();

        $code = (string) $this->withToken('app-token-of-ada')
            ->postJson('/app/handoff-code', ['challenge' => self::CHALLENGE])
            ->assertOk()->json('code');

        $this->flushHeaders()->postJson('/passkey/handoff/exchange', ['code' => $code, 'code_verifier' => self::VERIFIER, 'client' => 'android-app'])
            ->assertOk()->assertExactJson(['token' => "android-app-session-of-{$user->id}"]);
    }

    public function test_the_route_needs_the_token_and_approve_refuses_a_browser_session(): void
    {
        $user = $this->user();
        $this->postJson('/app/handoff-code', ['challenge' => self::CHALLENGE])->assertUnauthorized();

        $request = Request::create('/passkey/handoff/authorize', 'POST');
        $request->setLaravelSession($this->app['session']->driver());
        $request->headers->set('Authorization', 'Bearer app-token-of-ada');

        $this->expectExceptionObject(new HttpException(403));
        (new NativeAppCompleter)->approve($request, $user, 'android-app');
    }
}

/** `approve()` of docs/integration.md. */
final class NativeAppCompleter implements CompletesHandoff
{
    public function approve(Request $request, Authenticatable $user, ?string $client = null): array
    {
        // A native name only for the app's token, never for a browser session.
        if ($client === 'android-app' && ($request->hasSession() || $request->bearerToken() === null)) {
            abort(403);
        }

        return [];
    }

    public function complete(Request $request, HandoffGrant $grant): array
    {
        return ['token' => "{$grant->client}-session-of-{$grant->userId}"];
    }
}
