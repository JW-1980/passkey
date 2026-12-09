<?php

declare(strict_types=1);

namespace Jw1980\Passkey\Tests\Laravel;

use Illuminate\Support\Facades\Route;
use Jw1980\Passkey\Laravel\Http\ClientScriptController;
use Orchestra\Testbench\Attributes\DefineEnvironment;
use PHPUnit\Framework\Attributes\DataProvider;

/** The script route under other configurations: switched off, another prefix, a token API. */
final class ClientScriptVariantsTest extends TestCase
{
    protected function switchedOff($app): void
    {
        $app['config']->set('passkey.routes.client_script', false);
    }

    protected function otherPrefix($app): void
    {
        $app['config']->set('passkey.routes.prefix', '/auth/keys/');
    }

    protected function tokenApi($app): void
    {
        $app['config']->set('passkey.routes.middleware', ['api']);
        $app['config']->set('passkey.routes.auth_middleware', ['auth:nothing-signs-in-here']);
    }

    protected function configPublishedBeforeTheKeyExisted($app): void
    {
        $routes = (array) $app['config']->get('passkey.routes');
        unset($routes['client_script']);
        $app['config']->set('passkey.routes', $routes);
    }

    protected function allRoutesOff($app): void
    {
        $app['config']->set('passkey.routes.enabled', false);
    }

    #[DefineEnvironment('switchedOff')]
    public function test_switched_off_there_is_no_route_and_the_passkey_routes_stay(): void
    {
        $this->get('/passkey/client.js')->assertNotFound();
        self::assertFalse(Route::has('passkey.client'));

        $this->postJson('/passkey/login/options')->assertOk();
    }

    #[DefineEnvironment('otherPrefix')]
    public function test_the_route_follows_the_prefix(): void
    {
        self::assertSame('/auth/keys/client.js', route('passkey.client', [], false));
        $this->get('/auth/keys/client.js')->assertOk()->assertHeader('X-Content-Type-Options', 'nosniff');
        $this->get('/passkey/client.js')->assertNotFound();
        $this->postJson('/auth/keys/login/options')->assertOk();
    }

    #[DefineEnvironment('tokenApi')]
    public function test_the_script_needs_no_sign_in_when_the_routes_are_a_token_api(): void
    {
        $response = $this->get('/passkey/client.js')->assertOk();

        self::assertSame(file_get_contents(ClientScriptController::PATH), $response->getContent());
        self::assertSame([], $response->headers->getCookies());
    }

    #[DefineEnvironment('configPublishedBeforeTheKeyExisted')]
    public function test_a_published_config_without_the_key_still_serves_the_script(): void
    {
        $this->get('/passkey/client.js')->assertOk();
    }

    #[DefineEnvironment('allRoutesOff')]
    public function test_without_the_package_routes_there_is_no_script_route(): void
    {
        $this->get('/passkey/client.js')->assertNotFound();
        self::assertFalse(Route::has('passkey.client'));
    }

    /** @return iterable<string, array{string}> */
    public static function safeMethods(): iterable
    {
        yield 'GET' => ['GET'];
        yield 'HEAD' => ['HEAD'];
    }

    #[DataProvider('safeMethods')]
    public function test_a_signed_in_account_gets_the_same_public_answer(string $method): void
    {
        $response = $this->actingAs($this->user())->call($method, '/passkey/client.js')->assertOk();

        self::assertStringContainsString('public', (string) $response->headers->get('Cache-Control'));
        self::assertStringNotContainsString('private', (string) $response->headers->get('Cache-Control'));
        self::assertSame([], $response->headers->getCookies());
    }
}
