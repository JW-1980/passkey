<?php

declare(strict_types=1);

namespace Jw1980\Passkey\Tests\Laravel;

use Illuminate\Support\Facades\Route;
use Illuminate\Testing\TestResponse;
use Jw1980\Passkey\Laravel\Http\ClientScriptController;

/** The drop-in browser script: `GET {prefix}/client.js` and the `passkey-assets` publish tag. */
final class ClientScriptTest extends TestCase
{
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);
        // Far below the number of requests the tests make: the script must not be rate limited.
        $app['config']->set('passkey.rate_limit', 2);
    }

    private static function script(): string
    {
        $script = file_get_contents(ClientScriptController::PATH);
        self::assertIsString($script, 'packages/php/resources/dist/passkey.js is missing; run npm run build:dropin in packages/js.');

        return $script;
    }

    /** @return list<string> */
    private static function cacheControl(TestResponse $response): array
    {
        $directives = array_map(trim(...), explode(',', (string) $response->headers->get('Cache-Control')));
        sort($directives);

        return $directives;
    }

    public function test_the_package_ships_the_built_script(): void
    {
        $script = self::script();

        self::assertGreaterThan(5000, strlen($script));
        // The global is installed once as a fixed property, never by assignment (a second load is a no-op).
        self::assertMatchesRegularExpression('/\(window,"Passkey",/', $script, 'the script must define window.Passkey');
        self::assertStringContainsString('writable:!1,configurable:!1', $script);
        self::assertStringNotContainsString('.Passkey=', $script, 'window.Passkey must not be assigned');
        self::assertStringContainsString('redirect:"error"', $script);
        self::assertStringContainsString('/login/verify', $script);
        self::assertStringContainsString('X-XSRF-TOKEN', $script);
        // LR-5: nothing in it needs 'unsafe-eval' or 'unsafe-inline'.
        self::assertDoesNotMatchRegularExpression('/\beval\s*\(|new\s+Function\b|\bsetAttribute\(\s*["\']on/', $script);
    }

    public function test_the_route_serves_the_script_with_the_documented_headers(): void
    {
        $script = self::script();

        $response = $this->get('/passkey/client.js')->assertOk();

        self::assertSame($script, $response->getContent());
        self::assertSame('text/javascript; charset=utf-8', strtolower((string) $response->headers->get('Content-Type')));
        $response->assertHeader('X-Content-Type-Options', 'nosniff');
        $response->assertHeader('ETag', '"'.hash('sha256', $script).'"');
        self::assertSame(['max-age=3600', 'public'], self::cacheControl($response));
    }

    public function test_the_route_has_the_documented_name_and_no_middleware(): void
    {
        self::assertSame('/passkey/client.js', route('passkey.client', [], false));

        $route = Route::getRoutes()->getByName('passkey.client');
        self::assertNotNull($route);
        self::assertSame(['GET', 'HEAD'], $route->methods());
        self::assertSame([], $route->gatherMiddleware(), 'no session, no sign-in and no rate limit on a public file');
    }

    public function test_a_guest_gets_the_script_without_a_session_cookie_and_without_a_rate_limit(): void
    {
        for ($request = 0; $request < 6; $request++) {
            $response = $this->get('/passkey/client.js')->assertOk();
            self::assertSame([], $response->headers->getCookies());
        }
        $this->assertGuest();

        // The limit of this test does hold for the passkey routes themselves.
        $this->postJson('/passkey/login/options')->assertOk();
        $this->postJson('/passkey/login/options')->assertOk();
        $this->postJson('/passkey/login/options')->assertStatus(429);
        $this->get('/passkey/client.js')->assertOk();
    }

    public function test_a_matching_if_none_match_answers_304_without_a_body(): void
    {
        $etag = (string) $this->get('/passkey/client.js')->headers->get('ETag');
        self::assertMatchesRegularExpression('/^"[0-9a-f]{64}"$/', $etag, 'a strong validator');

        foreach ([$etag, 'W/'.$etag, '"other", '.$etag, '*'] as $header) {
            $response = $this->get('/passkey/client.js', ['If-None-Match' => $header])->assertStatus(304);
            self::assertSame('', $response->getContent());
            $response->assertHeader('ETag', $etag);
            self::assertSame(['max-age=3600', 'public'], self::cacheControl($response));
        }
    }

    public function test_another_if_none_match_gets_the_whole_script(): void
    {
        foreach (['"'.str_repeat('0', 64).'"', '"'.hash('sha256', self::script()).'x"', hash('sha256', self::script())] as $header) {
            $response = $this->get('/passkey/client.js', ['If-None-Match' => $header])->assertOk();
            self::assertSame(self::script(), $response->getContent());
        }
    }

    public function test_head_answers_the_headers_without_the_body(): void
    {
        $response = $this->call('HEAD', '/passkey/client.js')->assertOk();

        self::assertSame('', $response->getContent());
        $response->assertHeader('ETag', '"'.hash('sha256', self::script()).'"');
    }

    public function test_only_get_and_head_are_routed(): void
    {
        $this->post('/passkey/client.js')->assertStatus(405);
        $this->get('/passkey/client.jsx')->assertNotFound();
        $this->get('/passkey/dist/passkey.js')->assertNotFound();
    }

    public function test_the_publish_tag_copies_the_script_to_the_public_directory(): void
    {
        $target = $this->app->publicPath('vendor/passkey/passkey.js');
        self::assertFileDoesNotExist($target);

        try {
            $this->artisan('vendor:publish', ['--tag' => 'passkey-assets'])->assertExitCode(0)->run();

            self::assertFileExists($target);
            self::assertSame(self::script(), file_get_contents($target));
        } finally {
            @unlink($target);
            @rmdir(dirname($target));
            @rmdir(dirname($target, 2));
        }
    }

    public function test_other_publish_tags_do_not_copy_the_script(): void
    {
        $target = $this->app->publicPath('vendor/passkey/passkey.js');
        $config = $this->app->configPath('passkey.php');

        try {
            $this->artisan('vendor:publish', ['--tag' => 'passkey-config'])->assertExitCode(0)->run();

            self::assertFileExists($config);
            self::assertFileDoesNotExist($target);
        } finally {
            @unlink($config);
        }
    }
}
