<?php

declare(strict_types=1);

use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Str;

/*
 * The example application: pages that show the same Blade view with a different script tag,
 * a demo account without a password, and sign-out. Everything about passkeys is the package's
 * own: its routes under /passkey and its script at /passkey/client.js.
 */

/*
 * A policy without 'unsafe-inline': the drop-in script and the page script are files of this site.
 * The page /rebased leaves base-uri out, to show what the script itself does about a <base> tag.
 */
$policy = static fn (bool $baseUri): string => "default-src 'none'; script-src 'self'; connect-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'"
    .($baseUri ? "; base-uri 'none'" : '');

$page = static fn (string $variant) => static fn () => response()
    ->view('example', ['variant' => $variant, 'account' => Auth::user()])
    ->header('Content-Security-Policy', $policy($variant !== 'rebased'))
    ->header('Cache-Control', 'no-store');

// The script from the package's route: the base URL is where the script came from.
Route::get('/', $page('route'));
// The published copy (vendor:publish --tag=passkey-assets): the page says where the routes are.
Route::get('/published', $page('published'));
// Markup (not script) that an attacker could inject, and that must not move the passkey requests:
// elements named currentScript and cookie, a <base href> to another site, and (below) a second script tag.
Route::get('/clobbered', $page('clobbered'));
Route::get('/rebased', $page('rebased'));
// The published copy without data-base-url: the script does not guess where the routes are.
Route::get('/unconfigured', $page('unconfigured'));
// A second copy of the script tag with a data-base-url on another site, after and before the real one.
Route::get('/doubled', $page('doubled'));
Route::get('/preempted', $page('preempted'));

Route::get('/example.js', static fn () => response()->file(__DIR__.'/../resources/js/example.js', [
    'Content-Type' => 'text/javascript; charset=utf-8',
    'X-Content-Type-Options' => 'nosniff',
    'Cache-Control' => 'no-store',
]));

/* A stand-in for the application's own sign-in: an account by name, no password. Demo only. */
Route::post('/demo', static function (Request $request) {
    $name = $request->validate(['name' => ['required', 'string', 'max:50']])['name'];
    $id = DB::table('users')->insertGetId([
        'name' => $name,
        'email' => Str::lower(Str::random(12)).'@example.test',
        'created_at' => now(),
        'updated_at' => now(),
    ]);
    Auth::loginUsingId($id);
    $request->session()->regenerate();
    // Signing up counts as confirming the password: needed to add the first passkey (PK-04).
    $request->session()->passwordConfirmed();

    return redirect('/');
});

Route::post('/sign-out', static function (Request $request) {
    Auth::logout();
    $request->session()->invalidate();
    $request->session()->regenerateToken();

    return redirect('/');
});
