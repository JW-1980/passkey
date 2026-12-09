<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Route;
use Jw1980\Passkey\Laravel\Http\ClientScriptController;

/*
 * The drop-in browser script. On purpose outside the middleware of the other passkey routes: a
 * public, cacheable file must not start a session, set a cookie, ask for a sign-in or count
 * against the rate limit of the passkey routes.
 */
if (config('passkey.routes.client_script') !== false) {
    Route::get(trim((string) config('passkey.routes.prefix'), '/').'/client.js', ClientScriptController::class)
        ->name('passkey.client');
}
