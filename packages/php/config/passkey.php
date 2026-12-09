<?php

declare(strict_types=1);

use Jw1980\Passkey\Laravel\DefaultUserResolver;
use Jw1980\Passkey\Laravel\EventNotifier;
use Jw1980\Passkey\Laravel\SessionLogin;

/** @return list<string> */
$list = static fn (?string $value): array => array_values(array_filter(array_map(trim(...), explode(',', (string) $value)), static fn (string $v): bool => $v !== ''));

return [

    /*
    | The relying party. `id` is the domain the passkeys belong to; passkeys created for it work on
    | that domain and its subdomains, and stop working when it changes. Left empty, the id is the
    | host of APP_URL, the name is APP_NAME and the only allowed origin is APP_URL.
    */
    'relying_party' => [
        'id' => env('PASSKEY_RP_ID'),
        'name' => env('PASSKEY_RP_NAME'),
        'origins' => $list(env('PASSKEY_ORIGINS')),
        /* https origins on other domains that may use these passkeys (served at /.well-known/webauthn). */
        'related_origins' => $list(env('PASSKEY_RELATED_ORIGINS')),
    ],

    /*
    | Secret (32 bytes or more) from which the opaque user handle of an account is derived. Left
    | empty, it is derived from APP_KEY.
    */
    'user_handle_secret' => env('PASSKEY_USER_HANDLE_SECRET'),

    /* Seconds a started registration or sign-in stays valid: 30 to 600 (WebAuthn recommends 300-600). */
    'ceremony_ttl' => 300,

    'max_passkeys' => 10,

    /*
    | Accepted passkey signature algorithms as COSE identifiers, most preferred first (an
    | authenticator takes the first one it supports). Default ES256 (-7) and RS256 (-257); ES384 (-35)
    | can be added. Recommended in production: -49 (only where verifiable), -35, -7, -257. EdDSA (-8)
    | is not offered (docs/security.md). ML-DSA-44
    | (-48), ML-DSA-65 (-49) and ML-DSA-87 (-50) may only be listed where this PHP can verify them
    | (PHP 8.4+, OpenSSL 3.5+, web-auth/cose-lib 4.9+); anything else stops the application with a
    | configuration error. Removing an algorithm also stops sign-in with existing passkeys that use
    | it: check CredentialStore::countByAlgorithm() first. Example: PASSKEY_ALGORITHMS=-35,-7,-257
    */
    'algorithms' => $list(env('PASSKEY_ALGORITHMS')) ?: [-7, -257],

    /* Database connection (null: the default) and table names, without the connection's prefix. */
    'connection' => null,
    'tables' => [
        'passkeys' => 'passkeys',
        'challenges' => 'passkey_challenges',
    ],

    /*
    | Run the package migration with `php artisan migrate`. Set to false when the application
    | publishes it (`vendor:publish --tag=passkey-migrations`) and keeps it with its own migrations.
    */
    'load_migrations' => true,

    /* Auth guard for the signed-in account (null: the default guard). */
    'guard' => null,

    'routes' => [
        'enabled' => true,
        'prefix' => 'passkey',
        /* For every route. A token API uses ['api'] here and ['auth:sanctum'] below. */
        'middleware' => ['web'],
        /* Added for registering and managing passkeys and for approving a handoff. */
        'auth_middleware' => ['auth'],
    ],

    /* Requests per minute per address on every passkey route. */
    'rate_limit' => 30,

    /* Turns the signed-in account into what the passkey prompt shows. */
    'user_resolver' => DefaultUserResolver::class,

    /*
    | What happens after a verified passkey sign-in. The default signs the account in on the session
    | guard. Replace it to issue a token, or to continue with a second factor.
    */
    'login' => SessionLogin::class,

    /*
    | Native Android app: its package name and the SHA-256 fingerprints of its signing certificates
    | (comma separated). Serves /.well-known/assetlinks.json and allows the app's origin.
    */
    'android' => [
        'package' => env('PASSKEY_ANDROID_PACKAGE'),
        'fingerprints' => $list(env('PASSKEY_ANDROID_FINGERPRINTS')),
    ],

    /* Native iOS apps as <Team ID>.<bundle id> (comma separated). Serves the association file. */
    'apple' => [
        'app_ids' => $list(env('PASSKEY_APPLE_APP_IDS')),
    ],

    /*
    | Desktop sign-in through the system browser. Needs a `completer` (a class implementing
    | Jw1980\Passkey\Laravel\Contracts\CompletesHandoff) that issues the desktop app's session.
    */
    'handoff' => [
        'enabled' => false,
        'completer' => null,
        'callback_path' => '/callback',
        'code_ttl' => 60,
        /* The exchange is called by the desktop app itself: no cookie session, no CSRF token. */
        'exchange_middleware' => [],
    ],

    /*
    | Firebase mode: this application is the auth hub of docs/functional-design.md. Signed-in routes
    | take a Firebase ID token as bearer token (no session), a passkey sign-in and the desktop
    | handoff answer a Firebase custom token, and the session routes above are not registered.
    |
    | `credentials` is the path of the service account JSON (outside the web root). With
    | `emulator_host` (host:port of the Firebase Auth emulator) and a "demo-" project, no credentials
    | are needed and unsigned emulator tokens are accepted; that combination cannot reach production.
    */
    'firebase' => [
        'enabled' => (bool) env('PASSKEY_FIREBASE', false),
        'project_id' => env('FIREBASE_PROJECT_ID'),
        'credentials' => env('FIREBASE_CREDENTIALS'),
        'emulator_host' => env('FIREBASE_AUTH_EMULATOR_HOST'),
        'recent_sign_in' => 600,
        'custom_token_ttl' => 300,
        /* Web origins whose pages may call the hub (CORS, without cookies). */
        'cors_origins' => $list(env('PASSKEY_CORS_ORIGINS')),
        /*
        | Ask Firebase whether the user still exists before minting a sign-in token. Registering a
        | passkey always asks Firebase (existing second factor) and needs a notifier (see
        | `notifier` below); without one, registration refuses (NIST SP 800-63B-4).
        */
        'check_user_exists' => true,
        /*
        | Where Google's public keys are cached (null: the application's cache store). A file path
        | must be in a directory only this application can write: the file is a trust anchor.
        */
        'key_cache' => env('FIREBASE_KEY_CACHE'),
        /*
        | Told about every added, removed and revoked passkey (Jw1980\Passkey\Contracts\PasskeyNotifier);
        | a PasskeyNotifier bound in the container wins over this class. The default dispatches
        | PasskeyRegistered (before the passkey is stored), PasskeyDeleted and PasskeysRevoked: listen
        | to them to send the security e-mail through a channel independent of the request (NIST
        | SP 800-63B-4 §4.1.2). Null: no notifier, and passkey registration refuses.
        */
        'notifier' => EventNotifier::class,
        'middleware' => [],
    ],
];
