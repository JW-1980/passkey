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
        /*
        | https origins of pages that may show a passkey prompt of this site in a cross-origin
        | frame. Empty (default): every cross-origin ceremony is refused.
        */
        'embedding_origins' => $list(env('PASSKEY_EMBEDDING_ORIGINS')),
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
    | Whether new passkeys may be registered. With false, `register/options` and `register/verify`
    | refuse with the error code `registration_disabled` (HTTP 403), in session mode and in Firebase
    | mode; signing in with, renaming and removing the passkeys that exist keeps working. For
    | deployments that must not let a session add a passkey until a stronger proof exists.
    |
    | This and the other switches of this file (`registration.notifier_failure_blocks`,
    | `registration.automatic`, `handoff.enabled`, `firebase.enabled`, `firebase.account_name.email`,
    | `firebase.account_name.from_request`) take true or false, or
    | from the environment one of true, false, 1, 0, on, off, yes, no (any letter case). Any other
    | value stops the application at start-up with a configuration error, instead of being read
    | as on or off by guess.
    */
    'registration' => [
        'enabled' => env('PASSKEY_REGISTRATION', true),
        /*
        | Session mode with a Jw1980\Passkey\Contracts\PasskeyNotifier bound in the container: the
        | notifier is told before the new passkey is stored. When it fails (mail server down), true
        | (default) refuses the registration with 503 `unavailable` and stores nothing; false
        | stores the passkey and logs the failure (class name only). Without a bound notifier this
        | setting does nothing: PasskeyRegistered is dispatched after storing. An automatic passkey
        | (below) ignores it: it needs a bound notifier and a failing one always blocks.
        */
        'notifier_failure_blocks' => true,
        /*
        | Session mode: accept `register/options` with `automatic: true`, the automatic passkey
        | (WebAuthn conditional create) right after a password sign-in. Needs an implementation of
        | Jw1980\Passkey\Laravel\Contracts\AllowsAutomaticPasskey bound in the container, which
        | says whether the sign-in was recent enough; without one, or with false, the answer is 403.
        | Also needs a bound PasskeyNotifier (403 without).
        | Only an account without a passkey qualifies.
        |
        | The same switch turns automatic passkeys on at the Firebase hub (default off). There a
        | factor beside the password is needed too: Firebase multi-factor or the
        | `firebase.factor_proof` verifier, unless `firebase.automatic_without_proof` is true.
        */
        'automatic' => env('PASSKEY_AUTOMATIC_REGISTRATION', false),
    ],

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
        /*
        | Serve the drop-in browser script (window.Passkey) at {prefix}/client.js, without session,
        | sign-in or rate limit. Set to false when the application bundles the JavaScript package
        | itself, or publishes the script (`vendor:publish --tag=passkey-assets`) and serves that copy.
        */
        'client_script' => true,
    ],

    /*
    | The session routes add or remove a passkey only right after the person has confirmed who they
    | are (PK-04): with a passkey of the account, or for an account without one also with Laravel's
    | password confirmation. Otherwise they answer `reauthentication_required`. An application binds
    | Jw1980\Passkey\Laravel\Contracts\ConfirmsStepUp for its own rule. `enabled` false switches the
    | check off: then whoever holds the session can replace the passkeys.
    */
    'step_up' => [
        'enabled' => env('PASSKEY_STEP_UP', true),
        'seconds' => 600,
    ],

    /* Requests per minute per address on every passkey route. */
    'rate_limit' => 30,

    /*
    | Requests per minute per account on the routes that change something (register/*, handoff/authorize,
    | renaming and deleting a passkey), next to the per-address limit above. The hub counts per
    | Firebase uid; the session routes per signed-in user.
    */
    'rate_limit_account' => 10,

    /*
    | A class implementing Jw1980\Passkey\AuthenticatorNames: names a passkey that was registered
    | without a name after its authenticator's AAGUID. Without it such a passkey is called
    | "Passkey" and the date.
    */
    'authenticator_names' => null,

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
        /*
        | The Digital Asset Links relations of assetlinks.json. Passkeys need only
        | delegate_permission/common.get_login_creds; add delegate_permission/common.handle_all_urls
        | only when the same app also claims web links of this host.
        */
        'relations' => $list(env('PASSKEY_ANDROID_RELATIONS', 'delegate_permission/common.get_login_creds')),
    ],

    /* Native iOS apps as <Team ID>.<bundle id> (comma separated). Serves the association file. */
    'apple' => [
        'app_ids' => $list(env('PASSKEY_APPLE_APP_IDS')),
    ],

    /*
    | /.well-known/passkey-endpoints (W3C): the pages where a password manager can send the user to
    | create or manage a passkey. Served when one of the two is set; absolute https URLs.
    */
    'endpoints' => [
        'enroll' => env('PASSKEY_ENROLL_URL'),
        'manage' => env('PASSKEY_MANAGE_URL'),
    ],

    /*
    | Desktop sign-in through the system browser. Needs a `completer` (a class implementing
    | Jw1980\Passkey\Laravel\Contracts\CompletesHandoff) that issues the desktop app's session.
    | In Firebase mode no completer is needed (the answer is a Firebase custom token), but `enabled`
    | counts there too: with false, `handoff/authorize` and `handoff/exchange` answer 404.
    */
    'handoff' => [
        'enabled' => env('PASSKEY_HANDOFF', false),
        'completer' => null,
        /*
        | Web clients on another origin that may sign in through the browser, as client name =>
        | exact https address the code goes to, for example
        | ['hub-web' => 'https://web.example/aanmelden/terug']. Name: letters, digits, ".", "_"
        | and "-". Address: https, without query, fragment or user info; anything else stops the
        | application at start-up. The page or the client sends only the name; the address is never
        | taken from a request. Session mode only.
        */
        'clients' => [],
        /*
        | Native apps that receive a code without a return address: the app asks for it itself and
        | hands it on (with its PKCE verifier) to whoever exchanges it, for example
        | ['android-app']. Fixed names (letters, digits, ".", "_" and "-"), different from those of
        | `clients`. `handoff/authorize` with such a `client` takes no `state` and answers `{code}`;
        | the code redeems only with that `client`. Session mode only.
        */
        'native_clients' => [],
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
    |
    | Firebase mode does not derive the relying party from APP_URL: `relying_party.id`
    | (PASSKEY_RP_ID) and `relying_party.origins` (PASSKEY_ORIGINS, or an Android app) must be set,
    | otherwise every hub route answers the error code `configuration` (HTTP 500).
    */
    'firebase' => [
        'enabled' => env('PASSKEY_FIREBASE', false),
        'project_id' => env('FIREBASE_PROJECT_ID'),
        'credentials' => env('FIREBASE_CREDENTIALS'),
        'emulator_host' => env('FIREBASE_AUTH_EMULATOR_HOST'),
        /*
        | Identity Platform tenant whose ID tokens the middleware accepts. Empty (default): a token
        | with a tenant is refused. The auth hub does not support tenants.
        */
        'tenant_id' => env('PASSKEY_FIREBASE_TENANT_ID'),
        /*
        | The project's Web API key (Firebase console, project settings). Without a service account
        | it lets the middleware `firebase:active` ask Firebase whether the token's user is still
        | active (accounts:lookup). Not a secret, but restrict it to the Identity Toolkit API.
        */
        'web_api_key' => env('FIREBASE_WEB_API_KEY'),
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
        | Deleting a passkey, and adding one to an account that has none, need a fresh second
        | factor: a passkey sign-in or re-confirmation, or Firebase multi-factor authentication.
        | `factor_proof` names a class implementing
        | Jw1980\Passkey\Firebase\FactorProofVerifier that accepts another factor of the
        | application (its own authenticator app); a binding in the container wins. Default none.
        | With a verifier only its proof adds the first passkey of an account.
        |
        | `first_passkey_after_sign_in` (default false) lets an account without any passkey add its
        | first one after a fresh Firebase sign-in of any method, also a password. Then whoever
        | knows the password of such an account can add a passkey to it. Deleting is not affected.
        */
        'factor_proof' => null,
        'first_passkey_after_sign_in' => env('PASSKEY_FIREBASE_FIRST_AFTER_SIGN_IN', false),
        /*
        | With `registration.automatic`: true lets the recent password sign-in be the only proof of
        | an automatic passkey (default false: a second factor or the verifier is needed too).
        */
        'automatic_without_proof' => env('PASSKEY_FIREBASE_AUTOMATIC_WITHOUT_PROOF', false),
        /*
        | When the notice of a new passkey cannot be delivered (mail server down): true (default)
        | refuses the registration with 503 and stores nothing, so no passkey ever exists unannounced
        | (NIST SP 800-63B-4). false stores the passkey anyway and logs the failure (class name only,
        | no address). The application decides; false trades the announcement for availability.
        */
        'notifier_failure_blocks_registration' => true,
        /*
        | Where Google's public keys are cached (null: the application's cache store). A file path
        | must be in a directory only this application can write: the file is a trust anchor.
        */
        'key_cache' => env('FIREBASE_KEY_CACHE'),
        /*
        | What the passkey prompt shows for the account (`user.name`, `user.displayName`); the
        | authenticator stores it with the passkey. Sources in order: the name the client sends
        | with `register/options` (`from_request`), the `resolver` (a class implementing
        | Jw1980\Passkey\Firebase\ResolvesAccountName), then the ID token: its e-mail address,
        | else its name, else the uid. With `email` false the e-mail address is never used and no
        | name may hold an `@`: the token's name, else `default` (a fixed text), else the
        | registration is refused with `account_name_required`. Names are at most 64 characters.
        */
        'account_name' => [
            'email' => env('PASSKEY_FIREBASE_NAME_EMAIL', true),
            'from_request' => env('PASSKEY_FIREBASE_NAME_FROM_REQUEST', false),
            'resolver' => null,
            'default' => env('PASSKEY_FIREBASE_NAME_DEFAULT'),
        ],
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
