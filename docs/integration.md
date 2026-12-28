# Integration

How to add the library to an application, per part, followed by notes for the three products it
was written for.

## 1. Installing from this repository

The packages are not published to a registry.

**PHP** — add the repository to the application's `composer.json` and require the package:

```json
{
  "repositories": [
    { "type": "vcs", "url": "https://github.com/JW-1980/passkey" }
  ]
}
```

The Composer manifest sits at the root of this repository, so the `vcs` form works; for a local
checkout use `{ "type": "path", "url": "../passkey" }`. Then `composer require jw-1980/passkey:^0.1`
(the first stable tag is **`v0.1.0`** on `main`; Composer reads the tag through the `vcs` repository).
To follow unreleased work, require `dev-main` instead of a version.

**JavaScript** — the built package (`packages/js/dist`) is committed and the package has no
`prepare`, `install` or `postinstall` script, so it installs straight from git with dependency
build scripts switched off. The manifest sits in a subdirectory, which pnpm can address:

```sh
pnpm add "git+https://github.com/JW-1980/passkey.git#path:/packages/js"
```

(The `#path:` form was run against a local git repository, with `--ignore-scripts`; pinning a
commit or tag next to the path follows pnpm's documentation and was not run here.)

npm has no form for a subdirectory of a git repository: install from a checkout
(`npm install ../passkey/packages/js`) or from the tarball of `npm pack` there, or add it as a
workspace package. No build step is needed in either case. Its only runtime dependency is
`@simplewebauthn/browser`, which has no install script either. `npm run check:dist` (part of
`tools/verify.sh`) fails when the committed `dist` is not a fresh build of `src`, when the
manifest gains an install-time script, or when git would ignore `dist`; after a change in `src`
run `npm run build` and commit `dist` with it.

**Rust** — `passkey-desktop = { git = "https://github.com/JW-1980/passkey" }` or a `path` dependency.

**Android** — include `packages/android` as a Gradle module (`includeBuild` or a copied module).

## 2. Server

### Laravel

1. Require the package and run `php artisan migrate` (tables `passkeys` and `passkey_challenges`).
2. Check `APP_URL`: its host becomes the relying-party ID. Set `PASSKEY_RP_ID` when the passkeys
   should belong to a parent domain (`example.com` for an app on `app.example.com`), and then list
   every origin in `PASSKEY_ORIGINS`.
3. Set `PASSKEY_USER_HANDLE_SECRET` to 32 or more random bytes. Without it the secret is derived
   from `APP_KEY`.
4. Leave `passkey.algorithms` at its default (ES256, RS256) unless the hub runs PHP 8.4+ with
   OpenSSL 3.5+ and should also accept ML-DSA passkeys: then `PASSKEY_ALGORITHMS=-49,-7,-257`. An
   algorithm this PHP cannot verify is a configuration error, not a skipped entry; see
   [`security.md`](security.md#algorithms-and-post-quantum). Run `php artisan migrate` after every
   update of the package: the migration of 9 December 2026 adds the `algorithm` column.
5. The routes appear under `/passkey` in the `web` group with the `auth` middleware where needed.
   For a token API set `passkey.routes.middleware` to `['api']`, `auth_middleware` to
   `['auth:sanctum']` and `passkey.login` to a class that issues the token.

What a verified sign-in leads to is one class:

```php
final class ContinueWithSecondFactor implements \Jw1980\Passkey\Laravel\Contracts\CompletesLogin
{
    public function complete(Request $request, AuthenticationResult $result): array
    {
        $request->session()->put('login.pending_user', $result->userId);

        return ['next' => 'second_factor'];
    }
}
```

Listen to `PasskeyRegistered`, `PasskeyAuthenticated`, `PasskeyDeleted` and `PasskeyRejected` for
the audit log.

**Switching registration off.** `passkey.registration.enabled` (`PASSKEY_REGISTRATION=false`)
makes `register/options` and `register/verify` answer `403` with the code `registration_disabled`,
in session mode and in Firebase mode, for deployments that must not let a session add a passkey
until a stronger proof exists. A registration that had begun does not finish. Signing in with,
listing, renaming and removing existing passkeys keeps working. Only `true` (or a configuration
file without the key) allows registration; any other value switches it off.

### Laravel as the Firebase hub

`PASSKEY_FIREBASE=true` with `FIREBASE_PROJECT_ID` and `FIREBASE_CREDENTIALS` turns the routes into
the auth hub of [`functional-design.md`](functional-design.md). What differs from session mode:

- **The relying party is stated, never derived.** Set `PASSKEY_RP_ID` and `PASSKEY_ORIGINS` (or
  configure an Android app, whose origin then is the only one). In this mode the library does not
  fall back to the host of `APP_URL` or to `APP_URL` as the only origin: with either one empty,
  every hub route (and `/.well-known/webauthn`) answers `500` with the code `configuration`, and
  the server log names the missing setting. The rule also holds when the application resolves the
  hub's classes itself with `passkey.routes.enabled` off. Session mode keeps the `APP_URL` default.
- **The desktop handoff is off unless enabled.** `passkey.handoff.enabled` (`PASSKEY_HANDOFF=true`)
  counts in this mode too; without it `handoff/authorize` and `handoff/exchange` answer `404`.
  No `completer` is needed: the answer is a Firebase custom token. A hub built on
  `AuthHub` without Laravel passes `handoff: false` to its constructor to get the same.

  > **Upgrade note (breaking).** Up to `v0.1.2` a Firebase hub always served `handoff/authorize`
  > and `handoff/exchange`. Now the default is off (`PASSKEY_HANDOFF` unset means `false`): after
  > upgrading, both routes answer `404` and every desktop sign-in through the hub fails until the
  > deployment sets **`PASSKEY_HANDOFF=true`** (or `passkey.handoff.enabled => true`). Session
  > mode is unchanged: it always needed the setting.
- **Factor proof (PK-01, PK-02).** A first passkey and every removal need a multi-factor session or
  a proof of your own factor:

  ```php
  final class MyFactorProof implements \Jw1980\Passkey\Firebase\FactorProofVerifier
  {
      public function verify(FirebaseIdentity $identity, string $action, ?string $credentialId, array $proof): bool
      {
          // true only for a proof of this uid and action that your server can check
      }
  }
  ```

  **With a verifier, only its proof adds the first passkey** (`first_passkey_after_sign_in` and
  Firebase MFA do not). An account for which your application knows no factor is refused with
  `second_factor_required`, and stays so until your application has given it one in a way that a
  password alone does not allow: for example setting up your own factor behind your own check, or a
  one-time code your support hands out after identifying the person. Show that route on the refusal.

  Count attempts per uid over both actions (see [`security.md`](security.md)); outside Laravel
  `new FirebasePasskeys(…, factorProof: …, factorLimiter: new PdoRateLimiter($pdo))` is required, in
  Laravel the provider passes its own limiter.

  Name it in `passkey.firebase.factor_proof` or bind the interface. Without it, and without
  Firebase MFA, set `first_passkey_after_sign_in` to let people start; removal then needs a passkey
  sign-in. Automatic passkeys stay off unless `passkey.registration.automatic` is true.
- **A user-handle secret is required.** Outside the `local` and `testing` environments Firebase
  mode refuses to start without `PASSKEY_USER_HANDLE_SECRET` (L25).
- **Disabled accounts (L23).** Set `FIREBASE_WEB_API_KEY` (`passkey.firebase.web_api_key`) and the
  hub checks every bearer token with `accounts:lookup`, without a service account. A disabled,
  deleted or revoked user answers `401`; an unreachable or failing Firebase answers `503`
  `unavailable`; it never lets a token through when it cannot tell. With a service account
  the Admin client does the check.
- **Authenticator names (L20).** `passkey.authenticator_names` takes a class implementing
  `Jw1980\Passkey\AuthenticatorNames` (`nameFor(aaguid): ?string`). The library bundles no AAGUID
  table; the application supplies its own data.
- **Android relations (L26).** `passkey.android.relations` (default: `get_login_creds` only).
- **Purposes and re-confirmation (L18, L19)** are described in [`protocol.md`](protocol.md). Clients:
  JS `Passkey.reconfirm({ purpose?, headers })`, `Passkey.signInWithAutofill()` (L17, conditional
  mediation with an `AbortSignal`; not in the drop-in script), `register({ purpose })`,
  `list({ purpose })`; Rust `reconfirm`, `register_for`, `list_for`; Tauri command `reconfirm`.
- **Tauri permissions (L22).** `passkey:default` no longer allows the raw `create` and `get`
  commands. Grant `passkey:raw-authenticator` where a webview drives the authenticator itself.
- **Switches take true or false.** `PASSKEY_REGISTRATION`, `PASSKEY_HANDOFF`, `PASSKEY_FIREBASE`,
  `PASSKEY_FIREBASE_NAME_EMAIL` and `PASSKEY_FIREBASE_NAME_FROM_REQUEST` accept `true`, `false`,
  `1`, `0`, `on`, `off`, `yes`, `no` (any letter case; an empty value is `false`). Any other value
  stops the application at start-up with an error that names the configuration key. *Before,
  `PASSKEY_REGISTRATION=1` switched registration off and `PASSKEY_HANDOFF=off` switched the
  handoff on.*
- **What the passkey prompt shows** (`passkey.firebase.account_name`). The authenticator stores a
  name with every passkey and shows it in its picker. By default that is the e-mail address of the
  ID token (else its name, else the uid), as before. The application can supply it instead:

  | Key | Default | Meaning |
  |---|---|---|
  | `from_request` (`PASSKEY_FIREBASE_NAME_FROM_REQUEST`) | `false` | Take `user.name` / `user.displayName` from the body of `register/options` (`Passkey.register({ user: { name, displayName } })`). Bounded by the server: 1–64 letters, digits, spaces and `.,'_()&+@-`; otherwise `invalid_request` |
  | `resolver` | `null` | A class implementing `Jw1980\Passkey\Firebase\ResolvesAccountName`: the name from the application's own data. Its text is cleaned to the same alphabet and length |
  | `email` (`PASSKEY_FIREBASE_NAME_EMAIL`) | `true` | With `false` the e-mail address is never used and no source may supply a name with an `@`: after the request and the resolver come the token's `name` claim and `default`, and then the registration is refused with `account_name_required`. Any value other than `true` excludes the address |
  | `default` (`PASSKEY_FIREBASE_NAME_DEFAULT`) | `null` | A fixed text for accounts without a name when `email` is `false`, for example the product name |

  The name only matters at registration; it is not stored at the hub beyond the pending ceremony.
  Passkeys registered earlier keep the name their authenticator stored.

- **Binding a passkey (SR-15, SR-16, FIREBASE-17).** Registering a passkey needs a notifier
  (`Jw1980\Passkey\Contracts\PasskeyNotifier`): one bound in the container, otherwise the class in
  `passkey.firebase.notifier` (default `EventNotifier`, which dispatches `PasskeyRegistered`,
  `PasskeyDeleted` and `PasskeysRevoked`; listen to them to send the e-mail to the account holder),
  and the Admin client (the service account, which the hub needs for custom tokens anyway). With
  `passkey.firebase.notifier` set to null and nothing bound the hub refuses registration with
  `500 configuration`. Adding a passkey also needs proof inside the request (`proof` of
  `register/options`, [`protocol.md`](protocol.md)): an account with a passkey (of any purpose)
  confirms with one of them, an account without one sends the ID token of a fresh Firebase sign-in.
  An account that already has a passkey or Firebase MFA adds a passkey only from a session with a
  factor that counts (`403 second_factor_required`; [`protocol.md`](protocol.md), *Which factor
  counts*); both rules hold together. Call
  `FirebasePasskeys::revokeAfterRecovery($uid)` from the password-reset or support-recovery flow,
  together with `AdminClient::removeSecondFactors($uid)` (and `revokeRefreshTokens($uid)`), so that
  no factor enrolled by someone else stays behind.
  `check_user_exists` now governs only the lookup at sign-in. A notifier that fails (mail server
  down) refuses the registration with `503` by default; set
  `passkey.firebase.notifier_failure_blocks_registration` to `false` to store the passkey anyway
  (the failure is logged without address or uid). That trades the announcement for availability.

### PHP without a framework

See [`examples/plain-php/public/index.php`](../examples/plain-php/public/index.php): the whole
server side in one file, including the CSRF check and session handling the application owns.
Run `Schema::upgrade($pdo, $driver)` after `Schema::statements()`: it adds columns that later
versions introduced (the `algorithm` column) to a table created by an earlier version, and does
nothing on a current table. The algorithm list is the last constructor argument of
`PasskeyServer` (`algorithms: new AlgorithmPolicy([-7, -257])`, the default).

## 3. Browser

Build the page so that passkey support is checked before a button is shown:

```ts
if (await passkeys.isSupported()) { showPasskeyButton(); }
```

For passkeys in the username field's autofill, give the input `autocomplete="username webauthn"`
and call `passkeys.signIn({ autofill: true })` when the page loads (check `supportsAutofill()`).

### Laravel: the drop-in script

For a Blade or Livewire application without a JavaScript build. The Laravel bridge serves one
prebuilt script (built from `packages/js`, committed as `packages/php/resources/dist/passkey.js`)
at `GET {prefix}/client.js`, route name `passkey.client`:

```blade
<script src="{{ route('passkey.client') }}" defer></script>
<script src="{{ asset('js/account.js') }}" defer></script>
```

```js
// js/account.js: the page's own script
document.getElementById('sign-in').addEventListener('click', async () => {
  try {
    await Passkey.signIn();
    location.reload();
  } catch (error) {
    if (error.code !== 'cancelled') show(textFor(error.code));   // your own text per code
  }
});
document.getElementById('add').addEventListener('click', () => Passkey.register({ name: 'Laptop' }));
```

**What `window.Passkey` offers.** `isSupported()`, `supportsAutofill()`,
`register({ name?, user?, purpose?, reauthenticate? })` (`reauthenticate` as in the Firebase-hub
section below), `signIn({ autofill? })`, `list()`, `rename(id, name)`, `remove(id)`,
`signalAccount()` (WebAuthn Signal API, see below), for the desktop handoff page
`handoffRequest()` (the request in the page address, or `null`), `authorizeHandoff(request?)` and
`denyHandoffUrl(request?, callbackPath?)` (both read the page address when no request is given;
`callbackPath` defaults to `/callback` and must equal the server's `passkey.handoff.callback_path`
and the path the desktop app listens on: letters, digits, `/`, `_` and `-` only),
`handoffConfirmationCode(request?)` (the code to show next to the approve button; the desktop app
shows the same one, `docs/protocol.md`, *Confirmation code*; none for a web client),
`denyWebHandoff(request?)` (the refusal address of a web client),
`isPasskeyError(e)`, `configure({ baseUrl?, headers?, credentials?, webClients? })`, the read-only `baseUrl` and
the `PasskeyError` class. Everything that can fail rejects with a `PasskeyError` with one of the nine
codes; the script shows no text and touches no element of the page.

**How it is configured.** Without any setting:

- the base URL is the directory the script came from (`https://app.example/passkey/client.js` →
  `https://app.example/passkey`), so a changed `passkey.routes.prefix` needs nothing in the page;
- every request carries the `X-XSRF-TOKEN` header from Laravel's `XSRF-TOKEN` cookie (only to the
  page's own origin) and cookies with `same-origin`.

The script only derives the base URL from its own address when it is named `client.js` **and** was
loaded from the page's own origin. In every other case it does not guess; the page says where the
routes are, on the tag or in code, and until then every server call rejects with code `unknown`
and a message that names the fix. On the tag, only for routes on the page's own origin:

```blade
<script src="{{ asset('vendor/passkey/passkey.js') }}" data-base-url="{{ url('passkey') }}" defer></script>
```

A `data-base-url` on another origin is refused. Routes on another origin (a central hub) are named
in the page's own script, because a tag is markup and markup can be injected:

```js
Passkey.configure({ baseUrl: 'https://login.example/passkey', credentials: 'omit',
                    headers: async () => ({ Authorization: `Bearer ${await idToken()}` }) });
```

A base URL is `https`, or `http` on a loopback host or on the page's own origin (development).

`window.Passkey` is installed once and cannot be reassigned or redefined. Loading the script a
second time, from whatever tag, changes nothing: the first copy that ran stays, with its base URL.

`headers` (an object, or a function called per request) replaces the CSRF header; `null` brings it
back. Use `configure` for a token API and for Firebase-hub mode (`PASSKEY_FIREBASE=true`: the hub
takes the Firebase ID token as bearer and answers `signIn()` with `{ firebase: { customToken } }`;
the script route is served in that mode too).

**Load it as a classic script** (`defer` and `async` are fine), not with `type="module"` and not
through a bundler: it finds its own tag through `document.currentScript`. Applications with a
bundler import `@jw-1980/passkey` instead.

**Content-Security-Policy (required).** A page that loads the script must send a
`Content-Security-Policy` with `connect-src` limited to `'self'` (plus the origin of the base URL
when the routes live elsewhere) and `script-src` without `'unsafe-inline'`. This is a requirement
of the integration, not advice: the script takes nothing from injected markup (a second tag, a
foreign `data-base-url`, a `<base href>`, elements named `currentScript` or `cookie`), but
`Passkey.configure` is open to any script that runs in the page, and only the policy keeps an
injected script from running and a passkey answer from leaving for another site. The script has no
inline handlers and uses no `eval`; it works under `script-src 'self'`. Set `base-uri 'none'` or
`'self'` as well: the script refuses to follow a `<base href>` that points its address to another
site, but the rest of the page has no such protection.

**A refused sign-in names the passkey.** When `signIn()` fails at the server after the person chose
a passkey, the `PasskeyError` has `credentialId` (the passkey's ID, as in `list()`), next to
`serverCode: 'invalid_passkey'`. The server's answer is unchanged; the ID comes from the
authenticator. Use it to say which passkey was refused. When the server answers that it does not
hold that passkey at all, the error also has `unknownCredential: true`, and the script has already
told the passkey provider (`PublicKeyCredential.signalUnknownCredential`, where supported).

**Redirects are not followed.** Every request is sent with `redirect: 'error'`; a server or proxy
that redirects a passkey route makes the call fail with the code `network`.

**Caching.** The route answers `Cache-Control: public, max-age=3600` with a strong `ETag` (the
SHA-256 of the file) and `304` for a matching `If-None-Match`, so a new package version reaches
browsers within the hour. The route has no middleware: no session, no cookie, no sign-in, and it
does not count against `passkey.rate_limit`. Add your own with a route of your own if you need it,
and switch the package's off.

**A static copy.** `php artisan vendor:publish --tag=passkey-assets` copies the script to
`public/vendor/passkey/passkey.js` for applications that serve assets from a CDN or forbid scripts
from dynamic routes. That copy does not know where the routes are: give the tag `data-base-url`
(above). Publish again with `--force` after every update of the package (for example in
`post-update-cmd`), and set `passkey.routes.client_script` to `false` to remove the route. An
application whose published `config/passkey.php` predates this key keeps the route.

**Passkeys in autofill.** Give the username field `autocomplete="username webauthn"` and call
`Passkey.signIn({ autofill: true })` when the page loads, after `await Passkey.supportsAutofill()`.

**The example application** is `packages/php/workbench` (routes, one Blade view, one page script),
served by Orchestra Testbench, a development dependency of this repository:

```bash
cd packages/php
vendor/bin/testbench workbench:create-sqlite-db && vendor/bin/testbench migrate
vendor/bin/testbench serve          # then open http://localhost:8000 (not 127.0.0.1: the passkeys belong to "localhost")
```

`e2e/dropin.e2e.mjs` runs the same application in Chromium with a virtual authenticator.

**Rebuilding the script** (maintainers): `npm ci && npm run build:dropin` in `packages/js`, and
commit `packages/php/resources/dist/passkey.js`. `npm run check:dropin` (part of `tools/verify.sh`)
fails when the committed file differs from a fresh build. The build has no timestamps and requires
the `esbuild` and `@simplewebauthn/browser` versions of `package-lock.json`.

**Signal API.** `browserAuthenticator()` sends WebAuthn signals where the browser supports them:
after a sign-in and after `remove()` the passkey provider learns which passkeys still exist, and a
sign-in with a deleted passkey tells the provider to hide it. Call `passkeys.signalAccount()` after
the account's name or e-mail address changed. Nothing is needed otherwise; unsupported browsers
are skipped silently. The helpers `signalUnknownCredential`, `signalAllAcceptedCredentials` and
`signalCurrentUserDetails` are exported from `@jw-1980/passkey/browser` for other flows.

**Adding a passkey with the Firebase hub.** Pass `reauthenticate` to `register()` (also in the
drop-in script and in `createFirebasePasskeys`; the Tauri plugin's own `register` cannot, see its
section): it is called when
the user has no passkey yet and must sign in to Firebase again, and resolves with the new ID token
(`reauthenticateWithPopup(user, provider)` or `reauthenticateWithCredential(…)`, then
`user.getIdToken(true)`). A user who has a passkey confirms with it; the client asks for that prompt
itself. Implement `Jw1980\Passkey\Contracts\PasskeyNotifier` (or, in Laravel, listen to
`PasskeyRegistered`, `PasskeyDeleted` and `PasskeysRevoked`) to send the security e-mail. When the
account already has a second factor, the session must have used one: otherwise `register()` fails
with `second_factor_required` (403) and the user signs in again with that factor (SR-15).

**Session routes (PK-04).** Adding and removing a passkey answer `reauthentication_required`
without a confirmation of the last `passkey.step_up.seconds` (600): run `signIn()` (or your password
confirmation) and try again. With your own sign-in or a token API, bind
`Jw1980\Passkey\Laravel\Contracts\ConfirmsStepUp`.

**For the product (not in the library).** Before removing the last passkey, check that another
sign-in or recovery method remains. After a registration whose summary says `synced: false`, suggest
adding a second passkey or a recovery method. Map `aaguid` to a provider name with a list you keep
current.

### Automatic passkeys after a password sign-in

Chrome and other password managers can create a passkey **without a prompt** right after the person
signed in with a password they saved (WebAuthn *conditional create*; [Chrome's
guide](https://developer.chrome.com/docs/identity/webauthn-conditional-create)). With the Firebase hub:

```ts
await signInWithEmailAndPassword(auth, email, password);
const outcome = await passkeys.registerAutomatically();
if (outcome.status === 'created') showNotice('A passkey was saved. Next time you can sign in with it.');
// 'declined' and 'unsupported' are the usual, quiet outcomes.
```

The hub allows it only for an account without a passkey and within five minutes of the password
sign-in, and mails the holder as for every new passkey. Such a passkey arrives without user presence
or verification; only this ceremony accepts that, and every sign-in with it still requires user
verification. Only a Firebase password token of the browser itself qualifies (not a desktop handoff
token). An account that does not qualify also ends as `declined`.

On the session routes the same `registerAutomatically()` works when you set
`PASSKEY_AUTOMATIC_REGISTRATION=true` (`passkey.registration.automatic`) **and** bind the proof;
otherwise it ends as `declined`. A refusal at `register/verify` (the sign-in is no longer recent
enough, or the account got another passkey meanwhile) throws a `PasskeyError` from
`registerAutomatically()`; treat 403 and 422 there as silently as `declined`:

```php
$this->app->bind(\Jw1980\Passkey\Laravel\Contracts\AllowsAutomaticPasskey::class, FreshPasswordSignIn::class);

final class FreshPasswordSignIn implements AllowsAutomaticPasskey
{
    public function automaticPasskeyProof(Request $request, Authenticatable $account): ?string
    {
        if (! $request->hasSession()) {
            return null;
        }
        // Set by your password sign-in only, as ['account' => id, 'at' => time()]; remove it at a
        // passkey, handoff or recovery sign-in.
        $signIn = $request->session()->get('password_sign_in');
        // The sign-in must be one of this account: a session can outlive a change of account.
        if (! is_array($signIn) || ($signIn['account'] ?? null) !== $account->getAuthIdentifier()
            || ! is_int($signIn['at'] ?? null) || time() - $signIn['at'] > 300) {
            return null;
        }

        return implode(':', [$request->session()->getId(), $account->getAuthIdentifier(), $signIn['at']]);
    }
}
```

The window and the conditions are your rule; the example is not the library's. A
`PasskeyNotifier` (below) must be bound too: without one `automatic` is refused, and when it fails
no automatic passkey is stored. Do not wrap `register/verify` in one database transaction
([`protocol.md`](protocol.md), *At the same time*). If your proof throws, the request fails with
that exception and on `register/verify` the ceremony is used up.

**A published `config/passkey.php`.** Laravel merges a published configuration only at the top
level: your `registration` and `handoff` arrays replace the library's whole. A file published
before this version has no `registration.automatic` or `handoff.native_clients`, so both are off
and `PASSKEY_AUTOMATIC_REGISTRATION` does nothing until you add
`'automatic' => env('PASSKEY_AUTOMATIC_REGISTRATION', false)` to `registration` (and
`'native_clients' => []` to `handoff`).

Security note: anyone holding a fresh ID token of a password sign-in can add such a passkey without
knowing the password again. After a suspected account compromise, revoke the sessions **and** remove
the account's passkeys; a passkey outlives a password change.

### Passkey endpoints for password managers

Set `PASSKEY_ENROLL_URL` (page that adds a passkey) and/or `PASSKEY_MANAGE_URL` (passkey management
page), absolute `https` URLs. The Laravel bridge then serves `/.well-known/passkey-endpoints` on the
relying-party domain with those pages and the configured algorithms as `capabilities`, as described
in the W3C draft *A Well-Known URL for Passkey Endpoints*
(<https://w3c.github.io/webappsec-passkey-endpoints/>). Password managers use it to send the user
straight to the right page. The route is served with the other `/.well-known` routes, so only when
`passkey.routes.enabled` is on; an application that keeps the routes off registers
`GET /.well-known/passkey-endpoints` itself to `WellKnownController::passkeyEndpoints`. Without
Laravel: `WellKnown::passkeyEndpoints()`. Return it without a redirect, as `application/json`.

## 4. Android

**Server.** Set `PASSKEY_ANDROID_PACKAGE` and `PASSKEY_ANDROID_FINGERPRINTS` (the SHA-256
fingerprints of every signing certificate, including Play App Signing's). The Laravel bridge then
serves `/.well-known/assetlinks.json` and accepts the app's `android:apk-key-hash:…` origin.
Without Laravel: `WellKnown::assetLinks()` and `WellKnown::androidOrigin()`.

**React Native.** Use `react-native-passkey` with `bridgeAuthenticator(Passkey)`; nothing from
`packages/android` is needed.

**Webview app (Tauri, Capacitor).** Expose two bridge commands that call `PasskeyBridge`:

```kotlin
private val passkeys = PasskeyBridge()

suspend fun create(requestJson: String): String = passkeys.create(activity, requestJson)
suspend fun get(requestJson: String): String = passkeys.get(activity, requestJson)
// On PasskeyBridgeException: reject with an object { code, message }.
```

```ts
const authenticator = bridgeAuthenticator({
  isSupported: () => true,                                   // the module needs Android 9+
  create: (options) => invoke('passkey_create', { requestJson: JSON.stringify(options) }),
  get: (options) => invoke('passkey_get', { requestJson: JSON.stringify(options) }),
});
```

## 5. iOS

Set `PASSKEY_APPLE_APP_IDS` (`<Team ID>.<bundle id>`), add the `webcredentials:<domain>` associated
domain to the app, and use `react-native-passkey`. iOS sends the site's `https://` origin, so the
server needs no extra origin. There is no Swift helper in this repository.

## 6. Desktop

1. Server: set `passkey.handoff.enabled` and `passkey.handoff.completer` to a class implementing
   `CompletesHandoff`. `approve()` runs when the browser asks for a code (refuse there when the
   browser session is too weak; its `$client` is null for the desktop app); `complete()` issues the
   session at the exchange.
2. Web: a page (for example `/desktop-sign-in`) that requires sign-in, shows who is signing in to
   the desktop app and the confirmation code (`handoffConfirmationCode(request.state)`), and calls
   `authorizeHandoff(readHandoffRequest(location.href))` on approval.
3. Desktop: `passkey_desktop::Handoff` as in the README; show `handoff.confirmation_code()`, open
   the URL with the shell's opener and post the grant with the app's own HTTP client. Keep the
   resulting session in memory or in the operating system's credential store.
   The page the browser shows after the redirect is plain text in your language: set the texts
   (`success_text`, `failure_text`, `denied_text`, `invalid_text`, `success_note`), the title
   (`page_title`) and the language (`page_lang`, a BCP 47 tag such as `nl`; default `en`) of
   `HandoffConfig` together. `Handoff::start` refuses a `page_lang` that is not a language tag.

A Tauri application uses `tauri-plugin-passkey` instead, which does all of step 3 (and native
passkeys on Android): `packages/tauri/README.md`.

### Web client on another origin

Session mode. The web app of another origin signs in on your site and gets the code at an address
you configure ([`protocol.md`](protocol.md), *Web clients*).

1. Server: besides step 1 above, set `passkey.handoff.clients`, for example
   `['web' => 'https://web.example/sign-in/done']` (exact `https`, no query or fragment), and allow
   the web app's origin in CORS for `handoff/exchange`.
2. Approval page: the desktop page can serve both, but only when it asks for web clients
   (`readHandoffRequest(location.href, { webClients: true })`, or `Passkey.configure({ webClients:
   true })`). For a request with `client` it shows that name, not a confirmation code, approves only
   on the person's click (`authorizeHandoff`) and declines with `denyWebHandoff`. Your completer
   gets the name in `approve()` and must issue a session at the exchange only for the service that
   `$grant->client` belongs to.
3. Web app: `beginWebHandoff('https://app.example/desktop-sign-in', 'web')` and navigate there; on
   the return address `finishWebHandoff(location)` (it takes `code` and `state` out of the address
   bar, also when it gives `null`), then post `code`, `code_verifier` and `client` to
   `handoff/exchange`.

### Native app without a return address

Session mode. Set `passkey.handoff.enabled`, a completer and `passkey.handoff.native_clients`, for
example `['android-app']` ([`protocol.md`](protocol.md), *Native clients*).

A native app has no CSRF token, so the library's `handoff/authorize` in the `web` group answers it
`419`. **Do not add a CSRF exception**: a signed-in browser could then be made to ask for a code by
another site. Give the app a route of its own behind your token guard:

```php
// routes/api.php (no session, no CSRF): only the app's token gets in.
Route::post('app/handoff-code', function (Request $request, HandoffServer $handoff, ResolvesPasskeyUser $users, CompletesHandoff $completer) {
    $account = $request->user();
    $challenge = $request->input('challenge');
    abort_unless($account !== null && is_string($challenge), 422);
    $handoff->checkNativeRequest($challenge, 'android-app');
    $context = $completer->approve($request, $account, 'android-app');

    return response()->json(['code' => $handoff->authorizeNative($users->resolve($account)->id, $challenge, 'android-app', $context)])
        ->header('Cache-Control', 'no-store');
})->middleware(['auth:sanctum', 'throttle:passkey']);
```

The receiver posts `{code, code_verifier, client}` to `handoff/exchange` (no cookie, no CSRF), and
`complete()` issues the session by `$grant->client`.

`approve()` must refuse a browser session for a native name, so that the web approval page can never
mint such a code:

```php
public function approve(Request $request, Authenticatable $user, ?string $client = null): array
{
    // A native name only for the app's token, never for a browser session.
    if ($client === 'android-app' && ($request->hasSession() || $request->bearerToken() === null)) {
        abort(403);
    }

    return [];
}
```

With `auth:sanctum` also check that the token is one you issued to that app (its name or ability).

**Telling the holder of a new passkey on the session routes.** Bind a
`Jw1980\Passkey\Contracts\PasskeyNotifier` in the container: it is told before the passkey is
stored, and when it throws, nothing is stored (`503`; switch
`passkey.registration.notifier_failure_blocks`). Hand the mail to a queue inside it.

---

## Notes per product

These notes describe what adopting the library means in each repository as it stood on
20 November 2026. Nothing in those repositories was changed.

### boekhouderv3

- **It already has passkey code.** `server/backend` (Fortify passkeys), `server/relay`
  (`web-auth/webauthn-lib`, being phased out under RELAY-UIT-1), the Rust reference cloud API
  (`webauthn-rs`) and the web client. The open gap is passkey sign-in in the PHP cloud API
  `server/cloud` and, if wanted, in the Android companion.
- **Adopting it is an operator decision.** A new dependency in the sign-in code needs a decision in
  `docs/BESLUITEN.md` and a sceptical review (CLAUDE.md §0.7 D4 and §0.9 point 7).
- **Existing decisions the integration must implement itself**, because they are product rules:
  the second factor stays mandatory after a passkey (TOEGANG-4; use a `CompletesLogin` that
  continues with TOTP), a passkey may only be added from a passkey session or an enrolment link
  (PK-11; middleware on `register/*`), the sign-in proof of LOGIN-1 (PK-7), and the limits of PK-12
  (the library's defaults match "at most 10 passkeys"; the request limits differ).
- **Dutch interface (I10).** The library's messages are English. Show Dutch text per error `code`
  and never the server's `message`.
- **Desktop.** `apps/desktop/src-tauri/src/cloud_aanmelden.rs` already implements the same
  system-browser flow (DESKTOP-LOGIN-2) with the parameter `poort` and the path `/terug`.
  `passkey-desktop` uses `port` and a configurable callback path. Replacing tested code is not
  needed; the crate is for a new integration.
- **Mobile.** The companion app pairs with a QR code and has no account sign-in of its own.
  A passkey sign-in on the phone is not covered by MOB-1 or MOB-5 and needs a decision first.
- **Database.** Production is MariaDB 11.8; see `docs/status.md` for what was run on it.

### Nutricompare

- Laravel 12 with Inertia and Vue: the Laravel bridge and the browser client fit as they are.
  Use `laravelCsrfHeaders()`.
- Require the stable tag: `jw-1980/passkey:^0.1` (tag `v0.1.0` on `main`), with the `vcs` repository
  from §1. Do not require the old branch `dev-ccr-bec2376c-lyaxky`.
- Its standard forbids SQLite as evidence and also requires MySQL 8.4. Run the PHP suite against
  MariaDB 11.8 **and** MySQL 8.4 with the `PASSKEY_TEST_*` variables before reporting it as working
  there; `docs/status.md` says what was run (MySQL 8.4 not yet).
- Its `composer.json` requires PHP `^8.3`; the package supports PHP 8.3 and newer.

### welzolekker

- Laravel 13 with Blade: the Laravel bridge fits; load the browser client from the Vite bundle, or
  without a build through the drop-in script (§3, *Laravel: the drop-in script*).
- Require the stable tag: `jw-1980/passkey:^0.1` (tag `v0.1.0` on `main`), with the `vcs` repository
  from §1. Do not require the old branch `dev-ccr-bec2376c-lyaxky`.
- The React Native app (Expo 58): add `react-native-passkey` (it needs a development build, not
  Expo Go) and use `bridgeAuthenticator(Passkey)`. The API routes need a token guard
  (`passkey.routes.middleware` and `passkey.login`), which the application must supply.
- Its `composer.json` requires PHP `^8.4.1`; the package supports PHP 8.3 and newer.
- Its guidelines say dependencies are not changed without approval: adding the package is the
  owner's call.
