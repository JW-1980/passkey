# Functional design: passkeys that drop into any Rust/Tauri, Laravel and WASM application

Status: **design** (written 9 December 2026). What of it exists and what was executed is in §14 and,
authoritatively, in [`status.md`](status.md). A design is not evidence.

This document describes the *integration kit*: the parts an application adds to get passkey
sign-in, and what each part must do. It complements two existing documents and does not replace
them:

- [`functional-design.md`](functional-design.md): the combination with Firebase Authentication
  (the auth hub, custom tokens, ID token verification).
- [`protocol.md`](protocol.md) and [`security.md`](security.md): the HTTP contract and the WebAuthn
  policy. Every part below speaks that contract and keeps that policy; nothing here changes them.

---

## 1. Goal

A developer adds passkeys to an application with **one dependency, one block of configuration and
one call per action**, in each of these three kinds of application:

| Kind | Meaning here | Role |
|---|---|---|
| **Laravel** | A Laravel 12 or 13 application (Blade, Inertia, Livewire or an API) | Server: relying party, stores passkeys, completes the sign-in |
| **Rust / Tauri** | A Tauri 2 application on Windows, macOS, Linux or Android, or any other native Rust program | Client: asks the platform for a passkey, or sends the person to the system browser |
| **WASM** | Rust compiled to `wasm32-unknown-unknown` running in a browser (Leptos, Yew, Dioxus, egui, or a plain `wasm-bindgen` module) | Client: asks the browser for a passkey |

"Easily" is measurable (§10): each integration fits in the number of lines stated there, without
copying code from this repository, and without the application having to know WebAuthn.

**Design principles.**

1. **One contract.** All clients call the same routes with the same JSON (`protocol.md`). A client
   written for one server works with every server that speaks the contract.
2. **One error vocabulary.** Every client reports the same nine codes (`cancelled`, `unsupported`,
   `already_registered`, `no_credentials`, `security`, `network`, `server`, `invalid_response`,
   `unknown`). Applications show their own text per code; the library's messages are English and
   written for developers.
3. **Policy lives on the server.** Clients carry no WebAuthn policy. User verification, origins,
   challenges and counters are decided and checked by the server (`security.md`).
4. **The application owns its session.** The kit proves *who* signed in and hands that to one
   application-supplied hook (`CompletesLogin`, `CompletesHandoff`, or the Firebase hub). It never
   decides what a sign-in is worth, and never stores a session itself.
5. **No WebAuthn reimplementation.** Verification is done by `web-auth/webauthn-lib` on the server
   and by the platform (browser, Android Credential Manager) on the client.
6. **A webview is not the site.** A passkey belongs to a web domain. A Tauri webview does not run
   on that domain, so it never calls `navigator.credentials` for the site's passkeys. Android goes
   through Credential Manager; desktop goes through the system browser (§5).

## 2. Scope

**In scope.**

| # | Part | Package | State before this design |
|---|---|---|---|
| P1 | Relying-party server for Laravel and plain PHP | `packages/php` (`jw-1980/passkey`) | exists |
| P2 | Browser client for JavaScript/TypeScript | `packages/js` (`@jw-1980/passkey`) | exists |
| P3 | **Drop-in browser script for Laravel**, served by the package itself | `packages/php/resources/dist/passkey.js`, route `passkey/client.js` | **new** |
| P4 | **Rust client** for native programs and for WASM | `packages/client` (`passkey-client`) | **new** |
| P5 | **Tauri 2 plugin** (desktop and Android) with its JavaScript side | `packages/tauri` (`tauri-plugin-passkey`), `@jw-1980/passkey/tauri` | **new** |
| P6 | Loopback handoff for desktop sign-in | `packages/desktop` (`passkey-desktop`) | exists; used by P5 |
| P7 | Android Credential Manager helper | `packages/android` | exists; its logic is used by P5's Android part |

**Not in scope.**

| What | Why |
|---|---|
| A relying-party **server in Rust** | Asked for is Laravel as the server. A Rust backend that only needs to trust a sign-in uses `packages/firebase` (ID token verification) or the application's own session. Reported as a possible later part, not built |
| Passkeys through the **native Windows API** (`webauthn.dll`) inside a desktop app | It needs `unsafe` FFI, lets a program claim any origin, and cannot be executed on the machines this repository is tested on. The system-browser handoff covers desktop sign-in on all three desktop systems with one code path. Reported as an option, not built |
| **iOS** native code | No Swift code and no device in this repository. The plugin compiles for iOS only as "browser sign-in"; a native iOS authenticator is not built |
| Local unlock of an application with a passkey (PRF, "app lock") | A different function: it protects local data and needs no server. Out of scope here |
| Accounts, roles, recovery, second factors | Application rules (`security.md`, *What the application must decide*) |

## 3. Terms

| Term | Meaning |
|---|---|
| **Server** | The application's backend that speaks `protocol.md` (P1) |
| **Base URL** | Where the server's passkey routes live, for example `https://app.example/passkey` |
| **Authenticator** | The platform part that creates and uses passkeys: the browser, Android Credential Manager |
| **Ceremony** | One registration or one sign-in: options from the server, a response from the authenticator, verification by the server |
| **Handoff** | Sign-in through the system browser with a loopback redirect and PKCE (`protocol.md`, *Desktop handoff*) |
| **Handoff page** | A page of the site that requires sign-in, shows what is asked, and calls `handoff/authorize` |
| **Session answer** | The JSON the server answers to a verified sign-in. Its content is the application's choice |

## 4. Who does what, per platform

| Platform | How a passkey is used | Part |
|---|---|---|
| Browser, JavaScript application | `navigator.credentials` on the site's own origin | P2, or P3 in a Blade page |
| Browser, Rust/WASM application | `navigator.credentials`, called from WASM | P4 (feature `web`) |
| Tauri on Android | Credential Manager through the plugin's Kotlin code; the app is associated with the domain (`assetlinks.json`, `android:apk-key-hash` origin) | P5 |
| Tauri on Windows, macOS, Linux | System browser on the handoff page; the person uses the passkey there; the app receives a single-use code on `127.0.0.1` | P5 (which uses P6) |
| Tauri on Android, as a fallback or for other sign-in methods | The same handoff, with the default browser | P5 |
| Other native Rust program | Handoff with P6 and the HTTP client of P4 | P4 + P6 |

## 5. Flows

The flows are those of `protocol.md`. This section says which part runs which step.

### 5.1 Sign in with a passkey (browser, Android)

1. Client → `POST {base}/login/options` → `{ ceremony, publicKey }`.
2. Client → authenticator `get(publicKey)`; the person confirms with biometrics or PIN.
3. Client → `POST {base}/login/verify` with `{ ceremony, credential }`.
4. Server verifies and answers the **session answer**; the client returns it unchanged to the
   application.

### 5.2 Add a passkey (signed in)

1. Client → `POST {base}/register/options` (with the application's credentials: cookie and CSRF
   header, or bearer token) → `{ ceremony, publicKey }`.
2. Client → authenticator `create(publicKey)`.
3. Client → `POST {base}/register/verify` with `{ ceremony, credential, name? }` → the passkey
   summary.

### 5.3 Manage passkeys (signed in)

`GET {base}/passkeys`, `PATCH {base}/passkeys/{id}`, `DELETE {base}/passkeys/{id}`.

### 5.4 Sign in through the system browser (desktop, and Android as fallback)

1. The plugin (Rust) opens a loopback listener on `127.0.0.1:<random port>` and creates `state` and
   a PKCE pair (P6).
2. The plugin opens the **configured** handoff page in the system browser with
   `?challenge=…&port=…&state=…`. The page address comes from the application's configuration,
   never from the webview (TR-6).
3. In the browser the person signs in (with a passkey or any other method the site offers) and
   approves. The page calls `handoff/authorize` and navigates to the loopback address.
   While the person is in the browser, the app shows the **confirmation code** of this sign-in
   (`docs/protocol.md`, *Confirmation code*); the approval page shows the same code. The plugin
   hands the code to the caller before it starts waiting.
4. The plugin checks `state`, then calls `POST {base}/handoff/exchange` with
   `{ code, code_verifier }` from Rust and receives the **session answer**.
5. The plugin returns the session answer to the caller (the Rust application code, or the webview
   through the command).

The person can cancel in the app (the listener closes) or decline in the browser (`denied`). The
wait ends after the configured timeout (default five minutes). A request to the listener that is
not the callback with the right `state` is ignored; callbacks with a wrong `state` at most 32 times. A sign-in started by a page
also ends when its window is destroyed or its webview loads another page.

## 6. P3 — Drop-in browser script for Laravel

**Purpose.** A Blade or Livewire application without a JavaScript build can add passkeys with a
script tag. Applications with a bundler keep using P2.

| ID | Requirement |
|---|---|
| LR-1 | The package ships one prebuilt, minified script built from P2 (`createPasskeyClient`, `browserAuthenticator`, `laravelCsrfHeaders`, the handoff helpers). It is a committed build artefact; `tools/verify.sh` fails when it differs from a fresh build |
| LR-2 | The Laravel bridge serves it at `GET {prefix}/client.js` (route name `passkey.client`) with `Content-Type: text/javascript`, `X-Content-Type-Options: nosniff`, an `ETag` and `Cache-Control: public, max-age=3600`. The route can be switched off (`passkey.routes.client_script`) |
| LR-3 | The script defines one global, `window.Passkey`, already configured for the application: base URL = the directory the script was loaded from, CSRF header from the `XSRF-TOKEN` cookie, cookies `same-origin`. The directory is only used when the script is the route's `client.js` on the page's own origin; a copy under another name or an address on another origin (which an injected `<base href>` can produce) gives no base URL, and the page states it with `data-base-url` on the tag (only an address on the page's own origin; one on another origin is refused) or with `configure` from page script (the only way to name routes on another origin). The global is installed once, as a property that is neither writable nor configurable, and a second load of the script is a no-op: a second tag that injected markup adds, with a foreign `data-base-url`, can neither replace `window.Passkey` nor move its base URL. A base URL is `https`, or `http` on a loopback host or the page's own origin. The script reads its tag and the cookie through `Document.prototype`, so that elements named `currentScript` or `cookie` cannot redirect it. The CSRF header is sent to the page's own origin only |
| LR-4 | `window.Passkey` offers: `isSupported()`, `supportsAutofill()`, `register({ name?, user? })`, `signIn({ autofill? })`, `list()`, `rename(id, name)`, `remove(id)`, `authorizeHandoff(request?)` (reads the request from the page address when none is given), `denyHandoffUrl(request?, callbackPath?)` (the path is letters, digits, `/`, `_`, `-` and the address is verified to be on `127.0.0.1`), `denyWebHandoff(request?)` (a configured web client), `isPasskeyError(e)` and `configure({ baseUrl?, headers?, credentials?, webClients? })` for applications whose routes or credentials differ. Also: `handoffRequest()` (the request in the page address or `null`), the read-only `baseUrl` and the `PasskeyError` class |
| LR-5 | The script contains no inline event handlers and needs no `unsafe-inline`; it works under `script-src 'self'`. A page that loads it must limit `connect-src` (a requirement, `integration.md`) |
| LR-6 | The script can also be published to `public/vendor/passkey` (`vendor:publish --tag=passkey-assets`) for applications that serve assets from a CDN or forbid dynamic routes for scripts; the published tag carries `data-base-url` |
| LR-7 | Errors are `PasskeyError` objects with the nine codes of §1; the script shows no text itself |

## 7. P4 — Rust client (`passkey-client`)

**Purpose.** The Rust counterpart of P2: the HTTP contract and the error vocabulary once, with a
pluggable transport and a pluggable authenticator, so that the same code serves a browser (WASM),
a Tauri plugin and any other Rust program.

### 7.1 Structure

| Item | Role |
|---|---|
| `PasskeyClient<T, A>` | Runs the flows of §5.1–§5.3 and the two handoff calls against one base URL |
| trait `Transport` | Sends one JSON request and returns status and body. Implementations: `ReqwestTransport` (feature `reqwest`, native), `FetchTransport` (feature `web`, WASM). Applications may supply their own (for example a client with pinned TLS) |
| trait `Authenticator` | `is_supported`, `create(options) → response`, `get(options) → response`, on WebAuthn's JSON forms. Implementations: `WebAuthenticator` (feature `web`), `NoAuthenticator` (always `unsupported`), and any closure-based bridge an application supplies (the Tauri plugin's Android side) |
| `PasskeyError`, `ErrorCode` | The nine codes, plus HTTP status and the server's own code for `server` |
| `PasskeySummary`, `HandoffRequest`, `AccountName` | The contract's data shapes. `HandoffRequest::from_query` reads the handoff page's address, `denied_url` builds the refusal address, `confirmation_code` (feature `handoff-code`) the code of §5.4 |
| `SecretAnswer`, `SecretString` | A session answer and a secret text that are overwritten with zeros when dropped, are not `Clone` and print as redacted |

### 7.2 Requirements

| ID | Requirement |
|---|---|
| CR-1 | The crate compiles for native targets and for `wasm32-unknown-unknown`; without features it has no HTTP stack and no platform code (types, traits, client logic only) |
| CR-2 | `PasskeyClient` offers `is_supported`, `register(name)`, `register_as(name, account name)` (for a server that takes the account's name from the client, `register/options` with `user`), `sign_in() → session answer (JSON value)`, `list`, `rename`, `remove`, `authorize_handoff(request) → loopback URL`, `exchange_handoff(code, verifier) → session answer`. `sign_in_secret`, `finish_sign_in_secret` and `exchange_handoff_secret` give the session answer as a `SecretAnswer` |
| CR-3 | Extra request headers (bearer token, CSRF token) come from a provider the application sets; they are added to every request. A value with anything but visible ASCII, space and tab is refused before the request. In the browser `with_laravel_csrf` echoes the `XSRF-TOKEN` cookie as `X-XSRF-TOKEN`, only to the page's own origin, reading the cookie through `Document.prototype` |
| CR-4 | The base URL must be `https://`, or `http://` on a loopback host; in a browser a relative base (`/passkey`) is also accepted. Anything else is a configuration error at construction, as is a host that is not ASCII |
| CR-5 | An answer that is not the documented shape is `invalid_response`; an HTTP error is `server` with status and server code; a failed connection, a redirect (never followed) and an answer of more than 1 MiB are `network`. The server's `message` is kept for logs, never required for display. A refused `login/verify` carries the credential ID the authenticator reported (`credential_id`, base64url of 1 to 1400 characters) |
| CR-6 | `authorize_handoff` refuses a redirect that is not `http://127.0.0.1:<the requested port>/…` (as P2 does) |
| CR-7 | Secrets (handoff code, verifier, bearer headers) never appear in `Debug` output or error messages |
| CR-8 | `WebAuthenticator` calls `navigator.credentials.create/get` with the options converted from the JSON forms (base64url → bytes) and converts the result back (bytes → base64url), including `transports`, `authenticatorAttachment`, `clientExtensionResults` and `userHandle`. It does not depend on `parseCreationOptionsFromJSON` (not in all supported browsers) |
| CR-9 | `WebAuthenticator` maps DOM errors to codes: `NotAllowedError`/`AbortError` → `cancelled`, `InvalidStateError` → `already_registered`, `SecurityError` → `security`, `NotSupportedError` → `unsupported`, missing API → `unsupported` |
| CR-10 | `FetchTransport` uses the global `fetch` (window or worker), `cache: no-store`, `redirect: error`, and a configurable cookie policy (default `same-origin`). It reads at most 1 MiB of an answer from the response stream and cancels the download at the limit |
| CR-11 | `#![forbid(unsafe_code)]`; no panics on malformed input from server or authenticator |

Conditional mediation (passkeys in autofill) is offered by `WebAuthenticator::get_with_autofill`
and `PasskeyClient::sign_in_with_autofill` in the browser only.

## 8. P5 — Tauri 2 plugin (`tauri-plugin-passkey`)

**Purpose.** One plugin registration gives a Tauri application passkey sign-in on desktop and
Android, callable from Rust and from the webview.

### 8.1 Configuration

Set in `tauri.conf.json` under `plugins.passkey`, or in Rust with the builder (the builder wins):

| Setting | Meaning | Default |
|---|---|---|
| `baseUrl` | The server's passkey base URL | — (required) |
| `handoffPage` | The page the system browser opens for a browser sign-in | none: browser sign-in is `unsupported` |
| `callbackPath` | Loopback path; must match the server (`passkey.handoff.callback_path`) | `/callback` |
| `timeoutSeconds` | How long a browser sign-in waits | 300 (10–900) |
| `successText`, `failureText` | What the browser tab shows after the redirect | English defaults; applications set their own language |
| `pageTitle` | Title of that page | `Sign-in` |
| `pageLang` | Language of that page, a BCP 47 tag; set it with the texts | `en` |
| `deniedText`, `invalidText` | Text after a refusal in the browser, and for a request that is not a valid callback | `failureText` |
| `successNote` | An extra sentence after a successful sign-in | none |

Every text is HTML-escaped; the page declares `color-scheme: light dark` and its language, and holds the texts in a `main` landmark.

### 8.2 Commands (webview) and Rust API

Every command exists as a method on the plugin's Rust handle (`app.passkey()`) and as a webview
command with a permission of the same name; the default permission set allows all of them.

| Command | Does | Desktop | Android |
|---|---|---|---|
| `support` | Says what works here: `{ native, browser }` | `native: false` | `native: true` on Android 9+ |
| `sign_in` | §5.1 end to end; returns the session answer | `unsupported` | Credential Manager |
| `register` | §5.2 end to end; takes `name?`, `user?` (`{ name, displayName? }`, for a server that takes the account's name from the client) and `headers` | `unsupported` | Credential Manager |
| `list`, `rename`, `remove` | §5.3; take `headers` | yes | yes |
| `browser_sign_in` | §5.4 end to end; returns the session answer | yes | yes |
| `begin_browser_sign_in` | §5.4 steps 1–2: opens the browser and returns `{ confirmationCode }` for the application to show | yes | yes |
| `finish_browser_sign_in` | §5.4 steps 4–5 for the sign-in begun by the same webview; returns the session answer | yes | yes |
| `cancel_browser_sign_in` | Ends the waiting browser sign-in that the calling webview started (`cancelled`); the Rust method ends whichever is waiting | yes | yes |
| `create`, `get` | Authenticator only: WebAuthn JSON in, JSON out, for applications that speak to the server themselves | `unsupported` | Credential Manager |

### 8.3 Requirements

| ID | Requirement |
|---|---|
| TR-1 | Registration is one line: `.plugin(tauri_plugin_passkey::init())`, with the configuration of §8.1. The Rust API (`app.passkey()`) needs no webview permission |
| TR-2 | All server calls are made from Rust (P4 with `reqwest` and rustls). The webview needs no CORS access to the server and no connect permission in its CSP |
| TR-3 | The plugin holds no session and stores nothing. The session answer is returned once to the caller |
| TR-4 | `headers` passed by the webview are sent only to the configured base URL. Header names and values are validated (no control characters); `Host`, `Content-Length`, `Content-Type` and `Accept` cannot be overridden |
| TR-5 | At most one browser sign-in runs at a time; a second call fails with `busy` state reported as code `unknown` and message, without disturbing the first. A sign-in begun by a page ends when its window is destroyed or its webview loads another page; one that was begun and never finished gives way to a new one after a short grace period |
| TR-6 | The address opened in the system browser is the configured `handoffPage` plus the three handoff parameters. No command accepts an address |
| TR-7 | Errors cross the bridge as `{ code, message, status?, serverCode? }` with the nine codes; the JavaScript side turns them into `PasskeyError` |
| TR-8 | Android: the Kotlin part calls Credential Manager with an Activity context, maps its failures to the codes exactly as `packages/android` does, and opens the browser for §5.4 with a view intent. Minimum SDK 28 for passkeys; on older versions `support.native` is false |
| TR-9 | Desktop: the browser is opened with the operating system's default handler, off the async runtime. A failure to open is an error (`unknown`), never silent. Android: the view intent is aimed at the default browser, so an app that claims the handoff page's address (App Links) does not take it |
| TR-10 | The loopback listener follows P6: `127.0.0.1` only, one valid callback, `state` compared in constant time, closed on cancel, timeout or result. A request with a wrong or missing `state` is ignored, at most 32 times. The code exchange after the callback is bounded (60 seconds) |
| TR-11 | An invalid configuration (no base URL, an address that is not https or loopback http) fails at start-up of the application, not at the first sign-in. An application that must start anyway registers with `Builder::build_lenient()`: then every call answers `unknown` with server code `invalid_configuration`, and `app.passkey().configuration()` gives the reason |
| TR-12 | `#![forbid(unsafe_code)]` in the plugin's own Rust code |

### 8.4 JavaScript side (`@jw-1980/passkey/tauri`)

| Function | Does |
|---|---|
| `tauriPasskeys(invoke?)` | Returns `{ support, signIn, register, list, rename, remove, signInWithBrowser, cancelBrowserSignIn }`, each calling the command of the same name and throwing `PasskeyError`. `signInWithBrowser({ onCode })` uses `begin_browser_sign_in` and `finish_browser_sign_in`: `onCode` receives the confirmation code before the wait starts. `register` takes `{ name?, user? }` |
| `tauriAuthenticator(invoke?)` | An `Authenticator` for `createPasskeyClient` (commands `create`/`get`), for applications that prefer to make the server calls from the webview |

`invoke` defaults to Tauri's global (`window.__TAURI_INTERNALS__.invoke`), so the package does not
depend on `@tauri-apps/api`; an application may pass its own.

## 9. What the server needs for each client

| Client | Server setting |
|---|---|
| Browser on the site's own origin | Nothing beyond the Laravel quick start |
| WASM application on another origin | The origin in `PASSKEY_ORIGINS`; a token guard for the routes; CORS for that origin (the application's own CORS configuration) |
| Tauri on Android (native) | `PASSKEY_ANDROID_PACKAGE`, `PASSKEY_ANDROID_FINGERPRINTS` (serves `assetlinks.json`, accepts the app's origin); a token guard and `passkey.login` that answers a token |
| Tauri browser sign-in | `passkey.handoff.enabled`, `passkey.handoff.completer` (answers the app's token), and a handoff page |

## 10. Acceptance: what "easily" means

| Integration | Must fit in |
|---|---|
| Laravel, Blade page with sign-in and "add a passkey" | `composer require`, `php artisan migrate`, one `<script>` tag and two calls on `window.Passkey` |
| Laravel, token API for apps | Three configuration values and one class implementing `CompletesLogin` |
| Tauri, browser sign-in on desktop | One dependency, one `.plugin(…)` line, a configuration block of two values, one call `signInWithBrowser({ onCode })` |
| Tauri, native passkeys on Android | The same, plus the two server settings of §9; one call `signIn()` |
| WASM | One dependency with feature `web`; `PasskeyClient::for_browser("/passkey")`, then `sign_in().await` |

Each line of this table is demonstrated by an example or a test in the repository (§12).

## 11. Failure behaviour

| Situation | Behaviour |
|---|---|
| No passkey support (old browser, Android < 9, desktop webview) | `unsupported`. `support`/`is_supported` lets the application hide the button beforehand |
| The person closes the prompt or it times out | `cancelled`; not an error to report |
| No passkey for the site on this device | `no_credentials` (Android), `cancelled` (browsers do not tell) |
| The app is not associated with the domain, or the origin is not listed | `security` |
| Server unreachable | `network`; nothing is stored, the ceremony expires on the server |
| Server refuses | `server` with status and server code (`invalid_passkey`, `ceremony_expired`, …) |
| Browser sign-in: declined in the browser | `cancelled` with server code `denied` |
| Browser sign-in: no callback in time | `cancelled` with server code `timeout` |
| Browser sign-in: callback with a wrong or missing `state` | Ignored, the wait goes on. After 32 such requests (or 1024 connections of any kind): `security` with server code `invalid_callback` and a message that asks to start again; the code is not exchanged. Requests elsewhere than the callback path get `404` and do not count |
| Browser sign-in: the window that started it is destroyed, or its page is replaced | The sign-in ends (`cancelled`); the listener closes |
| Browser sign-in: the code exchange does not answer | `network` after 60 seconds |
| The server answers with a redirect | `network`; never followed |
| The plugin was registered leniently with an invalid configuration | `unknown` with server code `invalid_configuration` on every call |
| Registration is switched off at the server, or the server needs an account name | `server` with `registration_disabled` (403) or `account_name_required` (422) |
| Firebase hub: the account already has a second factor and this sign-in did not use one (SR-15) | `server` with `second_factor_required` (403) |
| Browser sign-in: the browser cannot be opened | `unknown` with the cause; the listener is closed |
| A second browser sign-in while one waits | `unknown` (`busy`); the first continues |
| Malformed answer from server or authenticator | `invalid_response`; never a panic |

## 12. Tests

| Level | What | How |
|---|---|---|
| Unit (Rust, `passkey-client`) | Every flow against a scripted transport and authenticator; every error mapping; refusal of a foreign handoff redirect; URL rules; no secrets in `Debug` | `cargo test` |
| Build (WASM) | The crate with feature `web` compiles for `wasm32-unknown-unknown` | `cargo check --target wasm32-unknown-unknown --features web` |
| End to end (WASM) | A WASM page built from the crate registers a passkey, signs in and removes it against the plain-PHP example, in Chromium with a virtual authenticator | `node --test e2e/wasm.e2e.mjs` |
| Unit (Rust, plugin) | Configuration rules; header validation; one-at-a-time; browser sign-in end to end against a local fake server with the opener replaced by an HTTP client that plays the browser | `cargo test` |
| Unit (Kotlin) | Error mapping of Credential Manager failures | Gradle unit test |
| Unit (JS) | `tauriPasskeys` and `tauriAuthenticator` with a fake `invoke`; error conversion | Vitest |
| Unit (PHP) | The script route: headers, `ETag`/`304`, switch-off; publish tag | PHPUnit with Testbench |
| End to end (Laravel drop-in) | A page with only the script tag registers and signs in | Playwright against the example |
| Deliberate defects | For each security requirement one defect that must make a test fail (redirect check removed, header filter removed, state check removed) | by hand, recorded in `status.md` |

What these tests cannot show: a real authenticator, Credential Manager on a device, and a real
Tauri window on Windows or macOS. Those stay "never executed" in `status.md` until someone runs them.

## 13. Decisions and rejected alternatives

| # | Decision | Why | Rejected |
|---|---|---|---|
| I1 | One Rust client crate for native and WASM, with traits for transport and authenticator | One implementation of the contract and the error mapping; the Tauri plugin and a WASM app differ only in their two trait implementations | A WASM-only crate plus separate HTTP code in the plugin (the contract twice) |
| I2 | The WASM authenticator calls the browser through `js-sys` reflection, without typed `web-sys` bindings | The WebAuthn JSON forms are plain objects; reflection keeps the dependency small and works in windows and workers alike | `web-sys` with a dozen feature flags; calling the JavaScript package from WASM (a second artefact to ship) |
| I3 | The plugin makes the server calls from Rust | No CORS, no CSP change, and the handoff verifier never enters the webview | Calls from the webview (the app's origin `tauri.localhost` must then be allowed by the server's CORS, and cookies do not work across sites) |
| I4 | Desktop sign-in goes through the system browser | §1 principle 6; one code path for Windows, macOS and Linux; follows RFC 8252 | Native platform APIs per system (three implementations, `unsafe`, untestable here); `navigator.credentials` in the webview (wrong origin) |
| I5 | The handoff page address is configuration, not a command argument | A compromised or mistaken page in the webview cannot send the person to another site with the app's blessing | An address argument with an allow-list (more to get wrong) |
| I6 | The Laravel package ships a prebuilt script | Blade applications without a bundler exist (welzolekker); the JavaScript package is not on a registry | Requiring every application to build P2 itself; loading from a public CDN (third-party script in a sign-in page) |
| I7 | The plugin's Android code lives inside the plugin, sharing the error mapping rules of `packages/android` | A Tauri plugin's Android project must be a Gradle module of the plugin; `packages/android` stays for Capacitor and other webview apps | Making the plugin depend on the `packages/android` AAR (it is not published to a Maven repository) |

## 14. What exists

See [`status.md`](status.md) for what was built and executed, per part and with dates. Until that
file says otherwise, P3, P4 and P5 are **design**.
