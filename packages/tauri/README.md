# tauri-plugin-passkey

Passkey sign-in for Tauri 2 applications, on desktop and on Android, from Rust and from the
webview. The server side is `packages/php` (or any server that follows `docs/protocol.md`).

- **Desktop (Windows, macOS, Linux):** the person signs in in the system browser, where the
  passkey belongs to the site's domain; the app receives a single-use code on `127.0.0.1` and
  exchanges it for its session (RFC 8252 with PKCE).
- **Android:** native passkeys through Credential Manager, and the browser sign-in as well.

Status of what was built and executed: `docs/status.md`. Never executed: a real window, a real
browser launch, Credential Manager on a device, iOS.

## Quick start

1. `src-tauri/Cargo.toml`:

   ```toml
   tauri-plugin-passkey = { path = "../../packages/tauri" }   # or a git dependency
   ```

2. `src-tauri/src/lib.rs`:

   ```rust
   tauri::Builder::default()
       .plugin(tauri_plugin_passkey::init())
   ```

3. `src-tauri/tauri.conf.json`:

   ```json
   { "plugins": { "passkey": {
       "baseUrl": "https://app.example/passkey",
       "handoffPage": "https://app.example/desktop-sign-in"
   } } }
   ```

4. `src-tauri/capabilities/default.json`: the permission `passkey:default`.

5. In the webview (`@jw-1980/passkey/tauri`):

   ```ts
   import { tauriPasskeys } from '@jw-1980/passkey/tauri';

   const session = await tauriPasskeys().signInWithBrowser({
     onCode: (code) => showText(`Allow in the browser only when it shows ${code}.`),
   });
   ```

   or in Rust, which needs no permission (permissions are about what a webview may call):

   ```rust
   use tauri_plugin_passkey::PasskeyExt;

   let started = app.passkey().begin_browser_sign_in().await?;
   show(&started.confirmation_code);
   let session = app.passkey().finish_browser_sign_in().await?;
   ```

A complete application is in `examples/tauri`.

## Configuration

In `tauri.conf.json` under `plugins.passkey`, or with `tauri_plugin_passkey::Builder` (the builder
wins over the file).

| Key | Builder method | Meaning | Default |
|---|---|---|---|
| `baseUrl` | `base_url` | The server's passkey base URL: `https`, or `http` on a loopback host | required |
| `handoffPage` | `handoff_page` | The page the system browser opens | none: browser sign-in is `unsupported` |
| `callbackPath` | `callback_path` | Loopback path; equal to the server's `passkey.handoff.callback_path`. Starts with `/`; letters, digits, `/`, `_`, `-` only | `/callback` |
| `timeoutSeconds` | `timeout` | How long a browser sign-in waits (10 to 900) | 300 |
| `successText` | `success_text` | Text of the browser tab after a successful sign-in | English |
| `failureText` | `failure_text` | Text when the sign-in did not succeed | English |
| `pageTitle` | `page_title` | Title of that page | `Sign-in` |
| `pageLang` | `page_lang` | Language of that page (`lang` of the `html` element), a BCP 47 tag such as `nl`; anything else stops the plugin at setup | `en` |
| `deniedText` | `denied_text` | Text after the person declined in the browser | `failureText` |
| `invalidText` | `invalid_text` | Text for a request that is not a valid callback (also an expired one) | `failureText` |
| `successNote` | `success_note` | An extra sentence after a successful sign-in | none |

The page texts are shown as text: every one of them is HTML-escaped, so markup in them appears
literally. Their content is not checked otherwise. The page follows the browser's light or dark
setting.

Builder only:

| Method | Meaning |
|---|---|
| `http_client_builder(reqwest::ClientBuilder)` | The application's HTTP settings (pinned TLS, a proxy). The plugin switches redirects off and builds the client. **Use this one.** |
| `http_client(reqwest::Client)` | A client that is already built. It must not follow redirects; the plugin cannot see whether it does and so cannot refuse it. An answer that came from another address than the one requested is refused (`network`), but the request has then already gone there |
| `opener(fn(&str) -> Result<(), String>)` | The application's own way to open the browser. **The text of its `Err` reaches the webview** as part of the error message: no address, path or secret in it |
| `build()` | The plugin; an invalid configuration stops the application at start-up |
| `build_lenient()` | The plugin for an application that must start anyway (below) |

### An application that must start with a wrong configuration

`init()` and `build()` fail the application's start when the configuration is missing or invalid,
so a wrong address is found at the first start. When the configuration comes from somewhere the
person can change, use:

```rust
.plugin(tauri_plugin_passkey::Builder::new().build_lenient())
```

Then the application starts; every call, from Rust and from the webview, fails with `unknown` and
`serverCode: "invalid_configuration"`; `support()` answers `{ native: false, browser: false }`;
and `app.passkey().configuration()` gives the reason. The configuration is read once, at start-up.

## Commands and permissions

Each command has a permission `passkey:allow-<name>` (and `passkey:deny-<name>`);
`passkey:default` allows all of them except the raw `create` and `get`, which hand a page's own
WebAuthn options to the platform (L22): allow those with `passkey:raw-authenticator` where a
webview drives the authenticator itself (`tauriAuthenticator`). Each command is also a method of
`app.passkey()`.

| Command | Does | Desktop | Android |
|---|---|---|---|
| `support` | `{ native, browser }`: what works here | `native: false` | `native: true` on Android 9+ |
| `sign_in` | Passkey sign-in end to end; the session answer | `unsupported` | yes |
| `register` | Adds a passkey for the signed-in account; `name?`, `user?`, `purpose?`, `headers` | `unsupported` | yes |
| `reconfirm` | Re-confirms the signed-in account with one of its own passkeys (L18); `purpose?`, `headers` with the account's `Authorization` bearer token; the session answer | `unsupported` | yes |
| `list` | The account's passkeys; `purpose?`, `headers` | yes | yes |
| `rename`, `remove` | One of the account's passkeys; `headers` | yes | yes |
| `begin_browser_sign_in` | Opens the browser; answers `{ confirmationCode }` | yes | yes |
| `finish_browser_sign_in` | Waits for the browser and exchanges the code; the session answer | yes | yes |
| `browser_sign_in` | Both in one call (the code is not shown) | yes | yes |
| `cancel_browser_sign_in` | Ends the waiting browser sign-in of the calling webview | yes | yes |
| `create`, `get` | The authenticator only, WebAuthn JSON in and out (`passkey:raw-authenticator`, not in `default`) | `unsupported` | yes |

`support().browser` is true only when a handoff page is configured and the platform has a way to
open a browser (on iOS: only with an `opener` of the application).

`headers` are the application's own headers for the server (a bearer token). They are checked and
go to the configured base URL only. `user` (`{ name, displayName? }`) is for a server that takes
the account's name from the client (`docs/protocol.md`, `register/options`); such a server
answers `account_name_required` (422) without it, and `registration_disabled` (403) when adding
passkeys is switched off.

`purpose` (L19, a Firebase hub feature) is what the passkey is for, such as `hub` or `app-lock`: 1
to 32 of `a-z`, `0-9`, `-` and `_`, starting with a letter, checked before anything is sent. Each
purpose has its own `user.id` at the authenticator, so passkeys of one relying party for different
uses never replace each other; `list` and `reconfirm` with a `purpose` see only those. Rust:
`register_for`, `list_for`, `reconfirm`, `reconfirm_secret`. A plain `sign_in` never sends the
`Authorization` header (the server would take it for a re-confirmation); `reconfirm` does.

## The confirmation code

A browser sign-in has a code of the form `XXXX-XXXX`, derived from its `state`
(`docs/protocol.md`, *Confirmation code*). The approval page in the browser shows the same code.
Show it in the application while the person is in the browser, with a sentence such as "allow
only when the browser shows this code": a page reached through a link from someone else shows
another code.

`begin_browser_sign_in` returns the code as soon as the browser is opened, before anything is
waited for. `signInWithBrowser({ onCode })` in the JavaScript package does both steps and calls
`onCode` in between.

## One sign-in at a time, and when it ends

- At most one browser sign-in exists at a time. A second one fails with `unknown` and
  `serverCode: "busy"`; the first goes on.
- `cancel_browser_sign_in` ends a sign-in that waits for the browser (`cancelled`). A cancel that
  answered `true` wins over a browser answer that arrives at the same moment.
- **The command cancels only what its own webview started.** A page cannot end the sign-in of
  another window, nor one the application started from Rust (it answers `false`). The Rust
  method `app.passkey().cancel_browser_sign_in()` has no such limit: it ends whichever is waiting.
- A sign-in that a webview started ends when its window is destroyed or the webview loads another
  page: the page that waited is gone. A sign-in started from Rust is not tied to a window;
  `cancel_browser_sign_in_of_window(label)` and `cancel_browser_sign_in_of_webview(label)` are
  available for it.
- A sign-in that was begun and never finished gives its place to a new one after 5 seconds.
- `finish_browser_sign_in` without a begun sign-in of the same webview fails with `unknown` and
  `serverCode: "not_started"`.
- A callback to the loopback listener with a wrong or missing `state` is ignored. After 32 of
  them (or 1024 connections of any kind) the sign-in ends with `security` and
  `serverCode: "invalid_callback"`. Requests elsewhere than the callback path do not count. Another
  program, or a web page that finds the port, can abort a sign-in this way but cannot take it over
  (`docs/security.md`): **offer "try again" for this error**; its message says so.
- The exchange of the code at the server is given 60 seconds (`network` after that). It cannot be
  cancelled; when the window is gone its answer is dropped.

## Errors

Every failure is a `PasskeyError` with one of the nine codes of the other clients; over the bridge
`{ code, message, status?, serverCode?, credentialId? }`.

| Situation | `code` | `serverCode` |
|---|---|---|
| Declined in the browser | `cancelled` | `denied` |
| No answer in time | `cancelled` | `timeout` |
| Cancelled in the app, window closed | `cancelled` | |
| The browser could not be opened | `unknown` | `open_failed` |
| Another sign-in is waiting | `unknown` | `busy` |
| Too many requests that failed their check (start again) | `security` | `invalid_callback` |
| Invalid configuration (lenient registration) | `unknown` | `invalid_configuration` |
| The server answered with a redirect, or not in time | `network` | |
| The server refused | `server` | the server's code, with `status` |

A refused passkey sign-in (`sign_in`) carries `credentialId`: the passkey the person chose, as the
authenticator reported it. The server confirms nothing about it.

## The session answer

The plugin holds no session and stores nothing: the server's answer is returned once.

- From Rust, `sign_in_secret`, `browser_sign_in_secret` and `finish_browser_sign_in_secret` give a
  `SecretAnswer`: overwritten with zeros when dropped, not `Clone`, redacted in `Debug`.
- The webview commands return plain JSON. What crosses the bridge is a copy the plugin cannot wipe.

## Android

- Native passkeys need the server's Android settings (the app's origin and `assetlinks.json`,
  `docs/protocol.md`) and Android 9 or newer.
- The browser sign-in opens the handoff page with a view intent aimed at the **default browser**
  (the app's manifest gets a `<queries>` entry for `https` links through the plugin). Without
  that, an app that claims the page's address would open instead of the browser. That includes
  the application itself: **if your app declares App Links for the domain of the handoff page,
  the page still opens in the browser**, which is what the handoff needs. When no default browser
  can be determined the intent is sent without a target, and such an app may then take it.
- Custom Tabs are not used; the page opens in the browser itself.
- **Unknown, not tested on a device:** whether Android keeps the app's loopback listener served
  while the app is in the background during the sign-in, and whether Chrome on Android allows the
  navigation from the `https` handoff page to `http://127.0.0.1`. The desktop flow does not
  depend on either.

## What the webview needs

- No `connect-src` for the passkey server and no CORS at the server: every call to the server is
  made from Rust.
- No command accepts an address: the page the browser opens is configuration.

## Tests

```sh
cargo test                                         # in packages/tauri
cargo check --target aarch64-linux-android         # needs the NDK's clang (CC_aarch64_linux_android)
cd android && gradle testDebugUnitTest assembleRelease
cargo test                                         # in examples/tauri/src-tauri: real IPC and permissions, mock window
```

The Tauri mock runtime does not deliver a window's `Destroyed` event, so the tests call
`cancel_browser_sign_in_of_window` and `cancel_browser_sign_in_of_webview` directly; that the
event reaches them in a real window was never executed.
