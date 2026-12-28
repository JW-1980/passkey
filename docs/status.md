# Status

What was executed, where, and what has never run. A result here describes the commit and the
machine it ran on; run `tools/verify.sh` for a current one.

## Executed on 28 December 2026 (review findings on the audit fixes)

Linux; SQLite only. Branch `claude/beveiligingsaudit-2026-12-23`.

| Part | What ran | Result |
|---|---|---|
| `packages/php`, PHP 8.3 and 8.4 | PHPUnit 563 tests, 3854 assertions, 6 skipped on each | passed |
| `packages/php`, PHP 8.3 | `pint --test`; PHPStan level 8 | passed, clean |
| `packages/js` | `npm test` (295), `typecheck`, `check:dist`, `check:dropin` | passed |

Not executed: all end-to-end tests, the Firebase Auth emulator, the Rust crates (unchanged), MySQL,
MariaDB, Windows, a real authenticator, a real Firebase project (the `mfaInfo` and token fields
come from Google's reference and discovery document, not from a live answer).

## Executed on 24 December 2026 (audit fixes PK-01 to PK-12)

Linux; SQLite only. Branch `claude/beveiligingsaudit-2026-12-23`.

| Part | What ran | Result |
|---|---|---|
| `packages/php`, PHP 8.3.6 | PHPUnit 536 tests, 3319 assertions, 6 skipped (emulator, ML-DSA); `pint --test`; PHPStan level 8 | passed, clean |
| `packages/php`, PHP 8.4.28 with OpenSSL 3.5.9 | PHPUnit 536 tests, 3340 assertions, 2 skipped (emulator) | passed |
| Firebase Auth emulator | `EmulatorTest` (2 tests); `e2e/firebase.e2e.mjs` (4 tests, with the desktop sign-in) | passed; the passkey test of that file already failed on `7d55199` (unverified e-mail), fixed in the test |
| `packages/js` | `npm test` (294), `typecheck`, `check:dist`, `check:dropin` | passed |
| `packages/firebase` | `cargo test --all-features`, `clippy -D warnings` (all features, and `desktop` without `verify`), `fmt --check` | passed |
| End to end | `e2e/dropin.e2e.mjs` (14), `e2e/passkey.e2e.mjs` (6, 3 skipped: desktop example not built) | passed |

Not executed: wasm e2e, the other Rust crates (unchanged), the Tauri plugin, Android, MySQL,
MariaDB, Laravel 12, Windows, a real authenticator.

## Executed on 22 December 2026 (automatic passkey on the session routes, native handoff)

Linux, PHP 8.3.6, Node 22; SQLite only. Branch `claude/passkey-lib-l3`.

| Part | What ran | Result |
|---|---|---|
| `packages/php` | PHPUnit, all suites: 487 tests, 2996 assertions, 3 skipped (2 of them emulator tests); `--testsuite Unit,Laravel`; `pint --test`; PHPStan level 8 | passed, clean |
| `packages/php` | Twelve deliberate defects, each restored: the switch ignored; an empty proof accepted; the passkey count ignored; no check at verify; the proof identity ignored; the notifier told `session`; no cleanup of parallel registrations; UV never required; a native code redeemable as web; the code purpose not checked; the native name not bound; the code not spent | each made at least one test fail |
| `packages/php` after the review fixes | PHPUnit 502 tests, 3069 assertions, 3 skipped; `pint --test`; PHPStan level 8; seven further deliberate defects (parallel cleanup by order, session and hub; no notifier needed; notice failure following the switch; `user`/`purpose` ignored; native exchange refusing before spending; automatic without `$authorize`) | passed, clean; each defect made a test fail |
| `packages/js` | `npm test` (292), `typecheck`, `check:dist`, `check:dropin` | passed |
| End to end | `e2e/dropin.e2e.mjs`, 14 tests | passed |

Not executed: a browser run of an automatic passkey or of the native handoff, `e2e/passkey.e2e.mjs`,
wasm and Firebase e2e, the Firebase emulator, Rust (unchanged), MySQL, MariaDB, Laravel 12,
Windows, Android. A review of the first commit found B1 to B9, fixed here; the fixes have not been
reviewed.

## Version

The first stable tag is **`v0.1.0`** (26 November 2026) on `main`; **`v0.1.1`** (27 November
2026) adds the Windows fixes below, and **`v0.1.2`** is a documentation patch that scopes the
`FileKeyCache` trust-anchor text to POSIX. The checks below were run on 20 and 21 November 2026 on Linux;
the PHP suite, PHPStan and the JavaScript and Rust checks were repeated on Windows x64 on 26 and
27 November 2026.

> **Breaking changes since `v0.1.2` (tag `v0.2.0`)**
>
> - Firebase hub: the desktop handoff is **off by default**; set `PASSKEY_HANDOFF=true`, or
>   `handoff/authorize` and `handoff/exchange` answer `404` (also `handoff.enabled` now counts
>   in Firebase mode).
> - Firebase hub: the relying party is never derived from `APP_URL`; empty `PASSKEY_RP_ID` or
>   `PASSKEY_ORIGINS` gives `500 configuration`. `PASSKEY_USER_HANDLE_SECRET` is required outside
>   `local`/`testing`. Switch values are strict booleans.
> - New fields: `HandoffConfig::page_lang` / `pageLang`; `PasskeyError.credentialId` /
>   `credential_id`.
> - Firebase `user.displayName` is empty unless supplied (it used to repeat the name); a default
>   passkey name carries the date; the custom token carries `login_auth_time`.
> - `login/options` reads its body; a bearer token means re-confirmation (a bad one is `401`).
>   JS and Rust plain sign-ins strip `Authorization`.
> - `assetlinks.json` defaults to `get_login_creds` only.
> - Tauri `passkey:default` no longer allows `create`/`get` (use `passkey:raw-authenticator`);
>   `register` and `list` take `purpose`; new `reconfirm` command and permission.
> - Passkey binding per NIST SP 800-63B-4 (SR-15, SR-16; PR #4, merged into this branch):
>   Firebase-hub registration needs the Admin client and a bound `PasskeyNotifier`, or it answers
>   `500 configuration`; an account that already has a passkey or Firebase MFA adds a passkey only
>   from a multi-factor session (`403 second_factor_required`); the holder is notified before the
>   passkey is stored (`503` and nothing stored when that fails); `revokeAfterRecovery()`;
>   `check_user_exists` governs only the sign-in lookup.
> - Audit round X32 to X37 (9 December 2026): passkey custom tokens now count from the assertion
>   (`effectiveAuthTime()` takes `min(auth_time, login_auth_time)` for `passkey` as for `handoff`);
>   every signed-in hub route checks revocation, deletion and disabling (`401`, `503` when
>   unknown), `handoff/exchange` too, and the binding check looks the user up also for a
>   multi-factor session; adding a passkey needs a verified e-mail address (`403
>   email_not_verified`, JS `isEmailNotVerified`); changing routes are rate limited per uid
>   (`passkey.rate_limit_account`) and `register/*` and `handoff/authorize` per address. PHPUnit
>   and the JS checks are listed in the pull request; PHPStan was not executed.
> - From PR #3 (merged into this branch on 9 December 2026): one notifier interface,
>   `Jw1980\Passkey\Contracts\PasskeyNotifier` (`Firebase\PasskeyNotifier` is gone; Laravel's
>   default `EventNotifier` dispatches events); Firebase-hub registration needs a `proof` (a
>   confirmation with an existing passkey, or a fresh ID token) **and**, for an account with a
>   second factor, a multi-factor session; the algorithm allow-list (`passkey.algorithms`);
>   `CredentialStore::countByAlgorithm()`; `aaguid` in the passkey summary; Signal API data.
> - Version numbers: tag `v0.2.0`; manifests were not bumped by this round.

## Executed on 9 December 2026, Windows (after merging `main` with PR #3)

Machine: Windows 11 x64, PHP 8.5.3 with OpenSSL 3.5.4, PHPUnit 12.5.48, PHPStan 2.4.0, Pint 1.32.3;
Node 24 with Vitest and TypeScript from `package-lock.json`, Playwright 1.65.2 with its Chromium;
Rust 1.97 (`x86_64-pc-windows-msvc`, targets `wasm32-unknown-unknown` and `aarch64-linux-android`,
NDK 28.2), wasm-bindgen 0.2.130. Branch `ccr-cc1858b7-aj40ee` (at `9e2e761`) after merging
`origin/main` at `7b2726d` (PR #3: algorithm allow-list, ES384 and ML-DSA, registration proof,
one notifier, SR-17).

**The merge.** Both sides' behaviour stays. `PasskeyServer` is main's (algorithm policy, proof
ceremonies, `beginConfirmation`/`finishConfirmation`, `$authorize` and `$beforeStore` hooks,
ceremony lifetime, AAGUID, Signal data) with this branch's purposes (L19), account names (L7),
default passkey name from the AAGUID (L20) and registration switch (L10). The stricter rule of the
maintainer holds: an account with a passkey needs both a multi-factor session (SR-15) **and** a
confirmation with one of its passkeys (any purpose) as proof; an account without one sends a fresh
ID token. One notifier, main's `Contracts\PasskeyNotifier`; this branch's tests and examples use it.
`GET passkeys` with a purpose returns the Signal data of that purpose's user handle, with every
passkey of the account accepted and only names the server itself would show. Clients: the JS
client, the drop-in (`register({ reauthenticate, purpose })`, new `signalAccount()`) and the Rust
client (`register_for` gathers a passkey proof itself and stops with `reauthentication_required`
before creating a passkey otherwise; `finish_registration_with_proof`, `reauthentication_proof`)
read `proof`, `unknownCredential` and `aaguid`. The Tauri plugin's `register` refuses a
`reauthenticate` callback it cannot honour. `isSecondFactorRequired()` added to the Firebase helper.

| Part | What ran | Result |
|---|---|---|
| `packages/php` | `vendor/bin/phpunit`: 382 tests, 2144 assertions; 3 skipped (2 emulator tests, the POSIX-mode cache test on Windows). The ML-DSA-65 round trip ran | passed |
| `packages/php` | `vendor/bin/pint --test`; PHPStan level 8 (`phpstan.neon`) | clean; no errors |
| `packages/php` | Deliberate defects: the user-handle check of a purpose's sign-in switched off; the proof chosen from the passkeys of the purpose only instead of every passkey of the account | 1 test failed each, as intended |
| `packages/js` | `npm run typecheck`; Vitest 219 tests in 9 files; `npm run build` + `check:dist` (24 files); `npm run build:dropin` + `check:dropin` (23 220 bytes); `build:example`, `build:tauri-example`; the Firebase example bundle with `esbuild` called directly | passed |
| `packages/client` | fmt; clippy `--all-targets --features reqwest,handoff-code -D warnings` and for `wasm32-unknown-unknown` (`web,handoff-code`); `cargo test --features reqwest,handoff-code`: 87 passed, 1 doctest ignored | passed |
| `packages/desktop` | fmt, clippy `--all-targets -D warnings`, `cargo test` (29), example `handoff` builds | passed |
| `packages/firebase` | fmt, clippy `--all-features --all-targets -D warnings`, `cargo test --all-features` (27; the 2 emulator tests return at once without `FIREBASE_AUTH_EMULATOR_HOST`); example `desktop_sign_in` builds | passed |
| `packages/tauri` | fmt, clippy `--all-targets -D warnings`, `cargo test` (71 passed, 2 doctests ignored); `cargo check --target aarch64-linux-android` with the NDK's clang | passed |
| `examples/wasm` | fmt, clippy for `wasm32-unknown-unknown`, `build.sh` | passed |
| `examples/tauri/src-tauri` | fmt, clippy `--all-targets -D warnings`, `cargo test` (7 IPC tests) | passed |
| End to end | `e2e/passkey.e2e.mjs`: 9 tests, including the handoff tests | passed |
| End to end | `e2e/wasm.e2e.mjs`: 9 tests | passed |
| End to end | `e2e/dropin.e2e.mjs`: first run 11 of 12. The failing test expected a passkey removed with `Passkey.remove()` to be refused by the server; with main's Signal API Chromium's authenticator now forgets it, so the prompt reports `cancelled`. The test was split into three (removal drops the passkey from the authenticator; a passkey removed behind the page's back is refused with the page's text and then hidden; without the Signal API the error carries `credentialId` and `unknownCredential`). After that 14 of 14. Deliberate defect (no signal after `remove()` and after an unknown credential, drop-in rebuilt): 2 tests failed; the committed script was rebuilt and `check:dropin` passed again | passed (after the test change) |

Not executed in this round: `tools/verify.sh` as one script (its steps were run one by one above);
the Firebase emulator (no `firebase` CLI on this machine), so the 2 PHP and 2 Rust emulator tests and
`e2e/firebase.e2e.mjs`; Gradle for `packages/android` and `packages/tauri/android` (Kotlin
unchanged); Laravel 12; MySQL and MariaDB; browsers other than Chromium; a real authenticator; a
real Tauri window; Android on a device or emulator; the earlier rounds' deliberate-defect sets. No
independent review of the merge ran.

## Executed on 9 December 2026, Windows (after merging `main` with PR #4)

Machine: Windows 11 x64, PHP 8.5.3, Node 24, Rust 1.97 (`x86_64-pc-windows-msvc`, targets
`wasm32-unknown-unknown` and `aarch64-linux-android`), wasm-bindgen 0.2.130 (installed for this
run), Playwright 1.65.2 with its Chromium, Android SDK with NDK 28.2, JDK 17, Gradle 9.5.0. Branch
`ccr-cc1858b7-aj40ee` after merging `origin/main` at `e146001` (PR #4, passkey binding).

**The merge.** Both sides had made the Firebase-mode handoff switchable; one `AuthHub` parameter
and main's route pattern stay. `FirebasePasskeys` keeps both: the SR-15 binding (admin client,
notifier, second-factor rule, notify before store, `revokeAfterRecovery`, `checkUserOnSignIn`) and
this branch's account names (L7), purposes (L19), re-confirmation (L18), registration switch (L10)
and `login_auth_time` (L24). The registration switch is checked first, then recency, then the
binding rule. The constructor keeps main's positional `notifier` and `checkUserOnSignIn`, then
`names` and `clock`. Tests of this branch that register a second passkey now use a multi-factor
session, and `FirebaseConfigurationTest` binds a fake Admin client and a `RecordingNotifier`.

Fixed in this round because they failed on Windows or after the merge:

- `examples/tauri`: `icons/icon.ico` added (generated from `icon.png`); `tauri-build` needs it
  for the Windows resource file, so the example did not build on Windows.
- `examples/tauri` IPC test: it still expected `unsupported` from the raw `create`/`get`, which
  L22 took out of `passkey:default`; it now expects them to be refused. Deliberate defect: with
  `passkey:raw-authenticator` added to the example's capability the test fails.
- `e2e/passkey.e2e.mjs` and `e2e/firebase.e2e.mjs` looked for the Rust example binaries without
  `.exe`, so on Windows the three handoff tests were skipped ("build the desktop example first").
- PHP tests: `migrate` runs with `--force`; the two production-environment tests of
  `FirebaseConfigurationTest` stopped at migrate's confirmation question on this machine.

| Part | What ran | Result |
|---|---|---|
| `packages/php` | PHPUnit 12.5.48 on Laravel 13.46 / Testbench 11.3.1, SQLite: 333 tests, 1793 assertions; 3 skipped (2 emulator tests, 1 POSIX-mode `FileKeyCache` test) | passed |
| `packages/php` | Pint 1.32.3 `--test`; PHPStan 2.4.0 level 8 (`vendor/bin/phpstan`, the project's `phpstan.neon`) | clean; no errors |
| `packages/js` | `tsc --noEmit`; Vitest 195 tests in 8 files; `check:dist` (24 files); `check:dropin` (`passkey.js`, 20 877 bytes); `build:example`, `build:tauri-example`; the Firebase example bundle with `esbuild` called directly (the npm script's `NODE_PATH=…` prefix is POSIX shell syntax and does not run under npm on Windows) | passed |
| `packages/desktop` | fmt, clippy `--all-targets -D warnings`, `cargo test` (29), example `handoff` builds | passed |
| `packages/firebase` | fmt; clippy all features, and without `verify`; `cargo test --all-features` (25; the 2 emulator tests return at once without `FIREBASE_AUTH_EMULATOR_HOST` and test nothing); example `desktop_sign_in` builds | passed |
| `packages/client` | fmt; clippy native (`reqwest,handoff-code`) and for `wasm32-unknown-unknown` (`web,handoff-code`); `cargo test --features reqwest,handoff-code` (81 passed, 1 doctest ignored) | passed |
| `examples/wasm` | fmt, clippy for `wasm32-unknown-unknown`, `build.sh` | passed |
| `packages/tauri` | fmt, clippy `--all-targets -D warnings`, `cargo test` (71 passed, 2 doctests ignored); `cargo check --target aarch64-linux-android` with the NDK's clang | passed |
| `packages/tauri/android` | Gradle 9.5.0 `testDebugUnitTest assembleRelease`: 9 Kotlin tests (4 `BrowserChoiceTest`, 5 `PasskeyErrorsTest`), release AAR | passed |
| `packages/android` | Gradle 9.5.0 `testDebugUnitTest assembleRelease`: 3 Kotlin tests, release AAR. Gradle 9.8.1 refuses AGP 8.13.2 (an internal API removed in Gradle 9.6) | passed with 9.5.0 |
| `examples/tauri/src-tauri` | fmt, clippy `--all-targets -D warnings`, `cargo test`: 7 IPC tests | passed after the two fixes above |
| End to end | `e2e/passkey.e2e.mjs`: 9 tests, including the 3 handoff tests with the Rust example | passed (after the `.exe` fix) |
| End to end | `e2e/dropin.e2e.mjs`: first run 10 of 12 (two tests timed out after 30 s waiting for the status text after *add passkey*, while a Rust build ran on the same machine); second run, unchanged tree, 12 of 12 | **flaky**: 1 of 2 runs passed |
| End to end | `e2e/wasm.e2e.mjs`: 9 tests | passed |

Not executed in this round: `tools/verify.sh` as one script (its steps were run one by one above);
the Firebase emulator, so the 2 PHP emulator tests, the 2 Rust emulator tests and
`e2e/firebase.e2e.mjs`; Laravel 12; MySQL and MariaDB; browsers other than Chromium; a real
authenticator; a real Tauri window; Android on a device or emulator; the deliberate-defect sets of
the earlier rounds (only the one defect named above). No independent review of the merge ran.

## Executed on 9 December 2026 (L7, L17 to L20, L22 to L26)

Same machine, Linux. Built: L7, L17 (autofill client method), L18 (re-confirmation), L19
(purposes), L20 (name from an application-supplied AAGUID table), L22, L23, L24, L25, L26.
Already built before: L1, L2, L5, L8 to L16, L21, L27. **L6** (FIREBASE-17 registration proof) was
not built in this round; it is built by the merged PR #3 (see the second-round and Windows sections
above and below: `register/options` answers `proof`, `PasskeyNotifier`, `403 second_factor_required`),
so the merged branch has it.

| Part | What ran | Result |
|---|---|---|
| `packages/php` | PHPUnit 316 tests, 1688 assertions, 2 skipped (emulator) | passed |
| `packages/php` | Pint, PHPStan level 8 (phar 2.1.33) | clean, no errors |
| `packages/js` | tsc, Vitest 195 tests in 8 files, `check:dist`, `check:dropin` | passed |
| `packages/js` | Playwright `passkey.e2e` 9/9, `dropin.e2e` 12/12 | passed, run before the `tauri.ts` change |
| `packages/client` | cargo test, clippy `-D warnings`, fmt | passed |
| `packages/tauri` | cargo test (71), clippy `-D warnings`, fmt | passed |

Not executed this round: `packages/desktop`, `packages/firebase`, `packages/android`, the whole
`tools/verify.sh`, Laravel 12, MySQL/MariaDB, the Firebase emulator and `e2e/firebase.e2e.mjs`,
wasm e2e, Windows, a real authenticator, the e2e after the `tauri.ts` change.

## Executed on 9 December 2026 (P3: drop-in browser script for Laravel)

Machine: Linux x86-64 (cloud container), PHP 8.3.6, Node 22.23, headless Chromium (Playwright).
Not released: the working tree after `v0.1.2`, with P3 of
[`functional-design-integration.md`](functional-design-integration.md) §6 (LR-1 to LR-7).

| Part | What ran | Result |
|---|---|---|
| `packages/php` | PHPUnit, all suites on **Laravel 13.46** with Testbench 11: 220 tests, 985 assertions, SQLite; 2 skipped (emulator tests, `FIREBASE_AUTH_EMULATOR_HOST` not set). 18 of them are new: the script route (headers, strong `ETag`, `304`, `HEAD`, no middleware, no cookie, no rate limit), switch-off, another prefix, token-API configuration, a published config without the new key, Firebase-hub mode, the `passkey-assets` publish tag | passed |
| `packages/php` on Laravel 12 | The same 220 tests in a copy of the tree with **Laravel 12.76** and Testbench 10.13 | passed |
| `packages/php` | PHPStan 2.4.0 level 8 (phar of the git tag, as before: the dist archive is refused by the proxy of the machine) over `src`, `config`, `routes`, `database`; Pint `--test` | no errors; clean |
| `packages/js` | TypeScript strict; Vitest: 30 tests in `test/dropin.test.ts` (141 in the package, including tests of other work in the same tree); `npm run build` | passed |
| `packages/js` | `npm run check:dropin`: the committed `packages/php/resources/dist/passkey.js` (16 829 bytes, esbuild 0.25.12, `@simplewebauthn/browser` 14.0.0) equals a fresh build | passed |
| End to end | `e2e/dropin.e2e.mjs`, 9 tests: a real Laravel application (Testbench skeleton, the package's provider, `packages/php/workbench`) on PHP's built-in server, Chromium with a CDP virtual authenticator, pages under `script-src 'self'` with only the script tag and a page script: add a passkey, sign in, rename, remove, the error codes, the route's headers and `304` over HTTP, the CSRF check, the published copy with `data-base-url`, and two injection cases (elements named `currentScript`/`cookie`, a `<base href>` to another site) | passed, on Laravel 13.46 and on Laravel 12.76 |
| End to end | `e2e/passkey.e2e.mjs` (unchanged), 9 tests | passed |
| Deliberate defects | Nine, each restored afterwards: tag read from `document.currentScript`; cookie read from `document.cookie`; same-origin rule for the script address removed; CSRF header sent to every origin; `304` removed; `nosniff` removed; route put behind `web` and the throttle; the switch ignored; the committed script edited | each made at least one test or check fail |

**Review (9 December).** No separate reviewer ran in this round (the session had no tool to start
one); the author's own sceptical pass found and fixed two points before the first hand-over: the
script followed `document.currentScript` and `document.cookie`, which markup without script can
replace (HIGH; now read through `Document.prototype`, and only a real script element counts), and a
script address that an injected `<base href>` moves to another site became the base URL of the
passkey requests (HIGH; a base URL is now only derived from an address on the page's own origin).
An independent review is still to do.

Not executed for P3: browsers other than Chromium, a real authenticator, the drop-in script in
Firebase-hub mode in a browser (the route in that mode is covered by PHPUnit only), MySQL and
MariaDB, Windows, and a build of the script on a second machine (the reproducibility of the bytes
was only checked by rebuilding on this one).

### 9 December 2026, later: library requirements from a consumer's security review

Same machine. Not released and not committed by the author: the working tree after the P3 work
above. Built: L1 (the JavaScript package installs from git without a build script), L7 (the name
in the passkey prompt in Firebase mode), L8 (the handoff switch counts in Firebase mode), L10
(registration can be switched off), L11 (Firebase mode does not derive the relying party from
`APP_URL`), L13 (a refused sign-in names the chosen passkey, client-side), and four points of an
independent review of the drop-in script: R1 (a second, injected script tag), R2 (the callback
path of `denyHandoffUrl`), R4 (redirects), R7 (plain `http` base URLs).

| Part | What ran | Result |
|---|---|---|
| `packages/php` | PHPUnit, all suites on **Laravel 13.46** with Testbench 11.3.1, SQLite: 248 tests, 1272 assertions; 2 skipped (emulator tests, `FIREBASE_AUTH_EMULATOR_HOST` not set). 28 are new: `FirebaseConfigurationTest` (15), `RegistrationSwitchTest` (4), 8 in `AuthHubTest`, 1 in `PasskeyServerTest` | passed |
| `packages/php` | Pint `--test` | clean |
| `packages/php` | PHPStan level 8 with the project's `phpstan.neon`, but **not with the usual phar**: PHPStan 2.1.55 from the development tools of a dependency in an older copy of the tree, which also loads rule sets this project does not use (`ergebnis`, type coverage, strict rules). Every message came from those extra rule sets; none from PHPStan's own level 8 rules | no level 8 errors; to repeat with the project's own phar |
| `packages/js` | TypeScript 5.9.3 strict; Vitest 3.2.7: 162 tests in 6 files (21 more than before, in `client.test.ts`, `dropin.test.ts`, `handoff.test.ts`); one of them drives the real `fetch` of Node against a local server that redirects | passed |
| `packages/js` | `npm run build` and the new `npm run check:dist`: the committed-to-be `packages/js/dist` (22 files) equals a fresh build, the manifest has no install-time script, no runtime dependency has one, git does not ignore `dist` | passed |
| `packages/js` | `npm run check:dropin`: `packages/php/resources/dist/passkey.js` (18 511 bytes, esbuild 0.25.12) equals a fresh build; `build:example`, `build:firebase-example` | passed |
| Installing | In a scratch git repository holding `packages/js` with `dist` committed: `pnpm add --ignore-scripts "git+file://…#path:/packages/js"` (pnpm 10.28.0) and `npm install --ignore-scripts` of the `npm pack` tarball (23 files); the package and its subpaths (`/handoff`, `/browser`) then import in Node 22 | passed |
| End to end | `e2e/dropin.e2e.mjs`, 12 tests (3 new: the published copy without `data-base-url` on its own page, a second injected script tag after the real one, and one before it; the refused sign-in now also checks `credentialId`) | passed |
| End to end | `e2e/passkey.e2e.mjs`, 9 tests, with the rebuilt example bundle | passed |
| Deliberate defects | 31, each restored afterwards. PHP (14): the registration switch ignored in the core, checked after the recency check, on for any value but `false`; the handoff switch ignored in the hub and in the provider; the relying-party ID and the origins taken from `APP_URL`; a request name taken without the setting; `@` let through in a client name and in resolver or token text; a fallback to the e-mail address; the length bound raised; the character bound dropped; the e-mail switch ignored by the provider. JavaScript (9 in Vitest, 3 in the browser): the credential ID not attached or passed on unchecked; redirects followed; the callback path unchecked; a foreign `data-base-url` accepted; the global replaceable; `http` on any host; the account name not sent. L1 (5): a `prepare` and a `postinstall` script, an edited `dist`, the `.gitignore` exception removed, a source change without a rebuild | 30 made a test or check fail. One did not: with the path pattern of `denyHandoffUrl` intact, removing the second check (the host of the built address) changes no behaviour; it is a second line behind the pattern |

**What the defects found in the new work itself.** The first version of `check:dist` did not notice
the removed `.gitignore` exception (`git check-ignore -q` only accepts one path and failed
silently); fixed, and the defect is now caught.

**Behaviour that changed for existing deployments.**

- *Firebase hub, handoff:* `handoff/authorize` and `handoff/exchange` now answer `404` unless
  `passkey.handoff.enabled` is `true`. Before, a hub always served them. A hub that uses the
  desktop handoff must set `PASSKEY_HANDOFF=true`.
- *Firebase hub, relying party:* without `PASSKEY_RP_ID` and `PASSKEY_ORIGINS` (or an Android app)
  every hub route answers `500 configuration`. Before, both came from `APP_URL`. Session mode is
  unchanged.
- *Drop-in script:* a `data-base-url` on another origin is refused (use `Passkey.configure` from
  page script); `window.Passkey` is installed once and loading the script twice no longer replaces
  it; a base URL with plain `http` is only accepted on a loopback host or the page's own origin;
  `denyHandoffUrl` throws for a callback path outside `[A-Za-z0-9/_-]` and for a request with an
  invalid port or state.
- *JavaScript client:* requests are sent with `redirect: 'error'`; a passkey route behind a
  redirect now fails with `network`.
- Everything else keeps its default: registration allowed, the e-mail address as the name in the
  prompt, no name taken from the request.

Not executed in this round: Laravel 12; MySQL and MariaDB; the Firebase emulator (the 2 PHP
emulator tests and `e2e/firebase.e2e.mjs`, so the new hub settings ran against the test's own keys
only); the drop-in script in Firebase-hub mode in a browser; browsers other than Chromium; a real
authenticator (so what an authenticator shows for an application-supplied name, and how it
truncates 64 characters, was never seen); `PublicKeyCredential.signalUnknownCredential` with the
credential ID of a refused sign-in; `pnpm add` from GitHub itself and with a pinned commit next to
`#path:` (only a local git repository ran); npm installing from git (npm has no subdirectory form;
not possible, see `integration.md`); Windows (the `dist` check relies on `newLine: lf` and
`.gitattributes`, not run there); the Rust, Tauri and Android checks (other work in the same tree);
`tools/verify.sh` as a whole. The Rust client and the Tauri plugin do not yet send the account
name (L7) or report the credential ID of a refused sign-in (L13). `packages/js/dist` was built from
the tree as it stood, including `tauri.ts` and `bridge.ts` that other work was still changing: it
must be rebuilt (`npm run build`) when that work is done, or `check:dist` fails. No independent
review of this round has run yet.

## Executed on 9 December 2026 (P4: Rust client, and the desktop crate)

Same machine (Linux x86-64, cloud container; Rust stable with the targets
`wasm32-unknown-unknown` and `aarch64-linux-android`, wasm-bindgen, headless Chromium). Not
released and not committed by the author: the working tree after commit `bbf63a8`. P4 of
[`functional-design-integration.md`](functional-design-integration.md) §7, with the points of a
review (R3, R5, R8, R9, R10) and the library requirements L7, L9, L12, L13, L14 and L15 on the
Rust side.

Built in this round: the CSRF header of the browser client only to the page's own origin, with
the cookie read through `Document.prototype` (R3); header values of visible ASCII, space and tab
(R5); ASCII host only (R8); `HandoffRequest::from_query` and `denied_url` (R9); the 1 MiB limit in
`FetchTransport` (R10); `PasskeyClient::for_browser`; the confirmation code (L9: Rust native, Rust
for WebAssembly, JavaScript, the same five vectors in each); a wrong or missing `state` ignored at
most 32 times (L12); `SecretAnswer`, `SecretString`, a grant that wipes itself, and
`IdTokenSession` in `firebase-login` (L14); the account name on `register/options` (L7); the
credential ID of a refused sign-in (L13); the texts of the answer page (L15); a redirect is
`network` for every transport.

| Part | What ran | Result |
|---|---|---|
| `packages/client` | `cargo fmt --check`; clippy `-D warnings` native (`reqwest,handoff-code`) and for `wasm32-unknown-unknown` (`web,handoff-code`); `cargo test --features reqwest,handoff-code`: 76 tests (4 unit, 5 base URL, 39 client, 8 errors, 9 handoff, 11 with the real `reqwest` transport against a local server), 1 doctest ignored | passed |
| `packages/desktop` | fmt, clippy `-D warnings`, `cargo test`: 22 tests; the example `handoff` builds | passed |
| `packages/firebase` | fmt; clippy `-D warnings` with all features, without default features, and with `desktop` only; `cargo test --all-features`: 25 tests (2 unit, 9 client, 3 desktop, 2 emulator, 9 verify). The 2 emulator tests return at once without `FIREBASE_AUTH_EMULATOR_HOST`: **they did not test anything here** | passed |
| `examples/wasm` | fmt, clippy for `wasm32-unknown-unknown`, `build.sh` | passed |
| End to end (WASM) | `e2e/wasm.e2e.mjs`, 9 tests (2 new: the Laravel CSRF header with `document.cookie` shadowed by an element, to the page's own origin and not to another; an endless answer, an announced answer of 1 MiB + 1, exactly 1 MiB and 1 MiB + 1 against the real `fetch` response streams of Chromium) | passed |
| End to end (handoff) | `e2e/passkey.e2e.mjs`, 9 tests; the desktop example (Rust) prints its confirmation code and the test compares it with the code the page computed with WebCrypto | passed |
| Deliberate defects | 40 in this round, each restored afterwards. Client, unit (16): CSRF origin rule; header value rule; host rule; handoff path, token and port rules; `Debug` of a secret; the address check of an answer; the redirect policy of the builder; dot segments in a credential ID; bit order of the code; account name not sent; credential ID not attached, attached unchecked, attached on success; a redirect read as an answer. Client, in the browser (6): origin rule; cookie read from `document.cookie`; limit raised; announced size ignored; download not cancelled; limit off by one. Desktop (14): among them the state check, the bound of 32, cancel and deadline during a slow request, the callback path rule, escaping of each configured text, the grant not wiped. Firebase (4): refresh token not wiped; ID token in `Debug`; a wrong confirmation code; the ID-token-only finish | each made at least one test fail |
| Earlier defects | The first builder of P4 recorded 13 unit and 4 end-to-end defects (commit `5d5eb78`); not repeated in this round | not re-executed |

A fifth Firebase defect was first written wrongly (it printed the wiped wrapper, whose own `Debug`
is already redacted, so nothing failed); it was replaced by one that prints the token itself.

One end-to-end defect showed a fault in the test file: a failing handoff test left the desktop
example running and the run never ended. The example processes are now stopped in the `after` hook.

**Behaviour that changed for Rust callers.**

- `PasskeyError` has a new public field `credential_id`, and `HandoffConfig` four (`page_title`,
  `denied_text`, `invalid_text`, `success_note`): a struct literal without `..Default::default()`
  (or without the new field, for the error) no longer compiles.
- `web::laravel_csrf_headers` takes the client's base URL.
- Any `3xx` answer is `network` (before: `server` or `invalid_response`, depending on the body).
- A callback with a wrong `state` no longer ends the handoff at once (L12).
- `HandoffGrant` implements `Drop`: its fields can be borrowed, not moved out.
- `firebase-login`: the example `desktop_sign_in` needs the features `desktop` and `verify`; the
  test files for the verifier are compiled only with `verify`.

Not executed for P4: browsers other than Chromium (the response-stream path and the
`Document.prototype` getter ran in Chromium only; the fallback without response streams never
ran); Windows and macOS; the Firebase emulator; `packages/firebase` for Android.

## Executed on 9 December 2026 (P5: Tauri plugin)

Same machine and tree. P5 of [`functional-design-integration.md`](functional-design-integration.md)
§8, with the points of a review of commit `8a67898` (F1 to F5, F7 to F10, F12 to F17; **F6 was not
changed**, on instruction) and L2, L5, L7, L9, L13, L14 and L15.

Built in this round: `begin_browser_sign_in` and `finish_browser_sign_in` (the confirmation code
reaches the application before the wait); a sign-in of a page ends when its window is destroyed
or its webview loads another page (F1); an accepted cancel wins over an answer that arrives at the
same moment (F2); any redirect and any answer from another address is refused (F3); cancel and
deadline are honoured during a slow request to the listener (F4); the code exchange is bounded to
60 seconds (F5); Android aims the view intent at the default browser (F7); a failing `headers()`
in the JavaScript side is a `PasskeyError` (F8); the browser is opened off the async runtime
(F12); `support().browser` is false where nothing can open a browser (F13); `build_lenient()`
(L5); `…_secret` methods (L14); `register` with `user` (L7); `credentialId` over the bridge (L13);
the answer-page texts in the configuration (L15); `packages/tauri/README.md`.

| Part | What ran | Result |
|---|---|---|
| `packages/tauri` | fmt; clippy `--all-targets -D warnings`; `cargo test`: 66 tests (configuration, headers, the pending sign-in with its owner, cancel races, the lenient mode, the whole browser sign-in against a local server with the opener replaced), 2 doctests ignored | passed |
| `packages/tauri` for Android | `cargo check --target aarch64-linux-android` with the NDK's clang | passed |
| `packages/tauri/android` | Gradle `testDebugUnitTest assembleRelease`: 9 Kotlin unit tests (error mapping, choice of the browser package) | passed |
| `examples/tauri/src-tauri` | fmt, clippy, `cargo test`: 6 tests through Tauri's real IPC and permission checks with a mock window (a command without permission is refused; the Rust API needs none; the page gets the code before it waits; a sign-in ends when its window or page goes) | passed |
| `packages/js` | TypeScript strict; Vitest: 173 tests in 7 files; `npm run build`, `check:dist` (24 files), `build:dropin`, `check:dropin` (`passkey.js`, 19 124 bytes); the three example bundles, among them the new `build:tauri-example` | passed |
| `packages/android` | Gradle unit tests and release build (unchanged code) | passed |
| Deliberate defects | 29 in this round, each restored afterwards. Plugin, Rust (17), among them: owner not checked on cancel; cancel lost against a simultaneous answer; answer from another address accepted; exchange without limit; lenient mode answering as if configured; `support` true without an opener; the opener run on the runtime; the callback path rule; the configured page texts not passed on. Kotlin (1): the app's own package chosen as browser. Example, IPC (2). JavaScript (8, Vitest), among them: code format unchecked, no cancel after a failed finish, `headers()` failure passed on raw, `user` not sent, `credentialId` not copied, the code vectors. End to end (1): another prefix in the JavaScript derivation of the code | each made at least one test fail |
| Earlier defects | The first builder of P5 recorded 15 (commit `8a67898`); not repeated in this round | not re-executed |

`tools/verify.sh` as a whole (with `NODE_PATH`, `ANDROID_HOME`, `CC_aarch64_linux_android` and
`CARGO_INCREMENTAL=0` set), on the final tree: **38 passed, 2 did not run, 0 failed.** Not run:
PHPStan (not installed) and the Firebase end-to-end test (no emulator). The run before it failed
in one step, `tauri example: tests`, with "No space left on device" while linking (the disk of the
machine was full); after removing the incremental build caches of this tree the whole script was
run again with the result above. The script gained three things in this round: the bundle of the
Tauri example, the feature `handoff-code` in the client's steps (so the code vectors run), and a
build of `firebase-login` without the feature `verify`.

**Never executed for P5.**

- A real Tauri window on any system; a real launch of the system browser; the plugin inside an
  installed application.
- **That a window's `Destroyed` event and a page load reach the plugin's cancel.** Tauri's mock
  runtime delivers neither, so the tests call `cancel_browser_sign_in_of_window` and
  `cancel_browser_sign_in_of_webview` themselves. The wiring (`on_event`, `on_page_load`) compiles
  and is two lines, but it never ran.
- Credential Manager on a device or emulator; the choice of the default browser on a device
  (`BrowserChoice.pick` is unit-tested, `resolveActivity` and the `<queries>` entry are not).
- iOS (no build here; `support().browser` there follows a table test only).
- Windows and macOS.
- **U1 UNKNOWN** — whether Android keeps serving the loopback while backgrounded and whether
  Chrome on Android allows https → http://127.0.0.1 navigation.

**Review.** The points F1 to F17 came from an independent review of commit `8a67898`; the fixes of
this round were not reviewed again.

**Open points of P4 and P5.**

| Point | Severity | Status |
|---|---|---|
| F6 of the plugin review was left as it is, on instruction; a decision is pending | UNKNOWN | REPORTED |
| The wiring of the window and page-load events to the cancel never ran (see above) | MEDIUM | REPORTED |
| The texts of the answer page are escaped but not otherwise checked (length, control characters), like `successText` before | LOW | REPORTED |
| The code exchange cannot be cancelled; after a closed window it runs to its end (at most 60 s) and its answer is dropped | LOW | REPORTED |
| `http_client` (an already built client) cannot be refused when it follows redirects; only the answer is refused | LOW | REPORTED |
| Android: with no default browser the view intent has no target, and an app that claims the handoff page's address may take it | LOW | REPORTED |
| Wiping of secrets covers the types' own buffers only, not copies in the HTTP stack, the JSON parser or the webview | INFORMATIONAL | REPORTED |
| The open point below about L7 and L13 in the Rust client and the Tauri plugin is resolved by this round | LOW | RESOLVED |

## Executed on 9 December 2026 (G58: language of the answer page)

Same machine, branch `ccr-cc1858b7-aj40ee`. A consumer's design review (WCAG 3.1.1) found that the
page the loopback listener answers with named no language and had no landmark.

Built: `HandoffConfig::page_lang` (default `en`, the language of the default texts) and
`passkey_desktop::is_page_lang`; the page is `<html lang="…">` and holds the texts in a `main`
element. `Handoff::start` refuses a tag that is not shaped like a BCP 47 tag (subtags of 1 to 8
ASCII letters or digits joined by `-`, the first of 2 to 8 letters, at most 35 characters) with
`HandoffError::Setup`; the tag is HTML-escaped as well. The Tauri plugin reads `pageLang` from the
file and `Builder::page_lang` and refuses an invalid tag at setup (`ConfigError`). No visible
heading was added: the only candidate is `page_title`, whose text applications set for the tab,
and making it visible would change every existing page.

**Behaviour that changed for Rust callers.** `HandoffConfig` has a new public field `page_lang`: a
struct literal without `..Default::default()` no longer compiles. The page body changed from
`<body><p>…</p></body>` to `<body><main><p>…</p></main></body>`.

| Part | What ran | Result |
|---|---|---|
| `packages/desktop` | `CARGO_INCREMENTAL=0 cargo test`: 29 tests (4 new: the page names its language and has one `main`; default `en`; 13 invalid tags refused at start, among them `"><script>x()</script>` and `nl" onload="x()`; 7 valid tags accepted); `cargo fmt --check`; `cargo clippy --all-targets -- -D warnings` | passed |
| `packages/tauri` | `cargo test` started; stopped while compiling the dependencies: the disk was full (`No space left on device`). New tests: `pageLang` from the file, `page_lang` from the builder, five invalid tags refused | not executed |

## Executed on 9 December 2026 (R20 to R24: points of the review of `bbf63a8` and `67b38fe`)

Same machine. Not committed by the author: the working tree on top of `67b38fe`. The review found
no CRITICAL or HIGH point; these are its LOW and INFORMATIONAL points.

**Upgrade note: `PASSKEY_HANDOFF` is off by default, also on a Firebase hub (breaking).** Before
this version a Firebase hub always served `handoff/authorize` and `handoff/exchange`. Now they
answer `404` unless `passkey.handoff.enabled` is on. A hub whose desktop or mobile applications
sign in through the browser handoff **must set `PASSKEY_HANDOFF=true` before upgrading**, or those
sign-ins stop working. Session mode already had this default. The same note is in
`integration.md`.

Built:

- **R20, loopback listener (`packages/desktop`).** Only a request on the callback path with a
  wrong or missing state counts toward the limit of 32; any other request gets `404` and the
  listener keeps waiting. Each connection is read on its own thread, so a connection that sends
  nothing no longer delays the real callback. At most 8 connections are read at a time (one more
  is closed unread), at most 1024 are accepted in total, and the time to send the request head is
  2 seconds (was 5). The error of a stopped handoff says to start the sign-in again, in the crate
  and in the plugin. `security.md` states that a local or web attacker can abort a handoff but
  not take it over.
- **R21, Tauri plugin.** The command `cancel_browser_sign_in` cancels only a sign-in that the
  calling webview started. `Passkey::cancel_browser_sign_in()` in Rust still cancels any.
- **R22, switches (`packages/php`).** `passkey.registration.enabled`, `passkey.handoff.enabled`,
  `passkey.firebase.enabled`, `passkey.firebase.account_name.email` and
  `passkey.firebase.account_name.from_request` are read by one rule: `true`/`false`, `1`/`0`,
  `on`/`off`, `yes`/`no` in any case, and an empty value as `false`. Any other value stops the
  application at start-up with a configuration error that names the key.
- **R23.** The upgrade note above, and in `integration.md`.
- **R24.** Tests that what is stored for a passkey does not depend on the name or display name
  of the `PasskeyUser` at the finish of a registration.

| Part | What ran | Result |
|---|---|---|
| `packages/desktop` | `cargo fmt --check`, `cargo clippy -D warnings`, `cargo test`: 25 tests (3 new), repeated 6 times; the example builds | passed |
| `packages/tauri` | `cargo fmt --check`, `cargo clippy -D warnings`, `cargo test`: 66 tests; `cargo check --target aarch64-linux-android` | passed |
| `examples/tauri/src-tauri` | fmt, clippy, `cargo test`: 7 IPC tests (1 new) | passed |
| `packages/firebase` | fmt, clippy, `cargo test`: 25 tests (it uses the desktop crate) | passed |
| `packages/php` | PHPUnit on Laravel 13, SQLite: 289 tests, 1551 assertions, 2 skipped (emulator); Pint `--test` | passed |
| `packages/js` | TypeScript strict, Vitest 173 tests, `check:dist` (24 files), `check:dropin` (19 124 bytes) | passed |
| End to end | `e2e/passkey.e2e.mjs` 9 tests, `e2e/dropin.e2e.mjs` 12 tests | passed |
| Deliberate defects | 10, each restored: other requests counted toward the limit; the cap on open connections removed; the total cap removed; the head read on the main thread; the plugin's message without the advice; the command cancelling any sign-in; an unreadable switch value read as `false`; the read value not written back to the configuration; one switch left out of the rule; the given name falling back to the user's name when stored | all 10 made a test fail |

**Behaviour that changed for existing deployments.**

- *Switches:* text is now read by its meaning. `PASSKEY_HANDOFF=off` or `=no` is off (a `(bool)`
  cast read it as on). A value such as `PASSKEY_REGISTRATION=enabled` stops the application at
  start-up instead of counting as on.
- *Tauri:* a page can no longer cancel a sign-in that Rust code or another webview started.
- *Desktop listener:* the request head must arrive within 2 seconds; a ninth simultaneous
  connection is closed unread.

Not executed in this round: `tools/verify.sh` as a whole (disk space); PHPStan (no phar on this
machine); the WASM build and its end-to-end test; Gradle and the Android unit tests; the Firebase
emulator; Laravel 12, MySQL, MariaDB; Windows and macOS; a real window (the `Destroyed` and
page-load wiring still never ran). The fixes of this round were not reviewed again.

| Point | Severity | Status |
|---|---|---|
| A local program, or a web page that guesses the port, can still stop a handoff: 33 callback requests with a wrong state, 1025 connections, or 8 connections kept silent and renewed every 2 seconds for the 60 seconds of the handoff. It cannot obtain or replace the code. Documented in `security.md` | LOW | REPORTED |
| The switches are normalised when the package boots. A value that another provider writes into the configuration later is not normalised; the strict comparison then reads text as off | LOW | REPORTED |
| An empty environment value counts as `false`, not as "not set", for every switch (also `PASSKEY_REGISTRATION=`) | INFORMATIONAL | REPORTED |

## Executed on 9 December 2026 (PR #4 on `main`: passkey binding)

Passkey binding per NIST SP 800-63B-4 (SR-15, SR-16) and a switchable handoff in Firebase mode:
- registration needs an admin client and a `PasskeyNotifier` (`Jw1980\Passkey\Contracts`; in
  Laravel one bound in the container, otherwise `passkey.firebase.notifier`, default
  `EventNotifier`); without them it refuses;
- an existing second factor (passkey or Firebase MFA) must have been used to add a passkey;
- the holder is notified before the passkey is stored; `revokeAfterRecovery()` for recovery flows;
- Laravel: `AdminClient` is always resolved in Firebase mode; `check_user_exists` now only governs
  the sign-in lookup; the Firebase-mode handoff routes exist only with `passkey.handoff.enabled`
  (default off, so integrators that used the handoff in Firebase mode must switch it on).

Run on 9 December 2026 for commit `f2f8ce1` (PR #4, before it was merged with the algorithm,
ES384 and registration-proof work below), Linux, PHP 8.3.6: PHPUnit 12.5.48, 218 tests,
965 assertions, OK, 2 skipped (emulator); Pint clean. PHPStan, the JavaScript and Rust checks: not
executed. For the merged state see *Executed on 9 December 2026, merge of `main` into PR #3*.

## Executed on 9 December 2026, merge of `main` into PR #3 (not tagged)

`main` (passkey binding, SR-15/SR-16, switchable handoff) merged into the algorithm, ES384 and
registration-proof branch. Both notifier interfaces became one, `Jw1980\Passkey\Contracts\PasskeyNotifier`
(`passkeyAdded` with the proof, `passkeyRemoved`, `passkeysRevoked`); `Firebase\PasskeyNotifier` is gone.
A new passkey is announced before it is stored (main's rule); the registration proof (FR-4a) and the
second-factor rule (SR-15) both apply; the algorithm rule is now SR-17.

Machine: Windows 11 x64, PHP 8.5.3 with OpenSSL 3.5.4, webauthn-lib 5.3.18, cose-lib 4.9.0,
PHPUnit 12.5.48, PHPStan 2.4.0, Pint 1.32.3; Node 24.14.0 with vitest 3.2.7 and TypeScript 5.9.3 from
`package-lock.json`; cargo and rustc 1.97.1.

| Part | What ran | Result |
|---|---|---|
| `packages/php` | `vendor/bin/phpunit`: 266 tests, 1282 assertions; 3 skipped (2 emulator, the POSIX cache-mode test on Windows). The ML-DSA-65 round trip **ran and passed** on this PHP and OpenSSL | passed |
| `packages/php` | PHPStan level 8 over `src`, `config`, `routes`, `database`; `vendor/bin/pint --test` | no errors; clean |
| `packages/php` | Deliberate defect: the before-store notification hook not passed | 13 tests failed |
| `packages/js` | `npm run typecheck`, `npm run build`, `npx vitest run`: 89 tests in 5 files | passed |
| `packages/firebase` | `cargo fmt --check`, `cargo clippy --all-features --all-targets -- -D warnings`, `cargo test --all-features` (23 tests; the 2 emulator tests return early without `FIREBASE_AUTH_EMULATOR_HOST`) | passed |

Not executed: the emulator tests against a running emulator; MariaDB and MySQL; `packages/desktop`
and Android; both end-to-end suites.

## Executed on 9 December 2026, second round (ES384, registration proof, Signal API; not tagged)

Machine and packages as in the entry below (PHP 8.3.6, OpenSSL 3.0.13, webauthn-lib 5.3.18,
cose-lib 4.9.0, PHPUnit 12.5.48, Node with vitest 3.2.7, Rust with `--offline`).

| Part | What ran | Result |
|---|---|---|
| `packages/php` | `vendor/bin/phpunit`: 246 tests, 1159 assertions (Unit 139, Firebase 75, Laravel 32); 3 skipped (2 emulator, ML-DSA-65 round trip) | passed |
| `packages/php` | `vendor/bin/pint --test` | clean |
| `packages/php` | PHPStan | **not executed**: no PHPStan binary on this machine (Composer could not reach GitHub) |
| `packages/php` | Deliberate defect: the "sign-in after the registration started" check removed | 1 test failed |
| `packages/js` | `npm run typecheck`, `npm run build`, `npx vitest run`: 89 tests in 5 files | passed |
| `packages/firebase` | `cargo test --offline --all-features` (23 tests), `cargo clippy --all-features --all-targets -- -D warnings`, `cargo fmt --check` | passed. Plain `cargo test` without features fails to build the `desktop_sign_in` example (also before this change) |

New behaviour covered: ES384 registration and sign-in with a software P-384 authenticator, a
tampered P-384 signature refused, an ES256-only authenticator registering against the recommended
list; a changed backup-eligible flag refused both ways; the ceremony lifetime capped at 600 s; the
AAGUID in the summary; the registration proof at the hub (missing, foreign, forged, too old,
wrong kind, another registration's confirmation, without user verification; the notifier told
how; a failed notification undoes the passkey); confirmation ceremonies bound to account and
purpose; `unknownCredential` only for a credential the server does not hold; the Signal data after
sign-in and in the list; the JS signals feature-detected and never failing a ceremony.

Not executed: PHPStan; the ML-DSA round trip; MariaDB and MySQL; `packages/desktop` and Android (not
changed); both end-to-end suites (the Firebase example now re-authenticates with the password before
adding a first passkey, which the e2e suite has not run against); a real browser's Signal API; which
platform authenticators create ES384 keys.

## Executed on 9 December 2026 (algorithm allow-list and hybrid TLS, not tagged)

Machine: Linux x86-64 (cloud container), PHP 8.3.6 with OpenSSL 3.0.13, Rust 1.97. Resolved PHP
packages (no `composer.lock` is kept): `web-auth/webauthn-lib` **5.3.18**, `web-auth/cose-lib`
**4.9.0**, `spomky-labs/cbor-php` 3.5.0, Laravel 13.46.0, Testbench 11.3.1, PHPUnit 12.5.48.
Composer could not download dist archives through the machine's proxy, so packages were installed
from source and PHPStan 2.4.0 ran as the phar of its git tag (as on 21 November). Rust: rustls
0.23.46 with aws-lc-rs, reqwest 0.13.5.

| Part | What ran | Result |
|---|---|---|
| `packages/php` | PHPUnit before the change: 202 tests, 867 assertions; 2 skipped (emulator) | passed: the suite runs unchanged on webauthn-lib 5.3.18 and cose-lib 4.9.0 |
| `packages/php` | PHPUnit after the change: 230 tests, 950 assertions (Unit 128, Firebase 70, Laravel 32); 3 skipped: 2 emulator tests and the ML-DSA-65 round trip (this PHP and OpenSSL cannot verify ML-DSA) | passed |
| `packages/php` | PHPStan level 8 (2.4.0) over `src`, `config`, `routes`, `database`; Pint 1.32.3 `--test` | no errors; clean |
| `packages/php` | Deliberate defects: the verifier built from the default list instead of the configured one; the options built from the default list; the algorithm not written to the store | each made tests fail (1, 2 and 7 failures) |
| `packages/firebase` | `cargo test --all-features`: 23 tests (21 before, plus 2 TLS tests); clippy `--all-features --all-targets -D warnings`; rustfmt | passed, on Linux. The 2 emulator tests return early without `FIREBASE_AUTH_EMULATOR_HOST` |
| `packages/firebase` | The TLS tests with `prefer-post-quantum` removed from `Cargo.toml` | both failed: first group X25519 instead of X25519MLKEM768, and the hybrid-only server needed a HelloRetryRequest |

New behaviour covered: an ordered, configurable algorithm list (`AlgorithmPolicy`,
`passkey.algorithms`) that refuses unknown identifiers and ML-DSA on a runtime that cannot verify
it; refusal of a correctly signed passkey with an unlisted algorithm (ES256 and RS256 both ways);
refusal of a sign-in whose algorithm was removed from the list; the first RS256 software
authenticator (registration and sign-in); the algorithm stored per passkey and counted per
algorithm; `Schema::upgrade()` and the new Laravel migration on a table of v0.1.2 (existing rows keep
`NULL`); the Rust clients' first key share is X25519MLKEM768 (loopback rustls server that offers
only that group).

Not executed on 9 December: the ML-DSA round trip (needs PHP 8.4+ and OpenSSL 3.5+), MariaDB and
MySQL, `packages/js` (not changed), `packages/desktop` (not changed), Android, both end-to-end
suites, a TLS handshake with Google's endpoints.

## Executed on 27 November 2026 (before v0.1.1)

Machine: Windows x64, PHP 8.5.3, Node 24.14.0.

| Part | What ran | Result |
|---|---|---|
| `packages/php` | PHPUnit, all suites: 202 tests, 863 assertions, SQLite; 3 skipped: 2 emulator tests (`FIREBASE_AUTH_EMULATOR_HOST` not set) and 1 `FileKeyCache` permission test (see below) | passed |
| `packages/php` | PHPStan level 8 (2.3.7) over `src`, `config`, `routes`, `database` | no errors |
| `packages/php` | Pint (1.32.3) `--test` | **clean**: `.gitattributes` forces LF on checkout, so the line-ending difference is gone |

The JavaScript, Rust and end-to-end checks were not repeated in this round; their 26 November results
below still describe the tree before `v0.1.1`, except for `FileKeyCache` and `.gitattributes`.
`v0.1.2` changes only the class comment and SR-13 wording; no behaviour and no test result changed.

## Executed on 26 November 2026 (before v0.1.0)

Machine: Windows x64, PHP 8.5.3, Node 24.14.0, Rust 1.97.1. Same tree as the tag.

| Part | What ran | Result |
|---|---|---|
| `packages/php` | PHPUnit, all suites: 202 tests, 855 assertions, SQLite; 5 skipped: 2 emulator tests (`FIREBASE_AUTH_EMULATOR_HOST` not set) and 3 `FileKeyCache` tests (see below) | passed |
| `packages/php` | PHPStan level 8 (2.3.7) over `src`, `config`, `routes`, `database` | no errors |
| `packages/php` | Pint (1.32.3) `--test` | **not clean on Windows**: the checkout uses CRLF (`core.autocrlf=true`), so Pint reports `line_ending` for almost every file, plus a few brace rules on anonymous classes; the committed blobs are LF. Not reformatted, so the tag's diff stays about the version |
| `packages/js` | TypeScript 5.9 strict, Vitest, 74 tests, build | passed |
| `packages/desktop` | `cargo fmt --check`, clippy with `-D warnings`, `cargo test` (13 tests) | passed, on Windows |
| `packages/firebase` | `cargo fmt --check`, clippy with `--all-features -D warnings`, `cargo test --all-features` (21 tests) | passed, on Windows |
| Android and both end-to-end suites | Not repeated on Windows (no Android SDK; Playwright and the Firebase emulator not installed in this checkout) | not run |

**Windows and `FileKeyCache`.** `fileperms()` on Windows reports `0666` for every file, so the
group/other check would reject every cache file. Since `v0.1.1` the cache accepts a regular file on
Windows and leaves the access control to the directory's ACLs (the class comment says the caller must
choose a directory only the application's user can write). The two sharing/refetch tests now run on
Windows. The test that proves a file writable by group or others is ignored still skips on Windows:
there are no POSIX mode bits to chmod, and the ACL variant is not covered. That is one skip, not
three; the test does not pretend the POSIX check ran.

## Executed on 21 November 2026 (Firebase)

Machine: Linux x86-64 (cloud container), PHP 8.3.6, Node 22.23, Rust 1.97, headless Chromium,
Firebase Auth emulator from `firebase-tools` 15.37.0 (project `demo-boekhouder`).

| Part | What ran | Result |
|---|---|---|
| `packages/php` | PHPUnit, all suites: 196 tests (core, Firebase, Laravel 13.43 with Testbench 11), SQLite; with `FIREBASE_AUTH_EMULATOR_HOST` all 196 ran, without it the 2 emulator tests skip | passed |
| `packages/php` | `EmulatorTest` with `FIREBASE_AUTH_EMULATOR_HOST`: our RS256 custom token accepted by the emulator, ID token for the same uid, claims kept after a refresh; admin lookup, disable, revoke and delete | passed |
| `packages/php` | PHPStan 2.1.33 level 8 (phar, see below), Pint | no errors |
| `packages/js` | TypeScript strict, Vitest: 74 tests (10 new for the Firebase adapter) | passed |
| `packages/firebase` | `cargo test --all-features`: 19 tests (REST client, session manager, verifier with RS256 and a JWKS server, hub client, desktop sign-in with a fake hub) including 2 against the emulator; clippy `-D warnings`; rustfmt | passed, on Linux |
| `packages/desktop` | `cargo test` (13 tests) | passed |
| End to end | `e2e/firebase.e2e.mjs`: Chromium with a virtual authenticator, Firebase JS SDK 12 against the emulator, the PHP hub of `examples/firebase-hub`, the Rust `desktop_sign_in` example; 4 tests | passed |
| End to end | `e2e/passkey.e2e.mjs` (the passkey-only mode), 9 tests | passed |

**Security review (21 November).** A separate read-only reviewer found no token verification bypass
and seven points. Resolved: the handoff reset the sign-in time (HIGH; now `login_auth_time`), the
refetch limit for Google's keys did not hold across PHP-FPM requests (MEDIUM; now in the shared cache,
the Laravel default is the cache store), unknown middleware options were ignored (LOW), the Rust key
cache held its lock during the fetch and had no limit after expiry (LOW), the key cache file was
trusted unconditionally (LOW), the Rust hub URL check was a string prefix (LOW), time arithmetic could
overflow in Rust and `PdoRateLimiter` hid database errors as 429 (INFORMATIONAL). Reported, not
solved: ID tokens seen by a property backend can be replayed at the hub within the recent-sign-in
window (functional design §8, Q7). After the fixes: PHPUnit 201 tests (6 with the emulator), Rust 21
tests, the 4 Firebase end-to-end tests, PHPStan level 8 and Pint all passed.

Not executed on 21 November: MariaDB and MySQL (no server on the machine), Android (no SDK or NDK:
`packages/firebase` was not compiled for an Android target), a real Firebase project (no
credentials: the RS256 verification of real Google ID tokens is covered by unit tests with our own
keys only), Laravel 12. PHPStan was installed as the phar of the `phpstan/phpstan` 2.1.33 git tag,
because Composer could not download the dist archive through the proxy of the machine.

## Executed on 20 November 2026

Machine: Linux x86-64 (cloud container), PHP 8.3.6, Node 22.23, Rust 1.97, JDK 21, headless Chromium.

| Part | What ran | Result |
|---|---|---|
| `packages/php` core | PHPUnit, 104 tests, on in-memory SQLite | passed |
| `packages/php` Laravel bridge | PHPUnit with Testbench 11 on **Laravel 13.43**, 18 tests, SQLite | passed |
| `packages/php` on Laravel 12 | The same 122 tests with **Laravel 12.73** and Testbench 10.12, SQLite | passed |
| `packages/php` on MariaDB | The same 122 tests on **MariaDB 11.8.9** (official binary, local server), core through PDO and Laravel 13 through the `mariadb` driver | passed |
| `packages/php` | PHPStan level 8 (2.1.x) over `src`, `config`, `routes`, `database`; Pint | no errors |
| `packages/php` | Nine deliberate defects (PKCE check removed, origin list widened, single-use removed, owner checks removed, …) | eight made tests fail; the ninth (auth middleware removed from the routes) is caught by a second check in the controller, so behaviour did not change |
| `packages/js` | TypeScript 5.9 strict, Vitest, 64 tests | passed |
| `packages/desktop` | `cargo test` (13 tests), clippy with `-D warnings`, rustfmt | passed, on Linux |
| `packages/android` | `gradle testDebugUnitTest assembleRelease` with AGP 8.13.2, Kotlin 2.4.21, compile SDK 36: 3 unit tests, release AAR built | passed |
| End to end | `e2e/passkey.e2e.mjs`: headless Chromium with a CDP virtual authenticator against the plain-PHP example, plus the Rust handoff example as the desktop app; 9 tests, run three times | passed |
| Installing | `composer install` of `jw-1980/passkey` into an empty project through a `path` repository | passed |

## Executed on 22 December 2026, Linux (handoff to a web client, notice before storing on the session routes)

PHP 8.3.6, Node 22, SQLite in memory. PHPStan was left out of the install (`composer remove --dev
phpstan/phpstan` on a throw-away copy of `composer.json`), so static analysis did **not** run.

| Check | Result |
|---|---|
| `vendor/bin/phpunit -c phpunit.xml` (Unit, Laravel, Firebase) | 463 tests, 2799 assertions, 0 failures, 3 skipped (ML-DSA; two tests that need the Firebase emulator) |
| `vendor/bin/pint --test` | passed |
| `npm test`, `npm run typecheck` in `packages/js` | 292 tests passed; no type errors |
| `npm run check:dist`, `npm run check:dropin` after rebuilding | both equal a fresh build |
| `node --test e2e/dropin.e2e.mjs` | 14 of 14 passed (Chromium) |
| `node --test e2e/passkey.e2e.mjs` | 6 of 9 passed, 3 skipped: the three desktop handoff tests need the desktop example, which was not built for this run. They passed (9 of 9) before the review fixes of the same day |
| The new tests with a protection removed | without the client check in `HandoffServer::exchange` 7 tests fail and without the notice before storing 4 tests fail (before the review fixes). After them: without `/D`, without the check before `approve()`, with the exception message logged: 1, 1 and 2 PHP tests fail; without the `webClients` opt-in and with any `state` using the pending sign-in up: 2 and 9 JavaScript tests fail |

Not run: MySQL and MariaDB, PHPStan, Windows, the Rust crates' tests (unchanged), and the web
client handoff in a browser across two origins (only unit and HTTP tests of its two halves).

## Never executed

| What | Why it matters | To do |
|---|---|---|
| **A real authenticator** (Touch ID, Windows Hello, Android, a security key, a password manager) | Every passkey in the tests is software: a CDP virtual authenticator or the test's own ES256 key. RS256 (Windows Hello with a TPM) was never exercised | Register and sign in by hand on each target platform |
| **Android on a device or emulator** | `PasskeyBridge.create` and `get` compile, and the error mapping is unit-tested, but Credential Manager was never called. The association file and the `android:apk-key-hash` origin were only tested with a software authenticator | Run in an app signed with the listed certificate |
| **React Native / iOS** | `bridgeAuthenticator` is tested against the documented result and error shapes of `react-native-passkey` 3.6.2, not against the module on a device. There is no iOS code in this repository | Run in a development build on both platforms |
| **Web client handoff across two origins** | `beginWebHandoff`, the approval page, `finishWebHandoff` and the exchange were tested apart, never together in a browser with CORS | One run with two origins, when the first application uses it |
| **Desktop handoff by hand, and macOS** | `cargo test` of both Rust crates passed on Linux and on Windows x64 (26 November), but a handoff with the real system browser never ran, and nothing ran on macOS | One handoff by hand with the real browser on Windows; `cargo test` and a handoff on macOS |
| **ML-DSA passkeys** | The ML-DSA-65 software round trip skips on PHP 8.3 / OpenSSL 3.0, so it is not shown that webauthn-lib 5.3.18 verifies ML-DSA end to end; no real authenticator (1Password) was tried | Run the suite on PHP 8.4+ with OpenSSL 3.5+; then one registration with 1Password |
| **Browsers other than Chromium** | Firefox and Safari were not run | Manual check, or Playwright with their engines (they have no virtual authenticator over CDP) |
| **MySQL 8.4** | Only MariaDB 11.8.9 and SQLite ran. The MySQL table definition avoids `CREATE INDEX IF NOT EXISTS`, which MySQL lacks, but was not executed there | Run the suite with the `PASSKEY_TEST_*` variables |
| **MariaDB 10.6 and 10.11** | Not run | Same |
| **A real Firebase project** | Only the emulator ran. The emulator signs nothing, so verifying Google's RS256 ID tokens with Google's live keys never ran | Create a project, set the service account, sign in once on each platform |
| **`packages/firebase` on Android** | Not compiled for `aarch64-linux-android` | `cargo check --target aarch64-linux-android --features desktop` with the NDK, then inside the Tauri app |
| **Inside the three applications** | boekhouderv3 got a design and server code (see its `docs/FIREBASE-INLOG-FO.md`); Nutricompare and welzolekker were not changed | See `docs/integration.md` |

## Open points

| Point | Severity | Status |
|---|---|---|
| The JavaScript and Android packages are not published to a registry; consumers install from a checkout, or (JavaScript, since 9 December) from git with pnpm's `#path:` form: `dist` is committed and nothing is built at install | LOW | REPORTED |
| Firebase hub: a registration that began with a name keeps it for the ceremony's lifetime even when the deployment's name settings change in between (at most `ceremony_ttl`, 300 s) | INFORMATIONAL | REPORTED |
| An injected script tag that runs before the real one leaves `window.Passkey` without a base URL (denial of service, nothing leaves the site) | LOW | REPORTED |
| The passkey limit per account can be exceeded by one under two simultaneous registrations | LOW | REPORTED |
| L6 (registration proof, FIREBASE-17): built by the merged PR #3; the earlier note that it needed decision Q8 is superseded (Q7 decided as FIREBASE-17) | MEDIUM | RESOLVED |
| L20: no AAGUID table is bundled (none may be invented); the application supplies one | INFORMATIONAL | REPORTED |
| L19 covers the Firebase hub and its clients, not session mode; the drop-in script has no autofill | LOW | REPORTED |
| No attestation verification (no restriction to authenticator models) | INFORMATIONAL | REPORTED |
| No Swift helper; iOS goes through `react-native-passkey` only | INFORMATIONAL | REPORTED |
| `packages/android` and `packages/tauri/android` have no Gradle wrapper; they build with Gradle 8.14 or 9.5, not with Gradle 9.6 or later (AGP 8.13.2 uses an API Gradle 9.6 removed) | LOW | REPORTED |
| `e2e/dropin.e2e.mjs` failed 2 of 12 tests once on Windows under load (30 s timeout after *add passkey*) and passed on the next run; cause not found | LOW | REPORTED |
| The npm script `build:firebase-example` uses a POSIX `NODE_PATH=…` prefix and does not run on Windows | LOW | REPORTED |
| Q9: does a passkey of another purpose (L19, for example an app lock) count as an existing second factor for SR-15? The merged code counts every passkey of the uid, so an account with only an app-lock passkey can add a hub passkey only from a multi-factor session. Decided by the maintainer on 9 December 2026: every passkey of the account counts, and such an account needs both the multi-factor session and a passkey confirmation (merge with PR #3) | INFORMATIONAL | RESOLVED |
| `CredentialStore` gained `countByAlgorithm()`: an application with its own implementation of the interface must add it (no such implementation exists in this repository) | LOW | REPORTED |
| Removing an algorithm from the list also stops sign-in with existing passkeys of that algorithm; there is no separate "still accepted for sign-in" list | MEDIUM | REPORTED |
| Passkeys stored before 9 December 2026 have `algorithm` = `NULL`; there is no backfill from the stored COSE key | LOW | REPORTED |

## Merge of the remote branch into the version bump (9 December 2026, Linux)

`origin/ccr-cc1858b7-aj40ee` (`a1c0dfa`, which already holds the work of L7, L17 to L20 and L22 to L26
together with PR #3 and PR #4) was merged into the local line that only added the 0.2.0 version bump
(`ccb4d1b`). Git reported no conflicts and `git show --remerge-diff` of the merge is empty, so both
sides are intact; this is a real merge with two parents. L6 (registration proof) is built by that
remote work. Executed here: PHPUnit in `packages/php` (382 tests, 3 skipped: ML-DSA-65 needs PHP 8.4
with OpenSSL 3.5, the Firebase emulator is not running, one more), Pint, `tsc`, Vitest (219),
`check:dist`, `cargo fmt --check` in the four crates, `cargo test` and `cargo clippy -D warnings` in
`packages/client`, `cargo test` in `packages/firebase`. **Not executed:** PHPStan (not installed in
`packages/php/vendor`), tauri and desktop tests (disk space), Playwright, the Android build.
