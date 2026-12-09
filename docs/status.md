# Status

What was executed, where, and what has never run. A result here describes the commit and the
machine it ran on; run `tools/verify.sh` for a current one.

## Unreleased (breaking, next minor: v0.2.0)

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

## Version

The first stable tag is **`v0.1.0`** (26 November 2026) on `main`; **`v0.1.1`** (27 November
2026) adds the Windows fixes below, and **`v0.1.2`** is a documentation patch that scopes the
`FileKeyCache` trust-anchor text to POSIX. The checks below were run on 20 and 21 November 2026 on Linux;
the PHP suite, PHPStan and the JavaScript and Rust checks were repeated on Windows x64 on 26 and
27 November 2026.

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

## Never executed

| What | Why it matters | To do |
|---|---|---|
| **A real authenticator** (Touch ID, Windows Hello, Android, a security key, a password manager) | Every passkey in the tests is software: a CDP virtual authenticator or the test's own ES256 key. RS256 (Windows Hello with a TPM) was never exercised | Register and sign in by hand on each target platform |
| **Android on a device or emulator** | `PasskeyBridge.create` and `get` compile, and the error mapping is unit-tested, but Credential Manager was never called. The association file and the `android:apk-key-hash` origin were only tested with a software authenticator | Run in an app signed with the listed certificate |
| **React Native / iOS** | `bridgeAuthenticator` is tested against the documented result and error shapes of `react-native-passkey` 3.6.2, not against the module on a device. There is no iOS code in this repository | Run in a development build on both platforms |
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
| The JavaScript and Android packages are not published to a registry; consumers install from a checkout | LOW | REPORTED |
| The passkey limit per account can be exceeded by one under two simultaneous registrations | LOW | REPORTED |
| No attestation verification (no restriction to authenticator models) | INFORMATIONAL | REPORTED |
| No Swift helper; iOS goes through `react-native-passkey` only | INFORMATIONAL | REPORTED |
| `packages/android` has no Gradle wrapper; it builds with a system Gradle 8.14 | LOW | REPORTED |
| `CredentialStore` gained `countByAlgorithm()`: an application with its own implementation of the interface must add it (no such implementation exists in this repository) | LOW | REPORTED |
| Removing an algorithm from the list also stops sign-in with existing passkeys of that algorithm; there is no separate "still accepted for sign-in" list | MEDIUM | REPORTED |
| Passkeys stored before 9 December 2026 have `algorithm` = `NULL`; there is no backfill from the stored COSE key | LOW | REPORTED |
