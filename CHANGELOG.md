# Changelog

Changes per version. What was executed, and where, is in [`docs/status.md`](docs/status.md).

## Unreleased

### Security (breaking) — audit of 23 December 2026, PK-01 to PK-12

Read this before upgrading. Each change closes by default; the setting that opens it again is named.

- **PK-01 Factor proof at the Firebase hub.** Removing a passkey, and adding the first one, need a
  multi-factor session (a passkey, or Firebase MFA) or a proof your application checks: implement
  `Firebase\FactorProofVerifier` (`passkey.firebase.factor_proof`, or bind it) and send it as
  `proof` (JS: `register({factorProof})`, `remove(id, {factorProof})`). Refusal:
  `second_factor_required`. `passkey.firebase.first_passkey_after_sign_in`
  (`PASSKEY_FIREBASE_FIRST_AFTER_SIGN_IN`) allows the **first** passkey after a recent sign-in alone.
- **PK-01 Once there is a passkey, a new Firebase factor does not count.** Adding and removing then
  need a passkey sign-in (also a handoff of one), a factor proof, or Firebase MFA whose factor was
  enrolled at least 120 seconds before the oldest passkey; a handoff from a browser that used
  password plus Firebase MFA no longer counts. A removal that would let a newer factor start to
  count, also the removal of the last passkey, is refused until that factor is removed at Firebase. A registration that began on an empty account is refused when a passkey was
  stored meanwhile. Only the hub's own passkeys count as a passkey sign-in (a browser session with
  `sign_in_provider: passkey` hands off as `firebase:passkey`). `AdminClient::lookup()` also answers
  `factors`.
- **PK-01 A `FactorProofVerifier` needs a limiter.** `new FirebasePasskeys(…)` with `factorProof`
  and without the new `factorLimiter` throws (the Laravel provider passes one). The hub asks the
  verifier at most 5 times in 15 minutes and 20 times a day per account, then answers
  `429 too_many_requests` with a `Retry-After` of the time left.
- **PK-01 With a `FactorProofVerifier`, only its proof adds a first passkey** (not Firebase MFA, not
  `first_passkey_after_sign_in`; `automatic_without_proof` still asks for none). Your application
  must refuse (return false) for an account it knows no factor of, and offer such an account another
  way to set one up that a password alone does not allow. A request without a field of its own in
  `proof` is refused without asking the verifier or counting a guess.
- **PK-01 New error code `newer_second_factor`** (403) for a removal that would let a newer Firebase
  factor count.
- **Account recovery**: call the new `AdminClient::removeSecondFactors($uid)` together with
  `revokeAfterRecovery($uid)`.
- **PK-02 Automatic passkeys at the hub are off** unless `passkey.registration.automatic` is true,
  and then still need MFA or a factor proof unless `passkey.firebase.automatic_without_proof`
  (`PASSKEY_FIREBASE_AUTOMATIC_WITHOUT_PROOF`) is true. Refusal: `automatic_registration_refused`.
- **PK-04 Session routes ask a step-up** for adding and removing a passkey
  (`reauthentication_required`): a passkey confirmation or password confirmation of the last 600
  seconds. An application with its own sign-in (`passkey.login`) or token API binds
  `Laravel\Contracts\ConfirmsStepUp`. Off with `passkey.step_up.enabled=false` (`PASSKEY_STEP_UP`).
  Removal now also tells the bound `PasskeyNotifier`.
- **PK-06** RSA passkeys under 2048 bits are refused, at registration and at sign-in.
  `web-auth/cose-lib` `^4.9` is now a direct requirement.
- **PK-07** A `crossOrigin: true` ceremony is refused unless the embedding page's origin is listed in
  `passkey.relying_party.embedding_origins` (`PASSKEY_EMBEDDING_ORIGINS`). A response that names no
  `topOrigin` is refused also with such a list: browsers that do not send it cannot use a passkey in
  a frame.
- **PK-11** An ID token with `firebase.tenant` is refused unless that tenant is configured
  (`passkey.firebase.tenant_id`, `PASSKEY_FIREBASE_TENANT_ID`; Rust `with_tenant`). The auth hub does
  not support tenants and refuses to be built for one.
- **PK-12** `CurlHttpClient` refuses plain `http` (pass `allowHttp: true` for an emulator) and uses
  TLS 1.2 or newer. `exchangeIdToken` only sends over `https` (or to this computer) and follows no
  redirect. The key cache file is private before it is written.

Also: **PK-03** every refusal at the hub is reported (`AuthHub(onRejected:)`, event
`PasskeyHubRejected`; refusals by your own middleware in front of the hub are not). **PK-05**
expired Google keys are used for at most one hour (PHP and Rust). **PK-08** Rust counts a passkey
sign-in's age from the assertion, as PHP does. **PK-09** rate limits per account on the list;
`login/verify` no longer counts per passkey owner (hub and session routes), so nobody can lock a
holder out with a credential ID; `rate_limit_account` applies to signed-in requests only.
`onRejected` reports refused origins once a minute per address, used-up limits per address once a
minute per address and route, and limits of an account once a minute per account and route.
`LaravelRateLimiter` counts before it compares, so requests at the same moment cannot pass
together (pass it the cache repository for the file store, as the provider does). `PdoRateLimiter`
cleans up only windows that ended (before, a clean-up could reset a longer window); its
`window_start` column now holds the window's end, without a migration, and running counts start
again once at the upgrade. Both implement the new `Firebase\Http\RetryAfterRateLimiter`.
JS `registerAutomatically({factorProof})` sends the application's factor. **PK-10** ML-DSA-44/65/87 stay opt-in; now shown end to end on PHP 8.4 with OpenSSL
3.5.

### Added

- **Automatic passkeys on the session routes**: `register/options` accepts `{"automatic": true}`
  when `passkey.registration.automatic` is true (default false) and the application bound
  `Laravel\Contracts\AllowsAutomaticPasskey`; otherwise `403 automatic_registration_refused`. Only for
  an account without a passkey; checked again at `register/verify`; the notifier and
  `PasskeyRegistered` get `password-automatic`. `PasskeyServer::finishRegistration()` passes a third
  argument to `$authorize`: whether the ceremony is automatic. A `PasskeyNotifier` must be bound, and
  its failure blocks an automatic passkey whatever `notifier_failure_blocks` says.
- **Handoff to a native client** (session mode): `passkey.handoff.native_clients`,
  `HandoffServer::authorizeNative()` and `exchangeNative()`; `handoff/authorize` with such a `client`
  (no `port`, no `state`) answers `{code}`.
- **Handoff to a web client** (session mode): `passkey.handoff.clients` (name → exact `https` URI,
  checked at start-up), `HandoffServer::authorizeClient()`, `HandoffServer::exchange(…, $client)`
  and `handoff/authorize` with `client` instead of `port`. The return address always comes from the
  server's configuration; a code is bound to the client it was issued for. JS: new
  `@jw-1980/passkey/web-handoff` (`beginWebHandoff`, `finishWebHandoff`, which removes `code` and
  `state` from the address bar), `readHandoffRequest` reads `client` only with `webClients: true`
  (drop-in: `configure({ webClients: true })`; no confirmation code for a web client),
  `authorizeHandoff` accepts a client request. A declined sign-in goes back with `POST handoff/deny`
  (`denyWebHandoff`).
- **Notice before storing on the session routes**: a `PasskeyNotifier` bound in the container is
  told before a new passkey is stored (proof `session`); when it fails, `register/verify` answers
  `503 unavailable` and stores nothing (`passkey.registration.notifier_failure_blocks`, default
  true). Without a bound notifier nothing changes. A notifier and a `PasskeyRegistered` listener
  that both send tell the holder twice; with `EventNotifier` the event fires before storing, also
  when storing then fails ([`docs/protocol.md`](docs/protocol.md), *Notice before storing*).

### Changed

- **Warning, `PasskeyServer::finishRegistration()`**: an automatic ceremony
  (`beginRegistration(automatic: true)`) is refused without an `$authorize` check. An existing
  `$authorize` closure that takes only two arguments does not see the third: check it if you do not
  want to allow automatic passkeys.
- **Warning, session routes**: `register/options` with `user` or `purpose` now answers `422`
  `invalid_request` (they were ignored).
- **Parallel automatic registrations** (Firebase hub and session routes) remove their own passkey
  whenever the account has another one, whatever the creation times.
- **PHP, `CompletesHandoff`**: `approve()` takes a third parameter `?string $client = null`, so
  every implementation must add it. `HandoffGrant` has `?string $client`: choose the session from it.
  The request is checked (format, port, known client) before `approve()` runs.

- **TypeScript**: `HandoffRequest` is now a union of a desktop request (`port`) and a web client
  request (`client`); code that reads `.port` of a parsed request must check for it. An address that
  has both `port` and `client` is no longer a valid request.
- **`/.well-known/passkey-endpoints`** (W3C draft *A Well-Known URL for Passkey Endpoints*, item of
  the web.dev passkey deployment checklist): `WellKnown::passkeyEndpoints()`, config
  `passkey.endpoints.enroll`/`manage` (`PASSKEY_ENROLL_URL`, `PASSKEY_MANAGE_URL`), route and
  `WellKnownController::passkeyEndpoints`. Served only when one URL is set; only `https` URLs.
- **Automatic passkeys (WebAuthn conditional create)**, Firebase hub only. JS:
  `registerAutomatically()` on the client and the Firebase wrapper, `Authenticator.supportsAutomatic()`
  (`PublicKeyCredential.getClientCapabilities().conditionalCreate`) and `create(options, {automatic})`
  (SimpleWebAuthn `useAutoRegister`). Hub: `register/options` with `{"automatic": true}` →
  `FirebasePasskeys::beginAutomaticRegistration()`, proof `{method: "none"}`. Allowed only for an
  account without a passkey, within 300 s of a Firebase password sign-in, finished by that same
  sign-in; only that ceremony skips the user-presence check (`conditionalCreateCeremony()`) and asks
  `userVerification: "preferred"`, as Chrome's guidance requires. Notified as `password-automatic`.
  Needs `web-auth/webauthn-lib` 5.3.18 or later (the locked version).

### Fixed

- **`psr/clock` and `symfony/clock` are declared** in `composer.json`. `Firebase\AdminClient` and
  `Firebase\CustomTokenIssuer` use them directly; until now they only arrived through
  `web-auth/webauthn-lib`. Same constraints as that library, so no install changes.

## 0.2.1

### Added

- **The JS package ships its TypeScript source** (`files: ["dist", "src"]`). A git
  dependency (`github:…&path:/packages/js`) gets no `dist`, because `dist/` is not committed and no
  `prepare` script runs; consumers that bundle the source (boekhouderv3 aliases
  `@jw-1980/passkey/firebase` and `/browser` to `src/*.ts`) now find it.
- **ES384 passkeys** (`-35`) in `AlgorithmPolicy`, and `AlgorithmPolicy::recommended()`:
  `[-49 where verifiable, -35, -7, -257]`. The default stays `[-7, -257]`. EdDSA (`-8`) is not
  offered on purpose ([`docs/security.md`](docs/security.md#what-this-repository-chooses)).
- **Proof before adding a passkey at the Firebase hub** (boekhouderv3 FIREBASE-17 / Q7,
  PK-AUDIT-B1): `register/options` answers `proof`; an account with a passkey confirms with it, an
  account without one sends the ID token of a Firebase sign-in made after the registration started.
- **`PasskeyNotifier`** (`Jw1980\Passkey\Contracts\PasskeyNotifier`) for added, removed and
  revoked passkeys (Laravel: a bound `PasskeyNotifier`, otherwise config
  `passkey.firebase.notifier`, default `EventNotifier`, which dispatches `PasskeyRegistered` with
  the proof, `PasskeyDeleted` and `PasskeysRevoked`). A new passkey is announced after it is verified
  and before it is stored; when that fails nothing is stored (`503`).
- **Passkey binding per NIST SP 800-63B-4** (SR-15, SR-16): when the account already has a second
  factor (a passkey, or Firebase MFA per the admin lookup), the session that adds a passkey must
  have used one (`403 second_factor_required`, checked at begin and finish); of two parallel
  registrations by a session without a second factor only the first stays;
  `FirebasePasskeys::revokeAfterRecovery()` removes every passkey after an account recovery and
  tells the holder once.
- **The Firebase-mode handoff can be switched off**: its routes exist only with
  `passkey.handoff.enabled`; `AuthHub` takes a `handoff` flag.
- **Signal API data** (additive): `signal` in sign-in answers and in `GET passkeys`;
  `unknownCredential: true` in `invalid_passkey` when the server does not hold the credential. The
  JS client sends `signalAllAcceptedCredentials`, `signalUnknownCredential` and
  `signalCurrentUserDetails` (`signalAccount()`), feature-detected.
- **`aaguid`** in the passkey summary and in `PasskeySummary` (null for the all-zero AAGUID).
- `PasskeyServer::beginConfirmation()`/`finishConfirmation()`, `PasskeyServer::signals()`, a
  registration context with an `$authorize` hook, `Ceremony::$proof`.
- JS: `register({ reauthenticate })`; Rust: `HubClient::finish_registration_with_proof`.

### Changed (may need action)

- **The Firebase hub refuses a registration without proof** (`403 reauthentication_required`).
  Clients must send `proof`; the JS client does when given `reauthenticate`, the Rust client through
  `finish_registration_with_proof`.
- **Ceremony lifetime at most 600 s** (was 3600): a larger `ceremony_ttl` stops construction with an
  `InvalidArgumentException` naming the value.
- **Registration at the Firebase hub needs an admin client and a notifier**; without them it
  refuses (`500 configuration`). Laravel always resolves `AdminClient` in Firebase mode;
  `check_user_exists` now only governs the sign-in lookup (constructor flag `checkUserOnSignIn`).
- **The Firebase-mode handoff routes exist only with `passkey.handoff.enabled`** (default off):
  integrators that use the handoff in Firebase mode must switch it on.
- `PasskeyServer::finishRegistration()` takes a `$beforeStore` hook as a sixth argument.
- `FirebasePasskeys::finishRegistration()` takes the proof as a fifth argument;
  `PasskeyException::invalidPasskey()` takes an optional `unknownCredential` flag.

### Documentation

- December 2026 status of 256-bit curves (NSA PP-26-4956 and the NIST statement of 3 December 2026,
  as reported); the passkey table is no longer called harmless when leaked.
- Product responsibilities: last passkey, single-device (`synced: false`) hint, provider names.
- Related Origin Requests: Firefox 152+.
- A test pins down that a changed backup-eligible flag is refused.

## 0.1.2

Documentation patch: the `FileKeyCache` trust-anchor text applies to POSIX.

## 0.1.1

Windows fixes (LF checkout, Pint, `FileKeyCache`).

## 0.1.0

First stable tag.
