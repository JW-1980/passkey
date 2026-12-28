# Security notes

What the library guarantees, what it leaves to the application, and why.

## What the library does

| Property | How |
|---|---|
| Signature, challenge, origin, relying-party hash, flags | `web-auth/webauthn-lib` runs the WebAuthn verification steps; nothing of it is reimplemented here |
| User verification required | The options ask for it and the server refuses a response without the UV flag, at registration and at sign-in. The one exception is the registration of an automatic passkey (below) |
| Automatic passkey on the session routes | Off by default; needs `passkey.registration.automatic` and the application's `AllowsAutomaticPasskey`, and a bound `PasskeyNotifier`, all asked at `register/options` and again at `register/verify`, the same proof at both, only for an account without a passkey; a failing notice always blocks it. Which ceremony is automatic comes from the server's stored state, not from the request |
| Native client handoff | Code only for a configured name, without any return address, bound to that name and the PKCE challenge, single-use, 60 seconds; never redeemable as a web or loopback code or the reverse |
| Phishing resistance | Only exact, listed origins are accepted. Subdomains of a listed origin are **not** accepted unless listed |
| No account enumeration at sign-in | Sign-in is discoverable-only: no username goes to the server, and every failure answers `invalid_passkey` with the same text. The one addition is `unknownCredential: true` when the credential the client sent is not stored (for the Signal API); it says nothing about accounts and only repeats what the client already holds |
| Replay | A ceremony is deleted when it is read; a response for another challenge fails verification. A ceremony lives 300 s by default and at most 600 s (WebAuthn Level 3 §15.1 recommends 300 to 600 s); a longer configuration is refused at construction |
| Backup eligibility | The backup-eligible (BE) flag of a passkey may never change; a sign-in that flips it answers `invalid_passkey` (WebAuthn Level 3 §6.1.3, enforced by `webauthn-lib` and covered by a test) |
| Cross-purpose and cross-account use of a ceremony | The stored state carries its purpose and, for registration, the account; a mismatch answers `ceremony_expired` |
| Cloned authenticator | When the authenticator uses a signature counter, a value that does not increase is refused. The stored counter never decreases under concurrent sign-ins |
| Opaque user handle | The authenticator stores an HMAC-derived handle (64 hexadecimal characters), never the account ID or e-mail address. It is ASCII because iOS Safari is reported to alter handles of arbitrary bytes |
| Server secrets at rest | The challenge table holds only the SHA-256 of ceremony IDs and handoff codes |
| Passkey table | Public keys only, never returned by a route. Treat the table and the registration traffic as **sensitive now**: since 2 December 2026 it is no longer safe to say that a leaked ES256 public key is harmless (see [December 2026 status](#december-2026-status-of-256-bit-curves)) |
| Signature algorithms | An ordered allow-list, ES256 and RS256 by default; ES384 and (where verifiable) ML-DSA can be added. The same list drives the options, the registration check and the sign-in verifier; only algorithms the running PHP can verify can be listed |
| Web client handoff | Code only to the exact `https` address configured for the client's name (never taken from a request; a wrong configuration stops the start-up), bound to the PKCE challenge and the client name, single-use, 60 seconds; the web client checks `state`; an approval page serves web clients only when it opts in, and the server issues nothing for a declined sign-in |
| Desktop handoff | Code only to `127.0.0.1`, bound to the app's PKCE challenge, single-use, 60 seconds; `state` checked in constant time by the app; the app's listener ignores anything that is not the exact callback with the exact `state`; only callbacks with a wrong `state` count (32, then it gives up), other requests get `404`; connections are read apart from each other (8 at a time, 2 seconds each, 1024 in all) |
| Desktop handoff: which sign-in is approved | The app and the approval page show the same confirmation code, derived from `state` (`docs/protocol.md`, *Confirmation code*); the app has it on screen before it waits. A page reached through someone else's link shows another code |
| Desktop handoff: answer page | Every configured text of the page the browser ends on (title, texts per outcome, extra sentence) is HTML-escaped; the page loads nothing and declares `color-scheme: light dark` |
| Secrets in the Rust clients | `SecretAnswer` (the session answer of the `…_secret` methods) and `SecretString` are overwritten with zeros when dropped, are not `Clone` and print as redacted; `HandoffGrant` wipes its code and verifier when dropped; `firebase-login` offers `IdTokenSession`, which keeps only the ID token and wipes the refresh token |
| CSRF header of the Rust browser client | `with_laravel_csrf` sends `X-XSRF-TOKEN` only when the base URL is on the page's own origin, and reads the cookie through `Document.prototype` |
| Header values, host, answer size (Rust client) | Header values of visible ASCII, space and tab only; ASCII host only; at most 1 MiB of an answer is read, natively and with `fetch` |
| Tauri plugin: pending sign-in | A browser sign-in started by a page ends when its window is destroyed or its webview loads another page; through the commands only the webview that started it can finish or cancel it; the plugin's redirect policy cannot be switched off through `http_client_builder` |
| Drop-in script and injected markup | `window.Passkey` is installed once, not writable and not configurable; a second load is a no-op. The base URL is taken from the script's tag only when it is on the page's own origin (the script's address or `data-base-url`); another origin only through `configure` from page script. The tag and the cookie are read through `Document.prototype` |
| Redirects | The JavaScript client sends every request with `redirect: 'error'` (the Rust transports refuse redirects too), so a passkey answer or bearer token never follows a redirect |
| Base URL of the clients | `https`, or `http` on a loopback host; the browser script also accepts the page's own origin |
| Loopback address built in the page | `denyHandoffUrl` accepts a callback path of letters, digits, `/`, `_`, `-` only and checks that the built address is on `127.0.0.1` with the app's port |
| Firebase hub: relying party | Never derived from `APP_URL`: without `PASSKEY_RP_ID` and origins every hub route answers `configuration` (fail closed) |
| Firebase hub: name in the passkey prompt | A name from the client is refused unless the deployment allows it, and then bounded to 64 letters, digits, spaces and `.,'_()&+@-` (no control or direction characters, no markup). With the e-mail address excluded no source can put an address there; without a name the registration is refused |
| Firebase hub: Signal API data of the passkey list | `signal.name` and `signal.displayName` (for `signalCurrentUserDetails`) are the texts the server itself would put in the prompt, never a fallback to the e-mail address when the deployment excludes it; with `account_name.from_request` or without a name they are left out. `allAcceptedCredentialIds` always holds every passkey of the account, so a passkey of another purpose is never hidden |
| Switches are not guessed | `passkey.registration.automatic`, `passkey.registration.notifier_failure_blocks`, `passkey.registration.enabled`, `passkey.handoff.enabled`, `passkey.firebase.enabled`, `account_name.email` and `account_name.from_request` take `true` or `false` (from the environment also `1`, `0`, `on`, `off`, `yes`, `no`); any other value stops the application at start-up with a configuration error. The handoff is off unless enabled, in both modes |
| Abuse | Laravel routes are rate limited per address (default 30 per minute) and per signed-in account (also `GET passkeys` at the hub; `login/verify` counts per address only); at most 10 passkeys per account |
| Factor proof at the hub | Removing a passkey and adding the first one need a second factor; closed by default. Once an account has a passkey, Firebase MFA counts only with a factor older than the oldest passkey ([protocol](protocol.md), *Which factor counts*). With a `FactorProofVerifier`, the first passkey needs its proof. Guesses at the application's factor: 5 per window of 15 minutes and 20 per window of a day, per account, over adding and removing together |
| Step-up on the session routes | Adding and removing a passkey need a confirmation of the last 600 s (`ConfirmsStepUp`); on by default |
| Key strength and framing | RSA keys under 2048 bits are refused; a cross-origin ceremony is refused unless the embedding origin is listed |
| Tokens and keys at the hub | A tenant token is refused unless configured; expired Google keys count for at most one hour; outbound calls are `https` with TLS 1.2 or newer |

## What the application must decide

- **What a passkey sign-in is worth.** With user verification a passkey is possession plus
  biometric or PIN. Whether that replaces a second factor is a product decision. The Laravel bridge
  lets the application answer a verified sign-in itself (`passkey.login`), for example with
  "continue with the second factor".
- **Who may add a passkey.** The Firebase hub demands proof inside the request (a confirmation with
  an existing passkey, or a Firebase sign-in made after the registration started), requires that a
  session of an account with a second factor used one (NIST SP 800-63B-4), and reports every new
  passkey to a `PasskeyNotifier` before it is stored; send the security e-mail from there. On the Laravel session
  routes adding and removing need a step-up (`ConfirmsStepUp`, by default a passkey or password
  confirmation of the last 600 s). Which factor is enough for your product stays your rule: bind your
  own `ConfirmsStepUp`, and send the notification from a
  `PasskeyNotifier` bound in the container: it is told before the passkey is stored, and a failing
  one stores nothing (`passkey.registration.notifier_failure_blocks`). The `PasskeyRegistered`
  listener works too, but runs after storing.
- **Approving a handoff is always a deliberate click.** The library cannot see how the approval page
  calls `handoff/authorize`: the server checks the signed-in session and the CSRF token, not that a
  person pressed a button. The page must never call `authorizeHandoff` on load or by itself; it
  shows what is approved first (the confirmation code of a desktop sign-in, the client's name of a
  web client) and approves only on the person's own action. Without that, a link alone signs someone
  else's app or client in as the visitor.
- **Web clients of the handoff.** Every address in `passkey.handoff.clients` receives sign-in codes:
  list only your own origins. The code is in the query of that address, so it reaches that web
  server's log and history; it is worthless without the verifier and dies after one use or 60
  seconds. `finishWebHandoff` removes it from the address bar; call it before loading anything from
  elsewhere, and serve the page with a strict `Referrer-Policy`. Set CORS on the exchange for
  exactly those origins. Switch `webClients` on only on a page that shows the client's name, and let
  the completer decide per client (`$client` in `approve()`, `HandoffGrant::$client` at the
  exchange) what session it may get.
- **Whether the account may sign in at all.** The library verifies the passkey; it does not know
  about blocked, unverified or suspended accounts. Check that where the sign-in is completed
  (`CompletesLogin` in Laravel), and on every request for accounts blocked later.
- **A Content-Security-Policy on pages with the drop-in script.** Required, not optional:
  `connect-src` limited to the site (and the hub's origin), `script-src` without `'unsafe-inline'`,
  `base-uri 'none'` or `'self'`. The script ignores injected markup, but `Passkey.configure` is
  callable by any script in the page; the policy is what keeps injected script out and passkey
  answers in (`docs/integration.md`).
- **What allows an automatic passkey.** It is stored without user presence or verification, so the
  sign-in before it is the only proof. `AllowsAutomaticPasskey` must allow only a password sign-in of
  this browser session of a few minutes ago at most (the Firebase hub uses 300 seconds), not after a
  passkey, handoff or recovery, and whatever else the product demands (a second factor, a verified
  address). Return a value that names that one sign-in. Bind a `PasskeyNotifier` so the holder is
  told before storing (without one `automatic` is refused). Do not wrap `register/verify` in one
  database transaction, or parallel registrations are not seen. Middleware on `register/*` still runs.
  Anyone who holds such a session can add a passkey without knowing the password again; after a
  suspected compromise remove the account's passkeys too.
- **Who is a native client.** The name in `handoff.native_clients` is not a secret and proves
  nothing about the caller. The route's authentication and `approve()` decide whether this request
  may get a code for that name; do not let a browser session do so unless that is intended.
- **Whether registration is open at all.** `passkey.registration.enabled = false` refuses both
  registration routes with `registration_disabled` until the application has a stronger proof for
  adding a passkey than a signed-in session (or, at the hub, a recent ID token: functional design §8).
- **Recovery.** A person who loses every passkey needs another way in. The library has none on purpose.
- **What counts as a factor at the hub.** A `FactorProofVerifier` decides about your application's
  own factor. It must bind a proof to the uid, the action (`register` or `delete`) and, for a
  removal, make it single-use; a verifier that says yes to anything undoes PK-01.
  **It needs a count of attempts per uid over `register` and `delete` together, with a lock that
  gets longer.** The hub enforces one (5 calls per 15 minutes, 20 per day) with the rate limiter
  that `FirebasePasskeys` requires beside a verifier. These are fixed windows, not sliding ones: with
  `PdoRateLimiter` the day turns at 00:00 UTC, so up to 40 calls fit within two hours around it; with
  `LaravelRateLimiter` a window starts at its first call. The limiter must count atomically (see
  `LaravelRateLimiter` on the file store); a verifier that is also used elsewhere counts
  all of its uses itself. Someone who holds the password can use this count up and so delay a holder
  who depends on the application's factor; a holder's passkey does not depend on it. With
  `first_passkey_after_sign_in` or `automatic_without_proof` you accept that a password alone adds a
  passkey.
- **Removing the last passkey.** Allowed by the library once the factor proof or step-up is there.
  The application confirms that another sign-in or recovery method remains (OWASP Passkey cheat
  sheet), and blocks the removal otherwise (for example in its `FactorProofVerifier`).
- **A single-device passkey.** When a new passkey's summary has `synced: false` (backup eligibility
  0), it lives on one device only. WebAuthn Level 3 §6.1.3 asks the relying party to make sure
  another authenticator or a recovery process exists; show a hint to add a second passkey or a
  recovery method after such a registration. The library stores the flag; the hint is UI.
- **Provider names.** The summary's `aaguid` identifies the passkey provider; mapping it to a name
  and icon needs an AAGUID list the application keeps current.
- **Audit log.** The Laravel bridge dispatches `PasskeyRegistered`, `PasskeyAuthenticated`,
  `PasskeyDeleted` and `PasskeyRejected` (with the underlying reason). Write them to the audit log.
- **CSRF.** The browser routes change state on a cookie session. In Laravel they sit in the `web`
  group; elsewhere the application must check its own token (the example does).
- **The relying-party ID.** It is fixed when the first passkey is created. Changing the domain
  later invalidates every passkey.

## Known limits

- **A second factor enrolled with only the password (PK-01).** Firebase allows it, and the account
  record holds no history. The library compares the enrolment date with the oldest passkey the
  account has **now**, so these stay open:
  - **without a `FactorProofVerifier`**, an account without a passkey (never had one, the holder
    removed the last one, or `revokeAfterRecovery()` or `deleteUser()` emptied it): whoever has the
    password can enrol a factor and add the first passkey. With a verifier only its proof adds it, so
    your application must be able to tell for every such account who may set one;
  - a factor enrolled **before** the holder's first passkey counts for removing passkeys and for
    adding more, also when someone else enrolled it (the holder's password sign-in then asks for it,
    which is how it is noticed);
  - after a recovery: remove the Firebase factors (`AdminClient::removeSecondFactors($uid)`) together
    with `revokeAfterRecovery($uid)` and the password reset, or the other party's factor stays and
    counts beside the next passkey.
  Closing the first without a verifier needs the server to remember that an account once had a
  passkey, which needs new storage.
- **Revocation on every signed-in route (X33).** The Firebase hub asks Firebase (service account,
  else the Web API key) before every signed-in route and before minting a handoff token, and fails
  closed (`401`, `503`). Without either credential nothing can be asked and a revoked user's ID
  token works until it expires (at most one hour); the Laravel provider always has the admin client.
  The same lookup costs one call to Google per request.
- **Unverified e-mail accounts (X36).** Firebase allows an account with an unverified e-mail
  address, and Google documents that a trusted provider that verifies the same address overwrites
  the unverified account's credentials (pre-account-takeover protection; Identity Platform,
  "Linking multiple providers to an account",
  https://docs.cloud.google.com/identity-platform/docs/link-accounts, read 9 December 2026; and
  Firebase Auth, "Users in Firebase Projects", https://firebase.google.com/docs/auth/users). A
  passkey in the hub's store is not a Firebase credential and would survive that overwrite, so
  adding a passkey needs `email_verified` in the ID token (`403 email_not_verified`) when the
  account has an address. **ONBEKEND:** whether Firebase offers a documented guarantee for phone-only
  or custom-token accounts without an address (the hub allows them: nothing to claim by address),
  and the exact Firebase Auth (not Identity Platform) wording of the overwrite rule: the Firebase
  pages are consistent with it, but no Firebase page states it in the same words.
- **A failing notifier (P28).** By default a passkey is never stored unannounced: if the
  `PasskeyNotifier` throws, registration answers `503` and stores nothing (on the session routes
  only for a notifier bound in the container, switch `passkey.registration.notifier_failure_blocks`).
  With
  `passkey.firebase.notifier_failure_blocks_registration = false` the application accepts that a
  mail outage lets a passkey be added without the holder being told; the failure is logged with
  the exception class only (no address, uid or message). Revocation and removal notices never
  blocked anything.
- **Rate limits (X37).** Besides the per-address limit, the hub counts per Firebase uid on the
  changing routes, `GET passkeys` and a signed-in `login/options`
  (`passkey.rate_limit_account`, default 10 a minute). Anonymous `login/options`,
  `login/verify` and `handoff/exchange` count per address only: a count per passkey owner before the
  signature is checked would let anyone who knows a credential ID lock the holder out. A hub built without Laravel and without a limiter has
  no limits.
- **Refusals a stranger can repeat.** `onRejected` / `PasskeyHubRejected` report a refused origin
  or a used-up limit once a minute per address. That needs the limiter: an `AuthHub` built without
  one reports every refused origin, and the application combines them.
- **The credential ID on a refused sign-in is client knowledge.** `PasskeyError.credentialId` is
  what the authenticator reported; the server confirms nothing about it and its `invalid_passkey`
  answer is unchanged. Do not treat it as proof that the passkey exists at the server or not.
- **An injected script tag that runs before the real one** leaves `window.Passkey` without a base
  URL (its foreign `data-base-url` is refused and the real tag's run is a no-op): passkey calls
  fail with a message, nothing leaves the site. That is a denial of service, which injected markup
  can cause in many other ways.

- **Attestation is not verified.** The library asks for `none`. A deployment that must restrict
  which authenticator models are allowed needs attestation and the FIDO Metadata Service; that is
  not built.
- **The passkey limit is not atomic.** Two registrations finishing at the same instant can exceed
  the limit by one.
- **The loopback callback is plain HTTP on 127.0.0.1**, as RFC 8252 prescribes. Another program of
  the same user can read the code from the browser's request, which is why the code is useless
  without the verifier that never leaves the app.
- **A local program, or any web page open in a browser on the same computer, can abort a pending
  desktop handoff. It cannot take it over.** The listener is plain HTTP on `127.0.0.1`: a local
  program can read the port, and a web page can try ports (browsers let a page send a request to
  a loopback address without reading the answer). The callback path is public knowledge. So an
  attacker can send 33 callbacks with a wrong `state`, or 1025 connections of any kind, and the
  app then gives up with `invalid_callback`; or it can keep 8 connections open and silent, again
  and again, and so keep the browser's answer out until the timeout. That is a denial of service:
  the person has to start the sign-in again (the error says so, and applications should offer
  "try again" for `invalid_callback`). It is nothing more: `state` and the verifier never leave
  the app and the browser it opened, a code is only accepted with the right `state`, a refusal
  (`error=denied`) needs the right `state` too, and a code without the verifier is worthless at
  the server. Requests that are not on the callback path (a browser's favicon request, a port
  scanner) are answered with `404` and do not count towards the 33.
- **The confirmation code is a comparison by a person.** It helps only when the person looks at
  both codes, and it has 40 bits: it does not replace PKCE or `state`.
- **Wiping secrets is best effort.** The Rust types overwrite their own buffer; copies made by the
  HTTP stack, by JSON parsing, by the webview (a session answer that crosses to JavaScript) or by
  the operating system are outside their reach.
- **The Tauri plugin cannot cancel during the code exchange.** Closing the window ends a sign-in
  that waits for the browser; once the code is being redeemed the request runs to its end (at
  most 60 seconds) and its answer is dropped.

## Algorithms and post-quantum

Researched on 9 December 2026. Sources are listed at the end of this section.

### What this repository chooses

The only asymmetric algorithm choice the repository makes is which **passkey signature
algorithms** the relying party accepts. It is an ordered list of COSE identifiers
(`Jw1980\Passkey\AlgorithmPolicy`; in Laravel `passkey.algorithms` or `PASSKEY_ALGORITHMS`):

- The default is `[-7, -257]` (ES256, RS256), the behaviour of every earlier version.
- The order is the order of `pubKeyCredParams`. An authenticator takes the first entry it
  supports, so the list is a preference and classical authenticators keep working when a newer
  algorithm is put first.
- The same list is used for the registration options, for the registration check and for the
  verifier of sign-ins. A passkey whose algorithm is not on the list cannot register, and an
  existing passkey whose algorithm is **removed** from the list can no longer sign in (it answers
  `invalid_passkey`). Check the inventory before removing an algorithm.
- Only identifiers this process can verify may be listed: ES256 (-7), ES384 (-35), RS256 (-257), and ML-DSA-44
  (-48), ML-DSA-65 (-49) and ML-DSA-87 (-50) of RFC 9964. ML-DSA is accepted only when
  `web-auth/cose-lib` (4.9 or later) provides it **and** its runtime probe passes, which needs
  PHP 8.4 or later and an OpenSSL library of 3.5 or later. Any other identifier, or ML-DSA on a
  runtime without support, stops construction with an `InvalidArgumentException`. Nothing is
  dropped silently: advertising an algorithm the server cannot verify would let an authenticator
  create a passkey that can never be registered or used.
- **Recommended production order: `[-49 only where this runtime verifies it, -35, -7, -257]`**
  (`AlgorithmPolicy::recommended()` builds it for the running process). ML-DSA-65 for the
  authenticators that offer it, ES384 next, then ES256 and RS256 for all others. The default stays
  `[-7, -257]` so nothing changes for existing users of the library; switch after a browser test on
  Windows Hello, Apple and Android (which platform authenticators create ES384 keys was not found:
  unknown). Every server of a deployment needs the same PHP and OpenSSL, or a passkey registered on
  one node fails on another.
- **ES256 stays offered and accepted.** Apple and Google Password Manager create ES256 keys only;
  without ES256 their users cannot create a passkey at all. A test registers an ES384 authenticator
  and an ES256-only authenticator against `[-35, -7, -257]` and signs in with both
  (`test_an_es384_passkey_registers_and_signs_in_and_es256_still_registers_as_fallback`).
- **EdDSA (-8) is not offered, on purpose.** WebAuthn Level 3 (25 August 2026) says relying parties
  that want wide coverage SHOULD include -8. This library deviates: no mainstream authenticator is
  EdDSA-only, so -8 gains no user, and the OWASP Passkey cheat sheet (December 2026) advises to stop
  offering EdDSA and P-256 where users have a tested replacement; Ed25519 is in the same suspected
  class of 256-bit curves as P-256 (see below). Configuring -8 is a configuration error.
- Each passkey records its COSE algorithm (column `algorithm`). Passkeys stored before this column
  existed keep `NULL`: not recorded, not assumed to be ES256. `CredentialStore::countByAlgorithm()`
  gives the inventory per algorithm, with the unrecorded ones under `unknown`; that is the number a
  later migration away from a classical algorithm needs.

The other secrets the repository creates are symmetric or hash based: 32 random bytes for
challenges, ceremony IDs, handoff codes, `state` and the PKCE verifier; SHA-256 for stored keys and
PKCE; HMAC-SHA-256 for the user handle. A quantum computer does not break these in a useful way
(Grover's algorithm leaves about 128 bits), so nothing changes there.

### December 2026 status of 256-bit curves

As reported, not verified here (the primary NSA document was not read):

- On 2 December 2026 the NSA published advisory PP-26-4956 ("Immediate Actions to Push Toward
  Post-Quantum") for national security systems. As reported by the press (CSO Online, 3 December;
  Bitsight, 4 December), its inventory step flags "elliptic curves other than P-384 or P-521 for
  ECDH or ECDSA, EdDSA". It names no broken algorithm. A joint ONCD/NSA/CISA statement says the
  discoveries "do not present an immediate and widespread threat".
- On 3 December 2026 NIST stated that it "remains confident in the security of our post-quantum
  cryptography standards", asked organisations to "aggressively accelerate their planned
  transition", and announced a "revised and more aggressive deprecation timeline". That timeline
  was not published on 9 December 2026.
- Some experts read the advisory as an unknown classical weakness of 256-bit curves (P-256 and
  Curve25519). No public demonstration exists.

What this means here: ES256 passkeys remain phishing-resistant, and forging an assertion still needs
the credential's public key. Treat the passkey table and the registration traffic as sensitive now,
offer ES384 (and ML-DSA where verifiable) before ES256, and keep a step-up factor that does not rest
on P-256 (TOTP qualifies). Whether and when ES256 passkeys must be retired is unknown; the inventory
`countByAlgorithm()` is the preparation.

### What Google fixes

- **Firebase custom tokens are RS256**, signed with the service account's RSA key; Google's
  documentation requires `alg` = `RS256` and offers no alternative.
- **Firebase ID tokens are RS256**, signed with Google's keys; verifiers must require `RS256`.
- **The admin client's OAuth assertion** (JWT bearer grant) is RS256 with the service account key.
- **TLS certificates** of Google's endpoints and of the hub's own domain are classical (WebPKI).

None of this can be changed in this repository.

### Threat model for signatures

- **Signatures are not exposed to "harvest now, decrypt later".** A recorded assertion or token
  cannot be replayed later: challenges are single use and tokens expire (custom token at most one
  hour, ID token one hour). A cryptographically relevant quantum computer helps an attacker only
  from the day it exists, by forging new signatures.
- **The passkey table becomes sensitive on that day.** Forging an ES256 or RS256 assertion needs
  the credential's public key. It is stored only in the passkey table and is never returned by a
  route, but it travels once inside the registration over TLS, and ECDSA public keys can also be
  recovered from recorded signatures. Recorded TLS traffic that is decrypted later yields them too.
- **RS256 at Google dominates the residual risk.** Google's token signing keys are public. Once RSA
  can be broken, ID tokens for any project can be forged until Google changes the algorithm, and
  passkey strength at the hub no longer matters. That is Google's to fix.
- **Confidentiality in transit is where recording helps an attacker today.** Refresh tokens (long
  lived) and the public keys travel over TLS. A hybrid key exchange closes that gap:
  - The Rust crate `packages/firebase` offers **X25519MLKEM768 first** (rustls with aws-lc-rs and
    its `prefer-post-quantum` feature), with X25519, P-256 and P-384 as fallback for servers that do
    not support it. An application that installs its own rustls `CryptoProvider` or passes its own
    `reqwest::Client` decides this itself. Whether Google's Firebase endpoints negotiate the hybrid
    group was not verified; the fallback keeps them working either way.
  - The PHP hub's outbound calls use libcurl with the system OpenSSL, and its inbound TLS is the web
    server's. OpenSSL 3.5 or later offers X25519MLKEM768 by default; OpenSSL 3.0 cannot. Use
    OpenSSL 3.5 or later on the hub's host where possible. That is a hosting setting, not code here.
- **Nothing is encrypted with asymmetric cryptography** in this repository, and nothing is
  encrypted at rest by it, so there is no stored ciphertext to migrate.

### What is and is not possible today

Possible now: ML-DSA passkeys for the few users whose passkey provider creates them (1Password
since version 8.12.44, not on iOS), on a hub with PHP 8.4+ and OpenSSL 3.5+ that lists ML-DSA; the
hybrid key exchange in the Rust clients; the inventory per algorithm.

Not possible now:

- **Post-quantum passkeys for ordinary users.** No FIDO-certified authenticator creates ML-DSA
  passkeys. Windows Hello, Google Password Manager, Apple's passkeys and current security keys do
  not; Firefox desktop does not support ML-DSA (bug 2064183 is open and unassigned); ML-DSA appears only in a review draft of FIDO's allowed
  cryptography list. There is no standard way to upgrade an existing passkey to another algorithm.
- **Post-quantum or hybrid Firebase tokens**: RS256 is Google's rule.
- **Hybrid (composite) passkey signatures**: no COSE identifier is registered for them.
- **Post-quantum certificates** for the hub or for Google.
- **ML-DSA with a real authenticator.** ML-DSA-44/65/87 registration and sign-in ran on
  24 December 2026 (PHP 8.4, OpenSSL 3.5.9, the test suite's software authenticator); no platform
  authenticator or browser was tested. On PHP 8.3 or OpenSSL 3.0 those tests are skipped and the
  configuration refuses ML-DSA.

Sources (read 9 December 2026): RFC 9964 (ML-DSA in COSE, identifiers -48/-49/-50, key type AKP);
the `web-auth/cose-lib` 4.9.0 release and its pull request 223 (ML-DSA, PHP 8.4+ and OpenSSL 3.5+,
runtime probe); 1Password's announcement of post-quantum passkeys (20 October 2026); Mozilla bug
2064183 (ML-DSA in Firefox, unassigned); Corbado, "Are passkeys quantum safe?" (status per platform
and FIDO certification); Firebase documentation on creating custom tokens and verifying ID tokens
(RS256); the source of rustls 0.23.46 (`DEFAULT_KX_GROUPS` with and without
`prefer-post-quantum`) and reqwest 0.13.5 (provider selection).
