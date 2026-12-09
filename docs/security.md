# Security notes

What the library guarantees, what it leaves to the application, and why.

## What the library does

| Property | How |
|---|---|
| Signature, challenge, origin, relying-party hash, flags | `web-auth/webauthn-lib` runs the WebAuthn verification steps; nothing of it is reimplemented here |
| User verification required | The options ask for it and the server refuses a response without the UV flag, at registration and at sign-in |
| Phishing resistance | Only exact, listed origins are accepted. Subdomains of a listed origin are **not** accepted unless listed |
| No account enumeration at sign-in | Sign-in is discoverable-only: no username goes to the server, and every failure answers `invalid_passkey` with the same text |
| Replay | A ceremony is deleted when it is read; a response for another challenge fails verification |
| Cross-purpose and cross-account use of a ceremony | The stored state carries its purpose and, for registration, the account; a mismatch answers `ceremony_expired` |
| Cloned authenticator | When the authenticator uses a signature counter, a value that does not increase is refused. The stored counter never decreases under concurrent sign-ins |
| Opaque user handle | The authenticator stores an HMAC-derived handle (64 hexadecimal characters), never the account ID or e-mail address. It is ASCII because iOS Safari is reported to alter handles of arbitrary bytes |
| Server secrets at rest | The challenge table holds only the SHA-256 of ceremony IDs and handoff codes |
| Passkey table | Public keys only. A leak of this table does not let anyone sign in |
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
| Switches are not guessed | `passkey.registration.enabled`, `passkey.handoff.enabled`, `passkey.firebase.enabled`, `account_name.email` and `account_name.from_request` take `true` or `false` (from the environment also `1`, `0`, `on`, `off`, `yes`, `no`); any other value stops the application at start-up with a configuration error. The handoff is off unless enabled, in both modes |
| Abuse | Laravel routes are rate limited per address (default 30 per minute); at most 10 passkeys per account |

## What the application must decide

- **What a passkey sign-in is worth.** With user verification a passkey is possession plus
  biometric or PIN. Whether that replaces a second factor is a product decision. The Laravel bridge
  lets the application answer a verified sign-in itself (`passkey.login`), for example with
  "continue with the second factor".
- **Who may add a passkey.** The library requires a signed-in account. Whether a session that was
  opened with a password may add a passkey (and so reach passkey-level assurance) is the
  application's rule; enforce it with middleware on `register/*`.
- **Whether the account may sign in at all.** The library verifies the passkey; it does not know
  about blocked, unverified or suspended accounts. Check that where the sign-in is completed
  (`CompletesLogin` in Laravel), and on every request for accounts blocked later.
- **A Content-Security-Policy on pages with the drop-in script.** Required, not optional:
  `connect-src` limited to the site (and the hub's origin), `script-src` without `'unsafe-inline'`,
  `base-uri 'none'` or `'self'`. The script ignores injected markup, but `Passkey.configure` is
  callable by any script in the page; the policy is what keeps injected script out and passkey
  answers in (`docs/integration.md`).
- **Whether registration is open at all.** `passkey.registration.enabled = false` refuses both
  registration routes with `registration_disabled` until the application has a stronger proof for
  adding a passkey than a signed-in session (or, at the hub, a recent ID token: functional design §8).
- **Recovery.** A person who loses every passkey needs another way in. The library has none on purpose.
- **Removing the last passkey.** Allowed by the library; block it in the application if a passkey is
  the only way in.
- **Audit log.** The Laravel bridge dispatches `PasskeyRegistered`, `PasskeyAuthenticated`,
  `PasskeyDeleted` and `PasskeyRejected` (with the underlying reason). Write them to the audit log.
- **CSRF.** The browser routes change state on a cookie session. In Laravel they sit in the `web`
  group; elsewhere the application must check its own token (the example does).
- **The relying-party ID.** It is fixed when the first passkey is created. Changing the domain
  later invalidates every passkey.

## Known limits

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
