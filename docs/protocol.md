# HTTP contract

All parts speak this contract. Paths are relative to a base (default `/passkey`). Bodies are JSON.
Binary WebAuthn fields are base64url without padding, as in the W3C JSON forms.

## Errors

Every refusal has an HTTP status and this body:

```json
{ "error": { "code": "invalid_passkey", "message": "This passkey is not valid." } }
```

| Code | Status | Meaning |
|---|---|---|
| `invalid_request` | 422 | A field is missing or malformed |
| `ceremony_expired` | 400 | The ceremony is unknown, used, expired, or belongs to another account or purpose |
| `invalid_registration` | 400 | The registration response did not verify |
| `invalid_passkey` | 401 | The sign-in did not verify (one message for every reason) |
| `already_registered` | 409 | This credential is already stored |
| `too_many_passkeys` | 409 | The account has the maximum number of passkeys |
| `not_found` | 404 | The account has no such passkey |
| `invalid_handoff` | 400 | The handoff code or verifier is wrong, used or expired |
| `registration_disabled` | 403 | The deployment has switched registering new passkeys off (`register/options` and `register/verify`) |
| `automatic_registration_refused` | 403 | Hub and session routes: an automatic passkey is switched off, or the application has no (or no longer the same) proof for it (`register/options` and `register/verify`) |
| `account_name_required` | 422 | Firebase mode with the e-mail address excluded: nothing names the account in the passkey prompt |
| `email_not_verified` | 403 | Firebase mode: the account has an e-mail address that Firebase has not verified (`email_verified` is false in the ID token), so no passkey can be added yet (X36; `register/options` and `register/verify`). An account without an address is not affected |
| `too_many_requests` | 429 | The per-address limit (sign-in routes, `register/*`, `handoff/*`, renaming and deleting), the per-account limit of the signed-in changing routes (`Retry-After: 60`), or the guesses at the application's factor for this account are used up (`Retry-After`: the seconds until a guess is possible again) |
| `second_factor_required` | 403 | Firebase mode: a factor that counts is missing (`register/*`, `DELETE passkeys/{id}`; see *Which factor counts* below) |
| `newer_second_factor` | 403 | Firebase mode, `DELETE passkeys/{id}`: the removal would let a newer Firebase factor start to count; remove that factor at Firebase first |
| `reauthentication_required` | 403 | A recent sign-in or confirmation is needed: at the hub a recent `auth_time`, on the session routes the step-up for adding and removing a passkey |
| `unavailable` | 503 | A service the request needs cannot be reached; on `register/verify` also when the notice of the new passkey cannot be delivered (nothing is stored) |
| `configuration` | 500 | The server is not configured correctly |

`message` is English and written for people, but applications with another interface language
should show their own text per `code`.

## Registration (signed in)

`POST register/options` → `200`

```json
{ "ceremony": "<id>", "publicKey": { "rp": {}, "user": {}, "challenge": "…", "…": "…" } }
```

The request has no body, with one exception. In Firebase mode a deployment can let the application
name the account in the passkey prompt (`publicKey.user.name` and `.displayName`, which the
authenticator stores with the passkey and shows in its picker):

```json
{ "user": { "name": "ann-42", "displayName": "Ann de Vries" } }
```

`displayName` is optional (default: the name). Each is 1 to 64 characters out of letters, digits,
spaces and `.,'_()&+@-`, without a space at either end; with the e-mail address excluded by the
deployment also without `@`. Anything else, and a `user` sent to a server that does not take the
name from the request (the default), answers `invalid_request`. The
name is fixed for the ceremony when it begins; `register/verify` does not take one.

The session routes take neither `user` nor `purpose`: `register/options` with either field, whatever
its value and also together with `automatic`, answers `422` `invalid_request`. The account and its
names come from the application's user resolver.

Where the name comes from when the request has none is the server's setting: by default the e-mail
address of the Firebase ID token (else its name, else the uid). A deployment that excludes the
e-mail address uses the application's resolver, the token's name or a fixed text, and answers
`account_name_required` when none of them has a name; it never falls back to the address.

**Automatic passkey (session routes).** `register/options` with `{ "automatic": true }` starts a
WebAuthn conditional create, as `registerAutomatically()` of the JavaScript client sends it; the
answer asks `userVerification: "preferred"` and has no `proof`. It answers `403`
`automatic_registration_refused` unless `passkey.registration.automatic` is true (default false),
the application bound `Jw1980\Passkey\Laravel\Contracts\AllowsAutomaticPasskey` **and** a
`PasskeyNotifier` in the container, and the former gives a proof for this request; an account that already has a passkey answers `422`
`invalid_request`, as does an `automatic` that is not a boolean. `false` or no field is an ordinary
registration. `register/verify` takes no `automatic`: the server remembers what the ceremony is,
asks the application again, and requires the same proof as at `register/options` and still no
passkey, before anything is stored (a refusal uses the ceremony up). Only such a ceremony accepts a
response without user presence or verification; every sign-in with the passkey still requires user
verification. The notifier gets the proof `password-automatic`, and so does `PasskeyRegistered`.
When it fails, nothing is stored, also with `notifier_failure_blocks = false`. When the application's
`AllowsAutomaticPasskey` throws, the answer is that exception's (a `500` for an ordinary one); on
`register/verify` the ceremony is used up and nothing is stored.

**At the same time.** When another passkey of the account has been stored by the time an automatic
one is, the automatic one is removed again and answers `422` (its holder notice has already gone
out), whichever was stored first. Two automatic registrations finishing together can therefore both
be removed: the account then has none, and the person adds one the ordinary way. This needs each
request to see what the others committed: when the application wraps `register/verify` in one
database transaction, neither sees the other's passkey and both can stay. Do not do that, or hold a
lock per account around the request.

**Notice before storing (session routes).** An application that binds a
`Jw1980\Passkey\Contracts\PasskeyNotifier` in the Laravel container has it told on `register/verify`,
after the credential is verified and **before** it is stored, with the proof `session` (the library
does not know how the person proved themselves; the application's middleware decides that), or
`password-automatic` for an automatic passkey. When it
fails, `register/verify` answers `503` `unavailable` and nothing is stored, the ceremony is used up
and the person starts again; `passkey.registration.notifier_failure_blocks = false` stores the
passkey anyway and logs the exception class (never an automatic passkey). The `PasskeyRegistered` event still fires after
storing, so with a notifier **and** a `PasskeyRegistered` listener that both send a message the
holder is told twice: send from the notifier only. When the bound notifier is the library's
`EventNotifier`, the event fires once, before storing: a listener does not find the passkey in the
store yet, and when storing then fails (the authenticator already holds one) the notice has gone out
for a passkey that does not exist. A notifier that wraps `EventNotifier` instead of being one makes
the event fire twice. A binding that is not a `PasskeyNotifier` answers `500` `configuration` (the
detail goes to the server's log). Without a bound notifier nothing changes: the event fires after
storing.

A deployment can switch registration off; both registration routes then answer
`registration_disabled` (403) to a signed-in caller, and everything else keeps working.

`publicKey.pubKeyCredParams` lists the server's accepted signature algorithms in order of
preference (default ES256 `-7`, then RS256 `-257`; configurable on the server, see
[`security.md`](security.md#algorithms-and-post-quantum)). Clients pass it on unchanged. A
registration whose key uses an algorithm that is not in that list answers `invalid_registration`,
and a sign-in with a passkey whose algorithm the server no longer lists answers `invalid_passkey`.

**Proof before registration (Firebase hub, 0.2.0).** The hub's `register/options` answer carries
`proof`; the session routes of the Laravel bridge do not.

| `proof.method` | When | The client sends in `register/verify` |
|---|---|---|
| `passkey` (with `ceremony` and `publicKey`, WebAuthn request options listing the account's passkeys) | The account has a passkey | `"proof": { "ceremony": "<proof.ceremony>", "credential": <AuthenticationResponseJSON> }` |
| `reauthentication` | The account has no passkey | `"proof": { "idToken": "<ID token of a Firebase sign-in made after register/options>" }` |

Gather the proof before creating the passkey. A missing, wrong, foreign or too old proof answers
`403 reauthentication_required`; a confirmation that does not verify answers `401 invalid_passkey`.
The registration ceremony is used up in both cases. The confirmation ceremony can only serve as
proof: `login/verify` refuses it with `ceremony_expired`. A client that does not know a `method`
must stop. When the hub cannot deliver the notification of a new passkey it answers `503
unavailable` and keeps nothing.

When the account already has a second factor and the bearer's sign-in did not use one that counts,
`register/options` and `register/verify` answer `403 second_factor_required` (NIST SP 800-63B-4):
sign in again with such a factor, then start over. Registration answers `500 configuration` when
the hub has no admin client or no notifier.

**Which factor counts.** On an account **without** a passkey, in a deployment with a
`FactorProofVerifier`: only its proof, also when `first_passkey_after_sign_in` is set, because anyone
with the password can enrol a Firebase factor there (an automatic passkey under
`automatic_without_proof` still asks for none). Without a verifier: Firebase MFA (and, when the
deployment allows it, a fresh sign-in alone). The verifier is asked only when `proof` holds a field
of its own, beside `idToken`, `ceremony` and `credential`. On an account **with** a passkey,
because Firebase lets whoever has the password enrol an authenticator of their own:

- a passkey sign-in, or a handoff from a browser that signed in with a passkey;
- a `proof` the `FactorProofVerifier` accepts (for adding: next to a sign-in with Firebase MFA and
  the confirmation with a passkey);
- Firebase MFA whose factor (`firebase.second_factor_identifier` = `mfaInfo[].mfaEnrollmentId`) was
  enrolled (`enrolledAt`) at least 120 seconds before the oldest passkey was made. A token that names
  no factor needs every enrolled factor to be that old. A missing or unreadable date does not count.

A removal is refused with `newer_second_factor` when it would move the oldest passkey past a factor
that does not count, or leave no passkey while there is one: remove that factor at Firebase first.

Every signed-in route (`login/options` with a bearer, `register/*`, `handoff/authorize`, `GET`,
`PATCH` and `DELETE passkeys`) also asks Firebase whether the user still exists, is enabled and was
not revoked after the sign-in, and answers `401 unauthenticated` when not (`503 unavailable` when
Firebase cannot be asked: never "fine"). `handoff/exchange` asks again before it mints the custom
token. The signed-in changing routes count per Firebase uid (default 10 a minute, `passkey.rate_limit_account`)
next to the per-address limit. Passkey and handoff sessions are as old as the assertion or the
browser sign-in (`login_auth_time`), not as old as the exchange of the custom token (X32).

`POST register/verify` with `{ "ceremony": "<id>", "credential": <RegistrationResponseJSON>, "name": "Laptop", "proof": { … } }`
(`name` optional, 1–100 characters; `proof` as above) → `201`

```json
{ "passkey": { "id": "<credential id>", "name": "Laptop", "createdAt": "2026-11-20T10:00:00Z",
               "lastUsedAt": null, "synced": true, "transports": ["internal", "hybrid"],
               "aaguid": "ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4" } }
```

`aaguid` (added in 0.2.0) identifies the authenticator model or passkey provider, so an interface
can show "Google Password Manager" or "1Password" instead of a bare name. It is `null` when the
authenticator sent the all-zero AAGUID. The server does not resolve it to a name: no maintained
AAGUID list is available offline, so the application maps it with a list it keeps current itself
(for example the community list `passkey-authenticator-aaguids`). Clients must ignore summary
fields they do not know.

## Sign-in

`POST login/options` (body optional) → `200` `{ "ceremony": "<id>", "publicKey": { … } }`.
For a guest, `allowCredentials` is empty (any discoverable passkey of the site may answer). For
someone already signed in, it lists that account's passkeys and only those are accepted.

Firebase mode additions (L18, L19):

- **Re-confirmation.** With an `Authorization: Bearer <Firebase ID token>` the options list only
  that member's own passkeys, and only those are accepted. A bad token answers `401`
  `unauthenticated`. Without the header the request is a plain sign-in; the JS and Rust clients
  strip `Authorization` from plain sign-ins so a stale token never turns one into the other.
  The custom token that answers a successful `login/verify` carries `login_method: "passkey"`,
  `login_mfa: true` and `login_auth_time` (seconds, server clock).
- **Purpose.** `{ "purpose": "<p>" }` (1 to 32 of `a-z`, `0-9`, `-`, `_`, starting with a letter)
  restricts the options to the passkeys registered for that purpose and requires a bearer token.
  `register/options` takes the same field; the passkey then has its own `user.id` at the
  authenticator (an HMAC of the secret, the purpose and the uid), so purposes never replace each
  other. `GET passkeys?purpose=<p>` lists only those. A malformed purpose answers `invalid_request`.
  Purposes are the hub's: the session routes refuse `purpose` on `register/options`.
- **Names.** `user.displayName` is empty unless the client or the resolver gives one. A passkey
  without a name is called `Passkey YYYY-MM-DD` (UTC), or the model's name when an
  `AuthenticatorNames` implementation knows the AAGUID.

`POST login/verify` with `{ "ceremony": "<id>", "credential": <AuthenticationResponseJSON> }` →
`200` with the application's own answer. The Laravel default signs the session in and answers
`{ "ok": true }`; an application may answer with a token or a next step instead.

## Signal API (0.2.0, additive)

WebAuthn's Signal API lets a site tell the passkey provider (password manager) which passkeys still
exist. The server adds what the browser needs; clients that ignore it keep working.

- **After a sign-in**, an answer that is a JSON object (the Laravel answer, the hub's custom-token
  answer) gains
  `"signal": { "rpId": "…", "userId": "<user handle, base64url>", "allAcceptedCredentialIds": ["…"] }`
  for the account that just signed in. An application answer that already has `signal`, or that is
  not a JSON object, is left alone. The browser passes it to
  `PublicKeyCredential.signalAllAcceptedCredentials`.
- **`GET passkeys`** gains `"signal"` with the same fields plus `"name"` and `"displayName"` (what the
  passkey prompt shows for the account). After deleting a passkey, or after the account's name
  changed, the browser passes it to `signalAllAcceptedCredentials` and `signalCurrentUserDetails`.
- **A sign-in with a credential the server does not hold** (never registered, or deleted) answers
  `invalid_passkey` with `"unknownCredential": true` in `error`. The browser then calls
  `signalUnknownCredential({ rpId, credentialId })`. This reveals nothing the client did not send:
  it holds the credential ID itself. Every other failure, including another account's valid passkey
  during a re-confirmation, has no such field, so a valid passkey is never reported as unknown.

The JavaScript client does all of this itself, feature-detected (Chrome and Edge 132+, Safari 26;
not Firefox on 9 December 2026); a missing or refused signal never fails the ceremony.

## Managing passkeys (signed in)

- `GET passkeys` → `{ "passkeys": [ <summary>, … ] }`, oldest first
- `PATCH passkeys/{id}` with `{ "name": "…" }` → `{ "passkey": <summary> }`
- `DELETE passkeys/{id}` → `204`. At the hub the body may carry `{ "proof": { … } }`, read by the
  application's `FactorProofVerifier`; `register/verify` takes the same fields in its `proof` object,
  next to the ones `register/options` asked for. On the session routes both actions need the step-up (`reauthentication_required`).

`{id}` is the credential ID (base64url). Another account's passkey answers `404`.

## Desktop handoff

Also used by a web client on another origin, see [*Web clients*](#web-clients).

1. The desktop app listens on `127.0.0.1:<port>` and opens the system browser on a page of the site
   with `?challenge=<S256 challenge>&port=<port>&state=<state>` (each token 43 base64url characters).
2. The page makes sure the person is signed in, shows what is asked, and on approval calls
   `POST handoff/authorize` (signed in) with `{ "challenge": "…", "port": 51234, "state": "…" }` →
   `{ "redirect": "http://127.0.0.1:51234/callback?code=<code>&state=<state>" }`, then navigates there.
   On refusal it navigates to `http://127.0.0.1:<port>/callback?error=denied&state=<state>`.
3. The desktop app checks `state`, then calls `POST handoff/exchange` (no cookie, no CSRF token) with
   `{ "code": "…", "code_verifier": "…" }` → `200` with the application's own answer (its desktop
   session), `Cache-Control: no-store`.

The server builds the loopback address itself; a client cannot supply a redirect address. The code
is single-use (also after a failed exchange) and lives 60 seconds by default.

### Web clients

A web app on another origin signs in the same way, but the code goes to a fixed `https` address
instead of a loopback port. Session mode only (Firebase mode takes `port` only).

Configuration: `passkey.handoff.clients` maps a client name (1 to 64 of letters, digits, `.`, `_`,
`-`) to an exact `https` URI without query, fragment or user info, of printable ASCII. A wrong
entry stops the application at start-up.

1. The web app makes a verifier and a `state`, keeps both in its tab, and navigates to the approval
   page with `?challenge=<S256 challenge>&client=<name>&state=<state>` (`beginWebHandoff`).
2. The page accepts web clients only when it asks for them
   (`readHandoffRequest(address, { webClients: true })`; drop-in: `configure({ webClients: true })`),
   shows the client's name (a web client has no confirmation code), and **only on the person's own
   click** calls `POST handoff/authorize` (signed in) with
   `{ "challenge": "…", "client": "web", "state": "…" }` →
   `{ "redirect": "https://web.example/sign-in/done?code=<code>&state=<state>" }`, then navigates
   there. The address is the configured one; anything the request sends about an address is
   ignored.
3. The web app checks `state` with `finishWebHandoff`, which also takes `code` and `state` out of
   the address bar, and calls `POST handoff/exchange` with
   `{ "code": "…", "code_verifier": "…", "client": "web" }`.

**Declining.** The page calls `POST handoff/deny` (signed in) with `{ "client": "web", "state": "…" }`
→ `{ "redirect": "https://web.example/sign-in/done?error=denied&state=<state>" }` and navigates there
(`denyWebHandoff`). No code is issued. An unknown client or a malformed `state` answers
`invalid_request`. `finishWebHandoff` returns `null` for it; an app that wants to say "cancelled"
reads `error` from the address before that call. For the desktop app the page builds the loopback
address itself (`handoffDeniedUrl`).

For a web client or a desktop app `handoff/authorize` takes **exactly one** of `port` and `client`; both, neither or an unknown client
answer `invalid_request`. The request is checked before the application is asked to approve it;
`CompletesHandoff::approve()` then gets the client name, and the grant of the exchange names it
(`HandoffGrant::$client`, null for the desktop app). `handoff/exchange` binds the code to where it was issued for: a client's
code redeems only with that `client`, a loopback code only without one. Every failure is the same
`invalid_handoff`, and a well-formed attempt spends the code whatever it gives as `client`. A
request with a field of the wrong type is refused without reaching the store.

The exchange is a cross-origin request: the application that serves it sets CORS for the web
client's origin (without cookies). The library sets no CORS headers on the session routes.

### Native clients

A native app that has no return address (no browser redirect, no loopback listener) asks for its
own code and hands it to whoever exchanges it. Session mode only. `passkey.handoff.native_clients`
lists the fixed names (same form as web client names, none of them also in `handoff.clients`; a
wrong list stops the application at start-up).

With the default `passkey.routes.middleware` (`web`), `handoff/authorize` checks CSRF: a native app
without the session's token gets `419`. Do not add a CSRF exception for it, which would open the
route to other sites for a signed-in browser. The application adds a route of its own, behind its
token guard, that calls `HandoffServer::authorizeNative()`
([`integration.md`](integration.md), *Native app without a return address*). Only where the signed-in
routes are a token API (`routes.middleware` `['api']`) does the app call `handoff/authorize`.

1. The app makes a verifier and calls `POST handoff/authorize` (signed in) with
   `{ "challenge": "…", "client": "android-app" }` → `200` `{ "code": "…" }`,
   `Cache-Control: no-store`. `port` and `state` must be absent (`invalid_request`). There is no
   `handoff/deny` for a native client.
2. The receiver calls `POST handoff/exchange` with
   `{ "code": "…", "code_verifier": "…", "client": "android-app" }`.

The code is bound to the name and the PKCE challenge, single-use (also after a failed exchange) and
lives as long as the others. It does not redeem as a web or loopback code (without `client`, or
with another name), and a web or loopback code does not redeem as a native one: always
`invalid_handoff`. `CompletesHandoff` gets the name in `approve()` and in `HandoffGrant::$client`.
The library does not check that the caller of `handoff/authorize` really is that app: the
application's authentication on the route and `approve()` decide that. In PHP:
`HandoffServer::authorizeNative()` and `exchangeNative()`.

### Confirmation code

A short code that the desktop app and the approval page show at the same time, so the person can
see that the page in the browser belongs to the sign-in their own app started (and not to a link
someone sent them). Both sides derive it from `state`; nothing is added to the routes.

- Input: the bytes of `passkey-handoff-code-v1:` followed by the bytes of `state` (UTF-8).
- SHA-256 of that; the first 40 bits, most significant bit first, in eight groups of 5 bits.
- Each group is one character of `23456789ABCDEFGHJKLMNPQRSTUVWXYZ` (no `0`, `1`, `I`, `O`).
- Written as `XXXX-XXXX`.

| `state` | Code |
|---|---|
| `dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk` | `6W58-LQ43` |
| `AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA` (43 × `A`) | `ZMHL-BWNW` |
| `E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM` | `QA48-VEKV` |
| (empty) | `P7M6-R6DG` |
| `état` | `MX4L-V8ZA` |

Implementations: `passkey_desktop::confirmation_code` and `Handoff::confirmation_code` (Rust),
`passkey_client::handoff::HandoffRequest::confirmation_code` (Rust, feature `handoff-code`, also
for WebAssembly),
`handoffConfirmationCode` (JavaScript; `Passkey.handoffConfirmationCode()` in the drop-in script).
The same vectors are in the tests of each. The app must have the code on screen **before** it
starts waiting for the browser; the page shows it next to the approve button. The code is a
comparison aid of 40 bits, not a secret and not a proof: the protection of the code exchange is
PKCE.

### What the app's listener accepts

- Only `GET <callback path>` with the exact `state` ends the wait (as a grant, or as `denied`).
- A request on the callback path with a wrong or missing `state` is answered (`400`) and ignored:
  the wait goes on. After 32 of them (`MAX_IGNORED_REQUESTS`) the app gives up with
  `invalid_callback`; the person starts the sign-in again.
- Any other request (another path, another method, another `Host`, a connection that sends
  nothing) is answered with `404` and does not count against the handoff.
- Each connection is read on its own, at most 8 at a time (`MAX_OPEN_CONNECTIONS`; one more is
  closed unread) and for at most 2 seconds, so a silent connection does not delay the browser's
  answer. After 1024 connections in all (`MAX_CONNECTIONS`) the app gives up with
  `invalid_callback`, so its work stays bounded.

Both routes exist only when the deployment has the handoff enabled (`passkey.handoff.enabled` in
Laravel, in session mode and in Firebase mode); otherwise they answer `404`.

## Clients

- **No redirects.** A client never follows a redirect of these routes: the JavaScript client sends
  every request with `redirect: "error"` and reports a redirect as `network`, as the Rust client does.
- **Base URL.** `https`, or `http` on a loopback host (`localhost`, `127.0.0.1`, `[::1]`); in a
  browser also a path on the page's own origin.
- **Which passkey was refused.** `invalid_passkey` says nothing about the passkey, on purpose. The
  client knows which one the person chose, because the authenticator's answer holds its credential
  ID; the JavaScript client puts it on the error (`PasskeyError.credentialId`) for every failure of
  `login/verify`. The server's answer is the same as before. The Rust client does the same
  (`PasskeyError::credential_id`, serialized as `credentialId`), with the same rule: only a
  base64url value of 1 to 1400 characters is kept.
- **Header values.** The Rust client refuses a header value with anything but visible ASCII,
  space and tab, before any request (`unknown`).
- **Host.** The Rust client accepts only an ASCII host in the base URL (an internationalized name
  is written in its `xn--` form).
- **Answer size.** The Rust transports read at most 1 MiB of an answer, natively and in the
  browser (`fetch`); more is a transport error (`network`).
- **Handoff page in Rust.** `passkey_client::handoff::HandoffRequest::from_query` reads
  `challenge`, `port` and `state` with the rules of this document, and `denied_url` builds the
  refusal address on `127.0.0.1`; a page written in Rust (WebAssembly) needs no JavaScript for it.
  It reads desktop requests only, not a `client` request.
- **Web client.** `@jw-1980/passkey/web-handoff` (`beginWebHandoff`, `finishWebHandoff`) keeps the
  verifier and `state` in `sessionStorage`; only a return with one well-formed `state` uses the
  pending sign-in up. `readHandoffRequest` returns a `client` request only with `webClients: true`,
  and `authorizeHandoff` and `denyWebHandoff` of a client request accept only an `https` answer with
  the same `state` (they cannot know the configured address).

## Association files

- `GET /.well-known/assetlinks.json` — Android (Digital Asset Links). Default relation:
  `delegate_permission/common.get_login_creds` only (L26); add others with
  `passkey.android.relations` (`PASSKEY_ANDROID_RELATIONS`), for example
  `delegate_permission/common.handle_all_urls`
- `GET /.well-known/apple-app-site-association` — iOS, `{ "webcredentials": { "apps": [ … ] } }`

Both must be served over HTTPS from the relying-party domain, as JSON, without a redirect.
