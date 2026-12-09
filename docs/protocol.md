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

`message` is English and written for people, but applications with another interface language
should show their own text per `code`.

## Registration (signed in)

`POST register/options` → `200`

```json
{ "ceremony": "<id>", "publicKey": { "rp": {}, "user": {}, "challenge": "…", "…": "…" } }
```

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

When the account already has a second factor (a passkey, or Firebase MFA) and the bearer's sign-in
did not use one, `register/options` and `register/verify` answer `403 second_factor_required`
(NIST SP 800-63B-4): sign in again with the second factor, then start over. Registration answers
`500 configuration` when the hub has no admin client or no notifier.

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

`POST login/options` (no body) → `200` `{ "ceremony": "<id>", "publicKey": { … } }`.
For a guest, `allowCredentials` is empty (any discoverable passkey of the site may answer). For
someone already signed in, it lists that account's passkeys and only those are accepted.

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
- `DELETE passkeys/{id}` → `204`

`{id}` is the credential ID (base64url). Another account's passkey answers `404`.

## Desktop handoff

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

## Association files

- `GET /.well-known/assetlinks.json` — Android (Digital Asset Links), relations
  `delegate_permission/common.handle_all_urls` and `delegate_permission/common.get_login_creds`
- `GET /.well-known/apple-app-site-association` — iOS, `{ "webcredentials": { "apps": [ … ] } }`

Both must be served over HTTPS from the relying-party domain, as JSON, without a redirect.
