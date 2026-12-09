# Changelog

Changes per version. What was executed, and where, is in [`docs/status.md`](docs/status.md).

## Unreleased (intended as 0.2.0)

### Added

- **ES384 passkeys** (`-35`) in `AlgorithmPolicy`, and `AlgorithmPolicy::recommended()`:
  `[-49 where verifiable, -35, -7, -257]`. The default stays `[-7, -257]`. EdDSA (`-8`) is not
  offered on purpose ([`docs/security.md`](docs/security.md#what-this-repository-chooses)).
- **Proof before adding a passkey at the Firebase hub** (boekhouderv3 FIREBASE-17 / Q7,
  PK-AUDIT-B1): `register/options` answers `proof`; an account with a passkey confirms with it, an
  account without one sends the ID token of a Firebase sign-in made after the registration started.
- **`PasskeyNotifier`** for added and removed passkeys (Laravel default `EventNotifier`, which
  dispatches `PasskeyRegistered` with the proof and `PasskeyDeleted`; config
  `passkey.firebase.notifier`). A failed notification of a new passkey removes it again.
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
