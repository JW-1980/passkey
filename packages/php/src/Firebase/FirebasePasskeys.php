<?php

declare(strict_types=1);

namespace Jw1980\Passkey\Firebase;

use InvalidArgumentException;
use Jw1980\Passkey\Ceremony;
use Jw1980\Passkey\Contracts\PasskeyNotifier;
use Jw1980\Passkey\Firebase\Http\RateLimiter;
use Jw1980\Passkey\Firebase\Http\RetryAfterRateLimiter;
use Jw1980\Passkey\Handoff\HandoffServer;
use Jw1980\Passkey\PasskeyException;
use Jw1980\Passkey\PasskeyServer;
use Jw1980\Passkey\PasskeyUser;
use Jw1980\Passkey\StoredPasskey;
use Psr\Clock\ClockInterface;
use Symfony\Component\Clock\NativeClock;
use Throwable;

/**
 * Passkeys for Firebase users: the auth hub's logic, without HTTP.
 *
 * - A signed-in Firebase user (proved by an ID token) registers and manages passkeys; the passkey
 *   store keys them by Firebase uid.
 * - A passkey sign-in answers a Firebase custom token for that uid, with `login_method: passkey`.
 * - The desktop handoff is authorized by a Firebase ID token and answers a custom token with
 *   `login_method: handoff` and how the browser signed in.
 *
 * Registering or deleting a passkey and authorizing a handoff need a recent sign-in (`auth_time`),
 * so that a stolen or forgotten session cannot add a permanent way in.
 *
 * Adding a passkey also needs **proof inside the request** (boekhouderv3 FIREBASE-17, PK-AUDIT-B1):
 * an account that already has a passkey confirms with one of them; an account without one sends an
 * ID token of a Firebase sign-in that took place after the registration was started. A bearer token
 * that a property backend received earlier therefore cannot add a passkey.
 *
 * Binding a passkey also follows NIST SP 800-63B-4 (§4.1/§6.1):
 * - when the account already has a second factor (a passkey or Firebase MFA), the sign-in that
 *   adds a passkey must have used one: a password alone cannot add a stronger factor;
 * - the holder is always notified ({@see PasskeyNotifier}) after the credential and the proof are
 *   verified and before it is stored; if that fails, nothing is stored, so a passkey never counts
 *   unannounced; removed passkeys are reported too;
 * - after an account recovery the integrating app calls {@see revokeAfterRecovery()}.
 *
 * **A fresh second factor (PK-01).** Deleting a passkey, and adding one to an account that has none,
 * need a fresh second factor. `$firstPasskeyAfterSignIn` (default false) lets an account without a
 * passkey add its first one after a fresh sign-in of any method; deleting always needs the factor.
 *
 * **Once an account has a passkey**, Firebase lets whoever has the password enrol an authenticator
 * of their own, so Firebase multi-factor authentication counts only when the factor the sign-in
 * used was enrolled before the oldest passkey ({@see self::FACTOR_CLOCK_MARGIN_SECONDS}); when the
 * token names no factor, every enrolled one must be that old, and without a readable date it does
 * not count. What counts besides: a passkey sign-in (also a handoff of one) and a proof the
 * application's {@see FactorProofVerifier} accepts. A removal that would move the oldest passkey
 * past a newer factor, or leave none while such a factor exists, is refused.
 *
 * **Automatic passkeys (PK-02)** are off (`$automaticRegistration`). Switched on they still need a
 * factor beside the password (Firebase multi-factor or the {@see FactorProofVerifier}), unless
 * `$automaticWithoutProof` says that the recent password sign-in is proof enough.
 * Whether a failing notifier stops the registration is a setting ({@see __construct()}, `notifier_failure_blocks_registration`, default yes).
 * Registration therefore needs an admin client and a notifier; without them it refuses.
 */
final class FirebasePasskeys
{
    private readonly AccountNames $names;

    private readonly ClockInterface $clock;

    /** How far a Firebase enrolment time and this server's clock may differ. */
    public const FACTOR_CLOCK_MARGIN_SECONDS = 120;

    /** Guesses at the application's factor per account: window in seconds → attempts. */
    private const FACTOR_ATTEMPTS = [900 => 5, 86400 => 20];

    /**
     * @param  RateLimiter|null  $factorLimiter  Counts the calls of `$factorProof` per account, over
     *                                           adding and removing together; required with one.
     */
    public function __construct(
        private readonly PasskeyServer $passkeys,
        private readonly HandoffServer $handoff,
        private readonly CustomTokenIssuer $tokens,
        private readonly IdTokenVerifier $verifier,
        private readonly ?AdminClient $admin = null,
        private readonly int $recentSignInSeconds = 600,
        private readonly ?PasskeyNotifier $notifier = null,
        private readonly bool $checkUserOnSignIn = true,
        ?AccountNames $names = null,
        ?ClockInterface $clock = null,
        private readonly ?ApiKeyUserCheck $apiKeyCheck = null,
        private readonly bool $notifierFailureBlocksRegistration = true,
        private readonly ?FactorProofVerifier $factorProof = null,
        private readonly bool $firstPasskeyAfterSignIn = false,
        private readonly bool $automaticRegistration = false,
        private readonly bool $automaticWithoutProof = false,
        private readonly ?RateLimiter $factorLimiter = null,
    ) {
        if ($factorProof !== null && $factorLimiter === null) {
            throw new InvalidArgumentException('A factor proof needs a rate limiter: its guesses are counted per account.');
        }
        // Custom tokens and the admin calls of the hub are for the project's users, not a tenant's.
        if ($verifier->tenantId() !== null) {
            throw FirebaseException::configuration('The passkey hub does not support Identity Platform tenants; verify tenant tokens with the middleware only.');
        }
        $this->clock = $clock ?? new NativeClock;
        $this->names = $names ?? new AccountNames;
        if ($recentSignInSeconds < 60 || $recentSignInSeconds > 3600) {
            throw new InvalidArgumentException('The recent sign-in window must be 60 to 3600 seconds.');
        }
        if ($tokens->projectId() !== $verifier->projectId()) {
            throw new InvalidArgumentException('The service account and the token verifier belong to different Firebase projects.');
        }
    }

    /**
     * The signed-in Firebase user of an `Authorization` header value (`Bearer <ID token>`).
     *
     * @throws FirebaseException
     */
    public function identify(?string $authorization): FirebaseIdentity
    {
        if ($authorization === null || preg_match('/^Bearer ([A-Za-z0-9._-]+)$/', trim($authorization), $match) !== 1) {
            throw FirebaseException::invalidToken('no bearer token');
        }

        $identity = $this->verifier->verify($match[1]);
        $this->requireActive($identity, $match[1]);

        return $identity;
    }

    /**
     * Fail closed: a revoked, disabled or deleted user is refused on every signed-in route, not only
     * at sign-in (X33). Asks Firebase (service account first, else the Web API key); a failure to
     * ask answers 503, never "fine". Without either credential nothing can be asked: the hub then
     * trusts the token until it expires (at most an hour), which `docs/security.md` lists.
     */
    private function requireActive(FirebaseIdentity $identity, string $idToken): void
    {
        if ($this->admin !== null) {
            $active = $this->admin->isActive($identity);
        } elseif ($this->apiKeyCheck !== null) {
            $active = $this->apiKeyCheck->isActive($idToken, $identity);
        } else {
            return;
        }
        if (! $active) {
            throw FirebaseException::invalidToken('revoked, disabled or deleted');
        }
    }

    /**
     * Starts adding a passkey. The answer's `proof` says what {@see finishRegistration()} needs:
     * `{method: "passkey", ceremony, publicKey}` (sign this confirmation with an existing passkey of
     * the account, of any purpose) or `{method: "reauthentication"}` (sign in to Firebase again, then
     * send that ID token).
     *
     * @param  string|null  $name  The account name the client asks for in the passkey prompt
     *                             (`user.name`); see {@see AccountNames} for when it is taken.
     * @param  string|null  $displayName  Likewise `user.displayName`.
     * @param  string|null  $purpose  What the passkey is for (L19): each purpose gets its own `user.id`.
     */
    public function beginRegistration(FirebaseIdentity $identity, ?string $name = null, ?string $displayName = null, ?string $purpose = null): Ceremony
    {
        $this->requireRegistration();
        $this->requireRecent($identity);
        $this->requireBindingAllowed($identity);
        // Refused at the start when nothing the person can still send would ever count (PK-01).
        if (! $identity->isMultiFactor() && ! $this->firstPasskeyAfterSignIn && $this->factorProof === null
            && $this->passkeys->passkeys($identity->uid) === []) {
            throw FirebaseException::secondFactorRequired();
        }
        $user = $this->names->user($identity, $name, $displayName);

        return $this->beginWithProof($identity, $user, $purpose);
    }

    /**
     * Starts an automatic passkey (WebAuthn conditional create) right after a password sign-in: the
     * browser makes it without a prompt. Allowed only for an account without any passkey, and only within
     * {@see self::AUTOMATIC_WINDOW_SECONDS} of a Firebase password sign-in; that sign-in is the proof, so the
     * answer's `proof` is `{method: "none"}`. The holder is told by mail as for every new passkey.
     * Off unless the deployment switched it on, and then only with a second factor beside the password
     * unless it chose to do without (see the class comment).
     *
     * @throws FirebaseException `reauthentication_required` when the sign-in was not a recent password sign-in
     * @throws PasskeyException `invalid_request` when the account already has a passkey
     */
    public function beginAutomaticRegistration(FirebaseIdentity $identity, ?string $name = null, ?string $displayName = null, ?string $purpose = null): Ceremony
    {
        $this->requireRegistration();
        $this->requireAutomaticEnabled($identity);
        $this->requireRecentPassword($identity);
        $this->requireBindingAllowed($identity);
        if ($this->passkeys->passkeys($identity->uid) !== []) {
            throw PasskeyException::invalidRequest('An automatic passkey is only offered to an account without passkeys.');
        }
        $user = $this->names->user($identity, $name, $displayName);

        return $this->passkeys->beginRegistration($user, ['proof' => 'password', 'authTime' => $identity->effectiveAuthTime()], $purpose, true)
            ->withProof(['method' => 'none']);
    }

    /**
     * Refused before anything else when the switch is off, or when no proof beside the password can
     * ever come (the verifier is asked only at the finish, so that a single-use proof is not spent).
     */
    private function requireAutomaticEnabled(FirebaseIdentity $identity): void
    {
        if (! $this->automaticRegistration
            || (! $this->automaticWithoutProof && $identity->secondFactor === null && $this->factorProof === null)) {
            throw PasskeyException::automaticRegistrationRefused();
        }
    }

    /** How long after a password sign-in an automatic passkey may be made (Chrome: right after the sign-in). */
    public const AUTOMATIC_WINDOW_SECONDS = 300;

    private function requireRecentPassword(FirebaseIdentity $identity): void
    {
        // Only a Firebase password token of this browser itself: a handoff or custom token never counts.
        if ($identity->loginMethod() !== null || $identity->method() !== 'password'
            || ! $identity->isRecent(self::AUTOMATIC_WINDOW_SECONDS)) {
            throw FirebaseException::reauthenticationRequired();
        }
    }

    private function beginWithProof(FirebaseIdentity $identity, PasskeyUser $user, ?string $purpose): Ceremony
    {
        if ($this->passkeys->passkeys($identity->uid) !== []) {
            $confirmation = $this->passkeys->beginConfirmation($identity->uid);
            $ceremony = $this->passkeys->beginRegistration($user, [
                'proof' => 'passkey',
                'confirmation' => hash('sha256', $confirmation->id),
            ], $purpose);

            return $ceremony->withProof(['method' => 'passkey', 'ceremony' => $confirmation->id, 'publicKey' => $confirmation->publicKey]);
        }

        return $this->passkeys->beginRegistration($user, ['proof' => 'reauthentication'], $purpose)
            ->withProof(['method' => 'reauthentication']);
    }

    /**
     * Verifies the proof and the registration, stores the passkey and notifies the account holder.
     *
     * @param  array<array-key, mixed>  $credential
     * @param  array<array-key, mixed>  $proof  `{ceremony, credential}` (an `AuthenticationResponseJSON`
     *                                          for the confirmation) or `{idToken}`, as asked by
     *                                          {@see beginRegistration()}.
     *
     * @throws FirebaseException `reauthentication_required` when the proof is missing, of the wrong
     *                           kind, of another user, or of a sign-in before the registration began
     * @throws PasskeyException `invalid_passkey` when the confirmation does not verify
     */
    public function finishRegistration(FirebaseIdentity $identity, string $ceremonyId, array $credential, ?string $name = null, array $proof = []): StoredPasskey
    {
        $this->requireRegistration();
        $this->requireRecent($identity);
        $this->requireBindingAllowed($identity);
        $proven = '';
        $authorize = function (array $context, int $startedAt) use ($identity, $proof, &$proven): void {
            $proven = $this->checkProof($identity, $context, $startedAt, $proof);
        };
        // The holder is told before the passkey is stored: if the notice cannot be handed over,
        // nothing is stored, so no passkey ever signs in unannounced. (If storing then fails, the
        // holder got a notice for a passkey that does not exist; that errs on the safe side.)
        $beforeStore = function (StoredPasskey $passkey) use ($identity, $proof, &$proven): void {
            // Checked again: a factor may have been added between begin and finish.
            [$notifier, $needsProof] = $this->requireBindingAllowed($identity);
            if ($needsProof && ! $this->factorAccepted($identity, FactorProofVerifier::REGISTER, null, $proof)) {
                throw FirebaseException::secondFactorRequired();
            }
            if ($proven !== 'password-automatic') {
                $this->requireFactorForFirstPasskey($identity, $proven, $proof);
            } elseif (! $this->automaticWithoutProof && ($identity->secondFactor === null || $this->factorProof !== null)
                && ! $this->factorAccepted($identity, FactorProofVerifier::REGISTER, null, $proof)) {
                throw PasskeyException::automaticRegistrationRefused();
            }
            try {
                $notifier->passkeyAdded($identity->uid, $passkey, $proven);
            } catch (Throwable $failure) {
                if ($this->notifierFailureBlocksRegistration) {
                    throw FirebaseException::unavailable('notification', $failure);
                }
                // P28: the application chose that a mail outage does not stop a person from adding a
                // passkey. Only the exception class is logged: no address, no uid, no message.
                error_log('passkey hub: the notice of a new passkey could not be delivered ('.$failure::class.'); the passkey is stored');
            }
        };
        // The prompt's texts were fixed when the ceremony began; here only the uid counts.
        $passkey = $this->passkeys->finishRegistration($ceremonyId, $credential, new PasskeyUser($identity->uid, $identity->uid, $identity->uid), $name, $authorize, $beforeStore);
        // Two parallel finishes on an account without a passkey could both have passed the check.
        // Whoever did not confirm with an existing passkey removes their own, whatever the order:
        // the creation times are set before the holder is told and say nothing about which was
        // stored first, and a second factor of the session is no passkey of the holder (PK-01).
        if ($proven !== 'passkey') {
            if (count($this->passkeys->passkeys($identity->uid)) > 1) {
                $this->passkeys->delete($identity->uid, $passkey->id());
                throw FirebaseException::secondFactorRequired();
            }
        }

        return $passkey;
    }

    /**
     * @param  array<string, mixed>  $context
     * @param  array<array-key, mixed>  $proof
     * @return string how the person proved themselves
     */
    private function checkProof(FirebaseIdentity $identity, array $context, int $startedAt, array $proof): string
    {
        $demanded = $context['proof'] ?? null;
        if ($demanded === 'passkey') {
            $ceremony = $proof['ceremony'] ?? null;
            $credential = $proof['credential'] ?? null;
            if (! is_string($ceremony) || ! is_array($credential) || ! is_string($context['confirmation'] ?? null)
                || ! hash_equals($context['confirmation'], hash('sha256', $ceremony))) {
                throw FirebaseException::reauthenticationRequired();
            }
            $this->passkeys->finishConfirmation($ceremony, $credential, $identity->uid);

            return 'passkey';
        }
        if ($demanded === 'reauthentication') {
            $token = $proof['idToken'] ?? null;
            if (! is_string($token) || $token === '') {
                throw FirebaseException::reauthenticationRequired();
            }
            try {
                $fresh = $this->verifier->verify($token);
            } catch (FirebaseException) {
                throw FirebaseException::reauthenticationRequired();
            }
            if (! hash_equals($identity->uid, $fresh->uid) || $fresh->effectiveAuthTime() < $startedAt) {
                throw FirebaseException::reauthenticationRequired();
            }

            return $fresh->secondFactor !== null ? 'reauthentication-mfa' : 'reauthentication';
        }

        if ($demanded === 'password') {
            // Automatic passkey: the request itself must still come from that same recent password sign-in.
            $this->requireAutomaticEnabled($identity);
            $this->requireRecentPassword($identity);
            if ($identity->effectiveAuthTime() !== ($context['authTime'] ?? null)) {
                throw FirebaseException::reauthenticationRequired();
            }
            if ($this->passkeys->passkeys($identity->uid) !== []) {
                throw PasskeyException::invalidRequest('An automatic passkey is only offered to an account without passkeys.');
            }

            return 'password-automatic';
        }
        // A ceremony started without a demand (by another caller of PasskeyServer) is not accepted here.
        throw PasskeyException::ceremonyExpired();
    }

    /**
     * Revokes every passkey of `$uid` after an account recovery (password reset, support
     * recovery), and tells the holder once. Call it from the recovery flow before the new session
     * is handed out. Returns how many passkeys were removed.
     */
    public function revokeAfterRecovery(string $uid): int
    {
        $count = $this->removeAll($uid, false);
        if ($this->notifier !== null) {
            $this->notifier->passkeysRevoked($uid, $count);
        }

        return $count;
    }

    /**
     * The uid a presented sign-in answer belongs to, or null; see
     * {@see PasskeyServer::accountOfCredential()}. The hub itself no longer limits on it.
     *
     * @param  array<array-key, mixed>  $credential
     */
    public function accountOfCredential(array $credential): ?string
    {
        return $this->passkeys->accountOfCredential($credential);
    }

    /**
     * Starts a sign-in. Without an identity every discoverable passkey of the relying party may
     * answer. With one (re-confirmation of a signed-in member, L18) `allowCredentials` lists that
     * member's passkeys, never empty, and an assertion of another member's passkey is refused.
     *
     * @param  string|null  $purpose  Limits the passkeys to those of one purpose (L19).
     */
    public function beginSignIn(?FirebaseIdentity $identity = null, ?string $purpose = null): Ceremony
    {
        return $this->passkeys->beginAuthentication($identity?->uid, $purpose);
    }

    /**
     * Verifies a passkey sign-in and mints the custom token. With an admin client, a uid that no
     * longer exists in Firebase is refused and its passkeys are removed: otherwise Firebase would
     * create a new, empty user for the old uid.
     *
     * @param  array<array-key, mixed>  $credential
     */
    public function finishSignIn(string $ceremonyId, array $credential): CustomTokenGrant
    {
        $result = $this->passkeys->finishAuthentication($ceremonyId, $credential);
        if ($this->admin !== null && $this->checkUserOnSignIn) {
            $user = $this->admin->lookup($result->userId);
            if ($user === null) {
                $this->deleteUser($result->userId);
                // The passkey is gone now: the client may tell its provider so.
                throw PasskeyException::invalidPasskey(null, true);
            }
            if ($user['disabled']) {
                throw PasskeyException::invalidPasskey();
            }
        }

        // The moment of the assertion travels in the token, so that recency checks use it and not
        // the (later) moment the app exchanges its custom token (L24).
        return $this->grant($result->userId, [
            'login_method' => 'passkey',
            'login_mfa' => true,
            'login_auth_time' => $this->clock->now()->getTimestamp(),
        ]);
    }

    /**
     * Input for WebAuthn's Signal API for a Firebase user (see {@see PasskeyServer::signals()}).
     *
     * @param  string|null  $purpose  The purpose whose user handle is signalled (L19).
     * @return array{rpId: string, userId: string, allAcceptedCredentialIds: list<string>}
     */
    public function signals(string $uid, ?string $purpose = null): array
    {
        return $this->passkeys->signals($uid, $purpose);
    }

    /**
     * What the passkey list hands the client for the Signal API: {@see signals()} and, when the
     * server itself decides the prompt's texts ({@see AccountNames::forSignal()}), the account's
     * current `name` and `displayName` for `signalCurrentUserDetails`. Without them the client only
     * signals the accepted passkeys, so it never overwrites a name the client chose itself or
     * reveals an e-mail address the deployment keeps out of the prompt.
     *
     * @return array{rpId: string, userId: string, allAcceptedCredentialIds: list<string>, name?: string, displayName?: string}
     */
    public function accountSignal(FirebaseIdentity $identity, ?string $purpose = null): array
    {
        $signal = $this->passkeys->signals($identity->uid, $purpose);
        $user = $this->names->forSignal($identity);
        if ($user !== null) {
            $signal['name'] = $user->name;
            $signal['displayName'] = $user->displayName;
        }

        return $signal;
    }

    /** @return list<StoredPasskey> */
    public function passkeys(FirebaseIdentity $identity, ?string $purpose = null): array
    {
        return $this->passkeys->passkeysForPurpose($identity->uid, $purpose);
    }

    public function rename(FirebaseIdentity $identity, string $id, string $name): StoredPasskey
    {
        return $this->passkeys->rename($identity->uid, $id, $name);
    }

    /**
     * Removes one of the account's passkeys. Needs a recent sign-in **and** a fresh second factor
     * (PK-01): a passkey sign-in (also a handoff of one), Firebase multi-factor authentication with
     * a factor older than the account's first passkey, or a `$proof` the {@see FactorProofVerifier}
     * accepts.
     *
     * @param  array<array-key, mixed>  $proof  handed to the verifier
     *
     * @throws FirebaseException `second_factor_required` without such a factor
     * @throws PasskeyException `not_found` for a passkey that is not the account's
     */
    public function delete(FirebaseIdentity $identity, string $id, array $proof = []): void
    {
        $this->requireRecent($identity);
        // Only an existing passkey of this account: a single-use proof is not spent on a wrong ID.
        $all = $this->passkeys->passkeys($identity->uid);
        $rest = array_values(array_filter($all, static fn (StoredPasskey $p): bool => $p->id() !== $id));
        if (count($rest) === count($all)) {
            throw PasskeyException::notFound();
        }
        // Without an admin client the factors are unknown, so none of them counts.
        $factors = $this->admin === null ? [] : ($this->admin->lookup($identity->uid)['factors'] ?? []);
        $accepted = $identity->signedInWithHubPasskey() || $this->factorPredates($identity, $factors, $all);
        if (! $accepted && $this->factorProof === null) {
            throw FirebaseException::secondFactorRequired();
        }
        // Checked before a single-use proof is spent.
        foreach ($factors as $factor) {
            if (! self::predates($factor, $all) && self::predates($factor, $rest)) {
                throw FirebaseException::newerSecondFactor();
            }
        }
        if (! $accepted && ! $this->factorAccepted($identity, FactorProofVerifier::DELETE, $id, $proof)) {
            throw FirebaseException::secondFactorRequired();
        }
        $this->passkeys->delete($identity->uid, $id);
        $this->notifyRemoved($identity->uid, $id);
    }

    /**
     * An account without a passkey is what a password alone must not be able to fill again (PK-01).
     *
     * @param  array<array-key, mixed>  $proof
     */
    private function requireFactorForFirstPasskey(FirebaseIdentity $identity, string $proven, array $proof): void
    {
        if ($this->passkeys->passkeys($identity->uid) !== []) {
            // Stored since this registration began without one: it was never confirmed with it.
            if ($proven !== 'passkey') {
                throw FirebaseException::secondFactorRequired();
            }

            return;
        }
        // With a verifier its proof alone counts: anyone with the password can enrol a Firebase
        // factor on an account without a passkey.
        if ($this->factorProof === null
            && ($this->firstPasskeyAfterSignIn || $identity->isMultiFactor() || $proven === 'reauthentication-mfa')) {
            return;
        }
        if (! $this->factorAccepted($identity, FactorProofVerifier::REGISTER, null, $proof)) {
            throw FirebaseException::secondFactorRequired();
        }
    }

    /**
     * @param  FactorProofVerifier::REGISTER|FactorProofVerifier::DELETE  $action
     * @param  array<array-key, mixed>  $proof
     */
    private function factorAccepted(FirebaseIdentity $identity, string $action, ?string $credentialId, array $proof): bool
    {
        // Nothing to check: not counted as a guess. At the registration the hub's own fields are not
        // the application's proof.
        $own = $action === FactorProofVerifier::REGISTER
            ? array_diff_key($proof, ['idToken' => true, 'ceremony' => true, 'credential' => true])
            : $proof;
        if ($this->factorProof === null || $own === []) {
            return false;
        }
        // Only a signed-in caller of this account gets here, and a passkey never does: a stranger
        // cannot use up the count, and the holder's passkey does not depend on it.
        foreach (self::FACTOR_ATTEMPTS as $window => $limit) {
            if ($this->factorLimiter?->attempt("factor-proof:{$window}:{$identity->uid}", $limit, $window) === false) {
                throw FirebaseException::tooManyRequests($this->factorRetryAfter($identity->uid, $window));
            }
        }
        try {
            return $this->factorProof->verify($identity, $action, $credentialId, $proof);
        } catch (FirebaseException|PasskeyException $refusal) {
            throw $refusal;
        } catch (Throwable $failure) {
            throw FirebaseException::unavailable('factor proof', $failure);
        }
    }

    /** The wait until both counters are open again; without a limiter that knows, the refused window. */
    private function factorRetryAfter(string $uid, int $refused): int
    {
        if (! $this->factorLimiter instanceof RetryAfterRateLimiter) {
            return $refused;
        }
        $wait = 1;
        foreach (self::FACTOR_ATTEMPTS as $window => $limit) {
            $wait = max($wait, $this->factorLimiter->retryAfter("factor-proof:{$window}:{$uid}", $limit, $window));
        }

        return $wait;
    }

    private function notifyRemoved(string $uid, string $id): void
    {
        try {
            $this->notifier?->passkeyRemoved($uid, $id);
        } catch (Throwable $failure) {
            error_log('passkey hub: removal notification failed: '.$failure::class.': '.$failure->getMessage());
        }
    }

    /** Browser side of the desktop handoff; returns the loopback address. */
    public function authorizeHandoff(FirebaseIdentity $identity, string $challenge, int $port, string $state): string
    {
        $this->requireRecent($identity);

        return $this->handoff->authorize($identity->uid, $challenge, $port, $state, [
            // `passkey` in a handoff means a passkey of this hub, never one of another provider.
            'via' => $identity->signInProvider === 'passkey' ? 'firebase:passkey' : $identity->method(),
            'mfa' => $identity->isMultiFactor(),
            'authTime' => $identity->effectiveAuthTime(),
        ]);
    }

    public function exchangeHandoff(string $code, string $codeVerifier): CustomTokenGrant
    {
        $grant = $this->handoff->exchange($code, $codeVerifier);
        if ($this->admin !== null) {
            // Between the browser's approval and this exchange the user may have been deleted,
            // disabled or revoked; a custom token would otherwise create a new empty user (X33).
            $user = $this->admin->lookup($grant->userId);
            $approvedAt = $grant->context['authTime'] ?? null;
            if ($user === null || $user['disabled']
                || ($user['validSince'] !== null && (! is_int($approvedAt) || $approvedAt < $user['validSince']))) {
                throw FirebaseException::invalidToken('handoff user revoked, disabled or deleted');
            }
        }
        $via = is_string($grant->context['via'] ?? null) ? substr($grant->context['via'], 0, 64) : 'unknown';

        return $this->grant($grant->userId, [
            'login_method' => 'handoff',
            'login_via' => $via,
            'login_mfa' => ($grant->context['mfa'] ?? false) === true,
            // The browser sign-in time travels along, so recency checks keep using it (SR-6).
            'login_auth_time' => is_int($grant->context['authTime'] ?? null) ? $grant->context['authTime'] : 0,
        ]);
    }

    /** Removes every passkey of a Firebase user; call it when the user is deleted. Returns the count. */
    public function deleteUser(string $uid): int
    {
        return $this->removeAll($uid, true);
    }

    private function removeAll(string $uid, bool $notifyEach): int
    {
        $count = 0;
        foreach ($this->passkeys->passkeys($uid) as $passkey) {
            try {
                $this->passkeys->delete($uid, $passkey->id());
                if ($notifyEach) {
                    $this->notifyRemoved($uid, $passkey->id());
                }
                $count++;
            } catch (PasskeyException) {
                // Removed concurrently: the goal is reached either way.
            }
        }

        return $count;
    }

    /** @param array<string, scalar> $claims */
    private function grant(string $uid, array $claims): CustomTokenGrant
    {
        return new CustomTokenGrant($uid, $this->tokens->issue($uid, $claims), $this->tokens->ttlSeconds());
    }

    /**
     * Refuses a passkey registration that 800-63B-4 does not allow. Returns the notifier, and
     * whether the application's factor proof must still accept the request (at the finish).
     *
     * @return array{PasskeyNotifier, bool}
     *
     * @throws FirebaseException
     */
    private function requireBindingAllowed(FirebaseIdentity $identity): array
    {
        if ($this->admin === null || $this->notifier === null) {
            throw FirebaseException::configuration('Passkey registration needs an admin client and a notifier.');
        }
        // Always asked, also for a multi-factor sign-in: a deleted or disabled user adds nothing (X33).
        $user = $this->admin->lookup($identity->uid);
        if ($user === null || $user['disabled'] || ($user['validSince'] !== null && $identity->authTime < $user['validSince'])) {
            throw FirebaseException::invalidToken('user missing, disabled or revoked');
        }
        // Firebase lets an unverified e-mail account exist and later overwrites its credentials when
        // a trusted provider verifies the same address; a passkey in this store would survive that
        // (pre-account hijacking, X36). An account without an address has nothing to claim.
        if ($identity->email !== null && ! $identity->emailVerified) {
            throw FirebaseException::emailNotVerified();
        }
        $passkeys = $this->passkeys->passkeys($identity->uid);
        if ($passkeys === []) {
            if (! $identity->isMultiFactor() && $user['mfa']) {
                throw FirebaseException::secondFactorRequired();
            }

            return [$this->notifier, false];
        }
        if ($identity->signedInWithHubPasskey() || $this->factorPredates($identity, $user['factors'], $passkeys)) {
            return [$this->notifier, false];
        }
        // A Firebase factor that is too new does not count by itself; the application's can.
        if ($identity->secondFactor !== null && $this->factorProof !== null) {
            return [$this->notifier, true];
        }
        throw FirebaseException::secondFactorRequired();
    }

    /**
     * True when this sign-in used a Firebase second factor that was enrolled before the oldest
     * passkey; when the token names no factor, every enrolled factor must have been.
     *
     * @param  list<array{id: ?string, enrolledAt: ?int}>  $factors
     * @param  list<StoredPasskey>  $passkeys
     */
    private function factorPredates(FirebaseIdentity $identity, array $factors, array $passkeys): bool
    {
        if ($identity->secondFactor === null) {
            return false;
        }
        $used = $identity->secondFactorId();
        if ($used !== null) {
            $factors = array_values(array_filter($factors, static fn (array $f): bool => $f['id'] === $used));
        }
        foreach ($factors as $factor) {
            if (! self::predates($factor, $passkeys)) {
                return false;
            }
        }

        return $factors !== [];
    }

    /**
     * Whether the factor is older than every one of the passkeys; with none there is nothing to be
     * older than.
     *
     * @param  array{id: ?string, enrolledAt: ?int}  $factor
     * @param  list<StoredPasskey>  $passkeys
     */
    private static function predates(array $factor, array $passkeys): bool
    {
        foreach ($passkeys as $passkey) {
            if ($factor['enrolledAt'] === null
                || $factor['enrolledAt'] > $passkey->createdAt->getTimestamp() - self::FACTOR_CLOCK_MARGIN_SECONDS) {
                return false;
            }
        }

        return true;
    }

    private function requireRecent(FirebaseIdentity $identity): void
    {
        if (! $identity->isRecent($this->recentSignInSeconds)) {
            throw FirebaseException::reauthenticationRequired();
        }
    }

    /** Before the recency check, so that nobody is asked to sign in again for something that is off. */
    private function requireRegistration(): void
    {
        if (! $this->passkeys->registrationEnabled()) {
            throw PasskeyException::registrationDisabled();
        }
    }
}
