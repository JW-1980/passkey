import { type AutofillOptions, type AutofillOutcome, type AutomaticRegisterInput, type AutomaticRegisterOutcome, type HandoffRequest, type ListInput, type ReconfirmInput, type RemoveInput, type RegisterInput } from './client.js';
import type { Authenticator, GetOptions, PasskeySummary } from './types.js';
/** The part of a Firebase `User` this module uses (structural, so the SDK is not bundled here). */
export interface FirebaseUserLike {
    readonly uid: string;
    getIdToken(forceRefresh?: boolean): Promise<string>;
}
/** The part of a Firebase `Auth` this module uses. */
export interface FirebaseAuthLike {
    readonly currentUser: FirebaseUserLike | null;
}
export interface FirebasePasskeysOptions<A extends FirebaseAuthLike, C> {
    /** The Firebase `Auth` instance (`getAuth(app)`). */
    auth: A;
    /** Firebase's `signInWithCustomToken` from `firebase/auth`. */
    signInWithCustomToken: (auth: A, customToken: string) => Promise<C>;
    /** The hub's passkey routes, for example `https://login.example.nl/passkey`. */
    hubUrl: string;
    authenticator: Authenticator;
    fetch?: typeof fetch;
}
export interface FirebasePasskeys<C> {
    isSupported(): Promise<boolean>;
    supportsAutofill(): Promise<boolean>;
    /**
     * Signs in with a passkey: the hub verifies it and answers a custom token, which is exchanged at
     * Firebase. Resolves with Firebase's `UserCredential`.
     */
    signIn(options?: GetOptions): Promise<C>;
    /**
     * Re-confirms the signed-in user with one of their own passkeys (L18) and exchanges the hub's
     * fresh custom token at Firebase, so the session's sign-in time is renewed. Another member's
     * passkey is refused. Needs a signed-in user.
     */
    reconfirm(input?: ReconfirmInput): Promise<C>;
    /**
     * Conditional mediation (L17), see `PasskeyClient.signInWithAutofill`: resolves with the
     * `UserCredential` once the person picks a passkey in the autofill, or quietly with `aborted` or
     * `unsupported`.
     */
    signInWithAutofill(options?: AutofillOptions): Promise<AutofillOutcome<C>>;
    /**
     * Adds a passkey to the signed-in Firebase user. Needs a recent sign-in and proof inside the
     * request: a user who already has a passkey confirms with it (one extra prompt), and the session
     * must have used a second factor (otherwise {@link isSecondFactorRequired} is true); a user
     * without one is signed in again through `input.reauthenticate`, which must resolve with the new
     * ID token (for example `reauthenticateWithPopup(user, provider)` followed by
     * `user.getIdToken()`). Otherwise it fails with a `PasskeyError` for which
     * {@link isReauthenticationRequired} is true.
     */
    register(input?: RegisterInput): Promise<PasskeySummary>;
    /**
     * Automatic passkey right after a Firebase **password** sign-in (WebAuthn conditional create), see
     * `PasskeyClient.registerAutomatically`. The hub allows it within five minutes of that sign-in and
     * only for a user without a passkey; it mails the holder as for every new passkey.
     */
    registerAutomatically(input?: AutomaticRegisterInput): Promise<AutomaticRegisterOutcome>;
    list(input?: ListInput): Promise<PasskeySummary[]>;
    rename(id: string, name: string): Promise<PasskeySummary>;
    /**
     * Removes a passkey. Needs a recent sign-in **and** a fresh second factor: a passkey
     * (`reconfirm()` first), Firebase multi-factor, or `factorProof` for the server's own
     * `FactorProofVerifier`. Otherwise the hub answers `second_factor_required`. With
     * `newer_second_factor` a Firebase factor added after the account's first passkey has to be
     * removed before this passkey can go.
     */
    remove(id: string, input?: RemoveInput): Promise<void>;
    /** Sends the user's passkeys and name to the passkey provider (Signal API); call after a rename. */
    signalAccount(): Promise<boolean>;
    /** Browser page of the desktop/Android handoff: returns the loopback URL to navigate to. */
    authorizeHandoff(request: HandoffRequest): Promise<string>;
}
/** Reads `{ firebase: { customToken } }` from a hub answer. */
export declare function customTokenFrom(answer: unknown): string;
/** True when the hub asks for a fresh sign-in before this action. */
export declare function isReauthenticationRequired(error: unknown): boolean;
/**
 * True when the hub refuses to add a passkey because the account already has a second factor (a
 * passkey or Firebase MFA) and this session did not use one (NIST SP 800-63B-4): sign in with a
 * passkey or with the Firebase second factor, then try again.
 */
export declare function isSecondFactorRequired(error: unknown): boolean;
/**
 * True when the hub refuses to add a passkey because the account's e-mail address is not verified
 * (`email_not_verified`): ask the person to verify the address, sign in again, then retry.
 */
export declare function isEmailNotVerified(error: unknown): boolean;
export declare function createFirebasePasskeys<A extends FirebaseAuthLike, C>(options: FirebasePasskeysOptions<A, C>): FirebasePasskeys<C>;
/**
 * Exchanges the signed-in user's ID token for the application's own session (step F6 of the
 * design): `POST url` with the ID token as bearer. Resolves with the server's JSON answer. Only over
 * https (or http to this computer), and a redirect is never followed.
 */
export declare function exchangeIdToken<T = unknown>(url: string, user: FirebaseUserLike, init?: {
    fetch?: typeof fetch;
    headers?: Record<string, string>;
    credentials?: RequestCredentials;
}): Promise<T>;
