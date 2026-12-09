import { type AutofillOptions, type AutofillOutcome, type HandoffRequest, type ListInput, type ReconfirmInput, type RegisterInput } from './client.js';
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
     * Adds a passkey to the signed-in Firebase user. Needs a recent sign-in; otherwise it fails with
     * a `PasskeyError` for which {@link isReauthenticationRequired} is true: re-authenticate with
     * Firebase (or sign in with a passkey) and try again.
     */
    register(input?: RegisterInput): Promise<PasskeySummary>;
    list(input?: ListInput): Promise<PasskeySummary[]>;
    rename(id: string, name: string): Promise<PasskeySummary>;
    /** Removes a passkey. Needs a recent sign-in, like {@link register}. */
    remove(id: string): Promise<void>;
    /** Browser page of the desktop/Android handoff: returns the loopback URL to navigate to. */
    authorizeHandoff(request: HandoffRequest): Promise<string>;
}
/** Reads `{ firebase: { customToken } }` from a hub answer. */
export declare function customTokenFrom(answer: unknown): string;
/** True when the hub asks for a fresh sign-in before this action. */
export declare function isReauthenticationRequired(error: unknown): boolean;
export declare function createFirebasePasskeys<A extends FirebaseAuthLike, C>(options: FirebasePasskeysOptions<A, C>): FirebasePasskeys<C>;
/**
 * Exchanges the signed-in user's ID token for the application's own session (step F6 of the
 * design): `POST url` with the ID token as bearer. Resolves with the server's JSON answer.
 */
export declare function exchangeIdToken<T = unknown>(url: string, user: FirebaseUserLike, init?: {
    fetch?: typeof fetch;
    headers?: Record<string, string>;
    credentials?: RequestCredentials;
}): Promise<T>;
