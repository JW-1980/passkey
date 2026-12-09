import type { Authenticator, GetOptions, PasskeySummary } from './types.js';
export interface PasskeyClientOptions {
    /** Where the server's passkey routes live, for example `/passkey` or `https://app.example/passkey`. */
    baseUrl: string;
    authenticator: Authenticator;
    /** Defaults to the global `fetch`. */
    fetch?: typeof fetch;
    /**
     * Extra headers for every request, resolved per request: a CSRF token for cookie sessions
     * (see `laravelCsrfHeaders`), or `Authorization: Bearer …` for token sessions.
     */
    headers?: () => Record<string, string> | Promise<Record<string, string>>;
    /** Cookie policy of `fetch`. Default `same-origin`. */
    credentials?: RequestCredentials;
}
export interface HandoffRequest {
    /** PKCE S256 challenge of the desktop app. */
    challenge: string;
    /** Loopback port the desktop app listens on. */
    port: number;
    state: string;
}
export interface RegisterInput {
    /** The label of the new passkey in the account's list, such as "Laptop" (1–100 characters). */
    name?: string;
    /**
     * What the passkey prompt and the authenticator's picker show for the account. Sent with
     * `register/options`; only a server set up to take it accepts it (Firebase mode with
     * `passkey.firebase.account_name.from_request`), any other refuses with `invalid_request`.
     * At most 64 letters, digits, spaces and `.,'_()&+@-`.
     */
    user?: {
        name: string;
        displayName?: string;
    };
    /**
     * What the passkey is for (L19), such as `hub` or `app-lock`: 1 to 32 lower-case letters, digits,
     * `-` and `_`, starting with a letter. Each purpose has its own `user.id` at the authenticator, so
     * passkeys of different purposes under one relying party never replace each other. Only a server
     * that knows purposes accepts it (the Firebase hub).
     */
    purpose?: string;
}
export interface ReconfirmInput extends GetOptions {
    /** Only passkeys of this purpose may answer (L19). */
    purpose?: string;
}
export interface AutofillOptions {
    /**
     * Ends the request, for example when the page is left or the person types a username instead.
     * An aborted request is not an error: the outcome is `aborted`.
     */
    signal?: AbortSignal;
    /**
     * How long before the server's challenge expires the open request is closed and a new one
     * started, in milliseconds. Default: 15 seconds, or half of the challenge's lifetime when that
     * is shorter.
     */
    refreshMarginMs?: number;
}
/**
 * How a conditional (autofill) sign-in ended. `aborted` and `unsupported` are quiet outcomes, not
 * errors: nothing is shown to the person.
 */
export type AutofillOutcome<T> = {
    status: 'signed_in';
    result: T;
} | {
    status: 'aborted';
} | {
    status: 'unsupported';
};
export interface ListInput {
    /** Only the passkeys of this purpose (L19); without it every passkey of the account. */
    purpose?: string;
}
export interface PasskeyClient {
    isSupported(): Promise<boolean>;
    supportsAutofill(): Promise<boolean>;
    /** Creates a passkey for the signed-in account and stores it at the server. */
    register(input?: RegisterInput): Promise<PasskeySummary>;
    /**
     * Signs in with a passkey. Resolves with the server's own answer to a successful sign-in (what
     * that holds is the app's choice: a redirect, a token, a next step such as a second factor).
     * When the server refuses after the person chose a passkey, the `PasskeyError` carries that
     * passkey's `credentialId`.
     */
    signIn<T = unknown>(options?: GetOptions): Promise<T>;
    /**
     * Re-confirms the signed-in account with one of its own passkeys (L18): the request carries the
     * client's `Authorization` header, so the server lists only that account's passkeys, never an
     * empty list, and refuses an answer of anyone else's passkey. Fails with a `server` error
     * (`unauthenticated`) when the client has no `Authorization` header to send.
     */
    reconfirm<T = unknown>(input?: ReconfirmInput): Promise<T>;
    /**
     * Conditional mediation (L17): while the page shows a field with `autocomplete="username webauthn"`
     * the browser offers the person's passkeys in it, without a modal prompt. Resolves when the person
     * chooses one and the server accepts it, with the same answer as {@link signIn}. Close it with the
     * signal; that ends quietly (`aborted`). The request is closed and renewed before the server's
     * challenge expires, and once more when the server says the challenge expired after all
     * (`ceremony_expired`), so a page left open for hours still works. Without browser support the
     * outcome is `unsupported`. Never sends the client's `Authorization` header.
     */
    signInWithAutofill<T = unknown>(options?: AutofillOptions): Promise<AutofillOutcome<T>>;
    list(input?: ListInput): Promise<PasskeySummary[]>;
    rename(id: string, name: string): Promise<PasskeySummary>;
    remove(id: string): Promise<void>;
    /**
     * Browser page of the desktop handoff: asks the server for a single-use code for the signed-in
     * account and returns the loopback URL to send the browser to.
     */
    authorizeHandoff(request: HandoffRequest): Promise<string>;
}
export declare function createPasskeyClient(options: PasskeyClientOptions): PasskeyClient;
/**
 * Headers for a Laravel cookie session: echoes the `XSRF-TOKEN` cookie as `X-XSRF-TOKEN`.
 * Pass it as `headers` when the passkey routes sit behind the `web` middleware group.
 */
export declare function laravelCsrfHeaders(cookieSource?: () => string): () => Record<string, string>;
