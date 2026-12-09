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
    list(): Promise<PasskeySummary[]>;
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
