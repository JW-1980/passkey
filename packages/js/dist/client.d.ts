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
/**
 * A handoff request from the address of the approval page: from the desktop app (`port`, loopback)
 * or from a web client the server knows by name (`client`). Exactly one of the two.
 */
export type HandoffRequest = {
    /** PKCE S256 challenge of the app that asks to sign in. */
    challenge: string;
    state: string;
} & ({
    /** Loopback port the desktop app listens on. */
    port: number;
    client?: never;
} | {
    /** Name of a web client of the server's `passkey.handoff.clients`. */
    client: string;
    port?: never;
});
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
    /**
     * Called when the server asks for a fresh sign-in before adding the passkey (`proof.method` =
     * `reauthentication`, the Firebase hub for an account without a passkey): sign the person in
     * again (for Firebase: `reauthenticateWithPopup`/`reauthenticateWithCredential`, which asks for
     * the Firebase second factor when one is enrolled) and resolve with the new ID token. Without it
     * such a registration fails with `serverCode` `reauthentication_required`. An account that
     * already has a passkey confirms with one of them instead (one extra prompt, `proof.method` =
     * `passkey`), and its session must have used a second factor (`second_factor_required`).
     */
    reauthenticate?: () => Promise<string>;
    /**
     * The application's own second factor (for example its authenticator app), added to the `proof` of
     * `register/verify`. The Firebase hub hands it to the server's `FactorProofVerifier`, which is
     * needed to add a passkey to an account without one unless the sign-in used a passkey or Firebase
     * multi-factor.
     */
    factorProof?: Record<string, unknown>;
}
export interface RemoveInput {
    /**
     * The application's own second factor for the server's `FactorProofVerifier`, sent as `proof`.
     * Without it the Firebase hub needs a passkey sign-in (`reconfirm()`) or Firebase multi-factor.
     */
    factorProof?: Record<string, unknown>;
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
/**
 * {@link PasskeyClient.registerAutomatically}: the fields of {@link RegisterInput} that need no prompt.
 * The Firebase hub asks `factorProof` of a password sign-in without a second factor, unless it is
 * set to do without.
 */
export type AutomaticRegisterInput = Pick<RegisterInput, 'name' | 'user' | 'purpose' | 'factorProof'>;
/** How an automatic passkey ended; only `created` stored anything. */
export type AutomaticRegisterOutcome = {
    status: 'created';
    passkey: PasskeySummary;
} | {
    status: 'declined';
} | {
    status: 'unsupported';
};
export interface PasskeyClient {
    isSupported(): Promise<boolean>;
    supportsAutofill(): Promise<boolean>;
    /**
     * Creates a passkey for the signed-in account and stores it at the server. When the server asks
     * for proof first, the person confirms with an existing passkey (one extra prompt) or signs in
     * again through `reauthenticate`, before the new passkey is created.
     */
    register(input?: RegisterInput): Promise<PasskeySummary>;
    /**
     * Automatic passkey (WebAuthn conditional create): call right after a successful password sign-in.
     * The browser's password manager may create a passkey without any prompt; the server allows it only
     * for an account without a passkey, shortly after a password sign-in (the Firebase hub). Quiet by
     * design: resolves with `unsupported` (the browser cannot do it), `declined` (the account does not qualify, or the password manager did
     * not create one, which is the usual outcome) or `created` with the new passkey; only a failure the
     * app should know about rejects. Show the person a short notice after `created`.
     */
    registerAutomatically(input?: AutomaticRegisterInput): Promise<AutomaticRegisterOutcome>;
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
    /** Removes a passkey, then tells the passkey provider which passkeys remain (where supported). */
    remove(id: string, input?: RemoveInput): Promise<void>;
    /**
     * Tells the passkey provider the account's current passkeys and name (WebAuthn Signal API). Call
     * it after the account's name or e-mail address changed. Never rejects because of the signal
     * itself; resolves with whether the platform took both signals.
     */
    signalAccount(): Promise<boolean>;
    /**
     * Browser page of the handoff: asks the server for a single-use code for the signed-in account
     * and returns the URL to send the browser to: the desktop app's loopback address, or the
     * configured `https` address of a web client.
     */
    authorizeHandoff(request: HandoffRequest): Promise<string>;
    /**
     * Browser page of the handoff: the person declined a web client's sign-in. Resolves with the
     * client's configured address that says so (`?error=denied&state=…`); only the server knows it.
     * For the desktop app use `handoffDeniedUrl`.
     */
    denyWebHandoff(request: HandoffRequest): Promise<string>;
}
export declare function createPasskeyClient(options: PasskeyClientOptions): PasskeyClient;
/**
 * Headers for a Laravel cookie session: echoes the `XSRF-TOKEN` cookie as `X-XSRF-TOKEN`.
 * Pass it as `headers` when the passkey routes sit behind the `web` middleware group.
 */
export declare function laravelCsrfHeaders(cookieSource?: () => string): () => Record<string, string>;
