import type { ListInput, RegisterInput } from './client.js';
import type { Authenticator, PasskeySummary } from './types.js';
/**
 * Tauri's `invoke`. The default is the global one of the webview
 * (`window.__TAURI_INTERNALS__.invoke`), so this module does not depend on `@tauri-apps/api`;
 * an application may pass `invoke` of `@tauri-apps/api/core` instead.
 */
export type TauriInvoke = (command: string, args?: Record<string, unknown>) => Promise<unknown>;
/** What works on this device. */
export interface TauriPasskeySupport {
    /** The platform's own passkeys can be used (`signIn`, `register`): Android 9 and later. */
    native: boolean;
    /** A sign-in through the system browser is configured (`signInWithBrowser`). */
    browser: boolean;
}
export interface TauriPasskeysOptions {
    /**
     * Extra headers for the plugin's requests to the server, resolved per call: for example
     * `Authorization: Bearer …` of the application's session. The plugin sends them to its
     * configured base URL only.
     */
    headers?: () => Record<string, string> | Promise<Record<string, string>>;
}
export interface BrowserSignInOptions {
    /** Receives the confirmation code to show while the person is in the browser. */
    onCode?: (code: string) => void;
}
/**
 * What `register` takes. `reauthenticate` of the web client is left out: the plugin makes the
 * server calls from Rust, so it cannot wait for a fresh sign-in in the webview between
 * `register/options` and `register/verify`.
 */
export type TauriRegisterInput = Omit<RegisterInput, 'reauthenticate'>;
export interface TauriReconfirmInput {
    /** Only passkeys of this purpose may answer (L19). */
    purpose?: string;
}
/** Passkeys in a Tauri application, through `tauri-plugin-passkey`. Every method rejects with a `PasskeyError`. */
export interface TauriPasskeys {
    /** What works here, to show or hide the buttons beforehand. */
    support(): Promise<TauriPasskeySupport>;
    /**
     * Signs in with a passkey of the device (Android). Resolves with the server's own answer to a
     * successful sign-in. On a desktop this is `unsupported`: use `signInWithBrowser`.
     */
    signIn<T = unknown>(): Promise<T>;
    /**
     * Creates a passkey for the signed-in account and stores it at the server (Android). `user` is
     * the account name for the passkey, for servers that accept it from the client; it is passed
     * on only when given.
     *
     * When the server asks for proof first (the Firebase hub, `docs/protocol.md`), an account that
     * already has a passkey confirms with it: the plugin asks the device for that confirmation and
     * then creates the new passkey. An account without a passkey must sign in again after the
     * registration started; the plugin cannot do that and rejects with `serverCode`
     * `reauthentication_required` before anything is created. Use `tauriAuthenticator()` with
     * `createPasskeyClient` (or `createFirebasePasskeys`) and its `reauthenticate` for that case.
     */
    register(input?: TauriRegisterInput): Promise<PasskeySummary>;
    /**
     * Re-confirms the signed-in account with one of its own passkeys (Android, L18): the plugin
     * sends the `headers` of the options, which must hold the account's `Authorization` bearer
     * token, so the server offers only that account's passkeys. `purpose` limits them to one
     * purpose (L19). Resolves with the server's own answer.
     */
    reconfirm<T = unknown>(input?: TauriReconfirmInput): Promise<T>;
    /** The account's passkeys; with `purpose` only those of that purpose (L19). */
    list(input?: ListInput): Promise<PasskeySummary[]>;
    rename(id: string, name: string): Promise<PasskeySummary>;
    remove(id: string): Promise<void>;
    /**
     * Signs in through the system browser: opens the page the application configured, waits until
     * the person finishes there, and resolves with the server's own answer. Declining in the
     * browser, a timeout and `cancelBrowserSignIn` reject with `cancelled` (`serverCode` `denied`,
     * `timeout` or none); a second call while one waits rejects with `unknown` (`serverCode` `busy`).
     *
     * With `onCode` the application receives the confirmation code of this sign-in (for example
     * `6W58-LQ43`) as soon as the browser is open and before anything is waited for: show it, the
     * browser page shows the same code. This uses the commands `begin_browser_sign_in` and
     * `finish_browser_sign_in` instead of `browser_sign_in`. The sign-in ends when the page that
     * started it is reloaded or its window is closed.
     */
    signInWithBrowser<T = unknown>(options?: BrowserSignInOptions): Promise<T>;
    /**
     * Ends the waiting `signInWithBrowser` of this webview. Resolves with whether one was waiting.
     * A sign-in that another window or the application's Rust code started is not touched.
     */
    cancelBrowserSignIn(): Promise<boolean>;
}
/**
 * The passkey functions of a Tauri application. The plugin makes the server calls itself (from
 * Rust), so the webview needs no access to the server.
 *
 * ```ts
 * const passkeys = tauriPasskeys();
 * const session = await passkeys.signInWithBrowser();
 * ```
 */
export declare function tauriPasskeys(invoke?: TauriInvoke, options?: TauriPasskeysOptions): TauriPasskeys;
/**
 * An `Authenticator` for `createPasskeyClient` that uses the device's passkeys through the plugin
 * (commands `create` and `get`), for applications that prefer to make the server calls from the
 * webview. Works on Android; on a desktop `isSupported()` is false.
 */
export declare function tauriAuthenticator(invoke?: TauriInvoke): Authenticator;
