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
/** Passkeys in a Tauri application, through `tauri-plugin-passkey`. Every method rejects with a `PasskeyError`. */
export interface TauriPasskeys {
    /** What works here, to show or hide the buttons beforehand. */
    support(): Promise<TauriPasskeySupport>;
    /**
     * Signs in with a passkey of the device (Android). Resolves with the server's own answer to a
     * successful sign-in. On a desktop this is `unsupported`: use `signInWithBrowser`.
     */
    signIn<T = unknown>(): Promise<T>;
    /** Creates a passkey for the signed-in account and stores it at the server (Android). */
    register(input?: {
        name?: string;
    }): Promise<PasskeySummary>;
    list(): Promise<PasskeySummary[]>;
    rename(id: string, name: string): Promise<PasskeySummary>;
    remove(id: string): Promise<void>;
    /**
     * Signs in through the system browser: opens the page the application configured, waits until
     * the person finishes there, and resolves with the server's own answer. Declining in the
     * browser, a timeout and `cancelBrowserSignIn` reject with `cancelled` (`serverCode` `denied`,
     * `timeout` or none); a second call while one waits rejects with `unknown` (`serverCode` `busy`).
     */
    signInWithBrowser<T = unknown>(): Promise<T>;
    /** Ends a waiting `signInWithBrowser`. Resolves with whether one was waiting. */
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
