import type { HandoffRequest, RegisterInput } from './client.js';
import { PasskeyError } from './errors.js';
import type { Authenticator, GetOptions, PasskeySummary } from './types.js';
/**
 * The drop-in script of the Laravel package (`GET {prefix}/client.js`): one global,
 * `window.Passkey`, configured from the place the script was loaded from. This module holds the
 * logic without touching the DOM, so that it can be tested; `dropin.global.ts` is the bundle entry
 * that reads the page and installs the global.
 */
type HeaderSource = () => Record<string, string> | Promise<Record<string, string>>;
export interface DropInConfig {
    /**
     * Where the passkey routes live: an absolute `https` address (`http` only on a loopback host or
     * on the page's own origin), or a path on the page's origin.
     */
    baseUrl?: string;
    /**
     * Headers for every request, as an object or as a function called per request. Replaces the
     * default (the Laravel CSRF header); `null` brings the default back.
     */
    headers?: Record<string, string> | HeaderSource | null;
    /** Cookie policy of `fetch`. Default `same-origin`. */
    credentials?: RequestCredentials;
    /**
     * The approval page also serves web clients (`client=…` in its address). Off by default. A page
     * that switches it on shows the client's name (`request.client`) before the person approves.
     */
    webClients?: boolean;
}
/** What the script tag said. The bundle entry reads it from the real `<script>` element only. */
export interface DropInScript {
    /** The absolute address the script was loaded from. */
    src: string;
    /** The `data-base-url` attribute, `null` when absent. Only an address on the page's origin counts. */
    baseUrl: string | null;
}
export interface DropInEnvironment {
    /** `null` when the script element is unknown (a module script, or evaluated by other code). */
    script: DropInScript | null;
    /** The page's address, read per call. */
    pageUrl: () => string;
    /** The page's cookie string, read per request. */
    cookies: () => string;
    authenticator: Authenticator;
    /** Defaults to the global `fetch`. */
    fetch?: typeof fetch;
}
export interface PasskeyDropIn {
    isSupported(): Promise<boolean>;
    supportsAutofill(): Promise<boolean>;
    register(input?: RegisterInput): Promise<PasskeySummary>;
    signIn<T = unknown>(options?: GetOptions): Promise<T>;
    list(): Promise<PasskeySummary[]>;
    rename(id: string, name: string): Promise<PasskeySummary>;
    remove(id: string): Promise<void>;
    /**
     * Tells the passkey provider the account's current passkeys and name (WebAuthn Signal API),
     * where the browser supports it; call after the account's name or e-mail address changed.
     * Resolves with whether the platform took the signals; never rejects because of a signal.
     */
    signalAccount(): Promise<boolean>;
    /**
     * The request in the page address, or `null` when the address holds no valid one. A web client's
     * request counts only after `configure({ webClients: true })`.
     */
    handoffRequest(): HandoffRequest | null;
    /**
     * Asks for the single-use code and resolves with the address to navigate to: the desktop app's
     * loopback address or the web client's configured one. Call it only on the person's own click.
     */
    authorizeHandoff(request?: HandoffRequest): Promise<string>;
    /** The loopback address that tells the desktop app the person declined. */
    denyHandoffUrl(request?: HandoffRequest, callbackPath?: string): string;
    /** The same for a web client: asks the server for the client's address that says so. */
    denyWebHandoff(request?: HandoffRequest): Promise<string>;
    /**
     * The confirmation code of the desktop sign-in (for example `6W58-LQ43`), to show next to the
     * question: the desktop app shows the same code while it waits. A web client has none: the call
     * rejects, show `request.client` instead.
     */
    handoffConfirmationCode(request?: HandoffRequest): Promise<string>;
    isPasskeyError(value: unknown): value is PasskeyError;
    configure(config: DropInConfig): PasskeyDropIn;
    /** The address the requests go to, `null` while it is not known. */
    readonly baseUrl: string | null;
    readonly PasskeyError: typeof PasskeyError;
}
/**
 * Turns a configured base URL into an absolute one without a trailing slash. Accepted, as by the
 * Rust client: `https` anywhere, `http` on a loopback host (`localhost`, `127.0.0.1`, `[::1]`),
 * and a relative value, which is resolved against the page address (not against `<base href>`).
 * An absolute address on the page's own origin counts as relative, so a site developed over plain
 * `http` on another host name keeps working for its own routes and for nothing else. No
 * credentials, query or fragment.
 */
export declare function resolveBaseUrl(value: string, pageUrl: string): string;
/**
 * The base URL a script tag stands for: its `data-base-url` when present, otherwise the directory
 * of the script when it was loaded from the package's route (`…/client.js`). Either way only an
 * address on the page's own origin: a tag is markup, and markup can be injected. Routes on another
 * origin are named by page script, with `configure`. Anything else gives no answer, and the page
 * has to say where the routes are:
 *
 * - a `data-base-url` on another origin is refused: a tag that injected markup adds (or the
 *   attribute it adds to the real tag) would otherwise send the sign-in to another server;
 * - a copy under another name (the published `vendor/passkey/passkey.js`, a CDN) says nothing
 *   about the routes;
 * - a script address on another origin is not trusted as a base URL. The address a script element
 *   reports is resolved against the document's base URL, which injected markup (`<base href>`)
 *   can change; a passkey request that follows it would hand the sign-in to another server.
 */
export declare function scriptBaseUrl(script: DropInScript | null, pageUrl: string): string | null;
/**
 * Installs the global once, as a property that can be neither reassigned nor redefined. Returns
 * false, without calling `create`, when it is already there: a second copy of the script (a tag
 * that injected markup adds, with its own attributes) then changes nothing. A value that page
 * script or a named element put there before the first run is replaced.
 */
export declare function installGlobal<T>(target: object, name: string, create: () => T): boolean;
export declare function createDropIn(environment: DropInEnvironment): PasskeyDropIn;
export {};
