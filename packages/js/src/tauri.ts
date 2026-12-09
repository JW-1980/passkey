import { bridgeAuthenticator, fromBridgeError } from './bridge.js';
import { PasskeyError } from './errors.js';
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

const PLUGIN = 'plugin:passkey|';
/** The fixed form of a confirmation code (`docs/protocol.md`). */
const CODE = /^[2-9A-HJ-NP-Z]{4}-[2-9A-HJ-NP-Z]{4}$/;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isSummary(value: unknown): value is PasskeySummary {
  return (
    isRecord(value) &&
    typeof value.id === 'string' &&
    typeof value.name === 'string' &&
    typeof value.createdAt === 'string' &&
    (value.lastUsedAt === null || typeof value.lastUsedAt === 'string') &&
    typeof value.synced === 'boolean' &&
    Array.isArray(value.transports)
  );
}

function unreadable(): PasskeyError {
  return new PasskeyError('invalid_response', 'The passkey plugin answered with something this client cannot read.');
}

function globalInvoke(): TauriInvoke | undefined {
  const internals = (globalThis as { __TAURI_INTERNALS__?: { invoke?: unknown } }).__TAURI_INTERNALS__;
  const invoke = internals?.invoke;
  return typeof invoke === 'function' ? (invoke as TauriInvoke) : undefined;
}

/**
 * What the plugin rejected with, as a `PasskeyError`. The plugin's own failures are
 * `{ code, message, status?, serverCode?, credentialId? }`; Tauri itself rejects with text (a command that the
 * application's capabilities do not allow, for example), which becomes `unknown` with that text.
 */
function fromInvokeError(error: unknown): PasskeyError {
  if (typeof error === 'string' && error !== '') {
    return new PasskeyError('unknown', error, { cause: error });
  }
  return fromBridgeError(error);
}

/** Calls one command of the plugin. The global `invoke` is looked up per call. */
function caller(invoke: TauriInvoke | undefined): (command: string, args?: Record<string, unknown>) => Promise<unknown> {
  return async (command, args) => {
    const call = invoke ?? globalInvoke();
    if (call === undefined) {
      throw new PasskeyError('unsupported', 'This page does not run inside a Tauri application.');
    }
    try {
      return await call(`${PLUGIN}${command}`, args);
    } catch (error) {
      throw fromInvokeError(error);
    }
  };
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
export function tauriPasskeys(invoke?: TauriInvoke, options: TauriPasskeysOptions = {}): TauriPasskeys {
  const call = caller(invoke);
  const withHeaders = async (args: Record<string, unknown> = {}): Promise<Record<string, unknown>> => {
    if (options.headers === undefined) {
      return args;
    }
    let headers: Record<string, string>;
    try {
      headers = await options.headers();
    } catch (error) {
      // The application's own function failed: still a PasskeyError, as every rejection here.
      throw new PasskeyError('unknown', 'The headers for the passkey request could not be read.', { cause: error });
    }
    return { ...args, headers };
  };
  const summary = (value: unknown): PasskeySummary => {
    if (!isSummary(value)) {
      throw unreadable();
    }
    return value;
  };

  return {
    async support() {
      const answer = await call('support');
      if (!isRecord(answer) || typeof answer.native !== 'boolean' || typeof answer.browser !== 'boolean') {
        throw unreadable();
      }
      return { native: answer.native, browser: answer.browser };
    },
    async signIn<T = unknown>() {
      return (await call('sign_in', await withHeaders())) as T;
    },
    async register(input = {}) {
      if ('reauthenticate' in input && (input as RegisterInput).reauthenticate !== undefined) {
        throw new PasskeyError(
          'unknown',
          'The passkey plugin cannot sign the person in again during a registration: use tauriAuthenticator() with createPasskeyClient and its reauthenticate.',
        );
      }
      const args: Record<string, unknown> = {};
      if (input.name !== undefined) {
        args.name = input.name;
      }
      if (input.user !== undefined) {
        args.user = input.user;
      }
      if (input.purpose !== undefined) {
        args.purpose = input.purpose;
      }
      return summary(await call('register', await withHeaders(args)));
    },
    async reconfirm<T = unknown>(input: TauriReconfirmInput = {}) {
      const args: Record<string, unknown> = {};
      if (input.purpose !== undefined) {
        args.purpose = input.purpose;
      }
      return (await call('reconfirm', await withHeaders(args))) as T;
    },
    async list(input = {}) {
      const args: Record<string, unknown> = {};
      if (input.purpose !== undefined) {
        args.purpose = input.purpose;
      }
      const answer = await call('list', await withHeaders(args));
      if (!Array.isArray(answer) || !answer.every(isSummary)) {
        throw unreadable();
      }
      return answer as PasskeySummary[];
    },
    async rename(id, name) {
      return summary(await call('rename', await withHeaders({ id, name })));
    },
    async remove(id) {
      await call('remove', await withHeaders({ id }));
    },
    async signInWithBrowser<T = unknown>(signInOptions: BrowserSignInOptions = {}) {
      const onCode = signInOptions.onCode;
      if (onCode === undefined) {
        return (await call('browser_sign_in')) as T;
      }
      const begun = await call('begin_browser_sign_in');
      if (!isRecord(begun) || typeof begun.confirmationCode !== 'string' || !CODE.test(begun.confirmationCode)) {
        await call('cancel_browser_sign_in').catch(() => false);
        throw unreadable();
      }
      try {
        onCode(begun.confirmationCode);
      } catch (error) {
        // Nobody would wait for the answer: the sign-in is ended rather than left open.
        await call('cancel_browser_sign_in').catch(() => false);
        throw new PasskeyError('unknown', 'The confirmation code could not be shown.', { cause: error });
      }
      return (await call('finish_browser_sign_in')) as T;
    },
    async cancelBrowserSignIn() {
      return (await call('cancel_browser_sign_in')) === true;
    },
  };
}

/**
 * An `Authenticator` for `createPasskeyClient` that uses the device's passkeys through the plugin
 * (commands `create` and `get`), for applications that prefer to make the server calls from the
 * webview. Works on Android; on a desktop `isSupported()` is false.
 */
export function tauriAuthenticator(invoke?: TauriInvoke): Authenticator {
  const call = caller(invoke);
  return bridgeAuthenticator({
    async isSupported() {
      try {
        const answer = await call('support');
        return isRecord(answer) && answer.native === true;
      } catch {
        return false;
      }
    },
    create: (options) => call('create', { options }),
    get: (options) => call('get', { options }),
  });
}
