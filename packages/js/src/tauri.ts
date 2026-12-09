import { bridgeAuthenticator, fromBridgeError } from './bridge.js';
import { PasskeyError } from './errors.js';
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
  register(input?: { name?: string }): Promise<PasskeySummary>;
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

const PLUGIN = 'plugin:passkey|';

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
 * `{ code, message, status?, serverCode? }`; Tauri itself rejects with text (a command that the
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
  const withHeaders = async (args: Record<string, unknown> = {}): Promise<Record<string, unknown>> =>
    options.headers === undefined ? args : { ...args, headers: await options.headers() };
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
      const args = input.name === undefined ? {} : { name: input.name };
      return summary(await call('register', await withHeaders(args)));
    },
    async list() {
      const answer = await call('list', await withHeaders());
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
    async signInWithBrowser<T = unknown>() {
      return (await call('browser_sign_in')) as T;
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
