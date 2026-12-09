import { bridgeAuthenticator, fromBridgeError } from './bridge.js';
import { PasskeyError } from './errors.js';
const PLUGIN = 'plugin:passkey|';
function isRecord(value) {
    return typeof value === 'object' && value !== null && !Array.isArray(value);
}
function isSummary(value) {
    return (isRecord(value) &&
        typeof value.id === 'string' &&
        typeof value.name === 'string' &&
        typeof value.createdAt === 'string' &&
        (value.lastUsedAt === null || typeof value.lastUsedAt === 'string') &&
        typeof value.synced === 'boolean' &&
        Array.isArray(value.transports));
}
function unreadable() {
    return new PasskeyError('invalid_response', 'The passkey plugin answered with something this client cannot read.');
}
function globalInvoke() {
    const internals = globalThis.__TAURI_INTERNALS__;
    const invoke = internals?.invoke;
    return typeof invoke === 'function' ? invoke : undefined;
}
/**
 * What the plugin rejected with, as a `PasskeyError`. The plugin's own failures are
 * `{ code, message, status?, serverCode? }`; Tauri itself rejects with text (a command that the
 * application's capabilities do not allow, for example), which becomes `unknown` with that text.
 */
function fromInvokeError(error) {
    if (typeof error === 'string' && error !== '') {
        return new PasskeyError('unknown', error, { cause: error });
    }
    return fromBridgeError(error);
}
/** Calls one command of the plugin. The global `invoke` is looked up per call. */
function caller(invoke) {
    return async (command, args) => {
        const call = invoke ?? globalInvoke();
        if (call === undefined) {
            throw new PasskeyError('unsupported', 'This page does not run inside a Tauri application.');
        }
        try {
            return await call(`${PLUGIN}${command}`, args);
        }
        catch (error) {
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
export function tauriPasskeys(invoke, options = {}) {
    const call = caller(invoke);
    const withHeaders = async (args = {}) => options.headers === undefined ? args : { ...args, headers: await options.headers() };
    const summary = (value) => {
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
        async signIn() {
            return (await call('sign_in', await withHeaders()));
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
            return answer;
        },
        async rename(id, name) {
            return summary(await call('rename', await withHeaders({ id, name })));
        },
        async remove(id) {
            await call('remove', await withHeaders({ id }));
        },
        async signInWithBrowser() {
            return (await call('browser_sign_in'));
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
export function tauriAuthenticator(invoke) {
    const call = caller(invoke);
    return bridgeAuthenticator({
        async isSupported() {
            try {
                const answer = await call('support');
                return isRecord(answer) && answer.native === true;
            }
            catch {
                return false;
            }
        },
        create: (options) => call('create', { options }),
        get: (options) => call('get', { options }),
    });
}
