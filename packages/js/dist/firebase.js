import { createPasskeyClient, } from './client.js';
import { PasskeyError } from './errors.js';
function isRecord(value) {
    return typeof value === 'object' && value !== null && !Array.isArray(value);
}
/** Reads `{ firebase: { customToken } }` from a hub answer. */
export function customTokenFrom(answer) {
    const firebase = isRecord(answer) ? answer.firebase : undefined;
    const token = isRecord(firebase) ? firebase.customToken : undefined;
    if (typeof token === 'string' && /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(token)) {
        return token;
    }
    throw new PasskeyError('invalid_response', 'The sign-in service did not send a usable token.');
}
/** True when the hub asks for a fresh sign-in before this action. */
export function isReauthenticationRequired(error) {
    return error instanceof PasskeyError && error.serverCode === 'reauthentication_required';
}
/**
 * True when the hub refuses to add a passkey because the account already has a second factor (a
 * passkey or Firebase MFA) and this session did not use one (NIST SP 800-63B-4): sign in with a
 * passkey or with the Firebase second factor, then try again.
 */
export function isSecondFactorRequired(error) {
    return error instanceof PasskeyError && error.serverCode === 'second_factor_required';
}
/**
 * True when the hub refuses to add a passkey because the account's e-mail address is not verified
 * (`email_not_verified`): ask the person to verify the address, sign in again, then retry.
 */
export function isEmailNotVerified(error) {
    return error instanceof PasskeyError && error.serverCode === 'email_not_verified';
}
export function createFirebasePasskeys(options) {
    async function bearer() {
        const user = options.auth.currentUser;
        if (user === null) {
            return {};
        }
        return { Authorization: `Bearer ${await user.getIdToken()}` };
    }
    const clientOptions = {
        baseUrl: options.hubUrl,
        authenticator: options.authenticator,
        headers: bearer,
        // Bearer tokens only: the hub never reads cookies, so none are sent to it.
        credentials: 'omit',
    };
    if (options.fetch !== undefined) {
        clientOptions.fetch = options.fetch;
    }
    const client = createPasskeyClient(clientOptions);
    function requireUser() {
        if (options.auth.currentUser === null) {
            throw new PasskeyError('server', 'Sign in first.', { status: 401, serverCode: 'unauthenticated' });
        }
    }
    async function exchangeCustomToken(answer) {
        const token = customTokenFrom(answer);
        try {
            return await options.signInWithCustomToken(options.auth, token);
        }
        catch (cause) {
            const code = isRecord(cause) && typeof cause.code === 'string' ? cause.code : '';
            if (code === 'auth/network-request-failed') {
                throw new PasskeyError('network', 'Firebase could not be reached.', { cause });
            }
            throw new PasskeyError('server', 'Firebase refused the sign-in.', { cause, serverCode: code || 'firebase' });
        }
    }
    return {
        isSupported: () => client.isSupported(),
        supportsAutofill: () => client.supportsAutofill(),
        async signIn(getOptions = {}) {
            return exchangeCustomToken(await client.signIn(getOptions));
        },
        async reconfirm(input = {}) {
            requireUser();
            return exchangeCustomToken(await client.reconfirm(input));
        },
        async signInWithAutofill(autofill = {}) {
            const outcome = await client.signInWithAutofill(autofill);
            if (outcome.status !== 'signed_in') {
                return outcome;
            }
            return { status: 'signed_in', result: await exchangeCustomToken(outcome.result) };
        },
        async register(input = {}) {
            requireUser();
            return client.register(input);
        },
        async registerAutomatically(input = {}) {
            requireUser();
            return client.registerAutomatically(input);
        },
        async list(input = {}) {
            requireUser();
            return client.list(input);
        },
        async rename(id, name) {
            requireUser();
            return client.rename(id, name);
        },
        async remove(id, input) {
            requireUser();
            return client.remove(id, input);
        },
        async signalAccount() {
            if (options.auth.currentUser === null) {
                return false;
            }
            return client.signalAccount();
        },
        async authorizeHandoff(request) {
            requireUser();
            return client.authorizeHandoff(request);
        },
    };
}
/** The ID token travels only over https, or plain http to this computer itself (PK-12). */
function assertProtected(url) {
    const page = globalThis.location?.href;
    let target;
    try {
        target = new URL(url, page);
    }
    catch (cause) {
        if (!/^([a-z][a-z0-9+.-]*:|\/\/)/i.test(url)) {
            return; // Relative, and no page to resolve it against: `fetch` itself refuses it.
        }
        throw new PasskeyError('unknown', 'The session address is not a URL.', { cause });
    }
    const local = ['localhost', '127.0.0.1', '[::1]'].includes(target.hostname);
    if (target.protocol !== 'https:' && !(target.protocol === 'http:' && local)) {
        throw new PasskeyError('unknown', 'The ID token is only sent over https.');
    }
}
/**
 * Exchanges the signed-in user's ID token for the application's own session (step F6 of the
 * design): `POST url` with the ID token as bearer. Resolves with the server's JSON answer. Only over
 * https (or http to this computer), and a redirect is never followed.
 */
export async function exchangeIdToken(url, user, init = {}) {
    assertProtected(url);
    const doFetch = init.fetch ?? globalThis.fetch;
    let response;
    try {
        response = await doFetch(url, {
            method: 'POST',
            credentials: init.credentials ?? 'same-origin',
            cache: 'no-store',
            redirect: 'error',
            headers: { Accept: 'application/json', ...init.headers, Authorization: `Bearer ${await user.getIdToken()}` },
        });
    }
    catch (cause) {
        throw new PasskeyError('network', 'The server could not be reached.', { cause });
    }
    const payload = await response.json().catch(() => undefined);
    if (!response.ok) {
        const error = isRecord(payload) && isRecord(payload.error) ? payload.error : {};
        const details = { status: response.status };
        if (typeof error.code === 'string') {
            details.serverCode = error.code;
        }
        throw new PasskeyError('server', typeof error.message === 'string' ? error.message : `The server answered with status ${response.status}.`, details);
    }
    return payload;
}
