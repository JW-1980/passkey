import { PasskeyError } from './errors.js';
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
function ceremonyStart(value) {
    if (isRecord(value) &&
        typeof value.ceremony === 'string' &&
        value.ceremony !== '' &&
        isRecord(value.publicKey) &&
        typeof value.publicKey.challenge === 'string') {
        return { ceremony: value.ceremony, publicKey: value.publicKey };
    }
    throw new PasskeyError('invalid_response', 'The server sent passkey options this client cannot read.');
}
function summary(value) {
    const passkey = isRecord(value) ? value.passkey : undefined;
    if (isSummary(passkey)) {
        return passkey;
    }
    throw new PasskeyError('invalid_response', 'The server sent a passkey this client cannot read.');
}
/** The same error, knowing which passkey the person chose. Anything that is not an ID is left out. */
function withCredentialId(error, credentialId) {
    if (!(error instanceof PasskeyError) || typeof credentialId !== 'string' || !/^[A-Za-z0-9_-]{1,1400}$/.test(credentialId)) {
        return error;
    }
    const details = { credentialId, cause: error.cause };
    if (error.status !== undefined) {
        details.status = error.status;
    }
    if (error.serverCode !== undefined) {
        details.serverCode = error.serverCode;
    }
    const known = new PasskeyError(error.code, error.message, details);
    if (error.stack !== undefined) {
        known.stack = error.stack;
    }
    return known;
}
export function createPasskeyClient(options) {
    const base = options.baseUrl.replace(/\/+$/, '');
    const { authenticator } = options;
    const credentials = options.credentials ?? 'same-origin';
    async function call(method, path, body) {
        const doFetch = options.fetch ?? globalThis.fetch;
        const headers = { Accept: 'application/json', ...(await options.headers?.()) };
        // A redirect is never followed: it could carry a passkey answer or a bearer token to another
        // address. `fetch` then rejects, which is reported as `network` (as the Rust client does).
        const init = { method, headers, credentials, cache: 'no-store', redirect: 'error' };
        if (body !== undefined) {
            headers['Content-Type'] = 'application/json';
            init.body = JSON.stringify(body);
        }
        let response;
        try {
            response = await doFetch(base + path, init);
        }
        catch (cause) {
            throw new PasskeyError('network', 'The server could not be reached.', { cause });
        }
        let payload = undefined;
        if (response.status !== 204) {
            try {
                payload = await response.json();
            }
            catch (cause) {
                if (response.ok) {
                    throw new PasskeyError('invalid_response', 'The server did not answer with JSON.', { cause });
                }
            }
        }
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
    async function requireSupport() {
        if (!(await authenticator.isSupported())) {
            throw new PasskeyError('unsupported', 'Passkeys are not supported on this device.');
        }
    }
    return {
        isSupported: () => authenticator.isSupported(),
        supportsAutofill: () => authenticator.supportsAutofill(),
        async register(input = {}) {
            await requireSupport();
            const start = ceremonyStart(await call('POST', '/register/options', input.user === undefined ? undefined : { user: input.user }));
            const credential = await authenticator.create(start.publicKey);
            const body = { ceremony: start.ceremony, credential };
            if (input.name !== undefined) {
                body.name = input.name;
            }
            return summary(await call('POST', '/register/verify', body));
        },
        async signIn(getOptions = {}) {
            await requireSupport();
            const start = ceremonyStart(await call('POST', '/login/options'));
            const credential = await authenticator.get(start.publicKey, getOptions);
            try {
                return (await call('POST', '/login/verify', { ceremony: start.ceremony, credential }));
            }
            catch (error) {
                throw withCredentialId(error, credential.id);
            }
        },
        async list() {
            const payload = await call('GET', '/passkeys');
            const passkeys = isRecord(payload) ? payload.passkeys : undefined;
            if (Array.isArray(passkeys) && passkeys.every(isSummary)) {
                return passkeys;
            }
            throw new PasskeyError('invalid_response', 'The server sent a passkey list this client cannot read.');
        },
        async rename(id, name) {
            return summary(await call('PATCH', `/passkeys/${encodeURIComponent(id)}`, { name }));
        },
        async remove(id) {
            await call('DELETE', `/passkeys/${encodeURIComponent(id)}`);
        },
        async authorizeHandoff(request) {
            const payload = await call('POST', '/handoff/authorize', request);
            const redirect = isRecord(payload) ? payload.redirect : undefined;
            // The server builds the loopback URL itself; anything else is refused here as well, so a
            // tampered answer can never send the code to another host.
            if (typeof redirect === 'string' && redirect.startsWith(`http://127.0.0.1:${request.port}/`)) {
                return redirect;
            }
            throw new PasskeyError('invalid_response', 'The server sent a handoff address this client refuses.');
        },
    };
}
/**
 * Headers for a Laravel cookie session: echoes the `XSRF-TOKEN` cookie as `X-XSRF-TOKEN`.
 * Pass it as `headers` when the passkey routes sit behind the `web` middleware group.
 */
export function laravelCsrfHeaders(cookieSource = () => document.cookie) {
    return () => {
        const match = /(?:^|;\s*)XSRF-TOKEN=([^;]+)/.exec(cookieSource());
        return match?.[1] === undefined ? {} : { 'X-XSRF-TOKEN': decodeURIComponent(match[1]) };
    };
}
