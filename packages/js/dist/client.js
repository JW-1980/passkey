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
    /**
     * `anonymous`: a request that must not carry the client's `Authorization` header, so that a
     * discoverable sign-in stays one even when the page also holds a signed-in session.
     */
    async function call(method, path, body, anonymous = false) {
        const doFetch = options.fetch ?? globalThis.fetch;
        const headers = { Accept: 'application/json', ...(await options.headers?.()) };
        if (anonymous) {
            for (const name of Object.keys(headers)) {
                if (name.toLowerCase() === 'authorization') {
                    delete headers[name];
                }
            }
        }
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
            const optionsBody = {};
            if (input.user !== undefined) {
                optionsBody.user = input.user;
            }
            if (input.purpose !== undefined) {
                optionsBody.purpose = input.purpose;
            }
            const start = ceremonyStart(await call('POST', '/register/options', Object.keys(optionsBody).length === 0 ? undefined : optionsBody));
            const credential = await authenticator.create(start.publicKey);
            const body = { ceremony: start.ceremony, credential };
            if (input.name !== undefined) {
                body.name = input.name;
            }
            return summary(await call('POST', '/register/verify', body));
        },
        async signIn(getOptions = {}) {
            await requireSupport();
            const start = ceremonyStart(await call('POST', '/login/options', undefined, true));
            const credential = await authenticator.get(start.publicKey, getOptions);
            try {
                return (await call('POST', '/login/verify', { ceremony: start.ceremony, credential }, true));
            }
            catch (error) {
                throw withCredentialId(error, credential.id);
            }
        },
        async reconfirm(input = {}) {
            await requireSupport();
            const { purpose, ...getOptions } = input;
            const start = ceremonyStart(await call('POST', '/login/options', purpose === undefined ? undefined : { purpose }));
            const credential = await authenticator.get(start.publicKey, getOptions);
            try {
                return (await call('POST', '/login/verify', { ceremony: start.ceremony, credential }, true));
            }
            catch (error) {
                throw withCredentialId(error, credential.id);
            }
        },
        async signInWithAutofill(input = {}) {
            const outer = input.signal;
            const pageDone = () => outer?.aborted === true;
            if (!(await authenticator.isSupported()) || !(await authenticator.supportsAutofill())) {
                return { status: 'unsupported' };
            }
            let renewedAfterExpiry = false;
            for (;;) {
                if (pageDone()) {
                    return { status: 'aborted' };
                }
                const start = ceremonyStart(await call('POST', '/login/options', undefined, true));
                if (pageDone()) {
                    return { status: 'aborted' };
                }
                // One open request per challenge: it is closed by the page (outer signal) or, shortly
                // before the challenge expires, by the timer below, and then replaced by a new one.
                const inner = new AbortController();
                const closeWithPage = () => inner.abort();
                outer?.addEventListener('abort', closeWithPage, { once: true });
                let renew = false;
                const lifetime = start.publicKey.timeout;
                const margin = input.refreshMarginMs ?? Math.min(15_000, typeof lifetime === 'number' ? lifetime / 2 : 15_000);
                const timer = typeof lifetime === 'number' && lifetime > 0
                    ? globalThis.setTimeout(() => {
                        renew = true;
                        inner.abort();
                    }, Math.max(0, lifetime - margin))
                    : undefined;
                let credential;
                try {
                    credential = await authenticator.get(start.publicKey, { autofill: true, signal: inner.signal });
                }
                catch (error) {
                    if (pageDone()) {
                        return { status: 'aborted' };
                    }
                    if (renew) {
                        continue;
                    }
                    throw error;
                }
                finally {
                    globalThis.clearTimeout(timer);
                    outer?.removeEventListener('abort', closeWithPage);
                }
                if (pageDone()) {
                    return { status: 'aborted' };
                }
                try {
                    return { status: 'signed_in', result: (await call('POST', '/login/verify', { ceremony: start.ceremony, credential }, true)) };
                }
                catch (error) {
                    if (!renewedAfterExpiry && error instanceof PasskeyError && error.serverCode === 'ceremony_expired') {
                        renewedAfterExpiry = true;
                        continue;
                    }
                    throw withCredentialId(error, credential.id);
                }
            }
        },
        async list(input = {}) {
            const payload = await call('GET', input.purpose === undefined ? '/passkeys' : `/passkeys?purpose=${encodeURIComponent(input.purpose)}`);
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
