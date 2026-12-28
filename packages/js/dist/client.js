import { PasskeyError } from './errors.js';
/** `https://…?code=…&state=<state>` without user info or fragment. */
function isWebReturn(redirect, state) {
    const query = webAnswer(redirect, state);
    return query !== null && query.getAll('code').length === 1;
}
/** A refusal for a web client: says `denied` and carries no code. */
function isWebDenial(redirect, state) {
    const query = webAnswer(redirect, state);
    return query !== null && !query.has('code') && query.getAll('error').join() === 'denied';
}
/** The query of an `https` address without user info or fragment that carries this `state`, else null. */
function webAnswer(redirect, state) {
    let url;
    try {
        url = new URL(redirect);
    }
    catch {
        return null;
    }
    const states = url.searchParams.getAll('state');
    return redirect.startsWith('https://') &&
        url.username === '' &&
        url.password === '' &&
        url.hash === '' &&
        states.length === 1 &&
        states[0] === state
        ? url.searchParams
        : null;
}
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
function serverSignal(value) {
    const signal = isRecord(value) ? value.signal : undefined;
    if (isRecord(signal) &&
        typeof signal.rpId === 'string' &&
        typeof signal.userId === 'string' &&
        Array.isArray(signal.allAcceptedCredentialIds) &&
        signal.allAcceptedCredentialIds.every((id) => typeof id === 'string')) {
        const result = { rpId: signal.rpId, userId: signal.userId, allAcceptedCredentialIds: signal.allAcceptedCredentialIds };
        if (typeof signal.name === 'string' && typeof signal.displayName === 'string') {
            result.name = signal.name;
            result.displayName = signal.displayName;
        }
        return result;
    }
    return null;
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
    if (error.unknownCredential) {
        details.unknownCredential = true;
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
            if (error.unknownCredential === true) {
                details.unknownCredential = true;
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
    /** Sends the signals a server answer carries; never throws. */
    async function sendSignals(signal) {
        if (signal === null) {
            return false;
        }
        let ok = (await authenticator.signalAllAcceptedCredentials?.(signal).catch(() => false)) ?? false;
        if (signal.name !== undefined && signal.displayName !== undefined) {
            const details = { rpId: signal.rpId, userId: signal.userId, name: signal.name, displayName: signal.displayName };
            ok = ((await authenticator.signalCurrentUserDetails?.(details).catch(() => false)) ?? false) && ok;
        }
        return ok;
    }
    /** Fetches the account's signals from the passkey list and sends them; never throws. */
    async function refreshSignals() {
        if (authenticator.signalAllAcceptedCredentials === undefined && authenticator.signalCurrentUserDetails === undefined) {
            return false;
        }
        try {
            return await sendSignals(serverSignal(await call('GET', '/passkeys')));
        }
        catch {
            return false;
        }
    }
    /**
     * Sends a sign-in answer to `login/verify` (without the `Authorization` header) and handles what
     * every sign-in path shares: when the server no longer holds the passkey it tells the passkey
     * provider (`signalUnknownCredential`), a refusal carries the chosen passkey's `credentialId`,
     * and the signals of a successful answer are sent.
     */
    async function finishSignIn(start, credential) {
        let answer;
        try {
            answer = await call('POST', '/login/verify', { ceremony: start.ceremony, credential }, true);
        }
        catch (error) {
            const rpId = start.publicKey.rpId;
            if (error instanceof PasskeyError && error.unknownCredential && typeof rpId === 'string') {
                await authenticator.signalUnknownCredential?.({ rpId, credentialId: credential.id }).catch(() => false);
            }
            throw withCredentialId(error, credential.id);
        }
        await sendSignals(serverSignal(answer));
        return answer;
    }
    /** What `register/verify` needs as `proof`, gathered before the new passkey is created. */
    async function gatherProof(proof, input) {
        if (proof === undefined) {
            return undefined;
        }
        if (isRecord(proof) && proof.method === 'passkey' && typeof proof.ceremony === 'string' && isRecord(proof.publicKey)) {
            const confirmation = await authenticator.get(proof.publicKey);
            return { ceremony: proof.ceremony, credential: confirmation };
        }
        if (isRecord(proof) && proof.method === 'reauthentication') {
            if (input.reauthenticate === undefined) {
                throw new PasskeyError('server', 'Sign in again to add a passkey.', { status: 403, serverCode: 'reauthentication_required' });
            }
            return { idToken: await input.reauthenticate() };
        }
        throw new PasskeyError('invalid_response', 'The server asked for a proof this client does not know.');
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
            const options = await call('POST', '/register/options', Object.keys(optionsBody).length === 0 ? undefined : optionsBody);
            const start = ceremonyStart(options);
            // The existing factor comes first, then the new passkey is created.
            const proof = await gatherProof(isRecord(options) ? options.proof : undefined, input);
            const credential = await authenticator.create(start.publicKey);
            const body = { ceremony: start.ceremony, credential };
            if (input.name !== undefined) {
                body.name = input.name;
            }
            if (proof !== undefined) {
                // The library's own fields win: the application's factor never replaces them.
                body.proof = { ...input.factorProof, ...proof };
            }
            return summary(await call('POST', '/register/verify', body));
        },
        async registerAutomatically(input = {}) {
            if (!(await authenticator.isSupported()) || authenticator.supportsAutomatic === undefined || !(await authenticator.supportsAutomatic())) {
                return { status: 'unsupported' };
            }
            const optionsBody = { automatic: true };
            if (input.user !== undefined) {
                optionsBody.user = input.user;
            }
            if (input.purpose !== undefined) {
                optionsBody.purpose = input.purpose;
            }
            let started;
            try {
                started = await call('POST', '/register/options', optionsBody);
            }
            catch (error) {
                // The account does not qualify (already has a passkey, no recent password sign-in): quiet.
                if (error instanceof PasskeyError && error.status !== undefined && [403, 422].includes(error.status)) {
                    return { status: 'declined' };
                }
                throw error;
            }
            const start = ceremonyStart(started);
            let credential;
            try {
                credential = await authenticator.create(start.publicKey, { automatic: true });
            }
            catch (error) {
                // The password manager chose not to create one (or the person had no saved password): quiet.
                if (error instanceof PasskeyError && ['cancelled', 'unsupported', 'already_registered'].includes(error.code)) {
                    return { status: 'declined' };
                }
                throw error;
            }
            const body = { ceremony: start.ceremony, credential };
            if (input.name !== undefined) {
                body.name = input.name;
            }
            if (input.factorProof !== undefined) {
                body.proof = input.factorProof;
            }
            try {
                return { status: 'created', passkey: summary(await call('POST', '/register/verify', body)) };
            }
            catch (error) {
                // The password manager holds a passkey the server refused: tell it to drop it (Chrome guidance).
                // Only for a definite refusal (4xx): after a timeout or 5xx the server may have stored it.
                const rpId = start.publicKey.rp.id;
                const refused = error instanceof PasskeyError && error.status !== undefined && error.status >= 400 && error.status < 500;
                if (refused && typeof rpId === 'string') {
                    await authenticator.signalUnknownCredential?.({ rpId, credentialId: credential.id }).catch(() => false);
                }
                throw error;
            }
        },
        async signIn(getOptions = {}) {
            await requireSupport();
            const start = ceremonyStart(await call('POST', '/login/options', undefined, true));
            const credential = await authenticator.get(start.publicKey, getOptions);
            return finishSignIn(start, credential);
        },
        async reconfirm(input = {}) {
            await requireSupport();
            const { purpose, ...getOptions } = input;
            const start = ceremonyStart(await call('POST', '/login/options', purpose === undefined ? undefined : { purpose }));
            const credential = await authenticator.get(start.publicKey, getOptions);
            return finishSignIn(start, credential);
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
                    return { status: 'signed_in', result: await finishSignIn(start, credential) };
                }
                catch (error) {
                    if (!renewedAfterExpiry && error instanceof PasskeyError && error.serverCode === 'ceremony_expired') {
                        renewedAfterExpiry = true;
                        continue;
                    }
                    throw error;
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
        async remove(id, input = {}) {
            await call('DELETE', `/passkeys/${encodeURIComponent(id)}`, input.factorProof === undefined ? undefined : { proof: input.factorProof });
            await refreshSignals();
        },
        signalAccount: () => refreshSignals(),
        async authorizeHandoff(request) {
            const payload = await call('POST', '/handoff/authorize', request);
            const redirect = isRecord(payload) ? payload.redirect : undefined;
            // The server builds the loopback URL itself; anything else is refused here as well, so a
            // tampered answer can never send the code to another host. A web client's address is only
            // known to the server: there the answer must be `https` and carry this request's `state`.
            if (typeof redirect === 'string' &&
                (request.client === undefined
                    ? redirect.startsWith(`http://127.0.0.1:${request.port}/`)
                    : isWebReturn(redirect, request.state))) {
                return redirect;
            }
            throw new PasskeyError('invalid_response', 'The server sent a handoff address this client refuses.');
        },
        async denyWebHandoff(request) {
            if (typeof request?.client !== 'string') {
                throw new PasskeyError('unknown', 'Only the sign-in of a web client is refused through the server.');
            }
            const payload = await call('POST', '/handoff/deny', { client: request.client, state: request.state });
            const redirect = isRecord(payload) ? payload.redirect : undefined;
            if (typeof redirect === 'string' && isWebDenial(redirect, request.state)) {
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
