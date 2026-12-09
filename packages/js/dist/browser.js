import { browserSupportsWebAuthn, browserSupportsWebAuthnAutofill, startAuthentication, startRegistration, WebAuthnAbortService, WebAuthnError, } from '@simplewebauthn/browser';
import { PasskeyError } from './errors.js';
/** Translates what the browser (or `@simplewebauthn/browser`) threw into a `PasskeyError`. */
export function fromBrowserError(error) {
    if (error instanceof PasskeyError) {
        return error;
    }
    const name = error instanceof Error ? error.name : '';
    const code = error instanceof WebAuthnError ? error.code : '';
    const message = error instanceof Error ? error.message : 'The passkey prompt failed.';
    const details = { cause: error };
    if (code === 'ERROR_AUTHENTICATOR_PREVIOUSLY_REGISTERED' || name === 'InvalidStateError') {
        return new PasskeyError('already_registered', 'This device already has a passkey for this account.', details);
    }
    if (code === 'ERROR_CEREMONY_ABORTED' || name === 'AbortError' || name === 'NotAllowedError') {
        // The browser reports a closed prompt, a timeout and a refused permission the same way, on
        // purpose (so a site cannot tell them apart).
        return new PasskeyError('cancelled', 'The passkey prompt was closed.', details);
    }
    if (code === 'ERROR_INVALID_DOMAIN' || code === 'ERROR_INVALID_RP_ID' || name === 'SecurityError') {
        return new PasskeyError('security', 'This page may not use passkeys of this site.', details);
    }
    if (name === 'NotSupportedError') {
        return new PasskeyError('unsupported', 'This device cannot create the requested passkey.', details);
    }
    return new PasskeyError('unknown', message, details);
}
/** The browser's own WebAuthn API, through `@simplewebauthn/browser`. */
export function browserAuthenticator() {
    return {
        isSupported: async () => browserSupportsWebAuthn(),
        supportsAutofill: () => browserSupportsWebAuthnAutofill(),
        async create(options) {
            try {
                return (await startRegistration({
                    optionsJSON: options,
                }));
            }
            catch (error) {
                throw fromBrowserError(error);
            }
        },
        async get(options, getOptions = {}) {
            const { signal } = getOptions;
            if (signal?.aborted === true) {
                throw fromBrowserError(Object.assign(new Error('The passkey request was aborted.'), { name: 'AbortError' }));
            }
            // `@simplewebauthn/browser` keeps one ceremony open at a time and closes it on request.
            const close = () => WebAuthnAbortService.cancelCeremony();
            signal?.addEventListener('abort', close, { once: true });
            try {
                return (await startAuthentication({
                    optionsJSON: options,
                    useBrowserAutofill: getOptions.autofill === true,
                }));
            }
            catch (error) {
                throw fromBrowserError(error);
            }
            finally {
                signal?.removeEventListener('abort', close);
            }
        },
    };
}
