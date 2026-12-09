import { PASSKEY_ERROR_CODES, PasskeyError } from './errors.js';
function parse(value) {
    let parsed = value;
    if (typeof value === 'string') {
        try {
            parsed = JSON.parse(value);
        }
        catch {
            return null;
        }
    }
    return typeof parsed === 'object' && parsed !== null && !Array.isArray(parsed) ? parsed : null;
}
function hasStrings(record, fields) {
    return (typeof record === 'object' &&
        record !== null &&
        fields.every((field) => typeof record[field] === 'string'));
}
/** Error names of `react-native-passkey` (its `error` field), mapped to this library's codes. */
const REACT_NATIVE_PASSKEY_ERRORS = {
    UserCancelled: 'cancelled',
    Interrupted: 'cancelled',
    TimedOut: 'cancelled',
    NotSupported: 'unsupported',
    NoCreateOption: 'unsupported',
    NoCredentials: 'no_credentials',
    CredentialAlreadyExists: 'already_registered',
    BadConfiguration: 'security',
    InvalidChallenge: 'invalid_response',
    InvalidUserId: 'invalid_response',
};
/**
 * Translates what a bridge threw. Understood shapes: `{ code }` holding one of this library's own
 * codes (what the Android helper and the Tauri plugin of this repository report; the plugin adds
 * `status`, `serverCode`, `credentialId` and `unknownCredential`, which are kept), and `{ error }` holding an error name of
 * `react-native-passkey`.
 */
export function fromBridgeError(error) {
    if (error instanceof PasskeyError) {
        return error;
    }
    const record = typeof error === 'object' && error !== null ? error : {};
    const message = typeof record.message === 'string' && record.message !== '' ? record.message : 'The passkey prompt failed.';
    const details = { cause: error };
    if (typeof record.code === 'string' && PASSKEY_ERROR_CODES.includes(record.code)) {
        if (typeof record.status === 'number' && Number.isInteger(record.status)) {
            details.status = record.status;
        }
        if (typeof record.serverCode === 'string' && record.serverCode !== '') {
            details.serverCode = record.serverCode;
        }
        // Which passkey the person chose, when a sign-in failed after the device answered. Anything
        // that is not an ID is left out, as in the client itself.
        if (typeof record.credentialId === 'string' && /^[A-Za-z0-9_-]{1,1400}$/.test(record.credentialId)) {
            details.credentialId = record.credentialId;
        }
        // The server no longer holds that passkey (the Tauri plugin passes the server's flag on).
        if (record.unknownCredential === true) {
            details.unknownCredential = true;
        }
        return new PasskeyError(record.code, message, details);
    }
    if (typeof record.error === 'string') {
        const code = REACT_NATIVE_PASSKEY_ERRORS[record.error];
        if (code !== undefined) {
            return new PasskeyError(code, message, details);
        }
    }
    return new PasskeyError('unknown', message, details);
}
export function bridgeAuthenticator(bridge) {
    return {
        isSupported: async () => bridge.isSupported(),
        // Autofill (conditional mediation) is a browser feature; native apps show their own sheet.
        supportsAutofill: async () => false,
        async create(options) {
            let result;
            try {
                result = await bridge.create(options);
            }
            catch (error) {
                throw fromBridgeError(error);
            }
            const credential = parse(result);
            if (credential === null ||
                !hasStrings(credential, ['id', 'rawId']) ||
                !hasStrings(credential.response, ['clientDataJSON', 'attestationObject'])) {
                throw new PasskeyError('invalid_response', 'The device returned a passkey this client cannot read.');
            }
            return { ...credential, type: 'public-key' };
        },
        async get(options, getOptions = {}) {
            if (getOptions.autofill === true) {
                throw new PasskeyError('unsupported', 'Passkey autofill is only available in a browser.');
            }
            let result;
            try {
                result = await bridge.get(options);
            }
            catch (error) {
                throw fromBridgeError(error);
            }
            const credential = parse(result);
            if (credential === null ||
                !hasStrings(credential, ['id', 'rawId']) ||
                !hasStrings(credential.response, ['clientDataJSON', 'authenticatorData', 'signature'])) {
                throw new PasskeyError('invalid_response', 'The device returned a sign-in this client cannot read.');
            }
            return { ...credential, type: 'public-key' };
        },
    };
}
