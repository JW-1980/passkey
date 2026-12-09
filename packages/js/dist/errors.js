export const PASSKEY_ERROR_CODES = [
    'cancelled',
    'unsupported',
    'already_registered',
    'no_credentials',
    'security',
    'network',
    'server',
    'invalid_response',
    'unknown',
];
export class PasskeyError extends Error {
    code;
    status;
    serverCode;
    /**
     * Set when `signIn` failed at the server (or on the way to it) after the person had chosen a
     * passkey: the credential ID of that passkey, as the authenticator reported it. Lets a page tell
     * the person which passkey was refused, or tell the authenticator that the server no longer knows
     * it (`PublicKeyCredential.signalUnknownCredential`). It says nothing about why the server refused.
     */
    credentialId;
    constructor(code, message, details = {}) {
        super(message, details.cause === undefined ? undefined : { cause: details.cause });
        this.name = 'PasskeyError';
        this.code = code;
        this.status = details.status;
        this.serverCode = details.serverCode;
        this.credentialId = details.credentialId;
    }
}
export function isPasskeyError(value) {
    return value instanceof PasskeyError;
}
