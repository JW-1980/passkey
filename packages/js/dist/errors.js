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
    /**
     * The server answered `invalid_passkey` with `unknownCredential`: it does not hold the passkey
     * that was used (deleted or never registered). The client has already told the passkey provider
     * where the browser supports it (`signalUnknownCredential`).
     */
    unknownCredential;
    constructor(code, message, details = {}) {
        super(message, details.cause === undefined ? undefined : { cause: details.cause });
        this.name = 'PasskeyError';
        this.code = code;
        this.status = details.status;
        this.serverCode = details.serverCode;
        this.credentialId = details.credentialId;
        this.unknownCredential = details.unknownCredential === true;
    }
}
export function isPasskeyError(value) {
    return value instanceof PasskeyError;
}
