import { PasskeyError } from './errors.js';
import type { Authenticator } from './types.js';
/** Translates what the browser (or `@simplewebauthn/browser`) threw into a `PasskeyError`. */
export declare function fromBrowserError(error: unknown): PasskeyError;
/** The browser's own WebAuthn API, through `@simplewebauthn/browser`. */
export declare function browserAuthenticator(): Authenticator;
