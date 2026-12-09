import { PasskeyError } from './errors.js';
import type { AllAcceptedCredentialsSignal, Authenticator, CurrentUserDetailsSignal, UnknownCredentialSignal } from './types.js';
/** Tells the passkey provider that this credential no longer exists at the server. */
export declare function signalUnknownCredential(signal: UnknownCredentialSignal): Promise<boolean>;
/** Tells the passkey provider which passkeys of the account still exist; call after sign-in and delete. */
export declare function signalAllAcceptedCredentials(signal: AllAcceptedCredentialsSignal): Promise<boolean>;
/** Tells the passkey provider the account's current name; call after the account was renamed. */
export declare function signalCurrentUserDetails(signal: CurrentUserDetailsSignal): Promise<boolean>;
/** Translates what the browser (or `@simplewebauthn/browser`) threw into a `PasskeyError`. */
export declare function fromBrowserError(error: unknown): PasskeyError;
/** The browser's own WebAuthn API, through `@simplewebauthn/browser`. */
export declare function browserAuthenticator(): Authenticator;
