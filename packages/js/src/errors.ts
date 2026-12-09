/**
 * Why a passkey action failed, in terms an app can act on.
 *
 * - `cancelled`: the person closed the prompt, or it timed out. Not an error to report.
 * - `unsupported`: this device or browser has no passkey support.
 * - `already_registered`: this authenticator already holds a passkey for the account.
 * - `no_credentials`: no passkey for this site is available on the device.
 * - `security`: the page's origin does not match the relying party (configuration error).
 * - `network`: the server could not be reached.
 * - `server`: the server answered with an error; see `status` and `serverCode`.
 * - `invalid_response`: the server or the authenticator returned something unusable.
 * - `unknown`: anything else; see `cause`.
 */
export type PasskeyErrorCode =
  | 'cancelled'
  | 'unsupported'
  | 'already_registered'
  | 'no_credentials'
  | 'security'
  | 'network'
  | 'server'
  | 'invalid_response'
  | 'unknown';

export const PASSKEY_ERROR_CODES: readonly PasskeyErrorCode[] = [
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

export interface PasskeyErrorDetails {
  /** HTTP status of a `server` error. */
  status?: number;
  /** The server's own error code of a `server` error, such as `ceremony_expired`. */
  serverCode?: string;
  /**
   * The credential ID (base64url) of the passkey the person chose, when a sign-in failed after the
   * authenticator had answered. Client-side knowledge only: the server's answer does not hold it.
   */
  credentialId?: string;
  /**
   * The server does not hold the credential that was used (`invalid_passkey` with
   * `unknownCredential`); the client has already told the passkey provider where it could.
   */
  unknownCredential?: boolean;
  cause?: unknown;
}

export class PasskeyError extends Error {
  readonly code: PasskeyErrorCode;
  readonly status: number | undefined;
  readonly serverCode: string | undefined;
  /**
   * Set when `signIn` failed at the server (or on the way to it) after the person had chosen a
   * passkey: the credential ID of that passkey, as the authenticator reported it. Lets a page tell
   * the person which passkey was refused, or tell the authenticator that the server no longer knows
   * it (`PublicKeyCredential.signalUnknownCredential`). It says nothing about why the server refused.
   */
  readonly credentialId: string | undefined;
  /**
   * The server answered `invalid_passkey` with `unknownCredential`: it does not hold the passkey
   * that was used (deleted or never registered). The client has already told the passkey provider
   * where the browser supports it (`signalUnknownCredential`).
   */
  readonly unknownCredential: boolean;

  constructor(code: PasskeyErrorCode, message: string, details: PasskeyErrorDetails = {}) {
    super(message, details.cause === undefined ? undefined : { cause: details.cause });
    this.name = 'PasskeyError';
    this.code = code;
    this.status = details.status;
    this.serverCode = details.serverCode;
    this.credentialId = details.credentialId;
    this.unknownCredential = details.unknownCredential === true;
  }
}

export function isPasskeyError(value: unknown): value is PasskeyError {
  return value instanceof PasskeyError;
}
