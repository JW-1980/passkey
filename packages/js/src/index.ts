export { createPasskeyClient, laravelCsrfHeaders } from './client.js';
export type { HandoffRequest, PasskeyClient, PasskeyClientOptions, RegisterInput } from './client.js';
export { isPasskeyError, PASSKEY_ERROR_CODES, PasskeyError } from './errors.js';
export type { PasskeyErrorCode, PasskeyErrorDetails } from './errors.js';
export type {
  AllAcceptedCredentialsSignal,
  AuthenticationResponseJSON,
  Authenticator,
  CreationOptionsJSON,
  CredentialDescriptorJSON,
  CurrentUserDetailsSignal,
  GetOptions,
  PasskeySummary,
  RegistrationResponseJSON,
  RequestOptionsJSON,
  ServerSignal,
  UnknownCredentialSignal,
} from './types.js';
