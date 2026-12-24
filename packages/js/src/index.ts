export { createPasskeyClient, laravelCsrfHeaders } from './client.js';
export type {
  AutofillOptions,
  AutofillOutcome,
  AutomaticRegisterInput,
  AutomaticRegisterOutcome,
  HandoffRequest,
  ListInput,
  PasskeyClient,
  PasskeyClientOptions,
  ReconfirmInput,
  RemoveInput,
  RegisterInput,
} from './client.js';
export { handoffConfirmationCode } from './handoff-code.js';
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
