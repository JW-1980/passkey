import {
  browserSupportsWebAuthn,
  browserSupportsWebAuthnAutofill,
  startAuthentication,
  startRegistration,
  WebAuthnAbortService,
  WebAuthnError,
} from '@simplewebauthn/browser';
import { PasskeyError } from './errors.js';
import type {
  AllAcceptedCredentialsSignal,
  Authenticator,
  CurrentUserDetailsSignal,
  UnknownCredentialSignal,
} from './types.js';

type SignalMethod = 'signalUnknownCredential' | 'signalAllAcceptedCredentials' | 'signalCurrentUserDetails';

/**
 * Calls a static method of `PublicKeyCredential` from WebAuthn's Signal API when the browser has it
 * (Chrome and Edge 132+, Safari 26; not Firefox on 9 December 2026). Resolves with false when the
 * method is missing or the browser refuses the signal: a signal only helps the passkey provider keep
 * its list tidy, so it must never break the ceremony around it.
 */
async function sendSignal(method: SignalMethod, signal: object): Promise<boolean> {
  const api = (globalThis as { PublicKeyCredential?: unknown }).PublicKeyCredential as
    | Partial<Record<SignalMethod, (signal: object) => Promise<void>>>
    | undefined;
  const call = api?.[method];
  if (typeof call !== 'function') {
    return false;
  }
  try {
    await call.call(api, signal);
    return true;
  } catch {
    return false;
  }
}

/** Tells the passkey provider that this credential no longer exists at the server. */
export function signalUnknownCredential(signal: UnknownCredentialSignal): Promise<boolean> {
  return sendSignal('signalUnknownCredential', { rpId: signal.rpId, credentialId: signal.credentialId });
}

/** Tells the passkey provider which passkeys of the account still exist; call after sign-in and delete. */
export function signalAllAcceptedCredentials(signal: AllAcceptedCredentialsSignal): Promise<boolean> {
  return sendSignal('signalAllAcceptedCredentials', {
    rpId: signal.rpId,
    userId: signal.userId,
    allAcceptedCredentialIds: signal.allAcceptedCredentialIds,
  });
}

/** Tells the passkey provider the account's current name; call after the account was renamed. */
export function signalCurrentUserDetails(signal: CurrentUserDetailsSignal): Promise<boolean> {
  return sendSignal('signalCurrentUserDetails', {
    rpId: signal.rpId,
    userId: signal.userId,
    name: signal.name,
    displayName: signal.displayName,
  });
}

/** Translates what the browser (or `@simplewebauthn/browser`) threw into a `PasskeyError`. */
export function fromBrowserError(error: unknown): PasskeyError {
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
export function browserAuthenticator(): Authenticator {
  return {
    isSupported: async () => browserSupportsWebAuthn(),
    supportsAutofill: () => browserSupportsWebAuthnAutofill(),
    async supportsAutomatic() {
      // WebAuthn Level 3 client capabilities; absent in older browsers, which then cannot do it.
      const pkc = (globalThis as { PublicKeyCredential?: { getClientCapabilities?: () => Promise<Record<string, unknown>> } })
        .PublicKeyCredential;
      if (typeof pkc?.getClientCapabilities !== 'function') {
        return false;
      }
      try {
        return (await pkc.getClientCapabilities())?.conditionalCreate === true;
      } catch {
        return false;
      }
    },
    async create(options, createOptions = {}) {
      try {
        return (await startRegistration({
          optionsJSON: options as unknown as Parameters<typeof startRegistration>[0]['optionsJSON'],
          useAutoRegister: createOptions.automatic === true,
        })) as unknown as Awaited<ReturnType<Authenticator['create']>>;
      } catch (error) {
        throw fromBrowserError(error);
      }
    },
    async get(options, getOptions = {}) {
      const { signal } = getOptions;
      if (signal?.aborted === true) {
        throw fromBrowserError(Object.assign(new Error('The passkey request was aborted.'), { name: 'AbortError' }));
      }
      // `@simplewebauthn/browser` keeps one ceremony open at a time and closes it on request.
      const close = (): void => WebAuthnAbortService.cancelCeremony();
      signal?.addEventListener('abort', close, { once: true });
      try {
        return (await startAuthentication({
          optionsJSON: options as unknown as Parameters<typeof startAuthentication>[0]['optionsJSON'],
          useBrowserAutofill: getOptions.autofill === true,
        })) as unknown as Awaited<ReturnType<Authenticator['get']>>;
      } catch (error) {
        throw fromBrowserError(error);
      } finally {
        signal?.removeEventListener('abort', close);
      }
    },
    signalUnknownCredential,
    signalAllAcceptedCredentials,
    signalCurrentUserDetails,
  };
}
