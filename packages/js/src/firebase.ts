import {
  createPasskeyClient,
  type AutofillOptions,
  type AutofillOutcome,
  type AutomaticRegisterInput,
  type AutomaticRegisterOutcome,
  type HandoffRequest,
  type ListInput,
  type ReconfirmInput,
  type RemoveInput,
  type RegisterInput,
} from './client.js';
import { PasskeyError } from './errors.js';
import type { Authenticator, GetOptions, PasskeySummary } from './types.js';

/** The part of a Firebase `User` this module uses (structural, so the SDK is not bundled here). */
export interface FirebaseUserLike {
  readonly uid: string;
  getIdToken(forceRefresh?: boolean): Promise<string>;
}

/** The part of a Firebase `Auth` this module uses. */
export interface FirebaseAuthLike {
  readonly currentUser: FirebaseUserLike | null;
}

export interface FirebasePasskeysOptions<A extends FirebaseAuthLike, C> {
  /** The Firebase `Auth` instance (`getAuth(app)`). */
  auth: A;
  /** Firebase's `signInWithCustomToken` from `firebase/auth`. */
  signInWithCustomToken: (auth: A, customToken: string) => Promise<C>;
  /** The hub's passkey routes, for example `https://login.example.nl/passkey`. */
  hubUrl: string;
  authenticator: Authenticator;
  fetch?: typeof fetch;
}

export interface FirebasePasskeys<C> {
  isSupported(): Promise<boolean>;
  supportsAutofill(): Promise<boolean>;
  /**
   * Signs in with a passkey: the hub verifies it and answers a custom token, which is exchanged at
   * Firebase. Resolves with Firebase's `UserCredential`.
   */
  signIn(options?: GetOptions): Promise<C>;
  /**
   * Re-confirms the signed-in user with one of their own passkeys (L18) and exchanges the hub's
   * fresh custom token at Firebase, so the session's sign-in time is renewed. Another member's
   * passkey is refused. Needs a signed-in user.
   */
  reconfirm(input?: ReconfirmInput): Promise<C>;
  /**
   * Conditional mediation (L17), see `PasskeyClient.signInWithAutofill`: resolves with the
   * `UserCredential` once the person picks a passkey in the autofill, or quietly with `aborted` or
   * `unsupported`.
   */
  signInWithAutofill(options?: AutofillOptions): Promise<AutofillOutcome<C>>;
  /**
   * Adds a passkey to the signed-in Firebase user. Needs a recent sign-in and proof inside the
   * request: a user who already has a passkey confirms with it (one extra prompt), and the session
   * must have used a second factor (otherwise {@link isSecondFactorRequired} is true); a user
   * without one is signed in again through `input.reauthenticate`, which must resolve with the new
   * ID token (for example `reauthenticateWithPopup(user, provider)` followed by
   * `user.getIdToken()`). Otherwise it fails with a `PasskeyError` for which
   * {@link isReauthenticationRequired} is true.
   */
  register(input?: RegisterInput): Promise<PasskeySummary>;
  /**
   * Automatic passkey right after a Firebase **password** sign-in (WebAuthn conditional create), see
   * `PasskeyClient.registerAutomatically`. The hub allows it within five minutes of that sign-in and
   * only for a user without a passkey; it mails the holder as for every new passkey.
   */
  registerAutomatically(input?: AutomaticRegisterInput): Promise<AutomaticRegisterOutcome>;
  list(input?: ListInput): Promise<PasskeySummary[]>;
  rename(id: string, name: string): Promise<PasskeySummary>;
  /**
   * Removes a passkey. Needs a recent sign-in **and** a fresh second factor: a passkey
   * (`reconfirm()` first), Firebase multi-factor, or `factorProof` for the server's own
   * `FactorProofVerifier`. Otherwise the hub answers `second_factor_required`. With
   * `newer_second_factor` a Firebase factor added after the account's first passkey has to be
   * removed before this passkey can go.
   */
  remove(id: string, input?: RemoveInput): Promise<void>;
  /** Sends the user's passkeys and name to the passkey provider (Signal API); call after a rename. */
  signalAccount(): Promise<boolean>;
  /** Browser page of the desktop/Android handoff: returns the loopback URL to navigate to. */
  authorizeHandoff(request: HandoffRequest): Promise<string>;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** Reads `{ firebase: { customToken } }` from a hub answer. */
export function customTokenFrom(answer: unknown): string {
  const firebase = isRecord(answer) ? answer.firebase : undefined;
  const token = isRecord(firebase) ? firebase.customToken : undefined;
  if (typeof token === 'string' && /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(token)) {
    return token;
  }
  throw new PasskeyError('invalid_response', 'The sign-in service did not send a usable token.');
}

/** True when the hub asks for a fresh sign-in before this action. */
export function isReauthenticationRequired(error: unknown): boolean {
  return error instanceof PasskeyError && error.serverCode === 'reauthentication_required';
}

/**
 * True when the hub refuses to add a passkey because the account already has a second factor (a
 * passkey or Firebase MFA) and this session did not use one (NIST SP 800-63B-4): sign in with a
 * passkey or with the Firebase second factor, then try again.
 */
export function isSecondFactorRequired(error: unknown): boolean {
  return error instanceof PasskeyError && error.serverCode === 'second_factor_required';
}

/**
 * True when the hub refuses to add a passkey because the account's e-mail address is not verified
 * (`email_not_verified`): ask the person to verify the address, sign in again, then retry.
 */
export function isEmailNotVerified(error: unknown): boolean {
  return error instanceof PasskeyError && error.serverCode === 'email_not_verified';
}

export function createFirebasePasskeys<A extends FirebaseAuthLike, C>(options: FirebasePasskeysOptions<A, C>): FirebasePasskeys<C> {
  async function bearer(): Promise<Record<string, string>> {
    const user = options.auth.currentUser;
    if (user === null) {
      return {};
    }
    return { Authorization: `Bearer ${await user.getIdToken()}` };
  }

  const clientOptions: Parameters<typeof createPasskeyClient>[0] = {
    baseUrl: options.hubUrl,
    authenticator: options.authenticator,
    headers: bearer,
    // Bearer tokens only: the hub never reads cookies, so none are sent to it.
    credentials: 'omit',
  };
  if (options.fetch !== undefined) {
    clientOptions.fetch = options.fetch;
  }
  const client = createPasskeyClient(clientOptions);

  function requireUser(): void {
    if (options.auth.currentUser === null) {
      throw new PasskeyError('server', 'Sign in first.', { status: 401, serverCode: 'unauthenticated' });
    }
  }

  async function exchangeCustomToken(answer: unknown): Promise<C> {
    const token = customTokenFrom(answer);
    try {
      return await options.signInWithCustomToken(options.auth, token);
    } catch (cause) {
      const code = isRecord(cause) && typeof cause.code === 'string' ? cause.code : '';
      if (code === 'auth/network-request-failed') {
        throw new PasskeyError('network', 'Firebase could not be reached.', { cause });
      }
      throw new PasskeyError('server', 'Firebase refused the sign-in.', { cause, serverCode: code || 'firebase' });
    }
  }

  return {
    isSupported: () => client.isSupported(),
    supportsAutofill: () => client.supportsAutofill(),

    async signIn(getOptions = {}) {
      return exchangeCustomToken(await client.signIn<unknown>(getOptions));
    },

    async reconfirm(input = {}) {
      requireUser();
      return exchangeCustomToken(await client.reconfirm<unknown>(input));
    },

    async signInWithAutofill(autofill = {}) {
      const outcome = await client.signInWithAutofill<unknown>(autofill);
      if (outcome.status !== 'signed_in') {
        return outcome;
      }
      return { status: 'signed_in', result: await exchangeCustomToken(outcome.result) };
    },

    async register(input = {}) {
      requireUser();
      return client.register(input);
    },

    async registerAutomatically(input = {}) {
      requireUser();
      return client.registerAutomatically(input);
    },

    async list(input = {}) {
      requireUser();
      return client.list(input);
    },

    async rename(id, name) {
      requireUser();
      return client.rename(id, name);
    },

    async remove(id, input) {
      requireUser();
      return client.remove(id, input);
    },

    async signalAccount() {
      if (options.auth.currentUser === null) {
        return false;
      }
      return client.signalAccount();
    },

    async authorizeHandoff(request) {
      requireUser();
      return client.authorizeHandoff(request);
    },
  };
}

/** The ID token travels only over https, or plain http to this computer itself (PK-12). */
function assertProtected(url: string): void {
  const page = (globalThis as { location?: { href?: string } }).location?.href;
  let target: URL;
  try {
    target = new URL(url, page);
  } catch (cause) {
    if (!/^([a-z][a-z0-9+.-]*:|\/\/)/i.test(url)) {
      return; // Relative, and no page to resolve it against: `fetch` itself refuses it.
    }
    throw new PasskeyError('unknown', 'The session address is not a URL.', { cause });
  }
  const local = ['localhost', '127.0.0.1', '[::1]'].includes(target.hostname);
  if (target.protocol !== 'https:' && !(target.protocol === 'http:' && local)) {
    throw new PasskeyError('unknown', 'The ID token is only sent over https.');
  }
}

/**
 * Exchanges the signed-in user's ID token for the application's own session (step F6 of the
 * design): `POST url` with the ID token as bearer. Resolves with the server's JSON answer. Only over
 * https (or http to this computer), and a redirect is never followed.
 */
export async function exchangeIdToken<T = unknown>(
  url: string,
  user: FirebaseUserLike,
  init: { fetch?: typeof fetch; headers?: Record<string, string>; credentials?: RequestCredentials } = {},
): Promise<T> {
  assertProtected(url);
  const doFetch = init.fetch ?? globalThis.fetch;
  let response: Response;
  try {
    response = await doFetch(url, {
      method: 'POST',
      credentials: init.credentials ?? 'same-origin',
      cache: 'no-store',
      redirect: 'error',
      headers: { Accept: 'application/json', ...init.headers, Authorization: `Bearer ${await user.getIdToken()}` },
    });
  } catch (cause) {
    throw new PasskeyError('network', 'The server could not be reached.', { cause });
  }
  const payload: unknown = await response.json().catch(() => undefined);
  if (!response.ok) {
    const error = isRecord(payload) && isRecord(payload.error) ? payload.error : {};
    const details: { status: number; serverCode?: string } = { status: response.status };
    if (typeof error.code === 'string') {
      details.serverCode = error.code;
    }
    throw new PasskeyError('server', typeof error.message === 'string' ? error.message : `The server answered with status ${response.status}.`, details);
  }
  return payload as T;
}
