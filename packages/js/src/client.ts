import { PasskeyError } from './errors.js';
import type { PasskeyErrorDetails } from './errors.js';
import type {
  AuthenticationResponseJSON,
  Authenticator,
  CreationOptionsJSON,
  GetOptions,
  PasskeySummary,
  RegistrationResponseJSON,
  RequestOptionsJSON,
  ServerSignal,
} from './types.js';

export interface PasskeyClientOptions {
  /** Where the server's passkey routes live, for example `/passkey` or `https://app.example/passkey`. */
  baseUrl: string;
  authenticator: Authenticator;
  /** Defaults to the global `fetch`. */
  fetch?: typeof fetch;
  /**
   * Extra headers for every request, resolved per request: a CSRF token for cookie sessions
   * (see `laravelCsrfHeaders`), or `Authorization: Bearer …` for token sessions.
   */
  headers?: () => Record<string, string> | Promise<Record<string, string>>;
  /** Cookie policy of `fetch`. Default `same-origin`. */
  credentials?: RequestCredentials;
}

/**
 * A handoff request from the address of the approval page: from the desktop app (`port`, loopback)
 * or from a web client the server knows by name (`client`). Exactly one of the two.
 */
export type HandoffRequest = {
  /** PKCE S256 challenge of the app that asks to sign in. */
  challenge: string;
  state: string;
} & (
  | {
      /** Loopback port the desktop app listens on. */
      port: number;
      client?: never;
    }
  | {
      /** Name of a web client of the server's `passkey.handoff.clients`. */
      client: string;
      port?: never;
    }
);

export interface RegisterInput {
  /** The label of the new passkey in the account's list, such as "Laptop" (1–100 characters). */
  name?: string;
  /**
   * What the passkey prompt and the authenticator's picker show for the account. Sent with
   * `register/options`; only a server set up to take it accepts it (Firebase mode with
   * `passkey.firebase.account_name.from_request`), any other refuses with `invalid_request`.
   * At most 64 letters, digits, spaces and `.,'_()&+@-`.
   */
  user?: { name: string; displayName?: string };
  /**
   * What the passkey is for (L19), such as `hub` or `app-lock`: 1 to 32 lower-case letters, digits,
   * `-` and `_`, starting with a letter. Each purpose has its own `user.id` at the authenticator, so
   * passkeys of different purposes under one relying party never replace each other. Only a server
   * that knows purposes accepts it (the Firebase hub).
   */
  purpose?: string;
  /**
   * Called when the server asks for a fresh sign-in before adding the passkey (`proof.method` =
   * `reauthentication`, the Firebase hub for an account without a passkey): sign the person in
   * again (for Firebase: `reauthenticateWithPopup`/`reauthenticateWithCredential`, which asks for
   * the Firebase second factor when one is enrolled) and resolve with the new ID token. Without it
   * such a registration fails with `serverCode` `reauthentication_required`. An account that
   * already has a passkey confirms with one of them instead (one extra prompt, `proof.method` =
   * `passkey`), and its session must have used a second factor (`second_factor_required`).
   */
  reauthenticate?: () => Promise<string>;
  /**
   * The application's own second factor (for example its authenticator app), added to the `proof` of
   * `register/verify`. The Firebase hub hands it to the server's `FactorProofVerifier`, which is
   * needed to add a passkey to an account without one unless the sign-in used a passkey or Firebase
   * multi-factor.
   */
  factorProof?: Record<string, unknown>;
}

export interface RemoveInput {
  /**
   * The application's own second factor for the server's `FactorProofVerifier`, sent as `proof`.
   * Without it the Firebase hub needs a passkey sign-in (`reconfirm()`) or Firebase multi-factor.
   */
  factorProof?: Record<string, unknown>;
}

export interface ReconfirmInput extends GetOptions {
  /** Only passkeys of this purpose may answer (L19). */
  purpose?: string;
}

export interface AutofillOptions {
  /**
   * Ends the request, for example when the page is left or the person types a username instead.
   * An aborted request is not an error: the outcome is `aborted`.
   */
  signal?: AbortSignal;
  /**
   * How long before the server's challenge expires the open request is closed and a new one
   * started, in milliseconds. Default: 15 seconds, or half of the challenge's lifetime when that
   * is shorter.
   */
  refreshMarginMs?: number;
}

/**
 * How a conditional (autofill) sign-in ended. `aborted` and `unsupported` are quiet outcomes, not
 * errors: nothing is shown to the person.
 */
export type AutofillOutcome<T> = { status: 'signed_in'; result: T } | { status: 'aborted' } | { status: 'unsupported' };

export interface ListInput {
  /** Only the passkeys of this purpose (L19); without it every passkey of the account. */
  purpose?: string;
}

/**
 * {@link PasskeyClient.registerAutomatically}: the fields of {@link RegisterInput} that need no prompt.
 * The Firebase hub asks `factorProof` of a password sign-in without a second factor, unless it is
 * set to do without.
 */
export type AutomaticRegisterInput = Pick<RegisterInput, 'name' | 'user' | 'purpose' | 'factorProof'>;

/** How an automatic passkey ended; only `created` stored anything. */
export type AutomaticRegisterOutcome =
  | { status: 'created'; passkey: PasskeySummary }
  | { status: 'declined' }
  | { status: 'unsupported' };

export interface PasskeyClient {
  isSupported(): Promise<boolean>;
  supportsAutofill(): Promise<boolean>;
  /**
   * Creates a passkey for the signed-in account and stores it at the server. When the server asks
   * for proof first, the person confirms with an existing passkey (one extra prompt) or signs in
   * again through `reauthenticate`, before the new passkey is created.
   */
  register(input?: RegisterInput): Promise<PasskeySummary>;
  /**
   * Automatic passkey (WebAuthn conditional create): call right after a successful password sign-in.
   * The browser's password manager may create a passkey without any prompt; the server allows it only
   * for an account without a passkey, shortly after a password sign-in (the Firebase hub). Quiet by
   * design: resolves with `unsupported` (the browser cannot do it), `declined` (the account does not qualify, or the password manager did
   * not create one, which is the usual outcome) or `created` with the new passkey; only a failure the
   * app should know about rejects. Show the person a short notice after `created`.
   */
  registerAutomatically(input?: AutomaticRegisterInput): Promise<AutomaticRegisterOutcome>;
  /**
   * Signs in with a passkey. Resolves with the server's own answer to a successful sign-in (what
   * that holds is the app's choice: a redirect, a token, a next step such as a second factor).
   * When the server refuses after the person chose a passkey, the `PasskeyError` carries that
   * passkey's `credentialId`.
   */
  signIn<T = unknown>(options?: GetOptions): Promise<T>;
  /**
   * Re-confirms the signed-in account with one of its own passkeys (L18): the request carries the
   * client's `Authorization` header, so the server lists only that account's passkeys, never an
   * empty list, and refuses an answer of anyone else's passkey. Fails with a `server` error
   * (`unauthenticated`) when the client has no `Authorization` header to send.
   */
  reconfirm<T = unknown>(input?: ReconfirmInput): Promise<T>;
  /**
   * Conditional mediation (L17): while the page shows a field with `autocomplete="username webauthn"`
   * the browser offers the person's passkeys in it, without a modal prompt. Resolves when the person
   * chooses one and the server accepts it, with the same answer as {@link signIn}. Close it with the
   * signal; that ends quietly (`aborted`). The request is closed and renewed before the server's
   * challenge expires, and once more when the server says the challenge expired after all
   * (`ceremony_expired`), so a page left open for hours still works. Without browser support the
   * outcome is `unsupported`. Never sends the client's `Authorization` header.
   */
  signInWithAutofill<T = unknown>(options?: AutofillOptions): Promise<AutofillOutcome<T>>;
  list(input?: ListInput): Promise<PasskeySummary[]>;
  rename(id: string, name: string): Promise<PasskeySummary>;
  /** Removes a passkey, then tells the passkey provider which passkeys remain (where supported). */
  remove(id: string, input?: RemoveInput): Promise<void>;
  /**
   * Tells the passkey provider the account's current passkeys and name (WebAuthn Signal API). Call
   * it after the account's name or e-mail address changed. Never rejects because of the signal
   * itself; resolves with whether the platform took both signals.
   */
  signalAccount(): Promise<boolean>;
  /**
   * Browser page of the handoff: asks the server for a single-use code for the signed-in account
   * and returns the URL to send the browser to: the desktop app's loopback address, or the
   * configured `https` address of a web client.
   */
  authorizeHandoff(request: HandoffRequest): Promise<string>;
  /**
   * Browser page of the handoff: the person declined a web client's sign-in. Resolves with the
   * client's configured address that says so (`?error=denied&state=…`); only the server knows it.
   * For the desktop app use `handoffDeniedUrl`.
   */
  denyWebHandoff(request: HandoffRequest): Promise<string>;
}

interface CeremonyStart<T> {
  ceremony: string;
  publicKey: T;
}

/** `https://…?code=…&state=<state>` without user info or fragment. */
function isWebReturn(redirect: string, state: string): boolean {
  const query = webAnswer(redirect, state);
  return query !== null && query.getAll('code').length === 1;
}

/** A refusal for a web client: says `denied` and carries no code. */
function isWebDenial(redirect: string, state: string): boolean {
  const query = webAnswer(redirect, state);
  return query !== null && !query.has('code') && query.getAll('error').join() === 'denied';
}

/** The query of an `https` address without user info or fragment that carries this `state`, else null. */
function webAnswer(redirect: string, state: string): URLSearchParams | null {
  let url: URL;
  try {
    url = new URL(redirect);
  } catch {
    return null;
  }
  const states = url.searchParams.getAll('state');
  return redirect.startsWith('https://') &&
    url.username === '' &&
    url.password === '' &&
    url.hash === '' &&
    states.length === 1 &&
    states[0] === state
    ? url.searchParams
    : null;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isSummary(value: unknown): value is PasskeySummary {
  return (
    isRecord(value) &&
    typeof value.id === 'string' &&
    typeof value.name === 'string' &&
    typeof value.createdAt === 'string' &&
    (value.lastUsedAt === null || typeof value.lastUsedAt === 'string') &&
    typeof value.synced === 'boolean' &&
    Array.isArray(value.transports)
  );
}

function ceremonyStart<T>(value: unknown): CeremonyStart<T> {
  if (
    isRecord(value) &&
    typeof value.ceremony === 'string' &&
    value.ceremony !== '' &&
    isRecord(value.publicKey) &&
    typeof value.publicKey.challenge === 'string'
  ) {
    return { ceremony: value.ceremony, publicKey: value.publicKey as T };
  }
  throw new PasskeyError('invalid_response', 'The server sent passkey options this client cannot read.');
}

function serverSignal(value: unknown): ServerSignal | null {
  const signal = isRecord(value) ? value.signal : undefined;
  if (
    isRecord(signal) &&
    typeof signal.rpId === 'string' &&
    typeof signal.userId === 'string' &&
    Array.isArray(signal.allAcceptedCredentialIds) &&
    signal.allAcceptedCredentialIds.every((id) => typeof id === 'string')
  ) {
    const result: ServerSignal = { rpId: signal.rpId, userId: signal.userId, allAcceptedCredentialIds: signal.allAcceptedCredentialIds as string[] };
    if (typeof signal.name === 'string' && typeof signal.displayName === 'string') {
      result.name = signal.name;
      result.displayName = signal.displayName;
    }
    return result;
  }
  return null;
}

function summary(value: unknown): PasskeySummary {
  const passkey = isRecord(value) ? value.passkey : undefined;
  if (isSummary(passkey)) {
    return passkey;
  }
  throw new PasskeyError('invalid_response', 'The server sent a passkey this client cannot read.');
}

/** The same error, knowing which passkey the person chose. Anything that is not an ID is left out. */
function withCredentialId(error: unknown, credentialId: unknown): unknown {
  if (!(error instanceof PasskeyError) || typeof credentialId !== 'string' || !/^[A-Za-z0-9_-]{1,1400}$/.test(credentialId)) {
    return error;
  }
  const details: PasskeyErrorDetails = { credentialId, cause: error.cause };
  if (error.status !== undefined) {
    details.status = error.status;
  }
  if (error.serverCode !== undefined) {
    details.serverCode = error.serverCode;
  }
  if (error.unknownCredential) {
    details.unknownCredential = true;
  }
  const known = new PasskeyError(error.code, error.message, details);
  if (error.stack !== undefined) {
    known.stack = error.stack;
  }
  return known;
}

export function createPasskeyClient(options: PasskeyClientOptions): PasskeyClient {
  const base = options.baseUrl.replace(/\/+$/, '');
  const { authenticator } = options;
  const credentials = options.credentials ?? 'same-origin';

  /**
   * `anonymous`: a request that must not carry the client's `Authorization` header, so that a
   * discoverable sign-in stays one even when the page also holds a signed-in session.
   */
  async function call(method: string, path: string, body?: unknown, anonymous = false): Promise<unknown> {
    const doFetch = options.fetch ?? globalThis.fetch;
    const headers: Record<string, string> = { Accept: 'application/json', ...(await options.headers?.()) };
    if (anonymous) {
      for (const name of Object.keys(headers)) {
        if (name.toLowerCase() === 'authorization') {
          delete headers[name];
        }
      }
    }
    // A redirect is never followed: it could carry a passkey answer or a bearer token to another
    // address. `fetch` then rejects, which is reported as `network` (as the Rust client does).
    const init: RequestInit = { method, headers, credentials, cache: 'no-store', redirect: 'error' };
    if (body !== undefined) {
      headers['Content-Type'] = 'application/json';
      init.body = JSON.stringify(body);
    }

    let response: Response;
    try {
      response = await doFetch(base + path, init);
    } catch (cause) {
      throw new PasskeyError('network', 'The server could not be reached.', { cause });
    }

    let payload: unknown = undefined;
    if (response.status !== 204) {
      try {
        payload = await response.json();
      } catch (cause) {
        if (response.ok) {
          throw new PasskeyError('invalid_response', 'The server did not answer with JSON.', { cause });
        }
      }
    }
    if (!response.ok) {
      const error = isRecord(payload) && isRecord(payload.error) ? payload.error : {};
      const details: { status: number; serverCode?: string; unknownCredential?: boolean } = { status: response.status };
      if (typeof error.code === 'string') {
        details.serverCode = error.code;
      }
      if (error.unknownCredential === true) {
        details.unknownCredential = true;
      }
      throw new PasskeyError(
        'server',
        typeof error.message === 'string' ? error.message : `The server answered with status ${response.status}.`,
        details,
      );
    }
    return payload;
  }

  async function requireSupport(): Promise<void> {
    if (!(await authenticator.isSupported())) {
      throw new PasskeyError('unsupported', 'Passkeys are not supported on this device.');
    }
  }

  /** Sends the signals a server answer carries; never throws. */
  async function sendSignals(signal: ServerSignal | null): Promise<boolean> {
    if (signal === null) {
      return false;
    }
    let ok = (await authenticator.signalAllAcceptedCredentials?.(signal).catch(() => false)) ?? false;
    if (signal.name !== undefined && signal.displayName !== undefined) {
      const details = { rpId: signal.rpId, userId: signal.userId, name: signal.name, displayName: signal.displayName };
      ok = ((await authenticator.signalCurrentUserDetails?.(details).catch(() => false)) ?? false) && ok;
    }
    return ok;
  }

  /** Fetches the account's signals from the passkey list and sends them; never throws. */
  async function refreshSignals(): Promise<boolean> {
    if (authenticator.signalAllAcceptedCredentials === undefined && authenticator.signalCurrentUserDetails === undefined) {
      return false;
    }
    try {
      return await sendSignals(serverSignal(await call('GET', '/passkeys')));
    } catch {
      return false;
    }
  }

  /**
   * Sends a sign-in answer to `login/verify` (without the `Authorization` header) and handles what
   * every sign-in path shares: when the server no longer holds the passkey it tells the passkey
   * provider (`signalUnknownCredential`), a refusal carries the chosen passkey's `credentialId`,
   * and the signals of a successful answer are sent.
   */
  async function finishSignIn<T>(start: CeremonyStart<RequestOptionsJSON>, credential: AuthenticationResponseJSON): Promise<T> {
    let answer: unknown;
    try {
      answer = await call('POST', '/login/verify', { ceremony: start.ceremony, credential }, true);
    } catch (error) {
      const rpId = start.publicKey.rpId;
      if (error instanceof PasskeyError && error.unknownCredential && typeof rpId === 'string') {
        await authenticator.signalUnknownCredential?.({ rpId, credentialId: credential.id }).catch(() => false);
      }
      throw withCredentialId(error, credential.id);
    }
    await sendSignals(serverSignal(answer));
    return answer as T;
  }

  /** What `register/verify` needs as `proof`, gathered before the new passkey is created. */
  async function gatherProof(proof: unknown, input: RegisterInput): Promise<Record<string, unknown> | undefined> {
    if (proof === undefined) {
      return undefined;
    }
    if (isRecord(proof) && proof.method === 'passkey' && typeof proof.ceremony === 'string' && isRecord(proof.publicKey)) {
      const confirmation = await authenticator.get(proof.publicKey as unknown as RequestOptionsJSON);
      return { ceremony: proof.ceremony, credential: confirmation };
    }
    if (isRecord(proof) && proof.method === 'reauthentication') {
      if (input.reauthenticate === undefined) {
        throw new PasskeyError('server', 'Sign in again to add a passkey.', { status: 403, serverCode: 'reauthentication_required' });
      }
      return { idToken: await input.reauthenticate() };
    }
    throw new PasskeyError('invalid_response', 'The server asked for a proof this client does not know.');
  }

  return {
    isSupported: () => authenticator.isSupported(),
    supportsAutofill: () => authenticator.supportsAutofill(),

    async register(input = {}) {
      await requireSupport();
      const optionsBody: Record<string, unknown> = {};
      if (input.user !== undefined) {
        optionsBody.user = input.user;
      }
      if (input.purpose !== undefined) {
        optionsBody.purpose = input.purpose;
      }
      const options = await call('POST', '/register/options', Object.keys(optionsBody).length === 0 ? undefined : optionsBody);
      const start = ceremonyStart<CreationOptionsJSON>(options);
      // The existing factor comes first, then the new passkey is created.
      const proof = await gatherProof(isRecord(options) ? options.proof : undefined, input);
      const credential: RegistrationResponseJSON = await authenticator.create(start.publicKey);
      const body: Record<string, unknown> = { ceremony: start.ceremony, credential };
      if (input.name !== undefined) {
        body.name = input.name;
      }
      if (proof !== undefined) {
        // The library's own fields win: the application's factor never replaces them.
        body.proof = { ...input.factorProof, ...proof };
      }
      return summary(await call('POST', '/register/verify', body));
    },

    async registerAutomatically(input = {}) {
      if (!(await authenticator.isSupported()) || authenticator.supportsAutomatic === undefined || !(await authenticator.supportsAutomatic())) {
        return { status: 'unsupported' as const };
      }
      const optionsBody: Record<string, unknown> = { automatic: true };
      if (input.user !== undefined) {
        optionsBody.user = input.user;
      }
      if (input.purpose !== undefined) {
        optionsBody.purpose = input.purpose;
      }
      let started: unknown;
      try {
        started = await call('POST', '/register/options', optionsBody);
      } catch (error) {
        // The account does not qualify (already has a passkey, no recent password sign-in): quiet.
        if (error instanceof PasskeyError && error.status !== undefined && [403, 422].includes(error.status)) {
          return { status: 'declined' as const };
        }
        throw error;
      }
      const start = ceremonyStart<CreationOptionsJSON>(started);
      let credential: RegistrationResponseJSON;
      try {
        credential = await authenticator.create(start.publicKey, { automatic: true });
      } catch (error) {
        // The password manager chose not to create one (or the person had no saved password): quiet.
        if (error instanceof PasskeyError && ['cancelled', 'unsupported', 'already_registered'].includes(error.code)) {
          return { status: 'declined' as const };
        }
        throw error;
      }
      const body: Record<string, unknown> = { ceremony: start.ceremony, credential };
      if (input.name !== undefined) {
        body.name = input.name;
      }
      if (input.factorProof !== undefined) {
        body.proof = input.factorProof;
      }
      try {
        return { status: 'created' as const, passkey: summary(await call('POST', '/register/verify', body)) };
      } catch (error) {
        // The password manager holds a passkey the server refused: tell it to drop it (Chrome guidance).
        // Only for a definite refusal (4xx): after a timeout or 5xx the server may have stored it.
        const rpId = start.publicKey.rp.id;
        const refused = error instanceof PasskeyError && error.status !== undefined && error.status >= 400 && error.status < 500;
        if (refused && typeof rpId === 'string') {
          await authenticator.signalUnknownCredential?.({ rpId, credentialId: credential.id }).catch(() => false);
        }
        throw error;
      }
    },

    async signIn<T = unknown>(getOptions: GetOptions = {}) {
      await requireSupport();
      const start = ceremonyStart<RequestOptionsJSON>(await call('POST', '/login/options', undefined, true));
      const credential: AuthenticationResponseJSON = await authenticator.get(start.publicKey, getOptions);
      return finishSignIn<T>(start, credential);
    },

    async reconfirm<T = unknown>(input: ReconfirmInput = {}) {
      await requireSupport();
      const { purpose, ...getOptions } = input;
      const start = ceremonyStart<RequestOptionsJSON>(
        await call('POST', '/login/options', purpose === undefined ? undefined : { purpose }),
      );
      const credential: AuthenticationResponseJSON = await authenticator.get(start.publicKey, getOptions);
      return finishSignIn<T>(start, credential);
    },

    async signInWithAutofill<T = unknown>(input: AutofillOptions = {}): Promise<AutofillOutcome<T>> {
      const outer = input.signal;
      const pageDone = (): boolean => outer?.aborted === true;
      if (!(await authenticator.isSupported()) || !(await authenticator.supportsAutofill())) {
        return { status: 'unsupported' };
      }
      let renewedAfterExpiry = false;
      for (;;) {
        if (pageDone()) {
          return { status: 'aborted' };
        }
        const start = ceremonyStart<RequestOptionsJSON>(await call('POST', '/login/options', undefined, true));
        if (pageDone()) {
          return { status: 'aborted' };
        }
        // One open request per challenge: it is closed by the page (outer signal) or, shortly
        // before the challenge expires, by the timer below, and then replaced by a new one.
        const inner = new AbortController();
        const closeWithPage = (): void => inner.abort();
        outer?.addEventListener('abort', closeWithPage, { once: true });
        let renew = false;
        const lifetime = start.publicKey.timeout;
        const margin = input.refreshMarginMs ?? Math.min(15_000, typeof lifetime === 'number' ? lifetime / 2 : 15_000);
        const timer =
          typeof lifetime === 'number' && lifetime > 0
            ? globalThis.setTimeout(() => {
                renew = true;
                inner.abort();
              }, Math.max(0, lifetime - margin))
            : undefined;
        let credential: AuthenticationResponseJSON;
        try {
          credential = await authenticator.get(start.publicKey, { autofill: true, signal: inner.signal });
        } catch (error) {
          if (pageDone()) {
            return { status: 'aborted' };
          }
          if (renew) {
            continue;
          }
          throw error;
        } finally {
          globalThis.clearTimeout(timer);
          outer?.removeEventListener('abort', closeWithPage);
        }
        if (pageDone()) {
          return { status: 'aborted' };
        }
        try {
          return { status: 'signed_in', result: await finishSignIn<T>(start, credential) };
        } catch (error) {
          if (!renewedAfterExpiry && error instanceof PasskeyError && error.serverCode === 'ceremony_expired') {
            renewedAfterExpiry = true;
            continue;
          }
          throw error;
        }
      }
    },

    async list(input: ListInput = {}) {
      const payload = await call('GET', input.purpose === undefined ? '/passkeys' : `/passkeys?purpose=${encodeURIComponent(input.purpose)}`);
      const passkeys = isRecord(payload) ? payload.passkeys : undefined;
      if (Array.isArray(passkeys) && passkeys.every(isSummary)) {
        return passkeys;
      }
      throw new PasskeyError('invalid_response', 'The server sent a passkey list this client cannot read.');
    },

    async rename(id, name) {
      return summary(await call('PATCH', `/passkeys/${encodeURIComponent(id)}`, { name }));
    },

    async remove(id, input = {}) {
      await call('DELETE', `/passkeys/${encodeURIComponent(id)}`, input.factorProof === undefined ? undefined : { proof: input.factorProof });
      await refreshSignals();
    },

    signalAccount: () => refreshSignals(),

    async authorizeHandoff(request) {
      const payload = await call('POST', '/handoff/authorize', request);
      const redirect = isRecord(payload) ? payload.redirect : undefined;
      // The server builds the loopback URL itself; anything else is refused here as well, so a
      // tampered answer can never send the code to another host. A web client's address is only
      // known to the server: there the answer must be `https` and carry this request's `state`.
      if (
        typeof redirect === 'string' &&
        (request.client === undefined
          ? redirect.startsWith(`http://127.0.0.1:${request.port}/`)
          : isWebReturn(redirect, request.state))
      ) {
        return redirect;
      }
      throw new PasskeyError('invalid_response', 'The server sent a handoff address this client refuses.');
    },

    async denyWebHandoff(request) {
      if (typeof request?.client !== 'string') {
        throw new PasskeyError('unknown', 'Only the sign-in of a web client is refused through the server.');
      }
      const payload = await call('POST', '/handoff/deny', { client: request.client, state: request.state });
      const redirect = isRecord(payload) ? payload.redirect : undefined;
      if (typeof redirect === 'string' && isWebDenial(redirect, request.state)) {
        return redirect;
      }
      throw new PasskeyError('invalid_response', 'The server sent a handoff address this client refuses.');
    },
  };
}

/**
 * Headers for a Laravel cookie session: echoes the `XSRF-TOKEN` cookie as `X-XSRF-TOKEN`.
 * Pass it as `headers` when the passkey routes sit behind the `web` middleware group.
 */
export function laravelCsrfHeaders(cookieSource: () => string = () => document.cookie): () => Record<string, string> {
  return () => {
    const match = /(?:^|;\s*)XSRF-TOKEN=([^;]+)/.exec(cookieSource());
    return match?.[1] === undefined ? {} : { 'X-XSRF-TOKEN': decodeURIComponent(match[1]) };
  };
}
