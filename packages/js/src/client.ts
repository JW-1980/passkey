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

export interface HandoffRequest {
  /** PKCE S256 challenge of the desktop app. */
  challenge: string;
  /** Loopback port the desktop app listens on. */
  port: number;
  state: string;
}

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

export interface PasskeyClient {
  isSupported(): Promise<boolean>;
  supportsAutofill(): Promise<boolean>;
  /** Creates a passkey for the signed-in account and stores it at the server. */
  register(input?: RegisterInput): Promise<PasskeySummary>;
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
  remove(id: string): Promise<void>;
  /**
   * Browser page of the desktop handoff: asks the server for a single-use code for the signed-in
   * account and returns the loopback URL to send the browser to.
   */
  authorizeHandoff(request: HandoffRequest): Promise<string>;
}

interface CeremonyStart<T> {
  ceremony: string;
  publicKey: T;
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
      const details: { status: number; serverCode?: string } = { status: response.status };
      if (typeof error.code === 'string') {
        details.serverCode = error.code;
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
      const start = ceremonyStart<CreationOptionsJSON>(
        await call('POST', '/register/options', Object.keys(optionsBody).length === 0 ? undefined : optionsBody),
      );
      const credential: RegistrationResponseJSON = await authenticator.create(start.publicKey);
      const body: Record<string, unknown> = { ceremony: start.ceremony, credential };
      if (input.name !== undefined) {
        body.name = input.name;
      }
      return summary(await call('POST', '/register/verify', body));
    },

    async signIn<T = unknown>(getOptions: GetOptions = {}) {
      await requireSupport();
      const start = ceremonyStart<RequestOptionsJSON>(await call('POST', '/login/options', undefined, true));
      const credential: AuthenticationResponseJSON = await authenticator.get(start.publicKey, getOptions);
      try {
        return (await call('POST', '/login/verify', { ceremony: start.ceremony, credential }, true)) as T;
      } catch (error) {
        throw withCredentialId(error, credential.id);
      }
    },

    async reconfirm<T = unknown>(input: ReconfirmInput = {}) {
      await requireSupport();
      const { purpose, ...getOptions } = input;
      const start = ceremonyStart<RequestOptionsJSON>(
        await call('POST', '/login/options', purpose === undefined ? undefined : { purpose }),
      );
      const credential: AuthenticationResponseJSON = await authenticator.get(start.publicKey, getOptions);
      try {
        return (await call('POST', '/login/verify', { ceremony: start.ceremony, credential }, true)) as T;
      } catch (error) {
        throw withCredentialId(error, credential.id);
      }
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
          return { status: 'signed_in', result: (await call('POST', '/login/verify', { ceremony: start.ceremony, credential }, true)) as T };
        } catch (error) {
          if (!renewedAfterExpiry && error instanceof PasskeyError && error.serverCode === 'ceremony_expired') {
            renewedAfterExpiry = true;
            continue;
          }
          throw withCredentialId(error, credential.id);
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

    async remove(id) {
      await call('DELETE', `/passkeys/${encodeURIComponent(id)}`);
    },

    async authorizeHandoff(request) {
      const payload = await call('POST', '/handoff/authorize', request);
      const redirect = isRecord(payload) ? payload.redirect : undefined;
      // The server builds the loopback URL itself; anything else is refused here as well, so a
      // tampered answer can never send the code to another host.
      if (typeof redirect === 'string' && redirect.startsWith(`http://127.0.0.1:${request.port}/`)) {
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
