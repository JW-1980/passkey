import { createPasskeyClient, laravelCsrfHeaders } from './client.js';
import type { HandoffRequest, PasskeyClient, RegisterInput } from './client.js';
import { isPasskeyError, PasskeyError } from './errors.js';
import { handoffConfirmationCode } from './handoff-code.js';
import { handoffDeniedUrl, readHandoffRequest } from './handoff.js';
import type { Authenticator, GetOptions, PasskeySummary } from './types.js';

/**
 * The drop-in script of the Laravel package (`GET {prefix}/client.js`): one global,
 * `window.Passkey`, configured from the place the script was loaded from. This module holds the
 * logic without touching the DOM, so that it can be tested; `dropin.global.ts` is the bundle entry
 * that reads the page and installs the global.
 */

type HeaderSource = () => Record<string, string> | Promise<Record<string, string>>;

export interface DropInConfig {
  /**
   * Where the passkey routes live: an absolute `https` address (`http` only on a loopback host or
   * on the page's own origin), or a path on the page's origin.
   */
  baseUrl?: string;
  /**
   * Headers for every request, as an object or as a function called per request. Replaces the
   * default (the Laravel CSRF header); `null` brings the default back.
   */
  headers?: Record<string, string> | HeaderSource | null;
  /** Cookie policy of `fetch`. Default `same-origin`. */
  credentials?: RequestCredentials;
  /**
   * The approval page also serves web clients (`client=…` in its address). Off by default. A page
   * that switches it on shows the client's name (`request.client`) before the person approves.
   */
  webClients?: boolean;
}

/** What the script tag said. The bundle entry reads it from the real `<script>` element only. */
export interface DropInScript {
  /** The absolute address the script was loaded from. */
  src: string;
  /** The `data-base-url` attribute, `null` when absent. Only an address on the page's origin counts. */
  baseUrl: string | null;
}

export interface DropInEnvironment {
  /** `null` when the script element is unknown (a module script, or evaluated by other code). */
  script: DropInScript | null;
  /** The page's address, read per call. */
  pageUrl: () => string;
  /** The page's cookie string, read per request. */
  cookies: () => string;
  authenticator: Authenticator;
  /** Defaults to the global `fetch`. */
  fetch?: typeof fetch;
}

export interface PasskeyDropIn {
  isSupported(): Promise<boolean>;
  supportsAutofill(): Promise<boolean>;
  register(input?: RegisterInput): Promise<PasskeySummary>;
  signIn<T = unknown>(options?: GetOptions): Promise<T>;
  list(): Promise<PasskeySummary[]>;
  rename(id: string, name: string): Promise<PasskeySummary>;
  remove(id: string): Promise<void>;
  /**
   * Tells the passkey provider the account's current passkeys and name (WebAuthn Signal API),
   * where the browser supports it; call after the account's name or e-mail address changed.
   * Resolves with whether the platform took the signals; never rejects because of a signal.
   */
  signalAccount(): Promise<boolean>;
  /**
   * The request in the page address, or `null` when the address holds no valid one. A web client's
   * request counts only after `configure({ webClients: true })`.
   */
  handoffRequest(): HandoffRequest | null;
  /**
   * Asks for the single-use code and resolves with the address to navigate to: the desktop app's
   * loopback address or the web client's configured one. Call it only on the person's own click.
   */
  authorizeHandoff(request?: HandoffRequest): Promise<string>;
  /** The loopback address that tells the desktop app the person declined. */
  denyHandoffUrl(request?: HandoffRequest, callbackPath?: string): string;
  /** The same for a web client: asks the server for the client's address that says so. */
  denyWebHandoff(request?: HandoffRequest): Promise<string>;
  /**
   * The confirmation code of the desktop sign-in (for example `6W58-LQ43`), to show next to the
   * question: the desktop app shows the same code while it waits. A web client has none: the call
   * rejects, show `request.client` instead.
   */
  handoffConfirmationCode(request?: HandoffRequest): Promise<string>;
  isPasskeyError(value: unknown): value is PasskeyError;
  configure(config: DropInConfig): PasskeyDropIn;
  /** The address the requests go to, `null` while it is not known. */
  readonly baseUrl: string | null;
  readonly PasskeyError: typeof PasskeyError;
}

/** The file name under which the Laravel route serves the script; its directory is the base URL. */
const ROUTE_FILE = 'client.js';

const NO_BASE_URL =
  'The passkey base URL is not known: the script was not loaded from the passkey routes. ' +
  'Add data-base-url to the script tag or call Passkey.configure({ baseUrl }).';

function configurationError(message: string): PasskeyError {
  return new PasskeyError('unknown', message);
}

const LOOPBACK: readonly string[] = ['localhost', '127.0.0.1', '[::1]'];

function sameOrigin(address: string, pageUrl: string): boolean {
  try {
    return new URL(address).origin === new URL(pageUrl).origin;
  } catch {
    return false;
  }
}

/**
 * Turns a configured base URL into an absolute one without a trailing slash. Accepted, as by the
 * Rust client: `https` anywhere, `http` on a loopback host (`localhost`, `127.0.0.1`, `[::1]`),
 * and a relative value, which is resolved against the page address (not against `<base href>`).
 * An absolute address on the page's own origin counts as relative, so a site developed over plain
 * `http` on another host name keeps working for its own routes and for nothing else. No
 * credentials, query or fragment.
 */
export function resolveBaseUrl(value: string, pageUrl: string): string {
  let url: URL;
  try {
    url = new URL(value, pageUrl);
  } catch {
    throw configurationError('The passkey base URL is not a valid address.');
  }
  const secure =
    url.protocol === 'https:' ||
    (url.protocol === 'http:' && (LOOPBACK.includes(url.hostname.toLowerCase()) || sameOrigin(url.href, pageUrl)));
  if (
    value.trim() === '' ||
    !secure ||
    url.username !== '' ||
    url.password !== '' ||
    url.search !== '' ||
    url.hash !== '' ||
    value.includes('?') ||
    value.includes('#')
  ) {
    throw configurationError(
      'The passkey base URL must be an https address (http only on a loopback host or on the page\'s own origin) without credentials, query or fragment.',
    );
  }
  return url.origin + url.pathname.replace(/\/+$/, '');
}

/**
 * The base URL a script tag stands for: its `data-base-url` when present, otherwise the directory
 * of the script when it was loaded from the package's route (`…/client.js`). Either way only an
 * address on the page's own origin: a tag is markup, and markup can be injected. Routes on another
 * origin are named by page script, with `configure`. Anything else gives no answer, and the page
 * has to say where the routes are:
 *
 * - a `data-base-url` on another origin is refused: a tag that injected markup adds (or the
 *   attribute it adds to the real tag) would otherwise send the sign-in to another server;
 * - a copy under another name (the published `vendor/passkey/passkey.js`, a CDN) says nothing
 *   about the routes;
 * - a script address on another origin is not trusted as a base URL. The address a script element
 *   reports is resolved against the document's base URL, which injected markup (`<base href>`)
 *   can change; a passkey request that follows it would hand the sign-in to another server.
 */
export function scriptBaseUrl(script: DropInScript | null, pageUrl: string): string | null {
  if (script === null) {
    return null;
  }
  if (script.baseUrl !== null) {
    const stated = resolveBaseUrl(script.baseUrl, pageUrl);
    if (!sameOrigin(stated, pageUrl)) {
      throw configurationError(
        'The data-base-url of the passkey script tag points to another origin than the page and is not used. ' +
          'Call Passkey.configure({ baseUrl }) from the page script for passkey routes on another origin.',
      );
    }
    return stated;
  }
  let source: URL;
  try {
    source = new URL(script.src);
  } catch {
    return null;
  }
  if (!source.pathname.endsWith(`/${ROUTE_FILE}`)) {
    return null;
  }
  if (!sameOrigin(source.href, pageUrl)) {
    throw configurationError(
      'The passkey script was loaded from another origin than the page, so its address is not used as the base URL. ' +
        'Add data-base-url to the script tag or call Passkey.configure({ baseUrl }).',
    );
  }
  return resolveBaseUrl(source.origin + source.pathname.slice(0, -ROUTE_FILE.length), pageUrl);
}

/**
 * Installs the global once, as a property that can be neither reassigned nor redefined. Returns
 * false, without calling `create`, when it is already there: a second copy of the script (a tag
 * that injected markup adds, with its own attributes) then changes nothing. A value that page
 * script or a named element put there before the first run is replaced.
 */
export function installGlobal<T>(target: object, name: string, create: () => T): boolean {
  const existing = Object.getOwnPropertyDescriptor(target, name);
  if (existing !== undefined && existing.configurable === false) {
    return false;
  }
  Object.defineProperty(target, name, { value: create(), writable: false, configurable: false, enumerable: true });
  return true;
}

const CREDENTIALS: readonly string[] = ['omit', 'same-origin', 'include'];

export function createDropIn(environment: DropInEnvironment): PasskeyDropIn {
  const { authenticator } = environment;
  let baseUrl: string | null = null;
  let baseUrlProblem = NO_BASE_URL;
  let headers: HeaderSource | null = null;
  let credentials: RequestCredentials = 'same-origin';
  let webClients = false;
  let client: PasskeyClient | null = null;

  try {
    baseUrl = scriptBaseUrl(environment.script, environment.pageUrl());
  } catch (error) {
    // A wrong data-base-url must not break the page at load; every server call reports it.
    baseUrlProblem = isPasskeyError(error) ? error.message : NO_BASE_URL;
  }

  /**
   * The Laravel CSRF token goes to the page's own origin only. An application whose passkey routes
   * live on another origin supplies its own headers (a bearer token) with `configure`.
   */
  function defaultHeaders(base: string): HeaderSource {
    const csrf = laravelCsrfHeaders(environment.cookies);
    return () => (sameOrigin(base, environment.pageUrl()) ? csrf() : {});
  }

  function server(): PasskeyClient {
    if (baseUrl === null) {
      throw configurationError(baseUrlProblem);
    }
    if (client === null) {
      const options: Parameters<typeof createPasskeyClient>[0] = {
        baseUrl,
        authenticator,
        headers: headers ?? defaultHeaders(baseUrl),
        credentials,
      };
      if (environment.fetch !== undefined) {
        options.fetch = environment.fetch;
      }
      client = createPasskeyClient(options);
    }
    return client;
  }

  function requestFromPage(): HandoffRequest {
    const request = readHandoffRequest(environment.pageUrl(), { webClients });
    if (request === null) {
      throw configurationError('The page address holds no valid sign-in handoff request.');
    }
    return request;
  }

  const api: PasskeyDropIn = {
    isSupported: () => authenticator.isSupported(),
    supportsAutofill: () => authenticator.supportsAutofill(),
    register: async (input) => server().register(input),
    signIn: async <T = unknown>(options?: GetOptions) => server().signIn<T>(options),
    list: async () => server().list(),
    rename: async (id, name) => server().rename(id, name),
    remove: async (id) => server().remove(id),
    signalAccount: async () => server().signalAccount(),

    handoffRequest: () => readHandoffRequest(environment.pageUrl(), { webClients }),
    authorizeHandoff: async (request) => server().authorizeHandoff(request ?? requestFromPage()),
    denyHandoffUrl: (request, callbackPath) => handoffDeniedUrl(request ?? requestFromPage(), callbackPath),
    denyWebHandoff: async (request) => server().denyWebHandoff(request ?? requestFromPage()),
    handoffConfirmationCode: async (request) => {
      const asked = request ?? requestFromPage();
      if (asked.client !== undefined) {
        throw configurationError('A web client sign-in has no confirmation code: show the client name (request.client) instead.');
      }
      return handoffConfirmationCode(asked.state);
    },

    isPasskeyError,

    configure(config) {
      if (typeof config !== 'object' || config === null) {
        throw configurationError('Passkey.configure expects an object.');
      }
      // Everything is checked before anything is applied: a refused call changes nothing.
      let nextBaseUrl = baseUrl;
      let nextHeaders = headers;
      let nextCredentials = credentials;
      if (config.baseUrl !== undefined) {
        if (typeof config.baseUrl !== 'string') {
          throw configurationError('Passkey.configure: baseUrl must be a string.');
        }
        nextBaseUrl = resolveBaseUrl(config.baseUrl, environment.pageUrl());
      }
      if (config.headers !== undefined) {
        const given = config.headers;
        if (given === null) {
          nextHeaders = null;
        } else if (typeof given === 'function') {
          nextHeaders = given;
        } else if (typeof given === 'object') {
          const fixed = { ...given };
          nextHeaders = () => ({ ...fixed });
        } else {
          throw configurationError('Passkey.configure: headers must be an object, a function or null.');
        }
      }
      if (config.credentials !== undefined) {
        if (!CREDENTIALS.includes(config.credentials)) {
          throw configurationError('Passkey.configure: credentials must be "omit", "same-origin" or "include".');
        }
        nextCredentials = config.credentials;
      }
      if (config.webClients !== undefined && typeof config.webClients !== 'boolean') {
        throw configurationError('Passkey.configure: webClients must be true or false.');
      }
      baseUrl = nextBaseUrl;
      headers = nextHeaders;
      credentials = nextCredentials;
      webClients = config.webClients ?? webClients;
      client = null;
      return api;
    },

    get baseUrl() {
      return baseUrl;
    },
    PasskeyError,
  };
  return Object.freeze(api);
}
