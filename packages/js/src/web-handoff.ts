/**
 * The web client's side of the sign-in handoff: a web app on its own origin sends the person to the
 * approval page of the authentication host and redeems the single-use code it gets back (RFC 7636,
 * PKCE S256). The return address is the server's configuration for the client's name
 * (`passkey.handoff.clients`); this module only names the client.
 *
 * ```ts
 * location.assign(await beginWebHandoff('https://auth.example/sign-in-handoff', 'web'));
 * // … on the configured return address (the call also takes code and state out of the address bar):
 * const grant = finishWebHandoff(location);
 * if (grant !== null) {
 *   await post('https://auth.example/passkey/handoff/exchange', {
 *     code: grant.code, code_verifier: grant.codeVerifier, client: 'web',
 *   });
 * }
 * ```
 */
import { PasskeyError } from './errors.js';

const STORAGE_KEY = 'passkey-web-handoff';
const TOKEN = /^[A-Za-z0-9_-]{43}$/;
const CLIENT = /^[A-Za-z0-9._-]{1,64}$/;

/** What the client sends to `handoff/exchange`, together with its client name. */
export interface WebHandoffGrant {
  code: string;
  codeVerifier: string;
}

/**
 * Starts a sign-in: makes a PKCE verifier and a `state`, keeps them in `sessionStorage` (this tab
 * only) and resolves with `pageUrl` extended by `challenge`, `client` and `state`. Navigate there.
 * `pageUrl` is the approval page, `https` (or `http` on a loopback host); a hash route
 * (`/#/sign-in`) gets the parameters behind the route. Starting again replaces the earlier start.
 */
export async function beginWebHandoff(pageUrl: string | URL, client: string): Promise<string> {
  if (typeof client !== 'string' || !CLIENT.test(client)) {
    throw new PasskeyError('unknown', 'The handoff client name is not valid.');
  }
  const url = parsePage(pageUrl);
  const subtle = (globalThis as { crypto?: Crypto }).crypto?.subtle;
  if (subtle === undefined || typeof subtle.digest !== 'function') {
    throw new PasskeyError('unsupported', 'The sign-in needs WebCrypto, which this page does not have.');
  }
  const verifier = randomToken();
  const state = randomToken();
  const challenge = base64url(new Uint8Array(await subtle.digest('SHA-256', new TextEncoder().encode(verifier))));
  try {
    storage().setItem(STORAGE_KEY, JSON.stringify({ verifier, state }));
  } catch (cause) {
    throw new PasskeyError('unsupported', 'The sign-in needs session storage, which this page does not have.', { cause });
  }

  const values = { challenge, client, state };
  if (url.hash.startsWith('#/')) {
    const at = url.hash.indexOf('?');
    const route = at === -1 ? url.hash : url.hash.slice(0, at);
    const query = new URLSearchParams(at === -1 ? '' : url.hash.slice(at + 1));
    apply(query, values);
    // Nothing of ours may stay in the query before the hash, which would be read first.
    for (const name of ['challenge', 'client', 'state', 'port']) {
      url.searchParams.delete(name);
    }
    url.hash = `${route}?${query.toString()}`;
  } else {
    apply(url.searchParams, values);
  }
  return url.toString();
}

/**
 * Reads the return to the client's address. Gives `{ code, codeVerifier }` when `location` carries
 * the `state` of the sign-in this tab started, else `null`: an ordinary page load (no `code` or
 * `state`), a foreign or forged `state`, a malformed code, an `error` (the person declined:
 * `error=denied`), or nothing pending.
 *
 * The pending sign-in is used up by an address with one well-formed `state`, whether it matches or
 * not; any other address keeps it. When the address has a `code` or `state` and is the page's own
 * (`location.href`), `code`, `state` and `error` are removed from the address bar and the current
 * history entry, also when the result is `null`. Read them before the call if you need them, and
 * call this on the return address only.
 */
export function finishWebHandoff(location: string | URL | Location): WebHandoffGrant | null {
  let url: URL;
  try {
    url = new URL(String(location));
  } catch {
    return null;
  }
  const code = url.searchParams.getAll('code');
  const state = url.searchParams.getAll('state');
  if (code.length === 0 && state.length === 0) {
    return null;
  }
  forgetInAddressBar(url);
  if (state.length !== 1 || !TOKEN.test(state[0] ?? '')) {
    return null;
  }
  const pending = takePending();
  if (pending === null || url.searchParams.has('error') || code.length !== 1 || state[0] !== pending.state) {
    return null;
  }
  const value = code[0] ?? '';
  return TOKEN.test(value) ? { code: value, codeVerifier: pending.verifier } : null;
}

/** Takes the answer out of the address bar, when `url` is the address the page is showing. */
function forgetInAddressBar(url: URL): void {
  const { history, location } = globalThis as { history?: History; location?: Location };
  if (history === undefined || typeof history.replaceState !== 'function' || location?.href !== url.href) {
    return;
  }
  const clean = new URL(url.href);
  for (const name of ['code', 'state', 'error']) {
    clean.searchParams.delete(name);
  }
  try {
    history.replaceState(history.state, '', clean.pathname + clean.search + clean.hash);
  } catch {
    // A sandboxed document may refuse; the code is single-use and the sign-in must still finish.
  }
}

function parsePage(pageUrl: string | URL): URL {
  let url: URL;
  try {
    url = new URL(String(pageUrl));
  } catch {
    throw new PasskeyError('unknown', 'The address of the approval page is not valid.');
  }
  const loopback = ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname);
  if ((url.protocol !== 'https:' && !(url.protocol === 'http:' && loopback)) || url.username !== '' || url.password !== '') {
    throw new PasskeyError('unknown', 'The address of the approval page must be https.');
  }
  return url;
}

function apply(target: URLSearchParams, values: Record<string, string>): void {
  target.delete('port');
  for (const [name, value] of Object.entries(values)) {
    target.set(name, value);
  }
}

function storage(): Storage {
  const session = (globalThis as { sessionStorage?: Storage }).sessionStorage;
  if (session === undefined) {
    throw new Error('sessionStorage is not available');
  }
  return session;
}

/** Reads and removes the pending sign-in; `null` when there is none or it is not usable. */
function takePending(): { verifier: string; state: string } | null {
  let text: string | null;
  try {
    const session = storage();
    text = session.getItem(STORAGE_KEY);
    session.removeItem(STORAGE_KEY);
  } catch {
    return null;
  }
  if (text === null) {
    return null;
  }
  try {
    const value: unknown = JSON.parse(text);
    if (typeof value === 'object' && value !== null) {
      const { verifier, state } = value as { verifier?: unknown; state?: unknown };
      if (typeof verifier === 'string' && TOKEN.test(verifier) && typeof state === 'string' && TOKEN.test(state)) {
        return { verifier, state };
      }
    }
  } catch {
    // Not ours, or damaged: nothing to finish.
  }
  return null;
}

/** 32 random bytes, base64url: 43 characters. */
function randomToken(): string {
  return base64url(crypto.getRandomValues(new Uint8Array(32)));
}

function base64url(bytes: Uint8Array): string {
  return btoa(String.fromCharCode(...bytes))
    .replaceAll('+', '-')
    .replaceAll('/', '_')
    .replace(/=+$/, '');
}
