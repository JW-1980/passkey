import type { HandoffRequest } from './client.js';
import { PasskeyError } from './errors.js';

export { handoffConfirmationCode } from './handoff-code.js';

const TOKEN = /^[A-Za-z0-9_-]{43}$/;
const CLIENT = /^[A-Za-z0-9._-]{1,64}$/;

export interface ReadHandoffOptions {
  /**
   * Also accept the request of a web client (`client=…`). Off by default: an approval page written
   * for the desktop app shows a confirmation code, which a web client does not have. A page that
   * switches this on shows the client's name (`request.client`) and asks before it approves.
   */
  webClients?: boolean;
}

/**
 * Reads a handoff request from the address of the approval page: `challenge`, `state` and exactly
 * one of `port` (desktop app) or, with `webClients`, `client` (web client), either in the query
 * (`/desktop-sign-in?challenge=…`) or behind a hash route (`/#/desktop-sign-in?challenge=…`).
 * Returns `null` when the address holds no valid request; the page must then show an error instead
 * of asking the server for a code.
 */
export function readHandoffRequest(address: string | URL, options: ReadHandoffOptions = {}): HandoffRequest | null {
  let url: URL;
  try {
    url = new URL(String(address));
  } catch {
    return null;
  }
  const hashQuery = url.hash.includes('?') ? url.hash.slice(url.hash.indexOf('?') + 1) : '';
  const parameters = url.searchParams.has('challenge') ? url.searchParams : new URLSearchParams(hashQuery);

  const challenge = parameters.getAll('challenge');
  const port = parameters.getAll('port');
  const client = parameters.getAll('client');
  const state = parameters.getAll('state');
  if (challenge.length !== 1 || port.length + client.length !== 1 || state.length !== 1) {
    return null;
  }
  const [challengeValue, stateValue] = [challenge[0] ?? '', state[0] ?? ''];
  if (!TOKEN.test(challengeValue) || !TOKEN.test(stateValue)) {
    return null;
  }
  if (client.length === 1) {
    if (options.webClients !== true) {
      return null;
    }
    const name = client[0] ?? '';
    return CLIENT.test(name) ? { challenge: challengeValue, client: name, state: stateValue } : null;
  }
  const portText = port[0] ?? '';
  const portNumber = /^[0-9]{4,5}$/.test(portText) ? Number(portText) : 0;
  if (portNumber < 1024 || portNumber > 65535) {
    return null;
  }
  return { challenge: challengeValue, port: portNumber, state: stateValue };
}

/**
 * The loopback address that tells the desktop app the person declined.
 *
 * `callbackPath` must be the path the desktop app listens on, which is also what the server uses
 * for the approval (`passkey.handoff.callback_path`, default `/callback`). It may hold letters,
 * digits, `/`, `_` and `-` only, and the port must be the app's own (1024–65535): the address is
 * built from text and must never leave 127.0.0.1. Anything else throws.
 */
export function handoffDeniedUrl(request: HandoffRequest, callbackPath = '/callback'): string {
  const port = request?.port;
  if (typeof port !== 'number' || !Number.isInteger(port) || port < 1024 || port > 65535) {
    throw new PasskeyError('unknown', 'The desktop sign-in request has no valid port.');
  }
  if (typeof request.state !== 'string' || !TOKEN.test(request.state)) {
    throw new PasskeyError('unknown', 'The desktop sign-in request has no valid state.');
  }
  if (typeof callbackPath !== 'string' || !/^\/[A-Za-z0-9/_-]*$/.test(callbackPath)) {
    throw new PasskeyError('unknown', 'The callback path must start with "/" and hold only letters, digits, "/", "_" and "-".');
  }
  const address = `http://127.0.0.1:${port}${callbackPath}?error=denied&state=${request.state}`;
  // Checked once more on the parsed address: what the browser will navigate to is the loopback.
  let parsed: URL | null = null;
  try {
    parsed = new URL(address);
  } catch {
    parsed = null;
  }
  if (
    parsed === null ||
    parsed.protocol !== 'http:' ||
    parsed.hostname !== '127.0.0.1' ||
    parsed.port !== String(port) ||
    parsed.username !== '' ||
    parsed.password !== ''
  ) {
    throw new PasskeyError('unknown', 'The desktop sign-in address would leave this computer.');
  }
  return address;
}
