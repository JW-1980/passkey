import type { HandoffRequest } from './client.js';
export { handoffConfirmationCode } from './handoff-code.js';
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
export declare function readHandoffRequest(address: string | URL, options?: ReadHandoffOptions): HandoffRequest | null;
/**
 * The loopback address that tells the desktop app the person declined.
 *
 * `callbackPath` must be the path the desktop app listens on, which is also what the server uses
 * for the approval (`passkey.handoff.callback_path`, default `/callback`). It may hold letters,
 * digits, `/`, `_` and `-` only, and the port must be the app's own (1024–65535): the address is
 * built from text and must never leave 127.0.0.1. Anything else throws.
 */
export declare function handoffDeniedUrl(request: HandoffRequest, callbackPath?: string): string;
