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
export declare function beginWebHandoff(pageUrl: string | URL, client: string): Promise<string>;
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
export declare function finishWebHandoff(location: string | URL | Location): WebHandoffGrant | null;
