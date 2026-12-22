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
 * Reads the return to the client's address. Resolves to `{ code, codeVerifier }` when `location`
 * carries the `state` of the sign-in this tab started, else to `null`: an ordinary page load (no
 * `code` or `state`, which keeps the pending sign-in), a foreign or forged `state`, a malformed
 * code, an `error`, or nothing pending. Any address with a `code` or `state` uses the pending sign-in up.
 */
export declare function finishWebHandoff(location: string | URL | Location): WebHandoffGrant | null;
