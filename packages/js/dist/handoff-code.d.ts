/**
 * The confirmation code of a desktop sign-in, for example `6W58-LQ43`. The handoff page shows it
 * next to its question and the desktop app shows the same code while it waits, so the person can
 * see that this page belongs to the sign-in their app started.
 *
 * `state` is the `state` of the handoff request (`readHandoffRequest(location.href)?.state`).
 * The code is derived from it with a one-way function, identical in the Rust crates
 * (`docs/protocol.md`, *Confirmation code*): SHA-256 of `passkey-handoff-code-v1:` followed by
 * `state`, the first 40 bits in eight groups of five, each one character of
 * `23456789ABCDEFGHJKLMNPQRSTUVWXYZ`, written as two groups of four with a hyphen.
 *
 * The code is for a person to compare. It is not a secret and proves nothing to the server.
 * Rejects with `unsupported` where WebCrypto is missing (a page that is not a secure context).
 */
export declare function handoffConfirmationCode(state: string): Promise<string>;
