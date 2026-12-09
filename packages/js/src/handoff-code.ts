import { PasskeyError } from './errors.js';

const PREFIX = 'passkey-handoff-code-v1:';
/** 32 characters: no `0`, `1`, `I` or `O`. */
const ALPHABET = '23456789ABCDEFGHJKLMNPQRSTUVWXYZ';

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
export async function handoffConfirmationCode(state: string): Promise<string> {
  if (typeof state !== 'string') {
    throw new PasskeyError('unknown', 'The desktop sign-in request has no state.');
  }
  const subtle = (globalThis as { crypto?: { subtle?: SubtleCrypto } }).crypto?.subtle;
  if (subtle === undefined || typeof subtle.digest !== 'function') {
    throw new PasskeyError('unsupported', 'The confirmation code needs WebCrypto, which this page does not have.');
  }
  const digest = new Uint8Array(await subtle.digest('SHA-256', new TextEncoder().encode(PREFIX + state)));
  let code = '';
  for (let group = 0; group < 8; group += 1) {
    // Bits group*5 … group*5+4 of the digest, most significant first.
    const bit = group * 5;
    const index = bit >> 3;
    const pair = ((digest[index] ?? 0) << 8) | (digest[index + 1] ?? 0);
    code += ALPHABET.charAt((pair >> (11 - (bit & 7))) & 0x1f);
    if (group === 3) {
      code += '-';
    }
  }
  return code;
}
