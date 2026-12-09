import { describe, expect, it, vi } from 'vitest';

import { PasskeyError } from '../src/errors.js';
import { handoffConfirmationCode } from '../src/handoff-code.js';
import { handoffConfirmationCode as fromHandoff } from '../src/handoff.js';
import { handoffConfirmationCode as fromIndex } from '../src/index.js';

/** The vectors of docs/protocol.md; packages/desktop and packages/client test the same ones. */
const VECTORS: [string, string][] = [
  ['dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk', '6W58-LQ43'],
  ['AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA', 'ZMHL-BWNW'],
  ['E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM', 'QA48-VEKV'],
  ['', 'P7M6-R6DG'],
  ['état', 'MX4L-V8ZA'],
];

describe('handoffConfirmationCode', () => {
  it('gives the fixed vectors, the same as the Rust crates', async () => {
    for (const [state, code] of VECTORS) {
      expect(await handoffConfirmationCode(state), state).toBe(code);
    }
  });

  it('has a fixed length and alphabet', async () => {
    for (let i = 0; i < 200; i += 1) {
      const code = await handoffConfirmationCode(`state-${i}`);
      expect(code).toMatch(/^[2-9A-HJ-NP-Z]{4}-[2-9A-HJ-NP-Z]{4}$/);
    }
  });

  it('is one function for every entry point', () => {
    expect(fromHandoff).toBe(handoffConfirmationCode);
    expect(fromIndex).toBe(handoffConfirmationCode);
  });

  it('rejects with unsupported where WebCrypto is missing', async () => {
    vi.stubGlobal('crypto', {});
    try {
      await expect(handoffConfirmationCode('x')).rejects.toMatchObject({ code: 'unsupported' });
      await expect(handoffConfirmationCode('x')).rejects.toBeInstanceOf(PasskeyError);
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it('rejects a state that is not text', async () => {
    await expect(handoffConfirmationCode(undefined as unknown as string)).rejects.toMatchObject({ code: 'unknown' });
  });
});
