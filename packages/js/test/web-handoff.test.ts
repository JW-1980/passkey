import { createHash } from 'node:crypto';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { PasskeyError } from '../src/errors.js';
import { readHandoffRequest } from '../src/handoff.js';
import { beginWebHandoff, finishWebHandoff } from '../src/web-handoff.js';

const PAGE = 'https://auth.example/sign-in?audience=hub';
const CODE = 'c'.repeat(43);
const WEB = { webClients: true };

function memoryStorage(): Storage {
  const entries = new Map<string, string>();
  return {
    get length() {
      return entries.size;
    },
    clear: () => entries.clear(),
    getItem: (key) => entries.get(key) ?? null,
    key: (index) => [...entries.keys()][index] ?? null,
    removeItem: (key) => void entries.delete(key),
    setItem: (key, value) => void entries.set(key, value),
  };
}

beforeEach(() => vi.stubGlobal('sessionStorage', memoryStorage()));
afterEach(() => vi.unstubAllGlobals());

const back = (state: string, code = CODE) => `https://web.example/done?code=${code}&state=${state}`;

describe('beginWebHandoff', () => {
  it('names the client and sends an S256 challenge of a verifier it keeps', async () => {
    const address = await beginWebHandoff(PAGE, 'web');
    const request = readHandoffRequest(address, WEB);
    expect(request).toMatchObject({ client: 'web' });
    expect(request).not.toHaveProperty('port');
    expect(new URL(address).searchParams.get('audience')).toBe('hub');

    const grant = finishWebHandoff(back(request?.state ?? ''));
    expect(grant?.code).toBe(CODE);
    expect(grant?.codeVerifier).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(request?.challenge).toBe(createHash('sha256').update(grant?.codeVerifier ?? '').digest('base64url'));
    expect(address).not.toContain(grant?.codeVerifier ?? 'missing');
  });

  it('makes a new verifier and state every time, and the last one counts', async () => {
    const first = readHandoffRequest(await beginWebHandoff(PAGE, 'web'), WEB);
    const second = readHandoffRequest(await beginWebHandoff(PAGE, 'web'), WEB);
    expect(second?.state).not.toBe(first?.state);
    expect(second?.challenge).not.toBe(first?.challenge);
    expect(finishWebHandoff(back(first?.state ?? ''))).toBeNull();
  });

  it('puts the request behind a hash route and keeps a query of the page', async () => {
    const address = await beginWebHandoff('https://auth.example/app?x=1&port=9999#/approve?audience=hub', 'web');
    expect(new URL(address).searchParams.get('x')).toBe('1');
    expect(new URL(address).searchParams.has('port')).toBe(false);
    expect(new URL(address).hash).toMatch(/^#\/approve\?audience=hub&challenge=/);
    expect(readHandoffRequest(address, WEB)).toMatchObject({ client: 'web' });
  });

  it('accepts loopback http for local development', async () => {
    await expect(beginWebHandoff('http://localhost:8000/approve', 'web')).resolves.toContain('client=web');
  });

  it.each(['http://auth.example/approve', 'javascript:alert(1)', 'https://u:p@auth.example/x', '/approve', ''])(
    'refuses the approval page %s',
    async (page) => {
      await expect(beginWebHandoff(page, 'web')).rejects.toThrowError(PasskeyError);
      expect(sessionStorage.length).toBe(0);
    },
  );

  it.each(['', 'a b', 'a&port=1', 'x'.repeat(65)])('refuses the client name %j', async (client) => {
    await expect(beginWebHandoff(PAGE, client)).rejects.toThrowError(PasskeyError);
  });

  it('says so when there is no session storage', async () => {
    vi.stubGlobal('sessionStorage', undefined);
    await expect(beginWebHandoff(PAGE, 'web')).rejects.toMatchObject({ code: 'unsupported' });
  });
});

describe('finishWebHandoff', () => {
  const begin = async () => readHandoffRequest(await beginWebHandoff(PAGE, 'web'), WEB)?.state ?? '';

  it('gives the grant once', async () => {
    const state = await begin();
    expect(finishWebHandoff(new URL(back(state)))).not.toBeNull();
    expect(finishWebHandoff(back(state))).toBeNull();
    expect(sessionStorage.length).toBe(0);
  });

  it('keeps the pending sign-in on an ordinary page load', async () => {
    const state = await begin();
    expect(finishWebHandoff('https://web.example/done')).toBeNull();
    expect(finishWebHandoff('https://web.example/done?x=1')).toBeNull();
    expect(finishWebHandoff('not a url')).toBeNull();
    expect(finishWebHandoff(back(state))).not.toBeNull();
  });

  it.each([
    ['another state', (state: string) => back(`${state.slice(0, 42)}${state.endsWith('A') ? 'B' : 'A'}`)],
    ['no code', (state: string) => `https://web.example/done?state=${state}`],
    ['two codes', (state: string) => `${back(state)}&code=${CODE}`],
    ['a malformed code', (state: string) => back(state, 'short')],
    ['an error', (state: string) => `${back(state)}&error=denied`],
  ])('refuses %s and uses the pending sign-in up', async (_label, address) => {
    const state = await begin();
    expect(finishWebHandoff(address(state))).toBeNull();
    expect(sessionStorage.length).toBe(0);
    expect(finishWebHandoff(back(state))).toBeNull();
  });

  it.each([
    ['no state', () => `https://web.example/done?code=${CODE}`],
    ['two states', (state: string) => `${back(state)}&state=${state}`],
    ['a short state', () => back('short')],
    ['a state with a line break', (state: string) => back(`${state}%0A`)],
    ['an empty state', () => back('')],
  ])('refuses %s and keeps the pending sign-in', async (_label, address) => {
    const state = await begin();
    expect(finishWebHandoff(address(state))).toBeNull();
    expect(finishWebHandoff(back(state))).not.toBeNull();
  });

  /** A page showing `href`, with a history that records what replaces the address. */
  function showing(href: string) {
    const replaced: unknown[][] = [];
    vi.stubGlobal('location', { href });
    vi.stubGlobal('history', { state: { route: 1 }, replaceState: (...args: unknown[]) => void replaced.push(args) });
    return replaced;
  }

  it('takes code and state out of the address bar, keeping the rest of the address', async () => {
    const state = await begin();
    const address = `https://web.example/done?lang=nl&code=${CODE}&state=${state}#/start`;
    const replaced = showing(address);
    expect(finishWebHandoff(address)).not.toBeNull();
    expect(replaced).toEqual([[{ route: 1 }, '', '/done?lang=nl#/start']]);
  });

  it.each([
    ['a foreign state', `https://web.example/done?code=${CODE}&state=${'x'.repeat(43)}`],
    ['a code alone', `https://web.example/done?code=${CODE}`],
    ['a refusal', `https://web.example/done?error=denied&state=${'x'.repeat(43)}`],
  ])('takes them out of the address bar when it gives nothing: %s', (_label, address) => {
    const replaced = showing(address);
    expect(finishWebHandoff(address)).toBeNull();
    expect(replaced).toEqual([[{ route: 1 }, '', '/done']]);
  });

  it('leaves the address bar alone on an ordinary page and for another address', async () => {
    const state = await begin();
    const ordinary = showing('https://web.example/done?x=1');
    expect(finishWebHandoff('https://web.example/done?x=1')).toBeNull();
    expect(finishWebHandoff(back(state))).not.toBeNull();
    expect(ordinary).toEqual([]);
  });

  it('still gives the grant when the history refuses', async () => {
    const state = await begin();
    vi.stubGlobal('location', { href: back(state) });
    vi.stubGlobal('history', {
      state: null,
      replaceState: () => {
        throw new Error('SecurityError');
      },
    });
    expect(finishWebHandoff(back(state))).not.toBeNull();
  });

  it('gives nothing when nothing was started', () => {
    expect(finishWebHandoff(back('s'.repeat(43)))).toBeNull();
  });

  it('gives nothing for damaged storage', async () => {
    const state = await begin();
    sessionStorage.setItem('passkey-web-handoff', '{not json');
    expect(finishWebHandoff(back(state))).toBeNull();
  });
});
