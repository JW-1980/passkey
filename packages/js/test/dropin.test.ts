import { describe, expect, it } from 'vitest';
import { createDropIn, resolveBaseUrl, scriptBaseUrl } from '../src/dropin.js';
import type { DropInEnvironment, DropInScript } from '../src/dropin.js';
import { PASSKEY_ERROR_CODES, PasskeyError } from '../src/index.js';
import type { Authenticator } from '../src/index.js';

interface Call {
  url: string;
  method: string;
  headers: Record<string, string>;
  body: unknown;
  credentials: RequestCredentials | undefined;
}

function fakeFetch(answers: Response[]): { fetch: typeof fetch; calls: Call[] } {
  const calls: Call[] = [];
  const fetchFn = (async (url: RequestInfo | URL, init?: RequestInit) => {
    calls.push({
      url: String(url),
      method: init?.method ?? 'GET',
      headers: init?.headers as Record<string, string>,
      body: typeof init?.body === 'string' ? JSON.parse(init.body) : undefined,
      credentials: init?.credentials,
    });
    const answer = answers.shift();
    if (answer === undefined) {
      throw new Error('unexpected request');
    }
    return answer;
  }) as typeof fetch;
  return { fetch: fetchFn, calls };
}

const json = (body: unknown, status = 200): Response =>
  new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });

const SUMMARY = { id: 'Y3JlZC1pZA', name: 'Laptop', createdAt: '2026-11-20T10:00:00Z', lastUsedAt: null, synced: true, transports: ['internal'] };
const ATTESTATION = { id: 'Y3JlZC1pZA', rawId: 'Y3JlZC1pZA', type: 'public-key' as const, response: { clientDataJSON: 'a', attestationObject: 'b' } };
const ASSERTION = { id: 'Y3JlZC1pZA', rawId: 'Y3JlZC1pZA', type: 'public-key' as const, response: { clientDataJSON: 'a', authenticatorData: 'b', signature: 'c' } };
const OPTIONS = { ceremony: 'c1', publicKey: { challenge: 'Y2hhbGxlbmdl' } };

const PAGE = 'https://app.example/account/security';
const ROUTE_SCRIPT: DropInScript = { src: 'https://app.example/passkey/client.js', baseUrl: null };
const TOKEN = 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM';

function authenticator(overrides: Partial<Authenticator> = {}): Authenticator & { getOptions: unknown[] } {
  const getOptions: unknown[] = [];
  return {
    getOptions,
    isSupported: async () => true,
    supportsAutofill: async () => true,
    create: async () => ATTESTATION,
    get: async (_options, options) => {
      getOptions.push(options);
      return ASSERTION;
    },
    ...overrides,
  };
}

function dropIn(answers: Response[], environment: Partial<DropInEnvironment> = {}) {
  const { fetch, calls } = fakeFetch(answers);
  const passkey = createDropIn({
    script: ROUTE_SCRIPT,
    pageUrl: () => PAGE,
    cookies: () => 'theme=dark; XSRF-TOKEN=abc%3D; other=1',
    authenticator: authenticator(),
    fetch,
    ...environment,
  });
  return { passkey, calls };
}

async function refusal(action: () => unknown): Promise<PasskeyError> {
  try {
    await action();
  } catch (error) {
    expect(error).toBeInstanceOf(PasskeyError);
    return error as PasskeyError;
  }
  throw new Error('expected a PasskeyError');
}

describe('scriptBaseUrl', () => {
  it('is the directory of the script when it is served by the passkey route', () => {
    expect(scriptBaseUrl(ROUTE_SCRIPT, PAGE)).toBe('https://app.example/passkey');
    expect(scriptBaseUrl({ src: 'https://app.example/auth/keys/client.js?v=3#x', baseUrl: null }, PAGE)).toBe('https://app.example/auth/keys');
    expect(scriptBaseUrl({ src: 'http://localhost:8000/client.js', baseUrl: null }, 'http://localhost:8000/')).toBe('http://localhost:8000');
  });

  it('does not follow a script address on another origin (what an injected <base href> produces)', () => {
    for (const src of ['https://attacker.example/passkey/client.js', 'http://app.example/passkey/client.js', 'https://app.example:8443/passkey/client.js']) {
      expect(() => scriptBaseUrl({ src, baseUrl: null }, PAGE)).toThrowError(/another origin/);
    }
  });

  it('does not guess for a copy under another name: the published file, a CDN', () => {
    expect(scriptBaseUrl({ src: 'https://app.example/vendor/passkey/passkey.js', baseUrl: null }, PAGE)).toBeNull();
    expect(scriptBaseUrl({ src: 'https://cdn.example/assets/passkey.abc123.js', baseUrl: null }, PAGE)).toBeNull();
    expect(scriptBaseUrl({ src: 'https://app.example/passkey/xclient.js', baseUrl: null }, PAGE)).toBeNull();
    expect(scriptBaseUrl({ src: 'blob:https://app.example/1f0c', baseUrl: null }, PAGE)).toBeNull();
    expect(scriptBaseUrl(null, PAGE)).toBeNull();
  });

  it('lets data-base-url win, resolved against the page address', () => {
    expect(scriptBaseUrl({ src: 'https://app.example/vendor/passkey/passkey.js', baseUrl: '/passkey/' }, PAGE)).toBe('https://app.example/passkey');
    expect(scriptBaseUrl({ src: 'https://app.example/passkey/client.js', baseUrl: 'https://login.example/keys' }, PAGE)).toBe('https://login.example/keys');
  });
});

describe('resolveBaseUrl', () => {
  it('accepts http(s) addresses and paths', () => {
    expect(resolveBaseUrl('/passkey', PAGE)).toBe('https://app.example/passkey');
    expect(resolveBaseUrl('passkey//', 'https://app.example/')).toBe('https://app.example/passkey');
    expect(resolveBaseUrl('http://localhost:8000/passkey', PAGE)).toBe('http://localhost:8000/passkey');
  });

  it.each(['', '  ', 'javascript:alert(1)', 'data:text/plain,x', 'https://user:secret@app.example/passkey', '/passkey?x=1', '/passkey?', '/passkey#top', 'https://'])(
    'refuses %j',
    (value) => {
      expect(() => resolveBaseUrl(value, PAGE)).toThrowError(PasskeyError);
    },
  );
});

describe('createDropIn', () => {
  it('signs in at the script directory with the Laravel CSRF header and same-origin cookies', async () => {
    const { passkey, calls } = dropIn([json(OPTIONS), json({ ok: true })]);

    await expect(passkey.signIn()).resolves.toEqual({ ok: true });

    expect(passkey.baseUrl).toBe('https://app.example/passkey');
    expect(calls.map((call) => `${call.method} ${call.url}`)).toEqual([
      'POST https://app.example/passkey/login/options',
      'POST https://app.example/passkey/login/verify',
    ]);
    expect(calls[0]?.headers['X-XSRF-TOKEN']).toBe('abc=');
    expect(calls[0]?.credentials).toBe('same-origin');
    expect(calls[1]?.body).toEqual({ ceremony: 'c1', credential: ASSERTION });
  });

  it('registers with a name and passes the autofill option on', async () => {
    const device = authenticator();
    const { passkey, calls } = dropIn([json(OPTIONS), json({ passkey: SUMMARY }, 201), json(OPTIONS), json({ ok: true })], { authenticator: device });

    await expect(passkey.register({ name: 'Laptop' })).resolves.toEqual(SUMMARY);
    expect(calls[1]?.body).toEqual({ ceremony: 'c1', credential: ATTESTATION, name: 'Laptop' });

    await passkey.signIn({ autofill: true });
    expect(device.getOptions).toEqual([{ autofill: true }]);
  });

  it('lists, renames and removes', async () => {
    const { passkey, calls } = dropIn([json({ passkeys: [SUMMARY] }), json({ passkey: { ...SUMMARY, name: 'Phone' } }), new Response(null, { status: 204 })]);

    await expect(passkey.list()).resolves.toEqual([SUMMARY]);
    await expect(passkey.rename('a/b', 'Phone')).resolves.toMatchObject({ name: 'Phone' });
    await expect(passkey.remove('Y3JlZC1pZA')).resolves.toBeUndefined();
    expect(calls.map((call) => `${call.method} ${call.url}`)).toEqual([
      'GET https://app.example/passkey/passkeys',
      'PATCH https://app.example/passkey/passkeys/a%2Fb',
      'DELETE https://app.example/passkey/passkeys/Y3JlZC1pZA',
    ]);
  });

  it('reports support from the authenticator without a base URL', async () => {
    const { passkey } = dropIn([], { script: null, authenticator: authenticator({ isSupported: async () => false, supportsAutofill: async () => false }) });

    await expect(passkey.isSupported()).resolves.toBe(false);
    await expect(passkey.supportsAutofill()).resolves.toBe(false);
  });

  it('refuses server calls while the base URL is unknown, and sends nothing', async () => {
    const { passkey, calls } = dropIn([], { script: { src: 'https://app.example/vendor/passkey/passkey.js', baseUrl: null } });

    expect(passkey.baseUrl).toBeNull();
    for (const action of [() => passkey.signIn(), () => passkey.register(), () => passkey.list(), () => passkey.rename('a', 'b'), () => passkey.remove('a')]) {
      const error = await refusal(action);
      expect(error.code).toBe('unknown');
      expect(error.message).toMatch(/data-base-url/);
    }
    expect(calls).toEqual([]);
  });

  it('works from the published copy with data-base-url', async () => {
    const { passkey, calls } = dropIn([json({ passkeys: [] })], { script: { src: 'https://app.example/vendor/passkey/passkey.js', baseUrl: '/auth/passkey' } });

    await passkey.list();
    expect(calls[0]?.url).toBe('https://app.example/auth/passkey/passkeys');
    expect(calls[0]?.headers['X-XSRF-TOKEN']).toBe('abc=');
  });

  it('survives an invalid data-base-url and reports it on use', async () => {
    const { passkey, calls } = dropIn([], { script: { src: ROUTE_SCRIPT.src, baseUrl: 'javascript:alert(1)' } });

    expect(passkey.baseUrl).toBeNull();
    expect((await refusal(() => passkey.signIn())).message).toMatch(/http\(s\)/);
    expect(calls).toEqual([]);
  });

  it('sends nothing to a script address on another origin', async () => {
    const { passkey, calls } = dropIn([], { script: { src: 'https://attacker.example/passkey/client.js', baseUrl: null } });

    expect(passkey.baseUrl).toBeNull();
    const error = await refusal(() => passkey.signIn());
    expect(error.code).toBe('unknown');
    expect(error.message).toMatch(/another origin/);
    expect(calls).toEqual([]);
  });

  it('does not send the CSRF token to routes on another origin', async () => {
    const { passkey, calls } = dropIn([json({ passkeys: [] })], { script: { src: ROUTE_SCRIPT.src, baseUrl: 'https://login.example/passkey' } });

    await passkey.list();
    expect(calls[0]?.url).toBe('https://login.example/passkey/passkeys');
    expect(calls[0]?.headers).not.toHaveProperty('X-XSRF-TOKEN');
  });

  it('configure replaces base URL, headers and credentials', async () => {
    const { passkey, calls } = dropIn([json({ passkeys: [] }), json({ passkeys: [] }), json({ passkeys: [] })]);

    expect(passkey.configure({ baseUrl: 'https://login.example/keys/', headers: { Authorization: 'Bearer t1' }, credentials: 'omit' })).toBe(passkey);
    await passkey.list();
    expect(calls[0]).toMatchObject({ url: 'https://login.example/keys/passkeys', credentials: 'omit' });
    expect(calls[0]?.headers.Authorization).toBe('Bearer t1');
    expect(calls[0]?.headers).not.toHaveProperty('X-XSRF-TOKEN');

    let token = 0;
    passkey.configure({ headers: async () => ({ Authorization: `Bearer fresh-${++token}` }) });
    await passkey.list();
    expect(calls[1]?.headers.Authorization).toBe('Bearer fresh-1');
    expect(calls[1]?.url).toBe('https://login.example/keys/passkeys');

    passkey.configure({ baseUrl: '/passkey', headers: null, credentials: 'same-origin' });
    await passkey.list();
    expect(calls[2]).toMatchObject({ url: 'https://app.example/passkey/passkeys', credentials: 'same-origin' });
    expect(calls[2]?.headers['X-XSRF-TOKEN']).toBe('abc=');
    expect(calls[2]?.headers).not.toHaveProperty('Authorization');
  });

  it('a refused configure changes nothing', async () => {
    const { passkey, calls } = dropIn([json({ passkeys: [] })]);

    expect(() => passkey.configure({ credentials: 'omit', baseUrl: 'javascript:alert(1)' })).toThrowError(PasskeyError);
    expect(() => passkey.configure({ baseUrl: '/other', credentials: 'sometimes' as RequestCredentials })).toThrowError(PasskeyError);
    expect(() => passkey.configure({ headers: 'x' as unknown as Record<string, string> })).toThrowError(PasskeyError);
    expect(() => passkey.configure(null as unknown as object)).toThrowError(PasskeyError);

    await passkey.list();
    expect(calls[0]).toMatchObject({ url: 'https://app.example/passkey/passkeys', credentials: 'same-origin' });
  });

  it('reads the handoff request from the page address', async () => {
    const page = `https://app.example/desktop-sign-in?challenge=${TOKEN}&port=51234&state=${TOKEN}`;
    const redirect = `http://127.0.0.1:51234/callback?code=xyz&state=${TOKEN}`;
    const { passkey, calls } = dropIn([json({ redirect })], { pageUrl: () => page });

    expect(passkey.handoffRequest()).toEqual({ challenge: TOKEN, port: 51234, state: TOKEN });
    await expect(passkey.authorizeHandoff()).resolves.toBe(redirect);
    expect(calls[0]).toMatchObject({ url: 'https://app.example/passkey/handoff/authorize', body: { challenge: TOKEN, port: 51234, state: TOKEN } });
    expect(passkey.denyHandoffUrl()).toBe(`http://127.0.0.1:51234/callback?error=denied&state=${TOKEN}`);
    expect(passkey.denyHandoffUrl({ challenge: TOKEN, port: 40000, state: TOKEN }, '/done')).toBe(`http://127.0.0.1:40000/done?error=denied&state=${TOKEN}`);
  });

  it('refuses a handoff redirect to another host', async () => {
    const page = `https://app.example/desktop-sign-in?challenge=${TOKEN}&port=51234&state=${TOKEN}`;
    const { passkey } = dropIn([json({ redirect: 'http://127.0.0.1:51234.evil.example/callback?code=xyz' })], { pageUrl: () => page });

    expect((await refusal(() => passkey.authorizeHandoff())).code).toBe('invalid_response');
  });

  it('asks the server for nothing when the page holds no handoff request', async () => {
    const { passkey, calls } = dropIn([]);

    expect(passkey.handoffRequest()).toBeNull();
    expect((await refusal(() => passkey.authorizeHandoff())).code).toBe('unknown');
    expect(() => passkey.denyHandoffUrl()).toThrowError(PasskeyError);
    expect(calls).toEqual([]);
  });

  it('reports server and authenticator failures as PasskeyError with the shared codes', async () => {
    const { passkey } = dropIn([json({ error: { code: 'invalid_passkey', message: 'This passkey is not valid.' } }, 401)]);
    const server = await refusal(() => passkey.signIn());
    expect(server).toMatchObject({ code: 'server', status: 401, serverCode: 'invalid_passkey' });
    expect(passkey.isPasskeyError(server)).toBe(true);
    expect(passkey.isPasskeyError(new Error('x'))).toBe(false);
    expect(new passkey.PasskeyError('cancelled', 'x')).toBeInstanceOf(PasskeyError);

    const cancelled = dropIn([json(OPTIONS)], {
      authenticator: authenticator({
        get: async () => {
          throw new PasskeyError('cancelled', 'The passkey prompt was closed.');
        },
      }),
    });
    const error = await refusal(() => cancelled.passkey.signIn());
    expect(error.code).toBe('cancelled');
    expect(PASSKEY_ERROR_CODES).toContain(error.code);
  });

  it('cannot be modified by the page', () => {
    const { passkey } = dropIn([]);
    expect(Object.isFrozen(passkey)).toBe(true);
  });
});
