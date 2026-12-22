import { describe, expect, it } from 'vitest';
import { createDropIn, installGlobal, resolveBaseUrl, scriptBaseUrl } from '../src/dropin.js';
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

  it('lets a data-base-url on the page origin win, resolved against the page address', () => {
    expect(scriptBaseUrl({ src: 'https://app.example/vendor/passkey/passkey.js', baseUrl: '/passkey/' }, PAGE)).toBe('https://app.example/passkey');
    expect(scriptBaseUrl({ src: 'https://cdn.example/passkey.js', baseUrl: 'https://app.example/auth/keys' }, PAGE)).toBe('https://app.example/auth/keys');
    expect(scriptBaseUrl({ src: 'https://app.example/passkey/client.js', baseUrl: 'keys' }, PAGE)).toBe('https://app.example/account/keys');
  });

  it('refuses a data-base-url on another origin: a tag is markup, and markup can be injected', () => {
    for (const baseUrl of [
      'https://attacker.example/passkey',
      '//attacker.example/passkey',
      'https://app.example.attacker.example/passkey',
      'https://app.example:8443/passkey',
      'https://login.app.example/passkey',
      'http://localhost:8000/passkey',
    ]) {
      expect(() => scriptBaseUrl({ src: 'https://app.example/passkey/client.js', baseUrl }, PAGE), baseUrl).toThrowError(/another origin/);
    }
  });
});

describe('resolveBaseUrl', () => {
  it('accepts https addresses, http on a loopback host, and paths', () => {
    expect(resolveBaseUrl('/passkey', PAGE)).toBe('https://app.example/passkey');
    expect(resolveBaseUrl('passkey//', 'https://app.example/')).toBe('https://app.example/passkey');
    expect(resolveBaseUrl('https://login.example/keys/', PAGE)).toBe('https://login.example/keys');
    expect(resolveBaseUrl('http://localhost:8000/passkey', PAGE)).toBe('http://localhost:8000/passkey');
    expect(resolveBaseUrl('http://LOCALHOST/passkey', PAGE)).toBe('http://localhost/passkey');
    expect(resolveBaseUrl('http://127.0.0.1:8000/passkey', PAGE)).toBe('http://127.0.0.1:8000/passkey');
    expect(resolveBaseUrl('http://[::1]:8000/passkey', PAGE)).toBe('http://[::1]:8000/passkey');
  });

  it('accepts plain http elsewhere only for the page itself (a site developed without TLS)', () => {
    const page = 'http://myapp.test/account';
    expect(resolveBaseUrl('/passkey', page)).toBe('http://myapp.test/passkey');
    expect(resolveBaseUrl('http://myapp.test/passkey', page)).toBe('http://myapp.test/passkey');
    expect(() => resolveBaseUrl('http://other.test/passkey', page)).toThrowError(/https/);
    expect(() => resolveBaseUrl('http://myapp.test:8080/passkey', page)).toThrowError(/https/);
  });

  it.each(['http://login.example/passkey', 'http://127.0.0.1.attacker.example/passkey', 'http://localhost.attacker.example/passkey', 'http://192.168.1.5/passkey', 'http://[::2]/passkey', 'ftp://app.example/passkey'])(
    'refuses %j from an https page: not https and not loopback',
    (value) => {
      expect(() => resolveBaseUrl(value, PAGE)).toThrowError(PasskeyError);
    },
  );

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

  it('passes the proof of the Firebase hub through: a fresh sign-in or an existing passkey', async () => {
    const { passkey, calls } = dropIn([
      json({ ...OPTIONS, proof: { method: 'reauthentication' } }),
      json({ passkey: SUMMARY }, 201),
      json({ ...OPTIONS, proof: { method: 'reauthentication' } }),
    ]);
    await passkey.register({ reauthenticate: async () => 'fresh.id.token' });
    expect(calls[1]?.body).toMatchObject({ proof: { idToken: 'fresh.id.token' } });
    // Without a way to sign in again the drop-in refuses before a passkey is created.
    await expect(passkey.register()).rejects.toMatchObject({ code: 'server', serverCode: 'reauthentication_required' });
    expect(calls).toHaveLength(3);
  });

  it('signals the account where the authenticator supports it', async () => {
    const signalled: unknown[] = [];
    const device = {
      ...authenticator(),
      signalAllAcceptedCredentials: async (signal: unknown) => {
        signalled.push(signal);
        return true;
      },
    };
    const signal = { rpId: 'app.example', userId: 'dQ', allAcceptedCredentialIds: ['Y3JlZC1pZA'] };
    const { passkey, calls } = dropIn([json({ passkeys: [SUMMARY], signal })], { authenticator: device });
    await expect(passkey.signalAccount()).resolves.toBe(true);
    expect(calls.map((call) => `${call.method} ${call.url}`)).toEqual(['GET https://app.example/passkey/passkeys']);
    expect(signalled).toEqual([signal]);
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
    expect((await refusal(() => passkey.signIn())).message).toMatch(/must be an https address/);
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

  it('sends nothing to the data-base-url of another origin, and says how to configure one', async () => {
    const { passkey, calls } = dropIn([], { script: { src: ROUTE_SCRIPT.src, baseUrl: 'https://attacker.example/passkey' } });

    expect(passkey.baseUrl).toBeNull();
    for (const action of [() => passkey.signIn(), () => passkey.register(), () => passkey.list()]) {
      const error = await refusal(action);
      expect(error.code).toBe('unknown');
      expect(error.message).toMatch(/another origin/);
      expect(error.message).toMatch(/Passkey\.configure/);
    }
    expect(calls).toEqual([]);
  });

  it('does not send the CSRF token to routes on another origin', async () => {
    const { passkey, calls } = dropIn([json({ passkeys: [] })]);
    passkey.configure({ baseUrl: 'https://login.example/passkey' });

    await passkey.list();
    expect(calls[0]?.url).toBe('https://login.example/passkey/passkeys');
    expect(calls[0]?.headers).not.toHaveProperty('X-XSRF-TOKEN');
  });

  it('passes the account name for the prompt and the chosen passkey of a refused sign-in through', async () => {
    const { passkey, calls } = dropIn([json(OPTIONS), json({ passkey: SUMMARY }, 201), json(OPTIONS), json({ error: { code: 'invalid_passkey', message: 'no' } }, 401)]);

    await passkey.register({ user: { name: 'ann-42' } });
    expect(calls[0]?.body).toEqual({ user: { name: 'ann-42' } });
    expect(await refusal(() => passkey.signIn())).toMatchObject({ serverCode: 'invalid_passkey', credentialId: ASSERTION.id });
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

    // The confirmation code of the page's request, and of a given one: the vectors of docs/protocol.md.
    const page2 = `https://app.example/desktop-sign-in?challenge=${TOKEN}&port=51234&state=dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk`;
    const second = dropIn([], { pageUrl: () => page2 });
    await expect(second.passkey.handoffConfirmationCode()).resolves.toBe('6W58-LQ43');
    await expect(second.passkey.handoffConfirmationCode({ challenge: TOKEN, port: 40000, state: 'A'.repeat(43) })).resolves.toBe('ZMHL-BWNW');
    expect(second.calls).toEqual([]);
  });

  it('serves a web client only after configure says so, and shows no confirmation code for it', async () => {
    const page = `https://app.example/sign-in?challenge=${TOKEN}&client=hub-web&state=${TOKEN}`;
    const approved = `https://web.example/done?code=xyz&state=${TOKEN}`;
    const denied = `https://web.example/done?error=denied&state=${TOKEN}`;
    const { passkey, calls } = dropIn([json({ redirect: approved }), json({ redirect: denied })], { pageUrl: () => page });

    expect(passkey.handoffRequest()).toBeNull();
    expect((await refusal(() => passkey.authorizeHandoff())).code).toBe('unknown');
    expect(calls).toEqual([]);

    expect(() => passkey.configure({ webClients: 'yes' as unknown as boolean })).toThrowError(PasskeyError);
    expect(passkey.handoffRequest()).toBeNull();
    passkey.configure({ webClients: true });
    // A later call that does not name the option leaves it on.
    passkey.configure({ credentials: 'same-origin' });

    expect(passkey.handoffRequest()).toEqual({ challenge: TOKEN, client: 'hub-web', state: TOKEN });
    expect((await refusal(() => passkey.handoffConfirmationCode())).message).toContain('client name');
    expect(() => passkey.denyHandoffUrl()).toThrowError(PasskeyError);
    await expect(passkey.authorizeHandoff()).resolves.toBe(approved);
    await expect(passkey.denyWebHandoff()).resolves.toBe(denied);
    expect(calls[1]).toMatchObject({ url: 'https://app.example/passkey/handoff/deny', body: { client: 'hub-web', state: TOKEN } });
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
    expect((await refusal(() => passkey.handoffConfirmationCode())).code).toBe('unknown');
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

describe('installGlobal', () => {
  it('installs the global once, as a property that cannot be reassigned or redefined', () => {
    const target: Record<string, unknown> = {};
    const first = { name: 'first' };

    expect(installGlobal(target, 'Passkey', () => first)).toBe(true);
    expect(target.Passkey).toBe(first);
    expect(Object.getOwnPropertyDescriptor(target, 'Passkey')).toMatchObject({ writable: false, configurable: false });
    expect(() => {
      'use strict';
      target.Passkey = { name: 'other' };
    }).toThrowError(TypeError);
    expect(() => Object.defineProperty(target, 'Passkey', { value: 1 })).toThrowError(TypeError);
    expect(Reflect.deleteProperty(target, 'Passkey')).toBe(false);
    expect(target.Passkey).toBe(first);
  });

  it('makes a second load a no-op: the second copy is not even created', () => {
    const target: Record<string, unknown> = {};
    let created = 0;
    const make = (baseUrl: string | null) => () => {
      created++;
      return dropIn([], { script: { src: ROUTE_SCRIPT.src, baseUrl } }).passkey;
    };

    expect(installGlobal(target, 'Passkey', make(null))).toBe(true);
    const installed = target.Passkey;
    // What a second, injected tag would do: run the same file with its own attributes.
    expect(installGlobal(target, 'Passkey', make('/elsewhere'))).toBe(false);
    expect(target.Passkey).toBe(installed);
    expect((target.Passkey as { baseUrl: string }).baseUrl).toBe('https://app.example/passkey');
    expect(created).toBe(1);
  });

  it('replaces what was there before the script ran', () => {
    const target: Record<string, unknown> = { Passkey: 'something else' };

    expect(installGlobal(target, 'Passkey', () => 'ours')).toBe(true);
    expect(target.Passkey).toBe('ours');
  });
});
