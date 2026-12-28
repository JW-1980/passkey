import { describe, expect, it, vi } from 'vitest';
import { createPasskeyClient, laravelCsrfHeaders, PasskeyError } from '../src/index.js';
import type { Authenticator, PasskeySummary } from '../src/index.js';

interface Call {
  url: string;
  method: string;
  headers: Record<string, string>;
  body: unknown;
  credentials: RequestCredentials | undefined;
  redirect?: RequestRedirect | undefined;
}

/** A fetch that answers from a queue and records what was sent. */
function fakeFetch(answers: (Response | Error)[]): { fetch: typeof fetch; calls: Call[] } {
  const calls: Call[] = [];
  const fetchFn = (async (url: RequestInfo | URL, init?: RequestInit) => {
    calls.push({
      url: String(url),
      method: init?.method ?? 'GET',
      headers: init?.headers as Record<string, string>,
      body: typeof init?.body === 'string' ? JSON.parse(init.body) : undefined,
      credentials: init?.credentials,
      redirect: init?.redirect,
    });
    const answer = answers.shift();
    if (answer === undefined) {
      throw new Error('unexpected request');
    }
    if (answer instanceof Error) {
      throw answer;
    }
    return answer;
  }) as typeof fetch;
  return { fetch: fetchFn, calls };
}

const json = (body: unknown, status = 200): Response =>
  new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });

const SUMMARY: PasskeySummary = {
  id: 'Y3JlZC1pZA',
  name: 'Laptop',
  createdAt: '2026-11-20T10:00:00Z',
  lastUsedAt: null,
  synced: true,
  transports: ['internal'],
};

const ATTESTATION = { id: 'Y3JlZC1pZA', rawId: 'Y3JlZC1pZA', type: 'public-key' as const, response: { clientDataJSON: 'a', attestationObject: 'b' } };
const ASSERTION = { id: 'Y3JlZC1pZA', rawId: 'Y3JlZC1pZA', type: 'public-key' as const, response: { clientDataJSON: 'a', authenticatorData: 'b', signature: 'c' } };

function fakeAuthenticator(overrides: Partial<Authenticator> = {}): Authenticator & { seen: unknown[] } {
  const seen: unknown[] = [];
  return {
    seen,
    isSupported: async () => true,
    supportsAutofill: async () => false,
    create: async (options) => {
      seen.push(options);
      return ATTESTATION;
    },
    get: async (options, getOptions) => {
      seen.push([options, getOptions]);
      return ASSERTION;
    },
    ...overrides,
  };
}

const CREATION = { rp: { name: 'App' }, user: { id: 'dQ', name: 'u', displayName: 'U' }, challenge: 'Y2hhbGxlbmdl', pubKeyCredParams: [] };
const REQUEST = { challenge: 'Y2hhbGxlbmdl', rpId: 'app.example' };

describe('register', () => {
  it('hands the server options to the authenticator and posts the result with the ceremony', async () => {
    const { fetch, calls } = fakeFetch([json({ ceremony: 'cer-1', publicKey: CREATION }), json({ passkey: SUMMARY }, 201)]);
    const authenticator = fakeAuthenticator();
    const client = createPasskeyClient({ baseUrl: 'https://app.example/passkey/', authenticator, fetch });

    await expect(client.register({ name: 'Laptop' })).resolves.toEqual(SUMMARY);

    expect(authenticator.seen).toEqual([CREATION]);
    expect(calls.map((c) => [c.method, c.url])).toEqual([
      ['POST', 'https://app.example/passkey/register/options'],
      ['POST', 'https://app.example/passkey/register/verify'],
    ]);
    expect(calls[1]?.body).toEqual({ ceremony: 'cer-1', credential: ATTESTATION, name: 'Laptop' });
    expect(calls[1]?.headers['Content-Type']).toBe('application/json');
    expect(calls[0]?.credentials).toBe('same-origin');
  });

  it('sends the account name for the passkey prompt with the options request, and only when given', async () => {
    const { fetch, calls } = fakeFetch([
      json({ ceremony: 'cer-1', publicKey: CREATION }),
      json({ passkey: SUMMARY }, 201),
      json({ ceremony: 'cer-2', publicKey: CREATION }),
      json({ passkey: SUMMARY }, 201),
    ]);
    const client = createPasskeyClient({ baseUrl: '/passkey', authenticator: fakeAuthenticator(), fetch });

    await client.register({ name: 'Laptop', user: { name: 'ann-42', displayName: 'Ann de Vries' } });
    expect(calls[0]?.body).toEqual({ user: { name: 'ann-42', displayName: 'Ann de Vries' } });
    expect(calls[0]?.headers['Content-Type']).toBe('application/json');
    expect(calls[1]?.body).toEqual({ ceremony: 'cer-1', credential: ATTESTATION, name: 'Laptop' });

    await client.register({ name: 'Phone' });
    expect(calls[2]?.body).toBeUndefined();
    expect(calls[2]?.headers).not.toHaveProperty('Content-Type');
  });

  it('leaves the name out when none is given', async () => {
    const { fetch, calls } = fakeFetch([json({ ceremony: 'cer-1', publicKey: CREATION }), json({ passkey: SUMMARY })]);
    await createPasskeyClient({ baseUrl: '/passkey', authenticator: fakeAuthenticator(), fetch }).register();
    expect(calls[1]?.body).toEqual({ ceremony: 'cer-1', credential: ATTESTATION });
  });

  it('does not call the server when the device has no passkey support', async () => {
    const { fetch, calls } = fakeFetch([]);
    const client = createPasskeyClient({ baseUrl: '/passkey', authenticator: fakeAuthenticator({ isSupported: async () => false }), fetch });
    await expect(client.register()).rejects.toMatchObject({ code: 'unsupported' });
    expect(calls).toEqual([]);
  });

  it('does not verify when the person closes the prompt', async () => {
    const { fetch, calls } = fakeFetch([json({ ceremony: 'cer-1', publicKey: CREATION })]);
    const authenticator = fakeAuthenticator({
      create: async () => {
        throw new PasskeyError('cancelled', 'closed');
      },
    });
    await expect(createPasskeyClient({ baseUrl: '/passkey', authenticator, fetch }).register()).rejects.toMatchObject({ code: 'cancelled' });
    expect(calls).toHaveLength(1);
  });

  it.each([
    [{ publicKey: CREATION }],
    [{ ceremony: '', publicKey: CREATION }],
    [{ ceremony: 'cer-1' }],
    [{ ceremony: 'cer-1', publicKey: { rp: {} } }],
    [[]],
  ])('refuses unreadable options %j without prompting', async (options) => {
    const { fetch } = fakeFetch([json(options)]);
    const authenticator = fakeAuthenticator();
    await expect(createPasskeyClient({ baseUrl: '/passkey', authenticator, fetch }).register()).rejects.toMatchObject({ code: 'invalid_response' });
    expect(authenticator.seen).toEqual([]);
  });

  it('refuses a stored passkey it cannot read', async () => {
    const { fetch } = fakeFetch([json({ ceremony: 'cer-1', publicKey: CREATION }), json({ passkey: { id: 1 } })]);
    await expect(createPasskeyClient({ baseUrl: '/passkey', authenticator: fakeAuthenticator(), fetch }).register()).rejects.toMatchObject({
      code: 'invalid_response',
    });
  });
});

describe('registerAutomatically (conditional create)', () => {
  const CREATION_RP = { ...CREATION, rp: { id: 'app.example', name: 'App' } };

  it('asks the server for an automatic ceremony and creates without a prompt', async () => {
    const { fetch, calls } = fakeFetch([json({ ceremony: 'cer-1', publicKey: CREATION_RP, proof: { method: 'none' } }), json({ passkey: SUMMARY }, 201)]);
    const created: unknown[] = [];
    const authenticator = fakeAuthenticator({
      supportsAutomatic: async () => true,
      create: async (options, createOptions) => {
        created.push([options, createOptions]);
        return ATTESTATION;
      },
    });
    const client = createPasskeyClient({ baseUrl: '/passkey', authenticator, fetch });

    await expect(client.registerAutomatically()).resolves.toEqual({ status: 'created', passkey: SUMMARY });
    expect(calls[0]?.body).toEqual({ automatic: true });
    expect(created).toEqual([[CREATION_RP, { automatic: true }]]);
    expect(calls[1]?.body).toEqual({ ceremony: 'cer-1', credential: ATTESTATION });
  });

  it("sends the application's own factor as the proof", async () => {
    const { fetch, calls } = fakeFetch([json({ ceremony: 'cer-1', publicKey: CREATION_RP, proof: { method: 'none' } }), json({ passkey: SUMMARY }, 201)]);
    const authenticator = fakeAuthenticator({ supportsAutomatic: async () => true });
    const client = createPasskeyClient({ baseUrl: '/passkey', authenticator, fetch });

    await client.registerAutomatically({ factorProof: { code: '123456' } });
    expect(calls[0]?.body).toEqual({ automatic: true });
    expect(calls[1]?.body).toMatchObject({ ceremony: 'cer-1', proof: { code: '123456' } });
  });

  it.each<[string, Partial<Authenticator>]>([
    ['without the capability', { supportsAutomatic: async () => false }],
    ['on a platform that does not know it', {}],
    ['without passkey support', { isSupported: async () => false, supportsAutomatic: async () => true }],
  ])('is unsupported %s and never calls the server', async (_case, overrides) => {
    const { fetch, calls } = fakeFetch([]);
    const client = createPasskeyClient({ baseUrl: '/passkey', authenticator: fakeAuthenticator(overrides), fetch });
    await expect(client.registerAutomatically()).resolves.toEqual({ status: 'unsupported' });
    expect(calls).toEqual([]);
  });

  it('is quietly declined when the password manager creates nothing', async () => {
    const { fetch, calls } = fakeFetch([json({ ceremony: 'cer-1', publicKey: CREATION_RP, proof: { method: 'none' } })]);
    const authenticator = fakeAuthenticator({
      supportsAutomatic: async () => true,
      create: async () => {
        throw new PasskeyError('cancelled', 'no');
      },
    });
    await expect(createPasskeyClient({ baseUrl: '/passkey', authenticator, fetch }).registerAutomatically()).resolves.toEqual({ status: 'declined' });
    expect(calls).toHaveLength(1);
  });

  it('rejects other failures and tells the password manager about a passkey the server refused', async () => {
    const { fetch } = fakeFetch([
      json({ ceremony: 'cer-1', publicKey: CREATION_RP, proof: { method: 'none' } }),
      json({ error: { code: 'invalid_registration', message: 'x' } }, 400),
    ]);
    const signals: unknown[] = [];
    const authenticator = fakeAuthenticator({
      supportsAutomatic: async () => true,
      signalUnknownCredential: async (signal) => {
        signals.push(signal);
        return true;
      },
    });
    await expect(createPasskeyClient({ baseUrl: '/passkey', authenticator, fetch }).registerAutomatically()).rejects.toMatchObject({
      code: 'server',
      serverCode: 'invalid_registration',
    });
    expect(signals).toEqual([{ rpId: 'app.example', credentialId: ATTESTATION.id }]);
  });

  it('keeps the passkey at the password manager when the server may have stored it (5xx)', async () => {
    const { fetch } = fakeFetch([
      json({ ceremony: 'cer-1', publicKey: CREATION_RP, proof: { method: 'none' } }),
      new Response('<html>Bad gateway</html>', { status: 502 }),
    ]);
    const signals: unknown[] = [];
    const authenticator = fakeAuthenticator({
      supportsAutomatic: async () => true,
      signalUnknownCredential: async (signal) => {
        signals.push(signal);
        return true;
      },
    });
    await expect(createPasskeyClient({ baseUrl: '/passkey', authenticator, fetch }).registerAutomatically()).rejects.toMatchObject({ status: 502 });
    expect(signals).toEqual([]);
  });

  it.each([
    [403, 'reauthentication_required'],
    [403, 'second_factor_required'],
    [422, 'invalid_request'],
  ])('is quietly declined when the account does not qualify (%i %s)', async (status, code) => {
    const { fetch, calls } = fakeFetch([json({ error: { code, message: 'x' } }, status)]);
    const created: unknown[] = [];
    const authenticator = fakeAuthenticator({
      supportsAutomatic: async () => true,
      create: async () => {
        created.push(1);
        return ATTESTATION;
      },
    });
    await expect(createPasskeyClient({ baseUrl: '/passkey', authenticator, fetch }).registerAutomatically()).resolves.toEqual({ status: 'declined' });
    expect(calls).toHaveLength(1);
    expect(created).toEqual([]);
  });
});

describe('signIn', () => {
  it('returns the server answer of a verified sign-in untouched', async () => {
    const { fetch, calls } = fakeFetch([json({ ceremony: 'cer-2', publicKey: REQUEST }), json({ next: 'second_factor' })]);
    const authenticator = fakeAuthenticator();
    const client = createPasskeyClient({ baseUrl: '/passkey', authenticator, fetch });

    await expect(client.signIn({ autofill: true })).resolves.toEqual({ next: 'second_factor' });

    expect(authenticator.seen).toEqual([[REQUEST, { autofill: true }]]);
    expect(calls[0]?.body).toBeUndefined();
    expect(calls[1]?.body).toEqual({ ceremony: 'cer-2', credential: ASSERTION });
  });

  it('reports a server refusal with its status, code and message', async () => {
    const { fetch } = fakeFetch([
      json({ ceremony: 'cer-2', publicKey: REQUEST }),
      json({ error: { code: 'invalid_passkey', message: 'This passkey is not valid.' } }, 401),
    ]);
    const error = await createPasskeyClient({ baseUrl: '/passkey', authenticator: fakeAuthenticator(), fetch })
      .signIn()
      .catch((e: unknown) => e);
    expect(error).toBeInstanceOf(PasskeyError);
    expect(error).toMatchObject({ code: 'server', status: 401, serverCode: 'invalid_passkey', message: 'This passkey is not valid.' });
  });

  it('tells which passkey the person chose when the server refuses it', async () => {
    const refusal = { error: { code: 'invalid_passkey', message: 'This passkey is not valid.' } };
    const { fetch, calls } = fakeFetch([json({ ceremony: 'cer-1', publicKey: REQUEST }), json(refusal, 401)]);
    const client = createPasskeyClient({ baseUrl: '/passkey', authenticator: fakeAuthenticator(), fetch });

    const error = await client.signIn().then(
      () => null,
      (thrown: unknown) => thrown,
    );
    expect(error).toBeInstanceOf(PasskeyError);
    expect(error).toMatchObject({ code: 'server', status: 401, serverCode: 'invalid_passkey', message: 'This passkey is not valid.', credentialId: 'Y3JlZC1pZA' });
    // Nothing about it goes to the server beyond the assertion itself, and nothing is asked again.
    expect(calls).toHaveLength(2);
    expect(calls[1]?.body).toEqual({ ceremony: 'cer-1', credential: ASSERTION });
  });

  it('keeps the chosen passkey on a verify request that never arrives, with the cause', async () => {
    const cause = new TypeError('fetch failed');
    const { fetch } = fakeFetch([json({ ceremony: 'cer-1', publicKey: REQUEST }), cause]);
    const client = createPasskeyClient({ baseUrl: '/passkey', authenticator: fakeAuthenticator(), fetch });

    await expect(client.signIn()).rejects.toMatchObject({ code: 'network', credentialId: 'Y3JlZC1pZA', cause });
  });

  it('names no passkey when none was chosen, or when the authenticator reports no usable ID', async () => {
    const expired = { error: { code: 'ceremony_expired', message: 'Expired.' } };
    const refused = { error: { code: 'invalid_passkey', message: 'This passkey is not valid.' } };
    const first = fakeFetch([json(expired, 400)]);
    const beforePrompt = createPasskeyClient({ baseUrl: '/passkey', authenticator: fakeAuthenticator(), fetch: first.fetch });
    const optionsError = await beforePrompt.signIn().then(() => null, (thrown: unknown) => thrown);
    expect(optionsError).toMatchObject({ code: 'server', serverCode: 'ceremony_expired' });
    expect((optionsError as PasskeyError).credentialId).toBeUndefined();

    const closed = createPasskeyClient({
      baseUrl: '/passkey',
      authenticator: fakeAuthenticator({ get: async () => Promise.reject(new PasskeyError('cancelled', 'closed')) }),
      fetch: fakeFetch([json({ ceremony: 'c', publicKey: REQUEST })]).fetch,
    });
    const cancelled = await closed.signIn().then(() => null, (thrown: unknown) => thrown);
    expect((cancelled as PasskeyError).code).toBe('cancelled');
    expect((cancelled as PasskeyError).credentialId).toBeUndefined();

    for (const id of ['', 'not base64url!', '<img src=x>', 'a'.repeat(1401), 7]) {
      const odd = createPasskeyClient({
        baseUrl: '/passkey',
        authenticator: fakeAuthenticator({ get: async () => ({ ...ASSERTION, id: id as string }) }),
        fetch: fakeFetch([json({ ceremony: 'c', publicKey: REQUEST }), json(refused, 401)]).fetch,
      });
      const error = await odd.signIn().then(() => null, (thrown: unknown) => thrown);
      expect(error).toMatchObject({ code: 'server', serverCode: 'invalid_passkey' });
      expect((error as PasskeyError).credentialId).toBeUndefined();
    }
  });

  it('never follows a redirect: every request says so, and a refused one is a network error', async () => {
    // What fetch does with `redirect: "error"` when the server answers 3xx: it rejects.
    const { fetch, calls } = fakeFetch([json({ passkeys: [] }), new TypeError('Failed to fetch')]);
    const client = createPasskeyClient({ baseUrl: 'https://login.example/passkey', authenticator: fakeAuthenticator(), fetch });

    await client.list();
    await expect(client.list()).rejects.toMatchObject({ code: 'network' });
    expect(calls.map((call) => call.redirect)).toEqual(['error', 'error']);
  });

  it('does not reach the address a server redirects to (a real fetch against a local server)', async () => {
    const { createServer } = await import('node:http');
    const seen: string[] = [];
    const server = createServer((request, response) => {
      seen.push(`${request.method} ${request.url}`);
      if (request.url === '/passkey/passkeys') {
        response.writeHead(307, { Location: '/elsewhere' }).end();
      } else {
        response.writeHead(200, { 'Content-Type': 'application/json' }).end('{"passkeys":[]}');
      }
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    try {
      const address = server.address();
      const port = typeof address === 'object' && address !== null ? address.port : 0;
      const client = createPasskeyClient({ baseUrl: `http://127.0.0.1:${port}/passkey`, authenticator: fakeAuthenticator(), credentials: 'omit' });

      await expect(client.list()).rejects.toMatchObject({ code: 'network' });
      expect(seen).toEqual(['GET /passkey/passkeys']);
    } finally {
      await new Promise((resolve) => server.close(resolve));
    }
  });

  it('reports a server error without a JSON body', async () => {
    const { fetch } = fakeFetch([new Response('<html>Bad gateway</html>', { status: 502 })]);
    const error = await createPasskeyClient({ baseUrl: '/passkey', authenticator: fakeAuthenticator(), fetch })
      .signIn()
      .catch((e: unknown) => e);
    expect(error).toMatchObject({ code: 'server', status: 502, serverCode: undefined });
  });

  it('reports an unreachable server as a network error and keeps the cause', async () => {
    const cause = new TypeError('fetch failed');
    const { fetch } = fakeFetch([cause]);
    const error = await createPasskeyClient({ baseUrl: '/passkey', authenticator: fakeAuthenticator(), fetch })
      .signIn()
      .catch((e: unknown) => e);
    expect(error).toMatchObject({ code: 'network', cause });
  });

  it('refuses a success answer that is not JSON', async () => {
    const { fetch } = fakeFetch([new Response('ok', { status: 200 })]);
    await expect(createPasskeyClient({ baseUrl: '/passkey', authenticator: fakeAuthenticator(), fetch }).signIn()).rejects.toMatchObject({
      code: 'invalid_response',
    });
  });
});

describe('management', () => {
  it('lists, renames and removes with encoded ids', async () => {
    const renamed = { ...SUMMARY, name: 'Work laptop' };
    const { fetch, calls } = fakeFetch([json({ passkeys: [SUMMARY] }), json({ passkey: renamed }), new Response(null, { status: 204 })]);
    const client = createPasskeyClient({ baseUrl: '/passkey', authenticator: fakeAuthenticator(), fetch });

    await expect(client.list()).resolves.toEqual([SUMMARY]);
    await expect(client.rename('a/b', 'Work laptop')).resolves.toEqual(renamed);
    await expect(client.remove('a/b')).resolves.toBeUndefined();

    expect(calls.map((c) => [c.method, c.url, c.body])).toEqual([
      ['GET', '/passkey/passkeys', undefined],
      ['PATCH', '/passkey/passkeys/a%2Fb', { name: 'Work laptop' }],
      ['DELETE', '/passkey/passkeys/a%2Fb', undefined],
    ]);
  });

  it('sends the own factor of the application with a removal', async () => {
    const { fetch, calls } = fakeFetch([new Response(null, { status: 204 })]);
    const client = createPasskeyClient({ baseUrl: '/passkey', authenticator: fakeAuthenticator(), fetch });

    await client.remove('abc', { factorProof: { code: '123456' } });

    expect(calls[0]?.body).toEqual({ proof: { code: '123456' } });
  });

  it('refuses a list with an unreadable entry', async () => {
    const { fetch } = fakeFetch([json({ passkeys: [SUMMARY, { id: 'x' }] })]);
    await expect(createPasskeyClient({ baseUrl: '/passkey', authenticator: fakeAuthenticator(), fetch }).list()).rejects.toMatchObject({
      code: 'invalid_response',
    });
  });
});

describe('headers', () => {
  it('resolves extra headers per request', async () => {
    let token = 'one';
    const { fetch, calls } = fakeFetch([json({ passkeys: [] }), json({ passkeys: [] })]);
    const client = createPasskeyClient({
      baseUrl: '/passkey',
      authenticator: fakeAuthenticator(),
      fetch,
      credentials: 'omit',
      headers: async () => ({ Authorization: `Bearer ${token}` }),
    });
    await client.list();
    token = 'two';
    await client.list();
    expect(calls.map((c) => c.headers.Authorization)).toEqual(['Bearer one', 'Bearer two']);
    expect(calls[0]?.credentials).toBe('omit');
  });

  it('echoes the decoded Laravel XSRF cookie', () => {
    expect(laravelCsrfHeaders(() => 'a=1; XSRF-TOKEN=abc%3D%3D; b=2')()).toEqual({ 'X-XSRF-TOKEN': 'abc==' });
    expect(laravelCsrfHeaders(() => 'XSRF-TOKEN=first')()).toEqual({ 'X-XSRF-TOKEN': 'first' });
    expect(laravelCsrfHeaders(() => 'NOT-XSRF-TOKEN=x')()).toEqual({});
    expect(laravelCsrfHeaders(() => '')()).toEqual({});
  });
});

describe('authorizeHandoff', () => {
  const request = { challenge: 'c'.repeat(43), port: 51234, state: 's'.repeat(43) };

  it('returns the loopback address of the desktop app', async () => {
    const redirect = `http://127.0.0.1:51234/callback?code=abc&state=${request.state}`;
    const { fetch, calls } = fakeFetch([json({ redirect })]);
    const client = createPasskeyClient({ baseUrl: '/passkey', authenticator: fakeAuthenticator(), fetch });
    await expect(client.authorizeHandoff(request)).resolves.toBe(redirect);
    expect(calls[0]?.body).toEqual(request);
  });

  it.each([
    'https://evil.example/callback?code=abc',
    'http://127.0.0.1:51235/callback?code=abc',
    'http://127.0.0.1:51234.evil.example/callback?code=abc',
    'http://127.0.0.1:51234@evil.example/callback?code=abc',
    'http://localhost:51234/callback?code=abc',
  ])('refuses to send the code to %s', async (redirect) => {
    const { fetch } = fakeFetch([json({ redirect })]);
    const client = createPasskeyClient({ baseUrl: '/passkey', authenticator: fakeAuthenticator(), fetch });
    await expect(client.authorizeHandoff(request)).rejects.toMatchObject({ code: 'invalid_response' });
  });

  const web = { challenge: 'c'.repeat(43), client: 'web', state: 's'.repeat(43) };

  it('returns the https address of a web client that carries this state', async () => {
    const redirect = `https://web.example/done?code=abc&state=${web.state}`;
    const { fetch, calls } = fakeFetch([json({ redirect })]);
    const client = createPasskeyClient({ baseUrl: '/passkey', authenticator: fakeAuthenticator(), fetch });
    await expect(client.authorizeHandoff(web)).resolves.toBe(redirect);
    expect(calls[0]?.body).toEqual(web);
  });

  it.each([
    `http://web.example/done?code=abc&state=${web.state}`,
    `http://127.0.0.1:51234/callback?code=abc&state=${web.state}`,
    `https://web.example/done?code=abc&state=${'x'.repeat(43)}`,
    `https://web.example/done?state=${web.state}`,
    `https://web.example/done?code=abc&code=def&state=${web.state}`,
    `https://user@web.example/done?code=abc&state=${web.state}`,
    `https://web.example/done?code=abc&state=${web.state}#x`,
    'javascript:alert(1)',
  ])('refuses to send a web client code to %s', async (redirect) => {
    const { fetch } = fakeFetch([json({ redirect })]);
    const client = createPasskeyClient({ baseUrl: '/passkey', authenticator: fakeAuthenticator(), fetch });
    await expect(client.authorizeHandoff(web)).rejects.toMatchObject({ code: 'invalid_response' });
  });
});

describe('denyWebHandoff', () => {
  const web = { challenge: 'c'.repeat(43), client: 'web', state: 's'.repeat(43) };

  it('asks for the address that tells the web client, with its name and state only', async () => {
    const redirect = `https://web.example/done?error=denied&state=${web.state}`;
    const { fetch, calls } = fakeFetch([json({ redirect })]);
    const client = createPasskeyClient({ baseUrl: '/passkey', authenticator: fakeAuthenticator(), fetch });
    await expect(client.denyWebHandoff(web)).resolves.toBe(redirect);
    expect(calls[0]).toMatchObject({ url: '/passkey/handoff/deny', body: { client: 'web', state: web.state } });
    expect(calls[0]?.body).not.toHaveProperty('challenge');
  });

  it.each([
    `http://web.example/done?error=denied&state=${web.state}`,
    `https://web.example/done?error=denied&state=${'x'.repeat(43)}`,
    `https://web.example/done?state=${web.state}`,
    `https://web.example/done?error=other&state=${web.state}`,
    `https://web.example/done?error=denied&code=abc&state=${web.state}`,
    `https://user@web.example/done?error=denied&state=${web.state}`,
    'javascript:alert(1)',
  ])('refuses to go to %s', async (redirect) => {
    const { fetch } = fakeFetch([json({ redirect })]);
    const client = createPasskeyClient({ baseUrl: '/passkey', authenticator: fakeAuthenticator(), fetch });
    await expect(client.denyWebHandoff(web)).rejects.toMatchObject({ code: 'invalid_response' });
  });

  it('asks nothing for the desktop app', async () => {
    const { fetch, calls } = fakeFetch([]);
    const client = createPasskeyClient({ baseUrl: '/passkey', authenticator: fakeAuthenticator(), fetch });
    await expect(client.denyWebHandoff({ challenge: 'c', port: 51234, state: web.state })).rejects.toMatchObject({ code: 'unknown' });
    expect(calls).toEqual([]);
  });
});

describe('purpose (L19)', () => {
  it('sends the purpose with the registration options and with a list request, and only when given', async () => {
    const { fetch, calls } = fakeFetch([
      json({ ceremony: 'cer-1', publicKey: CREATION }),
      json({ passkey: SUMMARY }, 201),
      json({ passkeys: [SUMMARY] }),
      json({ passkeys: [SUMMARY] }),
    ]);
    const client = createPasskeyClient({ baseUrl: '/passkey', authenticator: fakeAuthenticator(), fetch });

    await client.register({ name: 'Laptop', purpose: 'hub', user: { name: 'ann' } });
    expect(calls[0]?.body).toEqual({ user: { name: 'ann' }, purpose: 'hub' });
    await client.list({ purpose: 'app-lock' });
    expect(calls[2]?.url).toBe('/passkey/passkeys?purpose=app-lock');
    await client.list();
    expect(calls[3]?.url).toBe('/passkey/passkeys');
  });
});

describe('reconfirm (L18)', () => {
  const bearer = (): Record<string, string> => ({ Authorization: 'Bearer id.token.value', 'X-Other': 'kept' });

  it('sends the bearer token with the options request, the purpose, and verifies without it', async () => {
    const { fetch, calls } = fakeFetch([json({ ceremony: 'cer-1', publicKey: REQUEST }), json({ ok: true })]);
    const authenticator = fakeAuthenticator();
    const client = createPasskeyClient({ baseUrl: '/passkey', authenticator, fetch, headers: bearer });

    await expect(client.reconfirm({ purpose: 'hub' })).resolves.toEqual({ ok: true });

    expect(calls[0]?.url).toBe('/passkey/login/options');
    expect(calls[0]?.headers.Authorization).toBe('Bearer id.token.value');
    expect(calls[0]?.body).toEqual({ purpose: 'hub' });
    // The ceremony is bound to the member at the server; the verify request needs no token.
    expect(calls[1]?.headers).not.toHaveProperty('Authorization');
    expect(calls[1]?.body).toEqual({ ceremony: 'cer-1', credential: ASSERTION });
  });

  it('posts no body without a purpose', async () => {
    const { fetch, calls } = fakeFetch([json({ ceremony: 'cer-1', publicKey: REQUEST }), json({ ok: true })]);
    await createPasskeyClient({ baseUrl: '/passkey', authenticator: fakeAuthenticator(), fetch, headers: bearer }).reconfirm();
    expect(calls[0]?.body).toBeUndefined();
    expect(calls[0]?.headers.Authorization).toBe('Bearer id.token.value');
  });

  it('keeps a plain sign-in discoverable: the client never sends its bearer token with it', async () => {
    const { fetch, calls } = fakeFetch([json({ ceremony: 'cer-1', publicKey: REQUEST }), json({ ok: true })]);
    await createPasskeyClient({ baseUrl: '/passkey', authenticator: fakeAuthenticator(), fetch, headers: bearer }).signIn();
    expect(calls[0]?.headers).not.toHaveProperty('Authorization');
    expect(calls[1]?.headers).not.toHaveProperty('Authorization');
    expect(calls[0]?.headers['X-Other']).toBe('kept');
  });

  it('names the chosen passkey when the server refuses another member\'s assertion', async () => {
    const { fetch } = fakeFetch([
      json({ ceremony: 'cer-1', publicKey: REQUEST }),
      json({ error: { code: 'invalid_passkey', message: 'no' } }, 401),
    ]);
    const client = createPasskeyClient({ baseUrl: '/passkey', authenticator: fakeAuthenticator(), fetch, headers: bearer });
    await expect(client.reconfirm()).rejects.toMatchObject({ code: 'server', serverCode: 'invalid_passkey', credentialId: ASSERTION.id });
  });

  it('shows a server refusal of a missing or wrong token', async () => {
    const { fetch } = fakeFetch([json({ error: { code: 'unauthenticated', message: 'Please sign in again.' } }, 401)]);
    const client = createPasskeyClient({ baseUrl: '/passkey', authenticator: fakeAuthenticator(), fetch });
    await expect(client.reconfirm()).rejects.toMatchObject({ code: 'server', status: 401, serverCode: 'unauthenticated' });
  });
});

describe('signInWithAutofill (L17)', () => {
  const autofillAuthenticator = (get: Authenticator['get']): Authenticator =>
    fakeAuthenticator({ supportsAutofill: async () => true, get });
  const withTimeout = (timeout: number) => ({ ...REQUEST, timeout });

  it('is quietly unsupported where the browser has no autofill, without any request', async () => {
    const { fetch, calls } = fakeFetch([]);
    const client = createPasskeyClient({ baseUrl: '/passkey', authenticator: fakeAuthenticator(), fetch });
    await expect(client.signInWithAutofill()).resolves.toEqual({ status: 'unsupported' });
    expect(calls).toEqual([]);
  });

  it('asks for conditional mediation and signs in like signIn, without the bearer token', async () => {
    const { fetch, calls } = fakeFetch([json({ ceremony: 'cer-1', publicKey: REQUEST }), json({ ok: 1 })]);
    const seen: unknown[] = [];
    const authenticator = autofillAuthenticator(async (options, getOptions) => {
      seen.push([options, getOptions?.autofill, getOptions?.signal instanceof AbortSignal]);
      return ASSERTION;
    });
    const client = createPasskeyClient({ baseUrl: '/passkey', authenticator, fetch, headers: () => ({ Authorization: 'Bearer t' }) });

    await expect(client.signInWithAutofill()).resolves.toEqual({ status: 'signed_in', result: { ok: 1 } });

    expect(seen).toEqual([[REQUEST, true, true]]);
    expect(calls.map((c) => c.url)).toEqual(['/passkey/login/options', '/passkey/login/verify']);
    expect(calls.every((c) => !('Authorization' in c.headers))).toBe(true);
    expect(calls[1]?.body).toEqual({ ceremony: 'cer-1', credential: ASSERTION });
  });

  it('ends quietly, not with a cancelled error, when the page aborts the open request', async () => {
    const { fetch, calls } = fakeFetch([json({ ceremony: 'cer-1', publicKey: REQUEST })]);
    const page = new AbortController();
    const authenticator = autofillAuthenticator(
      (_options, getOptions) =>
        new Promise((_resolve, reject) => {
          getOptions?.signal?.addEventListener('abort', () => reject(new PasskeyError('cancelled', 'closed')));
        }),
    );
    const client = createPasskeyClient({ baseUrl: '/passkey', authenticator, fetch });

    const running = client.signInWithAutofill({ signal: page.signal });
    await vi.waitFor(() => expect(calls).toHaveLength(1));
    page.abort();

    await expect(running).resolves.toEqual({ status: 'aborted' });
    expect(calls).toHaveLength(1); // no verify request
  });

  it('is aborted at once when the signal is already aborted, before any request', async () => {
    const { fetch, calls } = fakeFetch([]);
    const page = new AbortController();
    page.abort();
    const client = createPasskeyClient({ baseUrl: '/passkey', authenticator: autofillAuthenticator(async () => ASSERTION), fetch });
    await expect(client.signInWithAutofill({ signal: page.signal })).resolves.toEqual({ status: 'aborted' });
    expect(calls).toEqual([]);
  });

  it('still reports an error of the authenticator that is not an abort', async () => {
    const { fetch } = fakeFetch([json({ ceremony: 'cer-1', publicKey: REQUEST })]);
    const authenticator = autofillAuthenticator(async () => {
      throw new PasskeyError('security', 'wrong site');
    });
    const client = createPasskeyClient({ baseUrl: '/passkey', authenticator, fetch });
    await expect(client.signInWithAutofill()).rejects.toMatchObject({ code: 'security' });
  });

  it('closes the open request before the challenge expires and starts a new one with a new challenge', async () => {
    vi.useFakeTimers();
    try {
      const { fetch, calls } = fakeFetch([
        json({ ceremony: 'cer-1', publicKey: withTimeout(300_000) }),
        json({ ceremony: 'cer-2', publicKey: withTimeout(300_000) }),
        json({ ok: 2 }),
      ]);
      let opened = 0;
      const authenticator = autofillAuthenticator(
        (_options, getOptions) =>
          new Promise((resolve, reject) => {
            opened += 1;
            if (opened === 2) {
              resolve(ASSERTION); // the person picks a passkey in the second request
              return;
            }
            getOptions?.signal?.addEventListener('abort', () => reject(new PasskeyError('cancelled', 'closed by the timer')));
          }),
      );
      const client = createPasskeyClient({ baseUrl: '/passkey', authenticator, fetch });

      const running = client.signInWithAutofill();
      await vi.advanceTimersByTimeAsync(284_000);
      expect(calls).toHaveLength(1); // still the first challenge, not yet renewed
      await vi.advanceTimersByTimeAsync(2_000); // 15 s before the 300 s end
      await expect(running).resolves.toEqual({ status: 'signed_in', result: { ok: 2 } });

      expect(calls.map((c) => c.url)).toEqual(['/passkey/login/options', '/passkey/login/options', '/passkey/login/verify']);
      expect(calls[2]?.body).toMatchObject({ ceremony: 'cer-2' });
    } finally {
      vi.useRealTimers();
    }
  });

  it('starts silently once more when the server says the challenge expired, and then reports a second expiry', async () => {
    const expired = json({ error: { code: 'ceremony_expired', message: 'Expired' } }, 400);
    const { fetch, calls } = fakeFetch([
      json({ ceremony: 'cer-1', publicKey: REQUEST }),
      expired,
      json({ ceremony: 'cer-2', publicKey: REQUEST }),
      json({ ok: 3 }),
    ]);
    const client = createPasskeyClient({ baseUrl: '/passkey', authenticator: autofillAuthenticator(async () => ASSERTION), fetch });
    await expect(client.signInWithAutofill()).resolves.toEqual({ status: 'signed_in', result: { ok: 3 } });
    expect(calls.map((c) => c.url.split('/').pop())).toEqual(['options', 'verify', 'options', 'verify']);

    const twice = fakeFetch([
      json({ ceremony: 'cer-1', publicKey: REQUEST }),
      json({ error: { code: 'ceremony_expired', message: 'Expired' } }, 400),
      json({ ceremony: 'cer-2', publicKey: REQUEST }),
      json({ error: { code: 'ceremony_expired', message: 'Expired' } }, 400),
    ]);
    const second = createPasskeyClient({ baseUrl: '/passkey', authenticator: autofillAuthenticator(async () => ASSERTION), fetch: twice.fetch });
    await expect(second.signInWithAutofill()).rejects.toMatchObject({ serverCode: 'ceremony_expired', credentialId: ASSERTION.id });
    expect(twice.calls).toHaveLength(4);
  });

  it('does not renew for another server refusal', async () => {
    const { fetch, calls } = fakeFetch([
      json({ ceremony: 'cer-1', publicKey: REQUEST }),
      json({ error: { code: 'invalid_passkey', message: 'no' } }, 401),
    ]);
    const client = createPasskeyClient({ baseUrl: '/passkey', authenticator: autofillAuthenticator(async () => ASSERTION), fetch });
    await expect(client.signInWithAutofill()).rejects.toMatchObject({ serverCode: 'invalid_passkey' });
    expect(calls).toHaveLength(2);
  });
});
