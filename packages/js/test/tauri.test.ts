import { afterEach, describe, expect, it } from 'vitest';
import { createPasskeyClient } from '../src/client.js';
import { PasskeyError } from '../src/errors.js';
import { tauriAuthenticator, tauriPasskeys, type TauriInvoke } from '../src/tauri.js';

const SUMMARY = {
  id: 'cred-1',
  name: 'Laptop',
  createdAt: '2026-12-09T10:00:00Z',
  lastUsedAt: null,
  synced: true,
  transports: ['internal'],
};
const ATTESTATION = { id: 'aWQ', rawId: 'aWQ', response: { clientDataJSON: 'a', attestationObject: 'b' } };
const ASSERTION = { id: 'aWQ', rawId: 'aWQ', response: { clientDataJSON: 'a', authenticatorData: 'b', signature: 'c' } };

type Answer = unknown | (() => unknown);

/** A fake `invoke`: answers per command, records every call. A function answer may throw. */
function fakeInvoke(answers: Record<string, Answer>) {
  const calls: { command: string; args: Record<string, unknown> | undefined }[] = [];
  const invoke: TauriInvoke = async (command, args) => {
    calls.push({ command, args });
    if (!(command in answers)) {
      throw `Command ${command} not found`;
    }
    const answer = answers[command];
    return typeof answer === 'function' ? (answer as () => unknown)() : answer;
  };
  return { invoke, calls };
}

function rejecting(error: unknown): () => never {
  return () => {
    throw error;
  };
}

async function failure(promise: Promise<unknown>): Promise<PasskeyError> {
  try {
    await promise;
  } catch (error) {
    expect(error).toBeInstanceOf(PasskeyError);
    return error as PasskeyError;
  }
  throw new Error('expected a rejection');
}

afterEach(() => {
  delete (globalThis as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__;
});

describe('tauriPasskeys', () => {
  it('calls the command of each function with its arguments', async () => {
    const { invoke, calls } = fakeInvoke({
      'plugin:passkey|support': { native: true, browser: true },
      'plugin:passkey|sign_in': { token: 't' },
      'plugin:passkey|register': SUMMARY,
      'plugin:passkey|list': [SUMMARY],
      'plugin:passkey|rename': { ...SUMMARY, name: 'Phone' },
      'plugin:passkey|remove': null,
      'plugin:passkey|browser_sign_in': { token: 'b' },
      'plugin:passkey|cancel_browser_sign_in': true,
    });
    const passkeys = tauriPasskeys(invoke);

    await expect(passkeys.support()).resolves.toEqual({ native: true, browser: true });
    await expect(passkeys.signIn()).resolves.toEqual({ token: 't' });
    await expect(passkeys.register({ name: 'Laptop' })).resolves.toEqual(SUMMARY);
    await expect(passkeys.register()).resolves.toEqual(SUMMARY);
    await expect(passkeys.list()).resolves.toEqual([SUMMARY]);
    await expect(passkeys.rename('cred-1', 'Phone')).resolves.toEqual({ ...SUMMARY, name: 'Phone' });
    await expect(passkeys.remove('cred-1')).resolves.toBeUndefined();
    await expect(passkeys.signInWithBrowser()).resolves.toEqual({ token: 'b' });
    await expect(passkeys.cancelBrowserSignIn()).resolves.toBe(true);

    expect(calls).toEqual([
      { command: 'plugin:passkey|support', args: undefined },
      { command: 'plugin:passkey|sign_in', args: {} },
      { command: 'plugin:passkey|register', args: { name: 'Laptop' } },
      { command: 'plugin:passkey|register', args: {} },
      { command: 'plugin:passkey|list', args: {} },
      { command: 'plugin:passkey|rename', args: { id: 'cred-1', name: 'Phone' } },
      { command: 'plugin:passkey|remove', args: { id: 'cred-1' } },
      { command: 'plugin:passkey|browser_sign_in', args: undefined },
      { command: 'plugin:passkey|cancel_browser_sign_in', args: undefined },
    ]);
  });

  it('refuses reauthenticate, which the plugin cannot honour, before calling it', async () => {
    const { invoke, calls } = fakeInvoke({ 'plugin:passkey|register': SUMMARY });
    const input = { reauthenticate: async () => 'token' } as unknown as Parameters<ReturnType<typeof tauriPasskeys>['register']>[0];
    const error = await failure(tauriPasskeys(invoke).register(input));
    expect(error.code).toBe('unknown');
    expect(calls).toEqual([]);
  });

  it('passes the server code of a refused proof on (reauthentication_required, second_factor_required)', async () => {
    for (const serverCode of ['reauthentication_required', 'second_factor_required']) {
      const invoke = async () => {
        throw { code: 'server', message: 'refused', status: 403, serverCode };
      };
      const error = await failure(tauriPasskeys(invoke).register());
      expect(error).toMatchObject({ code: 'server', status: 403, serverCode });
    }
  });

  it('adds the application headers, resolved per call, to the calls that reach the server', async () => {
    const { invoke, calls } = fakeInvoke({
      'plugin:passkey|sign_in': {},
      'plugin:passkey|register': SUMMARY,
      'plugin:passkey|list': [],
      'plugin:passkey|rename': SUMMARY,
      'plugin:passkey|remove': null,
      'plugin:passkey|browser_sign_in': {},
      'plugin:passkey|support': { native: false, browser: true },
      'plugin:passkey|cancel_browser_sign_in': false,
    });
    let token = 'one';
    const passkeys = tauriPasskeys(invoke, { headers: async () => ({ Authorization: `Bearer ${token}` }) });

    await passkeys.list();
    token = 'two';
    await passkeys.signIn();
    await passkeys.register({ name: 'Laptop' });
    await passkeys.rename('cred-1', 'Phone');
    await passkeys.remove('cred-1');
    // No headers for the calls that take none: the browser sign-in is anonymous by contract.
    await passkeys.signInWithBrowser();
    await passkeys.support();
    await passkeys.cancelBrowserSignIn();

    expect(calls.map((call) => call.args)).toEqual([
      { headers: { Authorization: 'Bearer one' } },
      { headers: { Authorization: 'Bearer two' } },
      { name: 'Laptop', headers: { Authorization: 'Bearer two' } },
      { id: 'cred-1', name: 'Phone', headers: { Authorization: 'Bearer two' } },
      { id: 'cred-1', headers: { Authorization: 'Bearer two' } },
      undefined,
      undefined,
      undefined,
    ]);
  });

  it('no function passes an address to the plugin', async () => {
    const { invoke, calls } = fakeInvoke({ 'plugin:passkey|browser_sign_in': {} });
    // Extra arguments a caller might try are not part of the function and are not forwarded.
    await (tauriPasskeys(invoke).signInWithBrowser as (...extra: unknown[]) => Promise<unknown>)('https://evil.example/');
    expect(calls).toEqual([{ command: 'plugin:passkey|browser_sign_in', args: undefined }]);
  });

  it('turns the plugin error into a PasskeyError and keeps status and serverCode', async () => {
    const bridged = { code: 'server', message: 'This passkey is not valid.', status: 401, serverCode: 'invalid_passkey' };
    const { invoke } = fakeInvoke({ 'plugin:passkey|sign_in': rejecting(bridged) });

    const error = await failure(tauriPasskeys(invoke).signIn());

    expect(error.code).toBe('server');
    expect(error.message).toBe('This passkey is not valid.');
    expect(error.status).toBe(401);
    expect(error.serverCode).toBe('invalid_passkey');
    expect(error.cause).toBe(bridged);
  });

  it.each([
    [{ code: 'cancelled', message: 'declined', serverCode: 'denied' }, 'cancelled', 'denied'],
    [{ code: 'cancelled', message: 'late', serverCode: 'timeout' }, 'cancelled', 'timeout'],
    [{ code: 'cancelled', message: 'cancelled' }, 'cancelled', undefined],
    [{ code: 'security', message: 'state', serverCode: 'invalid_callback' }, 'security', 'invalid_callback'],
    [{ code: 'unknown', message: 'busy', serverCode: 'busy' }, 'unknown', 'busy'],
    [{ code: 'unsupported', message: 'no page' }, 'unsupported', undefined],
    [{ code: 'network', message: 'offline' }, 'network', undefined],
    [{ code: 'invalid_response', message: 'odd' }, 'invalid_response', undefined],
    [{ code: 'no_credentials', message: 'none' }, 'no_credentials', undefined],
    [{ code: 'already_registered', message: 'twice' }, 'already_registered', undefined],
  ])('keeps the code of a browser or device failure: %j', async (bridged, code, serverCode) => {
    const { invoke } = fakeInvoke({ 'plugin:passkey|browser_sign_in': rejecting(bridged) });
    const error = await failure(tauriPasskeys(invoke).signInWithBrowser());
    expect(error.code).toBe(code);
    expect(error.serverCode).toBe(serverCode);
    expect(error.status).toBeUndefined();
    expect(error.message).toBe(bridged.message);
  });

  it('reports what Tauri itself rejects with (text) as unknown, with that text', async () => {
    const text = 'passkey.list not allowed. Permissions associated with this command: passkey:allow-list';
    const { invoke } = fakeInvoke({ 'plugin:passkey|list': rejecting(text) });
    const error = await failure(tauriPasskeys(invoke).list());
    expect(error.code).toBe('unknown');
    expect(error.message).toBe(text);
  });

  it.each([[{ code: 'made_up', message: 'x' }], [null], [undefined], [42], [new Error('boom')], [{ status: 500 }]])(
    'reports an unrecognised rejection as unknown: %j',
    async (thrown) => {
      const { invoke } = fakeInvoke({ 'plugin:passkey|list': rejecting(thrown) });
      const error = await failure(tauriPasskeys(invoke).list());
      expect(error.code).toBe('unknown');
      expect(error.status).toBeUndefined();
    },
  );

  it.each([
    ['support', null],
    ['support', { native: 'yes', browser: true }],
    ['support', { native: true }],
    ['list', { passkeys: [] }],
    ['list', [{ ...SUMMARY, id: 5 }]],
    ['register', null],
    ['register', { ...SUMMARY, synced: 'true' }],
    ['rename', []],
  ])('refuses an unreadable answer of %s: %j', async (command, answer) => {
    const { invoke } = fakeInvoke({ [`plugin:passkey|${command}`]: answer });
    const passkeys = tauriPasskeys(invoke);
    const calls: Record<string, () => Promise<unknown>> = {
      support: () => passkeys.support(),
      list: () => passkeys.list(),
      register: () => passkeys.register(),
      rename: () => passkeys.rename('cred-1', 'x'),
    };
    const error = await failure(calls[command]!());
    expect(error.code).toBe('invalid_response');
  });

  it('passes the account name of a registration on only when it is given', async () => {
    const { invoke, calls } = fakeInvoke({ 'plugin:passkey|register': SUMMARY });
    const passkeys = tauriPasskeys(invoke);

    await passkeys.register({ name: 'Laptop', user: { name: 'ada@example.com', displayName: 'Ada' } });
    await passkeys.register({ user: { name: 'ada' } });
    await passkeys.register({ name: 'Laptop' });
    await passkeys.register();

    expect(calls.map((c) => c.args)).toEqual([
      { name: 'Laptop', user: { name: 'ada@example.com', displayName: 'Ada' } },
      { user: { name: 'ada' } },
      { name: 'Laptop' },
      {},
    ]);
  });

  it('passes a purpose to register, list and reconfirm only when given, and reconfirm sends the headers (L18, L19)', async () => {
    const { invoke, calls } = fakeInvoke({
      'plugin:passkey|register': SUMMARY,
      'plugin:passkey|list': [SUMMARY],
      'plugin:passkey|reconfirm': { firebase: { customToken: 'x' } },
    });
    const passkeys = tauriPasskeys(invoke, { headers: () => ({ Authorization: 'Bearer id.token' }) });

    await passkeys.register({ purpose: 'hub' });
    await passkeys.list({ purpose: 'app-lock' });
    await passkeys.list();
    await expect(passkeys.reconfirm({ purpose: 'hub' })).resolves.toEqual({ firebase: { customToken: 'x' } });
    await passkeys.reconfirm();

    const headers = { Authorization: 'Bearer id.token' };
    expect(calls.map((c) => [c.command, c.args])).toEqual([
      ['plugin:passkey|register', { purpose: 'hub', headers }],
      ['plugin:passkey|list', { purpose: 'app-lock', headers }],
      ['plugin:passkey|list', { headers }],
      ['plugin:passkey|reconfirm', { purpose: 'hub', headers }],
      ['plugin:passkey|reconfirm', { headers }],
    ]);
  });

  it('gives the confirmation code before it waits for the browser', async () => {
    const order: string[] = [];
    const { invoke, calls } = fakeInvoke({
      'plugin:passkey|begin_browser_sign_in': () => {
        order.push('begin');
        return { confirmationCode: '6W58-LQ43' };
      },
      'plugin:passkey|finish_browser_sign_in': () => {
        order.push('finish');
        return { token: 't' };
      },
    });

    const session = await tauriPasskeys(invoke).signInWithBrowser({ onCode: (code) => order.push(`code ${code}`) });

    expect(session).toEqual({ token: 't' });
    expect(order).toEqual(['begin', 'code 6W58-LQ43', 'finish']);
    expect(calls.map((c) => [c.command, c.args])).toEqual([
      ['plugin:passkey|begin_browser_sign_in', undefined],
      ['plugin:passkey|finish_browser_sign_in', undefined],
    ]);
  });

  it('without onCode a browser sign-in stays one command', async () => {
    const { invoke, calls } = fakeInvoke({ 'plugin:passkey|browser_sign_in': { token: 't' } });
    await tauriPasskeys(invoke).signInWithBrowser();
    await tauriPasskeys(invoke).signInWithBrowser({});
    expect(calls.map((c) => c.command)).toEqual(['plugin:passkey|browser_sign_in', 'plugin:passkey|browser_sign_in']);
  });

  it('ends the sign-in when the code cannot be read or shown', async () => {
    for (const begun of [{}, { confirmationCode: 5 }, { confirmationCode: '<b>x</b>' }, { confirmationCode: '6W58LQ43' }, null]) {
      const { invoke, calls } = fakeInvoke({
        'plugin:passkey|begin_browser_sign_in': begun,
        'plugin:passkey|cancel_browser_sign_in': true,
        'plugin:passkey|finish_browser_sign_in': { token: 't' },
      });
      let shown = 0;
      const error = await failure(tauriPasskeys(invoke).signInWithBrowser({ onCode: () => (shown += 1) }));
      expect(error.code).toBe('invalid_response');
      expect(shown).toBe(0);
      expect(calls.map((c) => c.command)).toEqual(['plugin:passkey|begin_browser_sign_in', 'plugin:passkey|cancel_browser_sign_in']);
    }

    const cause = new Error('no element');
    const { invoke, calls } = fakeInvoke({
      'plugin:passkey|begin_browser_sign_in': { confirmationCode: '6W58-LQ43' },
      'plugin:passkey|cancel_browser_sign_in': rejecting('not allowed'),
      'plugin:passkey|finish_browser_sign_in': { token: 't' },
    });
    const error = await failure(
      tauriPasskeys(invoke).signInWithBrowser({
        onCode: () => {
          throw cause;
        },
      }),
    );
    expect(error.code).toBe('unknown');
    expect(error.cause).toBe(cause);
    expect(calls.map((c) => c.command)).toEqual(['plugin:passkey|begin_browser_sign_in', 'plugin:passkey|cancel_browser_sign_in']);

    // A refusal of begin (busy, not allowed) is passed on and nothing more is called.
    const busy = fakeInvoke({ 'plugin:passkey|begin_browser_sign_in': rejecting({ code: 'unknown', message: 'Busy.', serverCode: 'busy' }) });
    const refused = await failure(tauriPasskeys(busy.invoke).signInWithBrowser({ onCode: () => undefined }));
    expect(refused.serverCode).toBe('busy');
    expect(busy.calls).toHaveLength(1);
  });

  it('a failing headers function is a PasskeyError and nothing is called', async () => {
    const cause = new Error('the session store is locked');
    for (const headers of [
      () => {
        throw cause;
      },
      () => Promise.reject(cause),
    ]) {
      const { invoke, calls } = fakeInvoke({ 'plugin:passkey|list': [SUMMARY], 'plugin:passkey|sign_in': {}, 'plugin:passkey|register': SUMMARY });
      const passkeys = tauriPasskeys(invoke, { headers });
      for (const run of [() => passkeys.list(), () => passkeys.signIn(), () => passkeys.register(), () => passkeys.rename('a', 'b'), () => passkeys.remove('a')]) {
        const error = await failure(run());
        expect(error.code).toBe('unknown');
        expect(error.cause).toBe(cause);
      }
      expect(calls).toEqual([]);
    }
  });

  it('keeps the credentialId of a failed sign-in, and only when it is an ID', async () => {
    const refusal = (credentialId: unknown) =>
      fakeInvoke({
        'plugin:passkey|sign_in': rejecting({ code: 'server', message: 'Unknown.', status: 401, serverCode: 'unknown_credential', credentialId }),
      }).invoke;

    const known = await failure(tauriPasskeys(refusal('Y3JlZC0x_-')).signIn());
    expect(known).toMatchObject({ code: 'server', status: 401, serverCode: 'unknown_credential', credentialId: 'Y3JlZC0x_-' });

    for (const bad of ['', 'has space', 'a+b', 'a/b=', 5, null, 'A'.repeat(1401)]) {
      expect((await failure(tauriPasskeys(refusal(bad)).signIn())).credentialId).toBeUndefined();
    }
    expect((await failure(tauriPasskeys(refusal('A'.repeat(1400))).signIn())).credentialId).toHaveLength(1400);
  });

  it('cancelBrowserSignIn is false unless the plugin says a sign-in was waiting', async () => {
    for (const answer of [false, null, 'true', 1]) {
      const { invoke } = fakeInvoke({ 'plugin:passkey|cancel_browser_sign_in': answer });
      await expect(tauriPasskeys(invoke).cancelBrowserSignIn()).resolves.toBe(false);
    }
  });

  it("uses Tauri's global invoke by default, looked up at the call", async () => {
    const passkeys = tauriPasskeys();
    const { invoke, calls } = fakeInvoke({ 'plugin:passkey|support': { native: false, browser: true } });
    (globalThis as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__ = { invoke };

    await expect(passkeys.support()).resolves.toEqual({ native: false, browser: true });
    expect(calls).toHaveLength(1);
  });

  it('is unsupported outside a Tauri application', async () => {
    const error = await failure(tauriPasskeys().signInWithBrowser());
    expect(error.code).toBe('unsupported');
    (globalThis as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__ = { invoke: 'not a function' };
    expect((await failure(tauriPasskeys().support())).code).toBe('unsupported');
  });
});

describe('tauriAuthenticator', () => {
  it('creates and gets through the plugin commands and fills in the credential type', async () => {
    const { invoke, calls } = fakeInvoke({
      'plugin:passkey|support': { native: true, browser: false },
      'plugin:passkey|create': ATTESTATION,
      'plugin:passkey|get': ASSERTION,
    });
    const authenticator = tauriAuthenticator(invoke);
    const creation = { challenge: 'x', rp: { name: 'App' } } as never;
    const request = { challenge: 'y' };

    await expect(authenticator.isSupported()).resolves.toBe(true);
    await expect(authenticator.supportsAutofill()).resolves.toBe(false);
    await expect(authenticator.create(creation)).resolves.toEqual({ ...ATTESTATION, type: 'public-key' });
    await expect(authenticator.get(request)).resolves.toEqual({ ...ASSERTION, type: 'public-key' });

    expect(calls.slice(1)).toEqual([
      { command: 'plugin:passkey|create', args: { options: creation } },
      { command: 'plugin:passkey|get', args: { options: request } },
    ]);
  });

  it('is not supported on a desktop, outside Tauri, or when the plugin cannot be asked', async () => {
    const desktop = fakeInvoke({ 'plugin:passkey|support': { native: false, browser: true } });
    await expect(tauriAuthenticator(desktop.invoke).isSupported()).resolves.toBe(false);
    await expect(tauriAuthenticator().isSupported()).resolves.toBe(false);
    const denied = fakeInvoke({ 'plugin:passkey|support': rejecting('passkey.support not allowed') });
    await expect(tauriAuthenticator(denied.invoke).isSupported()).resolves.toBe(false);
  });

  it('turns the rejections of the plugin into PasskeyErrors', async () => {
    const { invoke } = fakeInvoke({
      'plugin:passkey|create': rejecting({ code: 'already_registered', message: 'twice' }),
      'plugin:passkey|get': rejecting({ code: 'no_credentials', message: 'none' }),
    });
    const authenticator = tauriAuthenticator(invoke);
    expect((await failure(authenticator.create({ challenge: 'x' } as never))).code).toBe('already_registered');
    expect((await failure(authenticator.get({ challenge: 'x' }))).code).toBe('no_credentials');
  });

  it('refuses a credential it cannot read', async () => {
    const { invoke } = fakeInvoke({ 'plugin:passkey|create': { id: 'aWQ' }, 'plugin:passkey|get': 'not json' });
    const authenticator = tauriAuthenticator(invoke);
    expect((await failure(authenticator.create({ challenge: 'x' } as never))).code).toBe('invalid_response');
    expect((await failure(authenticator.get({ challenge: 'x' }))).code).toBe('invalid_response');
  });

  it('serves createPasskeyClient: options from the server, the device through the plugin, the answer to the server', async () => {
    const { invoke } = fakeInvoke({
      'plugin:passkey|support': { native: true, browser: false },
      'plugin:passkey|get': ASSERTION,
    });
    const requests: { url: string; body: unknown }[] = [];
    const fakeFetch = (async (url: string | URL | Request, init?: RequestInit) => {
      requests.push({ url: String(url), body: init?.body === undefined ? undefined : JSON.parse(String(init.body)) });
      const body = String(url).endsWith('/login/options')
        ? { ceremony: 'c1', publicKey: { challenge: 'x' } }
        : { token: 'session' };
      return new Response(JSON.stringify(body), { status: 200, headers: { 'Content-Type': 'application/json' } });
    }) as typeof fetch;
    const client = createPasskeyClient({
      baseUrl: 'https://app.example/passkey',
      authenticator: tauriAuthenticator(invoke),
      fetch: fakeFetch,
    });

    await expect(client.signIn()).resolves.toEqual({ token: 'session' });
    expect(requests[1]).toEqual({
      url: 'https://app.example/passkey/login/verify',
      body: { ceremony: 'c1', credential: { ...ASSERTION, type: 'public-key' } },
    });
  });
});
