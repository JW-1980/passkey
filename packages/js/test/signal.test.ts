import { afterEach, describe, expect, it } from 'vitest';
import { signalAllAcceptedCredentials, signalCurrentUserDetails, signalUnknownCredential } from '../src/browser.js';
import { createPasskeyClient, PasskeyError } from '../src/index.js';
import type { Authenticator, PasskeySummary } from '../src/index.js';

const json = (body: unknown, status = 200): Response =>
  new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });

function fakeFetch(answers: Response[]): { fetch: typeof fetch; calls: { method: string; url: string; body: unknown }[] } {
  const calls: { method: string; url: string; body: unknown }[] = [];
  const fetchFn = (async (url: RequestInfo | URL, init?: RequestInit) => {
    calls.push({ method: init?.method ?? 'GET', url: String(url), body: typeof init?.body === 'string' ? JSON.parse(init.body) : undefined });
    const answer = answers.shift();
    if (answer === undefined) {
      throw new Error('unexpected request');
    }
    return answer;
  }) as typeof fetch;
  return { fetch: fetchFn, calls };
}

const SUMMARY: PasskeySummary = { id: 'Y3JlZC1pZA', name: 'Laptop', createdAt: '2026-11-20T10:00:00Z', lastUsedAt: null, synced: true, transports: [], aaguid: null };
const ATTESTATION = { id: 'bmV3', rawId: 'bmV3', type: 'public-key' as const, response: { clientDataJSON: 'a', attestationObject: 'b' } };
const ASSERTION = { id: 'Y3JlZC1pZA', rawId: 'Y3JlZC1pZA', type: 'public-key' as const, response: { clientDataJSON: 'a', authenticatorData: 'b', signature: 'c' } };
const CREATION = { rp: { name: 'App' }, user: { id: 'dQ', name: 'u', displayName: 'U' }, challenge: 'Y2hhbGxlbmdl', pubKeyCredParams: [] };
const REQUEST = { challenge: 'Y2hhbGxlbmdl', rpId: 'app.example' };
const SIGNAL = { rpId: 'app.example', userId: 'dXNlcg', allAcceptedCredentialIds: ['Y3JlZC1pZA'] };

/** An authenticator that records every prompt and signal, with signals that can be made to fail. */
function recording(signals: 'ok' | 'reject' | 'missing' = 'ok'): Authenticator & { log: unknown[][] } {
  const log: unknown[][] = [];
  const signal = (name: string) => async (value: unknown) => {
    log.push([name, value]);
    if (signals === 'reject') {
      throw new Error('signal refused');
    }
    return true;
  };
  const base: Authenticator & { log: unknown[][] } = {
    log,
    isSupported: async () => true,
    supportsAutofill: async () => false,
    create: async (options) => {
      log.push(['create', options]);
      return ATTESTATION;
    },
    get: async (options) => {
      log.push(['get', options]);
      return ASSERTION;
    },
  };
  if (signals !== 'missing') {
    base.signalUnknownCredential = signal('unknown');
    base.signalAllAcceptedCredentials = signal('accepted');
    base.signalCurrentUserDetails = signal('details');
  }
  return base;
}

describe('Signal API through the client', () => {
  it('signals the accepted passkeys after a sign-in and returns the answer untouched', async () => {
    const { fetch } = fakeFetch([json({ ceremony: 'c', publicKey: REQUEST }), json({ ok: true, signal: SIGNAL })]);
    const authenticator = recording();
    await expect(createPasskeyClient({ baseUrl: '/passkey', authenticator, fetch }).signIn()).resolves.toEqual({ ok: true, signal: SIGNAL });
    expect(authenticator.log.at(-1)).toEqual(['accepted', SIGNAL]);
  });

  it('ignores a malformed signal and an answer without one', async () => {
    for (const answer of [{ ok: true }, { ok: true, signal: { rpId: 'app.example', userId: 'u', allAcceptedCredentialIds: [1] } }]) {
      const { fetch } = fakeFetch([json({ ceremony: 'c', publicKey: REQUEST }), json(answer)]);
      const authenticator = recording();
      await createPasskeyClient({ baseUrl: '/passkey', authenticator, fetch }).signIn();
      expect(authenticator.log.map((entry) => entry[0])).toEqual(['get']);
    }
  });

  it('never fails a sign-in because a signal is refused or unsupported', async () => {
    for (const mode of ['reject', 'missing'] as const) {
      const { fetch } = fakeFetch([json({ ceremony: 'c', publicKey: REQUEST }), json({ ok: true, signal: SIGNAL })]);
      await expect(createPasskeyClient({ baseUrl: '/passkey', authenticator: recording(mode), fetch }).signIn()).resolves.toEqual({ ok: true, signal: SIGNAL });
    }
  });

  it('reports an unknown credential to the provider and still rejects the sign-in', async () => {
    const { fetch } = fakeFetch([
      json({ ceremony: 'c', publicKey: REQUEST }),
      json({ error: { code: 'invalid_passkey', message: 'This passkey is not valid.', unknownCredential: true } }, 401),
    ]);
    const authenticator = recording('reject');
    const error = await createPasskeyClient({ baseUrl: '/passkey', authenticator, fetch }).signIn().catch((e: unknown) => e);
    expect(error).toBeInstanceOf(PasskeyError);
    expect(error).toMatchObject({ code: 'server', serverCode: 'invalid_passkey', unknownCredential: true });
    expect(authenticator.log.at(-1)).toEqual(['unknown', { rpId: 'app.example', credentialId: 'Y3JlZC1pZA' }]);
  });

  it('does not report a passkey as unknown for any other refusal', async () => {
    const { fetch } = fakeFetch([json({ ceremony: 'c', publicKey: REQUEST }), json({ error: { code: 'invalid_passkey', message: 'x' } }, 401)]);
    const authenticator = recording();
    const error = await createPasskeyClient({ baseUrl: '/passkey', authenticator, fetch }).signIn().catch((e: unknown) => e);
    expect(error).toMatchObject({ unknownCredential: false });
    expect(authenticator.log.map((entry) => entry[0])).toEqual(['get']);
  });

  it('after removing a passkey fetches the list and signals what remains, with the name', async () => {
    const listed = { ...SIGNAL, allAcceptedCredentialIds: [], name: 'ann@example.com', displayName: 'Ann' };
    const { fetch, calls } = fakeFetch([new Response(null, { status: 204 }), json({ passkeys: [], signal: listed })]);
    const authenticator = recording();
    await createPasskeyClient({ baseUrl: '/passkey', authenticator, fetch }).remove('Y3JlZC1pZA');
    expect(calls.map((c) => [c.method, c.url])).toEqual([
      ['DELETE', '/passkey/passkeys/Y3JlZC1pZA'],
      ['GET', '/passkey/passkeys'],
    ]);
    expect(authenticator.log).toEqual([
      ['accepted', { rpId: 'app.example', userId: 'dXNlcg', allAcceptedCredentialIds: [], name: 'ann@example.com', displayName: 'Ann' }],
      ['details', { rpId: 'app.example', userId: 'dXNlcg', name: 'ann@example.com', displayName: 'Ann' }],
    ]);
  });

  it('a remove succeeds even when the follow-up list fails, and skips it without signal support', async () => {
    const failing = fakeFetch([new Response(null, { status: 204 }), json({ error: { code: 'server' } }, 500)]);
    await expect(createPasskeyClient({ baseUrl: '/passkey', authenticator: recording(), fetch: failing.fetch }).remove('x')).resolves.toBeUndefined();

    const unsupported = fakeFetch([new Response(null, { status: 204 })]);
    await createPasskeyClient({ baseUrl: '/passkey', authenticator: recording('missing'), fetch: unsupported.fetch }).remove('x');
    expect(unsupported.calls).toHaveLength(1);
  });

  it('signalAccount sends the current name for a renamed account', async () => {
    const { fetch } = fakeFetch([json({ passkeys: [SUMMARY], signal: { ...SIGNAL, name: 'new@example.com', displayName: 'New' } })]);
    const authenticator = recording();
    await expect(createPasskeyClient({ baseUrl: '/passkey', authenticator, fetch }).signalAccount()).resolves.toBe(true);
    expect(authenticator.log.at(-1)).toEqual(['details', { rpId: 'app.example', userId: 'dXNlcg', name: 'new@example.com', displayName: 'New' }]);
  });
});

describe('registration proof', () => {
  it('confirms with an existing passkey before creating the new one', async () => {
    const proof = { method: 'passkey', ceremony: 'confirm-1', publicKey: REQUEST };
    const { fetch, calls } = fakeFetch([json({ ceremony: 'reg-1', publicKey: CREATION, proof }), json({ passkey: SUMMARY }, 201)]);
    const authenticator = recording();
    await createPasskeyClient({ baseUrl: '/passkey', authenticator, fetch }).register();
    expect(authenticator.log.map((entry) => entry[0])).toEqual(['get', 'create']);
    expect(calls[1]?.body).toEqual({ ceremony: 'reg-1', credential: ATTESTATION, proof: { ceremony: 'confirm-1', credential: ASSERTION } });
  });

  it('asks the application for a fresh sign-in when the server wants one', async () => {
    const { fetch, calls } = fakeFetch([json({ ceremony: 'reg-1', publicKey: CREATION, proof: { method: 'reauthentication' } }), json({ passkey: SUMMARY }, 201)]);
    const order: string[] = [];
    const authenticator = recording();
    await createPasskeyClient({ baseUrl: '/passkey', authenticator, fetch }).register({
      reauthenticate: async () => {
        order.push('reauthenticate');
        return 'fresh.id.token';
      },
    });
    expect(calls[1]?.body).toMatchObject({ proof: { idToken: 'fresh.id.token' } });
    expect(order).toEqual(['reauthenticate']);
  });

  it('stops before any prompt when a fresh sign-in is needed but cannot be made', async () => {
    const { fetch, calls } = fakeFetch([json({ ceremony: 'reg-1', publicKey: CREATION, proof: { method: 'reauthentication' } })]);
    const authenticator = recording();
    await expect(createPasskeyClient({ baseUrl: '/passkey', authenticator, fetch }).register()).rejects.toMatchObject({
      code: 'server',
      serverCode: 'reauthentication_required',
    });
    expect(authenticator.log).toEqual([]);
    expect(calls).toHaveLength(1);
  });

  it('refuses a proof it does not know', async () => {
    const { fetch } = fakeFetch([json({ ceremony: 'reg-1', publicKey: CREATION, proof: { method: 'carrier-pigeon' } })]);
    const authenticator = recording();
    await expect(createPasskeyClient({ baseUrl: '/passkey', authenticator, fetch }).register()).rejects.toMatchObject({ code: 'invalid_response' });
    expect(authenticator.log).toEqual([]);
  });

  it('does not create the passkey when the confirmation prompt is closed', async () => {
    const proof = { method: 'passkey', ceremony: 'confirm-1', publicKey: REQUEST };
    const { fetch, calls } = fakeFetch([json({ ceremony: 'reg-1', publicKey: CREATION, proof })]);
    const authenticator = recording();
    authenticator.get = async () => {
      throw new PasskeyError('cancelled', 'closed');
    };
    await expect(createPasskeyClient({ baseUrl: '/passkey', authenticator, fetch }).register()).rejects.toMatchObject({ code: 'cancelled' });
    expect(authenticator.log).toEqual([]);
    expect(calls).toHaveLength(1);
  });
});

describe('browser signal helpers', () => {
  const original = (globalThis as { PublicKeyCredential?: unknown }).PublicKeyCredential;
  afterEach(() => {
    (globalThis as { PublicKeyCredential?: unknown }).PublicKeyCredential = original;
  });

  it('call the browser methods with exactly the signal fields', async () => {
    const seen: unknown[] = [];
    (globalThis as { PublicKeyCredential?: unknown }).PublicKeyCredential = {
      signalUnknownCredential: async (s: unknown) => void seen.push(['unknown', s]),
      signalAllAcceptedCredentials: async (s: unknown) => void seen.push(['accepted', s]),
      signalCurrentUserDetails: async (s: unknown) => void seen.push(['details', s]),
    };
    await expect(signalUnknownCredential({ rpId: 'app.example', credentialId: 'abc' })).resolves.toBe(true);
    await expect(signalAllAcceptedCredentials({ ...SIGNAL, name: 'x' } as typeof SIGNAL)).resolves.toBe(true);
    await expect(signalCurrentUserDetails({ rpId: 'app.example', userId: 'u', name: 'n', displayName: 'd' })).resolves.toBe(true);
    expect(seen).toEqual([
      ['unknown', { rpId: 'app.example', credentialId: 'abc' }],
      ['accepted', SIGNAL],
      ['details', { rpId: 'app.example', userId: 'u', name: 'n', displayName: 'd' }],
    ]);
  });

  it('resolve false without the API, without the method, or when the browser refuses', async () => {
    (globalThis as { PublicKeyCredential?: unknown }).PublicKeyCredential = undefined;
    await expect(signalUnknownCredential({ rpId: 'a', credentialId: 'b' })).resolves.toBe(false);
    (globalThis as { PublicKeyCredential?: unknown }).PublicKeyCredential = {};
    await expect(signalAllAcceptedCredentials(SIGNAL)).resolves.toBe(false);
    (globalThis as { PublicKeyCredential?: unknown }).PublicKeyCredential = {
      signalCurrentUserDetails: async () => {
        throw new DOMException('nope', 'SecurityError');
      },
    };
    await expect(signalCurrentUserDetails({ rpId: 'a', userId: 'u', name: 'n', displayName: 'd' })).resolves.toBe(false);
  });
});

describe('Signal API and proof together with the integration kit (PR #2 on top of PR #3)', () => {
  it('a re-confirmation reports an unknown credential, keeps the credential ID and signals after success', async () => {
    const refused = fakeFetch([
      json({ ceremony: 'c', publicKey: REQUEST }),
      json({ error: { code: 'invalid_passkey', message: 'This passkey is not valid.', unknownCredential: true } }, 401),
    ]);
    const authenticator = recording();
    const error = await createPasskeyClient({ baseUrl: '/passkey', authenticator, fetch: refused.fetch })
      .reconfirm({ purpose: 'hub' })
      .catch((e: unknown) => e);
    expect(error).toBeInstanceOf(PasskeyError);
    expect((error as PasskeyError).unknownCredential).toBe(true);
    expect((error as PasskeyError).credentialId).toBe(ASSERTION.id);
    expect(authenticator.log.at(-1)).toEqual(['unknown', { rpId: 'app.example', credentialId: ASSERTION.id }]);
    expect(refused.calls[0]?.body).toEqual({ purpose: 'hub' });

    const accepted = fakeFetch([json({ ceremony: 'c', publicKey: REQUEST }), json({ ok: true, signal: SIGNAL })]);
    const second = recording();
    await createPasskeyClient({ baseUrl: '/passkey', authenticator: second, fetch: accepted.fetch }).reconfirm();
    expect(second.log.at(-1)).toEqual(['accepted', SIGNAL]);
  });

  it('a register with a purpose and an account name still gathers the proof before creating', async () => {
    const { fetch, calls } = fakeFetch([
      json({ ceremony: 'reg', publicKey: CREATION, proof: { method: 'passkey', ceremony: 'conf', publicKey: REQUEST } }),
      json({ passkey: SUMMARY }, 201),
    ]);
    const authenticator = recording();
    await createPasskeyClient({ baseUrl: '/passkey', authenticator, fetch }).register({ name: 'Laptop', purpose: 'hub', user: { name: 'Ann' } });
    expect(calls[0]?.body).toEqual({ purpose: 'hub', user: { name: 'Ann' } });
    expect(authenticator.log.map((entry) => entry[0])).toEqual(['get', 'create']);
    expect(calls[1]?.body).toEqual({ ceremony: 'reg', credential: ATTESTATION, name: 'Laptop', proof: { ceremony: 'conf', credential: ASSERTION } });
  });

  it('second_factor_required reaches the caller unchanged', async () => {
    const { fetch } = fakeFetch([json({ error: { code: 'second_factor_required', message: 'Please sign in with your second factor first.' } }, 403)]);
    const error = await createPasskeyClient({ baseUrl: '/passkey', authenticator: recording(), fetch }).register().catch((e: unknown) => e);
    expect(error).toMatchObject({ code: 'server', status: 403, serverCode: 'second_factor_required' });
  });
});
