import { beforeEach, describe, expect, it, vi } from 'vitest';

const cancelCeremony = vi.fn();
const startAuthentication = vi.fn();
const startRegistration = vi.fn();

vi.mock('@simplewebauthn/browser', () => {
  class WebAuthnError extends Error {
    code = '';
  }
  return {
    browserSupportsWebAuthn: () => true,
    browserSupportsWebAuthnAutofill: async () => true,
    startAuthentication,
    startRegistration,
    WebAuthnAbortService: { cancelCeremony },
    WebAuthnError,
  };
});

const { browserAuthenticator } = await import('../src/browser.js');

const OPTIONS = { challenge: 'Y2hhbGxlbmdl', rpId: 'app.example' };

beforeEach(() => {
  cancelCeremony.mockReset();
  startAuthentication.mockReset();
});

describe('browserAuthenticator.get with a signal (L17)', () => {
  it('closes the open ceremony when the signal aborts, and reports it as cancelled', async () => {
    const controller = new AbortController();
    startAuthentication.mockImplementation(
      () =>
        new Promise((_resolve, reject) => {
          cancelCeremony.mockImplementation(() => reject(Object.assign(new Error('aborted'), { name: 'AbortError' })));
        }),
    );
    const pending = browserAuthenticator().get(OPTIONS, { autofill: true, signal: controller.signal });
    controller.abort();
    await expect(pending).rejects.toMatchObject({ code: 'cancelled' });
    expect(cancelCeremony).toHaveBeenCalledTimes(1);
    expect(startAuthentication).toHaveBeenCalledWith(expect.objectContaining({ useBrowserAutofill: true }));
  });

  it('does not start a ceremony for a signal that is already aborted', async () => {
    const controller = new AbortController();
    controller.abort();
    await expect(browserAuthenticator().get(OPTIONS, { autofill: true, signal: controller.signal })).rejects.toMatchObject({ code: 'cancelled' });
    expect(startAuthentication).not.toHaveBeenCalled();
  });

  it('stops listening to the signal once the ceremony ended, so a later abort cannot close another ceremony', async () => {
    const controller = new AbortController();
    startAuthentication.mockResolvedValue({ id: 'a' });
    await browserAuthenticator().get(OPTIONS, { autofill: true, signal: controller.signal });
    controller.abort();
    expect(cancelCeremony).not.toHaveBeenCalled();
  });
});

describe('browserAuthenticator automatic create (conditional create)', () => {
  it('passes useAutoRegister only for an automatic create', async () => {
    startRegistration.mockReset();
    startRegistration.mockResolvedValue({ id: 'x' });
    const options = { challenge: 'Y2hhbGxlbmdl' } as never;
    await browserAuthenticator().create(options);
    await browserAuthenticator().create(options, { automatic: true });
    expect(startRegistration.mock.calls.map((c) => c[0].useAutoRegister)).toEqual([false, true]);
  });

  it('reads the conditionalCreate client capability and is false without it', async () => {
    const pkc = globalThis as { PublicKeyCredential?: unknown };
    const vorige = pkc.PublicKeyCredential;
    try {
      pkc.PublicKeyCredential = undefined;
      await expect(browserAuthenticator().supportsAutomatic!()).resolves.toBe(false);
      pkc.PublicKeyCredential = { getClientCapabilities: async () => ({ conditionalCreate: true }) };
      await expect(browserAuthenticator().supportsAutomatic!()).resolves.toBe(true);
      pkc.PublicKeyCredential = { getClientCapabilities: async () => ({ conditionalGet: true }) };
      await expect(browserAuthenticator().supportsAutomatic!()).resolves.toBe(false);
      pkc.PublicKeyCredential = { getClientCapabilities: async () => { throw new Error('x'); } };
      await expect(browserAuthenticator().supportsAutomatic!()).resolves.toBe(false);
    } finally {
      pkc.PublicKeyCredential = vorige;
    }
  });
});
