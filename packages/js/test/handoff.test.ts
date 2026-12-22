import { describe, expect, it } from 'vitest';
import { PasskeyError } from '../src/errors.js';
import { handoffDeniedUrl, readHandoffRequest } from '../src/handoff.js';

const CHALLENGE = 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM';
const STATE = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
const QUERY = `challenge=${CHALLENGE}&port=51234&state=${STATE}`;
const EXPECTED = { challenge: CHALLENGE, port: 51234, state: STATE };

describe('readHandoffRequest', () => {
  it('reads the request from the query', () => {
    expect(readHandoffRequest(`https://app.example/desktop-sign-in?${QUERY}`)).toEqual(EXPECTED);
    expect(readHandoffRequest(new URL(`https://app.example/in?x=1&${QUERY}`))).toEqual(EXPECTED);
  });

  it('reads the request from behind a hash route', () => {
    expect(readHandoffRequest(`https://app.example/#/desktop-sign-in?${QUERY}`)).toEqual(EXPECTED);
  });

  const WEB = { webClients: true };

  it('refuses a web client unless the page asks for web clients', () => {
    const address = `https://app.example/in?challenge=${CHALLENGE}&client=hub-web&state=${STATE}`;
    expect(readHandoffRequest(address)).toBeNull();
    expect(readHandoffRequest(address, {})).toBeNull();
    expect(readHandoffRequest(address, { webClients: false })).toBeNull();
    expect(readHandoffRequest(`https://app.example/#/in?challenge=${CHALLENGE}&client=web&state=${STATE}`)).toBeNull();
    // The desktop request needs no option and is not changed by it.
    expect(readHandoffRequest(`https://app.example/in?${QUERY}`, WEB)).toEqual(EXPECTED);
  });

  it('reads a web client instead of a port when asked to', () => {
    const address = `https://app.example/in?challenge=${CHALLENGE}&client=hub-web&state=${STATE}`;
    expect(readHandoffRequest(address, WEB)).toEqual({ challenge: CHALLENGE, client: 'hub-web', state: STATE });
    expect(readHandoffRequest(`https://app.example/#/in?challenge=${CHALLENGE}&client=web&state=${STATE}`, WEB)).toEqual({
      challenge: CHALLENGE,
      client: 'web',
      state: STATE,
    });
  });

  it.each([
    `https://app.example/in?${QUERY}&client=web`,
    `https://app.example/in?challenge=${CHALLENGE}&client=web&client=web&state=${STATE}`,
    `https://app.example/in?challenge=${CHALLENGE}&client=&state=${STATE}`,
    `https://app.example/in?challenge=${CHALLENGE}&client=https%3A%2F%2Fevil.example&state=${STATE}`,
    `https://app.example/in?challenge=short&client=web&state=${STATE}`,
  ])('returns null for %s', (address) => {
    expect(readHandoffRequest(address, WEB)).toBeNull();
  });

  it.each([
    'not a url',
    'https://app.example/in',
    `https://app.example/in?challenge=${CHALLENGE}&port=51234`,
    `https://app.example/in?${QUERY}&state=${STATE}`,
    `https://app.example/in?challenge=short&port=51234&state=${STATE}`,
    `https://app.example/in?challenge=${CHALLENGE}&port=51234&state=${STATE}%3Cscript%3E`,
    `https://app.example/in?challenge=${CHALLENGE}&port=80&state=${STATE}`,
    `https://app.example/in?challenge=${CHALLENGE}&port=1023&state=${STATE}`,
    `https://app.example/in?challenge=${CHALLENGE}&port=65536&state=${STATE}`,
    `https://app.example/in?challenge=${CHALLENGE}&port=51234x&state=${STATE}`,
    `https://app.example/in?challenge=${CHALLENGE}&port=5.1e4&state=${STATE}`,
  ])('returns null for %s', (address) => {
    expect(readHandoffRequest(address)).toBeNull();
  });

  it('accepts the edges of the port range', () => {
    expect(readHandoffRequest(`https://a.example/?challenge=${CHALLENGE}&port=1024&state=${STATE}`)?.port).toBe(1024);
    expect(readHandoffRequest(`https://a.example/?challenge=${CHALLENGE}&port=65535&state=${STATE}`)?.port).toBe(65535);
  });
});

describe('handoffDeniedUrl', () => {
  it('has no address for a web client', () => {
    expect(() => handoffDeniedUrl({ challenge: CHALLENGE, client: 'web', state: STATE })).toThrowError(PasskeyError);
  });

  it('points at the loopback callback of the desktop app', () => {
    expect(handoffDeniedUrl(EXPECTED)).toBe(`http://127.0.0.1:51234/callback?error=denied&state=${STATE}`);
    expect(handoffDeniedUrl(EXPECTED, '/terug')).toBe(`http://127.0.0.1:51234/terug?error=denied&state=${STATE}`);
  });

  it('accepts only a plain path, so the address cannot name another host', () => {
    for (const path of ['@evil.example/x', '.evil.example/x', '0@evil.example/', '', 'callback', '/x?y=1', '/x#y', '/a b', '/%2e%2e', '/\\evil.example', '/x\n', '/é']) {
      expect(() => handoffDeniedUrl(EXPECTED, path), JSON.stringify(path)).toThrowError(PasskeyError);
    }
    expect(new URL(handoffDeniedUrl(EXPECTED, '/desktop/sign_in-done')).host).toBe('127.0.0.1:51234');
    expect(new URL(handoffDeniedUrl(EXPECTED, '//evil/x')).host).toBe('127.0.0.1:51234');
  });

  it('refuses a request whose port or state is not what the desktop app sends', () => {
    for (const port of [80, 1023, 65536, 51234.5, Number.NaN, '51234@evil.example' as unknown as number]) {
      expect(() => handoffDeniedUrl({ ...EXPECTED, port }), String(port)).toThrowError(PasskeyError);
    }
    for (const state of ['', 'short', `${STATE}&error=none`, `${STATE.slice(0, 42)}#`]) {
      expect(() => handoffDeniedUrl({ ...EXPECTED, state }), state).toThrowError(PasskeyError);
    }
  });
});
