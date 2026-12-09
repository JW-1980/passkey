// End-to-end for the Rust client in the browser: a real Chromium with a virtual authenticator, the
// WASM module built from examples/wasm (packages/client with feature `web`) and the PHP server of
// packages/php (through the plain-PHP example, page /wasm).
//
//   node --test e2e/wasm.e2e.mjs
//
// Needs: php with the PHP dependencies installed, the built module (examples/wasm/build.sh) and
// Playwright with Chromium.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { existsSync, mkdtempSync, rmSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { after, before, test } from 'node:test';
import { fileURLToPath } from 'node:url';

const { chromium } = createRequire(import.meta.url)('playwright');
const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const PORT = 8767;
const ORIGIN = `http://localhost:${PORT}`;
const MODULE = join(root, 'examples/wasm/pkg/passkey_wasm_example_bg.wasm');

let server;
let browser;
let workDir;

before(async () => {
  assert.ok(existsSync(MODULE), 'the WASM module is not built: run examples/wasm/build.sh');
  workDir = mkdtempSync(join(tmpdir(), 'passkey-wasm-e2e-'));
  server = spawn('php', ['-S', `localhost:${PORT}`, join(root, 'examples/plain-php/public/index.php')], {
    env: { ...process.env, PASSKEY_EXAMPLE_ORIGIN: ORIGIN, PASSKEY_EXAMPLE_DB: join(workDir, 'example.sqlite') },
    stdio: ['ignore', 'ignore', 'pipe'],
  });
  server.stderr.on('data', (chunk) => {
    if (process.env.E2E_SERVER_LOG) process.stderr.write(chunk);
  });
  for (let attempt = 0; ; attempt++) {
    try {
      const response = await fetch(`${ORIGIN}/api/me`);
      if (response.ok) break;
    } catch {
      // not up yet
    }
    assert.ok(attempt < 50, 'the PHP example server did not start');
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  browser = await chromium.launch();
});

after(async () => {
  await browser?.close();
  server?.kill();
  if (workDir) rmSync(workDir, { recursive: true, force: true });
});

/**
 * A fresh browser profile with its own virtual platform authenticator, on the WASM page. Records
 * every request, and fails the test on a page error (a Rust panic surfaces as one).
 */
async function visitor({ userVerified = true } = {}) {
  const context = await browser.newContext();
  const page = await context.newPage();
  const requests = [];
  const pageErrors = [];
  page.on('request', (request) => requests.push(request));
  page.on('pageerror', (error) => pageErrors.push(String(error)));
  page.on('console', (message) => {
    if (message.type() === 'error' && /panicked|unreachable/.test(message.text())) pageErrors.push(message.text());
  });
  const cdp = await context.newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: {
      protocol: 'ctap2',
      transport: 'internal',
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: userVerified,
      automaticPresenceSimulation: true,
    },
  });
  const wasm = page.waitForResponse((response) => response.url().endsWith('/wasm/pkg/passkey_wasm_example_bg.wasm'));
  await page.goto(`${ORIGIN}/wasm`);
  const module = await wasm;
  assert.equal(module.status(), 200);
  assert.equal(module.headers()['content-type'], 'application/wasm');
  await page.waitForSelector('html[data-ready="true"]');
  const done = async () => {
    assert.deepEqual(pageErrors, [], 'the page reported errors');
    await context.close();
  };
  return { context, page, cdp, authenticatorId, requests, done };
}

async function createAccount(page, name) {
  await page.fill('#demo-name', name);
  await page.click('#demo button');
  await page.waitForSelector('#member:not([hidden])');
}

/** Clicks and waits for the page to report the outcome: `{ text, code, serverCode, httpStatus }`. */
async function act(page, selector) {
  await page.click(selector);
  await page.waitForFunction(() => document.getElementById('status').textContent !== '');
  return page.evaluate(() => {
    const status = document.getElementById('status');
    return {
      text: status.textContent,
      code: status.dataset.code,
      serverCode: status.dataset.serverCode,
      httpStatus: status.dataset.httpStatus,
    };
  });
}

const succeeded = (text) => ({ text, code: '', serverCode: '', httpStatus: '' });

const me = (page) => page.evaluate(() => fetch('/api/me').then((r) => r.json()));
const stored = (page) => page.evaluate(() => fetch('/passkey/passkeys').then((r) => r.json()));

test('the Rust client registers a passkey, signs in with it, lists it and removes it', async () => {
  const { page, cdp, authenticatorId, requests, done } = await visitor();
  assert.equal(await page.textContent('#support'), 'yes');
  await createAccount(page, 'Ada');

  // Register.
  assert.deepEqual(await act(page, '#add'), succeeded('Passkey added.'));
  await page.waitForSelector('#list li');
  assert.equal(await page.locator('#list li').count(), 1);
  assert.match(await page.textContent('#list li'), /^Passkey 20\d\d-\d\d-\d\d — never used/);
  const { credentials } = await cdp.send('WebAuthn.getCredentials', { authenticatorId });
  assert.equal(credentials.length, 1);
  assert.equal(credentials[0].isResidentCredential, true, 'the passkey must be discoverable');
  assert.equal(credentials[0].rpId, 'localhost');
  // The credential ID the Rust code encoded is the one the authenticator holds and the server stored.
  const base64url = (text) => text.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  const listedId = await page.getAttribute('#list li', 'data-id');
  assert.equal(listedId, base64url(credentials[0].credentialId));
  const afterRegistration = (await stored(page)).passkeys;
  assert.equal(afterRegistration.length, 1);
  assert.equal(afterRegistration[0].id, listedId);
  assert.deepEqual(afterRegistration[0].transports, ['internal'], 'the transports reached the server');

  // Rename (the page has no button for it; the module is called directly).
  const renamed = await page.evaluate(async (id) => {
    const { Passkeys } = await import('/wasm/pkg/passkey_wasm_example.js');
    return new Passkeys('/passkey', document.querySelector('meta[name="csrf-token"]').content).rename(id, 'Work laptop');
  }, listedId);
  assert.deepEqual(renamed, { ...afterRegistration[0], name: 'Work laptop' });
  assert.equal((await stored(page)).passkeys[0].name, 'Work laptop');

  // Sign out, sign in with the passkey.
  await page.click('#sign-out');
  await page.waitForSelector('#guest:not([hidden])');
  assert.equal((await me(page)).account, null);
  assert.deepEqual(await act(page, '#sign-in'), succeeded('Signed in.'));
  await page.waitForSelector('#member:not([hidden])');
  assert.equal(await page.textContent('#who'), 'Ada');
  assert.equal((await me(page)).account.name, 'Ada');

  // List: the sign-in is recorded.
  await page.waitForSelector('#list li');
  assert.match(await page.textContent('#list li'), /^Work laptop — last used 20\d\d-/);
  const used = (await cdp.send('WebAuthn.getCredentials', { authenticatorId })).credentials[0];
  assert.equal(used.signCount, credentials[0].signCount + 1, 'the authenticator signed exactly once more');

  // Remove.
  assert.deepEqual(await act(page, '#list li button'), succeeded('Passkey removed.'));
  await page.waitForFunction(() => document.querySelectorAll('#list li').length === 0);
  assert.deepEqual((await stored(page)).passkeys, []);

  // The removed passkey no longer signs in: the server's refusal arrives with its code.
  await page.click('#sign-out');
  await page.waitForSelector('#guest:not([hidden])');
  assert.deepEqual(await act(page, '#sign-in'), {
    text: 'This passkey is not valid.',
    code: 'server',
    serverCode: 'invalid_passkey',
    httpStatus: '401',
  });
  assert.equal((await me(page)).account, null);

  // All of it went through the WASM module: the JavaScript client bundle was never loaded, every
  // passkey call was made with the example's CSRF header, and the contract's routes were used.
  const paths = requests.map((request) => new URL(request.url()).pathname);
  assert.ok(!paths.includes('/app.js'), 'the JavaScript client must not be involved');
  const calls = requests.filter((request) => new URL(request.url()).pathname.startsWith('/passkey/') && request.resourceType() === 'fetch');
  const csrf = await page.getAttribute('meta[name="csrf-token"]', 'content');
  const byRust = calls.filter((request) => request.headers()['accept'] === 'application/json');
  for (const call of byRust) {
    assert.equal(call.headers()['x-csrf-token'], csrf, `${call.method()} ${call.url()}`);
  }
  const made = new Set(byRust.map((request) => `${request.method()} ${new URL(request.url()).pathname.replace(/\/passkeys\/.+$/, '/passkeys/{id}')}`));
  for (const expected of [
    'POST /passkey/register/options',
    'POST /passkey/register/verify',
    'POST /passkey/login/options',
    'POST /passkey/login/verify',
    'GET /passkey/passkeys',
    'PATCH /passkey/passkeys/{id}',
    'DELETE /passkey/passkeys/{id}',
  ]) {
    assert.ok(made.has(expected), `${expected} was not called; made: ${[...made].join(', ')}`);
  }
  await done();
});

// With `userVerification: required` (the server's options) Chromium's authenticator refuses to answer
// without user verification, so the server is never asked; the browser reports that like a closed
// prompt. The server's own refusal of a response without the UV flag is tested in packages/php.
test('a sign-in without user verification is not completed', async () => {
  const { page, cdp, authenticatorId, requests, done } = await visitor();
  await createAccount(page, 'Linus');
  assert.deepEqual(await act(page, '#add'), succeeded('Passkey added.'));
  await page.click('#sign-out');
  await page.waitForSelector('#guest:not([hidden])');

  await cdp.send('WebAuthn.setUserVerified', { authenticatorId, isUserVerified: false });
  const outcome = await act(page, '#sign-in');

  assert.deepEqual(outcome, { text: 'The passkey prompt was closed.', code: 'cancelled', serverCode: '', httpStatus: '' });
  assert.equal(await page.isHidden('#member'), true);
  assert.equal((await me(page)).account, null);
  assert.ok(!requests.some((request) => request.url().endsWith('/passkey/login/verify')), 'nothing was sent for verification');
  await done();
});

test('a registration without user verification stores nothing', async () => {
  const { page, done } = await visitor({ userVerified: false });
  await createAccount(page, 'Barbara');

  const outcome = await act(page, '#add');

  assert.equal(outcome.code, 'cancelled');
  assert.deepEqual((await stored(page)).passkeys, []);
  await done();
});

test('a visitor without a passkey for this site gets `cancelled`, not a sign-in', async () => {
  const { page, done } = await visitor();

  const outcome = await act(page, '#sign-in');

  assert.deepEqual(outcome, { text: 'The passkey prompt was closed.', code: 'cancelled', serverCode: '', httpStatus: '' });
  assert.equal(await page.isHidden('#member'), true);
  assert.equal((await me(page)).account, null);
  await done();
});

test('the same authenticator cannot hold a second passkey for the account', async () => {
  const { page, done } = await visitor();
  await createAccount(page, 'Grace');
  assert.deepEqual(await act(page, '#add'), succeeded('Passkey added.'));
  await page.waitForSelector('#list li');

  const outcome = await act(page, '#add');

  assert.deepEqual(outcome, {
    text: 'This device already has a passkey for this account.',
    code: 'already_registered',
    serverCode: '',
    httpStatus: '',
  });
  assert.equal((await stored(page)).passkeys.length, 1);
  await done();
});

test('errors cross from Rust as { code, message, status, serverCode }, and a bad base URL is refused', async () => {
  const { page, done } = await visitor();

  const result = await page.evaluate(async () => {
    const { Passkeys } = await import('/wasm/pkg/passkey_wasm_example.js');
    const caught = async (action) => {
      try {
        await action();
        return 'no error';
      } catch (error) {
        return error;
      }
    };
    return {
      // A wrong CSRF token: the example server answers 419 with its own code.
      csrf: await caught(() => new Passkeys('/passkey', 'not-the-token').signIn()),
      // Signed out: the server refuses the list.
      guest: await caught(() => new Passkeys('/passkey', document.querySelector('meta[name="csrf-token"]').content).list()),
      // No such route under this base: 404 from the example.
      elsewhere: await caught(() => new Passkeys('/nowhere', document.querySelector('meta[name="csrf-token"]').content).signIn()),
      // Plain http to another host is a configuration error, before any request.
      plainHttp: await caught(() => new Passkeys('http://evil.example/passkey', '')),
      protocolRelative: await caught(() => new Passkeys('//evil.example/passkey', '')),
    };
  });

  assert.deepEqual(result.csrf, { code: 'server', message: 'The page has expired. Reload it.', status: 419, serverCode: 'csrf' });
  assert.deepEqual(result.guest, { code: 'server', message: 'Sign in first.', status: 401, serverCode: 'unauthenticated' });
  assert.deepEqual(result.elsewhere, { code: 'server', message: 'No such page.', status: 404, serverCode: 'not_found' });
  assert.equal(result.plainHttp.code, 'unknown');
  assert.match(result.plainHttp.message, /^passkey configuration: /);
  assert.equal(result.protocolRelative.code, 'unknown');
  await done();
});

test('the Laravel CSRF token goes to the page\'s own origin only, also when the markup shadows document.cookie', async () => {
  const { page, requests, done } = await visitor();

  const result = await page.evaluate(async () => {
    const { Passkeys } = await import('/wasm/pkg/passkey_wasm_example.js');
    document.cookie = 'XSRF-TOKEN=abc%3D%3D; path=/';
    // An element named `cookie` takes the place of `document.cookie`.
    const form = document.createElement('form');
    form.name = 'cookie';
    document.body.append(form);
    const quiet = (promise) => promise.catch(() => undefined);
    await quiet(Passkeys.forLaravel('/passkey').signIn());
    // The page's content security policy lets no request leave for another origin, so what the
    // client hands to `fetch` for one is recorded instead.
    const realFetch = window.fetch;
    const elsewhere = [];
    window.fetch = async (url, init) => {
      elsewhere.push({ url, headers: Object.keys(init.headers).map((name) => name.toLowerCase()) });
      return new Response('{"error":{"code":"unauthenticated","message":"No."}}', { status: 401 });
    };
    try {
      await quiet(Passkeys.forLaravel('https://other.example/passkey').signIn());
      await quiet(Passkeys.forLaravel(`${location.origin}/passkey`).signIn());
    } finally {
      window.fetch = realFetch;
    }
    return { shadowed: typeof document.cookie !== 'string', elsewhere };
  });
  assert.equal(result.shadowed, true, 'the test page really shadows document.cookie');

  // Same origin, over the real network: the decoded cookie value is the header.
  const own = requests.filter((r) => r.url() === `${ORIGIN}/passkey/login/options`);
  assert.equal(own.length, 1);
  assert.equal(own[0].headers()['x-xsrf-token'], 'abc==');
  // Another origin: no token. The same client code with the page's origin written out: token.
  assert.deepEqual(
    result.elsewhere.map(({ url, headers }) => [url, headers.includes('x-xsrf-token')]),
    [
      ['https://other.example/passkey/login/options', false],
      [`${ORIGIN}/passkey/login/options`, true],
    ],
  );
  await done();
});

test('an answer of more than 1 MiB is refused and its download stopped', async () => {
  const { page, done } = await visitor();

  const result = await page.evaluate(async () => {
    const { Passkeys } = await import('/wasm/pkg/passkey_wasm_example.js');
    const csrf = document.querySelector('meta[name="csrf-token"]').content;
    const realFetch = window.fetch;
    const caught = (promise) => promise.then(() => 'no error', (error) => error);
    const MIB = 1024 * 1024;
    const refusal = (length) => {
      const text = '{"error":{"code":"filled","message":""}}';
      return text.replace('""', `"${'x'.repeat(length - text.length)}"`);
    };
    try {
      // 1. A server that never stops sending, without Content-Length.
      const endless = { chunks: 0, cancelled: false };
      window.fetch = async () =>
        new Response(
          new ReadableStream({
            pull(controller) {
              endless.chunks += 1;
              controller.enqueue(new Uint8Array(64 * 1024).fill(0x20));
            },
            cancel() {
              endless.cancelled = true;
            },
          }),
          { status: 200 },
        );
      const endlessError = await caught(new Passkeys('/passkey', csrf).signIn());

      // 2. A server that announces too much: refused before the body is read.
      const announced = { pulled: 0 };
      window.fetch = async () =>
        new Response(
          new ReadableStream({
            pull(controller) {
              announced.pulled += 1;
              controller.enqueue(new Uint8Array(16));
              controller.close();
            },
          }),
          { status: 200, headers: { 'Content-Length': String(MIB + 1) } },
        );
      const announcedError = await caught(new Passkeys('/passkey', csrf).signIn());

      // 3. Exactly the limit is read; one byte more is not.
      window.fetch = async () => new Response(refusal(MIB), { status: 400 });
      const atLimit = await caught(new Passkeys('/passkey', csrf).signIn());
      window.fetch = async () => new Response(refusal(MIB + 1), { status: 400 });
      const overLimit = await caught(new Passkeys('/passkey', csrf).signIn());
      return { endless, endlessError, announced, announcedError, atLimit, overLimit };
    } finally {
      window.fetch = realFetch;
    }
  });

  assert.equal(result.endlessError.code, 'network');
  assert.equal(result.endless.cancelled, true, 'the download is cancelled');
  assert.ok(result.endless.chunks <= 20, `read ${result.endless.chunks} chunks of 64 KiB`);
  assert.equal(result.announcedError.code, 'network');
  assert.equal(result.atLimit.code, 'server');
  assert.equal(result.atLimit.serverCode, 'filled');
  assert.equal(result.overLimit.code, 'network');
  await done();
});

test('an unreachable server is `network`', async () => {
  const { context, page, done } = await visitor();
  await context.route('**/passkey/login/options', (route) => route.abort('connectionrefused'));

  const outcome = await act(page, '#sign-in');

  assert.deepEqual(outcome, { text: 'The server could not be reached.', code: 'network', serverCode: '', httpStatus: '' });
  await done();
});
