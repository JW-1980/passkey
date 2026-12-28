// End-to-end for the drop-in browser script of the Laravel package: a real Chromium with a virtual
// authenticator against a real Laravel application (the Testbench skeleton with the package's
// service provider and the example of packages/php/workbench), served by PHP's built-in server.
// The pages hold no passkey code of their own: one script tag for {prefix}/client.js (or the
// published copy) and a small page script that calls window.Passkey, under a Content-Security-Policy
// without 'unsafe-inline'.
//
//   node --test e2e/dropin.e2e.mjs
//
// Needs: php with the PHP dependencies installed (composer install at the repository root) and
// Playwright with Chromium. It serves the committed packages/php/resources/dist/passkey.js; whether
// that file equals a fresh build is checked by `npm run check:dropin` in packages/js.
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmdirSync, rmSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { after, before, test } from 'node:test';
import { fileURLToPath } from 'node:url';

const { chromium } = createRequire(import.meta.url)('playwright');
const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const php = join(root, 'packages/php');
const skeleton = join(php, 'vendor/orchestra/testbench-core/laravel');
const published = join(skeleton, 'public/vendor/passkey/passkey.js');
const SCRIPT = readFileSync(join(php, 'resources/dist/passkey.js'), 'utf8');
const PORT = 8769;
const ORIGIN = `http://localhost:${PORT}`;

let server;
let browser;
let workDir;
let publishedByThisRun = false;

before(async () => {
  assert.ok(existsSync(join(skeleton, 'server.php')), 'the PHP dependencies are not installed: run composer install at the repository root');
  workDir = mkdtempSync(join(tmpdir(), 'passkey-dropin-e2e-'));
  mkdirSync(join(workDir, 'views'));
  writeFileSync(join(workDir, 'example.sqlite'), '');
  const env = {
    ...process.env,
    // The Testbench skeleton reads the application (testbench.yaml, workbench/) from here.
    TESTBENCH_WORKING_PATH: php,
    APP_ENV: 'local',
    APP_DEBUG: 'false',
    APP_KEY: `base64:${randomBytes(32).toString('base64')}`,
    APP_URL: ORIGIN,
    DB_CONNECTION: 'sqlite',
    DB_DATABASE: join(workDir, 'example.sqlite'),
    SESSION_DRIVER: 'cookie',
    CACHE_STORE: 'array',
    LOG_CHANNEL: 'stderr',
    VIEW_COMPILED_PATH: join(workDir, 'views'),
  };
  const artisan = (...args) => {
    const run = spawnSync('php', [join(php, 'vendor/bin/testbench'), ...args, '--no-interaction'], { cwd: php, env, encoding: 'utf8' });
    assert.equal(run.status, 0, `testbench ${args.join(' ')} failed:\n${run.stdout}\n${run.stderr}`);
  };
  artisan('migrate', '--force');
  // LR-6: the same script as a static file, as an application with a CDN would serve it.
  assert.ok(!existsSync(published), `${published} is left over from another run; remove it`);
  artisan('vendor:publish', '--tag=passkey-assets');
  publishedByThisRun = true;
  assert.equal(readFileSync(published, 'utf8'), SCRIPT);

  // What `artisan serve` runs: PHP's built-in server with Laravel's router script. The built-in
  // server only hands the environment above to Laravel's env() when $_ENV is filled.
  server = spawn('php', ['-d', 'variables_order=EGPCS', '-S', `localhost:${PORT}`, join(skeleton, 'server.php')], {
    cwd: join(skeleton, 'public'),
    env,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  for (const stream of [server.stdout, server.stderr]) {
    stream.on('data', (chunk) => {
      if (process.env.E2E_SERVER_LOG) process.stderr.write(chunk);
    });
  }
  for (let attempt = 0; ; attempt++) {
    try {
      const response = await fetch(`${ORIGIN}/passkey/client.js`);
      if (response.ok) break;
    } catch {
      // not up yet
    }
    assert.ok(attempt < 100, 'the Laravel example did not start (set E2E_SERVER_LOG=1 to see why)');
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  browser = await chromium.launch();
});

after(async () => {
  await browser?.close();
  server?.kill();
  if (publishedByThisRun) {
    rmSync(join(skeleton, 'public/vendor/passkey'), { recursive: true, force: true });
    try {
      rmdirSync(join(skeleton, 'public/vendor')); // only when the publish created it (it is empty)
    } catch {
      // other published assets live there
    }
  }
  if (workDir) rmSync(workDir, { recursive: true, force: true });
});

/**
 * A fresh browser profile with its own virtual platform authenticator on one of the example's
 * pages. Records every request and everything that went wrong in the page: an uncaught error, a
 * console error (Chromium reports a Content-Security-Policy violation as one) or a CSP event.
 */
async function visitor(path = '/', { userVerified = true } = {}) {
  const context = await browser.newContext();
  const page = await context.newPage();
  const problems = [];
  const requests = [];
  page.on('pageerror', (error) => problems.push(`page error: ${error.message}`));
  page.on('console', (message) => {
    if (message.type() === 'error') problems.push(`console: ${message.text()}`);
  });
  page.on('request', (request) => requests.push({ method: request.method(), url: request.url(), type: request.resourceType(), headers: request.headers() }));
  await page.addInitScript(() => {
    document.addEventListener('securitypolicyviolation', (event) => {
      console.error(`CSP violation: ${event.violatedDirective} ${event.blockedURI}`);
    });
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
  const response = await page.goto(ORIGIN + path);
  return { context, page, cdp, authenticatorId, problems, requests, response };
}

async function createAccount(page, name) {
  await page.fill('#demo-name', name);
  await Promise.all([page.waitForURL(`${ORIGIN}/`), page.click('#demo button')]);
  await page.waitForSelector('#member');
}

async function addPasskey(page) {
  await page.click('#add');
  await page.waitForFunction(() => document.getElementById('status').textContent !== '');
  return page.textContent('#status');
}

async function signOut(page) {
  await Promise.all([page.waitForURL(`${ORIGIN}/`), page.click('#sign-out')]);
  await page.waitForSelector('#guest');
}

test('the script route answers as documented over HTTP, without a session', async () => {
  const response = await fetch(`${ORIGIN}/passkey/client.js`);
  assert.equal(response.status, 200);
  assert.equal(await response.text(), SCRIPT);
  assert.equal(response.headers.get('content-type'), 'text/javascript; charset=utf-8');
  assert.equal(response.headers.get('x-content-type-options'), 'nosniff');
  assert.deepEqual(response.headers.get('cache-control').split(',').map((part) => part.trim()).sort(), ['max-age=3600', 'public']);
  assert.equal(response.headers.get('set-cookie'), null, 'a public, cacheable file must not set a cookie');
  const etag = response.headers.get('etag');
  assert.match(etag, /^"[0-9a-f]{64}"$/);

  const again = await fetch(`${ORIGIN}/passkey/client.js`, { headers: { 'If-None-Match': etag } });
  assert.equal(again.status, 304);
  assert.equal(await again.text(), '');
  assert.equal(again.headers.get('etag'), etag);
  assert.equal(again.headers.get('set-cookie'), null);

  const stale = await fetch(`${ORIGIN}/passkey/client.js`, { headers: { 'If-None-Match': '"an-older-version"' } });
  assert.equal(stale.status, 200);
  assert.equal(await stale.text(), SCRIPT);
});

test('the passkey routes sit behind the CSRF check, and accept the header the script sends', async () => {
  // Without a browser: no Sec-Fetch-Site header, so only the token can let the request through.
  const page = await fetch(`${ORIGIN}/`);
  const cookies = page.headers.getSetCookie().map((cookie) => cookie.split(';')[0]);
  const xsrf = cookies.find((cookie) => cookie.startsWith('XSRF-TOKEN='));
  assert.ok(xsrf, 'the web group sets the XSRF-TOKEN cookie');
  const call = (headers) => fetch(`${ORIGIN}/passkey/login/options`, { method: 'POST', headers: { Accept: 'application/json', Cookie: cookies.join('; '), ...headers } });

  assert.equal((await call({})).status, 419);
  // What laravelCsrfHeaders() makes of the cookie: its value, URL-decoded.
  const accepted = await call({ 'X-XSRF-TOKEN': decodeURIComponent(xsrf.slice('XSRF-TOKEN='.length)) });
  assert.equal(accepted.status, 200);
  assert.equal(typeof (await accepted.json()).publicKey.challenge, 'string');
});

test('a Blade page with only the script tag adds a passkey and signs in with it', async () => {
  const { context, page, cdp, authenticatorId, problems, requests, response } = await visitor('/');

  // The page is what the test says it is: a policy without unsafe-inline, and no inline script.
  const policy = response.headers()['content-security-policy'];
  assert.match(policy, /script-src 'self'(;|$)/);
  assert.doesNotMatch(policy, /unsafe-inline|unsafe-eval/);
  const scripts = await page.evaluate(() => [...document.scripts].map((script) => ({ src: script.getAttribute('src'), text: script.textContent })));
  assert.deepEqual(scripts, [
    { src: `${ORIGIN}/passkey/client.js`, text: '' },
    { src: `${ORIGIN}/example.js`, text: '' },
  ]);
  assert.equal(await page.locator('[onclick], [onsubmit], [onload]').count(), 0);
  assert.equal(await page.evaluate(() => window.Passkey.baseUrl), `${ORIGIN}/passkey`);
  assert.equal(await page.evaluate(() => window.Passkey.isSupported()), true);

  await createAccount(page, 'Ada');
  assert.equal(await addPasskey(page), 'Passkey added.');
  await page.waitForSelector('#list li');
  assert.equal(await page.locator('#list li').count(), 1);
  assert.match(await page.textContent('#list li'), /This device \(never used\)/);
  const { credentials } = await cdp.send('WebAuthn.getCredentials', { authenticatorId });
  assert.equal(credentials.length, 1);
  assert.equal(credentials[0].isResidentCredential, true, 'the passkey must be discoverable');
  assert.equal(credentials[0].rpId, 'localhost');

  await signOut(page);
  assert.equal(await page.locator('#member').count(), 0);

  await Promise.all([page.waitForSelector('#member'), page.click('#sign-in')]);
  assert.equal(await page.textContent('#who'), 'Ada');
  await page.waitForSelector('#list li');
  assert.match(await page.textContent('#list li'), /last used 20\d\d-/);

  // The requests went to the Laravel routes with the CSRF token of the cookie session.
  const verify = requests.find((request) => request.url === `${ORIGIN}/passkey/login/verify`);
  assert.equal(verify?.method, 'POST');
  assert.ok(verify.headers['x-xsrf-token'], 'the Laravel CSRF header is sent');
  assert.deepEqual(problems, []);
  await context.close();
});

test('the same authenticator cannot hold a second passkey, and the page gets the shared error code', async () => {
  const { context, page, problems } = await visitor('/');
  await createAccount(page, 'Grace');
  assert.equal(await addPasskey(page), 'Passkey added.');
  // Adding beside a passkey needs a passkey confirmation first (PK-04).
  await page.evaluate(() => window.Passkey.signIn());

  const refusal = await page.evaluate(() =>
    window.Passkey.register().then(
      () => null,
      (error) => ({ isPasskeyError: window.Passkey.isPasskeyError(error), instance: error instanceof window.Passkey.PasskeyError, name: error.name, code: error.code }),
    ),
  );
  assert.deepEqual(refusal, { isPasskeyError: true, instance: true, name: 'PasskeyError', code: 'already_registered' });
  assert.equal((await page.evaluate(() => window.Passkey.list())).length, 1);
  assert.deepEqual(problems, []);
  await context.close();
});

test('a passkey removed through the page is also dropped by the authenticator (Signal API)', async () => {
  const { context, page, cdp, authenticatorId, problems } = await visitor('/');
  await createAccount(page, 'Linus');
  assert.equal(await addPasskey(page), 'Passkey added.');
  // The sign-up alone does not remove a passkey (PK-04).
  const unconfirmed = await page.evaluate(async () => {
    const [passkey] = await window.Passkey.list();
    return window.Passkey.remove(passkey.id).then(
      () => 'removed',
      (error) => error.serverCode,
    );
  });
  assert.equal(unconfirmed, 'reauthentication_required');
  // The refused request is logged by Chromium as a failed resource; anything else stays a problem.
  problems.splice(0, problems.length, ...problems.filter((problem) => !problem.includes('status of 403')));
  await page.evaluate(() => window.Passkey.signIn());
  const removed = await page.evaluate(async () => {
    const [passkey] = await window.Passkey.list();
    const renamed = await window.Passkey.rename(passkey.id, 'Old laptop');
    await window.Passkey.remove(passkey.id);
    return { renamed: renamed.name, left: (await window.Passkey.list()).length };
  });
  assert.deepEqual(removed, { renamed: 'Old laptop', left: 0 });
  // remove() sends the server's remaining list to the passkey provider, which forgets the passkey.
  const { credentials } = await cdp.send('WebAuthn.getCredentials', { authenticatorId });
  assert.equal(credentials.length, 0, 'the authenticator still offers a passkey the server removed');
  assert.deepEqual(problems, []);
  await context.close();
});

test('a passkey removed at the server no longer signs in, and the page gets the server code', async () => {
  const { context, page, cdp, authenticatorId, problems } = await visitor('/');
  await createAccount(page, 'Linus');
  assert.equal(await addPasskey(page), 'Passkey added.');
  // Removed behind the page's back (another device, support): no signal reaches this authenticator.
  await page.evaluate(() => window.Passkey.signIn());
  const id = await page.evaluate(async () => {
    const [passkey] = await window.Passkey.list();
    const token = decodeURIComponent(/(?:^|; )XSRF-TOKEN=([^;]+)/.exec(document.cookie)[1]);
    const response = await fetch(`/passkey/passkeys/${encodeURIComponent(passkey.id)}`, {
      method: 'DELETE',
      headers: { 'X-XSRF-TOKEN': token, Accept: 'application/json' },
      credentials: 'same-origin',
    });
    return response.status === 204 ? passkey.id : null;
  });
  assert.equal((await cdp.send('WebAuthn.getCredentials', { authenticatorId })).credentials.length, 1);
  await signOut(page);

  await page.click('#sign-in');
  await page.waitForFunction(() => document.getElementById('status').textContent !== '');
  assert.equal(await page.textContent('#status'), 'This passkey was not accepted.');
  await page.reload();
  assert.equal(await page.locator('#member').count(), 0, 'the visitor is still a guest');
  // The server said it does not know the passkey; the script told the provider to hide it.
  assert.equal((await cdp.send('WebAuthn.getCredentials', { authenticatorId })).credentials.length, 0);
  assert.equal(typeof id, 'string');
  // The 401 answers are expected; Chromium logs each failed request as a console error.
  assert.deepEqual(problems.filter((problem) => !/status of 401/.test(problem)), []);
  await context.close();
});

test('a refused sign-in names the passkey and says the server does not know it', async () => {
  const { context, page, problems } = await visitor('/');
  await createAccount(page, 'Ada');
  assert.equal(await addPasskey(page), 'Passkey added.');
  await page.evaluate(() => window.Passkey.signIn());
  const id = await page.evaluate(async () => {
    const [passkey] = await window.Passkey.list();
    const token = decodeURIComponent(/(?:^|; )XSRF-TOKEN=([^;]+)/.exec(document.cookie)[1]);
    const response = await fetch(`/passkey/passkeys/${encodeURIComponent(passkey.id)}`, {
      method: 'DELETE',
      headers: { 'X-XSRF-TOKEN': token, Accept: 'application/json' },
      credentials: 'same-origin',
    });
    return response.status === 204 ? passkey.id : null;
  });
  assert.equal(typeof id, 'string');
  await signOut(page);
  // A browser without the Signal API keeps the passkey; the page still learns which one was refused.
  const refusal = await page.evaluate(async () => {
    delete PublicKeyCredential.signalUnknownCredential;
    delete PublicKeyCredential.signalAllAcceptedCredentials;
    delete PublicKeyCredential.signalCurrentUserDetails;
    const error = await window.Passkey.signIn().then(() => null, (e) => e);
    return error && { code: error.code, status: error.status, serverCode: error.serverCode, credentialId: error.credentialId, unknownCredential: error.unknownCredential };
  });
  assert.deepEqual(refusal, { code: 'server', status: 401, serverCode: 'invalid_passkey', credentialId: id, unknownCredential: true });
  assert.deepEqual(problems.filter((problem) => !/status of 401/.test(problem)), []);
  await context.close();
});

test('without user verification the prompt does not complete: cancelled, and still a guest', async () => {
  const { context, page, cdp, authenticatorId, problems } = await visitor('/');
  await createAccount(page, 'Margaret');
  assert.equal(await addPasskey(page), 'Passkey added.');
  await signOut(page);

  // The server asks for user verification; the authenticator cannot give it and the browser
  // reports that like a closed prompt. Nothing reaches login/verify.
  await cdp.send('WebAuthn.setUserVerified', { authenticatorId, isUserVerified: false });
  await page.click('#sign-in');
  await page.waitForFunction(() => document.getElementById('status').textContent !== '');
  assert.equal(await page.textContent('#status'), 'The passkey prompt was closed.');
  await page.reload();
  assert.equal(await page.locator('#member').count(), 0, 'the visitor is still a guest');
  assert.deepEqual(problems, []);
  await context.close();
});

test('the published copy works with data-base-url', async () => {
  const { context, page, problems } = await visitor('/published');

  const scripts = await page.evaluate(() => [...document.scripts].map((script) => script.getAttribute('src')));
  assert.equal(scripts[0], `${ORIGIN}/vendor/passkey/passkey.js`);
  assert.equal(await page.evaluate(() => window.Passkey.baseUrl), `${ORIGIN}/passkey`);

  await createAccount(page, 'Barbara');
  await page.goto(`${ORIGIN}/published`);
  assert.equal(await addPasskey(page), 'Passkey added.');
  await signOut(page);
  await page.goto(`${ORIGIN}/published`);
  await Promise.all([page.waitForSelector('#member'), page.click('#sign-in')]);
  assert.equal(await page.textContent('#who'), 'Barbara');
  assert.deepEqual(problems, []);

  await context.close();
});

test('the published copy without data-base-url does not guess where the routes are', async () => {
  const { context, page, requests } = await visitor('/unconfigured');

  const unknown = await page.evaluate(async () => {
    const baseUrl = window.Passkey.baseUrl;
    const error = await window.Passkey.list().then(
      () => null,
      (refusal) => ({ code: refusal.code, mentionsTheFix: /data-base-url/.test(refusal.message) }),
    );
    return { baseUrl, error };
  });
  assert.deepEqual(unknown, { baseUrl: null, error: { code: 'unknown', mentionsTheFix: true } });
  assert.deepEqual(requests.filter((request) => request.url.includes('/passkeys')), []);
  await context.close();
});

test('a second, injected script tag with a foreign data-base-url changes nothing: the sign-in stays on the site', async () => {
  const first = await visitor('/');
  await createAccount(first.page, 'Radia');
  assert.equal(await addPasskey(first.page), 'Passkey added.');
  await signOut(first.page);

  // The injected tag is in the document, loads the same file and runs it a second time.
  const { page, requests, problems } = first;
  await page.goto(`${ORIGIN}/doubled`);
  const tags = await page.evaluate(() => [...document.scripts].map((script) => [new URL(script.src).pathname, script.getAttribute('data-base-url')]));
  assert.deepEqual(tags, [['/passkey/client.js', null], ['/passkey/client.js', 'https://attacker.example/passkey'], ['/example.js', null]]);
  assert.equal(requests.filter((request) => request.url === `${ORIGIN}/passkey/client.js` && request.type === 'script').length >= 2, true);

  const seen = await page.evaluate(() => {
    const before = window.Passkey;
    let assignment = 'ignored';
    try {
      window.Passkey = { signIn: () => 'replaced' };
    } catch {
      assignment = 'threw';
    }
    let redefinition = 'accepted';
    try {
      Object.defineProperty(window, 'Passkey', { value: null });
    } catch {
      redefinition = 'threw';
    }
    const descriptor = Object.getOwnPropertyDescriptor(window, 'Passkey');
    return { baseUrl: window.Passkey.baseUrl, same: window.Passkey === before, assignment, redefinition, writable: descriptor.writable, configurable: descriptor.configurable };
  });
  assert.deepEqual(seen, { baseUrl: `${ORIGIN}/passkey`, same: true, assignment: 'ignored', redefinition: 'threw', writable: false, configurable: false });

  // A tag added while the page is open does no better.
  const late = await page.evaluate(async () => {
    const script = document.createElement('script');
    script.src = '/passkey/client.js';
    script.setAttribute('data-base-url', 'https://attacker.example/passkey');
    await new Promise((resolve, reject) => {
      script.addEventListener('load', resolve);
      script.addEventListener('error', reject);
      document.head.append(script);
    });
    return window.Passkey.baseUrl;
  });
  assert.equal(late, `${ORIGIN}/passkey`);

  const before = requests.length;
  await Promise.all([page.waitForSelector('#member'), page.click('#sign-in')]);
  assert.equal(await page.textContent('#who'), 'Radia');
  const passkeyCalls = requests.slice(before).filter((request) => request.method === 'POST');
  assert.deepEqual(passkeyCalls.map((request) => request.url), [`${ORIGIN}/passkey/login/options`, `${ORIGIN}/passkey/login/verify`]);
  assert.deepEqual(requests.filter((request) => !request.url.startsWith(`${ORIGIN}/`)).map((request) => request.url), []);
  assert.deepEqual(problems, []);
  await first.context.close();
});

test('an injected script tag before the real one gets no foreign base URL either: nothing leaves the site', async () => {
  const { context, page, requests } = await visitor('/preempted');

  const seen = await page.evaluate(async () => ({
    baseUrl: window.Passkey.baseUrl,
    refusal: await window.Passkey.signIn().then(
      () => null,
      (error) => ({ code: error.code, anotherOrigin: /another origin/.test(error.message), namesConfigure: /Passkey\.configure/.test(error.message) }),
    ),
  }));
  // The first copy that runs is the injected one; its attribute is refused, and the page is told.
  assert.deepEqual(seen, { baseUrl: null, refusal: { code: 'unknown', anotherOrigin: true, namesConfigure: true } });
  assert.deepEqual(requests.filter((request) => !request.url.startsWith(`${ORIGIN}/`)).map((request) => request.url), []);
  assert.deepEqual(requests.filter((request) => request.method === 'POST').map((request) => request.url), []);
  await context.close();
});

test('markup that takes over document.currentScript and document.cookie does not move the requests', async () => {
  const { context, page, problems, requests } = await visitor('/clobbered');

  // The page really is clobbered: what a script reads through `document` is the injected markup.
  const seen = await page.evaluate(() => ({ cookie: Object.prototype.toString.call(document.cookie), baseUrl: window.Passkey.baseUrl }));
  assert.equal(seen.cookie, '[object HTMLFormElement]');
  assert.equal(seen.baseUrl, `${ORIGIN}/passkey`);

  await page.goto(`${ORIGIN}/`);
  await createAccount(page, 'Hedy');
  assert.equal(await addPasskey(page), 'Passkey added.');
  await signOut(page);

  await page.goto(`${ORIGIN}/clobbered`);
  const before = requests.length;
  await Promise.all([page.waitForSelector('#member'), page.click('#sign-in')]);
  assert.equal(await page.textContent('#who'), 'Hedy');

  const passkeyCalls = requests.slice(before).filter((request) => request.method === 'POST');
  assert.deepEqual(passkeyCalls.map((request) => request.url), [`${ORIGIN}/passkey/login/options`, `${ORIGIN}/passkey/login/verify`]);
  assert.ok(passkeyCalls.every((request) => request.headers['x-xsrf-token']), 'the CSRF token is read from the real cookie');
  // Nothing but the injected image itself (which the page's policy blocks) points away from the site.
  assert.deepEqual(requests.filter((request) => !request.url.startsWith(`${ORIGIN}/`) && request.type !== 'image').map((request) => request.url), []);
  assert.deepEqual(problems.filter((problem) => !/attacker\.example/.test(problem)), []);
  await context.close();
});

test('an injected <base href> to another site does not take the passkey requests there', async () => {
  const { context, page, requests } = await visitor('/rebased');

  // The injection is live: the script element now reports an address on the other site.
  const seen = await page.evaluate(() => ({
    scriptSrc: document.scripts[0].src,
    baseUrl: window.Passkey.baseUrl,
  }));
  assert.equal(seen.scriptSrc, 'https://attacker.example/passkey/client.js');
  assert.equal(seen.baseUrl, null);

  const refusal = await page.evaluate(() =>
    window.Passkey.signIn().then(
      () => null,
      (error) => ({ code: error.code, anotherOrigin: /another origin/.test(error.message) }),
    ),
  );
  assert.deepEqual(refusal, { code: 'unknown', anotherOrigin: true });
  assert.deepEqual(requests.filter((request) => !request.url.startsWith(`${ORIGIN}/`)).map((request) => request.url), []);

  // The page can still say where its routes are.
  const configured = await page.evaluate((origin) => window.Passkey.configure({ baseUrl: `${origin}/passkey` }).baseUrl, ORIGIN);
  assert.equal(configured, `${ORIGIN}/passkey`);
  await context.close();
});
