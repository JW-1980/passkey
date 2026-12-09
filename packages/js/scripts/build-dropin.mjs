// Builds the drop-in browser script of the Laravel package from src/dropin.global.ts.
//
//   node scripts/build-dropin.mjs           writes packages/php/resources/dist/passkey.js
//   node scripts/build-dropin.mjs --check   fails when that file differs from a fresh build
//
// The file is committed, so that the Composer package works without Node. The build is
// reproducible: no timestamps or paths in the output, and the two packages that determine the
// bytes (esbuild and @simplewebauthn/browser) must be the versions of package-lock.json, so run
// `npm ci` (or `npm install` with the committed lock file) first.
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { dirname, join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';
import * as esbuild from 'esbuild';

const packageDir = join(dirname(fileURLToPath(import.meta.url)), '..');
const target = join(packageDir, '..', 'php', 'resources', 'dist', 'passkey.js');
const check = process.argv.includes('--check');

function fail(message) {
  console.error(`build-dropin: ${message}`);
  process.exit(1);
}

// The installed versions must be the locked ones, or the output is not comparable.
const lock = JSON.parse(readFileSync(join(packageDir, 'package-lock.json'), 'utf8'));
const installed = {
  esbuild: esbuild.version,
  '@simplewebauthn/browser': JSON.parse(
    readFileSync(join(packageDir, 'node_modules', '@simplewebauthn', 'browser', 'package.json'), 'utf8'),
  ).version,
};
for (const [name, version] of Object.entries(installed)) {
  const locked = lock.packages?.[`node_modules/${name}`]?.version;
  if (locked !== version) {
    fail(`${name} ${version} is installed, package-lock.json has ${locked}; run 'npm ci' in packages/js.`);
  }
}

const result = await esbuild.build({
  absWorkingDir: packageDir,
  entryPoints: ['src/dropin.global.ts'],
  bundle: true,
  format: 'iife',
  platform: 'browser',
  target: ['es2020'],
  minify: true,
  legalComments: 'none',
  charset: 'ascii',
  sourcemap: false,
  write: false,
  logLevel: 'warning',
  banner: {
    js: '/*! jw-1980/passkey drop-in browser script: window.Passkey. Generated from packages/js (npm run build:dropin); do not edit. */',
  },
});
if (result.warnings.length > 0) {
  fail('esbuild reported warnings.');
}
const output = result.outputFiles?.[0];
if (output === undefined) {
  fail('esbuild produced no output.');
}
const fresh = Buffer.from(output.contents);
const shown = relative(join(packageDir, '..', '..'), target);

if (check) {
  let committed;
  try {
    committed = readFileSync(target);
  } catch {
    fail(`${shown} does not exist; run 'npm run build:dropin' in packages/js.`);
  }
  if (!committed.equals(fresh)) {
    fail(`${shown} differs from a fresh build (${committed.length} bytes, fresh ${fresh.length}); run 'npm run build:dropin' in packages/js and commit the result.`);
  }
  console.log(`build-dropin: ${shown} equals a fresh build (${fresh.length} bytes).`);
} else {
  mkdirSync(dirname(target), { recursive: true });
  writeFileSync(target, fresh);
  console.log(`build-dropin: wrote ${shown} (${fresh.length} bytes).`);
}
