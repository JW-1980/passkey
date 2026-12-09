// Builds `dist` (what `import '@jw-1980/passkey'` resolves to) from `src` with the TypeScript
// compiler.
//
//   node scripts/build-dist.mjs           empties dist and writes it again
//   node scripts/build-dist.mjs --check   fails when dist differs from a fresh build
//
// `dist` is committed: an application installs this package straight from the git repository, and
// must be able to do so with dependency build scripts switched off. So this package has no
// `prepare`, `install` or `postinstall` script and never will; `--check` refuses them, refuses a
// runtime dependency with an install script, and refuses a `dist` that git would ignore.
//
// The output only depends on `src`, the two tsconfig files and the TypeScript version, which must
// be the one of package-lock.json: run `npm ci` first.
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, relative, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const packageDir = join(dirname(fileURLToPath(import.meta.url)), '..');
const dist = join(packageDir, 'dist');
const check = process.argv.includes('--check');

function fail(message) {
  console.error(`build-dist: ${message}`);
  process.exit(1);
}

const manifest = JSON.parse(readFileSync(join(packageDir, 'package.json'), 'utf8'));
const lock = JSON.parse(readFileSync(join(packageDir, 'package-lock.json'), 'utf8'));

// 1. Nothing runs when a consumer installs the package.
const LIFECYCLE = ['preinstall', 'install', 'postinstall', 'prepublish', 'preprepare', 'prepare', 'postprepare', 'prepack', 'postpack'];
const lifecycle = LIFECYCLE.filter((name) => name in (manifest.scripts ?? {}));
if (lifecycle.length > 0) {
  fail(`package.json has the script(s) ${lifecycle.join(', ')}: a package installed from git must not run a build.`);
}

// 2. Nor in what it brings along: the runtime dependencies and theirs, as the lock file has them.
function runtimeTree() {
  const seen = new Map();
  const queue = Object.keys(manifest.dependencies ?? {}).map((name) => ['', name]);
  while (queue.length > 0) {
    const [from, name] = queue.shift();
    // Node's lookup: nearest node_modules first.
    let base = from;
    let key;
    for (;;) {
      key = `${base === '' ? '' : `${base}/`}node_modules/${name}`;
      if (lock.packages?.[key] !== undefined || base === '') break;
      base = base.includes('/node_modules/') ? base.slice(0, base.lastIndexOf('/node_modules/')) : '';
    }
    const entry = lock.packages?.[key];
    if (entry === undefined) {
      fail(`package-lock.json has no entry for the runtime dependency ${name}; run 'npm install' and commit the lock file.`);
    }
    if (seen.has(key)) continue;
    seen.set(key, entry);
    for (const dependency of Object.keys(entry.dependencies ?? {})) {
      queue.push([key, dependency]);
    }
  }
  return seen;
}
const withScripts = [...runtimeTree()].filter(([, entry]) => entry.hasInstallScript === true).map(([key]) => key);
if (withScripts.length > 0) {
  fail(`runtime dependencies with an install script: ${withScripts.join(', ')}.`);
}

// 3. The compiler is the locked one, or the output is not comparable.
const typescript = JSON.parse(readFileSync(join(packageDir, 'node_modules', 'typescript', 'package.json'), 'utf8')).version;
const locked = lock.packages?.['node_modules/typescript']?.version;
if (locked !== typescript) {
  fail(`typescript ${typescript} is installed, package-lock.json has ${locked}; run 'npm ci' in packages/js.`);
}

function compile(outDir) {
  const run = spawnSync(process.execPath, [join(packageDir, 'node_modules', 'typescript', 'bin', 'tsc'), '-p', 'tsconfig.build.json', '--outDir', outDir], {
    cwd: packageDir,
    encoding: 'utf8',
  });
  if (run.status !== 0) {
    fail(`the TypeScript compiler failed:\n${run.stdout}${run.stderr}`);
  }
}

/** Relative path (with `/`) → bytes, for every file under a directory. */
function files(directory) {
  const found = new Map();
  const walk = (current) => {
    for (const entry of readdirSync(current, { withFileTypes: true })) {
      const path = join(current, entry.name);
      if (entry.isDirectory()) walk(path);
      else found.set(relative(directory, path).split(sep).join('/'), readFileSync(path));
    }
  };
  walk(directory);
  return found;
}

if (!check) {
  rmSync(dist, { recursive: true, force: true });
  compile(dist);
  console.log(`build-dist: wrote packages/js/dist (${files(dist).size} files).`);
  process.exit(0);
}

if (!existsSync(dist)) {
  fail("packages/js/dist does not exist; run 'npm run build' in packages/js and commit the result.");
}
const scratch = mkdtempSync(join(tmpdir(), 'passkey-dist-'));
let fresh;
try {
  compile(scratch);
  fresh = files(scratch);
} finally {
  rmSync(scratch, { recursive: true, force: true });
}
const committed = files(dist);
const differences = [];
for (const [name, bytes] of fresh) {
  const have = committed.get(name);
  if (have === undefined) differences.push(`missing: dist/${name}`);
  else if (!have.equals(bytes)) differences.push(`differs from the source: dist/${name}`);
}
for (const name of committed.keys()) {
  if (!fresh.has(name)) differences.push(`not built from the source (stale): dist/${name}`);
}
if (differences.length > 0) {
  fail(`packages/js/dist is not a fresh build of src:\n  ${differences.join('\n  ')}\nRun 'npm run build' in packages/js and commit the result.`);
}

// 4. Every entry point of package.json is in the build.
for (const [entry, targets] of Object.entries(manifest.exports ?? {})) {
  for (const target of Object.values(targets)) {
    if (!committed.has(String(target).replace(/^\.\/dist\//, ''))) {
      fail(`package.json exports ${entry} → ${target}, which the build does not produce.`);
    }
  }
}

// 5. Git keeps it: a rule such as `dist/` in .gitignore would drop it from the repository.
// (`check-ignore` exits 0 when it lists an ignored path, 1 when none is ignored.)
let gitNote = 'git not available: ignore rules not checked';
const git = spawnSync('git', ['check-ignore', '--no-index', ...[...committed.keys()].map((name) => `dist/${name}`)], { cwd: packageDir, encoding: 'utf8' });
if (git.error === undefined && git.status === 0) {
  fail(`git ignores files of packages/js/dist (see .gitignore); they must be committed:\n  ${git.stdout.trim().split('\n').join('\n  ')}`);
}
if (git.error === undefined && git.status === 1) {
  const tracked = spawnSync('git', ['ls-files', '--error-unmatch', 'package-lock.json'], { cwd: packageDir });
  if (tracked.status !== 0) {
    fail('packages/js/package-lock.json is not in the git index; it must be committed.');
  }
  gitNote = 'not ignored by git';
} else if (git.error === undefined) {
  gitNote = 'not a git checkout: ignore rules not checked';
}

console.log(`build-dist: packages/js/dist equals a fresh build (${committed.size} files), no install scripts, ${gitNote}.`);
