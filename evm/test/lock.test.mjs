// VE-R01: the harness lockfile is committed, pinned and verified before installation. Node.js built-ins only, offline.
// Run: node --test evm/test/lock.test.mjs
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { derive, patchSemver } from '../tools/lock_subset.mjs';
import { EVM_DIR, LockVerificationError, gitBlobId, loadSource, readPins, sha512, verifyLock } from '../tools/verify_lock.mjs';
import { NPM_CI_ARGS, install } from '../tools/install.mjs';

const REPO = join(EVM_DIR, '..');
const EVIDENCE = join(REPO, 'evidence', 'verifier-economics-01');

// ------------------------------------------------------------------ the committed files (offline continuity)

test('the committed lockfile is the pinned derived lockfile', () => {
  const pins = readPins();
  assert.equal(sha512(readFileSync(join(EVM_DIR, 'package-lock.json'))), pins.derivedLockSha512);
});

test('only the semver patch separates the committed lock from the sealed installation', () => {
  const pins = readPins();
  const ev = JSON.parse(readFileSync(join(EVIDENCE, 'inputs', 'lock-derivation.json'), 'utf8'));
  assert.equal(ev.expectedDerivedLockSha512, ev.derivedLockSha512);
  assert.equal(ev.fetched.packageLockSha512, pins.source.packageLock.sha512);
  assert.equal(ev.fetched.packageJsonSha512, pins.source.packageJson.sha512);
  assert.equal(ev.source.commit, pins.source.commit);
  const lock = JSON.parse(readFileSync(join(EVM_DIR, 'package-lock.json'), 'utf8'));
  const current = structuredClone(lock);
  const semver = lock.packages['node_modules/semver'];
  assert.equal(lock.packages['node_modules/hardhat'].dependencies.semver, '^7.8.5');
  assert.equal(semver.version, '7.8.6');
  Object.assign(semver, {
    version: '7.8.5',
    resolved: 'https://registry.npmjs.org/semver/-/semver-7.8.5.tgz',
    integrity: 'sha512-Y7/KDsb8LjooZpwaqGyulO6DQlksgCncchHGk+sZIY4SBvUocMBEFH5Ur1fI4dV+Jvl0w6cjvucaIi40puRioA==',
  });
  assert.equal(sha512(Buffer.from(JSON.stringify(lock, null, 2) + '\n')), ev.derivedLockSha512);
  const installed = Object.fromEntries(Object.entries(lock.packages).filter(([k]) => k).map(([k, e]) => [k, e.version]));
  assert.deepEqual(installed, ev.installed);
  const drift = structuredClone(lock);
  drift.packages['node_modules/zod'].version = '0.0.0';
  assert.throws(() => patchSemver(drift), /unexpected pre-patch/);
  patchSemver(lock);
  assert.deepEqual(lock, current);
  assert.throws(() => patchSemver(lock), /unexpected pre-patch/);
});

// ------------------------------------------------------------------ synthetic fixtures: every check, positive and negative

const SRC_LOCK = {
  name: 'src',
  version: '0.0.0',
  lockfileVersion: 3,
  requires: true,
  packages: {
    '': { name: 'src', version: '0.0.0', dependencies: { a: '^1.0.0', c: '^9.0.0' } },
    'node_modules/a': { version: '1.0.0', resolved: 'https://registry.example/a/-/a-1.0.0.tgz', integrity: 'sha512-AAAA', dependencies: { b: '^1.1.0' } },
    'node_modules/b': { version: '1.1.0', resolved: 'https://registry.example/b/-/b-1.1.0.tgz', integrity: 'sha512-BBBB', dev: true },
    'node_modules/c': { version: '9.9.9', resolved: 'https://registry.example/c/-/c-9.9.9.tgz', integrity: 'sha512-CCCC' },
  },
};
const SRC_PKG = { name: 'src', version: '0.0.0', engines: { node: '>=22' } };

function fixture() {
  const dir = mkdtempSync(join(tmpdir(), 've-r01-'));
  const lock = Buffer.from(JSON.stringify(SRC_LOCK, null, 2) + '\n');
  const pkg = Buffer.from(JSON.stringify(SRC_PKG, null, 2) + '\n');
  const { pkgJson, lockOut } = derive(SRC_LOCK, SRC_PKG, 'fixture', ['a']);
  const lockText = JSON.stringify(lockOut, null, 2) + '\n';
  writeFileSync(join(dir, 'package.json'), JSON.stringify(pkgJson, null, 2) + '\n');
  writeFileSync(join(dir, 'package-lock.json'), lockText);
  const pins = {
    name: 'fixture',
    roots: ['a'],
    source: {
      repository: 'https://github.com/example/source',
      commit: '0'.repeat(40),
      packageLock: { path: 'package-lock.json', gitBlob: gitBlobId(lock), sha512: sha512(lock) },
      packageJson: { path: 'package.json', gitBlob: gitBlobId(pkg), sha512: sha512(pkg) },
    },
    derivedLockSha512: sha512(Buffer.from(lockText)),
  };
  writeFileSync(join(dir, 'lock-source.json'), JSON.stringify(pins, null, 1) + '\n');
  const evidence = join(dir, 'evidence');
  mkdirSync(join(evidence, 'inputs'), { recursive: true });
  writeFileSync(
    join(evidence, 'inputs', 'lock-derivation.json'),
    JSON.stringify({ source: pins.source, fetched: { packageLockSha512: pins.source.packageLock.sha512, packageJsonSha512: pins.source.packageJson.sha512 }, derivedLockSha512: pins.derivedLockSha512, expectedDerivedLockSha512: pins.derivedLockSha512 }),
  );
  return { dir, evidence, source: { lock, pkg }, pins };
}
const editJson = (path, fn) => writeFileSync(path, (() => { const t = readFileSync(path, 'utf8'); const j = JSON.parse(t); fn(j); return JSON.stringify(j, null, path.endsWith('lock-source.json') ? 1 : 2) + '\n'; })());
const fails = (fn, pattern) => assert.throws(fn, (e) => e instanceof LockVerificationError && pattern.test(e.message));

test('positive control: an untouched fixture passes every check, the evidence check included', () => {
  const f = fixture();
  const passed = verifyLock({ evmDir: f.dir, source: f.source, evidenceDir: f.evidence });
  assert.equal(passed.length, 12);
  assert.ok(!JSON.parse(readFileSync(join(f.dir, 'package-lock.json'), 'utf8')).packages['node_modules/c'], 'the unreachable package stays out');
});

test('a source lockfile with one extra byte is refused', () => {
  const f = fixture();
  fails(() => verifyLock({ evmDir: f.dir, source: { ...f.source, lock: Buffer.concat([f.source.lock, Buffer.from(' ')]) } }), /source package-lock.json SHA-512/);
});

test('a different source package.json is refused', () => {
  const f = fixture();
  fails(() => verifyLock({ evmDir: f.dir, source: { ...f.source, pkg: Buffer.from(f.source.pkg.toString().replace('>=22', '>=20')) } }), /source package.json SHA-512/);
});

test('an edited committed lockfile is refused', () => {
  const f = fixture();
  editJson(join(f.dir, 'package-lock.json'), (j) => { j.packages['node_modules/b'].version = '1.1.1'; });
  fails(() => verifyLock({ evmDir: f.dir, source: f.source }), /committed package-lock.json equals a fresh derivation/);
});

test('an edited lockfile is refused even when the pin is updated to match it', () => {
  const f = fixture();
  const lockPath = join(f.dir, 'package-lock.json');
  editJson(lockPath, (j) => { j.packages['node_modules/b'].integrity = 'sha512-EVIL'; });
  editJson(join(f.dir, 'lock-source.json'), (j) => { j.derivedLockSha512 = sha512(readFileSync(lockPath)); });
  fails(() => verifyLock({ evmDir: f.dir, source: f.source }), /committed package-lock.json equals a fresh derivation/);
});

test('a pinned derived-lock digest that differs from the committed lockfile is refused', () => {
  const f = fixture();
  editJson(join(f.dir, 'lock-source.json'), (j) => { j.derivedLockSha512 = '0'.repeat(128); });
  fails(() => verifyLock({ evmDir: f.dir, source: f.source }), /SHA-512 equals the pinned derived-lock SHA-512/);
});

test('an edited committed package.json is refused', () => {
  const f = fixture();
  editJson(join(f.dir, 'package.json'), (j) => { j.dependencies.a = '1.0.1'; });
  fails(() => verifyLock({ evmDir: f.dir, source: f.source }), /committed package.json equals a fresh derivation/);
});

test('evidence that records another lockfile is refused', () => {
  const f = fixture();
  editJson(join(f.evidence, 'inputs', 'lock-derivation.json'), (j) => { j.derivedLockSha512 = 'f'.repeat(128); });
  fails(() => verifyLock({ evmDir: f.dir, source: f.source, evidenceDir: f.evidence }), /evidence was produced with the pinned derived lockfile/);
});

test('missing evidence is refused when evidence is asked for', () => {
  const f = fixture();
  fails(() => verifyLock({ evmDir: f.dir, source: f.source, evidenceDir: join(f.dir, 'absent') }), /records a lockfile derivation/);
});

test('without a source nothing is verified', async () => {
  const f = fixture();
  await assert.rejects(loadSource(f.pins, {}), LockVerificationError);
  fails(() => verifyLock({ evmDir: f.dir, source: undefined }), /source files are present/);
});

test('install runs npm ci --ignore-scripts only after every check passes', async () => {
  const f = fixture();
  const srcDir = join(f.dir, 'src');
  mkdirSync(srcDir);
  writeFileSync(join(srcDir, 'package-lock.json'), f.source.lock);
  writeFileSync(join(srcDir, 'package.json'), f.source.pkg);
  const calls = [];
  const spawn = (cmd, args, opts) => { calls.push({ cmd, args, cwd: opts.cwd }); return { status: 0 }; };
  await install({ evmDir: f.dir, sourceDir: srcDir, npm: 'npm-under-test', spawn });
  assert.deepEqual(calls, [{ cmd: 'npm-under-test', args: NPM_CI_ARGS, cwd: f.dir }]);
  assert.ok(NPM_CI_ARGS.includes('--ignore-scripts'));
});

test('install never reaches npm when a check fails', async () => {
  const f = fixture();
  const srcDir = join(f.dir, 'src');
  mkdirSync(srcDir);
  writeFileSync(join(srcDir, 'package-lock.json'), Buffer.concat([f.source.lock, Buffer.from('\n')]));
  writeFileSync(join(srcDir, 'package.json'), f.source.pkg);
  let called = false;
  await assert.rejects(install({ evmDir: f.dir, sourceDir: srcDir, spawn: () => { called = true; return { status: 0 }; } }), LockVerificationError);
  assert.equal(called, false);
});
