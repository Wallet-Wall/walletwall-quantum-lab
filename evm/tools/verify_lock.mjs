// Verify the harness lockfile before anything is installed. Node.js built-ins only (it must run before installation).
//
// Fails closed unless every check holds:
//   1. the source lockfile and package.json (the public Wallet-Wall/walletwall-vault files at the pinned commit) match
//      the SHA-512 and git blob ids pinned in lock-source.json;
//   2. a fresh derivation from that verified source (tools/lock_subset.mjs) equals the committed package.json and
//      package-lock.json byte for byte;
//   3. the committed package-lock.json's SHA-512 equals the pinned derived-lock SHA-512;
//   4. when a sealed evidence package is given, its recorded lockfile derivation names the same source and derived
//      digests (the package that holds the measurements was produced with exactly this lockfile).
//
// Usage: node tools/verify_lock.mjs (--source-dir DIR | --fetch) [--evidence DIR]
//   --source-dir DIR  DIR holds the source package-lock.json and package.json
//   --fetch           download both from raw.githubusercontent.com at the pinned commit
import { createHash } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { derive } from './lock_subset.mjs';

export const EVM_DIR = join(dirname(fileURLToPath(import.meta.url)), '..');
export const sha512 = (bytes) => createHash('sha512').update(bytes).digest('hex');
export const gitBlobId = (bytes) => createHash('sha1').update(Buffer.concat([Buffer.from(`blob ${bytes.length}\0`), bytes])).digest('hex');

export class LockVerificationError extends Error {}

export function readPins(evmDir = EVM_DIR) {
  return JSON.parse(readFileSync(join(evmDir, 'lock-source.json'), 'utf8'));
}

/** The source files, from a directory or downloaded at the pinned commit. Returns raw bytes; nothing is trusted yet. */
export async function loadSource(pins, { sourceDir, fetchSource = false } = {}) {
  if (sourceDir) {
    return { lock: readFileSync(join(sourceDir, 'package-lock.json')), pkg: readFileSync(join(sourceDir, 'package.json')) };
  }
  if (!fetchSource) throw new LockVerificationError('no source: give --source-dir DIR or --fetch');
  const base = pins.source.repository.replace('https://github.com/', 'https://raw.githubusercontent.com/') + '/' + pins.source.commit + '/';
  const get = async (path) => {
    const r = await fetch(base + path);
    if (!r.ok) throw new LockVerificationError(`download of ${path} failed: HTTP ${r.status}`);
    return Buffer.from(await r.arrayBuffer());
  };
  return { lock: await get(pins.source.packageLock.path), pkg: await get(pins.source.packageJson.path) };
}

/** Run checks 1-4. Throws LockVerificationError at the first failure; returns the list of checks that passed. */
export function verifyLock({ evmDir = EVM_DIR, source, evidenceDir } = {}) {
  const pins = readPins(evmDir);
  const passed = [];
  const need = (ok, what) => {
    if (!ok) throw new LockVerificationError(`FAILED: ${what}`);
    passed.push(what);
  };
  need(Buffer.isBuffer(source?.lock) && Buffer.isBuffer(source?.pkg), 'source files are present');
  need(sha512(source.lock) === pins.source.packageLock.sha512, 'source package-lock.json SHA-512 equals the pin');
  need(gitBlobId(source.lock) === pins.source.packageLock.gitBlob, 'source package-lock.json git blob id equals the pin');
  need(sha512(source.pkg) === pins.source.packageJson.sha512, 'source package.json SHA-512 equals the pin');
  need(gitBlobId(source.pkg) === pins.source.packageJson.gitBlob, 'source package.json git blob id equals the pin');
  const { pkgJson, lockOut } = derive(JSON.parse(source.lock.toString('utf8')), JSON.parse(source.pkg.toString('utf8')), pins.name, pins.roots);
  const committedPkg = readFileSync(join(evmDir, 'package.json'));
  const committedLock = readFileSync(join(evmDir, 'package-lock.json'));
  need(committedPkg.equals(Buffer.from(JSON.stringify(pkgJson, null, 2) + '\n')), 'committed package.json equals a fresh derivation');
  need(committedLock.equals(Buffer.from(JSON.stringify(lockOut, null, 2) + '\n')), 'committed package-lock.json equals a fresh derivation');
  need(sha512(committedLock) === pins.derivedLockSha512, 'committed package-lock.json SHA-512 equals the pinned derived-lock SHA-512');
  if (evidenceDir !== undefined) {
    const p = join(evidenceDir, 'inputs', 'lock-derivation.json');
    need(existsSync(p), 'the evidence package records a lockfile derivation');
    const ev = JSON.parse(readFileSync(p, 'utf8'));
    need(ev.derivedLockSha512 === pins.derivedLockSha512 && ev.expectedDerivedLockSha512 === pins.derivedLockSha512, 'the evidence was produced with the pinned derived lockfile');
    need(ev.fetched?.packageLockSha512 === pins.source.packageLock.sha512 && ev.fetched?.packageJsonSha512 === pins.source.packageJson.sha512, 'the evidence names the pinned source files');
    need(ev.source?.commit === pins.source.commit, 'the evidence names the pinned source commit');
  }
  return passed;
}

function parseArgs(argv) {
  const o = {};
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--source-dir') o.sourceDir = argv[++i];
    else if (argv[i] === '--fetch') o.fetchSource = true;
    else if (argv[i] === '--evidence') o.evidenceDir = argv[++i];
    else throw new LockVerificationError(`unknown argument ${argv[i]}`);
  }
  return o;
}

export async function main(argv, { evmDir = EVM_DIR } = {}) {
  const o = parseArgs(argv);
  const source = await loadSource(readPins(evmDir), o);
  const passed = verifyLock({ evmDir, source, evidenceDir: o.evidenceDir });
  for (const p of passed) console.log(`ok: ${p}`);
  console.log(`lockfile verified: ${passed.length} checks`);
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  main(process.argv.slice(2)).catch((e) => {
    console.error(e instanceof LockVerificationError ? e.message : e?.stack ?? e);
    process.exit(1);
  });
}
