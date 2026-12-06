// Upstream pins: the SHA-512 of every upstream file the harness reads (each implementation's import closure, the
// vendor's key-expansion modules, the Keccak-f[1600] helper runtime). `check` refuses to measure anything that differs.
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { posix } from 'node:path';
import { IMPLS, UPSTREAM, worktreeOf } from './impls.mjs';
import { importClosure } from './compile.mjs';
import { sha512Hex } from './lib.mjs';

const JS_CLOSURE = ['js/ntt_mldsa.js', 'js/utils_mldsa.js'];
/** Vendor records read by the reconciliation step (its KAT inputs and the changelog that states its own figures). */
export const VENDOR_RECORDS = {
  d46aa70004de4ef9cd39c37a14154189d258495a: ['test/KAT/mldsa65_kat0.json', 'test/KAT/mldsa87_kat0.json', 'VERSION.md', 'DECISIONS.md'],
};

export function pinnedFiles(upstreamRoot) {
  const out = {};
  for (const impl of IMPLS) {
    const wt = worktreeOf(upstreamRoot, impl);
    const head = execFileSync('git', ['-C', wt, 'rev-parse', 'HEAD']).toString().trim();
    if (head !== impl.commit) throw new Error(`${wt} is at ${head}, not ${impl.commit}`);
    const units = Object.keys(importClosure(wt, impl.entry, UPSTREAM.remappings));
    for (const rel of [...units, impl.js, ...JS_CLOSURE, UPSTREAM.helperHex, ...(VENDOR_RECORDS[impl.commit] ?? [])]) {
      out[`${impl.commit}/${rel}`] = sha512Hex(readFileSync(posix.join(wt, rel)));
    }
  }
  return Object.fromEntries(Object.keys(out).sort().map((k) => [k, out[k]]));
}

export function checkPins(upstreamRoot, lockPath) {
  if (!existsSync(lockPath)) throw new Error(`no pin lock at ${lockPath}`);
  const lock = JSON.parse(readFileSync(lockPath, 'utf8'));
  const now = pinnedFiles(upstreamRoot);
  const diffs = [];
  for (const k of new Set([...Object.keys(lock.files), ...Object.keys(now)])) {
    if (lock.files[k] !== now[k]) diffs.push(k);
  }
  if (diffs.length) throw new Error(`upstream files differ from the pin lock: ${diffs.join(', ')}`);
  return lock;
}

const isMain = process.argv[1] && import.meta.url.endsWith('/src/pins.mjs') && process.argv[1].endsWith('pins.mjs');
if (isMain) {
  const [mode, upstreamRoot, lockPath] = process.argv.slice(2);
  if (mode === 'write') {
    const lock = {
      repository: UPSTREAM.repository,
      license: UPSTREAM.license,
      commits: Object.fromEntries(IMPLS.map((i) => [i.id, { commit: i.commit, branch: i.branch, entry: i.entry }])),
      files: pinnedFiles(upstreamRoot),
    };
    writeFileSync(lockPath, JSON.stringify(lock, null, 1) + '\n');
    console.log(`wrote ${lockPath}: ${Object.keys(lock.files).length} files`);
  } else if (mode === 'check') {
    const lock = checkPins(upstreamRoot, lockPath);
    console.log(`pins OK: ${Object.keys(lock.files).length} files`);
  } else {
    console.error('usage: pins.mjs write|check UPSTREAM_ROOT LOCK');
    process.exit(2);
  }
}
