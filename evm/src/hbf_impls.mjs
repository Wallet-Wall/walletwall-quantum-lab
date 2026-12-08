// Hash-based feasibility 01: the published SHA-512 implementations for the EVM that the study reads or measures, next
// to the one inside the pinned SLH-DSA verifier (slh_impls.mjs). Each is pinned to one upstream commit, as a git
// checkout the harness verifies, and to the SHA-512 of every file it reads. Nothing upstream is modified and nothing
// is carried in this repository. All four are MIT-licensed; none is stated by its authors to be audited.
import { readFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { posix } from 'node:path';
import { sha512Hex } from './lib.mjs';
import { unitPath as slhUnitPath } from './slh_impls.mjs';

export const SHA512_UPSTREAM = {
  scl: {
    repository: 'https://github.com/get-smooth/crypto-lib',
    license: 'MIT',
    commit: '5d261bd33446a6eb974f4478e36ff7dacf924120',
    unitPrefix: 'sha512-scl/',
    files: ['src/hash/SCL_sha512.sol', 'external/sha512/Sha2Ext.sol', 'external/sha512/LibBytes.sol'],
    records: ['LICENSE'],
    measured: true,
  },
  nitro: {
    repository: 'https://github.com/base/nitro-validator',
    license: 'MIT',
    commit: '0ea0d12366b4fa44f9e07e4755f2ad36561cb674',
    unitPrefix: 'sha512-nitro/',
    files: ['src/Sha2Ext.sol', 'src/LibBytes.sol'],
    records: ['LICENSE'],
    measured: true,
  },
  rarimo: {
    repository: 'https://github.com/rarimo/passport-contracts',
    license: 'MIT',
    commit: '49a66b380b7e46a465f3623424b89440f63de50d',
    unitPrefix: 'sha512-rarimo/',
    files: ['contracts/utils/SHA512.sol'],
    records: ['LICENSE'],
    measured: true,
  },
  // Read, not measured: the file's own header says the work is not working yet and takes whole 64-bit words only.
  fcl: {
    repository: 'https://github.com/rdubois-crypto/FreshCryptoLib',
    license: 'MIT',
    commit: 'b1bf47c4c9d120e7cf8502af40f9eed36dd7a6be',
    unitPrefix: 'sha512-fcl/',
    files: ['solidity/src/FCL_sha512.sol'],
    records: ['LICENSE'],
    measured: false,
  },
};

/** The same optimizer settings without the IR pipeline: a sensitivity build of the SHA-512 probes only. */
export const LEGACY_SETTINGS = { evmVersion: 'cancun', viaIR: false, optimizer: { enabled: true, runs: 200 } };

/** The probe contracts: one entry point each (`digest`), and the verifier's own hash functions (`primitives`). */
export const HBF_PROBES = [
  { id: 'primitives', unit: 'probe/HbfPrimitives.sol', contract: 'HbfPrimitives', upstream: 'verifier', profiles: ['ir'] },
  { id: 'skale', unit: 'probe/Sha512Skale.sol', contract: 'Sha512Skale', upstream: 'verifier', profiles: ['ir', 'legacy'] },
  { id: 'scl', unit: 'probe/Sha512Scl.sol', contract: 'Sha512Scl', upstream: 'scl', profiles: ['ir', 'legacy'] },
  { id: 'nitro', unit: 'probe/Sha512Nitro.sol', contract: 'Sha512Nitro', upstream: 'nitro', profiles: ['ir', 'legacy'] },
  { id: 'rarimo', unit: 'probe/Sha512Rarimo.sol', contract: 'Sha512Rarimo', upstream: 'rarimo', profiles: ['ir', 'legacy'] },
];

const IMPORT_RE = /^\s*import\s+(?:\{[\s\S]*?\}\s*from\s*|\*\s+as\s+\w+\s+from\s*|\w+\s+from\s*)?["']([^"']+)["']\s*;/gm;
const stripComments = (src) => src.replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/[^\n]*/g, '');

/** The checkout directory of one SHA-512 upstream under `roots.sha512`. */
export const sha512Dir = (roots, key) => posix.join(roots.sha512, `${key}-${SHA512_UPSTREAM[key].commit}`);

/** Where a source unit lives on disk: a SHA-512 upstream by its prefix, anything else as the SLH-DSA harness does. */
export function hbfUnitPath(roots, unit) {
  for (const [key, u] of Object.entries(SHA512_UPSTREAM)) {
    if (unit.startsWith(u.unitPrefix)) return posix.join(sha512Dir(roots, key), unit.slice(u.unitPrefix.length));
  }
  return slhUnitPath(roots, unit);
}

/** The import closure of `entry`: { unit -> content }. A relative import stays inside its unit's namespace. */
export function hbfClosure(roots, entry) {
  const sources = {};
  const queue = [entry];
  while (queue.length) {
    const unit = queue.shift();
    if (unit in sources) continue;
    const content = readFileSync(hbfUnitPath(roots, unit), 'utf8');
    sources[unit] = content;
    for (const m of stripComments(content).matchAll(IMPORT_RE)) {
      const spec = m[1];
      queue.push(spec.startsWith('.') ? posix.normalize(posix.join(posix.dirname(unit), spec)) : spec);
    }
  }
  return sources;
}

/** SHA-512 of every SHA-512 upstream file the study reads, keyed `<name>-<commit>/<path>`; each checkout at its pin. */
export function hbfPinnedFiles(roots) {
  const out = {};
  for (const [key, u] of Object.entries(SHA512_UPSTREAM)) {
    const dir = sha512Dir(roots, key);
    const head = execFileSync('git', ['-C', dir, 'rev-parse', 'HEAD']).toString().trim();
    if (head !== u.commit) throw new Error(`${dir} is at ${head}, not ${u.commit}`);
    const dirty = execFileSync('git', ['-C', dir, 'status', '--porcelain']).toString().trim();
    if (dirty) throw new Error(`${dir} has local changes`);
    for (const rel of [...u.files, ...u.records]) out[`${key}-${u.commit}/${rel}`] = sha512Hex(readFileSync(posix.join(dir, rel)));
  }
  return Object.fromEntries(Object.keys(out).sort().map((k) => [k, out[k]]));
}

/** Refuse to measure anything unless every pinned file matches `lock` exactly. */
export function hbfCheckPins(roots, lock) {
  const now = hbfPinnedFiles(roots);
  const diffs = [...new Set([...Object.keys(lock.files), ...Object.keys(now)])].filter((k) => lock.files[k] !== now[k]);
  if (diffs.length) throw new Error(`SHA-512 upstream files differ from the pin lock: ${diffs.join(', ')}`);
  return now;
}
