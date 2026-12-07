// The measured SLH-DSA verifier: skalenetwork/slhdsa-solidity (MIT), FIPS 205 pure SLH-DSA verification for the six
// SHA2 parameter sets, pinned to one upstream commit, with the interface repository its submodule points at. It is
// compiled with the vendor's own profile (foundry.toml [profile.default]: solc 0.8.37, evm cancun, via-IR, optimizer
// runs 200). Nothing upstream is modified; the harness only reads it. The vendor states the code is unaudited.
import { readFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { posix } from 'node:path';
import { sha512Hex } from './lib.mjs';

export const SLH_UPSTREAM = {
  verifier: {
    repository: 'https://github.com/skalenetwork/slhdsa-solidity',
    license: 'MIT',
    commit: '30b9d8bdeb2cf28a6fb7f8885b83f14b07049dc6',
    unitPrefix: 'slhdsa-solidity/',
    sourceDir: 'src',
    records: ['README.md', 'PROOF.md', 'foundry.toml', 'LICENSE'],
  },
  interface: {
    repository: 'https://github.com/skalenetwork/pq-verifier-interface',
    license: 'MIT',
    commit: '6efa8e3eed3d89c301856e3fa8bb74b63eaa9f02',
    unitPrefix: 'pq-verifier-interface/',
    sourceDir: 'src',
    records: ['LICENSE'],
  },
};

export const SLH_VENDOR_SETTINGS = { evmVersion: 'cancun', viaIR: true, optimizer: { enabled: true, runs: 200 } };
/** The vendor's pinned compiler, and the latest release at the time of the measurement (sensitivity only). */
export const SLH_COMPILERS = ['0.8.37', '0.8.39'];
export const SLH_VENDOR_COMPILER = '0.8.37';

/**
 * The six SHA2 parameter sets in the library's order. Sizes are FIPS 205 Table 2; `category` is the security category
 * FIPS 205 claims; `algorithm` is the vendor interface's id; `vendorGas` is the figure the vendor's README states for
 * a 32-byte message (read, not measured here).
 */
export const SLH_SETS = [
  { set: 0, name: 'SLH-DSA-SHA2-128s', n: 16, pkBytes: 32, sigBytes: 7856, category: 1, algorithm: 0x0201, vendorGas: '2.0M' },
  { set: 1, name: 'SLH-DSA-SHA2-128f', n: 16, pkBytes: 32, sigBytes: 17088, category: 1, algorithm: 0x0202, vendorGas: '5.5M' },
  { set: 2, name: 'SLH-DSA-SHA2-192s', n: 24, pkBytes: 48, sigBytes: 16224, category: 3, algorithm: 0x0203, vendorGas: '26.4M' },
  { set: 3, name: 'SLH-DSA-SHA2-192f', n: 24, pkBytes: 48, sigBytes: 35664, category: 3, algorithm: 0x0204, vendorGas: '42.8M' },
  { set: 4, name: 'SLH-DSA-SHA2-256s', n: 32, pkBytes: 64, sigBytes: 29792, category: 5, algorithm: 0x0205, vendorGas: '36.9M' },
  { set: 5, name: 'SLH-DSA-SHA2-256f', n: 32, pkBytes: 64, sigBytes: 49856, category: 5, algorithm: 0x0206, vendorGas: '51.8M' },
];
export const setByName = (name) => {
  const s = SLH_SETS.find((x) => x.name === name);
  if (!s) throw new Error(`no SHA2 parameter set ${name}`);
  return s;
};

const IMPORT_RE = /^\s*import\s+(?:\{[\s\S]*?\}\s*from\s*|\*\s+as\s+\w+\s+from\s*|\w+\s+from\s*)?["']([^"']+)["']\s*;/gm;
const stripComments = (src) => src.replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/[^\n]*/g, '');

/** Where a source unit lives on disk: upstream units by their prefix, the harness's own under `probe/`. */
export function unitPath(roots, unit) {
  for (const key of ['verifier', 'interface']) {
    const u = SLH_UPSTREAM[key];
    if (unit.startsWith(u.unitPrefix)) return posix.join(roots[key], u.sourceDir, unit.slice(u.unitPrefix.length));
  }
  if (unit.startsWith('probe/')) return posix.join(roots.evm, unit);
  throw new Error(`unit ${unit} belongs to no known root`);
}

/** The import closure of `entry`: { unit -> content }. A relative import stays inside its unit's namespace. */
export function slhClosure(roots, entry) {
  const sources = {};
  const queue = [entry];
  while (queue.length) {
    const unit = queue.shift();
    if (unit in sources) continue;
    const content = readFileSync(unitPath(roots, unit), 'utf8');
    sources[unit] = content;
    for (const m of stripComments(content).matchAll(IMPORT_RE)) {
      const spec = m[1];
      queue.push(spec.startsWith('.') ? posix.normalize(posix.join(posix.dirname(unit), spec)) : spec);
    }
  }
  return sources;
}

/** SHA-512 of every upstream file the harness reads, keyed `<commit>/<path>`; each checkout must be at its pin. */
export function slhPinnedFiles(roots) {
  const out = {};
  for (const key of ['verifier', 'interface']) {
    const u = SLH_UPSTREAM[key];
    const head = execFileSync('git', ['-C', roots[key], 'rev-parse', 'HEAD']).toString().trim();
    if (head !== u.commit) throw new Error(`${roots[key]} is at ${head}, not ${u.commit}`);
    const dirty = execFileSync('git', ['-C', roots[key], 'status', '--porcelain']).toString().trim();
    if (dirty) throw new Error(`${roots[key]} has local changes`);
  }
  const gitlink = execFileSync('git', ['-C', roots.verifier, 'ls-tree', 'HEAD', 'lib/pq-verifier-interface']).toString();
  if (!gitlink.includes(SLH_UPSTREAM.interface.commit)) throw new Error('the verifier does not point at the pinned interface commit');
  const units = Object.keys(slhClosure(roots, 'slhdsa-solidity/SLHDSAVerifier.sol'));
  for (const unit of units) {
    const key = unit.startsWith(SLH_UPSTREAM.verifier.unitPrefix) ? 'verifier' : 'interface';
    const u = SLH_UPSTREAM[key];
    const rel = posix.join(u.sourceDir, unit.slice(u.unitPrefix.length));
    out[`${u.commit}/${rel}`] = sha512Hex(readFileSync(posix.join(roots[key], rel)));
  }
  for (const key of ['verifier', 'interface']) {
    const u = SLH_UPSTREAM[key];
    for (const rel of u.records) out[`${u.commit}/${rel}`] = sha512Hex(readFileSync(posix.join(roots[key], rel)));
  }
  return Object.fromEntries(Object.keys(out).sort().map((k) => [k, out[k]]));
}

/** Refuse to measure anything unless every pinned upstream file matches `lock` exactly. */
export function slhCheckPins(roots, lock) {
  const now = slhPinnedFiles(roots);
  const diffs = [...new Set([...Object.keys(lock.files), ...Object.keys(now)])].filter((k) => lock.files[k] !== now[k]);
  if (diffs.length) throw new Error(`upstream files differ from the pin lock: ${diffs.join(', ')}`);
  return now;
}
