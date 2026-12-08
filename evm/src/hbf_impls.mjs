// Hash-based feasibility 01: the published SHA-512 implementations for the EVM that the study reads or measures, next
// to the one inside the pinned SLH-DSA verifier (slh_impls.mjs). Each is pinned to one upstream commit, as a git
// checkout the harness verifies, and to the SHA-512 of every file it reads. Nothing upstream is modified and nothing
// is carried in this repository. All four are MIT-licensed; none is stated by its authors to be audited.
import { readFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { posix } from 'node:path';
import { sha512Hex } from './lib.mjs';
import { unitPath as slhUnitPath } from './slh_impls.mjs';

import { SHA512_UPSTREAM } from './hbf_upstream.mjs';

export { HBF_PROBES, LEGACY_SETTINGS, SHA512_UPSTREAM } from './hbf_upstream.mjs';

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
