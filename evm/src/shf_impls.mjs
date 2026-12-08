// Stateful hash feasibility 01: where the pinned published sources live on disk, their import closure, and the pin
// check. Each upstream is a git checkout at one commit that the harness verifies, and every file read is pinned by
// its SHA-512 (lms-upstream.lock.json). Nothing upstream is modified and nothing is carried in this repository.
import { readFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { posix } from 'node:path';
import { sha512Hex } from './lib.mjs';
import { LMS_UPSTREAM } from './shf_upstream.mjs';

export { LMS_UPSTREAM, SHF_CONTRACTS, SHF_PROFILES } from './shf_upstream.mjs';

const IMPORT_RE = /^\s*import\s+(?:\{[\s\S]*?\}\s*from\s*|\*\s+as\s+\w+\s+from\s*|\w+\s+from\s*)?["']([^"']+)["']\s*;/gm;
const stripComments = (src) => src.replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/[^\n]*/g, '');

/** The checkout directory of one upstream under `roots.ext`. */
export const upstreamDir = (roots, key) => posix.join(roots.ext, `${LMS_UPSTREAM[key].directory}-${LMS_UPSTREAM[key].commit}`);

/** Where a source unit lives on disk: the published verifier by its prefix, the harness's own under the EVM directory. */
export function shfUnitPath(roots, unit) {
  const u = LMS_UPSTREAM.verifier;
  if (unit.startsWith(u.unitPrefix)) return posix.join(upstreamDir(roots, 'verifier'), unit.slice(u.unitPrefix.length));
  if (unit.startsWith('probe/')) return posix.join(roots.evm, unit);
  throw new Error(`no location for source unit ${unit}`);
}

/** The import closure of `entry`: { unit -> content }. A relative import stays inside its unit's namespace. */
export function shfClosure(roots, entry) {
  const sources = {};
  const queue = [entry];
  while (queue.length) {
    const unit = queue.shift();
    if (unit in sources) continue;
    const content = readFileSync(shfUnitPath(roots, unit), 'utf8');
    sources[unit] = content;
    for (const m of stripComments(content).matchAll(IMPORT_RE)) {
      const spec = m[1];
      queue.push(spec.startsWith('.') ? posix.normalize(posix.join(posix.dirname(unit), spec)) : spec);
    }
  }
  return sources;
}

/** SHA-512 of every upstream file the study reads, keyed `<directory>-<commit>/<path>`; each checkout at its pin. */
export function shfPinnedFiles(roots) {
  const out = {};
  for (const [key, u] of Object.entries(LMS_UPSTREAM)) {
    const dir = upstreamDir(roots, key);
    const head = execFileSync('git', ['-C', dir, 'rev-parse', 'HEAD']).toString().trim();
    if (head !== u.commit) throw new Error(`${dir} is at ${head}, not ${u.commit}`);
    const dirty = execFileSync('git', ['-C', dir, 'status', '--porcelain']).toString().trim();
    if (dirty) throw new Error(`${dir} has local changes`);
    for (const rel of [...u.files, ...u.records]) out[`${u.directory}-${u.commit}/${rel}`] = sha512Hex(readFileSync(posix.join(dir, rel)));
  }
  return Object.fromEntries(Object.keys(out).sort().map((k) => [k, out[k]]));
}

/** Refuse to measure anything unless every pinned file matches `lock` exactly. */
export function shfCheckPins(roots, lock) {
  const now = shfPinnedFiles(roots);
  const diffs = [...new Set([...Object.keys(lock.files), ...Object.keys(now)])].filter((k) => lock.files[k] !== now[k]);
  if (diffs.length) throw new Error(`upstream files differ from the pin lock: ${diffs.join(', ')}`);
  return now;
}

/** One pinned upstream file as bytes. */
export const readPinned = (roots, key, rel) => readFileSync(posix.join(upstreamDir(roots, key), rel));
