// Verifier regression: the parts of the runner that need nothing installed (suite reading, subject checkouts, the
// patches of the defective controls, the reading of a forwarded call's result). Import-free apart from Node.js
// built-ins, so that evm/test/vreg_rules.test.mjs runs in CI without the harness's packages.
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';

export const sha512Hex = (data) => createHash('sha512').update(data).digest('hex');

/** A forwarded call that fails with no return data after using all but this much of the 63/64 it was given ran out
 *  of gas (EIP-150). The same margin as EVM ML-DSA conformance 01 (evm/src/emc.mjs). */
export const OUT_OF_GAS_MARGIN = 20_000;
/** The gas every eth_call carries: the EIP-7825 cap. */
export const CALL_GAS = 16_777_216;

export const ROLES = ['baseline-replay', 'candidate', 'control'];

/** Read and check a suite definition (experiments/<id>/suite.json). Throws on anything the runner cannot use. */
export function loadSuite(path) {
  const suite = JSON.parse(readFileSync(path, 'utf8'));
  if (suite.schema !== 'walletwall.quantum-lab/verifier-regression/suite.v1') throw new Error(`unknown suite schema ${suite.schema}`);
  const ids = new Set();
  for (const s of suite.subjects) {
    if (ids.has(s.id)) throw new Error(`duplicate subject ${s.id}`);
    if (!['baseline-replay', 'candidate'].includes(s.role)) throw new Error(`${s.id}: role ${s.role} is not allowed in a suite`);
    if (!/^[0-9a-f]{40}$/.test(s.commit)) throw new Error(`${s.id}: commit must be 40 hex digits`);
    if (!suite.baseline.lineages.includes(s.lineage)) throw new Error(`${s.id}: lineage ${s.lineage} is not a baseline lineage`);
    if (!['true', 'false'].includes(s.interface?.context)) throw new Error(`${s.id}: interface.context must be "true" or "false"`);
    if (s.previous !== undefined) {
      const p = suite.subjects.find((x) => x.id === s.previous);
      if (!p || !ids.has(p.id) || p.role !== 'candidate' || p.lineage !== s.lineage || s.role !== 'candidate') {
        throw new Error(`${s.id}: previous must name an earlier candidate of the same lineage`);
      }
    }
    ids.add(s.id);
  }
  for (const l of suite.baseline.lineages) {
    if (!suite.subjects.some((s) => s.role === 'baseline-replay' && s.lineage === l)) throw new Error(`lineage ${l} has no baseline replay`);
  }
  return suite;
}

/** Controls: deliberately defective variants of one suite subject. */
export function loadControls(path, suite) {
  const doc = JSON.parse(readFileSync(path, 'utf8'));
  if (doc.schema !== 'walletwall.quantum-lab/verifier-regression/controls.v1') throw new Error(`unknown controls schema ${doc.schema}`);
  const ids = new Set();
  for (const c of doc.controls) {
    if (ids.has(c.id)) throw new Error(`duplicate control ${c.id}`);
    ids.add(c.id);
    const base = suite.subjects.find((s) => s.id === c.base);
    if (!base || base.role !== 'candidate') throw new Error(`${c.id}: base ${c.base} is not a candidate subject`);
    if (!['source-patch', 'adapter'].includes(c.kind)) throw new Error(`${c.id}: unknown kind ${c.kind}`);
    if (c.kind === 'source-patch' && !(c.patches?.length > 0)) throw new Error(`${c.id}: a source patch needs patches`);
    for (const p of c.patches ?? []) {
      if (!/^[0-9a-f]{128}$/.test(p.fileSha512 ?? '')) throw new Error(`${c.id}: every patch names the SHA-512 of the file it changes`);
    }
    if (c.kind === 'adapter' && !c.adapter) throw new Error(`${c.id}: an adapter control needs an adapter`);
    if (!(c.expect?.length > 0)) throw new Error(`${c.id}: no expected detection`);
  }
  return doc;
}

/** The checkout of one subject's commit under the upstream root (the lane fetches each commit as z-<first 8>). */
export const checkoutOf = (root, subject) => `${root}/z-${subject.commit.slice(0, 8)}`;

/** The control subject: the base subject with the control's adapter overrides (interface only). */
export function controlSubject(base, control) {
  return {
    ...base,
    id: control.id,
    role: 'control',
    interface: { ...base.interface, ...(control.kind === 'adapter' ? control.adapter.interface ?? {} : {}) },
  };
}

/**
 * Apply a control's patches to compiler input sources (unit -> content), never to a file. Each `find` must occur
 * exactly once in its unit. Returns the patched sources and, per patch, the digests before and after.
 */
export function applyPatches(sources, patches) {
  const out = { ...sources };
  const applied = [];
  for (const p of patches) {
    if (!(p.file in out)) throw new Error(`patch target ${p.file} is not in the compiled sources`);
    const before = out[p.file];
    // every patch names the file as pinned, before any patch: a later patch of the same file is checked the same way
    if (p.fileSha512 !== undefined && p.fileSha512 !== sha512Hex(sources[p.file])) {
      throw new Error(`patch target ${p.file} is not the file the patch was written for (SHA-512 differs)`);
    }
    const n = before.split(p.find).length - 1;
    if (n !== 1) throw new Error(`patch for ${p.file} matches ${n} times, not once`);
    if (p.replace === p.find) throw new Error(`patch for ${p.file} changes nothing`);
    const after = before.replace(p.find, () => p.replace);
    out[p.file] = after;
    applied.push({ file: p.file, beforeSha512: sha512Hex(before), afterSha512: sha512Hex(after) });
  }
  return { sources: out, applied };
}

/** Read a forwarded call's [success, returnData, gasUsed, gasAvailable] as an outcome (the rule of emc.mjs). */
export function readForwarded([success, ret, gas, available], parseErrorName = () => null) {
  const g = Number(gas);
  if (!success && ret === '0x' && g + OUT_OF_GAS_MARGIN >= Math.floor((Number(available) * 63) / 64)) {
    return { outcome: 'NO_VERDICT', detail: 'out of gas in the forwarded call', gas: g };
  }
  if (!success) {
    let detail = ret.slice(0, 10);
    try {
      detail = parseErrorName(ret) ?? detail;
    } catch {
      /* keep the selector */
    }
    return { outcome: 'REVERT', detail, gas: g };
  }
  const body = ret.replace(/^0x/, '');
  if (body.length !== 64) return { outcome: 'UNEXPECTED', detail: ret.slice(0, 10), gas: g };
  const word = BigInt(ret);
  if (word > 1n) return { outcome: 'UNEXPECTED', detail: ret.slice(0, 18), gas: g };
  return { outcome: word === 1n ? 'ACCEPT' : 'REJECT', detail: word === 1n ? 'true' : 'false', gas: g };
}

/** Read a call made with an exact gas stipend: [success, returnData, gasUsed]. */
export function readStipend([success, ret, gas], stipend) {
  const g = Number(gas);
  if (!success && ret === '0x' && g + OUT_OF_GAS_MARGIN >= Number(stipend)) return { outcome: 'NO_VERDICT', gas: g };
  if (!success) return { outcome: 'REVERT', detail: ret.slice(0, 10), gas: g };
  const body = ret.replace(/^0x/, '');
  if (body.length !== 64 || BigInt(ret) > 1n) return { outcome: 'UNEXPECTED', detail: ret.slice(0, 18), gas: g };
  return { outcome: BigInt(ret) === 1n ? 'ACCEPT' : 'REJECT', gas: g };
}

/** The return data of a direct call read with the shape rules of readForwarded: one 32-byte word, 0 or 1. */
export function readDirect(ret) {
  const body = String(ret).replace(/^0x/, '');
  if (body.length !== 64) return { outcome: 'UNEXPECTED', detail: String(ret).slice(0, 18) };
  const word = BigInt('0x' + body);
  if (word > 1n) return { outcome: 'UNEXPECTED', detail: String(ret).slice(0, 18) };
  return { outcome: word === 1n ? 'ACCEPT' : 'REJECT', detail: word === 1n ? 'true' : 'false' };
}

/** What an error thrown by a direct eth_call means: out of gas (no verdict), an EVM revert (a refusal), or anything
 *  else (the harness cannot read an answer). */
export function classifyCallError(e) {
  const msg = String(e?.message ?? e);
  if (/out of gas/i.test(msg)) return { outcome: 'NO_VERDICT', detail: 'out of gas' };
  // a revert only when the node says so: a call exception, or its "execution reverted" message; anything else is the
  // harness failing, never a refusal
  if (e?.code === 'CALL_EXCEPTION' || /\bexecution reverted\b/i.test(msg)) return { outcome: 'REVERT', detail: msg.split('\n')[0].slice(0, 120) };
  return { outcome: 'HARNESS_ERROR', detail: msg.split('\n')[0].slice(0, 120) };
}

/** FIPS 204 public key sizes. A vendor key preparation may refuse a key only of another size; refusing a key of the
 *  right size is the harness's or the vendor's failure, never a refusal of an invalid input. */
export const PK_BYTES = { 'ML-DSA-65': 1952, 'ML-DSA-87': 2592 };
export const keyRefusalOutcome = (parameterSet, pkBytes) => (pkBytes === PK_BYTES[parameterSet] ? 'HARNESS_ERROR' : 'KEY_REFUSED');

/** The canonical signature a subject's interface names, as in a compiled ABI's method identifiers. */
export const hasFunction = (methodIdentifiers, signature) => Object.prototype.hasOwnProperty.call(methodIdentifiers, signature);

const JS_IMPORT_RE = /^\s*import\s+(?:[\s\S]*?\s+from\s+)?["'](\.{1,2}\/[^"']+)["']\s*;?/gm;

/** The relative import closure of a vendor JavaScript module (package imports are the harness's, pinned by its
 *  lockfile), as repository paths in discovery order. */
export function jsImportClosure(root, entry) {
  const seen = [];
  const queue = [entry];
  while (queue.length) {
    const rel = queue.shift();
    if (seen.includes(rel)) continue;
    seen.push(rel);
    const text = readFileSync(`${root}/${rel}`, 'utf8');
    for (const m of text.matchAll(JS_IMPORT_RE)) {
      const parts = rel.split('/').slice(0, -1);
      for (const seg of m[1].split('/')) {
        if (seg === '..') parts.pop();
        else if (seg !== '.') parts.push(seg);
      }
      queue.push(parts.join('/'));
    }
  }
  return seen;
}

/** The stipends of a gas-boundary sweep around its two thresholds: `below` points from half the response threshold up
 *  to it, `between` points from the response threshold up to the answer threshold (where a build may refuse), and
 *  `above` points from the answer threshold up to `top`. */
export function sweepPlan(response, answer, top, below = 8, between = 16, above = 6) {
  const pts = new Set();
  const spread = (lo, hi, n) => {
    for (let i = 0; i < n; i++) pts.add(lo + Math.floor(((hi - lo) * i) / Math.max(1, n)));
  };
  spread(Math.floor(response / 2), response, below);
  spread(response, answer, between);
  for (let i = 1; i <= above; i++) pts.add(answer + Math.max(1, Math.floor(((top - answer) * i) / above)));
  pts.add(response - 1);
  pts.add(answer - 1);
  return [...pts].filter((x) => x > 0 && x <= top).sort((a, b) => a - b);
}

/** Binary search over (lo, hi], given pred(hi) true: returns an x with pred(x) true and pred(x - 1) false (x - 1 = lo
 *  is never evaluated). If pred is monotone (false then true), x is the least such x; otherwise it is one place where
 *  pred changes, not necessarily the least. */
export async function leastSuch(lo, hi, pred) {
  while (hi - lo > 1) {
    const mid = Math.floor((lo + hi) / 2);
    if (await pred(mid)) hi = mid;
    else lo = mid;
  }
  return hi;
}
