// Measurement inputs. All synthetic and public:
//   - the published AM-1 vectors (tests/vectors/authorization): 11 ML-DSA-65 signatures by key K-1 over 371-byte
//     messages under the three class contexts;
//   - K-1 and K-2 re-derived from their published seeds with @noble/post-quantum (must equal the published key);
//   - one synthetic ML-DSA-87 key pair (and a second for the cross-key case) from labelled seeds, signing the same 11
//     message byte strings under the same class contexts (the AM-1 profile names ML-DSA-65; the 87 rows measure cost
//     at the same message and context lengths, they are not profile instances);
//   - a message-length sweep across SHAKE256 block boundaries, signed by K-1 and by the 87 key;
//   - ordinary invalid inputs derived from one valid vector.
// Every signature used is checked with @noble/post-quantum before it is measured.
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { shake256 } from '@noble/hashes/sha3.js';
import { ascii, hex, unhex } from './lib.mjs';

export const KEY_LABEL_AM1 = 'walletwall.quantum-lab/authz/1/synthetic-key/';
export const KEY_LABEL_87 = 'walletwall.quantum-lab/verifier-economics-01/synthetic-key/ML-DSA-87/';
export const SWEEP_LABEL = 'walletwall.quantum-lab/verifier-economics-01/sweep-message';
/** Message lengths placing tr || 0x00 || 44 || ctx(44) || M (110 + L bytes) on both sides of each 136-byte block edge. */
export const SWEEP_LENGTHS = [0, 25, 26, 161, 162, 297, 298, 371, 433, 434, 1024];

const CLASS_OF = { A: 'AUTHORIZATION', M: 'MIGRATION', R: 'RECOVERY' };
const SCHEMES = { 'ML-DSA-65': ml_dsa65, 'ML-DSA-87': ml_dsa87 };

export const seed32 = (label) => shake256(ascii(label), { dkLen: 32 });
export const keygen = (parameterSet, seed) => SCHEMES[parameterSet].keygen(seed);
export const signDet = (parameterSet, sk, msg, context) =>
  SCHEMES[parameterSet].sign(msg, sk, { context, extraEntropy: false });
export function nobleVerdict(parameterSet, sig, msg, pk, context) {
  try {
    return SCHEMES[parameterSet].verify(sig, msg, pk, { context }) ? 'ACCEPT' : 'REJECT';
  } catch {
    return 'THROW';
  }
}

export function loadAm1(repoRoot) {
  const dir = join(repoRoot, 'tests', 'vectors', 'authorization');
  const validText = readFileSync(join(dir, 'valid.json'));
  const sigText = readFileSync(join(dir, 'signatures.json'));
  const valid = JSON.parse(validText.toString('utf8'));
  const sigs = JSON.parse(sigText.toString('utf8'));
  if (sigs.parameterSet !== 'ML-DSA-65') throw new Error('AM-1 signatures are not ML-DSA-65');
  const byId = new Map(valid.vectors.map((v) => [v.id, v]));
  const vectors = sigs.vectors.map((s) => {
    const v = byId.get(s.id);
    if (!v) throw new Error(`no message for ${s.id}`);
    const cls = CLASS_OF[s.id[0]];
    if (v.context !== valid.contexts[cls]) throw new Error(`${s.id}: context ${v.context} is not the ${cls} context`);
    const message = unhex(v.message);
    if (message.length !== 371) throw new Error(`${s.id}: message is ${message.length} bytes`);
    return { id: s.id, cls, context: ascii(v.context), message, signature: unhex(s.signature) };
  });
  return { pk: unhex(sigs.publicKey), vectors, files: { 'valid.json': validText, 'signatures.json': sigText } };
}

/** Everything the campaign measures, built once and checked with noble. */
export function buildInputs(repoRoot) {
  const am1 = loadAm1(repoRoot);
  const k1 = keygen('ML-DSA-65', seed32(KEY_LABEL_AM1 + '1'));
  if (hex(k1.publicKey) !== hex(am1.pk)) throw new Error('K-1 re-derived by noble differs from the published key');
  const k2 = keygen('ML-DSA-65', seed32(KEY_LABEL_AM1 + '2'));
  const e1 = keygen('ML-DSA-87', seed32(KEY_LABEL_87 + '1'));
  const e2 = keygen('ML-DSA-87', seed32(KEY_LABEL_87 + '2'));
  const keys = {
    'ML-DSA-65': { main: k1, cross: k2, mainLabel: 'K-1 (AM-1 published seed 1)', crossLabel: 'K-2 (AM-1 published seed 2)' },
    'ML-DSA-87': { main: e1, cross: e2, mainLabel: KEY_LABEL_87 + '1', crossLabel: KEY_LABEL_87 + '2' },
  };

  // the 11 AM-1 vectors per parameter set; for ML-DSA-65 the published signatures, re-signed by noble as a check
  const am1Vectors = {};
  const checks = [];
  for (const ps of ['ML-DSA-65', 'ML-DSA-87']) {
    am1Vectors[ps] = am1.vectors.map((v) => {
      const signature = signDet(ps, keys[ps].main.secretKey, v.message, v.context);
      if (ps === 'ML-DSA-65' && hex(signature) !== hex(v.signature)) {
        throw new Error(`${v.id}: noble's deterministic signature differs from the published one`);
      }
      const verdict = nobleVerdict(ps, signature, v.message, keys[ps].main.publicKey, v.context);
      checks.push({ parameterSet: ps, id: v.id, noble: verdict });
      if (verdict !== 'ACCEPT') throw new Error(`${ps} ${v.id}: noble does not accept`);
      return { ...v, signature };
    });
  }

  // the message-length sweep under the AUTHORIZATION context
  const ctxA = am1.vectors.find((v) => v.cls === 'AUTHORIZATION').context;
  const stream = shake256(ascii(SWEEP_LABEL), { dkLen: Math.max(...SWEEP_LENGTHS) });
  const sweep = {};
  for (const ps of ['ML-DSA-65', 'ML-DSA-87']) {
    sweep[ps] = SWEEP_LENGTHS.map((L) => {
      const message = stream.slice(0, L);
      const signature = signDet(ps, keys[ps].main.secretKey, message, ctxA);
      const verdict = nobleVerdict(ps, signature, message, keys[ps].main.publicKey, ctxA);
      checks.push({ parameterSet: ps, id: `SWEEP-${L}`, noble: verdict });
      if (verdict !== 'ACCEPT') throw new Error(`${ps} sweep ${L}: noble does not accept`);
      return { id: `SWEEP-${L}`, length: L, message, context: ctxA, signature };
    });
  }

  // ordinary invalid inputs derived from A-TRANSFER-NATIVE (the expected noble verdict of each is recorded)
  const negatives = {};
  for (const ps of ['ML-DSA-65', 'ML-DSA-87']) {
    const base = am1Vectors[ps][0];
    const omega = ps === 'ML-DSA-65' ? 55 : 75;
    const ct = ps === 'ML-DSA-65' ? 48 : 64;
    const flip = (u8, i, bit = 1) => {
      const c = Uint8Array.from(u8);
      c[i] ^= bit;
      return c;
    };
    const cross = signDet(ps, keys[ps].cross.secretKey, base.message, base.context);
    const otherCtx = am1.vectors.find((v) => v.cls === 'MIGRATION').context;
    const zHigh = Uint8Array.from(base.signature);
    zHigh[ct] = 0xff; // first z coefficient field = 2^20 - 1, i.e. z = -(2^19 - 1): outside the norm bound
    zHigh[ct + 1] = 0xff;
    zHigh[ct + 2] |= 0x0f;
    const hintOver = Uint8Array.from(base.signature);
    hintOver[hintOver.length - 1] = omega + 1; // last cumulative hint count above omega
    const cases = [
      { id: 'R-MESSAGE-BIT', expect: 'REJECT', what: 'one bit of the signed message flipped (byte 200)', message: flip(base.message, 200) },
      { id: 'R-CONTEXT-CLASS', expect: 'REJECT', what: 'AUTHORIZATION signature checked under the MIGRATION context', context: otherCtx },
      { id: 'R-CTILDE-BIT', expect: 'REJECT', what: 'one bit of c~ flipped (byte 0)', signature: flip(base.signature, 0) },
      { id: 'R-OTHER-KEY', expect: 'REJECT', what: 'valid signature by another key over the same message and context', signature: cross },
      { id: 'R-Z-NORM', expect: 'REJECT', what: 'first z coefficient set outside the norm bound', signature: zHigh },
      { id: 'R-HINT-COUNT', expect: 'REJECT', what: 'last cumulative hint count set to omega + 1', signature: hintOver },
      { id: 'R-SIG-SHORT', expect: 'REVERT_OR_REJECT', what: 'signature one byte short', signature: base.signature.slice(0, -1) },
      { id: 'R-CONTEXT-256', expect: 'REVERT_OR_REJECT', what: 'context of 256 bytes (FIPS 204 allows at most 255)', context: new Uint8Array(256).fill(0x61) },
    ];
    negatives[ps] = cases.map((c) => {
      const v = { id: c.id, expect: c.expect, what: c.what, message: c.message ?? base.message, context: c.context ?? base.context, signature: c.signature ?? base.signature };
      v.noble = c.id === 'R-CONTEXT-256' ? 'THROW_EXPECTED' : nobleVerdict(ps, v.signature, v.message, keys[ps].main.publicKey, v.context);
      if (c.expect === 'REJECT' && v.noble !== 'REJECT') throw new Error(`${ps} ${c.id}: noble verdict ${v.noble}`);
      return v;
    });
  }

  return { am1, keys, am1Vectors, sweep, negatives, checks };
}

/** The vendor's own key expansion (its js module at the pinned commit), returning the verifier's key argument. */
export async function vendorExpand(worktree, impl, publicKey) {
  const mod = await import(`${worktree}/${impl.js}`);
  const fn = impl.parameterSet === 'ML-DSA-87' ? mod.publicKeyToBlob87 : mod.publicKeyToBlob65;
  return unhex(fn(publicKey));
}
