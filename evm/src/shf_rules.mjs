// The reading rules of stateful hash feasibility 01 (src/shf.mjs), kept free of imports so that they are tested
// offline (test/shf_rules.test.mjs): the shapes and sizes of LM-OTS, LMS and HSS values from the formulas of RFC 8554,
// how many hash-chain steps a verification walks for a given message digest, how a negative case is rebuilt from the
// valid vector it was derived from, and how the result of a call is classified.
//
// The rules that matter most:
//   - a gas figure is kept only with an accepted signature;
//   - a call that ends without a stated reason (out of gas, a failed precompile, an out-of-range read, a panic) gave
//     no verdict: it is never counted as a rejection and never as a pass;
//   - a refusal of the input's form is kept apart from a rejection by the signature check itself.

const isBytes = (x) => x instanceof Uint8Array;
const hexOf = (u8) => Array.from(u8, (b) => b.toString(16).padStart(2, '0')).join('');
const bytesOf = (h) => {
  const s = String(h).replace(/^0x/, '');
  if (s.length % 2 || /[^0-9a-fA-F]/.test(s)) throw new Error('bad hex');
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.slice(2 * i, 2 * i + 2), 16);
  return out;
};
const u32At = (u8, o) => {
  if (o + 4 > u8.length) throw new Error('read past the end');
  return ((u8[o] << 24) | (u8[o + 1] << 16) | (u8[o + 2] << 8) | u8[o + 3]) >>> 0;
};

/**
 * RFC 8554 Appendix B: for an n-byte digest read as w-bit digits, u digits of message, v digits of checksum, the
 * checksum's left shift ls, and p = u + v chains. The sum of the message digits' complements is at most (2^w - 1) u.
 */
export function otsShape(n, w) {
  if (![24, 32].includes(n) || ![1, 2, 4, 8].includes(w)) throw new Error(`no LM-OTS shape for n=${n}, w=${w}`);
  const u = Math.ceil((8 * n) / w);
  const maxSum = (2 ** w - 1) * u;
  const v = Math.ceil((Math.floor(Math.log2(maxSum)) + 1) / w);
  return { n, w, u, v, p: u + v, ls: 16 - v * w, maxSum };
}

/** The LM-OTS type codes of RFC 8554 section 4.1 (n = 32) and RFC 9858 (n = 24, SHA-256/192); SHA-256 only. */
export const LMOTS_TYPES = { 1: { n: 32, w: 1 }, 2: { n: 32, w: 2 }, 3: { n: 32, w: 4 }, 4: { n: 32, w: 8 }, 5: { n: 24, w: 1 }, 6: { n: 24, w: 2 }, 7: { n: 24, w: 4 }, 8: { n: 24, w: 8 } };
/** The LMS type codes of RFC 8554 section 5.1 (m = 32) and RFC 9858 (m = 24); SHA-256 only. */
export const LMS_TYPES = { 5: { m: 32, h: 5 }, 6: { m: 32, h: 10 }, 7: { m: 32, h: 15 }, 8: { m: 32, h: 20 }, 9: { m: 32, h: 25 }, 10: { m: 24, h: 5 }, 11: { m: 24, h: 10 }, 12: { m: 24, h: 15 }, 13: { m: 24, h: 20 }, 14: { m: 24, h: 25 } };

/** Bytes of an LMS public key, an LMS signature, and an HSS signature over `heights` (top first), all with one n and p. */
export const lmsPublicKeyBytes = (n) => 24 + n;
export const lmsSignatureBytes = (n, p, h) => 12 + n * (p + 1) + n * h;
export const hssPublicKeyBytes = (n) => 4 + lmsPublicKeyBytes(n);
export function hssSignatureBytes(n, p, heights) {
  if (!Array.isArray(heights) || heights.length < 1) throw new Error('an HSS key has at least one level');
  let total = 4 + lmsSignatureBytes(n, p, heights[heights.length - 1]);
  for (const h of heights.slice(0, -1)) total += lmsSignatureBytes(n, p, h) + lmsPublicKeyBytes(n);
  return total;
}

/** RFC 8554 section 3.1.3: the i-th w-bit digit of a byte string. */
export function coef(bytes, i, w) {
  if (!isBytes(bytes)) throw new Error('coef takes bytes');
  const at = Math.floor((i * w) / 8);
  if (at >= bytes.length) throw new Error('digit past the end');
  return (bytes[at] >> (8 - (w * (i % (8 / w)) + w))) & (2 ** w - 1);
}

/** RFC 8554 section 4.4: the p digits of Q || Cksm(Q) for an n-byte digest Q. */
export function otsDigits(Q, w) {
  if (!isBytes(Q)) throw new Error('a digest is bytes');
  const { u, p, ls } = otsShape(Q.length, w);
  let sum = 0;
  for (let i = 0; i < u; i++) sum += 2 ** w - 1 - coef(Q, i, w);
  const shifted = sum << ls;
  const both = new Uint8Array(Q.length + 2);
  both.set(Q);
  both[Q.length] = (shifted >> 8) & 0xff;
  both[Q.length + 1] = shifted & 0xff;
  const out = [];
  for (let i = 0; i < p; i++) out.push(coef(both, i, w));
  return out;
}

/** The hash-chain steps Algorithm 4b walks for digest Q: each chain from its digit to 2^w - 1. */
export const chainSteps = (Q, w) => otsDigits(Q, w).reduce((a, d) => a + (2 ** w - 1 - d), 0);

/**
 * The least and the most chain steps a verification can walk, over every digest: the message digits' complement sum
 * S takes every value from 0 to (2^w - 1) u, and the checksum digits follow from S alone.
 */
export function stepBounds(n, w) {
  const { v, ls, maxSum } = otsShape(n, w);
  let min = Infinity;
  let max = -Infinity;
  for (let S = 0; S <= maxSum; S++) {
    const shifted = S << ls;
    let steps = S;
    for (let j = 0; j < v; j++) steps += 2 ** w - 1 - ((shifted >> (16 - w * (j + 1))) & (2 ** w - 1));
    if (steps < min) min = steps;
    if (steps > max) max = steps;
  }
  return { min, max };
}

/** The fields of an LMS signature (RFC 8554 section 5.4), by its own type codes. Throws on a form it cannot read. */
export function parseLmsSignature(sig) {
  if (!isBytes(sig) || sig.length < 8) throw new Error('an LMS signature is at least 8 bytes');
  const q = u32At(sig, 0);
  const otsType = u32At(sig, 4);
  const ots = LMOTS_TYPES[otsType];
  if (!ots) throw new Error(`LM-OTS type ${otsType} is not a SHA-256 type`);
  const { n, w } = ots;
  const { p } = otsShape(n, w);
  const lmsType = u32At(sig, 8 + n + p * n);
  const lms = LMS_TYPES[lmsType];
  if (!lms) throw new Error(`LMS type ${lmsType} is not a SHA-256 type`);
  if (lms.m !== n) throw new Error('the two type codes have different digest lengths');
  if (sig.length !== lmsSignatureBytes(n, p, lms.h)) throw new Error('the signature length does not follow from its type codes');
  return { q, otsType, lmsType, n, w, p, h: lms.h, randomizer: sig.subarray(8, 8 + n) };
}

/** How many levels of the authentication path put the sibling on the left: the set bits of q below 2^h. */
export function rightTurns(q, h) {
  let k = 0;
  for (let i = 0; i < h; i++) k += (q >>> i) & 1;
  return k;
}

/**
 * What one LMS verification of `message` under the LMS public key `pk` walks (RFC 8554 Algorithm 6a): the shape named
 * by the signature's type codes, the leaf, the hash-chain steps of the digest Q = H(I || u32str(q) || 0x8181 || C ||
 * message), and the right turns of the path. `sha256` is the caller's SHA-256 (bytes to bytes): this module imports
 * nothing. Throws on an input it cannot read; nothing here decides whether a signature is valid.
 */
export function lmsFacts(pk, sig, message, sha256) {
  const s = parseLmsSignature(sig);
  if (!isBytes(pk) || pk.length !== lmsPublicKeyBytes(s.n)) throw new Error('the key length does not follow from the signature type codes');
  if (!isBytes(message)) throw new Error('a message is bytes');
  const input = new Uint8Array(22 + s.n + message.length);
  input.set(pk.subarray(8, 24), 0);
  input.set(sig.subarray(0, 4), 16);
  input[20] = 0x81;
  input[21] = 0x81;
  input.set(s.randomizer, 22);
  input.set(message, 22 + s.n);
  const Q = sha256(input).subarray(0, s.n);
  return { n: s.n, w: s.w, p: s.p, h: s.h, q: s.q, steps: chainSteps(Q, s.w), rightTurns: rightTurns(s.q, s.h), digest: hexOf(Q) };
}

/**
 * The levels of an HSS input (RFC 8554 section 6.2), top first, each read as the LMS verification it is: an upper
 * level's message is the public key of the tree below it.
 */
export function hssFacts(pk, sig, message, sha256) {
  if (!isBytes(pk) || !isBytes(sig) || pk.length < 4 || sig.length < 4) throw new Error('an HSS key and signature start with a level count');
  const upper = u32At(sig, 0);
  if (u32At(pk, 0) !== upper + 1 || upper > 7) throw new Error('the signature and the key state different numbers of levels');
  const levels = [];
  let key = pk.subarray(4);
  let at = 4;
  for (let i = 0; i < upper; i++) {
    const ots = LMOTS_TYPES[u32At(sig, at + 4)];
    if (!ots) throw new Error('an upper level has no SHA-256 one-time type');
    const { p } = otsShape(ots.n, ots.w);
    const lms = LMS_TYPES[u32At(sig, at + 8 + ots.n + p * ots.n)];
    if (!lms) throw new Error('an upper level has no SHA-256 tree type');
    const end = at + lmsSignatureBytes(ots.n, p, lms.h);
    const childType = LMS_TYPES[u32At(sig, end)];
    if (!childType) throw new Error('a lower public key has no SHA-256 tree type');
    const child = sig.subarray(end, end + lmsPublicKeyBytes(childType.m));
    if (child.length !== lmsPublicKeyBytes(childType.m)) throw new Error('a lower public key is cut short');
    levels.push(lmsFacts(key, sig.subarray(at, end), child, sha256));
    key = child;
    at = end + child.length;
  }
  levels.push(lmsFacts(key, sig.subarray(at), message, sha256));
  return levels;
}

/** Rebuild a negative case's part from the valid vector's: keep a prefix, overwrite runs, append. */
export function applyPatch(base, patch) {
  if (!isBytes(base)) throw new Error('a patch applies to bytes');
  if (patch === undefined || patch === null) return base.slice();
  const keep = Number(patch.keep);
  if (!Number.isSafeInteger(keep) || keep < 0 || keep > base.length) throw new Error('bad keep');
  const tail = bytesOf(patch.append ?? '');
  const out = new Uint8Array(keep + tail.length);
  out.set(base.subarray(0, keep));
  for (const [at, h] of patch.set ?? []) {
    const run = bytesOf(h);
    const o = Number(at);
    if (!Number.isSafeInteger(o) || o < 0 || o + run.length > keep) throw new Error('a run falls outside the kept prefix');
    out.set(run, o);
  }
  out.set(tail, keep);
  return out;
}

const ERROR_SELECTOR = '08c379a0'; // Error(string)
const PANIC_SELECTOR = '4e487b71'; // Panic(uint256)
/** Revert reasons of the measured verifiers that state the signature check itself failed. */
export const REJECT_REASONS = ['sig', 'hss top'];
/** Revert reasons that refuse the form of the input before or instead of a signature check. */
export const REFUSE_REASONS = ['len', 'hdr', 'hss', 'lms type', 'ots type', 'ots', 'lms', 'q'];

/** What a failed call returned: { kind: 'reason', reason } | { kind: 'panic', code } | { kind: 'empty' } | { kind: 'other' }. */
export function decodeRevert(retHex) {
  const h = String(retHex ?? '').replace(/^0x/, '').toLowerCase();
  if (h.length === 0) return { kind: 'empty' };
  if (h.startsWith(ERROR_SELECTOR) && h.length >= 8 + 128) {
    // the whole ABI encoding or nothing: offset 32, a length, and the text padded to whole words
    const len = parseInt(h.slice(8 + 64, 8 + 128), 16);
    if (parseInt(h.slice(8, 8 + 64), 16) !== 32 || !Number.isSafeInteger(len) || h.length !== 8 + 128 + 64 * Math.ceil(len / 32)) return { kind: 'other' };
    const body = h.slice(8 + 128, 8 + 128 + 2 * len);
    const reason = Array.from(bytesOf(body), (b) => (b >= 0x20 && b <= 0x7e ? String.fromCharCode(b) : '?')).join('');
    return { kind: 'reason', reason };
  }
  if (h.startsWith(PANIC_SELECTOR) && h.length === 8 + 64) return { kind: 'panic', code: parseInt(h.slice(8), 16) };
  return { kind: 'other' };
}

/**
 * One call of a verifier's published entry point. `call` is { ok, ret }: whether the call succeeded and the bytes it
 * returned, as hex. Returns { outcome, detail } with outcome one of
 *   ACCEPT      the call succeeded and returned the 32-byte value 1;
 *   REJECT      it reverted stating that a signature check failed;
 *   REFUSE      it reverted stating that the input's form is not one it takes;
 *   NO_VERDICT  it ended without a stated reason, or with a panic, or returned something else.
 */
export function classifyEntry(call) {
  if (!call || typeof call.ok !== 'boolean') throw new Error('a call result has ok and ret');
  const h = String(call.ret ?? '').replace(/^0x/, '').toLowerCase();
  if (call.ok) return h === '1'.padStart(64, '0') ? { outcome: 'ACCEPT', detail: 'returned 1' } : { outcome: 'NO_VERDICT', detail: 'succeeded with an unexpected return value' };
  const r = decodeRevert(h);
  if (r.kind === 'reason' && REJECT_REASONS.includes(r.reason)) return { outcome: 'REJECT', detail: r.reason };
  if (r.kind === 'reason' && REFUSE_REASONS.includes(r.reason)) return { outcome: 'REFUSE', detail: r.reason };
  if (r.kind === 'reason') return { outcome: 'NO_VERDICT', detail: `unlisted reason ${r.reason}` };
  if (r.kind === 'panic') return { outcome: 'NO_VERDICT', detail: `panic 0x${r.code.toString(16)}` };
  if (r.kind === 'empty') return { outcome: 'NO_VERDICT', detail: 'no return data' };
  return { outcome: 'NO_VERDICT', detail: 'unreadable return data' };
}

/**
 * One call of the whole-message probe, which returns the library function's own boolean. `call` is { ok, ret } of
 * the outer call and `verdict` the decoded boolean when the call succeeded.
 */
export function classifyProbe(call, verdict) {
  if (!call || typeof call.ok !== 'boolean') throw new Error('a call result has ok and ret');
  if (call.ok) {
    if (typeof verdict !== 'boolean') throw new Error('a successful probe call carries a boolean');
    return verdict ? { outcome: 'ACCEPT', detail: 'returned true' } : { outcome: 'REJECT', detail: 'returned false' };
  }
  const entry = classifyEntry({ ok: false, ret: call.ret });
  return entry;
}

/** A negative case is consistent with any outcome but ACCEPT; a valid one only with ACCEPT. */
export function consistent(expected, outcome) {
  if (expected === 'ACCEPT') return outcome === 'ACCEPT';
  if (expected === 'NOT_ACCEPT') return outcome !== 'ACCEPT';
  if (expected === 'RECORDED') return true;
  throw new Error(`unknown expectation ${expected}`);
}

export const _internal = { hexOf, bytesOf, u32At };
