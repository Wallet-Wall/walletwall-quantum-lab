// Shared helpers of the verifier-economics harness: byte/hex conversion, digests, the EVM intrinsic-gas arithmetic
// of the rules in force (EIP-2028 calldata pricing, EIP-7623 calldata floor, EIP-3860 initcode words), statistics,
// and the record writer (number-free, sorted, compact JSON + LF: the lab's record convention).
import { createHash } from 'node:crypto';
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';
import { keccak_256 } from '@noble/hashes/sha3.js';

export const hex = (u8) => Buffer.from(u8).toString('hex');
export const unhex = (h) => Uint8Array.from(Buffer.from(String(h).replace(/^0x/, ''), 'hex'));
export const with0x = (h) => (String(h).startsWith('0x') ? String(h) : '0x' + h);
export const byteLength = (h) => String(h).replace(/^0x/, '').length / 2;
export const sha512Hex = (data) => createHash('sha512').update(data).digest('hex');
export const sha256Hex = (data) => createHash('sha256').update(data).digest('hex');
export const keccakHex = (u8) => '0x' + hex(keccak_256(u8));
export const ascii = (s) => Uint8Array.from(Buffer.from(s, 'ascii'));
export const concat = (...parts) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
};

/** EIP-7825 (Osaka): the most gas one transaction may carry. */
export const TX_GAS_CAP = 16_777_216;
/** EIP-170: deployed runtime size limit; EIP-3860: initcode size limit (2x). */
export const MAX_RUNTIME = 24_576;
export const MAX_INITCODE = 49_152;

/** Zero and non-zero byte counts of a byte string. */
export function byteCounts(u8) {
  let zero = 0;
  for (const b of u8) if (b === 0) zero++;
  return { zero, nonzero: u8.length - zero };
}

/**
 * Intrinsic gas of a non-creation transaction carrying `data` under the rules in force (Prague/Osaka):
 *   tokens = zero + 4 * nonzero (EIP-7623); standard = 21000 + 4 * tokens (= EIP-2028's 4/16 per byte);
 *   floor = 21000 + 10 * tokens (EIP-7623). gasUsed = max(standard + execution, floor).
 */
export function calldataGas(u8) {
  const { zero, nonzero } = byteCounts(u8);
  const tokens = zero + 4 * nonzero;
  return { bytes: u8.length, zero, nonzero, tokens, standard: 21_000 + 4 * tokens, floor: 21_000 + 10 * tokens };
}

/** min, max, mean (rounded half up), n, and the exact sum, of a list of integers. */
export function stats(xs) {
  if (xs.length === 0) throw new Error('stats of an empty list');
  const sum = xs.reduce((a, b) => a + b, 0);
  return { n: xs.length, min: Math.min(...xs), max: Math.max(...xs), mean: Math.floor((2 * sum + xs.length) / (2 * xs.length)), sum };
}

/** Deep copy with every number turned into its decimal string; non-integers are refused. */
export function numberFree(v, path = '$') {
  if (typeof v === 'number') {
    if (!Number.isSafeInteger(v)) throw new Error(`${path}: non-integer or unsafe number ${v}`);
    return String(v);
  }
  if (typeof v === 'bigint') return v.toString();
  if (Array.isArray(v)) return v.map((x, i) => numberFree(x, `${path}[${i}]`));
  if (v && typeof v === 'object') {
    const out = {};
    for (const k of Object.keys(v).sort()) out[k] = numberFree(v[k], `${path}.${k}`);
    return out;
  }
  return v;
}

/** Write a record: number-free, keys sorted, compact, ASCII-only, LF-terminated. Returns the text's SHA-512. */
export function writeRecord(path, obj) {
  const text = JSON.stringify(numberFree(obj)) + '\n';
  if (/[^\x00-\x7f]/.test(text)) throw new Error(`${path}: non-ASCII content`);
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, text);
  return sha512Hex(text);
}

/** A ratio as a decimal string with `digits` fraction digits (round half up), from integers only. */
export function ratio(num, den, digits = 3) {
  const scale = 10n ** BigInt(digits);
  const q = (BigInt(num) * scale * 2n + BigInt(den)) / (2n * BigInt(den));
  const s = q.toString().padStart(digits + 1, '0');
  return `${s.slice(0, -digits)}.${s.slice(-digits)}`;
}
