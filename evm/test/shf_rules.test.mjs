// Offline tests of the reading rules of stateful hash feasibility 01 (src/shf_rules.mjs) and of the pin list of the
// published sources (src/shf_upstream.mjs against lms-upstream.lock.json). No simulated EVM, no network, no compiler,
// and no installed package: both modules under test are free of imports.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import {
  LMOTS_TYPES, LMS_TYPES, REFUSE_REASONS, REJECT_REASONS, applyPatch, chainSteps, classifyEntry, classifyProbe, coef, consistent, decodeRevert,
  hssFacts, hssPublicKeyBytes, hssSignatureBytes, lmsFacts, lmsPublicKeyBytes, lmsSignatureBytes, otsDigits, otsShape, parseLmsSignature, rightTurns, stepBounds,
} from '../src/shf_rules.mjs';
import { LMS_UPSTREAM, SHF_CONTRACTS, SHF_PROFILES } from '../src/shf_upstream.mjs';

const lock = JSON.parse(readFileSync(new URL('../lms-upstream.lock.json', import.meta.url), 'utf8'));
const hex = (u8) => Buffer.from(u8).toString('hex');
/** The return data of `revert(reason)`: Error(string), ABI-encoded. */
const errorData = (reason) => '0x08c379a0' + (32).toString(16).padStart(64, '0') + reason.length.toString(16).padStart(64, '0') + Buffer.from(reason, 'ascii').toString('hex').padEnd(64, '0');
const u32 = (v) => Uint8Array.of((v >>> 24) & 0xff, (v >>> 16) & 0xff, (v >>> 8) & 0xff, v & 0xff);

test('the LM-OTS shapes follow from the formulas and equal the published tables', () => {
  // RFC 8554 Table 1 (n = 32) and RFC 9858 Table 1 (n = 24): w, p, ls
  const table = { 32: [[1, 265, 7], [2, 133, 6], [4, 67, 4], [8, 34, 0]], 24: [[1, 200, 8], [2, 101, 6], [4, 51, 4], [8, 26, 0]] };
  for (const n of [32, 24]) {
    for (const [w, p, ls] of table[n]) {
      const s = otsShape(n, w);
      assert.deepEqual([s.p, s.ls], [p, ls], `n=${n} w=${w}`);
      assert.equal(s.u, (8 * n) / w);
      assert.equal(s.v * w + s.ls, 16, 'the checksum digits and the shift fill sixteen bits');
    }
  }
  assert.throws(() => otsShape(16, 4));
  assert.throws(() => otsShape(32, 3));
  // every type code names a shape, and the two tables pair up by digest length
  assert.deepEqual(Object.keys(LMOTS_TYPES).map(Number), [1, 2, 3, 4, 5, 6, 7, 8]);
  assert.deepEqual(Object.keys(LMS_TYPES).map(Number), [5, 6, 7, 8, 9, 10, 11, 12, 13, 14]);
  assert.deepEqual(Object.values(LMS_TYPES).map((t) => t.h), [5, 10, 15, 20, 25, 5, 10, 15, 20, 25]);
});

test('sizes of keys and signatures, against figures published elsewhere', () => {
  assert.equal(lmsPublicKeyBytes(32), 56);
  assert.equal(lmsPublicKeyBytes(24), 48);
  assert.equal(hssPublicKeyBytes(32), 60);
  // RFC 8554 Table 1: an LM-OTS signature is 4 + n (p + 1) bytes: 8516, 4292, 2180, 1124 for n = 32
  for (const [w, bytes] of [[1, 8516], [2, 4292], [4, 2180], [8, 1124]]) assert.equal(4 + 32 * (otsShape(32, w).p + 1), bytes);
  // the measured verifier's authors: 2,508-byte LMS signatures (H10, w = 4, n = 32) and 5,076-byte two-level HSS signatures
  assert.equal(lmsSignatureBytes(32, 67, 10), 2508);
  assert.equal(hssSignatureBytes(32, 67, [10, 10]), 5076);
  assert.equal(hssSignatureBytes(32, 67, [10]), 2512);
  // RFC 9858 Table 3, w = 8: one tree of height 15 (1616 and 1024 bytes with the HSS header), heights 15 and 10 (3124 and 1972)
  assert.equal(hssSignatureBytes(32, 34, [15]), 1616);
  assert.equal(hssSignatureBytes(24, 26, [15]), 1024);
  assert.equal(hssSignatureBytes(32, 34, [15, 10]), 3124);
  assert.equal(hssSignatureBytes(24, 26, [15, 10]), 1972);
  assert.throws(() => hssSignatureBytes(32, 67, []));
});

test('digits, checksum and chain steps of two digests worked by hand', () => {
  // n = 32, w = 4, every digit 0: the complements sum to 64 * 15 = 960 = 0x3c0, shifted left 4: digits 3, 12, 0
  const zero = new Uint8Array(32);
  const d0 = otsDigits(zero, 4);
  assert.equal(d0.length, 67);
  assert.deepEqual(d0.slice(64), [3, 12, 0]);
  assert.equal(chainSteps(zero, 4), 960 + 12 + 3 + 15); // 990: the worst case the verifier's authors derive
  // every digit 15: the sum is 0, the checksum digits are 0, and only the three checksum chains are walked
  const ones = new Uint8Array(32).fill(0xff);
  assert.deepEqual(otsDigits(ones, 4).slice(64), [0, 0, 0]);
  assert.equal(chainSteps(ones, 4), 45);
  // w = 1 reads bits, most significant first; w = 8 reads bytes
  assert.equal(coef(Uint8Array.of(0b10100000), 0, 1), 1);
  assert.equal(coef(Uint8Array.of(0b10100000), 1, 1), 0);
  assert.equal(coef(Uint8Array.of(0b10100000), 2, 1), 1);
  assert.equal(coef(Uint8Array.of(0x12, 0x34), 1, 8), 0x34);
  assert.equal(coef(Uint8Array.of(0x12, 0x34), 3, 4), 4);
  assert.throws(() => coef(Uint8Array.of(1), 8, 1));
  assert.throws(() => otsDigits(new Uint8Array(16), 4));
});

test('the step bounds are the least and the most over every checksum', () => {
  // w = 4: S + 45 - (sum of the three hexadecimal digits of S), S from 0 to 15 u
  for (const [n, u] of [[32, 64], [24, 48]]) {
    let min = Infinity;
    let max = -Infinity;
    for (let S = 0; S <= 15 * u; S++) {
      const steps = S + 45 - ((S >> 8) & 15) - ((S >> 4) & 15) - (S & 15);
      min = Math.min(min, steps);
      max = Math.max(max, steps);
    }
    assert.deepEqual(stepBounds(n, 4), { min, max });
  }
  assert.deepEqual(stepBounds(32, 4), { min: 45, max: 990 });
  // w = 1, n = 32: S + 9 - (set bits of S), S from 0 to 256: at most 264 of the 265 chains are walked
  assert.equal(stepBounds(32, 1).max, 264);
  assert.equal(stepBounds(32, 1).min, 9);
  // no digest reaches p (2^w - 1)
  for (const n of [24, 32]) for (const w of [1, 2, 4, 8]) assert.ok(stepBounds(n, w).max < otsShape(n, w).p * (2 ** w - 1));
});

test('an LMS signature is read by its own type codes, and refused when its length does not follow', () => {
  const n = 24;
  const { p } = otsShape(n, 4);
  const sig = new Uint8Array(lmsSignatureBytes(n, p, 5));
  sig.set(u32(9), 0);
  sig.set(u32(7), 4); // LMOTS_SHA256_N24_W4
  sig.fill(0xab, 8, 8 + n);
  sig.set(u32(10), 8 + n + p * n); // LMS_SHA256_M24_H5
  const s = parseLmsSignature(sig);
  assert.deepEqual([s.q, s.otsType, s.lmsType, s.n, s.w, s.p, s.h], [9, 7, 10, 24, 4, 51, 5]);
  assert.equal(hex(s.randomizer), 'ab'.repeat(24));
  assert.throws(() => parseLmsSignature(sig.subarray(0, sig.length - 1)), /length/);
  const otherHeight = sig.slice();
  otherHeight.set(u32(11), 8 + n + p * n);
  assert.throws(() => parseLmsSignature(otherHeight), /length/);
  const otherDigest = sig.slice();
  otherDigest.set(u32(5), 8 + n + p * n); // an n = 32 tree under an n = 24 one-time signature
  assert.throws(() => parseLmsSignature(otherDigest), /digest lengths/);
  const shake = sig.slice();
  shake.set(u32(15), 4); // a SHAKE256 type: not one this harness reads
  assert.throws(() => parseLmsSignature(shake), /not a SHA-256 type/);
  assert.throws(() => parseLmsSignature(new Uint8Array(7)));
});

test('right turns are the set bits of the leaf number below the height', () => {
  assert.equal(rightTurns(0, 10), 0);
  assert.equal(rightTurns(1023, 10), 10);
  assert.equal(rightTurns(341, 10), 5);
  assert.equal(rightTurns(0b100000, 5), 0); // a bit at or above the height is outside the tree
});

const sha256 = (u8) => new Uint8Array(createHash('sha256').update(u8).digest());
/** A byte string with the layout of an LMS signature for n = 24, w = 4 and height 5. It signs nothing. */
function lmsShaped(q, fill) {
  const { p } = otsShape(24, 4);
  const sig = new Uint8Array(lmsSignatureBytes(24, p, 5)).fill(fill);
  sig.set(u32(q), 0);
  sig.set(u32(7), 4);
  sig.set(u32(10), 8 + 24 + p * 24);
  return sig;
}
const lmsKey = (fill) => {
  const pk = new Uint8Array(lmsPublicKeyBytes(24)).fill(fill);
  pk.set(u32(10), 0);
  pk.set(u32(7), 4);
  return pk;
};

test('the facts of one LMS verification follow from its bytes, worked by hand', () => {
  const pk = lmsKey(0x11);
  const sig = lmsShaped(21, 0x22);
  const message = Uint8Array.of(1, 2, 3);
  const f = lmsFacts(pk, sig, message, sha256);
  // Q = SHA-256(I || u32str(q) || 0x8181 || C || message), cut to n = 24 bytes
  const input = Buffer.concat([Buffer.from(pk.subarray(8, 24)), Buffer.from(u32(21)), Buffer.from([0x81, 0x81]), Buffer.alloc(24, 0x22), Buffer.from(message)]);
  const Q = sha256(input).subarray(0, 24);
  assert.equal(f.digest, hex(Q));
  assert.deepEqual([f.n, f.w, f.p, f.h, f.q], [24, 4, 51, 5, 21]);
  assert.equal(f.steps, chainSteps(Q, 4));
  assert.equal(f.rightTurns, 3); // 21 = 10101 in binary
  // a key of another length, or a message that is not bytes, is refused rather than read
  assert.throws(() => lmsFacts(pk.subarray(1), sig, message, sha256), /key length/);
  assert.throws(() => lmsFacts(pk, sig, 'abc', sha256));
});

test('an HSS input is read level by level, an upper level signing the public key below it', () => {
  const top = lmsKey(0x33);
  const child = lmsKey(0x44);
  const upper = lmsShaped(5, 0x55);
  const lower = lmsShaped(30, 0x66);
  const message = Uint8Array.of(9, 9);
  const pk = new Uint8Array(4 + top.length);
  pk.set(u32(2), 0);
  pk.set(top, 4);
  const sig = new Uint8Array(4 + upper.length + child.length + lower.length);
  sig.set(u32(1), 0);
  sig.set(upper, 4);
  sig.set(child, 4 + upper.length);
  sig.set(lower, 4 + upper.length + child.length);
  const levels = hssFacts(pk, sig, message, sha256);
  assert.deepEqual(levels, [lmsFacts(top, upper, child, sha256), lmsFacts(child, lower, message, sha256)]);
  assert.deepEqual(levels.map((l) => [l.q, l.rightTurns]), [[5, 2], [30, 4]]);
  // the key and the signature must state the same number of levels
  const three = pk.slice();
  three.set(u32(3), 0);
  assert.throws(() => hssFacts(three, sig, message, sha256), /levels/);
  // a lower public key cut short is refused
  assert.throws(() => hssFacts(pk, sig.subarray(0, 4 + upper.length + 20), message, sha256));
});

test('a negative case is rebuilt from its valid vector: keep, overwrite, append', () => {
  const base = Uint8Array.of(1, 2, 3, 4, 5, 6);
  assert.deepEqual([...applyPatch(base, undefined)], [1, 2, 3, 4, 5, 6]);
  assert.deepEqual([...applyPatch(base, { keep: '6', set: [['2', 'ff']], append: '' })], [1, 2, 0xff, 4, 5, 6]);
  assert.deepEqual([...applyPatch(base, { keep: '4', set: [], append: '' })], [1, 2, 3, 4]);
  assert.deepEqual([...applyPatch(base, { keep: '6', set: [], append: '00' })], [1, 2, 3, 4, 5, 6, 0]);
  assert.deepEqual([...applyPatch(base, { keep: '3', set: [['0', 'aabb']], append: 'cc' })], [0xaa, 0xbb, 3, 0xcc]);
  // the result never shares storage with the vector it came from
  const copy = applyPatch(base, undefined);
  copy[0] = 9;
  assert.equal(base[0], 1);
  assert.throws(() => applyPatch(base, { keep: '7', set: [], append: '' }));
  assert.throws(() => applyPatch(base, { keep: '3', set: [['2', 'aabb']], append: '' })); // a run past the kept prefix
  assert.throws(() => applyPatch(base, { keep: '3', set: [['0', 'a']], append: '' }));
  assert.throws(() => applyPatch('010203', { keep: '1', set: [], append: '' }));
});

test('a failed call is read by what it returned', () => {
  assert.deepEqual(decodeRevert('0x'), { kind: 'empty' });
  assert.deepEqual(decodeRevert(undefined), { kind: 'empty' });
  assert.deepEqual(decodeRevert(errorData('sig')), { kind: 'reason', reason: 'sig' });
  assert.deepEqual(decodeRevert(errorData('hss top')), { kind: 'reason', reason: 'hss top' });
  assert.deepEqual(decodeRevert('0x4e487b71' + (0x11).toString(16).padStart(64, '0')), { kind: 'panic', code: 0x11 });
  assert.deepEqual(decodeRevert('0xdeadbeef'), { kind: 'other' });
  assert.deepEqual(decodeRevert(errorData('sig').slice(0, -8)), { kind: 'other' }); // a cut reason is not a reason
});

test('a verdict needs a stated reason: everything else is no verdict', () => {
  const one = '0x' + '1'.padStart(64, '0');
  assert.deepEqual(classifyEntry({ ok: true, ret: one }), { outcome: 'ACCEPT', detail: 'returned 1' });
  // a successful call that returned anything else is not an acceptance
  assert.equal(classifyEntry({ ok: true, ret: '0x' + '2'.padStart(64, '0') }).outcome, 'NO_VERDICT');
  assert.equal(classifyEntry({ ok: true, ret: '0x' }).outcome, 'NO_VERDICT');
  for (const reason of REJECT_REASONS) assert.deepEqual(classifyEntry({ ok: false, ret: errorData(reason) }), { outcome: 'REJECT', detail: reason });
  for (const reason of REFUSE_REASONS) assert.deepEqual(classifyEntry({ ok: false, ret: errorData(reason) }), { outcome: 'REFUSE', detail: reason });
  assert.equal(REJECT_REASONS.some((r) => REFUSE_REASONS.includes(r)), false);
  // out of gas, a failed precompile and an out-of-range read all end without return data: never a rejection
  assert.deepEqual(classifyEntry({ ok: false, ret: '0x' }), { outcome: 'NO_VERDICT', detail: 'no return data' });
  assert.deepEqual(classifyEntry({ ok: false, ret: '0x4e487b71' + (0x11).toString(16).padStart(64, '0') }), { outcome: 'NO_VERDICT', detail: 'panic 0x11' });
  assert.equal(classifyEntry({ ok: false, ret: errorData('something else') }).outcome, 'NO_VERDICT');
  assert.equal(classifyEntry({ ok: false, ret: '0xdeadbeef' }).outcome, 'NO_VERDICT');
  assert.throws(() => classifyEntry({ ret: one }));
  assert.throws(() => classifyEntry(null));
});

test('the probe returns the library function\'s own boolean', () => {
  assert.deepEqual(classifyProbe({ ok: true }, true), { outcome: 'ACCEPT', detail: 'returned true' });
  assert.deepEqual(classifyProbe({ ok: true }, false), { outcome: 'REJECT', detail: 'returned false' });
  assert.deepEqual(classifyProbe({ ok: false, ret: errorData('hdr') }), { outcome: 'REFUSE', detail: 'hdr' });
  assert.deepEqual(classifyProbe({ ok: false, ret: '0x' }), { outcome: 'NO_VERDICT', detail: 'no return data' });
  assert.throws(() => classifyProbe({ ok: true }, undefined));
  assert.throws(() => classifyProbe({ ok: true }, 1));
});

test('a negative case is consistent with anything but an acceptance', () => {
  assert.equal(consistent('ACCEPT', 'ACCEPT'), true);
  for (const o of ['REJECT', 'REFUSE', 'NO_VERDICT']) {
    assert.equal(consistent('ACCEPT', o), false);
    assert.equal(consistent('NOT_ACCEPT', o), true);
    assert.equal(consistent('RECORDED', o), true);
  }
  assert.equal(consistent('NOT_ACCEPT', 'ACCEPT'), false);
  assert.equal(consistent('RECORDED', 'ACCEPT'), true);
  assert.throws(() => consistent('MAYBE', 'ACCEPT'));
});

test('the pin lock names exactly the files the study reads, each at its commit', () => {
  assert.deepEqual(lock.upstream, LMS_UPSTREAM);
  const expected = [];
  for (const u of Object.values(LMS_UPSTREAM)) {
    assert.match(u.commit, /^[0-9a-f]{40}$/);
    assert.match(u.repository, /^https:\/\/github\.com\//);
    for (const rel of [...u.files, ...u.records]) expected.push(`${u.directory}-${u.commit}/${rel}`);
  }
  assert.deepEqual(Object.keys(lock.files), [...expected].sort());
  assert.equal(new Set(expected).size, expected.length);
  for (const digest of Object.values(lock.files)) assert.match(digest, /^[0-9a-f]{128}$/);
  // the verifier is MIT by its own licence file, which is among the pinned records
  assert.equal(LMS_UPSTREAM.verifier.license, 'MIT');
  assert.ok(LMS_UPSTREAM.verifier.records.includes('LICENSE'));
});

test('every measured published contract is a pinned file, and the harness\'s own contracts are marked as such', () => {
  const prefix = LMS_UPSTREAM.verifier.unitPrefix;
  for (const c of SHF_CONTRACTS) {
    if (c.origin === 'published') {
      assert.ok(c.unit.startsWith(prefix), c.id);
      assert.ok(LMS_UPSTREAM.verifier.files.includes(c.unit.slice(prefix.length)), c.id);
    } else {
      assert.equal(c.origin, 'harness');
      assert.ok(c.unit.startsWith('probe/'), c.id);
      assert.equal(c.entry, false);
    }
  }
  assert.deepEqual(SHF_CONTRACTS.filter((c) => c.entry).map((c) => c.id), ['v1', 'v2', 'v3']);
  assert.equal(new Set(SHF_CONTRACTS.map((c) => c.id)).size, SHF_CONTRACTS.length);
  // the first build is the one the authors state: their compiler release and their settings
  assert.deepEqual(SHF_PROFILES[0], { id: 'published', compiler: '0.8.28', settings: { evmVersion: 'cancun', viaIR: true, optimizer: { enabled: true, runs: 200 } } });
});
