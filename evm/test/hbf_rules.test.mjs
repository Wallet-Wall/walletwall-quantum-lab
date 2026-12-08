// Offline tests of the reading rules of hash-based feasibility 01 (src/hbf_rules.mjs) and of the pin list of the
// SHA-512 upstreams (src/hbf_upstream.mjs against sha512-upstream.lock.json). No simulated EVM, no network, no compiler,
// and no installed package: both modules under test are free of imports.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { compressAdrs, digestOutcome, patternBytes, perCall, sha512Blocks } from '../src/hbf_rules.mjs';
import { HBF_PROBES, SHA512_UPSTREAM } from '../src/hbf_upstream.mjs';

const lock = JSON.parse(readFileSync(new URL('../sha512-upstream.lock.json', import.meta.url), 'utf8'));

test('SHA-512 block counts follow the padding rule at every boundary', () => {
  // one block holds at most 111 message bytes: 1 byte of 0x80 and 16 bytes of length must follow
  for (const [len, blocks] of [[0, 1], [1, 1], [111, 1], [112, 2], [127, 2], [128, 2], [239, 2], [240, 3], [256, 3], [8303, 65]]) {
    assert.equal(sha512Blocks(len), blocks, `${len} bytes`);
  }
  assert.throws(() => sha512Blocks(-1));
  assert.throws(() => sha512Blocks(1.5));
});

test('the compressed address keeps byte 3, bytes 8 to 15, byte 19 and bytes 20 to 31', () => {
  const adrs = Uint8Array.from({ length: 32 }, (_, i) => i);
  assert.deepEqual([...compressAdrs(adrs)], [3, 8, 9, 10, 11, 12, 13, 14, 15, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31]);
  assert.throws(() => compressAdrs(new Uint8Array(31)));
  assert.throws(() => compressAdrs('00'.repeat(32)));
});

test('a per-call figure exists only when the readings are exactly linear', () => {
  assert.deepEqual(perCall([{ reps: 1, gas: 1000 }, { reps: 9, gas: 4680 }, { reps: 17, gas: 8360 }]), { linear: true, gas: 460, fixed: 540 });
  // one reading off by a single unit of gas: no figure
  const off = perCall([{ reps: 1, gas: 1000 }, { reps: 9, gas: 4680 }, { reps: 17, gas: 8361 }]);
  assert.equal(off.linear, false);
  assert.equal(off.gas, undefined);
  assert.deepEqual([off.min, off.max], [460, 460]);
  // equal whole slopes are not enough when a difference does not divide evenly
  assert.equal(perCall([{ reps: 1, gas: 10 }, { reps: 3, gas: 31 }]).linear, false);
  assert.throws(() => perCall([{ reps: 1, gas: 10 }]));
  assert.throws(() => perCall([{ reps: 2, gas: 10 }, { reps: 2, gas: 20 }]));
});

test('only a correct digest counts: a wrong one and a failed call are told apart and carry no cost', () => {
  const data = patternBytes(200);
  const want = createHash('sha512').update(data).digest('hex');
  assert.equal(digestOutcome({ success: true, out: '0x' + want }, want), 'CORRECT');
  assert.equal(digestOutcome({ success: true, out: want.toUpperCase() }, want), 'CORRECT');
  const flipped = (want[0] === '0' ? '1' : '0') + want.slice(1);
  assert.equal(digestOutcome({ success: true, out: flipped }, want), 'WRONG_DIGEST');
  assert.equal(digestOutcome({ success: true, out: want.slice(0, 64) }, want), 'WRONG_DIGEST');
  assert.equal(digestOutcome({ success: true, out: '' }, want), 'WRONG_DIGEST');
  assert.equal(digestOutcome({ success: false, out: want }, want), 'FAILED');
  assert.equal(digestOutcome(undefined, want), 'FAILED');
  assert.throws(() => digestOutcome({ success: true, out: want }, want.slice(2)));
});

test('the synthetic message is the documented pattern', () => {
  assert.deepEqual([...patternBytes(5)], [3, 10, 17, 24, 31]);
  assert.equal(patternBytes(300)[299], (7 * 299 + 3) & 0xff);
  assert.equal(patternBytes(0).length, 0);
});

test('the pin lock lists exactly the files of the SHA-512 upstreams, each under its commit', () => {
  const expected = Object.entries(SHA512_UPSTREAM).flatMap(([key, u]) => [...u.files, ...u.records].map((f) => `${key}-${u.commit}/${f}`)).sort();
  assert.deepEqual(Object.keys(lock.files), expected);
  for (const digest of Object.values(lock.files)) assert.match(digest, /^[0-9a-f]{128}$/);
  for (const [key, u] of Object.entries(SHA512_UPSTREAM)) {
    assert.match(u.commit, /^[0-9a-f]{40}$/);
    assert.equal(u.license, 'MIT');
    assert.equal(lock.upstream[key].commit, u.commit);
  }
});

test('every measured upstream has one probe, and the unmeasured one has none', () => {
  const probed = new Set(HBF_PROBES.map((p) => p.upstream));
  for (const [key, u] of Object.entries(SHA512_UPSTREAM)) assert.equal(probed.has(key), u.measured, key);
  for (const p of HBF_PROBES) {
    assert.ok(p.profiles.length >= 1 && p.profiles.every((x) => x === 'ir' || x === 'legacy'));
    assert.ok(p.upstream === 'verifier' || SHA512_UPSTREAM[p.upstream]?.measured === true);
  }
});
