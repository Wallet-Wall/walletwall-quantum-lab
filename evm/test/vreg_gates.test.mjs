// Verifier regression: the replay gates of the independent recount (evm/tools/vreg_gates.mjs). Node.js built-ins only,
// offline, no package needed; CI runs it.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { baselineInventory, inventoryCheck, inventoryComplete, keyRecords, sameDigest } from '../tools/vreg_gates.mjs';

const H = (c) => c.repeat(128);
const sealedKeys = [
  { pkSha512: H('1'), zknox: { 'line-a': { prepared: true, blobSha512: H('a') }, 'line-b': { prepared: true, blobSha512: H('c') } } },
  { pkSha512: H('2'), zknox: { 'line-a': { prepared: false } } },
  { pkSha512: H('3'), zknox: { 'line-b': { prepared: true, blobSha512: H('d') } } },
];
const runKeys = [
  { commit: 'c1', js: 'j', pkSha512: H('1'), prepared: true, blobSha512: H('a') },
  { commit: 'c1', js: 'j', pkSha512: H('2'), prepared: false },
  { commit: 'c2', js: 'j', pkSha512: H('1'), prepared: true, blobSha512: H('b') },
];
const check = (records) => {
  const expected = baselineInventory(sealedKeys, 'line-a');
  const observed = keyRecords(records, 'c1', 'j');
  const c = inventoryCheck(expected, observed.records, observed.repeated);
  return { ...c, complete: inventoryComplete(expected, c) };
};

test('a digest equals another only if both are present, well formed and equal', () => {
  assert.equal(sameDigest(H('a'), H('a')), true);
  assert.equal(sameDigest(H('a'), H('b')), false);
  assert.equal(sameDigest(undefined, undefined), false);
  assert.equal(sameDigest(null, null), false);
  assert.equal(sameDigest('', ''), false);
  assert.equal(sameDigest(H('a'), undefined), false);
  assert.equal(sameDigest('abc', 'abc'), false);
  assert.equal(sameDigest(H('A'), H('A')), false);
});

test('the inventory of the baseline is read per entry, and a key held twice is refused', () => {
  assert.deepEqual(baselineInventory(sealedKeys, 'line-a'), { [H('1')]: [true, H('a')], [H('2')]: [false, null] });
  assert.deepEqual(Object.keys(baselineInventory(sealedKeys, 'line-b')).sort(), [H('1'), H('3')]);
  assert.deepEqual(baselineInventory(sealedKeys, 'line-none'), {});
  assert.throws(() => baselineInventory([...sealedKeys, sealedKeys[0]], 'line-a'), /two key records/);
});

test('the run that shows the whole inventory is complete', () => {
  assert.deepEqual(check(runKeys), { missing: [], unexpected: [], duplicate: [], differing: [], complete: true });
});

test('a missing key, an unexpected key and a repeated key each make the inventory incomplete', () => {
  const missing = check(runKeys.filter((k) => k.pkSha512 !== H('2')));
  assert.deepEqual([missing.missing, missing.complete], [[H('2')], false]);
  const unexpectedRefused = check([...runKeys, { commit: 'c1', js: 'j', pkSha512: H('9'), prepared: false }]);
  assert.deepEqual([unexpectedRefused.unexpected, unexpectedRefused.complete], [[H('9')], false]);
  const unexpectedPrepared = check([...runKeys, { commit: 'c1', js: 'j', pkSha512: H('9'), prepared: true, blobSha512: H('e') }]);
  assert.deepEqual([unexpectedPrepared.unexpected, unexpectedPrepared.complete], [[H('9')], false]);
  // a repeated record is reported whichever copy comes first, identical or not
  const same = check([...runKeys, { ...runKeys[0] }]);
  assert.deepEqual([same.duplicate, same.complete], [[H('1')], false]);
  const conflictingFirst = check([{ ...runKeys[0], blobSha512: H('f') }, ...runKeys]);
  assert.deepEqual([conflictingFirst.duplicate, conflictingFirst.complete], [[H('1')], false]);
  // a record of another build is not this build's
  assert.deepEqual(keyRecords(runKeys, 'c2', 'j').records, { [H('1')]: [true, H('b')] });
  assert.equal(check(runKeys.filter((k) => k.commit === 'c2')).complete, false);
});

test('another preparation status or key-argument digest differs; a prepared key without a digest differs on either side', () => {
  const status = check(runKeys.map((k) => (k.pkSha512 === H('2') && k.commit === 'c1' ? { ...k, prepared: true, blobSha512: H('e') } : k)));
  assert.deepEqual([status.differing, status.complete], [[H('2')], false]);
  const refusedNow = check(runKeys.map((k) => (k.pkSha512 === H('1') && k.commit === 'c1' ? { commit: 'c1', js: 'j', pkSha512: H('1'), prepared: false } : k)));
  assert.deepEqual([refusedNow.differing, refusedNow.complete], [[H('1')], false]);
  const argument = check(runKeys.map((k) => (k.pkSha512 === H('1') && k.commit === 'c1' ? { ...k, blobSha512: H('b') } : k)));
  assert.deepEqual([argument.differing, argument.complete], [[H('1')], false]);
  const noDigest = check(runKeys.map((k) => (k.pkSha512 === H('1') && k.commit === 'c1' ? { commit: 'c1', js: 'j', pkSha512: H('1'), prepared: true } : k)));
  assert.deepEqual([noDigest.differing, noDigest.complete], [[H('1')], false]);
  // missing on both sides is not equality
  const sealedNoDigest = [{ pkSha512: H('1'), zknox: { 'line-a': { prepared: true } } }];
  const expected = baselineInventory(sealedNoDigest, 'line-a');
  const observed = keyRecords([{ commit: 'c1', js: 'j', pkSha512: H('1'), prepared: true }], 'c1', 'j');
  assert.deepEqual(inventoryCheck(expected, observed.records, observed.repeated).differing, [H('1')]);
});

test('an empty inventory is never complete', () => {
  const expected = baselineInventory(sealedKeys, 'line-none');
  const observed = keyRecords([], 'c1', 'j');
  const c = inventoryCheck(expected, observed.records, observed.repeated);
  assert.deepEqual(c, { missing: [], unexpected: [], duplicate: [], differing: [] });
  assert.equal(inventoryComplete(expected, c), false);
});
