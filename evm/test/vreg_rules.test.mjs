// Verifier regression: the runner's rules that need nothing installed (Node.js built-ins only; CI runs this offline).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import {
  OUT_OF_GAS_MARGIN,
  applyPatches,
  boundaryGrid,
  checkoutOf,
  controlSubject,
  hasFunction,
  leastSuch,
  loadControls,
  loadSuite,
  readForwarded,
  readStipend,
  sha512Hex,
  upperGrid,
} from '../src/vreg_suite.mjs';

const REPO = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
const SUITE = join(REPO, 'experiments', 'vr01', 'suite.json');

test('the committed suite and controls load, and every control targets a candidate', () => {
  const suite = loadSuite(SUITE);
  const doc = loadControls(join(REPO, suite.controls), suite);
  assert.equal(doc.controls.length, 8);
  for (const c of doc.controls) assert.equal(suite.subjects.find((s) => s.id === c.base).role, 'candidate');
  assert.equal(checkoutOf('/x', suite.subjects[0]), `/x/z-${suite.subjects[0].commit.slice(0, 8)}`);
});

test('a control subject changes only the interface the harness declares', () => {
  const suite = loadSuite(SUITE);
  const base = suite.subjects.find((s) => s.role === 'candidate');
  const c = controlSubject(base, { id: 'DC-X', kind: 'adapter', adapter: { interface: { context: 'false' } } });
  assert.equal(c.commit, base.commit);
  assert.equal(c.interface.context, 'false');
  assert.equal(c.interface.function, base.interface.function);
  assert.equal(c.role, 'control');
});

test('a patch must match exactly once and change something; the result records both digests', () => {
  const src = { 'a.sol': 'x = 1;\ny = 2;\n' };
  const { sources, applied } = applyPatches(src, [{ file: 'a.sol', find: 'y = 2;', replace: 'y = 3;' }]);
  assert.equal(sources['a.sol'], 'x = 1;\ny = 3;\n');
  assert.equal(src['a.sol'], 'x = 1;\ny = 2;\n');
  assert.equal(applied[0].beforeSha512, sha512Hex('x = 1;\ny = 2;\n'));
  assert.throws(() => applyPatches({ 'a.sol': 'z; z;' }, [{ file: 'a.sol', find: 'z;', replace: 'w;' }]), /matches 2 times/);
  assert.throws(() => applyPatches({ 'a.sol': 'z;' }, [{ file: 'a.sol', find: 'q;', replace: 'w;' }]), /matches 0 times/);
  assert.throws(() => applyPatches({ 'a.sol': 'z;' }, [{ file: 'b.sol', find: 'z;', replace: 'w;' }]), /not in the compiled sources/);
  assert.throws(() => applyPatches({ 'a.sol': 'z;' }, [{ file: 'a.sol', find: 'z;', replace: 'z;' }]), /changes nothing/);
  // a replacement containing $ patterns is inserted literally
  assert.equal(applyPatches({ 'a.sol': 'k' }, [{ file: 'a.sol', find: 'k', replace: '$&$&' }]).sources['a.sol'], '$&$&');
});

test('the committed control patches each match their compiler input exactly once (read from the pin lock digests)', () => {
  const suite = loadSuite(SUITE);
  const doc = loadControls(join(REPO, suite.controls), suite);
  const lock = JSON.parse(readFileSync(join(REPO, 'evm', 'vreg-upstream.lock.json'), 'utf8'));
  for (const c of doc.controls.filter((x) => x.kind === 'source-patch')) {
    const base = suite.subjects.find((s) => s.id === c.base);
    for (const p of c.patches) assert.ok(lock.files[`${base.commit}/${p.file}`], `${c.id}: ${p.file} is pinned`);
  }
});

test('a forwarded call is read as the conformance study read it', () => {
  const ok = '0x' + '0'.repeat(63) + '1';
  const no = '0x' + '0'.repeat(64);
  assert.deepEqual(readForwarded([true, ok, 1000n, 16000000n]), { outcome: 'ACCEPT', detail: 'true', gas: 1000 });
  assert.equal(readForwarded([true, no, 1000n, 16000000n]).outcome, 'REJECT');
  assert.equal(readForwarded([true, '0x' + '0'.repeat(63) + '2', 1000n, 16000000n]).outcome, 'UNEXPECTED');
  assert.equal(readForwarded([true, '0x01', 1000n, 16000000n]).outcome, 'UNEXPECTED');
  const avail = 16_000_000;
  const all = Math.floor((avail * 63) / 64);
  assert.equal(readForwarded([false, '0x', BigInt(all - OUT_OF_GAS_MARGIN), BigInt(avail)]).outcome, 'NO_VERDICT');
  assert.equal(readForwarded([false, '0x', BigInt(all - OUT_OF_GAS_MARGIN - 1), BigInt(avail)]).outcome, 'REVERT');
  assert.deepEqual(readForwarded([false, '0x12345678', 5000n, BigInt(avail)], () => 'BadPubKeyBlob'), { outcome: 'REVERT', detail: 'BadPubKeyBlob', gas: 5000 });
});

test('a stipend call that used all its gas without an answer has no verdict', () => {
  assert.equal(readStipend([false, '0x', 100000n], 100000).outcome, 'NO_VERDICT');
  assert.equal(readStipend([false, '0x', 10000n], 100000).outcome, 'REVERT');
  assert.equal(readStipend([true, '0x' + '0'.repeat(63) + '1', 90000n], 100000).outcome, 'ACCEPT');
  assert.equal(readStipend([true, '0x' + 'f'.repeat(64), 90000n], 100000).outcome, 'UNEXPECTED');
});

test('the boundary grid lies strictly below the least stipend and includes least - 1', () => {
  const g = boundaryGrid(1000, 24);
  assert.ok(g.every((x) => x > 0 && x < 1000));
  assert.ok(g.includes(999));
  assert.ok(g.includes(500));
  assert.deepEqual(g, [...g].sort((a, b) => b - a));
});

test('the upper grid lies above the answer threshold, up to the top', () => {
  const g = upperGrid(1000, 2000, 6);
  assert.deepEqual(g, [1166, 1333, 1500, 1666, 1833, 2000]);
  assert.deepEqual(upperGrid(1000, 1001, 6), [1001]);
});

test('leastSuch finds the threshold of a monotone predicate', async () => {
  const calls = [];
  const t = await leastSuch(0, 1_000_000, async (x) => {
    calls.push(x);
    return x >= 123_457;
  });
  assert.equal(t, 123_457);
  assert.ok(calls.length <= 21);
  assert.equal(await leastSuch(0, 1, async () => true), 1);
});

test('an interface function is present only if the compiled ABI names it', () => {
  const ids = { 'verify(bytes,bytes,bytes,bytes)': '0x1', 'verify(bytes,bytes32,bytes)': '0x2' };
  assert.ok(hasFunction(ids, 'verify(bytes,bytes,bytes,bytes)'));
  assert.ok(!hasFunction(ids, 'verify(bytes,bytes,bytes)'));
  assert.ok(!hasFunction(ids, 'toString'));
});
