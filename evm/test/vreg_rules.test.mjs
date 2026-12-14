// Verifier regression: the runner's rules that need nothing installed (Node.js built-ins only; CI runs this offline).
import { after, test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import {
  OUT_OF_GAS_MARGIN,
  applyPatches,
  checkoutOf,
  classifyCallError,
  controlSubject,
  hasFunction,
  jsImportClosure,
  keyRefusalOutcome,
  leastSuch,
  loadControls,
  loadSuite,
  readDirect,
  readForwarded,
  readStipend,
  sha512Hex,
  sweepPlan,
} from '../src/vreg_suite.mjs';

const REPO = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
const SUITE = join(REPO, 'experiments', 'vr01', 'suite.json');
const scratchDirs = [];
const scratch = () => {
  const d = mkdtempSync(join(tmpdir(), 'vreg-'));
  scratchDirs.push(d);
  return d;
};
after(() => {
  for (const d of scratchDirs) rmSync(d, { recursive: true, force: true });
});
const writeJson = (dir, name, obj) => {
  const p = join(dir, name);
  writeFileSync(p, JSON.stringify(obj));
  return p;
};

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
  // a patch names the file it was written for: another file of the same name is refused, before any match
  const right = sha512Hex('z;');
  assert.equal(applyPatches({ 'a.sol': 'z;' }, [{ file: 'a.sol', fileSha512: right, find: 'z;', replace: 'w;' }]).sources['a.sol'], 'w;');
  assert.throws(() => applyPatches({ 'a.sol': 'z; ' }, [{ file: 'a.sol', fileSha512: right, find: 'z;', replace: 'w;' }]), /not the file the patch was written for/);
  // a second patch of the same file names the original file, which the first patch has already changed
  const two = applyPatches({ 'a.sol': 'p q' }, [
    { file: 'a.sol', fileSha512: sha512Hex('p q'), find: 'p', replace: 'P' },
    { file: 'a.sol', fileSha512: sha512Hex('p q'), find: 'q', replace: 'Q' },
  ]);
  assert.equal(two.sources['a.sol'], 'P Q');
  // ... and a second patch that names the file as the first patch left it is refused
  assert.throws(
    () =>
      applyPatches({ 'a.sol': 'p q' }, [
        { file: 'a.sol', fileSha512: sha512Hex('p q'), find: 'p', replace: 'P' },
        { file: 'a.sol', fileSha512: sha512Hex('P q'), find: 'q', replace: 'Q' },
      ]),
    /not the file the patch was written for/,
  );
});

test('the committed control patches name pinned files by their pinned digests', () => {
  const suite = loadSuite(SUITE);
  const doc = loadControls(join(REPO, suite.controls), suite);
  const lock = JSON.parse(readFileSync(join(REPO, 'evm', 'vreg-upstream.lock.json'), 'utf8'));
  for (const c of doc.controls.filter((x) => x.kind === 'source-patch')) {
    const base = suite.subjects.find((s) => s.id === c.base);
    for (const p of c.patches) {
      assert.ok(lock.files[`${base.commit}/${p.file}`], `${c.id}: ${p.file} is pinned`);
      assert.equal(p.fileSha512, lock.files[`${base.commit}/${p.file}`], `${c.id}: the patch names the pinned file`);
    }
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

test('a direct call answers only with one word of value 0 or 1', () => {
  assert.deepEqual(readDirect('0x' + '0'.repeat(63) + '1'), { outcome: 'ACCEPT', detail: 'true' });
  assert.deepEqual(readDirect('0x' + '0'.repeat(64)), { outcome: 'REJECT', detail: 'false' });
  assert.equal(readDirect('0x' + '0'.repeat(63) + '2').outcome, 'UNEXPECTED');
  assert.equal(readDirect('0x01').outcome, 'UNEXPECTED');
  assert.equal(readDirect('0x' + '0'.repeat(128)).outcome, 'UNEXPECTED');
  assert.equal(readDirect('0x').outcome, 'UNEXPECTED');
});

test('a failed direct call is no verdict, a revert, or the harness failing: never a guess', () => {
  assert.equal(classifyCallError(new Error('Transaction ran out of gas')).outcome, 'NO_VERDICT');
  assert.equal(classifyCallError(new Error('execution reverted (unknown custom error)')).outcome, 'REVERT');
  assert.equal(classifyCallError(Object.assign(new Error('call exception'), { code: 'CALL_EXCEPTION', data: '0x914d75c0' })).outcome, 'REVERT');
  // return data alone, or the word in another message, is not the node saying the call reverted
  assert.equal(classifyCallError(Object.assign(new Error('decode failed'), { data: '0x914d75c0' })).outcome, 'HARNESS_ERROR');
  assert.equal(classifyCallError(new Error('cannot revert to snapshot 3')).outcome, 'HARNESS_ERROR');
  assert.equal(classifyCallError(new Error('ECONNRESET')).outcome, 'HARNESS_ERROR');
  assert.equal(classifyCallError(new TypeError('x is not a function')).outcome, 'HARNESS_ERROR');
});

test('a key preparation that refuses a key of the standard size is the harness failing, not a refusal', () => {
  assert.equal(keyRefusalOutcome('ML-DSA-65', 1952), 'HARNESS_ERROR');
  assert.equal(keyRefusalOutcome('ML-DSA-65', 1951), 'KEY_REFUSED');
  assert.equal(keyRefusalOutcome('ML-DSA-87', 2592), 'HARNESS_ERROR');
  assert.equal(keyRefusalOutcome('ML-DSA-87', 1952), 'KEY_REFUSED');
});

test('the sweep samples below, between and above the two thresholds, within (0, top]', () => {
  const g = sweepPlan(1000, 2000, 4000);
  assert.deepEqual(g, [...new Set(g)].sort((a, b) => a - b));
  assert.ok(g.every((x) => x > 0 && x <= 4000));
  // 8 spread points below the response threshold and 16 between the thresholds, each region also holding threshold - 1
  assert.equal(g.filter((x) => x >= 500 && x < 1000).length, 9);
  assert.equal(g.filter((x) => x >= 1000 && x < 2000).length, 17);
  assert.deepEqual(
    g.filter((x) => x > 2000),
    [2333, 2666, 3000, 3333, 3666, 4000],
  );
  assert.ok(g.includes(999) && g.includes(1999) && g.includes(1000));
  // equal thresholds: nothing between them but the threshold itself
  const h = sweepPlan(1000, 1000, 1001);
  assert.deepEqual(h.filter((x) => x >= 1000), [1000, 1001]);
});

test('the pinned JS closure follows relative imports only', () => {
  const root = scratch();
  mkdirSync(join(root, 'js', 'sub'), { recursive: true });
  writeFileSync(join(root, 'js', 'a.js'), "import { b } from './sub/b.js';\nimport x from 'node:fs';\n");
  writeFileSync(join(root, 'js', 'sub', 'b.js'), "import {\n  c,\n} from '../c.js';\n");
  writeFileSync(join(root, 'js', 'c.js'), "export const c = 1; // import './not-an-import.js'\n");
  assert.deepEqual(jsImportClosure(root, 'js/a.js'), ['js/a.js', 'js/sub/b.js', 'js/c.js']);
});

test('the suite refuses an unknown context declaration and a previous that is not an earlier candidate of the lineage', () => {
  const suite = JSON.parse(readFileSync(SUITE, 'utf8'));
  const dir = scratch();
  const bad = structuredClone(suite);
  bad.subjects[2].interface.context = 'yes';
  assert.throws(() => loadSuite(writeJson(dir, 's1.json', bad)), /interface.context/);
  const later = structuredClone(suite);
  const i = later.subjects.findIndex((s) => s.previous);
  later.subjects[i - 2].previous = later.subjects[i].id;
  assert.throws(() => loadSuite(writeJson(dir, 's2.json', later)), /previous must name an earlier candidate/);
  const cross = structuredClone(suite);
  cross.subjects[i].previous = cross.subjects.find((s) => s.role === 'candidate' && s.lineage !== cross.subjects[i].lineage).id;
  assert.throws(() => loadSuite(writeJson(dir, 's3.json', cross)), /previous must name an earlier candidate/);
});

test('every control patch names the SHA-512 of the file it changes', () => {
  const suite = loadSuite(SUITE);
  const doc = JSON.parse(readFileSync(join(REPO, suite.controls), 'utf8'));
  const p = doc.controls.find((c) => c.kind === 'source-patch').patches[0];
  delete p.fileSha512;
  assert.throws(() => loadControls(writeJson(scratch(), 'c.json', doc), suite), /names the SHA-512/);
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
