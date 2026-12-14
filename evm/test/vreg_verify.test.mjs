// The independent recount of verifier regression 01 (evm/tools/vreg_verify.mjs), with positive controls: it passes on
// the sealed package, and each figure it recomputes, once changed in a copy, is reported as a mismatch. Node.js
// built-ins only, offline; CI runs it.
import { after, test } from 'node:test';
import assert from 'node:assert/strict';
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const REPO = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
const PKG = join(REPO, 'evidence', 'verifier-regression-01');
const BASE = join(REPO, 'evidence', 'evm-mldsa-conformance-01');
const recount = (pkg) => spawnSync(process.execPath, [join(REPO, 'evm', 'tools', 'vreg_verify.mjs'), pkg, BASE], { encoding: 'utf8' });

// a copy of the package, its digests removed so that only the recomputation can catch a change; removed at the end
const copies = [];
after(() => {
  for (const d of copies) rmSync(d, { recursive: true, force: true });
});
function changedCopy(edit, keepDigests = false) {
  const top = mkdtempSync(join(tmpdir(), 'vreg-recount-'));
  copies.push(top);
  const dir = join(top, 'pkg');
  cpSync(PKG, dir, { recursive: true });
  if (!keepDigests) rmSync(join(dir, 'SHA512SUMS'));
  edit(dir);
  return dir;
}
const editComparison = (change) => (dir) => {
  const p = join(dir, 'records', 'comparison.json');
  const c = JSON.parse(readFileSync(p, 'utf8'));
  change(c);
  writeFileSync(p, JSON.stringify(c));
};
const first = (c) => c.candidates[Object.keys(c.candidates).sort()[0]];

test('the sealed package recounts without a mismatch', () => {
  const r = recount(PKG);
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.stdout, /^\d+ checks, 0 mismatches$/m);
});

const CHANGES = [
  ['a cost median', (c) => (first(c).cost.valid.ratio.median = '0.5000')],
  ['a count of dearer inputs', (c) => (first(c).cost.invalid.increased = '0')],
  ['a fixture status', (c) => (first(c).fixtures['VRF-0001'].status = 'not-applicable')],
  ['a regression list', (c) => first(c).regressions.FALSE_ACCEPTANCE.push('W65-1')],
  ['a verdict', (c) => (first(c).verdict = 'REGRESSION_DETECTED')],
  ['a binding direction', (c) => (first(c).binding.rows[0].direction = 'looser')],
  ['a differential count', (c) => (first(c).differential.noble.agree = '1')],
  ['a gas sweep order break', (c) => (first(c).boundary.cases[0].orderBreaks = '7')],
  ['a gas sweep of the replay', (c) => (Object.values(c.replayBoundary)[0].cases[0].stipends = '1')],
  ['a control count', (c) => (c.controls['DC-07'].counts.RESOURCE_COST_REGRESSION = '1')],
  ['a control detected against the sealed baseline', (c) => (c.controls['DC-07'].detectedAgainstBaseline = [])],
  ['a replay mismatch count', (c) => Object.values(c.replay)[0].keyMismatches.push('x')],
  ['the count of keys the baseline holds', (c) => (Object.values(c.replay)[0].keysExpected = '1')],
  ['a replay runtime flag', (c) => (Object.values(c.replay)[0].runtimeEqual = false)],
  ['a replay forwarding-probe flag', (c) => (Object.values(c.replay)[0].forwarderEqual = false)],
  ['the summary', (c) => (c.summary.controlsDetected = '7 of 8')],
  ['a digest of a record the comparison read', (c) => (c.inputs.observationsSha512 = '0'.repeat(128))],
  ['the coverage', (c) => (c.coverage.cases = '480')],
  ['a build fact', (c) => (first(c).build.runtimeBytes = '1')],
  ['the reference flag', (c) => (first(c).referenceReproduced = false)],
  ['the sealed entries', (c) => c.baseline.sealedEntries.pop()],
  ['a control example', (c) => (c.controls['DC-01'].examples.FALSE_ACCEPTANCE = ['W65-1'])],
  ['a control collateral class', (c) => (c.controls['DC-03'].collateral = ['NO_VERDICT'])],
  ['a control count against the baseline', (c) => (c.controls['DC-07'].countsAgainstBaseline.RESOURCE_COST_REGRESSION = '221')],
  ['the forwarding probe flag', (c) => (c.harness.forwarderRuntimeEqual = false)],
  ['a replay case list', (c) => Object.values(c.replay)[0].caseMismatches.push({ id: 'W65-1', sealed: 'x', replay: 'y' })],
];

// A forged comparison that is consistent with itself (a verdict, the regression list behind it, the classes detected
// and the summary changed together) is still a mismatch: the recount derives every value from the raw records and never
// takes a decision from the record it checks.
const FORGERIES = [
  [
    'a candidate reported as regressed',
    (c) => {
      const k = Object.keys(c.candidates).sort()[0];
      c.candidates[k].regressions.FALSE_ACCEPTANCE = ['W65-1'];
      c.candidates[k].detected = ['FALSE_ACCEPTANCE'];
      c.candidates[k].verdict = 'REGRESSION_DETECTED';
      c.summary.candidates[k] = 'REGRESSION_DETECTED';
    },
  ],
  [
    'a control reported as missed',
    (c) => {
      const d = c.controls['DC-07'];
      d.detected = [];
      d.counts = {};
      d.ok = false;
      c.summary.controlsDetected = '7 of 8';
    },
  ],
  [
    'a replay reported as inexact',
    (c) => {
      for (const r of Object.values(c.replay)) r.exact = false;
      for (const x of Object.values(c.candidates)) x.referenceReproduced = false;
      c.summary.replayExact = false;
    },
  ],
];
for (const [what, change] of FORGERIES) {
  test(`a self-consistent forgery is a mismatch: ${what}`, () => {
    const r = recount(changedCopy(editComparison(change)));
    assert.equal(r.status, 1, `${what}: ${r.stdout}`);
    assert.match(r.stderr, /MISMATCH/);
  });
}
for (const [what, change] of CHANGES) {
  test(`a changed ${what} is a mismatch`, () => {
    const r = recount(changedCopy(editComparison(change)));
    assert.equal(r.status, 1, `${what}: ${r.stdout}`);
    assert.match(r.stderr, /MISMATCH/);
  });
}

test('a changed run record is a mismatch of the comparison it no longer gives', () => {
  const r = recount(
    changedCopy((dir) => {
      const p = join(dir, 'records', 'evm', 'observations.json');
      const o = JSON.parse(readFileSync(p, 'utf8'));
      const rows = o.subjects[Object.keys(o.subjects).find((s) => s.includes('dot-65'))];
      rows[0].gas = String(BigInt(rows[0].gas) * 2n);
      writeFileSync(p, JSON.stringify(o));
    }),
  );
  assert.equal(r.status, 1, r.stdout);
  assert.match(r.stderr, /MISMATCH/);
});

// The replay gates on the sealed run's own records: the records are altered, the comparison record is left as sealed
// (it claims an exact replay). The recount must conclude from the records, on its own, that the replay is not exact
// and that no candidate of the lineage passes. (python/tests/test_vreg_sealed.py puts the same altered records through
// the Python comparison as well.)
const REPLAY = 'zknox-65-calldata@d46aa700';
const editRecord = (name, change) => (dir) => {
  const p = join(dir, 'records', 'evm', `${name}.json`);
  const r = JSON.parse(readFileSync(p, 'utf8'));
  change(r);
  writeFileSync(p, JSON.stringify(r));
};
const suite = JSON.parse(readFileSync(join(PKG, 'inputs', 'suite.json'), 'utf8'));
const replayBuild = suite.subjects.find((s) => s.id === REPLAY);
const ownKeys = (k) => k.keys.filter((x) => x.commit === replayBuild.commit && x.js === replayBuild.js);
const conclusions = (stdout) => JSON.parse(stdout.split('\n').find((l) => l.startsWith('recount ')).slice('recount '.length));
const GATES = [
  ['the runtime bytes of the replayed build are not the sealed ones', 'environment', (e) => (e.deployments.find((d) => d.id === REPLAY).runtimeSha512 = '0'.repeat(128)), false],
  ['the runtime digest of the replayed build is absent', 'environment', (e) => delete e.deployments.find((d) => d.id === REPLAY).runtimeSha512, false],
  ['the forwarding probe is not the sealed one', 'environment', (e) => (e.deployments.find((d) => d.id === 'harness-forward').runtimeSha512 = '0'.repeat(128)), true],
  ['a key of the baseline is missing', 'keys', (k) => k.keys.splice(k.keys.indexOf(ownKeys(k)[0]), 1), false],
  ['all but one key of the baseline are missing', 'keys', (k) => (k.keys = k.keys.filter((x) => !ownKeys(k).slice(1).includes(x))), false],
  ['a key the baseline does not hold is recorded', 'keys', (k) => k.keys.push({ commit: replayBuild.commit, js: replayBuild.js, pkSha512: 'f'.repeat(128), prepared: false }), false],
  ['a key is recorded twice', 'keys', (k) => k.keys.push({ ...ownKeys(k)[0] }), false],
  ['a key has another preparation status', 'keys', (k) => Object.assign(ownKeys(k).find((x) => x.prepared), { prepared: false, blobSha512: undefined }), false],
  ['a key has another key-argument digest', 'keys', (k) => (ownKeys(k).find((x) => x.prepared).blobSha512 = '0'.repeat(128)), false],
];
test('the recount concludes for itself that the sealed replay is exact', () => {
  const own = conclusions(recount(PKG).stdout);
  assert.deepEqual([...new Set(Object.values(own.replayExact))], [true]);
  assert.deepEqual([...new Set(Object.values(own.verdicts))], ['NO_REGRESSION_DETECTED']);
});
for (const [what, name, change, everyLineage] of GATES) {
  test(`altered records, not an altered comparison: ${what}`, () => {
    const r = recount(changedCopy(editRecord(name, change)));
    assert.equal(r.status, 1, `${what}: ${r.stdout}`);
    assert.match(r.stderr, new RegExp(`MISMATCH ${REPLAY} exact:`));
    const own = conclusions(r.stdout);
    for (const s of suite.subjects) {
      const hit = everyLineage || s.parameterSet === 'ML-DSA-65';
      if (s.role === 'baseline-replay') assert.equal(own.replayExact[s.id], !hit, `${what}: ${s.id}`);
      else assert.equal(own.verdicts[s.id], hit ? 'REGRESSION_DETECTED' : 'NO_REGRESSION_DETECTED', `${what}: ${s.id}`);
    }
  });
}

test('once sealed, a changed byte is caught by its digest', () => {
  const r = recount(
    changedCopy((dir) => {
      const p = join(dir, 'records', 'evm', 'keys.json');
      writeFileSync(p, readFileSync(p, 'utf8') + ' ');
    }, true),
  );
  assert.equal(r.status, 1, r.stdout);
  assert.match(r.stderr, /MISMATCH .*keys\.json SHA-512/);
});
