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
