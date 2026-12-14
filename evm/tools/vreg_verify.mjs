// Independent verification of a sealed verifier regression package (Node.js built-ins only, offline).
//
// A second implementation, in another language, of the comparison rules documented in research/VERIFIER-REGRESSION-01.md
// (section 3) and python/walletwall_quantum/vreg. It shares no code with the Python comparison. It checks the SHA512SUMS of
// the package and of its baseline, that the run's records were made with the package's own suite and controls and with
// the pinned builds, and recomputes from the raw records every field of records/comparison.json: the replay
// check (cases, binding inputs, the complete key inventory the baseline holds, the runtime bytes of the replayed build
// and of the forwarding probe: evm/tools/vreg_gates.mjs), and for every candidate the observation
// classes, the regression lists (cases, binding inputs, key arguments, gas sweep), the level changes, the cost blocks of
// both populations, the binding rows, the fixture statuses, the differential agreement, the key-argument check, the gas
// sweep summaries, the comparison with a previous candidate and the verdict; for every control both assessments; and
// every other field of the record (its header, the digests of the records it read, the coverage, the build facts and
// the summary). The comparison record is only ever the expected side of a check: every value checked is derived here
// from the run's records, the package's inputs and the baseline's records, and the summary from this recount's own
// results. It is a second implementation by the same authors: it shares no code with the Python comparison, not its
// specification.
// Usage: node evm/tools/vreg_verify.mjs EVIDENCE_DIR BASELINE_DIR
import { existsSync, readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { join } from 'node:path';
import { baselineInventory, inventoryCheck, inventoryComplete, keyRecords, sameDigest } from './vreg_gates.mjs';

const [pkgDir, baseDir] = process.argv.slice(2);
if (!pkgDir || !baseDir) {
  console.error('usage: node evm/tools/vreg_verify.mjs EVIDENCE_DIR BASELINE_DIR');
  process.exit(2);
}
const sha512 = (buf) => createHash('sha512').update(buf).digest('hex');
const load = (...p) => JSON.parse(readFileSync(join(...p), 'utf8'));

let failures = 0;
let checks = 0;
// objects compare with their keys sorted at every depth (records are written with sorted keys; arrays keep their order)
const canon = (v) => (Array.isArray(v) ? v.map(canon) : v && typeof v === 'object' ? Object.fromEntries(Object.keys(v).sort().map((k) => [k, canon(v[k])])) : v);
const expectEq = (what, got, want) => {
  checks += 1;
  const g = JSON.stringify(canon(got));
  const w = JSON.stringify(canon(want));
  if (g !== w) {
    failures += 1;
    console.error(`MISMATCH ${what}: recomputed ${g.slice(0, 300)} but the package has ${w.slice(0, 300)}`);
  }
};

if (existsSync(join(baseDir, 'records', 'comparison.json'))) {
  console.error('this recount reads a conformance package as the baseline; a chained regression baseline is not supported');
  process.exit(2);
}

// ---- integrity (file digests; the manifest identity itself is checked by the WWIP verifier). The package's own
// SHA512SUMS exists only once it is sealed: the sealing pipeline runs this recount before that, CI after it.
const packageSealed = existsSync(join(pkgDir, 'SHA512SUMS'));
if (!packageSealed) console.log('the package is not sealed yet: its own file digests are not checked in this run');
for (const dir of packageSealed ? [pkgDir, baseDir] : [baseDir]) {
  for (const line of readFileSync(join(dir, 'SHA512SUMS'), 'utf8').split('\n').filter(Boolean)) {
    const [digest, rel] = line.split(/ {2}/);
    expectEq(`${dir} ${rel} SHA-512`, sha512(readFileSync(join(dir, rel))), digest);
  }
}

const cmp = load(pkgDir, 'records', 'comparison.json');
const suite = load(pkgDir, 'inputs', 'suite.json');
const controlsDoc = load(pkgDir, 'inputs', 'controls.json');
const register = load(pkgDir, 'inputs', 'fixtures-v1.json');
const env = load(pkgDir, 'records', 'evm', 'environment.json');
const obsRec = load(pkgDir, 'records', 'evm', 'observations.json');
const bindRec = load(pkgDir, 'records', 'evm', 'binding.json');
const ctrlRec = load(pkgDir, 'records', 'evm', 'controls.json');
const bndRec = load(pkgDir, 'records', 'evm', 'boundary.json');
const keyRec = load(pkgDir, 'records', 'evm', 'keys.json').keys;
const cases = Object.fromEntries(load(baseDir, 'inputs', 'cases-index.json').cases.map((c) => [c.id, c]));
const sealed = Object.fromEntries(load(baseDir, 'records', 'evm', 'verdicts.json').verdicts.map((v) => [v.id, v]));
const derived = load(baseDir, 'records', 'evm', 'derived.json').derived;
const baseKeys = load(baseDir, 'records', 'evm', 'keys.json').keys;

// ---- the run is a run of this package's suite, controls and builds
expectEq('baseline identity named by the suite', readFileSync(join(baseDir, 'MANIFEST.wwip.identity.txt'), 'utf8').split(' ')[0], suite.baseline.identity);
expectEq('run made with the package suite', env.suiteSha512, sha512(readFileSync(join(pkgDir, 'inputs', 'suite.json'))));
expectEq('run made with the package controls', env.controlsSha512, sha512(readFileSync(join(pkgDir, 'inputs', 'controls.json'))));
expectEq('run made with the baseline case file', env.casesSha512, load(baseDir, 'inputs', 'cases-index.json').fullCasesSha512);
expectEq('comparison names the package suite', cmp.suite.sha512, sha512(readFileSync(join(pkgDir, 'inputs', 'suite.json'))));
expectEq('comparison names the package register', cmp.register.sha512, sha512(readFileSync(join(pkgDir, 'inputs', 'fixtures-v1.json'))));
const builds = Object.fromEntries(env.deployments.map((d) => [d.id, d]));
for (const s of suite.subjects) expectEq(`${s.id} build commit`, builds[s.id]?.commit, s.commit);
for (const c of controlsDoc.controls) {
  if (builds[c.id]) expectEq(`${c.id} build commit`, builds[c.id].commit, suite.subjects.find((s) => s.id === c.base).commit);
}
expectEq('cost tolerance', suite.comparison.costTolerance, cmp.costTolerance);
expectEq('run made with the package pin lock', env.pins?.lockSha512, sha512(readFileSync(join(pkgDir, 'inputs', 'vreg-upstream.lock.json'))));
for (const s of suite.subjects) expectEq(`${s.id} built with solc ${s.build.compiler}`, String(builds[s.id]?.compiler ?? '').startsWith(`${s.build.compiler}+`), true);
const missingPhases = ['boundary', 'controls', 'main'].filter((p) => !env.phases.includes(p));
expectEq('missing phases', missingPhases, cmp.missingPhases);
expectEq('schema and framework version', ['walletwall.quantum-lab/verifier-regression/comparison.v1', '1'], [cmp.schema, cmp.frameworkVersion]);
expectEq('suite id', suite.id, cmp.suite.id);
expectEq('register version and size', [register.version, String(register.fixtures.length)], [cmp.register.version, cmp.register.fixtures]);
const baseIndex = load(baseDir, 'inputs', 'cases-index.json');
const baseEnv = load(baseDir, 'records', 'evm', 'environment.json');
const baseDeps = Object.fromEntries((baseEnv.deployments ?? []).map((d) => [d.id, d]));
expectEq(
  'baseline named and its sealed entries',
  {
    package: suite.baseline.package,
    identity: readFileSync(join(baseDir, 'MANIFEST.wwip.identity.txt'), 'utf8').split(' ')[0],
    sealedEntries: [...new Set(load(baseDir, 'records', 'evm', 'verdicts.json').verdicts.flatMap((v) => Object.keys(v.entries)))].sort(),
  },
  cmp.baseline,
);
const readDigests = {
  suite: sha512(readFileSync(join(pkgDir, 'inputs', 'suite.json'))),
  controls: sha512(readFileSync(join(pkgDir, 'inputs', 'controls.json'))),
  lock: sha512(readFileSync(join(pkgDir, 'inputs', 'vreg-upstream.lock.json'))),
  casesSha512: env.casesSha512,
};
for (const n of ['environment', 'observations', 'keys', 'binding', 'boundary', 'controls']) readDigests[`${n}Sha512`] = sha512(readFileSync(join(pkgDir, 'records', 'evm', `${n}.json`)));
expectEq('the records and inputs the comparison read', readDigests, cmp.inputs);
const perSet = {};
for (const c of baseIndex.cases) perSet[c.parameterSet] = String(Number(perSet[c.parameterSet] ?? 0) + 1);
expectEq(
  'coverage',
  { byParameterSet: perSet, cases: String(baseIndex.cases.length), notExecuted: baseIndex.notExpressible.map((x) => ({ cases: String(x.cases), what: x.what, why: x.why })) },
  cmp.coverage,
);
// the forwarding probe is the instrument every observation is read through: it gates every replay below
const forwarderEqual = sameDigest(baseDeps['harness-forward']?.runtimeSha512, builds['harness-forward']?.runtimeSha512);
expectEq('forwarding probe runtime equal to the sealed one', forwarderEqual, cmp.harness.forwarderRuntimeEqual);

// ---- the rules, restated
const REGRESSION_CLASSES = ['FALSE_ACCEPTANCE', 'FALSE_REJECTION', 'INTERFACE_REFUSAL', 'UNSUPPORTED_INPUT', 'NO_VERDICT', 'HARNESS_INDUCED_FAILURE', 'RESOURCE_COST_REGRESSION', 'KEY_BINDING_CHANGE'];
function obsClass(expected, outcome) {
  if (outcome === 'NOT_EXPRESSIBLE') return 'unsupported';
  if (outcome === 'NO_VERDICT') return 'no-verdict';
  if (outcome === 'UNEXPECTED' || outcome === 'HARNESS_ERROR') return 'harness-failure';
  if (outcome === 'NOT_EXECUTED') return 'not-executed';
  if (outcome === 'ACCEPT') return expected === 'valid' ? 'accepted-valid' : 'false-accept';
  if (outcome === 'REJECT') return expected === 'valid' ? 'false-reject' : 'rejected-invalid';
  if (outcome === 'REVERT' || outcome === 'KEY_REFUSED') return expected === 'valid' ? 'refused-valid' : 'refused-invalid';
  throw new Error(`unknown outcome ${outcome}`);
}
const levelOf = (o) => (o === 'ACCEPT' || o === 'REJECT' ? 'answer' : o === 'REVERT' || o === 'KEY_REFUSED' ? 'refusal' : 'none');
const MEASURED = ['ACCEPT', 'REJECT', 'REVERT'];
const OUTCOMES = ['ACCEPT', 'REJECT', 'REVERT', 'KEY_REFUSED', 'NOT_EXPRESSIBLE', 'NO_VERDICT', 'UNEXPECTED', 'HARNESS_ERROR', 'NOT_EXECUTED'];
const UNREADABLE_REFERENCE = ['NOT_EXECUTED', 'UNEXPECTED', 'HARNESS_ERROR'];
const READABLE_PROBE = ['ACCEPT', 'REJECT', 'REVERT', 'NO_VERDICT'];
const OBSERVED = ['ACCEPT', 'REJECT', 'REVERT', 'KEY_REFUSED'];
const NOT_EXEC = { outcome: 'NOT_EXECUTED', gas: '0' };
const [tolNum, tolDen] = (() => {
  const [i, f = ''] = suite.comparison.costTolerance.split('.');
  return [BigInt(i + f), 10n ** BigInt(f.length)];
})();
const costRegressed = (ref, cand) => {
  if (cand.outcome !== ref.outcome || !MEASURED.includes(cand.outcome)) return false;
  const rg = BigInt(ref.gas);
  return rg > 0n && BigInt(cand.gas) * tolDen > rg * (tolDen + tolNum);
};
function inputRegressions(expected, ref, cand) {
  const out = new Set();
  const co = cand.outcome;
  const ro = ref.outcome;
  if (!OUTCOMES.includes(co) || !OUTCOMES.includes(ro)) throw new Error(`unknown outcome code ${co} or ${ro}`);
  let cc;
  let rc;
  if (expected) {
    cc = obsClass(expected, co);
    rc = obsClass(expected, ro);
    if (cc === 'false-accept') out.add('FALSE_ACCEPTANCE');
    if (cc === 'false-reject') out.add('FALSE_REJECTION');
    if (cc === 'refused-valid' || (levelOf(co) === 'refusal' && levelOf(ro) === 'answer')) out.add('INTERFACE_REFUSAL');
  } else {
    cc = { NOT_EXPRESSIBLE: 'unsupported', NO_VERDICT: 'no-verdict', UNEXPECTED: 'harness-failure', HARNESS_ERROR: 'harness-failure', NOT_EXECUTED: 'not-executed' }[co] ?? '';
    rc = ro === 'NOT_EXPRESSIBLE' ? 'unsupported' : '';
  }
  if (cc === 'unsupported' && rc !== 'unsupported') out.add('UNSUPPORTED_INPUT');
  if (cc === 'no-verdict') out.add('NO_VERDICT');
  if (cc === 'harness-failure' || cc === 'not-executed' || UNREADABLE_REFERENCE.includes(ro)) out.add('HARNESS_INDUCED_FAILURE');
  if (costRegressed(ref, cand)) out.add('RESOURCE_COST_REGRESSION');
  return out;
}

// exact decimal helpers (integers only)
const dec = (num, den, digits) => {
  const scale = 10n ** BigInt(digits);
  const q = (num * scale * 2n + den) / (2n * den);
  const s = q.toString().padStart(digits + 1, '0');
  return `${s.slice(0, -digits)}.${s.slice(-digits)}`;
};
function gasStats(xs) {
  if (!xs.length) return { n: '0' };
  const s = [...xs].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  const n = BigInt(s.length);
  const sum = s.reduce((a, b) => a + b, 0n);
  const mid2 = s.length % 2 ? s[(s.length - 1) / 2] * 2n : s[s.length / 2 - 1] + s[s.length / 2];
  return { max: String(s[s.length - 1]), mean: String((2n * sum + n) / (2n * n)), median: dec(mid2, 2n, 1), min: String(s[0]), n: String(s.length) };
}
function ratioStats(pairs) {
  const rs = pairs.filter(([r]) => r > 0n).map(([r, c]) => [c, r]);
  if (!rs.length) return { n: '0' };
  rs.sort(([a, b], [c, d]) => (a * d < c * b ? -1 : a * d > c * b ? 1 : 0));
  const m = rs.length;
  let mid;
  if (m % 2) mid = rs[(m - 1) / 2];
  else {
    const [a, b] = rs[m / 2 - 1];
    const [c, d] = rs[m / 2];
    mid = [a * d + c * b, 2n * b * d];
  }
  return { max: dec(...rs[m - 1], 4), median: dec(...mid, 4), min: dec(...rs[0], 4), n: String(m) };
}
const costBlock = (pairs) => ({
  candidateGas: gasStats(pairs.map(([, c]) => c)),
  increased: String(pairs.filter(([r, c]) => c > r).length),
  largestIncrease: String(pairs.reduce((m, [r, c]) => (c - r > m ? c - r : m), 0n)),
  ratio: ratioStats(pairs),
  referenceGas: gasStats(pairs.map(([r]) => r)),
  unchanged: String(pairs.filter(([r, c]) => c === r).length),
});

// ---- fixtures
const fixtures = register.fixtures.filter((f) => f.family === suite.family);
const expectations = {};
for (const f of fixtures) for (const id of f.select.binding ?? []) expectations[id] = { accepted: 'valid', 'not-accepted': 'invalid' }[f.expect] ?? null;
// every binding input a fixture names must be observed by every build compared, and by its reference
const requiredBinding = Object.keys(expectations);
const NON_OBS = { UNEXPECTED: 'harness-failure', HARNESS_ERROR: 'harness-failure', NO_VERDICT: 'no-verdict', NOT_EXPRESSIBLE: 'unsupported', NOT_EXECUTED: 'not-executed' };
const ORDER = ['harness-failure', 'no-verdict', 'unsupported', 'not-executed'];
function evaluateFixture(f, observed, expected, reference) {
  const violated = [];
  const kinds = Object.fromEntries(ORDER.map((k) => [k, []]));
  for (const id of Object.keys(expected).sort()) {
    const out = observed[id] ?? 'NOT_EXECUTED';
    if (out in NON_OBS) {
      kinds[NON_OBS[out]].push(id);
      continue;
    }
    if (f.expect === 'not-accepted') {
      if (out === 'ACCEPT') violated.push(id);
    } else if (f.expect === 'accepted') {
      if (out !== 'ACCEPT') violated.push(id);
    } else {
      const ref = reference[id] ?? 'NOT_EXECUTED';
      if (ref in NON_OBS) kinds['not-executed'].push(id);
      else if (ref !== out) violated.push(id);
    }
  }
  const status = violated.length ? 'violated' : !Object.keys(expected).length ? 'not-applicable' : ORDER.find((k) => kinds[k].length) ?? 'held';
  return { harnessFailure: kinds['harness-failure'], inputs: String(Object.keys(expected).length), noVerdict: kinds['no-verdict'], notExecuted: kinds['not-executed'], status, unsupported: kinds.unsupported, violated };
}
const selectCases = (f) =>
  Object.keys(cases)
    .sort()
    .filter((id) => {
      const c = cases[id];
      if (f.select.battery !== 'any' && c.source !== f.select.battery) return false;
      return f.select.labelIn ? f.select.labelIn.includes(c.label) : (c.flags ?? []).includes(f.select.flag);
    });

// ---- lookups
const subjects = Object.fromEntries(suite.subjects.map((s) => [s.id, s]));
const lineageReplay = {};
for (const s of suite.subjects) if (s.role === 'baseline-replay') lineageReplay[s.lineage] = s.id;
const obsBy = Object.fromEntries(Object.entries(obsRec.subjects).map(([sid, rows]) => [sid, Object.fromEntries(rows.map((r) => [r.id, r]))]));
const uniqueById = (rows, what) => {
  const out = {};
  for (const r of rows) {
    if (out[r.id]) throw new Error(`${what}: two rows for ${r.id}`);
    out[r.id] = r;
  }
  return out;
};
const bindingBy = {};
for (const r of bindRec.rows) {
  const of = (bindingBy[r.subject] ??= {});
  if (of[r.id]) throw new Error(`${r.subject}: two binding rows for ${r.id}`);
  of[r.id] = r;
}
const sealedRow = (id, lineage) => sealed[id]?.entries?.[lineage];
const sealedDerived = (id, ps, lineage) => derived.find((d) => d.id === id && d.parameterSet === ps && d.entry === lineage);
const keyMap = (s) => keyRecords(keyRec, s.commit, s.js).records;

// ---- replay
const replayExact = {};
for (const s of suite.subjects.filter((x) => x.role === 'baseline-replay')) {
  const rows = obsBy[s.id] ?? {};
  const mism = [];
  for (const id of Object.keys(cases).filter((i) => cases[i].parameterSet === s.parameterSet).sort()) {
    const want = sealedRow(id, s.lineage);
    const got = rows[id];
    if (!want || !got || want.outcome !== got.outcome || String(want.gas) !== String(got.gas)) mism.push(id);
  }
  const bmism = [];
  // every binding input the baseline holds for this lineage
  const held = [...new Set(derived.filter((d) => d.parameterSet === s.parameterSet && d.entry === s.lineage).map((d) => d.id))].filter((x) => x !== 'NOBLE').sort();
  for (const id of held) {
    const want = sealedDerived(id, s.parameterSet, s.lineage);
    const got = bindingBy[s.id]?.[id];
    if (!want || !got || ['outcome', 'gas', 'keySha512', 'signatureSha512'].some((k) => String(want[k]) !== String(got[k]))) bmism.push(id);
  }
  // the complete key inventory the baseline holds for the lineage: nothing missing, unexpected, repeated or different
  const expectedKeys = baselineInventory(baseKeys, s.lineage);
  const observedKeys = keyRecords(keyRec, s.commit, s.js);
  const inventory = inventoryCheck(expectedKeys, observedKeys.records, observedKeys.repeated);
  // the sealed runtime bytes of the build; a digest missing on either side is not equal
  const runtimeEqual = sameDigest(baseDeps[s.lineage]?.runtimeSha512, builds[s.id]?.runtimeSha512);
  replayExact[s.lineage] = mism.length === 0 && bmism.length === 0 && inventoryComplete(expectedKeys, inventory) && runtimeEqual && forwarderEqual;
  const got = cmp.replay[s.id];
  const short = (pks) => pks.map((pk) => pk.slice(0, 32));
  expectEq(`${s.id} case mismatches`, mism, got.caseMismatches.map((x) => x.id));
  expectEq(`${s.id} binding mismatches`, bmism, got.bindingMismatches);
  expectEq(
    `${s.id} key inventory`,
    {
      keysExpected: String(Object.keys(expectedKeys).length),
      keys: String(Object.keys(observedKeys.records).length),
      keysMissing: short(inventory.missing),
      keysUnexpected: short(inventory.unexpected),
      keysDuplicate: short(inventory.duplicate),
      keyMismatches: short(inventory.differing),
    },
    { keysExpected: got.keysExpected, keys: got.keys, keysMissing: got.keysMissing, keysUnexpected: got.keysUnexpected, keysDuplicate: got.keysDuplicate, keyMismatches: got.keyMismatches },
  );
  expectEq(`${s.id} exact`, replayExact[s.lineage], got.exact);
  const nCases = Object.keys(cases).filter((i) => cases[i].parameterSet === s.parameterSet).length;
  expectEq(`${s.id} lineage, cases, runtime and forwarding probe`, [s.lineage, String(nCases), runtimeEqual, forwarderEqual], [got.lineage, got.cases, got.runtimeEqual, got.forwarderEqual]);
}

// ---- one subject against one reference (the gas sweep summaries of the replays are checked after boundarySummary)
function assess(subject, rows, brows, refRows, refBinding, refBindingIds, refOk, refSubject) {
  const ps = subject.parameterSet;
  const classes = {};
  const regs = Object.fromEntries(REGRESSION_CLASSES.map((k) => [k, new Set()]));
  const levelChanges = [];
  const cost = { invalid: [], valid: [] };
  for (const id of Object.keys(cases).filter((i) => cases[i].parameterSet === ps).sort()) {
    const exp = cases[id].expected;
    const cand = rows[id] ?? NOT_EXEC;
    const ref = refRows[id] ?? NOT_EXEC;
    const cc = obsClass(exp, cand.outcome);
    classes[cc] = (classes[cc] ?? 0) + 1;
    const found = inputRegressions(exp, ref, cand);
    if (!refOk) found.add('HARNESS_INDUCED_FAILURE');
    for (const k of found) regs[k].add(id);
    if (levelOf(cand.outcome) !== levelOf(ref.outcome) && levelOf(cand.outcome) !== 'none' && levelOf(ref.outcome) !== 'none') {
      levelChanges.push({ candidate: cand.outcome, id, reference: ref.outcome });
    }
    if (cand.outcome === ref.outcome && MEASURED.includes(cand.outcome)) cost[exp].push([BigInt(ref.gas), BigInt(cand.gas)]);
  }
  const bindingRows = [];
  for (const id of [...new Set([...Object.keys(brows), ...refBindingIds, ...requiredBinding])].filter((x) => x !== 'NOBLE').sort()) {
    const c = brows[id] ?? NOT_EXEC;
    const [source, r] = refBinding(id);
    for (const code of [c.outcome, r?.outcome]) if (code !== undefined && !OUTCOMES.includes(code)) throw new Error(`${id}: unknown outcome code ${code}`);
    const row = { candidate: c.outcome, direction: '', id, referenceSource: source };
    if (!r) {
      Object.assign(row, { reference: 'NOT_EXECUTED', sameInputs: false });
      regs.HARNESS_INDUCED_FAILURE.add(id);
      bindingRows.push(row);
      continue;
    }
    const sameSig = r.signatureSha512 === c.signatureSha512;
    const same = sameSig && r.keySha512 === c.keySha512;
    Object.assign(row, { reference: r.outcome, sameInputs: same });
    if (!refOk || c.outcome === 'NOT_EXECUTED') regs.HARNESS_INDUCED_FAILURE.add(id);
    else if (!same) {
      if (sameSig && c.keySha512) {
        row.direction = 'key-argument';
        regs.KEY_BINDING_CHANGE.add(id);
      } else regs.HARNESS_INDUCED_FAILURE.add(id);
    } else {
      for (const k of inputRegressions(expectations[id] ?? null, r, c)) regs[k].add(id);
      if (c.outcome !== r.outcome && OBSERVED.includes(c.outcome) && OBSERVED.includes(r.outcome)) {
        row.direction = r.outcome === 'ACCEPT' ? 'stricter' : c.outcome === 'ACCEPT' ? 'looser' : 'level';
        regs.KEY_BINDING_CHANGE.add(id);
      }
    }
    bindingRows.push(row);
  }
  const mine = keyMap(subject);
  const theirs = keyMap(refSubject);
  for (const pk of new Set([...Object.keys(mine), ...Object.keys(theirs)])) {
    if (JSON.stringify(mine[pk] ?? null) !== JSON.stringify(theirs[pk] ?? null)) regs.KEY_BINDING_CHANGE.add(`key-argument:${pk.slice(0, 16)}`);
  }
  // a key the run records twice for this build is a fault of the harness's record
  for (const pk of keyRecords(keyRec, subject.commit, subject.js).repeated) regs.HARNESS_INDUCED_FAILURE.add(`key-record:${pk.slice(0, 16)}:duplicate`);
  return { bindingRows, classes, cost, levelChanges, regs };
}
const asLists = (regs) => Object.fromEntries(REGRESSION_CLASSES.map((k) => [k, [...regs[k]].sort()]));
const detectedOf = (regs) => REGRESSION_CLASSES.filter((k) => regs[k].size > 0);
const sealedBindingRef = (lineage, ps) => (id) => {
  const r = sealedDerived(id, ps, lineage);
  return r ? ['sealed', r] : ['replay', bindingBy[lineageReplay[lineage]]?.[id] ?? null];
};
const inRunBindingRef = (other) => (id) => [`run:${other}`, bindingBy[other]?.[id] ?? null];
const sealedRows = (lineage) => Object.fromEntries(Object.keys(cases).filter((id) => sealedRow(id, lineage)).map((id) => [id, sealedRow(id, lineage)]));

// the gas sweeps the suite lists for a subject that are missing or hold no stipend; an unlisted or repeated sweep is not
// a run of the suite
function sweepGaps(subjectId, listed) {
  const mine = bndRec.sweeps.filter((x) => x.subject === subjectId);
  const counts = {};
  for (const x of mine) counts[x.id] = (counts[x.id] ?? 0) + 1;
  if (Object.keys(counts).some((id) => !listed.includes(id)) || Object.values(counts).some((n) => n > 1)) throw new Error(`${subjectId}: a gas sweep not listed, or a case swept twice`);
  return listed.filter((id) => !counts[id] || !mine.find((x) => x.id === id).probes.length).map((id) => `boundary:${id}:not-executed`);
}

function boundarySummary(subjectId) {
  const out = [];
  const wrong = [];
  const unreadable = [];
  const nonMonotone = [];
  for (const s of bndRec.sweeps.filter((x) => x.subject === subjectId)) {
    const exp = s.expected;
    const full = s.full.outcome;
    const probes = [...s.probes].sort((a, b) => Number(a.stipend) - Number(b.stipend));
    const bad = [];
    let breaks = 0;
    let prev = null;
    for (const p of probes) {
      if (!READABLE_PROBE.includes(p.outcome)) {
        if (!unreadable.includes(s.id)) unreadable.push(s.id);
        continue;
      }
      if ((p.outcome === 'ACCEPT' || p.outcome === 'REJECT') && ['false-accept', 'false-reject'].includes(obsClass(exp, p.outcome))) bad.push(`${p.stipend}:${p.outcome}`);
      const r = p.outcome === 'NO_VERDICT' ? 0 : p.outcome === 'REVERT' ? 1 : p.outcome === full ? 2 : null;
      if (r === null || (prev !== null && r < prev)) breaks += 1;
      if (r !== null) prev = r;
    }
    const counts = {};
    for (const p of probes) counts[p.outcome] = (counts[p.outcome] ?? 0) + 1;
    out.push({
      expected: exp,
      fullGas: String(s.full.gas),
      fullOutcome: full,
      id: s.id,
      answerOutcome: s.answer.outcome,
      answerStipend: String(s.answer.stipend),
      orderBreaks: String(breaks),
      outcomes: Object.fromEntries(Object.keys(counts).sort().map((k) => [k, String(counts[k])])),
      responseOutcome: s.response.outcome,
      responseStipend: String(s.response.stipend),
      stipends: String(probes.length),
      wrong: bad,
    });
    if (bad.length) wrong.push(s.id);
    if (breaks) nonMonotone.push(s.id);
  }
  return { cases: out, nonMonotone, unreadable, wrong };
}

for (const s of suite.subjects.filter((x) => x.role === 'baseline-replay')) expectEq(`${s.id} boundary`, boundarySummary(s.id), cmp.replayBoundary[s.id]);

const decision = (o) => (o === 'ACCEPT' ? 'accept' : ['REJECT', 'REVERT', 'KEY_REFUSED', 'THROW'].includes(o) ? 'not-accept' : null);

const myVerdicts = {};
const myOk = {};
for (const s of suite.subjects.filter((x) => x.role === 'candidate')) {
  const want = cmp.candidates[s.id];
  const lineage = s.lineage;
  const bd = builds[s.id];
  expectEq(
    `${s.id} lineage, reference and build`,
    [lineage, replayExact[lineage], { commit: bd.commit, compiler: bd.compiler, deployGas: bd.deployGas, runtimeBytes: bd.runtimeBytes, runtimeSha512: bd.runtimeSha512 }],
    [want.lineage, want.referenceReproduced, want.build],
  );
  const rows = obsBy[s.id] ?? {};
  const brows = bindingBy[s.id] ?? {};
  const refOk = replayExact[lineage];
  const a = assess(s, rows, brows, sealedRows(lineage), sealedBindingRef(lineage, s.parameterSet), Object.keys(bindingBy[lineageReplay[lineage]] ?? {}), refOk, subjects[lineageReplay[lineage]]);
  // gas sweep
  const b = boundarySummary(s.id);
  if (missingPhases.includes('boundary')) a.regs.HARNESS_INDUCED_FAILURE.add('boundary:not-executed');
  else {
    for (const g of sweepGaps(s.id, suite.boundary.cases[s.parameterSet] ?? [])) a.regs.HARNESS_INDUCED_FAILURE.add(g);
    for (const id of b.wrong) a.regs[b.cases.find((x) => x.id === id).expected === 'invalid' ? 'FALSE_ACCEPTANCE' : 'FALSE_REJECTION'].add(`boundary:${id}`);
    for (const id of b.unreadable) a.regs.HARNESS_INDUCED_FAILURE.add(`boundary:${id}`);
    expectEq(`${s.id} boundary`, b, want.boundary);
  }
  // fixtures
  const fx = {};
  for (const f of fixtures) {
    if (f.select.binding) {
      const expected = Object.fromEntries(f.select.binding.map((i) => [i, f.expect === 'accepted' ? 'valid' : 'invalid']));
      const observed = Object.fromEntries(f.select.binding.filter((i) => brows[i]).map((i) => [i, brows[i].outcome]));
      const reference = Object.fromEntries(f.select.binding.map((i) => [i, (sealedBindingRef(lineage, s.parameterSet)(i)[1] ?? NOT_EXEC).outcome]));
      fx[f.id] = evaluateFixture(f, observed, expected, reference);
    } else {
      const ids = selectCases(f).filter((i) => cases[i].parameterSet === s.parameterSet);
      const expected = Object.fromEntries(ids.map((i) => [i, cases[i].expected]));
      const observed = Object.fromEntries(ids.filter((i) => rows[i]).map((i) => [i, rows[i].outcome]));
      const reference = Object.fromEntries(ids.map((i) => [i, (sealedRow(i, lineage) ?? NOT_EXEC).outcome]));
      fx[f.id] = evaluateFixture(f, observed, expected, reference);
    }
  }
  // a fixture an input of which did not run, or ran unreadably, is a harness-induced failure in its own right
  for (const [fid, st] of Object.entries(fx)) if (st.status === 'not-executed' || st.status === 'harness-failure') a.regs.HARNESS_INDUCED_FAILURE.add(`fixture:${fid}`);
  expectEq(`${s.id} classes`, Object.fromEntries(Object.entries(a.classes).map(([k, v]) => [k, String(v)])), want.classes);
  expectEq(`${s.id} regressions`, asLists(a.regs), want.regressions);
  expectEq(`${s.id} detected`, detectedOf(a.regs), want.detected);
  expectEq(`${s.id} level changes`, a.levelChanges, want.levelChanges);
  for (const pop of ['valid', 'invalid']) expectEq(`${s.id} cost ${pop}`, costBlock(a.cost[pop]), want.cost[pop]);
  expectEq(`${s.id} binding rows`, a.bindingRows, want.binding.rows);
  expectEq(`${s.id} binding changes`, [...a.regs.KEY_BINDING_CHANGE].filter((x) => !x.startsWith('key-argument:')).sort(), want.binding.changes);
  expectEq(`${s.id} fixtures`, fx, want.fixtures);
  // differential
  const comparators = { 'dilithium-py': {}, noble: {} };
  for (const [id, c] of Object.entries(cases)) {
    if (c.parameterSet !== s.parameterSet) continue;
    comparators['dilithium-py'][id] = c.dilithiumPy;
    comparators.noble[id] = sealed[id]?.noble ?? '';
    for (const [e, o] of Object.entries(sealed[id]?.entries ?? {})) (comparators[`sealed:${e}`] ??= {})[id] = o.outcome;
  }
  comparators[`replay:${lineageReplay[lineage]}`] = Object.fromEntries(Object.entries(obsBy[lineageReplay[lineage]] ?? {}).map(([k, v]) => [k, v.outcome]));
  for (const o of suite.subjects) {
    if (o.role === 'candidate' && o.id !== s.id && o.parameterSet === s.parameterSet) comparators[`run:${o.id}`] = Object.fromEntries(Object.entries(obsBy[o.id] ?? {}).map(([k, v]) => [k, v.outcome]));
  }
  const diff = {};
  for (const name of Object.keys(comparators).sort()) {
    let agree = 0;
    let disagree = 0;
    const disagreements = [];
    for (const id of Object.keys(rows).sort()) {
      const x = decision(rows[id].outcome);
      const y = decision(comparators[name][id]);
      if (x === null || y === null) continue;
      if (x === y) agree += 1;
      else {
        disagree += 1;
        disagreements.push(id);
      }
    }
    if (agree || disagree) diff[name] = { agree: String(agree), disagree: String(disagree), disagreements };
  }
  expectEq(`${s.id} differential`, diff, want.differential);
  // key argument
  const mine = keyMap(s);
  const rep = keyMap(subjects[lineageReplay[lineage]]);
  expectEq(`${s.id} key argument`, { equalToReplay: Object.keys(mine).length > 0 && JSON.stringify(canon(mine)) === JSON.stringify(canon(rep)), keys: String(Object.keys(mine).length) }, want.keyArgument);
  // previous candidate
  let prevDetected = [];
  expectEq(`${s.id} compared with a previous candidate`, Boolean(s.previous), 'againstPrevious' in want);
  if (s.previous) {
    const p = subjects[s.previous];
    const pa = assess(s, rows, brows, obsBy[p.id] ?? {}, inRunBindingRef(p.id), Object.keys(bindingBy[p.id] ?? {}), true, p);
    prevDetected = detectedOf(pa.regs);
    expectEq(`${s.id} against previous: which`, p.id, want.againstPrevious.previous);
    expectEq(`${s.id} against previous regressions`, asLists(pa.regs), want.againstPrevious.regressions);
    expectEq(`${s.id} against previous level changes`, pa.levelChanges, want.againstPrevious.levelChanges);
    for (const pop of ['valid', 'invalid']) expectEq(`${s.id} against previous cost ${pop}`, costBlock(pa.cost[pop]), want.againstPrevious.cost[pop]);
    expectEq(`${s.id} against previous detected`, prevDetected, want.againstPrevious.detected);
    expectEq(`${s.id} against previous binding changes`, [...pa.regs.KEY_BINDING_CHANGE].filter((x) => !x.startsWith('key-argument:')).sort(), want.againstPrevious.bindingChanges);
  }
  const verdict = detectedOf(a.regs).length || prevDetected.length ? 'REGRESSION_DETECTED' : 'NO_REGRESSION_DETECTED';
  myVerdicts[s.id] = verdict;
  expectEq(`${s.id} verdict`, verdict, want.verdict);
}

// ---- controls: against the unpatched base build (decides detection) and against the sealed baseline
const runControls = Object.fromEntries(ctrlRec.controls.map((c) => [c.id, c]));
for (const spec of controlsDoc.controls) {
  const c = runControls[spec.id];
  const want = cmp.controls[spec.id];
  if (!c || missingPhases.includes('controls')) {
    myOk[spec.id] = false;
    expectEq(`${spec.id} not executed`, { detected: [], detectedAgainstBaseline: [], executed: false, expect: spec.expect, ok: false, targets: spec.targets }, want);
    continue;
  }
  expectEq(`${spec.id} declared and executed`, [spec.targets, spec.expect, true], [want.targets, want.expect, want.executed]);
  const base = subjects[c.base];
  const subj = { ...base, id: c.id };
  const rows = uniqueById(c.observations, `${c.id} observations`);
  const brows = uniqueById(c.binding, `${c.id} binding`);
  const vb = assess(subj, rows, brows, obsBy[base.id] ?? {}, inRunBindingRef(base.id), Object.keys(bindingBy[base.id] ?? {}), true, base);
  const vs = assess(subj, rows, brows, sealedRows(base.lineage), sealedBindingRef(base.lineage, base.parameterSet), Object.keys(bindingBy[lineageReplay[base.lineage]] ?? {}), replayExact[base.lineage], subjects[lineageReplay[base.lineage]]);
  // a class counts only on inputs whose observation the defect changed against the base build
  const caseKey = (r) => (r ? `${r.outcome}/${r.gas}` : null);
  const bindKey = (r) => (r ? `${r.outcome}/${r.gas}/${r.keySha512}/${r.signatureSha512}` : null);
  const baseRows = obsBy[base.id] ?? {};
  const baseBind = bindingBy[base.id] ?? {};
  const changed = new Set();
  for (const id of new Set([...Object.keys(rows), ...Object.keys(baseRows)])) if (caseKey(rows[id]) !== caseKey(baseRows[id])) changed.add(id);
  for (const id of new Set([...Object.keys(brows), ...Object.keys(baseBind)])) {
    if (id !== 'NOBLE' && bindKey(brows[id]) !== bindKey(baseBind[id])) changed.add(id);
  }
  // ... and only where the base build's own observation of the input does not already show the class
  const baseShows = (id) => {
    const b0 = cases[id] ? (baseRows[id] ?? NOT_EXEC) : (baseBind[id] ?? NOT_EXEC);
    return inputRegressions(cases[id] ? cases[id].expected : (expectations[id] ?? null), b0, b0);
  };
  const byChange = Object.fromEntries(REGRESSION_CLASSES.map((k) => [k, [...vb.regs[k]].filter((i) => changed.has(i) && !baseShows(i).has(k)).sort()]));
  const detected = REGRESSION_CLASSES.filter((k) => byChange[k].length > 0);
  expectEq(`${spec.id} changed inputs`, String(changed.size), want.changedInputs);
  expectEq(`${spec.id} detected`, detected, want.detected);
  expectEq(`${spec.id} counts`, Object.fromEntries(detected.map((k) => [k, String(byChange[k].length)])), want.counts);
  expectEq(`${spec.id} detected against the baseline`, detectedOf(vs.regs), want.detectedAgainstBaseline);
  expectEq(`${spec.id} counts against the baseline`, Object.fromEntries(detectedOf(vs.regs).map((k) => [k, String(vs.regs[k].size)])), want.countsAgainstBaseline);
  expectEq(`${spec.id} collateral`, detected.filter((k) => !spec.expect.includes(k)), want.collateral);
  expectEq(`${spec.id} examples`, Object.fromEntries(spec.expect.filter((k) => byChange[k].length).map((k) => [k, byChange[k].slice(0, 3)])), want.examples);
  expectEq(`${spec.id} run facts`, [c.functionPresent, c.build?.patches ?? []], [want.functionPresent, want.patches]);
  myOk[spec.id] = spec.expect.every((k) => detected.includes(k));
  expectEq(`${spec.id} ok`, myOk[spec.id], want.ok);
}

// ---- the summary
expectEq('summary: replay exact', Object.values(replayExact).every(Boolean), cmp.summary.replayExact);
expectEq('summary: verdicts', myVerdicts, cmp.summary.candidates);
const okCount = controlsDoc.controls.filter((c) => myOk[c.id]).length;
expectEq('summary: controls detected', `${okCount} of ${controlsDoc.controls.length}`, cmp.summary.controlsDetected);
expectEq('candidates and controls covered', [Object.keys(myVerdicts).sort(), Object.keys(myOk).sort()], [Object.keys(cmp.candidates).sort(), Object.keys(cmp.controls).sort()]);

// what this recount itself concluded from the records, whatever the comparison record says
const replayBySubject = Object.fromEntries(suite.subjects.filter((x) => x.role === 'baseline-replay').map((s) => [s.id, replayExact[s.lineage]]));
console.log(`recount ${JSON.stringify({ replayExact: replayBySubject, verdicts: myVerdicts, controlsDetected: `${okCount} of ${controlsDoc.controls.length}` })}`);
console.log(`${checks} checks, ${failures} mismatches`);
process.exit(failures === 0 && checks > 0 ? 0 : 1);
