// Independent verification of a sealed verifier regression package (Node.js built-ins only, offline).
//
// A second implementation, in another language, of the comparison rules in python/walletwall_quantum/vreg: it reads
// the run's raw records and the sealed baseline package, recounts every class, regression, cost ratio, binding change
// and control detection from them, and checks that records/comparison.json says the same. It shares no code with the
// Python comparison. Usage: node evm/tools/vreg_verify.mjs EVIDENCE_DIR BASELINE_DIR
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

const [pkgDir, baseDir] = process.argv.slice(2);
if (!pkgDir || !baseDir) {
  console.error('usage: node evm/tools/vreg_verify.mjs EVIDENCE_DIR BASELINE_DIR');
  process.exit(2);
}
const load = (...p) => JSON.parse(readFileSync(join(...p), 'utf8'));
const cmp = load(pkgDir, 'records', 'comparison.json');
const suite = load(pkgDir, 'inputs', 'suite.json');
const register = load(pkgDir, 'inputs', 'fixtures-v1.json');
const obsRec = load(pkgDir, 'records', 'evm', 'observations.json');
const bindRec = load(pkgDir, 'records', 'evm', 'binding.json');
const ctrlRec = load(pkgDir, 'records', 'evm', 'controls.json');
const bndRec = load(pkgDir, 'records', 'evm', 'boundary.json');
const cases = Object.fromEntries(load(baseDir, 'inputs', 'cases-index.json').cases.map((c) => [c.id, c]));
const sealed = Object.fromEntries(load(baseDir, 'records', 'evm', 'verdicts.json').verdicts.map((v) => [v.id, v]));
const derived = load(baseDir, 'records', 'evm', 'derived.json').derived;

let failures = 0;
let checks = 0;
const expectEq = (what, got, want) => {
  checks += 1;
  if (JSON.stringify(got) !== JSON.stringify(want)) {
    failures += 1;
    console.error(`MISMATCH ${what}: recomputed ${JSON.stringify(got)} but comparison.json has ${JSON.stringify(want)}`);
  }
};

// ---- the rules, restated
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
const isAnswer = (o) => o === 'ACCEPT' || o === 'REJECT';
const isRefusal = (o) => o === 'REVERT' || o === 'KEY_REFUSED';
const measured = (o) => o === 'ACCEPT' || o === 'REJECT' || o === 'REVERT';
// tolerance as a ratio of integers: "0.01" -> 1/100
const [tolNum, tolDen] = (() => {
  const [i, f = ''] = suite.comparison.costTolerance.split('.');
  return [BigInt(i + f), 10n ** BigInt(f.length)];
})();
const costRegression = (rg, cg) => rg > 0n && cg * tolDen > rg * (tolDen + tolNum);

function regressionsOf(expected, ref, cand) {
  const out = new Set();
  const rc = obsClass(expected, ref.outcome);
  const cc = obsClass(expected, cand.outcome);
  if (cc === 'false-accept') out.add('FALSE_ACCEPTANCE');
  if (cc === 'false-reject') out.add('FALSE_REJECTION');
  if (cc === 'refused-valid' || (isRefusal(cand.outcome) && isAnswer(ref.outcome))) out.add('INTERFACE_REFUSAL');
  if (cc === 'unsupported' && rc !== 'unsupported') out.add('UNSUPPORTED_INPUT');
  if (cc === 'no-verdict') out.add('NO_VERDICT');
  if (cc === 'harness-failure' || cc === 'not-executed') out.add('HARNESS_INDUCED_FAILURE');
  if (measured(cand.outcome) && measured(ref.outcome) && costRegression(BigInt(ref.gas), BigInt(cand.gas))) out.add('RESOURCE_COST_REGRESSION');
  return out;
}

const lineageReplay = {};
for (const s of suite.subjects) if (s.role === 'baseline-replay') lineageReplay[s.lineage] = s.id;
const bindingBy = {};
for (const r of bindRec.rows) (bindingBy[r.subject] ??= {})[r.id] = r;

// ---- replay exactness
const replayExact = {};
for (const s of suite.subjects.filter((x) => x.role === 'baseline-replay')) {
  const rows = Object.fromEntries(obsRec.subjects[s.id].map((r) => [r.id, r]));
  let mism = 0;
  for (const id of Object.keys(cases).filter((i) => cases[i].parameterSet === s.parameterSet)) {
    const want = sealed[id]?.entries?.[s.lineage];
    const got = rows[id];
    if (!want || !got || want.outcome !== got.outcome || String(want.gas) !== String(got.gas)) mism += 1;
  }
  let bmism = 0;
  for (const id of ['BX-VALID', 'BX-A-PLUS-1', 'BX-T1-PLUS-1', 'BX-TR-BIT', 'BX-A-PLUS-Q', 'BX-T1-PLUS-Q', 'BX-TR-SUBST', 'BX-TR-SUBST-B']) {
    const want = derived.find((d) => d.id === id && d.parameterSet === s.parameterSet && d.entry === s.lineage);
    const got = bindingBy[s.id]?.[id];
    if (!want || !got || ['outcome', 'gas', 'keySha512', 'signatureSha512'].some((k) => String(want[k]) !== String(got[k]))) bmism += 1;
  }
  replayExact[s.lineage] = mism === 0 && bmism === 0 && cmp.replay[s.id].keyMismatches.length === 0;
  expectEq(`${s.id} case mismatches`, mism, cmp.replay[s.id].caseMismatches.length);
  expectEq(`${s.id} binding mismatches`, bmism, cmp.replay[s.id].bindingMismatches.length);
  expectEq(`${s.id} exact`, replayExact[s.lineage], cmp.replay[s.id].exact);
}

// ---- one subject (candidate or control) against its lineage
function assess(subject, rowsList, brows) {
  const rows = Object.fromEntries(rowsList.map((r) => [r.id, r]));
  const classes = {};
  const regs = {};
  const add = (k, id) => (regs[k] ??= new Set()).add(id);
  const refOk = replayExact[subject.lineage];
  const ratios = [];
  for (const id of Object.keys(cases).filter((i) => cases[i].parameterSet === subject.parameterSet).sort()) {
    const exp = cases[id].expected;
    const cand = rows[id] ?? { outcome: 'NOT_EXECUTED', gas: '0' };
    const ref = sealed[id]?.entries?.[subject.lineage] ?? { outcome: 'NOT_EXECUTED', gas: '0' };
    const cc = obsClass(exp, cand.outcome);
    classes[cc] = (classes[cc] ?? 0) + 1;
    const found = regressionsOf(exp, ref, cand);
    if (!refOk) found.add('HARNESS_INDUCED_FAILURE');
    for (const k of found) add(k, id);
    if (exp === 'valid' && measured(cand.outcome) && measured(ref.outcome) && BigInt(ref.gas) > 0n) ratios.push([BigInt(cand.gas), BigInt(ref.gas)]);
  }
  const replayRows = bindingBy[lineageReplay[subject.lineage]] ?? {};
  // every input the subject or the replay ran: one the replay ran and the subject did not is not executed
  for (const id of [...new Set([...Object.keys(brows), ...Object.keys(replayRows)])].sort()) {
    if (id === 'NOBLE') continue;
    const c = brows[id] ?? { outcome: 'NOT_EXECUTED' };
    const sealedRow = derived.find((d) => d.id === id && d.parameterSet === subject.parameterSet && d.entry === subject.lineage);
    const ref = sealedRow ?? replayRows[id];
    if (!ref || ref.keySha512 !== c.keySha512 || ref.signatureSha512 !== c.signatureSha512 || !refOk) add('HARNESS_INDUCED_FAILURE', id);
    else if (c.outcome === 'NOT_EXPRESSIBLE') add('UNSUPPORTED_INPUT', id);
    else if (['NO_VERDICT', 'UNEXPECTED', 'HARNESS_ERROR', 'NOT_EXECUTED'].includes(c.outcome)) add('HARNESS_INDUCED_FAILURE', id);
    else if (c.outcome !== ref.outcome) add('KEY_BINDING_CHANGE', id);
    for (const f of register.fixtures) {
      if (!(f.select.binding ?? []).includes(id)) continue;
      if (f.expect === 'not-accepted' && c.outcome === 'ACCEPT') add('FALSE_ACCEPTANCE', id);
      if (f.expect === 'accepted' && c.outcome === 'REJECT') add('FALSE_REJECTION', id);
    }
  }
  return { classes, regs, ratios };
}

const ratioDecimal = ([num, den]) => {
  const scale = 10000n;
  const q = (num * scale * 2n + den) / (2n * den);
  const s = q.toString().padStart(5, '0');
  return `${s.slice(0, -4)}.${s.slice(-4)}`;
};
const cmpRatio = (a, b) => (a[0] * b[1] < b[0] * a[1] ? -1 : a[0] * b[1] > b[0] * a[1] ? 1 : 0);

for (const s of suite.subjects.filter((x) => x.role === 'candidate')) {
  const want = cmp.candidates[s.id];
  const { classes, regs, ratios } = assess(s, obsRec.subjects[s.id], bindingBy[s.id] ?? {});
  for (const sw of bndRec.sweeps.filter((x) => x.subject === s.id)) {
    for (const smp of [sw.least, sw.response, ...sw.samples]) {
      if (smp.outcome === 'ACCEPT' && sw.expected === 'invalid') regs.FALSE_ACCEPTANCE = (regs.FALSE_ACCEPTANCE ?? new Set()).add(`boundary:${sw.id}`);
      if (smp.outcome === 'REJECT' && sw.expected === 'valid') regs.FALSE_REJECTION = (regs.FALSE_REJECTION ?? new Set()).add(`boundary:${sw.id}`);
      if (smp.outcome === 'UNEXPECTED') regs.HARNESS_INDUCED_FAILURE = (regs.HARNESS_INDUCED_FAILURE ?? new Set()).add(`boundary:${sw.id}`);
    }
  }
  expectEq(`${s.id} classes`, Object.fromEntries(Object.entries(classes).sort().map(([k, v]) => [k, String(v)])), Object.fromEntries(Object.entries(want.classes).sort()));
  for (const k of Object.keys(want.regressions)) expectEq(`${s.id} ${k}`, [...(regs[k] ?? [])].sort(), want.regressions[k]);
  ratios.sort(cmpRatio);
  const r = want.cost.valid.ratio;
  if (ratios.length) {
    expectEq(`${s.id} valid ratio min`, ratioDecimal(ratios[0]), r.min);
    expectEq(`${s.id} valid ratio max`, ratioDecimal(ratios[ratios.length - 1]), r.max);
    expectEq(`${s.id} valid ratio n`, String(ratios.length), r.n);
  }
  const verdict = Object.values(regs).some((x) => x.size > 0) ? 'REGRESSION_DETECTED' : 'NO_REGRESSION_DETECTED';
  expectEq(`${s.id} verdict`, verdict, want.verdict);
}

for (const c of ctrlRec.controls) {
  const base = suite.subjects.find((x) => x.id === c.base);
  const { regs } = assess({ ...base, id: c.id }, c.observations, Object.fromEntries(c.binding.map((r) => [r.id, r])));
  const detected = Object.keys(regs).filter((k) => regs[k].size > 0).sort();
  expectEq(`${c.id} detected`, detected, [...cmp.controls[c.id].detected].sort());
  expectEq(`${c.id} ok`, c.expect.every((k) => detected.includes(k)), cmp.controls[c.id].ok);
}

console.log(`${checks} checks, ${failures} mismatches`);
process.exit(failures === 0 && checks > 0 ? 0 : 1);
