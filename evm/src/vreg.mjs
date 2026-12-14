// Verifier regression (one run): the cases of a sealed baseline through every subject of a suite (the baseline's own
// builds again, and the candidates), the baseline's binding inputs, a gas-boundary sweep, and the suite's deliberately
// defective controls. Local simulated EVM only; public vectors and synthetic keys only. Nothing upstream is modified:
// a control's patch changes the compiler input in memory.
//
// Usage (from evm/, after npm ci):
//   node src/vreg.mjs --suite ../experiments/vr01/suite.json --zknox DIR --solc DIR --solc-probe DIR
//                     --pins vreg-upstream.lock.json --cases CASES.json --out DIR [--phases main,boundary,controls]
//   node src/vreg.mjs --write-pins --suite ../experiments/vr01/suite.json --zknox DIR --pins vreg-upstream.lock.json
// Writes number-free JSON records into OUT.
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { join, posix, dirname } from 'node:path';
import { ethers } from 'ethers';
import { ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { shake256 } from '@noble/hashes/sha3.js';
import { compileSources, importClosure } from './compile.mjs';
import { createWorld } from './world.mjs';
import { nobleVerdict } from './inputs.mjs';
import { ascii, hex, unhex, with0x, writeRecord } from './lib.mjs';
import { EMC_REMAPPINGS, EMC_VENDOR_COMPILER, EMC_VENDOR_SETTINGS } from './emc_upstream.mjs';
import {
  CALL_GAS,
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
} from './vreg_suite.mjs';

const has = (name) => process.argv.includes(name);
const arg = (name, fallback) => {
  const i = process.argv.indexOf(name);
  if (i < 0 || !process.argv[i + 1]) {
    if (fallback !== undefined) return fallback;
    throw new Error(`missing ${name}`);
  }
  return process.argv[i + 1];
};
const EVM_DIR = new URL('..', import.meta.url).pathname.replace(/\/$/, '');
const REPO = dirname(EVM_DIR);
const abi = ethers.AbiCoder.defaultAbiCoder();
const log = (...a) => console.log(new Date().toISOString(), ...a);
const NOBLE = { 'ML-DSA-65': ml_dsa65, 'ML-DSA-87': ml_dsa87 };
const Q = 8380417;
/** The gas of the uncapped re-run of a call that had no verdict under the cap (not used to decide anything). */
const SUITE_SCHEMA = 'walletwall.quantum-lab/verifier-regression';

// ------------------------------------------------------------------------------------------------ pins

function suiteFiles(suite) {
  const out = {};
  for (const s of suite.subjects) {
    const rels = out[s.commit] ?? new Set();
    rels.add(`js:${s.js}`);
    for (const r of [suite.upstream.helperHex, ...suite.upstream.records]) rels.add(r);
    rels.add(`entry:${s.entry}`);
    out[s.commit] = rels;
  }
  return out;
}

const byCodePoint = (a, b) => (a < b ? -1 : a > b ? 1 : 0);

function pinnedFiles(root, suite) {
  const out = {};
  for (const [commit, rels] of Object.entries(suiteFiles(suite))) {
    const wt = `${root}/z-${commit.slice(0, 8)}`;
    const head = execFileSync('git', ['-C', wt, 'rev-parse', 'HEAD']).toString().trim();
    if (head !== commit) throw new Error(`${wt} is at ${head}, not ${commit}`);
    const files = new Set();
    for (const r of rels) {
      if (r.startsWith('entry:')) for (const u of Object.keys(importClosure(wt, r.slice(6), suite.upstream.remappings))) files.add(u);
      else if (r.startsWith('js:')) for (const u of jsImportClosure(wt, r.slice(3))) files.add(u);
      else files.add(r);
    }
    for (const rel of files) out[`${commit}/${rel}`] = sha512Hex(readFileSync(posix.join(wt, rel)));
  }
  return Object.fromEntries(Object.keys(out).sort(byCodePoint).map((k) => [k, out[k]]));
}

function checkPins(root, suite, lockPath) {
  const lock = JSON.parse(readFileSync(lockPath, 'utf8'));
  const now = pinnedFiles(root, suite);
  const diffs = [...new Set([...Object.keys(lock.files), ...Object.keys(now)])].filter((k) => lock.files[k] !== now[k]);
  if (diffs.length) throw new Error(`upstream files differ from the pin lock: ${diffs.join(', ')}`);
  return lock;
}

// ------------------------------------------------------------------------------------------------ builds

function solcPathIn(dir, version) {
  const rec = JSON.parse(readFileSync(join(dir, 'solc-record.json'), 'utf8'));
  const b = rec.builds.find((x) => x.version === version);
  if (!b) throw new Error(`no verified solc ${version} in ${dir}`);
  // the binary must still be the one verified against the official release list when it was fetched
  if (sha512Hex(readFileSync(join(dir, b.path))) !== b.sha512) throw new Error(`solc ${version} in ${dir} is not the verified binary`);
  return { path: join(dir, b.path), record: b };
}

/** The suite writes every number as a string; solc wants booleans and numbers. */
function solcSettings(s) {
  const bool = (v) => {
    if (v !== 'true' && v !== 'false') throw new Error(`not a boolean string: ${v}`);
    return v === 'true';
  };
  return { evmVersion: s.evmVersion, viaIR: bool(s.viaIR), optimizer: { enabled: bool(s.optimizer.enabled), runs: Number(s.optimizer.runs) } };
}

const selectorOf = (signature) => ethers.id(signature).slice(0, 10);

// ------------------------------------------------------------------------------------------------ binding inputs

/** Coefficient c of polynomial f in a ZKNOX key (layout in python/walletwall_quantum/emc/expand.py), and a setter. */
function zknoxCoeff(blob, f, c) {
  const off = f * 1056 + 32 + 32 * Math.floor(c / 8) + (28 - 4 * (c % 8));
  return { off, value: Buffer.from(blob.slice(off, off + 4)).readUInt32BE(0) };
}
function zknoxWithCoeff(blob, f, c, v) {
  const out = Uint8Array.from(blob);
  const { off } = zknoxCoeff(blob, f, c);
  Buffer.from(out.buffer, out.byteOffset, out.length).writeUInt32BE(v >>> 0, off);
  return out;
}

async function vendorExpand(worktree, subject, publicKey) {
  const mod = await import(`${worktree}/${subject.js}`);
  const fn = subject.parameterSet === 'ML-DSA-87' ? mod.publicKeyToBlob87 : mod.publicKeyToBlob65;
  return unhex(fn(publicKey));
}

/**
 * The binding inputs of EVM ML-DSA conformance 01 for one ZKNOX calldata subject (the same labels, so the same keys,
 * message and signatures), plus the expanded key one byte longer and one byte shorter.
 */
async function bindingInputs(suite, subject, worktree) {
  const ps = subject.parameterSet;
  const N = NOBLE[ps];
  const seed32 = (label) => shake256(ascii(label), { dkLen: 32 });
  const ctx = ascii(suite.binding.context);
  const message = shake256(ascii(suite.binding.messageLabel), { dkLen: 371 });
  const kA = N.keygen(seed32(`${suite.binding.seedLabel}${ps}/A`));
  const kB = N.keygen(seed32(`${suite.binding.seedLabel}${ps}/B`));
  const sigA = N.sign(message, kA.secretKey, { context: ctx, extraEntropy: false });
  const trA = shake256(kA.publicKey, { dkLen: 64 });
  const trB = shake256(kB.publicKey, { dkLen: 64 });
  const skBx = Uint8Array.from(kB.secretKey);
  if (hex(skBx.slice(64, 128)) !== hex(trB)) throw new Error('unexpected secret-key layout');
  skBx.set(trA, 64);
  const sigBx = N.sign(message, skBx, { context: ctx, extraEntropy: false });
  const zA = await vendorExpand(worktree, subject, kA.publicKey);
  const zB = await vendorExpand(worktree, subject, kB.publicKey);
  const zTr = (blob, tr) => {
    const out = Uint8Array.from(blob);
    out.set(tr, out.length - 64);
    return out;
  };
  const nA = ps === 'ML-DSA-65' ? 30 : 56; // the first t1_hat polynomial: k * l
  const zVals = { a: zknoxCoeff(zA, 0, 0).value, t: zknoxCoeff(zA, nA, 0).value };
  const inputs = [
    ['BX-VALID', 'the vendor expansion of A, A\'s signature', zA, sigA],
    ['BX-A-PLUS-1', 'A_hat[0][0] coefficient 0 increased by 1 mod q', zknoxWithCoeff(zA, 0, 0, (zVals.a + 1) % Q), sigA],
    ['BX-T1-PLUS-1', 't1_hat[0] coefficient 0 increased by 1 mod q', zknoxWithCoeff(zA, nA, 0, (zVals.t + 1) % Q), sigA],
    ['BX-TR-BIT', 'one bit of tr flipped', (() => { const o = Uint8Array.from(zA); o[o.length - 1] ^= 1; return o; })(), sigA],
    ['BX-A-PLUS-Q', 'A_hat[0][0] coefficient 0 written as c + q (same residue, outside [0, q))', zknoxWithCoeff(zA, 0, 0, zVals.a + Q), sigA],
    ['BX-T1-PLUS-Q', 't1_hat[0] coefficient 0 written as c + q (same residue, outside [0, q))', zknoxWithCoeff(zA, nA, 0, zVals.t + Q), sigA],
    ['BX-TR-SUBST', 'B\'s A_hat and t1_hat with A\'s tr; a signature by B\'s key computed over A\'s tr', zTr(zB, trA), sigBx],
    ['BX-TR-SUBST-B', 'the vendor expansion of B (unedited); the same signature', zB, sigBx],
    ['BX-KEY-TRAILING', 'the vendor expansion of A with one zero byte appended', Uint8Array.from([...zA, 0]), sigA],
    ['BX-KEY-SHORT', 'the vendor expansion of A without its last byte', zA.slice(0, zA.length - 1), sigA],
  ];
  const noble = {
    sigA_underA: nobleVerdict(ps, sigA, message, kA.publicKey, ctx),
    sigBx_underA: nobleVerdict(ps, sigBx, message, kA.publicKey, ctx),
    sigBx_underB: nobleVerdict(ps, sigBx, message, kB.publicKey, ctx),
  };
  return { message, ctx, inputs, noble };
}

// ------------------------------------------------------------------------------------------------ the run

async function writePins() {
  const suite = loadSuite(arg('--suite'));
  const lock = {
    schema: `${SUITE_SCHEMA}/upstream-lock.v1`,
    repository: suite.upstream.repository,
    license: suite.upstream.license,
    subjects: Object.fromEntries(suite.subjects.map((s) => [s.id, { commit: s.commit, branch: s.branch, entry: s.entry }])),
    files: pinnedFiles(arg('--zknox'), suite),
  };
  writeFileSync(arg('--pins'), JSON.stringify(lock, null, 1) + '\n');
  log('wrote', arg('--pins'), Object.keys(lock.files).length, 'files');
}

async function main() {
  const A = { suite: arg('--suite'), zknox: arg('--zknox'), solc: arg('--solc'), solcProbe: arg('--solc-probe'), pins: arg('--pins'), cases: arg('--cases'), out: arg('--out') };
  const phases = new Set(arg('--phases', 'main,boundary,controls').split(','));
  for (const ph of phases) if (!['main', 'boundary', 'controls'].includes(ph)) throw new Error(`unknown phase ${ph} (main, boundary, controls)`);
  mkdirSync(A.out, { recursive: true });
  const suite = loadSuite(A.suite);
  const controlsDoc = loadControls(join(REPO, suite.controls), suite);
  const lock = checkPins(A.zknox, suite, A.pins);
  log('pins OK', Object.keys(lock.files).length);
  const caseText = readFileSync(A.cases);
  const cases = JSON.parse(caseText.toString('utf8')).cases;
  log('cases', cases.length);

  const world = await createWorld('edr');
  const call = async (to, I, fn, args) => I.decodeFunctionResult(fn, await world.call(to, I.encodeFunctionData(fn, args), CALL_GAS));

  // ---- deployment order: the baseline's Keccak-f[1600] helper first, as EVM ML-DSA conformance 01 deployed it, so
  // the replayed builds bind the same helper address and deploy the same runtime bytes as the sealed records
  const replayCommit = suite.subjects.find((s) => s.role === 'baseline-replay').commit;
  const helperHexOf = (commit) => readFileSync(join(`${A.zknox}/z-${commit.slice(0, 8)}`, suite.upstream.helperHex), 'utf8').trim();
  const helpers = {};
  const deployHelper = async (commit) => {
    if (helpers[commit]) return helpers[commit];
    const h = helperHexOf(commit);
    const d = await world.deploy(world.rawInitcode(h));
    helpers[commit] = { address: d.address, runtimeBytes: d.runtimeBytes, deployGas: d.gasUsed, runtimeSha512: sha512Hex(unhex(d.code)), codehash: ethers.keccak256(d.code).slice(2), fileSha512: sha512Hex(readFileSync(join(`${A.zknox}/z-${commit.slice(0, 8)}`, suite.upstream.helperHex))) };
    return helpers[commit];
  };
  await deployHelper(replayCommit);

  // ---- probes: compiled exactly as EVM ML-DSA conformance 01 compiled its forwarding probe
  const pSolc = solcPathIn(A.solcProbe, EMC_VENDOR_COMPILER);
  const compileProbe = (unit, contract) => compileSources({ solc: pSolc.path, sources: { [unit]: readFileSync(join(EVM_DIR, unit), 'utf8') }, unit, contract, settings: EMC_VENDOR_SETTINGS, remappings: EMC_REMAPPINGS });
  const fwdC = compileProbe('probe/EmcForward.sol', 'EmcForward');
  const gasC = compileProbe('probe/VregGas.sol', 'VregGas');
  const P = new ethers.Interface(fwdC.abi);
  const G = new ethers.Interface(gasC.abi);
  const fwd = await world.deploy(fwdC.bytecode);
  const gasProbe = await world.deploy(gasC.bytecode);
  const deployments = [
    { id: 'harness-forward', runtimeBytes: fwd.runtimeBytes, deployGas: fwd.gasUsed, runtimeSha512: sha512Hex(unhex(fwd.code)), compiler: fwdC.compilerVersion, sourceSha512: fwdC.sourceSha512 },
    { id: 'harness-gas', runtimeBytes: gasProbe.runtimeBytes, deployGas: gasProbe.gasUsed, runtimeSha512: sha512Hex(unhex(gasProbe.code)), compiler: gasC.compilerVersion, sourceSha512: gasC.sourceSha512 },
  ];
  const fwdCall = async (to, data) => P.decodeFunctionResult('fwd', await world.call(fwd.address, P.encodeFunctionData('fwd', [to, data]), CALL_GAS));
  const stipendCall = async (to, data, stipend) => G.decodeFunctionResult('call', await world.call(gasProbe.address, G.encodeFunctionData('call', [to, data, stipend]), CALL_GAS));

  // ---- subject builds (the vendor's compiler and profile, as the suite pins them)
  const solc = solcPathIn(A.solc, suite.subjects[0].build.compiler);
  const builds = {};
  const build = async (subject, patches = null) => {
    const wt = checkoutOf(A.zknox, subject);
    let sources = importClosure(wt, subject.entry, suite.upstream.remappings);
    let applied = [];
    if (patches) ({ sources, applied } = applyPatches(sources, patches));
    if (subject.build.compiler !== solc.record.version) throw new Error(`${subject.id}: compiler ${subject.build.compiler} is not ${solc.record.version}`);
    const c = compileSources({ solc: solc.path, sources, unit: subject.entry, contract: subject.contract, settings: solcSettings(subject.build.settings), remappings: suite.upstream.remappings });
    const helper = await deployHelper(subject.commit);
    const dep = await world.deploy(c.bytecode + abi.encode(['address'], [helper.address]).slice(2));
    const I = new ethers.Interface(c.abi);
    return { subject, I, address: dep.address, applied, methodIdentifiers: c.methodIdentifiers,
      record: { id: subject.id, role: subject.role, commit: subject.commit, compiler: c.compilerVersion, runtimeBytes: dep.runtimeBytes, deployGas: dep.gasUsed, runtimeSha512: sha512Hex(unhex(dep.code)), sourceSha512: c.sourceSha512, helper: { address: helper.address, runtimeSha512: helper.runtimeSha512, codehash: helper.codehash }, functions: Object.keys(c.methodIdentifiers).sort(), patches: applied } };
  };

  // ---- the cases through one built subject (the interface the subject declares decides what is expressible)
  const keyCache = new Map();
  const keyOf = async (subject, pkHex) => {
    const k = `${subject.commit}:${subject.js}:${pkHex}`;
    if (!keyCache.has(k)) {
      try {
        const blob = await vendorExpand(checkoutOf(A.zknox, subject), subject, unhex(pkHex));
        keyCache.set(k, { prepared: true, blob });
      } catch (e) {
        keyCache.set(k, { prepared: false, refusal: String(e.message ?? e).split('\n')[0].slice(0, 160) });
      }
    }
    return keyCache.get(k);
  };
  // A forwarded call that ran out of gas is asked again as a direct call carrying the whole cap, as a transaction to
  // the verifier would be. Its return data is read with the forwarded call's shape rules; an EVM revert is a refusal,
  // out of gas again is no verdict, and any other error is the harness's (never a verdict).
  const settle = async (to, data, r) => {
    if (r.outcome !== 'NO_VERDICT') return r;
    let ret;
    try {
      ret = await world.call(to, data, CALL_GAS);
    } catch (e) {
      const c = classifyCallError(e);
      if (c.outcome === 'NO_VERDICT') return { ...r, detail: 'out of gas under the EIP-7825 cap, also as a direct call' };
      return { outcome: c.outcome, detail: `as a direct call with the whole cap: ${c.detail}`, gas: r.gas, forwardedNoVerdict: true };
    }
    const est = await world.estimate(to, data);
    const d = readDirect(ret);
    return { outcome: d.outcome, detail: `answered as a direct call with the whole cap (${d.detail}); the forwarded call ran out of gas`, gas: r.gas, forwardedNoVerdict: true, txGasEstimate: est.ok ? est.gas : null };
  };
  const observe = async (b, c) => {
    const s = b.subject;
    const fn = s.interface.function;
    if (!hasFunction(b.methodIdentifiers, fn)) {
      // the harness would call a function the build does not have: whatever comes back is not the verifier's answer
      const data = selectorOf(fn) + abi.encode(['bytes', 'bytes', 'bytes'], [with0x(c.pk), with0x(c.msg), with0x(c.sig)]).slice(2);
      const raw = readForwarded(await fwdCall(b.address, data), (ret) => b.I.parseError(ret)?.name);
      return { outcome: 'HARNESS_ERROR', detail: `the build has no ${fn}`, gas: 0, raw };
    }
    if (c.ctx.length !== 0 && s.interface.context !== 'true') return { outcome: 'NOT_EXPRESSIBLE', detail: 'this entry takes the empty context only', gas: 0 };
    const key = await keyOf(s, c.pk);
    if (!key.prepared) {
      // a key of the FIPS 204 size must be prepared: a refusal of one is a failure to read, not a refusal of an input
      const outcome = keyRefusalOutcome(s.parameterSet, c.pk.length / 2);
      return { outcome, detail: `the vendor key preparation refused this key: ${key.refusal}`, gas: 0 };
    }
    const data = b.I.encodeFunctionData(fn, [with0x(hex(key.blob)), with0x(c.msg), with0x(c.sig), with0x(c.ctx)]);
    return settle(b.address, data, readForwarded(await fwdCall(b.address, data), (ret) => b.I.parseError(ret)?.name));
  };
  const observeAll = async (b) => {
    const rows = [];
    for (const c of cases.filter((x) => x.parameterSet === b.subject.parameterSet)) rows.push({ id: c.id, ...(await observe(b, c)) });
    return rows;
  };
  const bindingRows = async (b) => {
    const s = b.subject;
    const wt = checkoutOf(A.zknox, s);
    const { message, ctx, inputs, noble } = await bindingInputs(suite, s, wt);
    const rows = [];
    for (const [id, what, blob, sig] of inputs) {
      const fn = s.interface.function;
      let r;
      if (!hasFunction(b.methodIdentifiers, fn)) r = { outcome: 'HARNESS_ERROR', detail: `the build has no ${fn}`, gas: 0 };
      else if (s.interface.context !== 'true') r = { outcome: 'NOT_EXPRESSIBLE', detail: 'this entry takes the empty context only', gas: 0 };
      else {
        const data = b.I.encodeFunctionData(fn, [with0x(hex(blob)), message, sig, ctx]);
        r = await settle(b.address, data, readForwarded(await fwdCall(b.address, data), (ret) => b.I.parseError(ret)?.name));
      }
      rows.push({ id, parameterSet: s.parameterSet, subject: s.id, what, keyBytes: blob.length, keySha512: sha512Hex(blob), signatureSha512: sha512Hex(sig), ...r });
    }
    rows.push({ id: 'NOBLE', parameterSet: s.parameterSet, subject: s.id, what: 'the off-chain verdicts of the two signatures under the true public keys', ...noble, outcome: 'RECORD', detail: '', gas: 0 });
    return rows;
  };

  const records = {};
  const env = {
    schema: `${SUITE_SCHEMA}/environment.v1`,
    node: process.version,
    platform: `${process.platform}-${process.arch}`,
    packages: Object.fromEntries(['hardhat', '@nomicfoundation/edr', 'ethers', '@noble/post-quantum', '@noble/hashes'].map((p) => [p, JSON.parse(readFileSync(join(EVM_DIR, 'node_modules', p, 'package.json'), 'utf8')).version])),
    evm: { client: world.clientVersion, chainId: world.chainId, network: 'edr: osaka, EIP-7825 cap, EIP-170 and EIP-3860 limits' },
    solc: { subjects: solc.record, probes: pSolc.record },
    pins: { lockSha512: sha512Hex(readFileSync(A.pins)), files: Object.keys(lock.files).length },
    suiteSha512: sha512Hex(readFileSync(A.suite)),
    controlsSha512: sha512Hex(readFileSync(join(REPO, suite.controls))),
    casesSha512: sha512Hex(caseText),
    phases: [...phases].sort(),
  };

  for (const s of suite.subjects) builds[s.id] = await build(s);
  for (const b of Object.values(builds)) deployments.push(b.record);
  log('built', Object.keys(builds).join(' '));

  if (phases.has('main')) {
    const observations = {};
    const keys = [];
    for (const b of Object.values(builds)) {
      observations[b.subject.id] = await observeAll(b);
      log('observed', b.subject.id, observations[b.subject.id].length);
    }
    for (const [k, v] of keyCache) {
      const [commit, js, pkHex] = k.split(':');
      keys.push({ commit, js, pkSha512: sha512Hex(unhex(pkHex)), ...(v.prepared ? { prepared: true, blobBytes: v.blob.length, blobSha512: sha512Hex(v.blob) } : { prepared: false, refusal: v.refusal }) });
    }
    keys.sort((a, b) => byCodePoint(a.commit + a.js + a.pkSha512, b.commit + b.js + b.pkSha512));
    const binding = [];
    for (const b of Object.values(builds)) binding.push(...(await bindingRows(b)));
    records.observations = { schema: `${SUITE_SCHEMA}/observations.v1`, subjects: observations };
    records.keys = { schema: `${SUITE_SCHEMA}/keys.v1`, keys };
    records.binding = { schema: `${SUITE_SCHEMA}/binding.v1`, rows: binding };
    log('binding', binding.length);
  }

  if (phases.has('boundary')) {
    const sweeps = [];
    for (const b of Object.values(builds)) {
      const s = b.subject;
      for (const id of suite.boundary.cases[s.parameterSet]) {
        const c = cases.find((x) => x.id === id);
        if (!c) throw new Error(`boundary case ${id} is not in the case file`);
        const key = await keyOf(s, c.pk);
        const data = b.I.encodeFunctionData(s.interface.function, [with0x(hex(key.blob)), with0x(c.msg), with0x(c.sig), with0x(c.ctx)]);
        const full = await readForwarded(await fwdCall(b.address, data), (ret) => b.I.parseError(ret)?.name);
        // every stipend tried is kept, the binary searches' probes included, and the comparison reads all of them
        const probes = new Map();
        const at = async (stipend) => {
          if (!probes.has(stipend)) probes.set(stipend, { stipend, ...readStipend(await stipendCall(b.address, data, stipend), stipend) });
          return probes.get(stipend);
        };
        // two thresholds located by binary search: a stipend whose outcome is not no verdict while the stipend one gas
        // below it gives no verdict (response), and one that gives the full-gas outcome while one gas below does not
        // (answer). The outcome need not change only once as the stipend grows, so each is a located change, not a
        // proven least stipend; then stipends below, between and above them
        const top = full.gas * 2;
        const topAt = await at(top);
        if (topAt.outcome !== full.outcome) throw new Error(`${s.id} ${id}: twice the forwarded gas gives ${topAt.outcome}, not ${full.outcome}`);
        const response = await leastSuch(0, top, async (x) => (await at(x)).outcome !== 'NO_VERDICT');
        const answer = await leastSuch(0, top, async (x) => (await at(x)).outcome === full.outcome);
        for (const st of sweepPlan(response, answer, top)) await at(st);
        sweeps.push({
          subject: s.id,
          id,
          expected: c.expected,
          full: { outcome: full.outcome, gas: full.gas },
          answer: { stipend: answer, outcome: probes.get(answer).outcome, gas: probes.get(answer).gas },
          response: { stipend: response, outcome: probes.get(response).outcome, gas: probes.get(response).gas },
          probes: [...probes.values()].sort((p, q) => p.stipend - q.stipend),
        });
      }
      log('boundary', s.id);
    }
    records.boundary = { schema: `${SUITE_SCHEMA}/boundary.v1`, sweeps };
  }

  if (phases.has('controls')) {
    const out = [];
    for (const c of controlsDoc.controls) {
      const base = suite.subjects.find((s) => s.id === c.base);
      const subject = controlSubject(base, c);
      const b = c.kind === 'source-patch' ? await build(subject, c.patches) : { ...builds[base.id], subject, record: { ...builds[base.id].record, id: c.id, role: 'control', patches: [] } };
      const rows = await observeAll(b);
      const binding = await bindingRows(b);
      out.push({ id: c.id, kind: c.kind, base: c.base, targets: c.targets, expect: c.expect, build: b.record, functionPresent: hasFunction(b.methodIdentifiers, subject.interface.function), interface: subject.interface, observations: rows, binding });
      log('control', c.id, rows.length);
    }
    records.controls = { schema: `${SUITE_SCHEMA}/controls.v1`, controls: out };
  }

  env.deployments = deployments;
  env.helpers = Object.entries(helpers).map(([commit, h]) => ({ commit, ...h }));
  writeRecord(join(A.out, 'environment.json'), env);
  for (const [name, rec] of Object.entries(records)) writeRecord(join(A.out, `${name}.json`), rec);
  log('done');
}

(has('--write-pins') ? writePins() : main()).catch((e) => {
  console.error(e);
  process.exit(1);
});
