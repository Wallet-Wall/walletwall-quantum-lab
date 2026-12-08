// Stateful hash conformance 01: the published LMS and HSS verifier of stateful hash feasibility 01 (pinned, unchanged)
// against the known answers of RFC 8554 Appendix F and RFC 9858 Appendix A, the cases derived from them, NIST's own
// LMS verification cases, and synthetic HSS cases. Local simulated EVM only; nothing here verifies, signs or decides
// anything for an application.
//
// Usage (from evm/, after the install path of README.md):
//   node src/shc.mjs --ext DIR --solc-dir DIR --pins lms-upstream.lock.json --plan PLAN --vectors FILE --out DIR
//
// What is run, on the two simulated networks of hardhat.config.js (every reading is taken on both and must agree),
// under the two builds that compile (the authors' compiler and the laboratory's):
//   1. every case of target "entry" through the three published entry points, which read their input as
//      key || signature || 32-byte value; the authors' Meter reads the gas of an accepted input;
//   2. every case of target "function", and NIST's sixteen cases, through the published LMS verification function
//      (RFC 8554 Algorithm 6a), which the probe of stateful hash feasibility 01 exposes on a whole message: the probe
//      inherits the published source unchanged and adds no check;
//   3. the cases the plan names, with less and less gas offered to the function;
//   4. one valid input sent twice, as two transactions, to one entry point.
// HSS is verified by the published code only inside its entry point, with a 32-byte value as the message; no
// published function verifies HSS on a whole message, and the harness composes none. A gas figure is kept only with
// an accepted signature. A call that ended without a stated reason gave no verdict and is never a rejection. Records
// written to OUT: environment, deployments, cases, entry, function, gaslimits, replay. Two runs produce byte-identical
// records.
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { ethers } from 'ethers';
import hardhatConfig from '../hardhat.config.js';
import { compileSources, splitCbor } from './compile.mjs';
import { createWorld } from './world.mjs';
import { LMS_UPSTREAM, SHF_CONTRACTS, SHF_PROFILES, readPinned, shfCheckPins, shfClosure } from './shf_impls.mjs';
import { classifyEntry, classifyProbe, consistent } from './shf_rules.mjs';
import { MAX_INITCODE, MAX_RUNTIME, TX_GAS_CAP, byteLength, concat, hex, sha256Hex, sha512Hex, unhex, writeRecord } from './lib.mjs';

const SCHEMA = 'walletwall.quantum-lab/stateful-hash-conformance-01/';
/** Gas offered to one call on the uncapped network (its block gas limit is 120,000,000). */
export const UNCAPPED_GAS = 110_000_000;
/** Gas offered to the verifier by the harness's caller when no limit is under test. */
export const INNER_GAS = 12_000_000;
const NETS = ['capped', 'uncapped'];
const SHARES = { '2/1': [2, 1], '1/1': [1, 1], '3/4': [3, 4], '1/2': [1, 2], '1/4': [1, 4] };

const log = (...a) => console.log(new Date().toISOString(), ...a);
const asciiOnly = (s) => String(s).replace(/[^\x20-\x7e]/g, '?');
const x = (u8) => '0x' + hex(u8);

function loadCases(path) {
  const bytes = readFileSync(path);
  const doc = JSON.parse(bytes.toString('ascii'));
  if (doc.schema !== SCHEMA + 'vectors.v1') throw new Error(`${path}: schema ${doc.schema}`);
  const byId = new Map();
  for (const c of doc.cases) {
    if (byId.has(c.id)) throw new Error(`duplicate case ${c.id}`);
    if (!['entry', 'function'].includes(c.target)) throw new Error(`${c.id}: target ${c.target}`);
    byId.set(c.id, { ...c, pk: unhex(c.publicKey), signature: unhex(c.signature), message: unhex(c.message) });
  }
  return { doc, byId, sha512: sha512Hex(bytes), bytes: bytes.length };
}

/** NIST's LMS signature verification vectors of one revision: the prompt, the expected results and the reasons. */
function loadNist(roots, revision) {
  const dir = `gen-val/json-files/LMS-sigVer-${revision}`;
  const read = (name) => JSON.parse(readPinned(roots, 'vectors', `${dir}/${name}.json`).toString('utf8'));
  const [prompt, expected, projection] = [read('prompt'), read('expectedResults'), read('internalProjection')];
  const rows = [];
  for (const g of prompt.testGroups) {
    const eg = expected.testGroups.find((t) => t.tgId === g.tgId);
    const pg = projection.testGroups.find((t) => t.tgId === g.tgId);
    for (const t of g.tests) {
      const passed = eg.tests.find((e) => e.tcId === t.tcId).testPassed;
      if (typeof passed !== 'boolean') throw new Error(`NIST ${revision} case ${t.tcId}: no expected result`);
      rows.push({
        id: `nist/${revision}/${t.tcId}`, family: 'nist', target: 'function', vector: `nist/${revision}`, parameterSets: [[g.lmsMode, g.lmOtsMode]],
        expected: passed ? 'ACCEPT' : 'NOT_ACCEPT', change: asciiOnly(pg.tests.find((e) => e.tcId === t.tcId).reason ?? ''),
        pk: unhex(g.publicKey), message: unhex(t.message), signature: unhex(t.signature), opinions: {},
      });
    }
  }
  return rows;
}

function deploymentFacts(c) {
  const { code, cborBytes } = splitCbor(c.deployedBytecode);
  const runtimeBytes = byteLength(c.deployedBytecode);
  return {
    creationBytes: byteLength(c.bytecode), runtimeBytes, eip170Headroom: MAX_RUNTIME - runtimeBytes, eip3860Headroom: MAX_INITCODE - byteLength(c.bytecode),
    runtimeSha512: sha512Hex(unhex(c.deployedBytecode)), runtimeSansCborSha256: sha256Hex(unhex(code)), cborBytes, compilerVersion: c.compilerVersion, warnings: c.warnings.length,
  };
}

async function main(A) {
  const roots = { ext: A.ext, evm: new URL('..', import.meta.url).pathname.replace(/\/$/, '') };
  const pinned = shfCheckPins(roots, JSON.parse(readFileSync(A.pins, 'utf8')));
  log('pins OK', Object.keys(pinned).length, 'upstream files');
  const planBytes = readFileSync(A.plan);
  const plan = JSON.parse(planBytes.toString('ascii'));
  const solcRecord = JSON.parse(readFileSync(join(A.solcDir, 'solc-record.json'), 'utf8'));
  const solcOf = (version) => {
    const b = solcRecord.builds.find((y) => y.version === version);
    if (!b) throw new Error(`no verified solc ${version} in ${A.solcDir}`);
    return join(A.solcDir, b.path);
  };
  const V = loadCases(A.vectors);
  if (V.doc.planSha512 !== sha512Hex(planBytes)) throw new Error('the vectors were made from another plan');
  const nist = [...loadNist(roots, '1.0'), ...loadNist(roots, 'SP800-208')];
  const cases = [...V.byId.values()];
  log('cases', cases.length, '; NIST', nist.length);

  const worlds = { capped: await createWorld('edr'), uncapped: await createWorld('edrUncapped') };
  const gasOf = { capped: TX_GAS_CAP, uncapped: UNCAPPED_GAS };
  log('worlds', worlds.capped.clientVersion);

  // ---------------------------------------------------------------- builds and deployments
  const deployments = [];
  const D = {};
  for (const prof of SHF_PROFILES) {
    for (const c of SHF_CONTRACTS) {
      const row = { contract: c.id, name: c.contract, unit: c.unit, origin: c.origin, profile: prof.id, compiler: prof.compiler };
      let built;
      try {
        built = compileSources({ solc: solcOf(prof.compiler), sources: shfClosure(roots, c.unit), unit: c.unit, contract: c.contract, settings: prof.settings });
      } catch (e) {
        const line = String(e.message ?? e).split('\n').find((l) => /Error/.test(l)) ?? String(e.message ?? e).split('\n')[0];
        deployments.push({ ...row, compiled: false, compileError: asciiOnly(line).slice(0, 200) });
        continue;
      }
      Object.assign(row, { compiled: true, ...deploymentFacts(built), sourceSha512: built.sourceSha512, networks: {} });
      const I = new ethers.Interface(built.abi);
      for (const net of NETS) {
        const dep = await worlds[net].deploy(built.bytecode);
        if (dep.runtimeBytes !== row.runtimeBytes) throw new Error(`${c.id}: deployed ${dep.runtimeBytes} bytes, compiled ${row.runtimeBytes}`);
        row.networks[net] = { deployed: true, deployGas: dep.gasUsed };
        ((D[prof.id] ??= {})[c.id] ??= {})[net] = { address: dep.address, I };
      }
      if (row.networks.capped.deployGas !== row.networks.uncapped.deployGas) throw new Error(`${c.id}/${prof.id}: the two networks deployed it differently`);
      deployments.push(row);
    }
  }
  const usable = (profile, contract) => Boolean(D[profile]?.meter && D[profile]?.caller && D[profile]?.[contract]);
  const profiles = SHF_PROFILES.filter((p) => usable(p.id, 'probe') && SHF_CONTRACTS.filter((c) => c.entry).every((c) => usable(p.id, c.id)));
  if (profiles.length < 2) throw new Error('fewer than two builds compile');

  const meter = async (net, profile, target, input) => {
    const M = D[profile].meter[net];
    const raw = await worlds[net].call(M.address, M.I.encodeFunctionData('meter', [target, x(input)]), gasOf[net]);
    const r = M.I.decodeFunctionResult('meter', raw);
    return { gas: Number(r[0]), ok: r[1] };
  };
  const callWith = async (net, profile, target, input, gasLimit = INNER_GAS) => {
    const C = D[profile].caller[net];
    const raw = await worlds[net].call(C.address, C.I.encodeFunctionData('callWith', [target, x(input), gasLimit]), gasOf[net]);
    const r = C.I.decodeFunctionResult('callWith', raw);
    return { ok: r[0], ret: r[1], gas: Number(r[2]) };
  };
  const onBoth = async (what, f) => {
    const [a, b] = [await f('uncapped'), await f('capped')];
    if (JSON.stringify(a) !== JSON.stringify(b)) throw new Error(`${what}: the two networks disagree (${JSON.stringify(a).slice(0, 160)} / ${JSON.stringify(b).slice(0, 160)})`);
    return a;
  };
  const entryInput = (c) => concat(c.pk, c.signature, c.message);
  /** One call of the probe's verification function; returns the outcome and, if accepted, the gas. */
  const probeCall = async (net, profile, c, gasLimit = INNER_GAS) => {
    const P = D[profile].probe[net];
    const w = await callWith(net, profile, P.address, unhex(P.I.encodeFunctionData('verify', [x(c.pk), x(c.signature), x(c.message)])), gasLimit);
    if (!w.ok) return { ...classifyProbe({ ok: false, ret: w.ret }) };
    const out = P.I.decodeFunctionResult('verify', w.ret);
    return { ...classifyProbe({ ok: true }, out[0]), functionGas: Number(out[1]), callGas: w.gas };
  };

  // ---------------------------------------------------------------- 1. the published entry points
  const entryRows = [];
  for (const prof of profiles) {
    for (const contract of SHF_CONTRACTS.filter((y) => y.entry)) {
      let accepted = 0;
      for (const c of cases.filter((y) => y.target === 'entry')) {
        const input = entryInput(c);
        const r = await onBoth(`${c.id} on ${contract.id}/${prof.id}`, async (net) => {
          const target = D[prof.id][contract.id][net].address;
          const m = await meter(net, prof.id, target, input);
          const w = await callWith(net, prof.id, target, input);
          return { meterGas: m.gas, meterOk: m.ok, ...classifyEntry({ ok: w.ok, ret: w.ret }) };
        });
        if (r.meterOk !== (r.outcome === 'ACCEPT')) throw new Error(`${c.id} on ${contract.id}/${prof.id}: the Meter's flag and the returned value disagree`);
        const row = { case: c.id, contract: contract.id, profile: prof.id, inputBytes: input.length, outcome: r.outcome, detail: r.detail, consistent: consistent(c.expected, r.outcome) };
        if (r.outcome === 'ACCEPT') {
          row.gas = r.meterGas; // a cost is kept only with an accepted signature
          accepted++;
        }
        entryRows.push(row);
      }
      log('entry', contract.id, prof.id, accepted, 'accepted');
    }
  }

  // ---------------------------------------------------------------- 2. the verification function on whole messages
  const functionRows = [];
  const accepted = {};
  for (const prof of profiles) {
    let n = 0;
    for (const c of [...cases.filter((y) => y.target === 'function'), ...nist]) {
      const r = await onBoth(`${c.id} on the function/${prof.id}`, async (net) => probeCall(net, prof.id, c));
      const row = { case: c.id, profile: prof.id, messageBytes: c.message.length, outcome: r.outcome, detail: r.detail, consistent: consistent(c.expected, r.outcome) };
      if (r.outcome === 'ACCEPT') {
        Object.assign(row, { gas: r.functionGas, callGas: r.callGas });
        (accepted[prof.id] ??= {})[c.id] = r.callGas;
        n++;
      }
      functionRows.push(row);
    }
    log('function', prof.id, n, 'accepted');
  }

  // ---------------------------------------------------------------- 3. less and less gas offered to the function
  const gasRows = [];
  for (const prof of profiles) {
    for (const item of plan.gasLadder.items) {
      const reference = accepted[prof.id]?.[item];
      if (reference === undefined) throw new Error(`gas ladder ${item}/${prof.id}: the reference was not accepted`);
      for (const [input, id] of [['valid', item], ['negative', `${item}!${plan.gasLadder.negative}`]]) {
        const c = V.byId.get(id);
        for (const share of plan.gasLadder.shares) {
          const [num, den] = SHARES[share];
          const limit = Math.floor((num * reference) / den);
          const r = await onBoth(`gas ${share} ${id}/${prof.id}`, async (net) => probeCall(net, prof.id, c, limit));
          // too little gas may leave either input without a verdict; it must never turn a valid signature into a
          // rejection or a changed one into an acceptance
          const fine = input === 'valid' ? ['ACCEPT', 'NO_VERDICT'].includes(r.outcome) : ['REJECT', 'NO_VERDICT'].includes(r.outcome);
          gasRows.push({ item, input, case: id, profile: prof.id, referenceGas: reference, share, gasLimit: limit, outcome: r.outcome, detail: r.detail, consistent: fine });
        }
      }
    }
  }
  log('gas limits');

  // ---------------------------------------------------------------- 4. one valid input, two transactions
  const replayRows = [];
  {
    const c = V.byId.get(plan.replay.case);
    const prof = SHF_PROFILES[0].id;
    for (let t = 1; t <= Number(plan.replay.transactions); t++) {
      const r = await onBoth(`replay ${t}`, async (net) => {
        const tx = await worlds[net].directTx(D[prof][plan.replay.contract][net].address, x(entryInput(c)), TX_GAS_CAP);
        return { status: tx.status, gasUsed: tx.gasUsed };
      });
      replayRows.push({ case: c.id, contract: plan.replay.contract, profile: prof, transaction: t, status: r.status, accepted: r.status === '0x1', gasUsed: r.gasUsed });
    }
  }
  log('replay');

  // ---------------------------------------------------------------- records
  const evmDir = roots.evm;
  const netFacts = {};
  for (const [net, name] of [['capped', 'edr'], ['uncapped', 'edrUncapped']]) {
    const cfg = hardhatConfig.networks[name];
    const block = await worlds[net].rpc('eth_getBlockByNumber', ['latest', false]);
    if (Number(block.gasLimit) !== cfg.blockGasLimit) throw new Error(`${name}: block gas limit ${Number(block.gasLimit)}, configured ${cfg.blockGasLimit}`);
    netFacts[net] = { network: name, client: worlds[net].clientVersion, chainId: worlds[net].chainId, chainType: cfg.chainType, hardfork: cfg.hardfork, blockGasLimit: Number(block.gasLimit), baseFee: Number(block.baseFeePerGas ?? 0) };
  }
  const compilers = [...new Set(SHF_PROFILES.map((p) => p.compiler))];
  const describe = (c) => {
    const out = { id: c.id, family: c.family, target: c.target, vector: c.vector, expected: c.expected, opinions: c.opinions, parameterSets: c.parameterSets };
    for (const k of ['level', 'form', 'change', 'base', 'signsWhat', 'note']) if (c[k] !== undefined) out[k] = c[k];
    return { ...out, publicKeyBytes: c.pk.length, signatureBytes: c.signature.length, messageBytes: c.message.length, publicKeySha512: sha512Hex(c.pk), signatureSha512: sha512Hex(c.signature), messageSha512: sha512Hex(c.message) };
  };
  writeRecord(join(A.out, 'environment.json'), {
    schema: SCHEMA + 'environment.v1',
    node: process.version,
    platform: `${process.platform}-${process.arch}`,
    packages: Object.fromEntries(['hardhat', '@nomicfoundation/edr', 'ethers'].map((p) => [p, JSON.parse(readFileSync(join(evmDir, 'node_modules', p, 'package.json'), 'utf8')).version])),
    evm: { capped: { ...netFacts.capped, txGasCap: TX_GAS_CAP }, uncapped: { ...netFacts.uncapped, txGasCap: 'none', gasOffered: UNCAPPED_GAS } },
    innerGas: INNER_GAS,
    solc: { ...solcRecord, builds: solcRecord.builds.filter((b) => compilers.includes(b.version)) },
    profiles: SHF_PROFILES,
    profilesRun: profiles.map((p) => p.id),
    contracts: SHF_CONTRACTS,
    upstream: Object.fromEntries(Object.entries(LMS_UPSTREAM).map(([key, u]) => [key, { repository: u.repository, license: u.license, commit: u.commit, ...(u.release ? { release: u.release } : {}), files: u.files }])),
    pinnedFiles: Object.keys(pinned).length,
    pinLockSha512: sha512Hex(readFileSync(A.pins)),
    probes: { 'probe/LmsProbe.sol': sha512Hex(readFileSync(join(evmDir, 'probe/LmsProbe.sol'))) },
    plan: { sha512: sha512Hex(planBytes), schema: plan.schema },
    vectors: { sha512: V.sha512, bytes: V.bytes, schema: V.doc.schema, label: V.doc.label, tools: V.doc.tools, knownAnswersSha512: V.doc.knownAnswersSha512, counts: V.doc.counts, nist: nist.length },
  });
  writeRecord(join(A.out, 'deployments.json'), { schema: SCHEMA + 'deployments.v1', rows: deployments });
  writeRecord(join(A.out, 'cases.json'), {
    schema: SCHEMA + 'cases.v1',
    note: 'every input that was run, with what the two published Python implementations say of it; knownAnswers holds the published cases as a whole, with what the two signers reproduced of them',
    knownAnswers: V.doc.knownAnswers,
    rows: [...cases, ...nist].map(describe),
  });
  writeRecord(join(A.out, 'entry.json'), { schema: SCHEMA + 'entry.v1', note: "the published entry points read key || signature || the last 32 bytes as the message; gas is what the authors' Meter read around one call, present only when the input was accepted", rows: entryRows });
  writeRecord(join(A.out, 'function.json'), { schema: SCHEMA + 'function.v1', note: 'the published LMS verification function on a whole message, through the probe; gas is the gasleft() delta around the function and callGas the delta around the call of the probe, both only when the signature was accepted', rows: functionRows });
  writeRecord(join(A.out, 'gaslimits.json'), { schema: SCHEMA + 'gaslimits.v1', note: 'referenceGas is the callGas of the accepted reading of the valid item; share is the part of it offered as the gas limit, to the valid item and to the item with one changed message bit', rows: gasRows });
  writeRecord(join(A.out, 'replay.json'), { schema: SCHEMA + 'replay.v1', note: 'the same valid input sent as two transactions to one published entry point', rows: replayRows });
  log('RESULT_SHC=OK');
}

const isMain = process.argv[1] && process.argv[1].replace(/\\/g, '/').endsWith('/src/shc.mjs');
if (isMain) {
  const arg = (name) => {
    const i = process.argv.indexOf(name);
    if (i < 0 || !process.argv[i + 1]) throw new Error(`missing ${name}`);
    return process.argv[i + 1];
  };
  const A = { ext: arg('--ext'), solcDir: arg('--solc-dir'), pins: arg('--pins'), plan: arg('--plan'), vectors: arg('--vectors'), out: arg('--out') };
  main(A).then(
    () => process.exit(0),
    (e) => {
      console.error(e?.stack ?? e);
      process.exit(1);
    },
  );
}
