// Stateful hash feasibility 01: what a published LMS and HSS verifier (RFC 8554, SP 800-208; SHA-256 and SHA-256/192)
// costs in the EVM, what it accepts, and what it cannot see. Local simulated EVM only; synthetic keys only; nothing
// here is a verifier, a signer or an authorization profile.
//
// Usage (from evm/, after the install path of README.md):
//   node src/shf.mjs --ext DIR --solc-dir DIR --pins lms-upstream.lock.json --vectors FILE --out DIR
//   node src/shf.mjs pins write|check EXT_DIR LOCK
//
// What is run, on the two simulated networks of hardhat.config.js (the rules in force with the per-transaction gas
// cap, and the rules before it; every reading is taken on both and must agree):
//   1. the three published verifier contracts through their own entry point `pk || sig || msg32`, measured with the
//      authors' own Meter contract, for every synthetic vector with a 32-byte message;
//   2. the published verification function on whole messages, through probe/LmsProbe.sol, for every LMS vector and
//      for NIST's own LMS verification vectors;
//   3. one direct transaction per valid input with a 32-byte message, for the cost a transaction carries (intrinsic
//      gas, calldata, execution);
//   4. inputs of a form the entry point does not take, and valid inputs with too little gas.
// The synthetic vectors come from tools/shf_vectors.py (two published implementations, off chain). A gas figure is
// kept only with an accepted signature. A call that ended without a stated reason gave no verdict: it is recorded as
// such and never as a rejection. Records written to OUT: environment, deployments, inputs, entry, probe,
// transactions, interface, gaslimits. Two runs produce byte-identical records.
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { ethers } from 'ethers';
import hardhatConfig from '../hardhat.config.js';
import { compileSources, splitCbor } from './compile.mjs';
import { createWorld } from './world.mjs';
import { LMS_UPSTREAM, SHF_CONTRACTS, SHF_PROFILES, readPinned, shfCheckPins, shfClosure, shfPinnedFiles } from './shf_impls.mjs';
import { applyPatch, classifyEntry, classifyProbe, consistent, hssFacts, lmsFacts } from './shf_rules.mjs';
import { MAX_INITCODE, MAX_RUNTIME, TX_GAS_CAP, byteLength, concat, hex, sha256Hex, sha512Hex, unhex, writeRecord } from './lib.mjs';

const SCHEMA = 'walletwall.quantum-lab/stateful-hash-feasibility-01/';
const VECTOR_SCHEMA = SCHEMA + 'vectors.v1';
/** Gas offered to one call on the uncapped network (its block gas limit is 120,000,000). */
export const UNCAPPED_GAS = 110_000_000;
/** Gas offered to the verifier by the harness's caller when no limit is under test. */
export const INNER_GAS = 12_000_000;
const NETS = ['capped', 'uncapped'];

const log = (...a) => console.log(new Date().toISOString(), ...a);
const sha256 = (u8) => new Uint8Array(createHash('sha256').update(u8).digest());
const asciiOnly = (s) => String(s).replace(/[^\x20-\x7e]/g, '?');
const x = (u8) => '0x' + hex(u8);
/** A deterministic synthetic byte string: byte i is (7 * i + 3) mod 256. */
const pattern = (len) => Uint8Array.from({ length: len }, (_, i) => (7 * i + 3) & 0xff);

function loadVectors(path) {
  const bytes = readFileSync(path);
  const doc = JSON.parse(bytes.toString('ascii'));
  if (doc.schema !== VECTOR_SCHEMA) throw new Error(`${path}: schema ${doc.schema}`);
  const byId = new Map();
  const rows = [];
  for (const v of doc.vectors) {
    const row = { id: v.id, kind: v.kind, role: v.role, key: v.key, group: v.group, expected: v.expected, opinions: v.opinions };
    if (v.role === 'negative') {
      const base = byId.get(v.base);
      if (!base || base.role !== 'valid') throw new Error(`${v.id}: no valid vector ${v.base}`);
      Object.assign(row, { base: v.base, mutation: v.mutation });
      for (const [part, field] of [['publicKey', 'pk'], ['message', 'message'], ['signature', 'signature']]) {
        row[field] = applyPatch(base[field], v.patch[part]);
        if (sha512Hex(row[field]) !== v.sha512[part]) throw new Error(`${v.id}: the rebuilt ${part} differs from the generator's`);
      }
    } else {
      Object.assign(row, { pk: unhex(v.publicKey), message: unhex(v.message), signature: unhex(v.signature) });
      if (v.child) row.child = v.child;
    }
    // what a verification of this input walks; a negative case may have no readable form, and then has no facts
    try {
      row.levels = row.kind === 'hss' ? hssFacts(row.pk, row.signature, row.message, sha256) : [lmsFacts(row.pk, row.signature, row.message, sha256)];
    } catch (e) {
      if (row.role !== 'negative') throw e;
      row.levels = null;
    }
    row.n = doc.keys.find((k) => k.id === v.key).n | 0;
    if (byId.has(row.id)) throw new Error(`duplicate vector ${row.id}`);
    byId.set(row.id, row);
    rows.push(row);
  }
  return { doc, rows, sha512: sha512Hex(bytes), bytes: bytes.length };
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
      const row = {
        id: `nist/${revision}/${t.tcId}`, kind: 'lms', role: 'nist', key: `${g.lmsMode}/${g.lmOtsMode}`, group: `nist-${revision}`,
        expected: passed ? 'ACCEPT' : 'NOT_ACCEPT', mutation: asciiOnly(pg.tests.find((e) => e.tcId === t.tcId).reason ?? ''),
        pk: unhex(g.publicKey), message: unhex(t.message), signature: unhex(t.signature), opinions: {},
      };
      try {
        row.levels = [lmsFacts(row.pk, row.signature, row.message, sha256)];
      } catch {
        row.levels = null;
      }
      row.n = row.pk.length - 24;
      rows.push(row);
    }
  }
  return rows;
}

function deploymentFacts(c) {
  const { code, cborBytes } = splitCbor(c.deployedBytecode);
  const runtimeBytes = byteLength(c.deployedBytecode);
  return {
    creationBytes: byteLength(c.bytecode),
    runtimeBytes,
    eip170Headroom: MAX_RUNTIME - runtimeBytes,
    eip3860Headroom: MAX_INITCODE - byteLength(c.bytecode),
    runtimeSha512: sha512Hex(unhex(c.deployedBytecode)),
    runtimeSansCborSha256: sha256Hex(unhex(code)),
    cborBytes,
    compilerVersion: c.compilerVersion,
    warnings: c.warnings.length,
  };
}

async function main(A) {
  const roots = { ext: A.ext, evm: new URL('..', import.meta.url).pathname.replace(/\/$/, '') };
  const pinned = shfCheckPins(roots, JSON.parse(readFileSync(A.pins, 'utf8')));
  log('pins OK', Object.keys(pinned).length, 'upstream files');
  const solcRecord = JSON.parse(readFileSync(join(A.solcDir, 'solc-record.json'), 'utf8'));
  const solcOf = (version) => {
    const b = solcRecord.builds.find((y) => y.version === version);
    if (!b) throw new Error(`no verified solc ${version} in ${A.solcDir}`);
    return join(A.solcDir, b.path);
  };
  const V = loadVectors(A.vectors);
  const nist = [...loadNist(roots, '1.0'), ...loadNist(roots, 'SP800-208')];
  log('vectors', V.rows.length, 'synthetic;', nist.length, 'NIST');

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
        // a contract that does not compile under a profile has no figures under it; the first error line is kept
        const line = String(e.message ?? e).split('\n').find((l) => /Error/.test(l)) ?? String(e.message ?? e).split('\n')[0];
        deployments.push({ ...row, compiled: false, compileError: asciiOnly(line).slice(0, 200) });
        log('does not compile', c.id, prof.id);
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
      log('built', c.id, prof.id, row.runtimeBytes, 'bytes');
    }
  }
  /** Profiles under which the two measuring contracts and `contract` all exist. */
  const usable = (profile, contract) => Boolean(D[profile]?.meter && D[profile]?.caller && D[profile]?.[contract]);

  /** The authors' Meter: gas around one call of `target` with `input`, and whether the call succeeded. */
  const meter = async (net, profile, target, input) => {
    const M = D[profile].meter[net];
    const raw = await worlds[net].call(M.address, M.I.encodeFunctionData('meter', [target, x(input)]), gasOf[net]);
    const r = M.I.decodeFunctionResult('meter', raw);
    return { gas: Number(r[0]), ok: r[1] };
  };
  /** The harness's caller: the same call with a gas limit, returning what the call gave back. */
  const callWith = async (net, profile, target, input, gasLimit = INNER_GAS) => {
    const C = D[profile].caller[net];
    const raw = await worlds[net].call(C.address, C.I.encodeFunctionData('callWith', [target, x(input), gasLimit]), gasOf[net]);
    const r = C.I.decodeFunctionResult('callWith', raw);
    return { ok: r[0], ret: r[1], gas: Number(r[2]) };
  };
  /** One reading taken on both networks; throws unless they agree on everything. */
  const onBoth = async (what, f) => {
    const [a, b] = [await f('uncapped'), await f('capped')];
    if (JSON.stringify(a) !== JSON.stringify(b)) throw new Error(`${what}: the two networks disagree (${JSON.stringify(a).slice(0, 160)} / ${JSON.stringify(b).slice(0, 160)})`);
    return a;
  };
  const entryInput = (v) => concat(v.pk, v.signature, v.message);

  // ---------------------------------------------------------------- 1. the published entry point
  const entryRows = [];
  for (const prof of SHF_PROFILES) {
    for (const c of SHF_CONTRACTS.filter((y) => y.entry)) {
      if (!usable(prof.id, c.id)) continue;
      let accepted = 0;
      for (const v of V.rows) {
        if (v.message.length !== 32 || !c.n.includes(v.n) || (v.kind === 'hss' && !c.hss)) continue;
        // a composed case whose levels use a digest length the contract does not take is outside what it claims to
        // read; a negative case is never left out on the strength of how its changed bytes happen to read
        if (v.role !== 'negative' && v.levels && v.levels.some((l) => !c.n.includes(l.n))) continue;
        const input = entryInput(v);
        const r = await onBoth(`${v.id} on ${c.id}/${prof.id}`, async (net) => {
          const target = D[prof.id][c.id][net].address;
          const m = await meter(net, prof.id, target, input);
          const w = await callWith(net, prof.id, target, input);
          return { meterGas: m.gas, meterOk: m.ok, ...classifyEntry({ ok: w.ok, ret: w.ret }) };
        });
        if (r.meterOk !== (r.outcome === 'ACCEPT')) throw new Error(`${v.id} on ${c.id}/${prof.id}: the Meter's flag and the returned value disagree`);
        // what the Meter read is kept only beside an accepted signature: no gas figure stands for any other outcome
        const row = { vector: v.id, contract: c.id, profile: prof.id, inputBytes: input.length, outcome: r.outcome, detail: r.detail, consistent: consistent(v.expected, r.outcome) };
        if (r.outcome === 'ACCEPT') {
          row.gas = r.meterGas; // a cost is kept only with an accepted signature
          // the same reading taken a second time inside one call, when the verifier's account is already warm
          const twice = await onBoth(`${v.id} twice on ${c.id}/${prof.id}`, async (net) => {
            const C = D[prof.id].caller[net];
            const raw = await worlds[net].call(C.address, C.I.encodeFunctionData('meterTwice', [D[prof.id].meter[net].address, D[prof.id][c.id][net].address, x(input)]), gasOf[net]);
            const t = C.I.decodeFunctionResult('meterTwice', raw);
            return { first: Number(t[0]), second: Number(t[1]) };
          });
          if (twice.first !== r.meterGas) throw new Error(`${v.id} on ${c.id}/${prof.id}: the first of two readings (${twice.first}) is not the single reading (${r.meterGas})`);
          row.warmGas = twice.second;
          accepted++;
        }
        entryRows.push(row);
      }
      log('entry', c.id, prof.id, accepted, 'accepted');
    }
  }

  // ---------------------------------------------------------------- 2. the verification function on whole messages
  const probeRows = [];
  for (const prof of SHF_PROFILES) {
    if (!usable(prof.id, 'probe')) continue;
    let accepted = 0;
    for (const v of [...V.rows.filter((y) => y.kind === 'lms'), ...nist]) {
      const r = await onBoth(`${v.id} on probe/${prof.id}`, async (net) => {
        const P = D[prof.id].probe[net];
        const w = await callWith(net, prof.id, P.address, unhex(P.I.encodeFunctionData('verify', [x(v.pk), x(v.signature), x(v.message)])));
        if (!w.ok) return { ...classifyProbe({ ok: false, ret: w.ret }) };
        const out = P.I.decodeFunctionResult('verify', w.ret);
        return { ...classifyProbe({ ok: true }, out[0]), functionGas: Number(out[1]), callGas: w.gas };
      });
      const row = { vector: v.id, profile: prof.id, messageBytes: v.message.length, outcome: r.outcome, detail: r.detail, consistent: consistent(v.expected, r.outcome) };
      if (r.outcome === 'ACCEPT') {
        Object.assign(row, { gas: r.functionGas, callGas: r.callGas });
        accepted++;
      }
      probeRows.push(row);
    }
    log('probe', prof.id, accepted, 'accepted');
  }

  // ---------------------------------------------------------------- 3. direct transactions
  const txRows = [];
  for (const prof of SHF_PROFILES) {
    for (const c of SHF_CONTRACTS.filter((y) => y.entry)) {
      if (!usable(prof.id, c.id)) continue;
      for (const v of V.rows.filter((y) => y.role === 'valid' && y.message.length === 32)) {
        if (!c.n.includes(v.n) || (v.kind === 'hss' && !c.hss)) continue;
        const input = entryInput(v);
        const r = await onBoth(`transaction ${v.id} to ${c.id}/${prof.id}`, async (net) => {
          const t = await worlds[net].directTx(D[prof.id][c.id][net].address, x(input), TX_GAS_CAP);
          return { status: t.status, gasUsed: t.gasUsed, calldata: t.calldata, executionGas: t.executionGas, floorBinds: t.floorBinds };
        });
        if (r.status !== '0x1') throw new Error(`transaction ${v.id} to ${c.id}/${prof.id} failed`);
        txRows.push({ vector: v.id, contract: c.id, profile: prof.id, gasUsed: r.gasUsed, executionGas: r.executionGas, floorBinds: r.floorBinds, calldata: r.calldata });
      }
    }
    log('transactions', prof.id);
  }

  // ---------------------------------------------------------------- 4. forms the entry point does not take; too little gas
  const sample = V.rows.find((y) => y.id === 'n32-w4-h10/grid/0');
  const sampleBad = V.rows.find((y) => y.id === 'n32-w4-h5/grid/0!msg-bit');
  const sampleBadBase = V.rows.find((y) => y.id === 'n32-w4-h5/grid/0');
  if (!sample || !sampleBad || !sampleBadBase) throw new Error('the vectors lack the cases the interface checks use');
  const good = entryInput(sample);
  const forms = [
    ['empty', new Uint8Array(0)],
    ['31-bytes', pattern(31)],
    ['32-bytes', pattern(32)],
    ['key-and-value-only', concat(sample.pk, sample.message)],
    ['zeros-4096', new Uint8Array(4096)],
    ['valid-with-a-byte-before', concat(Uint8Array.of(0), good)],
    ['valid-with-a-byte-after', concat(good, Uint8Array.of(0))],
    ['valid-less-its-last-byte', good.subarray(0, good.length - 1)],
    ['valid', good],
  ];
  const interfaceRows = [];
  const gasRows = [];
  for (const prof of SHF_PROFILES) {
    for (const c of SHF_CONTRACTS.filter((y) => y.entry)) {
      if (!usable(prof.id, c.id)) continue;
      for (const [name, input] of forms) {
        const r = await onBoth(`form ${name} on ${c.id}/${prof.id}`, async (net) => {
          const target = D[prof.id][c.id][net].address;
          const m = await meter(net, prof.id, target, input);
          const w = await callWith(net, prof.id, target, input);
          return { meterOk: m.ok, ...classifyEntry({ ok: w.ok, ret: w.ret }) };
        });
        // only the valid input may be accepted
        interfaceRows.push({ form: name, contract: c.id, profile: prof.id, inputBytes: input.length, outcome: r.outcome, detail: r.detail, meterOk: r.meterOk, consistent: consistent(name === 'valid' ? 'ACCEPT' : 'NOT_ACCEPT', r.outcome) });
      }
      // a valid input, and an input the signature check rejects, with less and less gas offered to the verifier. The
      // reference is always the Meter reading of an accepted signature: of the valid input itself, and for the
      // rejected input of the valid input it was derived from.
      for (const [label, v, reference] of [['valid', sample, sample], ['rejected', sampleBad, sampleBadBase]]) {
        const input = entryInput(v);
        const ref = await onBoth(`gas reference ${label} on ${c.id}/${prof.id}`, async (net) => meter(net, prof.id, D[prof.id][c.id][net].address, entryInput(reference)));
        if (!ref.ok) throw new Error(`gas reference ${label} on ${c.id}/${prof.id}: the reference input was not accepted`);
        const full = ref.gas;
        for (const [share, limit] of [['4/1', 4 * full], ['2/1', 2 * full], ['1/1', full], ['3/4', Math.floor((3 * full) / 4)], ['1/2', Math.floor(full / 2)], ['1/4', Math.floor(full / 4)]]) {
          const r = await onBoth(`gas ${share} ${label} on ${c.id}/${prof.id}`, async (net) => {
            const w = await callWith(net, prof.id, D[prof.id][c.id][net].address, input, limit);
            return { callOk: w.ok, ...classifyEntry({ ok: w.ok, ret: w.ret }) };
          });
          // too little gas may leave either input without a verdict; it must never turn a valid signature into a
          // rejection or a rejected one into an acceptance
          const fine = label === 'valid' ? r.outcome === 'ACCEPT' || r.outcome === 'NO_VERDICT' : r.outcome === 'REJECT' || r.outcome === 'NO_VERDICT';
          gasRows.push({ input: label, vector: v.id, reference: reference.id, contract: c.id, profile: prof.id, referenceGas: full, share, gasLimit: limit, callOk: r.callOk, outcome: r.outcome, detail: r.detail, consistent: fine });
        }
      }
    }
    log('interface and gas limits', prof.id);
  }

  // ---------------------------------------------------------------- records
  const evmDir = roots.evm;
  const netFacts = {};
  for (const [net, name] of [['capped', 'edr'], ['uncapped', 'edrUncapped']]) {
    const cfg = hardhatConfig.networks[name];
    const block = await worlds[net].rpc('eth_getBlockByNumber', ['latest', false]);
    if (Number(block.gasLimit) !== cfg.blockGasLimit) throw new Error(`${name}: block gas limit ${Number(block.gasLimit)}, configured ${cfg.blockGasLimit}`);
    netFacts[net] = { network: name, client: worlds[net].clientVersion, chainId: worlds[net].chainId, chainType: cfg.chainType, hardfork: cfg.hardfork, blockGasLimit: Number(block.gasLimit), baseFee: Number(block.baseFeePerGas ?? 0), contractSizeLimits: !cfg.allowUnlimitedContractSize };
  }
  const compilers = [...new Set(SHF_PROFILES.map((p) => p.compiler))];
  const describe = (v) => ({
    id: v.id, kind: v.kind, role: v.role, key: v.key, group: v.group, expected: v.expected, opinions: v.opinions,
    ...(v.mutation !== undefined ? { mutation: v.mutation } : {}), ...(v.base ? { base: v.base } : {}), ...(v.child ? { child: v.child } : {}),
    publicKeyBytes: v.pk.length, signatureBytes: v.signature.length, messageBytes: v.message.length,
    publicKeySha512: sha512Hex(v.pk), signatureSha512: sha512Hex(v.signature), messageSha512: sha512Hex(v.message),
    readable: v.levels !== null,
    ...(v.levels ? { levels: v.levels, steps: v.levels.reduce((a, l) => a + l.steps, 0) } : {}),
  });
  writeRecord(join(A.out, 'environment.json'), {
    schema: SCHEMA + 'environment.v1',
    node: process.version,
    platform: `${process.platform}-${process.arch}`,
    packages: Object.fromEntries(['hardhat', '@nomicfoundation/edr', 'ethers'].map((p) => [p, JSON.parse(readFileSync(join(evmDir, 'node_modules', p, 'package.json'), 'utf8')).version])),
    evm: { capped: { ...netFacts.capped, txGasCap: TX_GAS_CAP }, uncapped: { ...netFacts.uncapped, txGasCap: 'none', gasOffered: UNCAPPED_GAS } },
    limits: { eip170RuntimeBytes: MAX_RUNTIME, eip3860InitcodeBytes: MAX_INITCODE, eip7825TxGasCap: TX_GAS_CAP },
    innerGas: INNER_GAS,
    solc: { ...solcRecord, builds: solcRecord.builds.filter((b) => compilers.includes(b.version)) },
    profiles: SHF_PROFILES,
    contracts: SHF_CONTRACTS,
    upstream: Object.fromEntries(Object.entries(LMS_UPSTREAM).map(([key, u]) => [key, { repository: u.repository, license: u.license, commit: u.commit, ...(u.release ? { release: u.release } : {}), files: u.files, records: u.records }])),
    pinnedFiles: Object.keys(pinned).length,
    pinLockSha512: sha512Hex(readFileSync(A.pins)),
    probes: { 'probe/LmsProbe.sol': sha512Hex(readFileSync(join(evmDir, 'probe/LmsProbe.sol'))) },
    vectors: { sha512: V.sha512, bytes: V.bytes, schema: V.doc.schema, label: V.doc.label, tools: V.doc.tools, planSha512: V.doc.planSha512, counts: V.doc.counts, nist: nist.length },
  });
  writeRecord(join(A.out, 'deployments.json'), { schema: SCHEMA + 'deployments.v1', rows: deployments });
  writeRecord(join(A.out, 'inputs.json'), { schema: SCHEMA + 'inputs.v1', note: 'steps are the hash-chain steps RFC 8554 Algorithm 4b walks for the input, computed outside the EVM; a negative case with no readable form has none', keys: V.doc.keys, rows: [...V.rows, ...nist].map(describe) });
  writeRecord(join(A.out, 'entry.json'), { schema: SCHEMA + 'entry.v1', note: 'gas is what the authors\' Meter contract read around one call (target account cold) and warmGas the second of two readings inside one call (target account warm); both are present only when the signature was accepted', rows: entryRows });
  writeRecord(join(A.out, 'probe.json'), { schema: SCHEMA + 'probe.v1', note: 'gas is the gasleft() delta around the library function inside the probe and callGas the delta around the call of the probe; both only when the signature was accepted', rows: probeRows });
  writeRecord(join(A.out, 'transactions.json'), { schema: SCHEMA + 'transactions.v1', note: 'one transaction straight to a published entry point per valid input with a 32-byte message; gasUsed is the receipt\'s', rows: txRows });
  writeRecord(join(A.out, 'interface.json'), { schema: SCHEMA + 'interface.v1', rows: interfaceRows });
  writeRecord(join(A.out, 'gaslimits.json'), { schema: SCHEMA + 'gaslimits.v1', note: 'referenceGas is the Meter reading of an accepted signature (the valid input itself, or the valid input the rejected one was derived from); share is the part of that reading offered to the verifier as its gas limit', rows: gasRows });
  log('RESULT_SHF=OK');
}

const isMain = process.argv[1] && process.argv[1].replace(/\\/g, '/').endsWith('/src/shf.mjs');
if (isMain && process.argv[2] === 'pins') {
  const [mode, ext, lockPath] = process.argv.slice(3);
  const roots = { ext };
  if (mode === 'write') {
    const lock = { upstream: LMS_UPSTREAM, files: shfPinnedFiles(roots) };
    writeFileSync(lockPath, JSON.stringify(lock, null, 1) + '\n');
    console.log(`wrote ${lockPath}: ${Object.keys(lock.files).length} files`);
  } else if (mode === 'check') {
    console.log(`pins OK: ${Object.keys(shfCheckPins(roots, JSON.parse(readFileSync(lockPath, 'utf8')))).length} files`);
  } else {
    console.error('usage: shf.mjs pins write|check EXT_DIR LOCK');
    process.exit(2);
  }
} else if (isMain) {
  const arg = (name) => {
    const i = process.argv.indexOf(name);
    if (i < 0 || !process.argv[i + 1]) throw new Error(`missing ${name}`);
    return process.argv[i + 1];
  };
  const A = { ext: arg('--ext'), solcDir: arg('--solc-dir'), pins: arg('--pins'), vectors: arg('--vectors'), out: arg('--out') };
  main(A).then(
    () => process.exit(0),
    (e) => {
      console.error(e?.stack ?? e);
      process.exit(1);
    },
  );
}
