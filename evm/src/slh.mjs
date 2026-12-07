// Diverse authorization 01: what SLH-DSA verification costs inside the EVM, alone and next to an ML-DSA verification.
// Local simulated EVM only; synthetic inputs only; nothing here is a verifier, a combiner or an authorization profile.
//
// Usage (from evm/, after the install path of README.md):
//   node src/slh.mjs --verifier DIR --interface DIR --solc-dir DIR --pins slh-upstream.lock.json --inputs FILE
//                    --mldsa-upstream DIR --mldsa-solc-dir DIR --mldsa-pins upstream.lock.json --repo DIR --out DIR
//   node src/slh.mjs pins write|check VERIFIER_DIR INTERFACE_DIR LOCK
//
// Two simulated networks (hardhat.config.js). `edr` runs Ethereum's rules in force (Osaka, per-transaction gas cap of
// EIP-7825). `edrUncapped` runs the rules before that cap (Prague) with a larger block: it prices a verification the
// cap forbids, and nothing run on it is a transaction Ethereum accepts today. Every case is run on both.
//
// INPUTS is written by `python -m walletwall_quantum.cv diverse` (keys, messages, signatures and the verdict of every
// validated implementation). Records written to OUT: environment, inputs (digests), deployments, verification, dual,
// vendor-reconciliation. Two runs on the same inputs produce byte-identical records.
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { ethers } from 'ethers';
import * as nobleSlh from '@noble/post-quantum/slh-dsa.js';
import hardhatConfig from '../hardhat.config.js';
import { IMPLS, UPSTREAM, VENDOR_COMPILER, VENDOR_SETTINGS, worktreeOf } from './impls.mjs';
import { compileSources, importClosure, splitCbor } from './compile.mjs';
import { checkPins } from './pins.mjs';
import { createWorld } from './world.mjs';
import { buildInputs, vendorExpand } from './inputs.mjs';
import {
  SLH_COMPILERS, SLH_SETS, SLH_UPSTREAM, SLH_VENDOR_COMPILER, SLH_VENDOR_SETTINGS, setByName, slhCheckPins, slhClosure,
  slhPinnedFiles,
} from './slh_impls.mjs';
import { TX_GAS_CAP, caseProblem, capHeadroom, cappedOutcome, verdictOf } from './slh_rules.mjs';
import { MAX_INITCODE, MAX_RUNTIME, TX_GAS_CAP as LIB_TX_GAS_CAP, byteLength, hex, sha256Hex, sha512Hex, stats, unhex, with0x, writeRecord } from './lib.mjs';

const SCHEMA = 'walletwall.quantum-lab/diverse-authorization-01/';
export const INPUTS_SCHEMA = SCHEMA + 'evm-inputs.v1';
/** Gas offered to one call or transaction on the uncapped network (its block gas limit is 120,000,000). */
export const UNCAPPED_GAS = 110_000_000;
const NOBLE = {
  'SLH-DSA-SHA2-128s': nobleSlh.slh_dsa_sha2_128s,
  'SLH-DSA-SHA2-128f': nobleSlh.slh_dsa_sha2_128f,
  'SLH-DSA-SHA2-192s': nobleSlh.slh_dsa_sha2_192s,
  'SLH-DSA-SHA2-192f': nobleSlh.slh_dsa_sha2_192f,
  'SLH-DSA-SHA2-256s': nobleSlh.slh_dsa_sha2_256s,
  'SLH-DSA-SHA2-256f': nobleSlh.slh_dsa_sha2_256f,
};
const abi = ethers.AbiCoder.defaultAbiCoder();
if (TX_GAS_CAP !== LIB_TX_GAS_CAP) throw new Error('the cap of the reading rules differs from the cap of the harness');
const log = (...a) => console.log(new Date().toISOString(), ...a);

/** noble's opinion of a case (a fourth implementation, not one of the lab's validated ones). */
function nobleVerdict(parameterSet, c) {
  if (c.setId !== undefined) return 'NOT_APPLICABLE'; // a set number the library does not define names no scheme
  const s = NOBLE[c.verifyAs ?? parameterSet]; // an input offered under another parameter set is put to that set
  if (!s) throw new Error(`${c.id}: no scheme for ${c.verifyAs ?? parameterSet}`);
  const [sig, msg, pk] = [unhex(c.signature), unhex(c.message), unhex(c.pk)];
  try {
    const ok = c.interface === 'internal' ? s.internal.verify(sig, msg, pk) : s.verify(sig, msg, pk, { context: unhex(c.context) });
    return ok ? 'ACCEPT' : 'REJECT';
  } catch {
    return 'THROW'; // noble's way to refuse an input it does not take (a wrong length, a context over 255 bytes)
  }
}

function deploymentFacts(c, dep) {
  const { code, cborBytes } = splitCbor(c.deployedBytecode);
  return {
    creationBytes: byteLength(c.bytecode),
    runtimeBytesDeployed: dep.runtimeBytes,
    eip170Headroom: MAX_RUNTIME - dep.runtimeBytes,
    eip3860Headroom: MAX_INITCODE - byteLength(c.bytecode),
    deployGas: dep.gasUsed,
    runtimeSha512: sha512Hex(unhex(c.deployedBytecode)),
    runtimeSansCborSha256: sha256Hex(unhex(code)),
    cborBytes,
    compilerVersion: c.compilerVersion,
    warnings: c.warnings.length,
  };
}

async function main(A) {
  const roots = { verifier: A.verifier, interface: A.interface, evm: new URL('..', import.meta.url).pathname.replace(/\/$/, '') };
  const lock = JSON.parse(readFileSync(A.pins, 'utf8'));
  const pinned = slhCheckPins(roots, lock);
  const mldsaLock = checkPins(A.mldsaUpstream, A.mldsaPins);
  log('pins OK', Object.keys(pinned).length, 'SLH-DSA verifier files;', Object.keys(mldsaLock.files).length, 'ML-DSA verifier files');
  const inputsText = readFileSync(A.inputs);
  const inputs = JSON.parse(inputsText.toString('utf8'));
  if (inputs.schema !== INPUTS_SCHEMA) throw new Error(`inputs schema ${inputs.schema}`);
  const solcOf = (dir) => {
    const record = JSON.parse(readFileSync(join(dir, 'solc-record.json'), 'utf8'));
    return {
      record,
      path: (v) => {
        const b = record.builds.find((x) => x.version === v);
        if (!b) throw new Error(`no verified solc ${v} in ${dir}`);
        return join(dir, b.path);
      },
    };
  };
  const solc = solcOf(A.solcDir);
  const mldsaSolc = solcOf(A.mldsaSolcDir);
  const build = (version, unit, contract) =>
    compileSources({ solc: solc.path(version), sources: slhClosure(roots, unit), unit, contract, settings: SLH_VENDOR_SETTINGS });

  const worlds = { capped: await createWorld('edr'), uncapped: await createWorld('edrUncapped') };
  const gasOf = { capped: TX_GAS_CAP, uncapped: UNCAPPED_GAS };
  log('worlds', worlds.capped.clientVersion);

  // ---------------------------------------------------------------- deployments (both compilers, both networks)
  const deployments = [];
  const D = {};
  for (const version of SLH_COMPILERS) {
    D[version] = { capped: {}, uncapped: {} };
    for (const [unit, contract] of [['probe/SlhProbe.sol', 'SlhTarget'], ['probe/SlhProbe.sol', 'SlhMeter'], ['slhdsa-solidity/SLHDSAVerifier.sol', 'SLHDSAVerifier']]) {
      const c = build(version, unit, contract);
      for (const net of ['capped', 'uncapped']) {
        const dep = await worlds[net].deploy(c.bytecode);
        D[version][net][contract] = { address: dep.address, I: new ethers.Interface(c.abi) };
        deployments.push({ contract, compiler: version, network: net, ...deploymentFacts(c, dep), sourceSha512: c.sourceSha512 });
      }
    }
    log('deployed', version);
  }
  const V = SLH_VENDOR_COMPILER;
  const TI = D[V].capped.SlhTarget.I;
  const MI = D[V].capped.SlhMeter.I;
  const VI = D[V].capped.SLHDSAVerifier.I;
  for (const r of deployments) {
    const twin = deployments.find((x) => x.contract === r.contract && x.compiler === r.compiler && x.network !== r.network);
    if (twin.deployGas !== r.deployGas || twin.runtimeSha512 !== r.runtimeSha512) throw new Error(`${r.contract}: the two networks deployed it differently`);
  }

  const encodeCase = (parameterSet, c) => {
    const setArg = c.setId !== undefined ? Number(c.setId) : setByName(c.verifyAs ?? parameterSet).set;
    const args = [setArg, with0x(c.pk)];
    if (c.interface === 'external') return TI.encodeFunctionData('verifyWithContext', [...args, with0x(c.context), with0x(c.message), with0x(c.signature)]);
    if (c.interface === 'internal') return TI.encodeFunctionData('verifyInternal', [...args, with0x(c.message), with0x(c.signature)]);
    throw new Error(`${c.id}: interface ${c.interface}`);
  };
  /** One metered call of `data` to `target` on `net`: the verdict and the gas of the forwarded call. */
  const metered = async (net, version, target, data) => {
    const m = D[version][net].SlhMeter;
    const raw = await worlds[net].call(m.address, m.I.encodeFunctionData('measure', [target, data]), gasOf[net]);
    const [success, ret, gas] = m.I.decodeFunctionResult('measure', raw);
    return { ...verdictOf(success, ret), gas: Number(gas) };
  };

  // ---------------------------------------------------------------- environment
  const evmDir = roots.evm;
  // the networks as configured and as the node reports them: nothing about them is typed in here
  const netFacts = {};
  for (const [net, name] of [['capped', 'edr'], ['uncapped', 'edrUncapped']]) {
    const cfg = hardhatConfig.networks[name];
    const block = await worlds[net].rpc('eth_getBlockByNumber', ['latest', false]);
    if (Number(block.gasLimit) !== cfg.blockGasLimit) throw new Error(`${name}: block gas limit ${Number(block.gasLimit)}, configured ${cfg.blockGasLimit}`);
    netFacts[net] = { network: name, client: worlds[net].clientVersion, chainId: worlds[net].chainId, chainType: cfg.chainType, hardfork: cfg.hardfork, blockGasLimit: Number(block.gasLimit), baseFee: Number(block.baseFeePerGas ?? 0) };
  }
  const environment = {
    schema: SCHEMA + 'environment.v1',
    node: process.version,
    platform: `${process.platform}-${process.arch}`,
    packages: Object.fromEntries(
      ['hardhat', '@nomicfoundation/edr', 'ethers', '@noble/post-quantum', '@noble/hashes'].map((p) => [p, JSON.parse(readFileSync(join(evmDir, 'node_modules', p, 'package.json'), 'utf8')).version]),
    ),
    evm: {
      capped: { ...netFacts.capped, txGasCap: TX_GAS_CAP },
      uncapped: { ...netFacts.uncapped, txGasCap: 'none', gasOffered: UNCAPPED_GAS },
    },
    solc: solc.record,
    upstream: {
      verifier: { repository: SLH_UPSTREAM.verifier.repository, license: SLH_UPSTREAM.verifier.license, commit: SLH_UPSTREAM.verifier.commit },
      interface: { repository: SLH_UPSTREAM.interface.repository, license: SLH_UPSTREAM.interface.license, commit: SLH_UPSTREAM.interface.commit },
      files: Object.keys(pinned).length,
      pinLockSha512: sha512Hex(readFileSync(A.pins)),
      vendorProfile: { compiler: SLH_VENDOR_COMPILER, ...SLH_VENDOR_SETTINGS },
    },
    mldsaUpstream: { repository: mldsaLock.repository, license: mldsaLock.license, commits: mldsaLock.commits, pinLockSha512: sha512Hex(readFileSync(A.mldsaPins)), compiler: VENDOR_COMPILER, solc: mldsaSolc.record.builds.filter((b) => b.version === VENDOR_COMPILER) },
    probe: { unit: 'probe/SlhProbe.sol', sourceSha512: sha512Hex(readFileSync(join(evmDir, 'probe', 'SlhProbe.sol'))) },
    inputsSha512: sha512Hex(inputsText),
  };
  writeRecord(join(A.out, 'environment.json'), environment);
  writeRecord(join(A.out, 'deployments.json'), { schema: SCHEMA + 'deployments.v1', rows: deployments });

  // ---------------------------------------------------------------- per parameter set
  const d = (h) => sha512Hex(unhex(h));
  const inputRows = [];
  const setRows = [];
  const reconciliation = [];
  const readme = readFileSync(join(A.verifier, 'README.md'), 'utf8');
  for (const S of inputs.sets) {
    const meta = setByName(S.parameterSet);
    const scheme = NOBLE[S.parameterSet];
    // the keys: noble derives the same public key from the same three seeds
    const keyRows = {};
    const secret = {};
    for (const [which, k] of Object.entries(S.keys)) {
      const kp = scheme.keygen(unhex(k.skSeed + k.skPrf + k.pkSeed));
      if (hex(kp.publicKey) !== k.pk) throw new Error(`${S.parameterSet} ${which}: noble derives another public key`);
      secret[which] = kp.secretKey;
      keyRows[which] = { label: k.label, publicKeySha512: d(k.pk), nobleDerivesSamePublicKey: true };
    }
    const cases = [];
    const positives = [];
    for (const c of S.cases) {
      const data = encodeCase(S.parameterSet, c);
      const noble = nobleVerdict(S.parameterSet, c);
      const uncapped = await metered('uncapped', V, D[V].uncapped.SlhTarget.address, data);
      const capped = await metered('capped', V, D[V].capped.SlhTarget.address, data);
      const cappedOut = cappedOutcome(capped, uncapped);
      const nobleOk = noble === 'NOT_APPLICABLE' || noble === c.expect || (noble === 'THROW' && c.expect === 'REJECT');
      const problem = caseProblem(c, uncapped, cappedOut) ?? (nobleOk ? null : `noble said ${noble}`);
      if (problem) throw new Error(`${S.parameterSet} ${c.id}: ${problem}`);
      // wherever the capped network returned a verdict, the two networks must have charged the same gas for it
      if (cappedOut !== 'OUT_OF_GAS' && capped.gas !== uncapped.gas) throw new Error(`${S.parameterSet} ${c.id}: the two networks disagree (${capped.gas} / ${uncapped.gas})`);
      if (meta.set <= 1 && cappedOut === 'OUT_OF_GAS') throw new Error(`${S.parameterSet} ${c.id}: out of gas under the cap`);
      const row = { id: c.id, family: c.family, interface: c.interface, expect: c.expect, wellFormed: c.wellFormed, what: c.what, messageBytes: byteLength(c.message), signatureBytes: byteLength(c.signature), offchain: c.offchain ?? {}, noble, uncapped: { outcome: uncapped.outcome, gas: uncapped.gas }, capped: { outcome: cappedOut, gas: capped.gas } };
      if (c.verifyAs) row.verifyAs = c.verifyAs;
      if (c.setId !== undefined) row.setId = String(c.setId);
      cases.push(row);
      inputRows.push({ parameterSet: S.parameterSet, id: c.id, interface: c.interface, publicKeySha512: d(c.pk), contextBytes: byteLength(c.context ?? ''), messageBytes: byteLength(c.message), messageSha512: d(c.message), signatureBytes: byteLength(c.signature), signatureSha512: d(c.signature) });

      if (c.family !== 'am1' && c.family !== 'short') continue;
      // a known-answer check with controlled randomness: noble's deterministic signature is the same bytes
      const again = scheme.sign(unhex(c.message), secret[c.key], { context: unhex(c.context), extraEntropy: false });
      if (hex(again) !== c.signature) throw new Error(`${S.parameterSet} ${c.id}: noble's deterministic signature differs`);
      // what a caller pays: a transaction straight to the library target, under the cap and without it
      const p = { id: c.id, family: c.family, messageBytes: byteLength(c.message), contextBytes: byteLength(c.context), nobleSignsSameBytes: true };
      for (const net of ['capped', 'uncapped']) {
        const t = await worlds[net].directTx(D[V][net].SlhTarget.address, data, gasOf[net]);
        p[net + 'Tx'] = { status: t.status, gasUsed: t.gasUsed, calldata: t.calldata, executionGas: t.executionGas, floorBinds: t.floorBinds };
      }
      if (p.uncappedTx.status !== '0x1') throw new Error(`${S.parameterSet} ${c.id}: the uncapped transaction failed`);
      Object.assign(p, capHeadroom(p.uncappedTx.gasUsed));
      if ((p.cappedTx.status === '0x1') !== p.fitsCap) throw new Error(`${S.parameterSet} ${c.id}: capped status ${p.cappedTx.status} with ${p.uncappedTx.gasUsed} gas`);
      if (p.fitsCap && p.cappedTx.gasUsed !== p.uncappedTx.gasUsed) throw new Error(`${S.parameterSet} ${c.id}: the two networks price the transaction differently`);
      // the same call through both builds, like for like: a gas figure is kept only with its verdict
      const V2 = SLH_COMPILERS.find((v) => v !== V);
      const second = await metered('uncapped', V2, D[V2].uncapped.SlhTarget.address, data);
      if (second.outcome !== 'ACCEPT') throw new Error(`${S.parameterSet} ${c.id}: the build by solc ${V2} gave ${second.outcome}`);
      p.forwardedCallGas = uncapped.gas;
      p.secondCompilerGas = second.gas;
      positives.push(p);

      if (c.family === 'short') {
        // the vendor's own deployable contract, its interface (empty context) and its stated figure
        const vd = VI.encodeFunctionData('verify', [meta.algorithm, with0x(c.pk), with0x(c.message), with0x(c.signature)]);
        const viaVendor = await metered('uncapped', V, D[V].uncapped.SLHDSAVerifier.address, vd);
        if (viaVendor.outcome !== 'ACCEPT') throw new Error(`${S.parameterSet}: the vendor contract does not accept`);
        // the vendor's figure is read from its table cell by cell, never by a substring of the line
        const cells = (readme.split('\n').find((l) => l.includes(`| ${S.parameterSet} |`)) ?? '').split('|').map((x) => x.replace(/\*/g, '').trim());
        if (!cells.includes(meta.vendorGas)) throw new Error(`${S.parameterSet}: the vendor figure ${meta.vendorGas} is not in its README`);
        if (byteLength(c.context) !== 0) throw new Error(`${S.parameterSet}: the vendor's setting has an empty context`);
        reconciliation.push({ parameterSet: S.parameterSet, vendorStates: meta.vendorGas, vendorSetting: 'measured by the vendor with forge test', oursLibraryCall: uncapped.gas, oursVendorContractCall: viaVendor.gas, messageBytes: byteLength(c.message), contextBytes: byteLength(c.context) });
      }
    }
    const pos = cases.filter((c) => c.expect === 'ACCEPT');
    const neg = cases.filter((c) => c.expect === 'REJECT');
    setRows.push({
      parameterSet: S.parameterSet,
      category: meta.category,
      publicKeyBytes: meta.pkBytes,
      signatureBytes: meta.sigBytes,
      keys: keyRows,
      cases,
      positives,
      summary: {
        cases: cases.length,
        accepted: pos.length,
        rejected: neg.length,
        acceptGas: stats(pos.map((c) => c.uncapped.gas)),
        rejectGas: stats(neg.map((c) => c.uncapped.gas)),
        cappedOutOfGas: cases.filter((c) => c.capped.outcome === 'OUT_OF_GAS').length,
        cappedVerdicts: cases.filter((c) => c.capped.outcome !== 'OUT_OF_GAS').length,
        positivesFitCap: positives.filter((p) => p.fitsCap).length,
        positives: positives.length,
      },
    });
    log('set', S.parameterSet, 'cases', cases.length, 'accept gas', JSON.stringify(stats(pos.map((c) => c.uncapped.gas))), 'out of gas under the cap', cases.filter((c) => c.capped.outcome === 'OUT_OF_GAS').length);
  }
  writeRecord(join(A.out, 'inputs.json'), { schema: SCHEMA + 'inputs.v1', source: inputs.source, implementations: inputs.implementations, rows: inputRows });
  writeRecord(join(A.out, 'verification.json'), { schema: SCHEMA + 'verification.v1', compiler: V, secondCompiler: SLH_COMPILERS.find((v) => v !== V), txGasCap: TX_GAS_CAP, uncappedGasOffered: UNCAPPED_GAS, sets: setRows });
  writeRecord(join(A.out, 'vendor-reconciliation.json'), { schema: SCHEMA + 'vendor-reconciliation.v1', source: `README.md at ${SLH_UPSTREAM.verifier.commit}, table "Parameter sets and gas"`, rows: reconciliation });

  // ---------------------------------------------------------------- two verifications in one transaction
  // An ML-DSA verification (the pinned verifiers of verifier economics 01, unchanged) and an SLH-DSA verification of
  // the SAME message under the SAME context, forwarded one after the other by the meter. This prices two signatures on
  // a common message; it defines no rule for combining them.
  const mldsaInputs = buildInputs(A.repo);
  const helperHex = [...new Set(IMPLS.map((i) => readFileSync(join(worktreeOf(A.mldsaUpstream, i), UPSTREAM.helperHex), 'utf8').trim()))];
  if (helperHex.length !== 1) throw new Error('the pinned commits carry different helper runtimes');
  const mldsa = {};
  for (const net of ['capped', 'uncapped']) {
    const world = worlds[net];
    const helper = await world.deploy(world.rawInitcode(helperHex[0]));
    mldsa[net] = {};
    for (const impl of IMPLS) {
      const wt = worktreeOf(A.mldsaUpstream, impl);
      const c = compileSources({ solc: mldsaSolc.path(VENDOR_COMPILER), sources: importClosure(wt, impl.entry, UPSTREAM.remappings), unit: impl.entry, contract: impl.contract, settings: VENDOR_SETTINGS, remappings: UPSTREAM.remappings });
      const I = new ethers.Interface(c.abi);
      const dep = await world.deploy(c.bytecode + abi.encode(['address'], [helper.address]).slice(2));
      const blob = await vendorExpand(wt, impl, mldsaInputs.keys[impl.parameterSet].main.publicKey);
      let keyArg = with0x(hex(blob));
      if (impl.keyPlacement === 'code') {
        const data = I.encodeFunctionData('setKey', [blob]);
        keyArg = I.decodeFunctionResult('setKey', await world.call(dep.address, data))[0];
        if ((await world.directTx(dep.address, data)).status !== '0x1') throw new Error(`${impl.id}: setKey failed`);
      }
      mldsa[net][impl.id] = { address: dep.address, I, keyArg };
    }
  }
  const dualRows = [];
  for (const S of inputs.sets) {
    const c = S.cases.find((x) => x.family === 'am1');
    const slhData = encodeCase(S.parameterSet, c);
    for (const impl of IMPLS) {
      const v = mldsaInputs.am1Vectors[impl.parameterSet].find((x) => `AM1/${x.id}` === c.id);
      if (!v || hex(v.message) !== c.message || hex(v.context) !== c.context) throw new Error(`${c.id}: the two signatures are not over one message and context`);
      const row = { mldsa: impl.id, mldsaParameterSet: impl.parameterSet, slh: S.parameterSet, vector: c.id, messageBytes: v.message.length, contextBytes: v.context.length };
      for (const net of ['capped', 'uncapped']) {
        const M = mldsa[net][impl.id];
        const meter = D[V][net].SlhMeter;
        const mlData = M.I.encodeFunctionData('verify(bytes,bytes,bytes,bytes)', [M.keyArg, v.message, v.signature, v.context]);
        const data = meter.I.encodeFunctionData('measureMany', [[M.address, D[V][net].SlhTarget.address], [mlData, slhData]]);
        const t = await worlds[net].directTx(meter.address, data, gasOf[net]);
        const r = { status: t.status, gasUsed: t.gasUsed, calldata: t.calldata, executionGas: t.executionGas, floorBinds: t.floorBinds };
        if (t.status === '0x1') {
          // the probe does not revert when a forwarded call fails, so a mined transaction says nothing by itself:
          // each call's own result is read
          const [success, head, retBytes, gas] = meter.I.decodeFunctionResult('measureMany', await worlds[net].call(meter.address, data, gasOf[net]));
          r.calls = [0, 1].map((i) => {
            // the probe reports how many bytes came back, so the 32-byte rule of a verdict applies here as well:
            // nothing returned, or anything that is not one word, is never read as true or false
            const n = Number(retBytes[i]);
            const ret = n === 32 ? head[i] : '0x' + 'ee'.repeat(Math.min(n, 4));
            return { scheme: i === 0 ? impl.parameterSet : S.parameterSet, ...verdictOf(success[i], ret), gas: Number(gas[i]) };
          });
        }
        row[net] = r;
      }
      const un = row.uncapped;
      if (un.status !== '0x1' || un.calls.some((x) => x.outcome !== 'ACCEPT')) throw new Error(`${impl.id} + ${S.parameterSet} without the cap: ${JSON.stringify(un)}`);
      if (row.capped.calls) row.capped.calls = row.capped.calls.map((x, i) => ({ scheme: x.scheme, outcome: cappedOutcome(x, un.calls[i]), gas: x.gas }));
      un.calls = un.calls.map((x) => ({ scheme: x.scheme, outcome: x.outcome, gas: x.gas }));
      if ((row.capped.calls ?? []).some((x) => x.outcome !== 'ACCEPT' && x.outcome !== 'OUT_OF_GAS')) throw new Error(`${impl.id} + ${S.parameterSet} under the cap: ${JSON.stringify(row.capped.calls)}`);
      // "fits" means: under the cap, the one transaction returned both verdicts
      const bothUnderCap = row.capped.status === '0x1' && row.capped.calls.every((x) => x.outcome === 'ACCEPT');
      Object.assign(row, capHeadroom(un.gasUsed));
      if (bothUnderCap !== row.fitsCap) throw new Error(`${impl.id} + ${S.parameterSet}: both verdicts under the cap: ${bothUnderCap}, with ${un.gasUsed} gas`);
      if (row.fitsCap && row.capped.gasUsed !== un.gasUsed) throw new Error(`${impl.id} + ${S.parameterSet}: the two networks price the transaction differently`);
      dualRows.push(row);
      log('dual', impl.id, S.parameterSet, row.uncapped.gasUsed, row.fitsCap ? 'fits' : 'does not fit');
    }
  }
  writeRecord(join(A.out, 'dual.json'), { schema: SCHEMA + 'dual.v1', txGasCap: TX_GAS_CAP, note: 'two verifications of one message under one context, forwarded in sequence by the measurement probe; no combining rule is implemented', rows: dualRows });
  log('RESULT_SLH=OK');
}

const isMain = process.argv[1] && process.argv[1].replace(/\\/g, '/').endsWith('/src/slh.mjs');
if (isMain && process.argv[2] === 'pins') {
  const [mode, verifier, iface, lockPath] = process.argv.slice(3);
  const roots = { verifier, interface: iface, evm: new URL('..', import.meta.url).pathname.replace(/\/$/, '') };
  if (mode === 'write') {
    const lock = { upstream: SLH_UPSTREAM, files: slhPinnedFiles(roots) };
    writeFileSync(lockPath, JSON.stringify(lock, null, 1) + '\n');
    console.log(`wrote ${lockPath}: ${Object.keys(lock.files).length} files`);
  } else if (mode === 'check') {
    console.log(`pins OK: ${Object.keys(slhCheckPins(roots, JSON.parse(readFileSync(lockPath, 'utf8')))).length} files`);
  } else {
    console.error('usage: slh.mjs pins write|check VERIFIER_DIR INTERFACE_DIR LOCK');
    process.exit(2);
  }
} else if (isMain) {
  const arg = (name) => {
    const i = process.argv.indexOf(name);
    if (i < 0 || !process.argv[i + 1]) throw new Error(`missing ${name}`);
    return process.argv[i + 1];
  };
  const A = {
    verifier: arg('--verifier'), interface: arg('--interface'), solcDir: arg('--solc-dir'), pins: arg('--pins'), inputs: arg('--inputs'),
    mldsaUpstream: arg('--mldsa-upstream'), mldsaSolcDir: arg('--mldsa-solc-dir'), mldsaPins: arg('--mldsa-pins'), repo: arg('--repo'), out: arg('--out'),
  };
  main(A).then(
    () => process.exit(0),
    (e) => {
      console.error(e?.stack ?? e);
      process.exit(1);
    },
  );
}
