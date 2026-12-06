// The verifier-economics measurement campaign (one run). Local simulated EVM only; synthetic inputs only.
//
// Usage (from evm/, after npm ci): node src/measure.mjs --upstream DIR --solc-dir DIR --spike-dir DIR --repo DIR
//                                   --pins upstream.lock.json --out DIR
// Writes one number-free JSON record per measurement family into OUT (see README.md for the list).
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { ethers } from 'ethers';
import { COMPILERS, IMPLS, SIZES, UPSTREAM, VENDOR_COMPILER, VENDOR_SETTINGS, worktreeOf } from './impls.mjs';
import { compileSources, importClosure, splitCbor } from './compile.mjs';
import { checkPins } from './pins.mjs';
import { createWorld } from './world.mjs';
import { buildInputs, vendorExpand, nobleVerdict, signDet } from './inputs.mjs';
import {
  MAX_INITCODE, MAX_RUNTIME, TX_GAS_CAP, byteLength, calldataGas, hex, keccakHex, sha256Hex, sha512Hex, stats,
  unhex, with0x, writeRecord,
} from './lib.mjs';
import { shake256 } from '@noble/hashes/sha3.js';

const arg = (name) => {
  const i = process.argv.indexOf(name);
  if (i < 0 || !process.argv[i + 1]) throw new Error(`missing ${name}`);
  return process.argv[i + 1];
};
const A = {
  upstream: arg('--upstream'),
  solcDir: arg('--solc-dir'),
  spikeDir: arg('--spike-dir'),
  repo: arg('--repo'),
  pins: arg('--pins'),
  out: arg('--out'),
};
const EVM_DIR = new URL('..', import.meta.url).pathname.replace(/\/$/, '');
const ROUNDS = 3;
const SHAKE_LENGTHS = [0, 98, 135, 136, 271, 272, 407, 408, 437, 476, 477, 481, 543, 544, 832, 1088, 2047, 2048];
const MAX_K = 12;
const abi = ethers.AbiCoder.defaultAbiCoder();
const log = (...a) => console.log(new Date().toISOString(), ...a);

const solcRecord = JSON.parse(readFileSync(join(A.solcDir, 'solc-record.json'), 'utf8'));
const solcPath = (v) => {
  const b = solcRecord.builds.find((x) => x.version === v);
  if (!b) throw new Error(`no verified solc ${v}`);
  return join(A.solcDir, b.path);
};

function compileImpl(impl, version) {
  const wt = worktreeOf(A.upstream, impl);
  const sources = importClosure(wt, impl.entry, UPSTREAM.remappings);
  return compileSources({ solc: solcPath(version), sources, unit: impl.entry, contract: impl.contract, settings: VENDOR_SETTINGS, remappings: UPSTREAM.remappings });
}

function deploymentFacts(c, dep) {
  const { code, cborBytes } = splitCbor(c.deployedBytecode);
  return {
    creationBytes: byteLength(c.bytecode),
    runtimeBytesCompiled: byteLength(c.deployedBytecode),
    runtimeBytesDeployed: dep.runtimeBytes,
    eip170Headroom: MAX_RUNTIME - dep.runtimeBytes,
    eip3860Headroom: MAX_INITCODE - byteLength(c.bytecode),
    deployGas: dep.gasUsed,
    creationSha256: sha256Hex(unhex(c.bytecode)),
    runtimeSha256: sha256Hex(unhex(c.deployedBytecode)),
    runtimeSha512: sha512Hex(unhex(c.deployedBytecode)),
    runtimeSansCborSha256: sha256Hex(unhex(code)),
    cborBytes,
    immutableSlots: Object.values(c.immutableReferences).reduce((n, refs) => n + refs.length, 0),
    compilerVersion: c.compilerVersion,
    warnings: c.warnings.length,
  };
}

async function main() {
  const pinLock = checkPins(A.upstream, A.pins);
  log('pins OK', Object.keys(pinLock.files).length, 'files');
  const inputs = buildInputs(A.repo);
  log('inputs built; noble checks', inputs.checks.length);
  const world = await createWorld();
  log('world', world.chainId, world.clientVersion);
  const call = async (to, I, fn, args) => I.decodeFunctionResult(fn, await world.call(to, I.encodeFunctionData(fn, args)));

  // ---------------------------------------------------------------- helper and probes
  const helperHex = [...new Set(IMPLS.map((i) => readFileSync(join(worktreeOf(A.upstream, i), UPSTREAM.helperHex), 'utf8').trim()))];
  if (helperHex.length !== 1) throw new Error('the pinned commits carry different helper runtimes');
  const helper = await world.deploy(world.rawInitcode(helperHex[0]));
  const helperCodehash = keccakHex(unhex(helper.code));
  for (const impl of IMPLS) {
    const src = readFileSync(join(worktreeOf(A.upstream, impl), impl.entry), 'utf8');
    const pinned = src.match(/F1600_CODEHASH = (0x[0-9a-f]{64});/)[1];
    if (pinned !== helperCodehash) throw new Error(`${impl.id}: helper codehash ${helperCodehash} != pinned ${pinned}`);
  }
  const probeSrc = readFileSync(join(EVM_DIR, 'probe', 'VeconProbe.sol'), 'utf8');
  const probeC = compileSources({ solc: solcPath(VENDOR_COMPILER), sources: { 'probe/VeconProbe.sol': probeSrc }, unit: 'probe/VeconProbe.sol', contract: 'VeconProbe', settings: VENDOR_SETTINGS });
  const probe = await world.deploy(probeC.bytecode);
  const P = new ethers.Interface(probeC.abi);
  const spikeSrc = readFileSync(join(A.spikeDir, 'SpikeProbe.sol'), 'utf8');
  const spikeC = compileSources({ solc: solcPath(VENDOR_COMPILER), sources: { 'harness/SpikeProbe.sol': spikeSrc }, unit: 'harness/SpikeProbe.sol', contract: 'SpikeProbe', settings: VENDOR_SETTINGS });
  const spikeProbe = await world.deploy(spikeC.bytecode);
  const SP = new ethers.Interface(spikeC.abi);
  log('helper', helper.address, helper.gasUsed, 'probe', probe.address, 'spike probe', spikeProbe.address);

  const environment = {
    schema: 'walletwall.quantum-lab/verifier-economics-01/environment.v1',
    node: process.version,
    platform: `${process.platform}-${process.arch}`,
    packages: Object.fromEntries(
      ['hardhat', '@nomicfoundation/edr', 'ethers', '@noble/post-quantum', '@noble/hashes'].map((p) => [p, JSON.parse(readFileSync(join(EVM_DIR, 'node_modules', p, 'package.json'), 'utf8')).version]),
    ),
    evm: { client: world.clientVersion, chainId: world.chainId, chainType: 'l1', hardfork: 'osaka', blockGasLimit: 60_000_000, txGasCap: TX_GAS_CAP, baseFee: 0 },
    solc: solcRecord,
    upstream: { repository: pinLock.repository, license: pinLock.license, commits: pinLock.commits, files: Object.keys(pinLock.files).length, pinLockSha512: sha512Hex(readFileSync(A.pins)) },
    // plain lowercase hex, like every other digest in the records
    helper: { runtimeBytes: helper.runtimeBytes, deployGas: helper.gasUsed, codehashKeccak: helperCodehash.replace(/^0x/, ''), runtimeSha512: sha512Hex(unhex(helper.code)) },
    probe: { contract: 'VeconProbe', runtimeBytes: probe.runtimeBytes, sourceSha512: sha512Hex(probeSrc), compiler: probeC.compilerVersion },
    spikeProbe: { contract: 'SpikeProbe', runtimeBytes: spikeProbe.runtimeBytes, sourceSha512: sha512Hex(spikeSrc), compiler: spikeC.compilerVersion },
  };
  writeRecord(join(A.out, 'environment.json'), environment);

  // ---------------------------------------------------------------- inputs record (digests and recipes)
  const d = (u8) => sha512Hex(u8);
  writeRecord(join(A.out, 'inputs.json'), {
    schema: 'walletwall.quantum-lab/verifier-economics-01/inputs.v1',
    am1Files: Object.fromEntries(Object.entries(inputs.am1.files).map(([k, v]) => [`tests/vectors/authorization/${k}`, d(v)])),
    keys: Object.fromEntries(Object.entries(inputs.keys).map(([ps, k]) => [ps, { main: { label: k.mainLabel, publicKeySha512: d(k.main.publicKey) }, cross: { label: k.crossLabel, publicKeySha512: d(k.cross.publicKey) } }])),
    am1: Object.fromEntries(Object.entries(inputs.am1Vectors).map(([ps, vs]) => [ps, vs.map((v) => ({ id: v.id, cls: v.cls, contextBytes: v.context.length, messageBytes: v.message.length, messageSha512: d(v.message), signatureSha512: d(v.signature) }))])),
    sweep: Object.fromEntries(Object.entries(inputs.sweep).map(([ps, vs]) => [ps, vs.map((v) => ({ id: v.id, messageBytes: v.length, messageSha512: d(v.message), signatureSha512: d(v.signature) }))])),
    negatives: Object.fromEntries(Object.entries(inputs.negatives).map(([ps, vs]) => [ps, vs.map((v) => ({ id: v.id, what: v.what, expect: v.expect, noble: v.noble, messageSha512: d(v.message), contextBytes: v.context.length, signatureBytes: v.signature.length, signatureSha512: d(v.signature) }))])),
    nobleChecks: inputs.checks,
  });

  // ---------------------------------------------------------------- per compiler, per implementation
  const deployments = [];
  const results = {};
  for (const version of COMPILERS) {
    for (const impl of IMPLS) {
      const c = compileImpl(impl, version);
      const V = new ethers.Interface(c.abi);
      const dep = await world.deploy(c.bytecode + abi.encode(['address'], [helper.address]).slice(2));
      deployments.push({ implementation: impl.id, compiler: version, ...deploymentFacts(c, dep), sourceSha512: c.sourceSha512 });
      log('deployed', impl.id, version, dep.runtimeBytes, dep.gasUsed);
      const ps = impl.parameterSet;
      const keys = inputs.keys[ps];
      const decodeErr = (ret) => {
        try {
          return V.parseError(ret)?.name ?? ret.slice(0, 10);
        } catch {
          return ret.slice(0, 10);
        }
      };
      const verdict = ([success, ret, gas]) => {
        if (!success) return { outcome: 'REVERT', detail: decodeErr(ret), gas: Number(gas) };
        if (byteLength(ret) !== 32) return { outcome: 'UNEXPECTED', detail: ret.slice(0, 10), gas: Number(gas) };
        const ok = abi.decode(['bool'], ret)[0];
        return { outcome: ok ? 'ACCEPT' : 'REJECT', detail: ok ? 'true' : 'false', gas: Number(gas) };
      };
      const verdict32 = ([success, ret, gas]) => {
        if (!success) return { outcome: 'REVERT', detail: decodeErr(ret), gas: Number(gas) };
        const sel = ret.slice(0, 10);
        if (sel === V.getFunction('verify(bytes,bytes32,bytes)').selector) return { outcome: 'ACCEPT', detail: sel, gas: Number(gas) };
        if (sel === '0xffffffff') return { outcome: 'REJECT', detail: sel, gas: Number(gas) };
        return { outcome: 'UNEXPECTED', detail: sel, gas: Number(gas) };
      };

      // key argument: the expanded key itself (calldata form) or the handle returned by setKey (code form)
      const keyArgs = {};
      const setKeys = [];
      for (const which of ['main', 'cross']) {
        const blob = await vendorExpand(worktreeOf(A.upstream, impl), impl, keys[which].publicKey);
        if (impl.keyPlacement === 'code') {
          const data = V.encodeFunctionData('setKey', [blob]);
          const handle = V.decodeFunctionResult('setKey', await world.call(dep.address, data))[0];
          const runs = [];
          for (let r = 0; r < (which === 'main' ? ROUNDS : 1); r++) runs.push((await world.directTx(dep.address, data)).gasUsed);
          setKeys.push({ key: which, blobBytes: blob.length, blobSha512: sha512Hex(blob), handleBytes: byteLength(handle), calldata: calldataGas(unhex(data)), gasUsed: runs });
          keyArgs[which] = { arg: handle, blob };
        } else {
          keyArgs[which] = { arg: with0x(hex(blob)), blob };
          setKeys.push({ key: which, blobBytes: blob.length, blobSha512: sha512Hex(blob), keyCalldata: calldataGas(blob) });
        }
      }
      const keyArg = keyArgs.main.arg;
      const tryCtx = async (k, m, s, ctx) => verdict(await call(probe.address, P, 'tryCtx', [dep.address, k, m, s, ctx]));
      const R = { implementation: impl.id, compiler: version, parameterSet: ps, keyPlacement: impl.keyPlacement, setKey: setKeys };

      // AM-1: 11 vectors x ROUNDS through the context interface
      R.am1 = [];
      for (const v of inputs.am1Vectors[ps]) {
        const rounds = [];
        for (let r = 0; r < ROUNDS; r++) rounds.push(await tryCtx(keyArg, v.message, v.signature, v.context));
        if (rounds.some((x) => x.outcome !== 'ACCEPT')) throw new Error(`${impl.id} ${version} ${v.id}: ${JSON.stringify(rounds)}`);
        if (new Set(rounds.map((x) => x.gas)).size !== 1) throw new Error(`${impl.id} ${v.id}: gas differs across rounds`);
        R.am1.push({ id: v.id, cls: v.cls, contextBytes: v.context.length, outcome: 'ACCEPT', gas: rounds[0].gas, rounds: rounds.length });
      }
      R.am1Stats = stats(R.am1.map((x) => x.gas));
      if (version !== VENDOR_COMPILER) {
        results[`${impl.id}@${version}`] = R;
        continue; // the second compiler is a sensitivity check only
      }

      // the 32-byte digest interface on the same key: keccak256(message) signed as a 32-byte message, empty context
      R.digestPath = [];
      for (const v of inputs.am1Vectors[ps]) {
        const digest = unhex(keccakHex(v.message));
        const sig = signDet(ps, keys.main.secretKey, digest, new Uint8Array(0));
        if (nobleVerdict(ps, sig, digest, keys.main.publicKey, new Uint8Array(0)) !== 'ACCEPT') throw new Error('digest signature');
        const x = verdict32(await call(probe.address, P, 'try32', [dep.address, keyArg, with0x(hex(digest)), sig]));
        if (x.outcome !== 'ACCEPT') throw new Error(`${impl.id} digest path ${v.id}: ${x.outcome}`);
        R.digestPath.push({ id: v.id, gas: x.gas });
      }
      R.digestPathStats = stats(R.digestPath.map((x) => x.gas));

      // message-length sweep (AUTHORIZATION context)
      R.sweep = [];
      for (const v of inputs.sweep[ps]) {
        const x = await tryCtx(keyArg, v.message, v.signature, v.context);
        if (x.outcome !== 'ACCEPT') throw new Error(`${impl.id} sweep ${v.length}: ${x.outcome}`);
        const muInput = 64 + 2 + v.context.length + v.length;
        R.sweep.push({ messageBytes: v.length, muInputBytes: muInput, shakeBlocks: Math.floor(muInput / 136) + 1, gas: x.gas });
      }

      // ordinary invalid inputs, plus a malformed key argument
      R.negatives = [];
      for (const v of inputs.negatives[ps]) {
        const x = await tryCtx(keyArg, v.message, v.signature, v.context);
        R.negatives.push({ id: v.id, what: v.what, expect: v.expect, noble: v.noble, outcome: x.outcome, detail: x.detail, gas: x.gas });
      }
      {
        const v = inputs.am1Vectors[ps][0];
        const crossKeyValidSig = await tryCtx(keyArgs.cross.arg, v.message, v.signature, v.context);
        R.negatives.push({ id: 'R-KEY-OTHER-ARG', what: 'valid signature checked against another key argument', expect: 'REJECT', noble: nobleVerdict(ps, v.signature, v.message, keys.cross.publicKey, v.context), outcome: crossKeyValidSig.outcome, detail: crossKeyValidSig.detail, gas: crossKeyValidSig.gas });
        const badKey = impl.keyPlacement === 'code' ? keyArg.slice(0, keyArg.length - 2) : with0x(hex(keyArgs.main.blob.slice(0, -1)));
        const x = await tryCtx(badKey, v.message, v.signature, v.context);
        R.negatives.push({ id: 'R-KEY-SHORT', what: 'key argument one byte short', expect: 'REVERT_OR_REJECT', noble: 'NOT_APPLICABLE', outcome: x.outcome, detail: x.detail, gas: x.gas });
      }
      for (const n of R.negatives) {
        if (n.expect === 'REJECT' && n.outcome !== 'REJECT') throw new Error(`${impl.id} ${n.id}: expected REJECT, got ${n.outcome}`);
        if (n.expect === 'REVERT_OR_REJECT' && n.outcome === 'ACCEPT') throw new Error(`${impl.id} ${n.id}: ACCEPT`);
      }

      // direct transactions to the verifier (what a caller pays: execution + calldata, EIP-7623 floor checked)
      R.directTx = [];
      for (const v of inputs.am1Vectors[ps]) {
        const data = V.encodeFunctionData('verify(bytes,bytes,bytes,bytes)', [keyArg, v.message, v.signature, v.context]);
        const t = await world.directTx(dep.address, data);
        const est = await world.estimate(dep.address, data);
        if (t.status !== '0x1') throw new Error(`${impl.id} direct ${v.id} failed`);
        R.directTx.push({ id: v.id, gasUsed: t.gasUsed, calldata: t.calldata, executionGas: t.executionGas, floorBinds: t.floorBinds, estimateGas: est.ok ? est.gas : est.error });
      }
      R.directTxStats = { gasUsed: stats(R.directTx.map((x) => x.gasUsed)), executionGas: stats(R.directTx.map((x) => x.executionGas)), calldataBytes: stats(R.directTx.map((x) => x.calldata.bytes)), calldataStandardGas: stats(R.directTx.map((x) => x.calldata.standard - 21_000)), floorBinds: R.directTx.filter((x) => x.floorBinds).length };

      // k verifications in one transaction through the probe: the largest k under the EIP-7825 cap
      R.batch = [];
      let largest = null;
      for (let k = 1; k <= MAX_K; k++) {
        const vs = Array.from({ length: k }, (_, i) => inputs.am1Vectors[ps][i % inputs.am1Vectors[ps].length]);
        const args = [dep.address, vs.map(() => keyArg), vs.map((v) => v.message), vs.map((v) => v.signature), vs.map((v) => v.context)];
        const data = P.encodeFunctionData('tryCtxK', args);
        const est = await world.estimate(probe.address, data);
        const row = { k, calldataBytes: byteLength(data), calldata: calldataGas(unhex(data)), estimateGas: est.ok ? est.gas : null, estimateError: est.ok ? null : est.error, fitsCap: est.ok && est.gas <= TX_GAS_CAP };
        R.batch.push(row);
        if (row.fitsCap) largest = { k, data };
        else break;
      }
      if (largest) {
        const t = await world.directTx(probe.address, largest.data);
        const [accepted] = P.decodeFunctionResult('tryCtxK', await world.call(probe.address, largest.data));
        R.batchAtCap = { k: largest.k, status: t.status, gasUsed: t.gasUsed, accepted: Number(accepted) };
        if (t.status !== '0x1' || Number(accepted) !== largest.k) throw new Error(`${impl.id}: batch at cap failed`);
        // one more verification under the cap fails; a transaction asking for cap + 1 gas is refused by the node
        const next = R.batch[R.batch.length - 1];
        if (!next.fitsCap) {
          const vs = Array.from({ length: next.k }, (_, i) => inputs.am1Vectors[ps][i % inputs.am1Vectors[ps].length]);
          const data = P.encodeFunctionData('tryCtxK', [dep.address, vs.map(() => keyArg), vs.map((v) => v.message), vs.map((v) => v.signature), vs.map((v) => v.context)]);
          const over = await world.directTx(probe.address, data);
          let refusal = '';
          try {
            await world.sendTx({ to: probe.address, data: largest.data, gas: TX_GAS_CAP + 1 });
          } catch (e) {
            refusal = String(e.message ?? e).split('\n')[0].slice(0, 160);
          }
          R.batchOverCap = { k: next.k, statusAtCap: over.status, gasUsedAtCap: over.gasUsed, capPlusOneRefusal: refusal };
          if (over.status !== '0x0' || !refusal) throw new Error(`${impl.id}: over-cap checks did not fail as expected`);
        }
      }
      results[`${impl.id}@${version}`] = R;
      log('done', impl.id, version, 'am1 mean', R.am1Stats.mean, 'direct mean', R.directTxStats.gasUsed.mean, 'k', largest?.k);
    }
  }
  writeRecord(join(A.out, 'deployments.json'), { schema: 'walletwall.quantum-lab/verifier-economics-01/deployments.v1', helper: environment.helper, rows: deployments });
  writeRecord(join(A.out, 'verification.json'), { schema: 'walletwall.quantum-lab/verifier-economics-01/verification.v1', rounds: ROUNDS, results });

  // ---------------------------------------------------------------- SHAKE256 on the helper, checked against noble
  const shakeRows = [];
  const shStream = shake256(Uint8Array.from(Buffer.from('walletwall.quantum-lab/verifier-economics-01/shake-input', 'ascii')), { dkLen: Math.max(...SHAKE_LENGTHS) });
  for (const L of SHAKE_LENGTHS) {
    const msg = shStream.slice(0, L);
    const [success, ret, gas] = await call(probe.address, P, 'shake', [helper.address, msg]);
    const expected = hex(shake256(msg, { dkLen: 136 }));
    if (!success || ret.slice(2) !== expected) throw new Error(`helper SHAKE256 of ${L} bytes differs from noble`);
    shakeRows.push({ inputBytes: L, blocks: Math.floor(L / 136) + 1, gas: Number(gas), outputMatchesNoble: true });
  }
  writeRecord(join(A.out, 'shake.json'), { schema: 'walletwall.quantum-lab/verifier-economics-01/shake.v1', rate: 136, outputBytes: 136, rows: shakeRows });

  // ---------------------------------------------------------------- key placement: storage slots, code, commitments
  const storage = [];
  const keyBlobs = {
    'ML-DSA-65 compressed (FIPS 204 pk)': inputs.keys['ML-DSA-65'].main.publicKey,
    'ML-DSA-87 compressed (FIPS 204 pk)': inputs.keys['ML-DSA-87'].main.publicKey,
  };
  for (const impl of IMPLS) {
    keyBlobs[`${impl.id} expanded key`] = await vendorExpand(worktreeOf(A.upstream, impl), impl, inputs.keys[impl.parameterSet].main.publicKey);
  }
  let salt = 1;
  for (const [name, key] of Object.entries(keyBlobs)) {
    const row = { key: name, bytes: key.length, words: Math.ceil(key.length / 32), keyCalldata: calldataGas(key) };
    if (key.length <= 4096) {
      row.storeWords = [];
      row.readWords = [];
      for (let r = 0; r < ROUNDS; r++) {
        const s = salt++;
        const [g] = await call(probe.address, P, 'storeWords', [s, key]);
        const t = await world.directTx(probe.address, P.encodeFunctionData('storeWords', [s, key]));
        const [gr, dig] = await call(probe.address, P, 'readWords', [s, row.words]);
        const padded = new Uint8Array(row.words * 32);
        padded.set(key);
        if (dig !== keccakHex(padded)) throw new Error('readWords digest');
        row.storeWords.push({ inside: Number(g), txGasUsed: t.gasUsed });
        row.readWords.push({ inside: Number(gr) });
      }
    }
    row.codeChunks = [];
    for (let off = 0, part = 0; off < key.length; off += 24_575, part++) {
      const chunk = key.slice(off, off + 24_575);
      const runs = [];
      for (let r = 0; r < ROUNDS; r++) {
        const s = ethers.zeroPadValue(ethers.toBeHex(salt++), 32);
        const [at, g] = await call(probe.address, P, 'deployCode', [s, chunk]);
        const t = await world.directTx(probe.address, P.encodeFunctionData('deployCode', [s, chunk]));
        const [gr, dig] = await call(probe.address, P, 'readCode', [at, chunk.length]);
        if (dig !== keccakHex(chunk)) throw new Error('readCode digest');
        runs.push({ inside: Number(g), txGasUsed: t.gasUsed, readInside: Number(gr) });
      }
      row.codeChunks.push({ part, bytes: chunk.length, runs });
    }
    {
      const runs = [];
      for (let r = 0; r < ROUNDS; r++) {
        const id = ethers.zeroPadValue(ethers.toBeHex(salt++), 32);
        const [gc] = await call(probe.address, P, 'commit', [id, key]);
        await world.directTx(probe.address, P.encodeFunctionData('commit', [id, key]));
        const [ok, gk] = await call(probe.address, P, 'checkCommitment', [id, key]);
        if (!ok) throw new Error('commitment check');
        runs.push({ commitInside: Number(gc), checkInside: Number(gk) });
      }
      row.keccakCommitment = runs;
    }
    storage.push(row);
    log('storage', name, key.length);
  }
  writeRecord(join(A.out, 'storage.json'), { schema: 'walletwall.quantum-lab/verifier-economics-01/storage.v1', rounds: ROUNDS, codeChunkMaxBytes: 24_575, rows: storage });

  // ---------------------------------------------------------------- positive control: the public Vault spike's figures
  const spikeM = JSON.parse(readFileSync(join(A.spikeDir, 'measurements.json'), 'utf8')).comparable;
  const spikeB = JSON.parse(readFileSync(join(A.spikeDir, 'build.json'), 'utf8')).comparable;
  const gen = JSON.parse(readFileSync(join(A.spikeDir, 'generated-vectors.json'), 'utf8'));
  const impl65 = IMPLS.find((i) => i.id === 'zknox-65-code');
  const c65 = compileImpl(impl65, VENDOR_COMPILER);
  const V65 = new ethers.Interface(c65.abi);
  const dep65 = await world.deploy(c65.bytecode + abi.encode(['address'], [helper.address]).slice(2));
  const handles = new Map();
  const setKeyGas = [];
  for (const k of gen.keys) {
    const blob = await vendorExpand(worktreeOf(A.upstream, impl65), impl65, unhex(k.pk));
    const data = V65.encodeFunctionData('setKey', [blob]);
    handles.set(k.pk, V65.decodeFunctionResult('setKey', await world.call(dep65.address, data))[0]);
    setKeyGas.push((await world.directTx(dep65.address, data)).gasUsed);
  }
  const inside = [];
  for (const v of gen.vectors.filter((x) => x.family === 'digest32_valid')) {
    const [success, ret, gas] = await call(spikeProbe.address, SP, 'try32', [dep65.address, handles.get(v.pk), with0x(v.msg), with0x(v.sig)]);
    if (!success || ret.slice(0, 10) !== V65.getFunction('verify(bytes,bytes32,bytes)').selector) throw new Error('control vector not accepted');
    inside.push(Number(gas));
  }
  const lfSources = importClosure(worktreeOf(A.upstream, impl65), impl65.entry, UPSTREAM.remappings);
  const crlfSources = Object.fromEntries(Object.entries(lfSources).map(([u, s]) => [u, s.replace(/\r?\n/g, '\r\n')]));
  const unitSha256 = Object.fromEntries(Object.entries(lfSources).map(([u, s]) => [u, sha256Hex(s)]));
  const unitSha256Crlf = Object.fromEntries(Object.entries(crlfSources).map(([u, s]) => [u, sha256Hex(s)]));
  // the same upstream bytes with CRLF line endings (a Windows checkout), compiled the same way
  const c65crlf = compileSources({ solc: solcPath(VENDOR_COMPILER), sources: crlfSources, unit: impl65.entry, contract: impl65.contract, settings: VENDOR_SETTINGS, remappings: UPSTREAM.remappings });
  const ours = { setKeyGasUsed: stats(setKeyGas), insideCallGas: stats(inside), runtimeSha256: sha256Hex(unhex(c65.deployedBytecode)), creationSha256: sha256Hex(unhex(c65.bytecode)), runtimeSansCborSha256: sha256Hex(unhex(splitCbor(c65.deployedBytecode).code)), runtimeBytes: dep65.runtimeBytes };
  const theirs = { setKeyGasUsed: spikeM.setKey.gasUsed, insideCallGas: spikeM.verify32.insideCallGas, runtimeSha256: spikeB.runtimeSha256, creationSha256: spikeB.creationBytecodeSha256, runtimeSansCborSha256: spikeB.runtimeSansCborSha256, runtimeBytes: spikeB.runtimeBytes };
  const sorted = (o) => (o && typeof o === 'object' && !Array.isArray(o) ? Object.fromEntries(Object.keys(o).sort().map((k) => [k, sorted(o[k])])) : o);
  const same = (a, b) => JSON.stringify(sorted(a)) === JSON.stringify(sorted(b));
  const control = {
    schema: 'walletwall.quantum-lab/verifier-economics-01/control-spike.v1',
    subject: 'public Vault repository, prototype/vnext-kernel/pq-verifier-spike at 68ae2c08 (results/measurements.json, results/build.json)',
    note: 'the spike compiled a CRLF checkout of the same upstream files; line endings change only the metadata hash, so the full bytecode hashes are compared for the CRLF build and the code without its metadata tail for the LF build',
    comparisons: {
      sourceUnitsSha256AsCrlf: { ours: unitSha256Crlf, oursLf: unitSha256, theirs: spikeB.sourceUnits, equal: same(unitSha256Crlf, spikeB.sourceUnits) },
      runtimeSha256CrlfBuild: { ours: sha256Hex(unhex(c65crlf.deployedBytecode)), theirs: theirs.runtimeSha256, equal: sha256Hex(unhex(c65crlf.deployedBytecode)) === theirs.runtimeSha256 },
      creationSha256CrlfBuild: { ours: sha256Hex(unhex(c65crlf.bytecode)), theirs: theirs.creationSha256, equal: sha256Hex(unhex(c65crlf.bytecode)) === theirs.creationSha256 },
      runtimeSansCborSha256LfBuild: { ours: ours.runtimeSansCborSha256, theirs: theirs.runtimeSansCborSha256, equal: ours.runtimeSansCborSha256 === theirs.runtimeSansCborSha256 },
      runtimeBytes: { ours: ours.runtimeBytes, theirs: theirs.runtimeBytes, equal: ours.runtimeBytes === theirs.runtimeBytes },
      setKeyGasUsed: { ours: { n: ours.setKeyGasUsed.n, min: ours.setKeyGasUsed.min, max: ours.setKeyGasUsed.max, mean: ours.setKeyGasUsed.mean }, theirs: theirs.setKeyGasUsed, equal: same({ n: ours.setKeyGasUsed.n, min: ours.setKeyGasUsed.min, max: ours.setKeyGasUsed.max, mean: ours.setKeyGasUsed.mean }, theirs.setKeyGasUsed) },
      insideCallGas: { ours: { n: ours.insideCallGas.n, min: ours.insideCallGas.min, max: ours.insideCallGas.max, mean: ours.insideCallGas.mean }, theirs: theirs.insideCallGas, equal: same({ n: ours.insideCallGas.n, min: ours.insideCallGas.min, max: ours.insideCallGas.max, mean: ours.insideCallGas.mean }, theirs.insideCallGas) },
    },
  };
  control.allEqual = Object.values(control.comparisons).every((c) => c.equal);
  control.lfBuild = { runtimeSha256: ours.runtimeSha256, creationSha256: ours.creationSha256 };
  writeRecord(join(A.out, 'control-spike.json'), control);
  log('control', control.allEqual ? 'ALL EQUAL' : 'DIFFERENT', JSON.stringify(Object.fromEntries(Object.entries(control.comparisons).map(([k, v]) => [k, v.equal]))));

  // ---------------------------------------------------------------- reconciliation with the vendor's own figures
  // The vendor's changelog (VERSION.md at d46aa700, first table) states, for its KAT count-0 vectors (33-byte message,
  // empty context): verify execution 1 198 467 (65) / 1 633 524 (87); calldata gas of key + signature 538 132 / 934 400;
  // full transaction 1 756 537 / 2 584 979; calldata bytes 41 760 / 72 640. These literals are checked against the
  // pinned file below, then the same KAT vectors are measured here.
  const head = IMPLS.find((i) => i.id === 'zknox-65-calldata').commit;
  // thousands separators in the vendor's French text may be no-break spaces: normalize them before matching
  const versionMd = readFileSync(join(A.upstream, `z-${head.slice(0, 8)}`, 'VERSION.md'), 'utf8').replace(new RegExp('[' + String.fromCharCode(0xa0, 0x2009, 0x202f) + ']', 'g'), ' ');
  const claims = {
    'ML-DSA-65': { verifyExecution: '1 198 467', keyAndSignatureCalldataGas: '538 132', fullTransaction: '1 756 537', calldataBytes: '41 760' },
    'ML-DSA-87': { verifyExecution: '1 633 524', keyAndSignatureCalldataGas: '934 400', fullTransaction: '2 584 979', calldataBytes: '72 640' },
  };
  for (const c of Object.values(claims)) for (const v of Object.values(c)) if (!versionMd.split('\n').slice(0, 14).join('\n').includes(v)) throw new Error(`vendor figure ${v} not in VERSION.md`);
  const reconciliation = [];
  for (const impl of IMPLS.filter((i) => i.keyPlacement === 'calldata')) {
    const wt = worktreeOf(A.upstream, impl);
    const kat = JSON.parse(readFileSync(join(wt, `test/KAT/mldsa${impl.parameterSet === 'ML-DSA-87' ? '87' : '65'}_kat0.json`), 'utf8'));
    const c = compileImpl(impl, VENDOR_COMPILER);
    const V = new ethers.Interface(c.abi);
    const dep = await world.deploy(c.bytecode + abi.encode(['address'], [helper.address]).slice(2));
    const [success, ret, gas] = await call(probe.address, P, 'tryCtx', [dep.address, kat.blob, kat.msg, kat.sig, '0x']);
    const accepted = success && abi.decode(['bool'], ret)[0];
    const blobFromPk = with0x(hex(await vendorExpand(wt, impl, unhex(kat.pk))));
    const data = V.encodeFunctionData('verify(bytes,bytes,bytes,bytes)', [kat.blob, kat.msg, kat.sig, '0x']);
    const t = await world.directTx(dep.address, data);
    const keySig = calldataGas(unhex(kat.blob + kat.sig.replace(/^0x/, '')));
    reconciliation.push({
      implementation: impl.id,
      vendorClaims: claims[impl.parameterSet],
      ours: {
        accepted,
        insideCallGas: Number(gas),
        directTxGasUsed: t.gasUsed,
        directTxExecutionGas: t.executionGas,
        calldataBytes: t.calldata.bytes,
        keyAndSignatureCalldataGas: keySig.standard - 21_000,
        floor: t.calldata.floor,
        kat: { messageBytes: byteLength(kat.msg), blobMatchesVendorExpansionOfPk: blobFromPk.toLowerCase() === kat.blob.toLowerCase() },
      },
    });
    if (!accepted) throw new Error(`${impl.id}: vendor KAT not accepted`);
  }
  writeRecord(join(A.out, 'vendor-reconciliation.json'), { schema: 'walletwall.quantum-lab/verifier-economics-01/vendor-reconciliation.v1', source: `VERSION.md at ${head}, first table`, rows: reconciliation });
  log('reconciliation', JSON.stringify(reconciliation.map((r) => [r.implementation, r.ours.insideCallGas, r.ours.directTxGasUsed])));
  log('RESULT_MEASURE=OK');
}

main().then(
  () => process.exit(0),
  (e) => {
    console.error(e?.stack ?? e);
    process.exit(1);
  },
);
