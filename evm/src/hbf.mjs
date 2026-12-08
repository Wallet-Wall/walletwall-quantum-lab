// Hash-based feasibility 01: what SHA-512 costs inside the EVM, and how much of an SLH-DSA verification it is.
// Local simulated EVM only; synthetic inputs only; nothing here is a verifier or an authorization profile.
//
// Usage (from evm/, after the install path of README.md):
//   node src/hbf.mjs --verifier DIR --interface DIR --sha512-ext DIR --solc-dir DIR --pins slh-upstream.lock.json
//                    --sha512-pins sha512-upstream.lock.json --out DIR
//   node src/hbf.mjs pins write|check SHA512_EXT_DIR LOCK
//
// Two things are measured, both on the two simulated networks of hardhat.config.js (the rules in force with the
// per-transaction gas cap, and the rules before it with a larger block; a reading taken on both must agree):
//   1. the hash functions of the pinned SLH-DSA verifier, F, H and T of FIPS 205 section 11.2, called in isolation
//      through probe/HbfPrimitives.sol, for each of the six SHA2 parameter sets;
//   2. SHA-512 of whole messages by the published implementations of src/hbf_impls.mjs, each behind one entry point.
// Every output is compared with Node's own SHA-256 and SHA-512 applied to the formulas of FIPS 205 and FIPS 180-4:
// a gas figure is kept only with a correct output. Records written to OUT: environment, deployments, digests,
// primitives. Two runs produce byte-identical records.
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { ethers } from 'ethers';
import hardhatConfig from '../hardhat.config.js';
import { compileSources, splitCbor } from './compile.mjs';
import { createWorld } from './world.mjs';
import { SLH_SETS, SLH_UPSTREAM, SLH_VENDOR_COMPILER, SLH_VENDOR_SETTINGS, slhCheckPins } from './slh_impls.mjs';
import { HBF_PROBES, LEGACY_SETTINGS, SHA512_UPSTREAM, hbfCheckPins, hbfClosure, hbfPinnedFiles } from './hbf_impls.mjs';
import { compressAdrs, digestOutcome, patternBytes, perCall, sha512Blocks } from './hbf_rules.mjs';
import { MAX_INITCODE, MAX_RUNTIME, TX_GAS_CAP, byteLength, concat, hex, sha256Hex, sha512Hex, unhex, writeRecord } from './lib.mjs';

const SCHEMA = 'walletwall.quantum-lab/hash-based-feasibility-01/';
const LABEL = 'walletwall.quantum-lab/hash-based-feasibility-01/input/';
/** Gas offered to one call on the uncapped network (its block gas limit is 120,000,000). */
export const UNCAPPED_GAS = 110_000_000;
const PROFILES = { ir: SLH_VENDOR_SETTINGS, legacy: LEGACY_SETTINGS };
/** FIPS 205 Table 2, the two values the measurement of T needs: k FORS trees, len WOTS+ chains (2n + 3, lg_w = 4). */
const TABLE2 = {
  'SLH-DSA-SHA2-128s': { k: 14, len: 35 },
  'SLH-DSA-SHA2-128f': { k: 33, len: 35 },
  'SLH-DSA-SHA2-192s': { k: 17, len: 51 },
  'SLH-DSA-SHA2-192f': { k: 33, len: 51 },
  'SLH-DSA-SHA2-256s': { k: 22, len: 67 },
  'SLH-DSA-SHA2-256f': { k: 35, len: 67 },
};
/** Message lengths around the padding boundaries of SHA-512 (one block holds at most 111 message bytes). */
const BOUNDARY = [0, 1, 111, 112, 127, 128, 129, 239, 240, 255, 256];
/** Whole extra blocks added to a 111-byte message: the ladder a per-block cost is read from. */
const LADDER = { skale: [0, 1, 2, 4, 8, 16, 32, 64], scl: [0, 1, 2, 4, 8, 16, 32, 64], nitro: [0, 1, 2, 4, 8], rarimo: [0, 1, 2, 4, 8] };
const REPS = { F: [1, 9, 17, 33], H: [1, 5, 9, 17], T: [1, 2, 3] };
/** One fixed address for every call: layer 3, a 12-byte tree address, type 2, and three non-zero words. */
const ADRS = unhex('000000030102030405060708090a0b0c00000002000000050000000700000009');

const log = (...a) => console.log(new Date().toISOString(), ...a);
const sha256 = (u8) => new Uint8Array(createHash('sha256').update(u8).digest());
const sha512 = (u8) => new Uint8Array(createHash('sha512').update(u8).digest());
const zeros = (k) => new Uint8Array(k);
const asciiOnly = (s) => String(s).replace(/[^\x20-\x7e]/g, '?');

/** `len` public bytes from a label: SHA-512 in counter mode. Synthetic inputs, nothing secret. */
function derive(label, len) {
  const parts = [];
  for (let i = 0; parts.length * 64 < len; i++) parts.push(sha512(Buffer.from(`${LABEL}${label}/${i}`, 'ascii')));
  return concat(...parts).subarray(0, len);
}
/** An n-byte value as the left-aligned 32-byte word the library works with. */
const word = (u8) => '0x' + hex(u8).padEnd(64, '0');
/** The n-byte value of a returned word; the bytes after it must be zero. */
function unword(v, n) {
  const h = ethers.toBeHex(v, 32).slice(2);
  if (!/^0*$/.test(h.slice(2 * n))) throw new Error('a returned value has bits beyond its n bytes');
  return h.slice(0, 2 * n);
}

// FIPS 205 section 11.2.1 (n = 16) and 11.2.2 (n = 24, 32), computed here with Node's hash functions.
const refF = (seed, n, ac, m1) => sha256(concat(seed, zeros(64 - n), ac, m1)).subarray(0, n);
const refWide = (seed, n, ac, m) => (n === 16 ? sha256(concat(seed, zeros(64 - n), ac, m)) : sha512(concat(seed, zeros(128 - n), ac, m))).subarray(0, n);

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
  const roots = { verifier: A.verifier, interface: A.interface, sha512: A.sha512Ext, evm: new URL('..', import.meta.url).pathname.replace(/\/$/, '') };
  const pinned = slhCheckPins(roots, JSON.parse(readFileSync(A.pins, 'utf8')));
  const pinned512 = hbfCheckPins(roots, JSON.parse(readFileSync(A.sha512Pins, 'utf8')));
  log('pins OK', Object.keys(pinned).length, 'verifier files;', Object.keys(pinned512).length, 'SHA-512 upstream files');
  const solcRecord = JSON.parse(readFileSync(join(A.solcDir, 'solc-record.json'), 'utf8'));
  const solcBuild = solcRecord.builds.find((x) => x.version === SLH_VENDOR_COMPILER);
  if (!solcBuild) throw new Error(`no verified solc ${SLH_VENDOR_COMPILER} in ${A.solcDir}`);
  const solc = join(A.solcDir, solcBuild.path);

  const worlds = { capped: await createWorld('edr'), uncapped: await createWorld('edrUncapped'), unlimited: await createWorld('edrUnlimitedCode') };
  const gasOf = { capped: TX_GAS_CAP, uncapped: UNCAPPED_GAS, unlimited: UNCAPPED_GAS };
  log('worlds', worlds.capped.clientVersion);

  // ---------------------------------------------------------------- builds and deployments
  const deployments = [];
  const D = {};
  for (const p of HBF_PROBES) {
    for (const profile of p.profiles) {
      const row = { probe: p.id, contract: p.contract, unit: p.unit, upstream: p.upstream, profile, compiler: SLH_VENDOR_COMPILER };
      let c;
      try {
        c = compileSources({ solc, sources: hbfClosure(roots, p.unit), unit: p.unit, contract: p.contract, settings: PROFILES[profile] });
      } catch (e) {
        // a probe that does not compile under a profile has no figures under it; the first error line is kept
        const line = String(e.message ?? e).split('\n').find((l) => /Error/.test(l)) ?? String(e.message ?? e).split('\n')[0];
        deployments.push({ ...row, compiled: false, compileError: asciiOnly(line).slice(0, 200) });
        log('does not compile', p.id, profile);
        continue;
      }
      Object.assign(row, { compiled: true, ...deploymentFacts(c), sourceSha512: c.sourceSha512, networks: {} });
      const I = new ethers.Interface(c.abi);
      for (const net of ['capped', 'uncapped']) {
        try {
          const dep = await worlds[net].deploy(c.bytecode);
          if (dep.runtimeBytes !== row.runtimeBytes) throw new Error(`${p.id}: deployed ${dep.runtimeBytes} bytes, compiled ${row.runtimeBytes}`);
          row.networks[net] = { deployed: true, deployGas: dep.gasUsed };
          ((D[p.id] ??= {})[profile] ??= {})[net] = { address: dep.address, I };
        } catch (e) {
          if (row.eip170Headroom >= 0 && row.eip3860Headroom >= 0) throw e; // a contract within both size limits must deploy
          row.networks[net] = { deployed: false };
        }
      }
      const { capped, uncapped } = row.networks;
      if (capped.deployed !== uncapped.deployed || capped.deployGas !== uncapped.deployGas) throw new Error(`${p.id}/${profile}: the two networks deployed it differently`);
      if (!capped.deployed) {
        // over a size limit in force: priced on the network without the limits, and labelled so everywhere
        const dep = await worlds.unlimited.deploy(c.bytecode);
        if (dep.runtimeBytes !== row.runtimeBytes) throw new Error(`${p.id}: deployed ${dep.runtimeBytes} bytes, compiled ${row.runtimeBytes}`);
        row.networks.unlimited = { deployed: true, deployGas: dep.gasUsed };
        (D[p.id] ??= {})[profile] = { unlimited: { address: dep.address, I } };
      }
      deployments.push(row);
      log('built', p.id, profile, row.runtimeBytes, 'bytes');
    }
  }

  /** One eth_call of `fn` on `net`; a call that fails gives no reading. */
  const callOn = async (net, target, fn, args) => {
    let raw;
    try {
      raw = await worlds[net].call(target.address, target.I.encodeFunctionData(fn, args), gasOf[net]);
    } catch {
      return { success: false };
    }
    const r = target.I.decodeFunctionResult(fn, raw);
    return { success: true, out: r[0], gas: Number(r[1]) };
  };

  // ---------------------------------------------------------------- SHA-512 of whole messages
  const digestRows = [];
  for (const p of HBF_PROBES.filter((x) => x.id !== 'primitives')) {
    const lengths = [...new Set([...BOUNDARY, ...LADDER[p.id].map((j) => 111 + 128 * j)])].sort((a, b) => a - b);
    for (const profile of p.profiles) {
      const T = D[p.id]?.[profile];
      if (!T) {
        digestRows.push({ implementation: p.id, profile, measured: false, readings: [] });
        continue;
      }
      // a probe over the size limit exists on the network without the limits only: it has no reading under the cap
      const deployable = Boolean(T.uncapped);
      const readings = [];
      for (const bytes of lengths) {
        const data = patternBytes(bytes);
        const expected = hex(sha512(data));
        const un = await callOn(deployable ? 'uncapped' : 'unlimited', deployable ? T.uncapped : T.unlimited, 'digest', ['0x' + hex(data)]);
        const cap = deployable ? await callOn('capped', T.capped, 'digest', ['0x' + hex(data)]) : { success: false };
        const outcome = digestOutcome({ success: un.success, out: un.out }, expected);
        const cappedOutcome = deployable ? digestOutcome({ success: cap.success, out: cap.out }, expected) : 'NOT_DEPLOYABLE';
        if (outcome === 'CORRECT' && cappedOutcome === 'CORRECT' && un.gas !== cap.gas) throw new Error(`${p.id}/${profile} ${bytes} bytes: the two networks disagree (${cap.gas} / ${un.gas})`);
        // the two networks run the same code on the same input: where both returned, they must have returned the same
        if (deployable && un.success && cap.success && cappedOutcome !== outcome) throw new Error(`${p.id}/${profile} ${bytes} bytes: the two networks returned different digests`);
        if (outcome !== 'CORRECT' && cappedOutcome === 'CORRECT') throw new Error(`${p.id}/${profile} ${bytes} bytes: correct under the cap only`);
        const row = { bytes, blocks: sha512Blocks(bytes), outcome, cappedOutcome, ladder: (bytes - 111) % 128 === 0 };
        if (outcome === 'CORRECT') row.gas = un.gas; // a cost is kept only with a correct digest
        readings.push(row);
      }
      digestRows.push({ implementation: p.id, profile, measured: true, deployable, readings });
      log('digests', p.id, profile, readings.filter((r) => r.outcome === 'CORRECT').length, 'of', readings.length, 'correct');
    }
  }

  // ---------------------------------------------------------------- the verifier's own F, H and T
  const P = D.primitives?.ir;
  if (!P?.uncapped || !P?.capped) throw new Error('the primitives probe is not deployed on both networks');
  const ac = compressAdrs(ADRS);
  const adrsWord = '0x' + hex(ADRS);
  /** Readings of `fn` for each `reps`, with the output of every reading checked against `expect(reps)`. */
  const series = async (fn, argsOf, repsList, expect, n) => {
    const readings = [];
    for (const reps of repsList) {
      const un = await callOn('uncapped', P.uncapped, fn, argsOf(reps));
      const cap = await callOn('capped', P.capped, fn, argsOf(reps));
      if (!un.success) throw new Error(`${fn} x${reps}: the call failed`);
      if (unword(un.out, n) !== hex(expect(reps))) throw new Error(`${fn} x${reps}: the output differs from the reference`);
      if (cap.success && (cap.gas !== un.gas || unword(cap.out, n) !== unword(un.out, n))) throw new Error(`${fn} x${reps}: the two networks disagree`);
      readings.push({ reps, gas: un.gas, underCap: cap.success });
    }
    return { readings, knownAnswer: true, ...perCall(readings) };
  };
  const primitiveRows = [];
  for (const S of SLH_SETS) {
    const { n } = S;
    const wide = n > 16;
    const { k, len } = TABLE2[S.name];
    const pk = derive(`pk/${S.name}`, 2 * n);
    const seed = pk.subarray(0, n);
    const [x0, l0, r0] = ['x', 'l', 'r'].map((t) => derive(`${t}/${S.name}`, n));
    const values = derive(`values/${S.name}`, len * n);
    const pkHex = '0x' + hex(pk);
    const iter = (reps, start, step) => {
      let v = start;
      for (let i = 0; i < reps; i++) v = step(v);
      return v;
    };
    const row = { parameterSet: S.name, category: S.category, n, wide, k, len, publicKeySha512: sha512Hex(pk) };
    row.F = {
      hash: 'SHA-256 (precompile 0x02)', inputBytes: 64 + 22 + n,
      ...(await series('f', (reps) => [S.set, pkHex, adrsWord, word(x0), reps], REPS.F, (reps) => iter(reps, x0, (v) => refF(seed, n, ac, v)), n)),
    };
    row.H = {
      hash: wide ? 'SHA-512 (EVM code)' : 'SHA-256 (precompile 0x02)', sha512Blocks: wide ? sha512Blocks(22 + 2 * n) : 0,
      ...(await series('h', (reps) => [S.set, pkHex, adrsWord, word(l0), word(r0), reps], REPS.H, (reps) => iter(reps, l0, (v) => refWide(seed, n, ac, concat(v, r0))), n)),
    };
    for (const [name, cnt] of [['Tk', k], ['Tlen', len]]) {
      const v = values.subarray(0, cnt * n);
      row[name] = {
        hash: row.H.hash, values: cnt, valueBytes: cnt * n, sha512Blocks: wide ? sha512Blocks(22 + cnt * n) : 0,
        ...(await series('t', (reps) => [S.set, pkHex, adrsWord, '0x' + hex(v), reps], REPS.T, () => refWide(seed, n, ac, v), n)),
      };
    }
    primitiveRows.push(row);
    log('primitives', S.name, 'F', row.F.gas, 'H', row.H.gas, 'T_k', row.Tk.gas, 'T_len', row.Tlen.gas);
  }

  // ---------------------------------------------------------------- records
  const evmDir = roots.evm;
  const netFacts = {};
  for (const [net, name] of [['capped', 'edr'], ['uncapped', 'edrUncapped'], ['unlimited', 'edrUnlimitedCode']]) {
    const cfg = hardhatConfig.networks[name];
    const block = await worlds[net].rpc('eth_getBlockByNumber', ['latest', false]);
    if (Number(block.gasLimit) !== cfg.blockGasLimit) throw new Error(`${name}: block gas limit ${Number(block.gasLimit)}, configured ${cfg.blockGasLimit}`);
    netFacts[net] = { network: name, client: worlds[net].clientVersion, chainId: worlds[net].chainId, chainType: cfg.chainType, hardfork: cfg.hardfork, blockGasLimit: Number(block.gasLimit), baseFee: Number(block.baseFeePerGas ?? 0), contractSizeLimits: !cfg.allowUnlimitedContractSize };
  }
  const probeSources = Object.fromEntries([...new Set(HBF_PROBES.map((p) => p.unit))].sort().map((u) => [u, sha512Hex(readFileSync(join(evmDir, u)))]));
  writeRecord(join(A.out, 'environment.json'), {
    schema: SCHEMA + 'environment.v1',
    node: process.version,
    platform: `${process.platform}-${process.arch}`,
    packages: Object.fromEntries(['hardhat', '@nomicfoundation/edr', 'ethers'].map((p) => [p, JSON.parse(readFileSync(join(evmDir, 'node_modules', p, 'package.json'), 'utf8')).version])),
    evm: {
      capped: { ...netFacts.capped, txGasCap: TX_GAS_CAP },
      uncapped: { ...netFacts.uncapped, txGasCap: 'none', gasOffered: UNCAPPED_GAS },
      unlimited: { ...netFacts.unlimited, txGasCap: 'none', gasOffered: UNCAPPED_GAS },
    },
    limits: { eip170RuntimeBytes: MAX_RUNTIME, eip3860InitcodeBytes: MAX_INITCODE, eip7825TxGasCap: TX_GAS_CAP },
    solc: { ...solcRecord, builds: solcRecord.builds.filter((b) => b.version === SLH_VENDOR_COMPILER) },
    profiles: PROFILES,
    upstream: {
      verifier: { repository: SLH_UPSTREAM.verifier.repository, license: SLH_UPSTREAM.verifier.license, commit: SLH_UPSTREAM.verifier.commit, files: Object.keys(pinned).length, pinLockSha512: sha512Hex(readFileSync(A.pins)) },
      sha512: Object.fromEntries(Object.entries(SHA512_UPSTREAM).map(([key, u]) => [key, { repository: u.repository, license: u.license, commit: u.commit, measured: u.measured, files: u.files }])),
      sha512Files: Object.keys(pinned512).length,
      sha512PinLockSha512: sha512Hex(readFileSync(A.sha512Pins)),
    },
    probes: probeSources,
    inputs: { messages: 'byte i of a message is (7 * i + 3) mod 256', label: LABEL, address: hex(ADRS) },
  });
  writeRecord(join(A.out, 'deployments.json'), { schema: SCHEMA + 'deployments.v1', rows: deployments });
  writeRecord(join(A.out, 'digests.json'), { schema: SCHEMA + 'digests.v1', note: 'gas is the gasleft() delta around the library call inside the probe; a reading carries gas only with a correct digest', rows: digestRows });
  writeRecord(join(A.out, 'primitives.json'), { schema: SCHEMA + 'primitives.v1', note: 'gas per call is the library function plus the probe loop step; every output was compared with the reference', reps: REPS, rows: primitiveRows });
  log('RESULT_HBF=OK');
}

const isMain = process.argv[1] && process.argv[1].replace(/\\/g, '/').endsWith('/src/hbf.mjs');
if (isMain && process.argv[2] === 'pins') {
  const [mode, ext, lockPath] = process.argv.slice(3);
  const roots = { sha512: ext };
  if (mode === 'write') {
    const lock = { upstream: SHA512_UPSTREAM, files: hbfPinnedFiles(roots) };
    writeFileSync(lockPath, JSON.stringify(lock, null, 1) + '\n');
    console.log(`wrote ${lockPath}: ${Object.keys(lock.files).length} files`);
  } else if (mode === 'check') {
    console.log(`pins OK: ${Object.keys(hbfCheckPins(roots, JSON.parse(readFileSync(lockPath, 'utf8')))).length} files`);
  } else {
    console.error('usage: hbf.mjs pins write|check SHA512_EXT_DIR LOCK');
    process.exit(2);
  }
} else if (isMain) {
  const arg = (name) => {
    const i = process.argv.indexOf(name);
    if (i < 0 || !process.argv[i + 1]) throw new Error(`missing ${name}`);
    return process.argv[i + 1];
  };
  const A = { verifier: arg('--verifier'), interface: arg('--interface'), sha512Ext: arg('--sha512-ext'), solcDir: arg('--solc-dir'), pins: arg('--pins'), sha512Pins: arg('--sha512-pins'), out: arg('--out') };
  main(A).then(
    () => process.exit(0),
    (e) => {
      console.error(e?.stack ?? e);
      process.exit(1);
    },
  );
}
