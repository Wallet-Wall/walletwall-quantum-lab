// EVM ML-DSA conformance 01 (one run): the standard known answers of the lab's pinned batteries through two published
// on-chain ML-DSA verifiers, and the key data each verifier reads. Local simulated EVM only; public vectors and
// synthetic keys only. Nothing upstream is modified.
//
// Usage (from evm/, after npm ci):
//   node src/emc.mjs --zknox DIR --skale DIR --oz DIR --pqvi DIR --solc-zknox DIR --solc-skale DIR
//                    --zknox-pins upstream.lock.json --pins emc-upstream.lock.json --cases CASES.json --out DIR --blobs DIR
//   node src/emc.mjs --write-pins --skale DIR --oz DIR --pqvi DIR --pins emc-upstream.lock.json
// Writes number-free JSON records into OUT, and every key blob read from a verifier into BLOBS (scratch, for the
// independent comparison; their SHA-512 digests are in OUT).
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { join, posix } from 'node:path';
import { ethers } from 'ethers';
import { ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { shake256 } from '@noble/hashes/sha3.js';
import { IMPLS, UPSTREAM, VENDOR_COMPILER, VENDOR_SETTINGS, worktreeOf } from './impls.mjs';
import { compileSources, importClosure } from './compile.mjs';
import { checkPins } from './pins.mjs';
import { createWorld } from './world.mjs';
import { nobleVerdict, vendorExpand } from './inputs.mjs';
import { MAX_RUNTIME, ascii, byteLength, hex, keccakHex, sha512Hex, unhex, with0x, writeRecord } from './lib.mjs';
import { A_PARTS, EMC_REMAPPINGS, EMC_UPSTREAM, EMC_VENDOR_COMPILER, EMC_VENDOR_SETTINGS, ENTRIES, PARAM_SET } from './emc_upstream.mjs';

const has = (name) => process.argv.includes(name);
const arg = (name) => {
  const i = process.argv.indexOf(name);
  if (i < 0 || !process.argv[i + 1]) throw new Error(`missing ${name}`);
  return process.argv[i + 1];
};
const EVM_DIR = new URL('..', import.meta.url).pathname.replace(/\/$/, '');
const abi = ethers.AbiCoder.defaultAbiCoder();
const log = (...a) => console.log(new Date().toISOString(), ...a);
const NOBLE = { 'ML-DSA-65': ml_dsa65, 'ML-DSA-87': ml_dsa87 };
const Q = 8380417;
/** The gas every eth_call carries: the EIP-7825 cap, so nothing measured here needs more than one transaction may. */
const CALL_GAS = 16_777_216;
/** A forwarded call that fails with no return data after using all but this much of the 63/64 it was given
 *  (EIP-150) ran out of gas. The STATICCALL itself and the copy of nothing back cost far less than this margin. */
const OUT_OF_GAS_MARGIN = 20_000;
/** The gas of the uncapped re-run of a library call that had no verdict under the cap (prague, no per-tx cap). */
const UNCAPPED_GAS = 100_000_000;

// ------------------------------------------------------------------------------------------------ SKALE sources and pins

const IMPORT_RE = /^\s*import\s+(?:\{[\s\S]*?\}\s*from\s*|\*\s+as\s+\w+\s+from\s*|\w+\s+from\s*)?["']([^"']+)["']\s*;/gm;
const stripComments = (src) => src.replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/[^\n]*/g, '');

function skaleRoots() {
  return { verifier: arg('--skale'), openzeppelin: arg('--oz'), interface: arg('--pqvi'), evm: EVM_DIR };
}

function unitPath(roots, unit) {
  for (const key of ['openzeppelin', 'interface', 'verifier']) {
    const u = EMC_UPSTREAM[key];
    if (unit.startsWith(u.unitPrefix)) return posix.join(roots[key], u.sourceDir, unit.slice(u.unitPrefix.length));
  }
  if (unit.startsWith('probe/')) return posix.join(roots.evm, unit);
  throw new Error(`unit ${unit} belongs to no known root`);
}

function resolve(fromUnit, spec) {
  if (spec.startsWith('./') || spec.startsWith('../')) return posix.normalize(posix.join(posix.dirname(fromUnit), spec));
  for (const r of EMC_REMAPPINGS) {
    const [prefix, target] = r.split('=');
    if (spec.startsWith(prefix)) return target + spec.slice(prefix.length);
  }
  return spec;
}

function skaleClosure(roots, entry) {
  const sources = {};
  const queue = [entry];
  while (queue.length) {
    const unit = queue.shift();
    if (unit in sources) continue;
    sources[unit] = readFileSync(unitPath(roots, unit), 'utf8');
    for (const m of stripComments(sources[unit]).matchAll(IMPORT_RE)) queue.push(resolve(unit, m[1]));
  }
  return sources;
}

const SKALE_ENTRIES = ['src/MLDSAVerifier.sol', 'src/MLDSAKeyFactory.sol'];

function skalePinnedFiles(roots) {
  const out = {};
  for (const key of ['verifier', 'openzeppelin', 'interface']) {
    const head = execFileSync('git', ['-C', roots[key], 'rev-parse', 'HEAD']).toString().trim();
    if (head !== EMC_UPSTREAM[key].commit) throw new Error(`${roots[key]} is at ${head}, not ${EMC_UPSTREAM[key].commit}`);
  }
  const units = new Set();
  for (const e of SKALE_ENTRIES) for (const u of Object.keys(skaleClosure(roots, e))) units.add(u);
  for (const u of units) {
    const key = ['openzeppelin', 'interface', 'verifier'].find((k) => u.startsWith(EMC_UPSTREAM[k].unitPrefix));
    const rel = posix.join(EMC_UPSTREAM[key].sourceDir, u.slice(EMC_UPSTREAM[key].unitPrefix.length));
    out[`${EMC_UPSTREAM[key].commit}/${rel}`] = sha512Hex(readFileSync(unitPath(roots, u)));
  }
  for (const key of ['verifier', 'openzeppelin', 'interface']) {
    for (const rel of EMC_UPSTREAM[key].records) out[`${EMC_UPSTREAM[key].commit}/${rel}`] = sha512Hex(readFileSync(posix.join(roots[key], rel)));
  }
  return Object.fromEntries(Object.keys(out).sort().map((k) => [k, out[k]]));
}

function checkSkalePins(roots, lockPath) {
  const lock = JSON.parse(readFileSync(lockPath, 'utf8'));
  const now = skalePinnedFiles(roots);
  const diffs = [...new Set([...Object.keys(lock.files), ...Object.keys(now)])].filter((k) => lock.files[k] !== now[k]);
  if (diffs.length) throw new Error(`SKALE upstream files differ from the pin lock: ${diffs.join(', ')}`);
  return lock;
}

// ------------------------------------------------------------------------------------------------ compilers

function solcPathIn(dir, version) {
  const rec = JSON.parse(readFileSync(join(dir, 'solc-record.json'), 'utf8'));
  const b = rec.builds.find((x) => x.version === version);
  if (!b) throw new Error(`no verified solc ${version} in ${dir}`);
  return { path: join(dir, b.path), record: b };
}

// ------------------------------------------------------------------------------------------------ outcomes

const boolOutcome = (I, fnName) => ([success, ret, gas, available]) => {
  // a call that ends with no return data after consuming all the gas it was given ran out of gas: no verdict
  if (!success && ret === '0x' && Number(gas) + OUT_OF_GAS_MARGIN >= Math.floor((Number(available) * 63) / 64)) {
    return { outcome: 'NO_VERDICT', detail: 'out of gas in the forwarded call', gas: Number(gas) };
  }
  if (!success) {
    let detail = ret.slice(0, 10);
    try {
      detail = I.parseError(ret)?.name ?? detail;
    } catch {
      /* keep the selector */
    }
    return { outcome: 'REVERT', detail, gas: Number(gas) };
  }
  if (byteLength(ret) !== 32) return { outcome: 'UNEXPECTED', detail: ret.slice(0, 10), gas: Number(gas) };
  const word = BigInt(ret);
  if (word > 1n) return { outcome: 'UNEXPECTED', detail: `${fnName}: ${ret.slice(0, 18)}`, gas: Number(gas) };
  return { outcome: word === 1n ? 'ACCEPT' : 'REJECT', detail: word === 1n ? 'true' : 'false', gas: Number(gas) };
};

// ------------------------------------------------------------------------------------------------ derived inputs

const SEED_LABEL = 'walletwall.quantum-lab/evm-mldsa-conformance-01/synthetic-key/';
const MSG_LABEL = 'walletwall.quantum-lab/evm-mldsa-conformance-01/message';
const CTX = ascii('walletwall.quantum-lab/evm-mldsa-conformance-01');
const seed32 = (label) => shake256(ascii(label), { dkLen: 32 });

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
/** SKALE blob: tr (64) then 768-byte polynomials of 3-byte coefficients; `order` is 'be' or 'le' (found by the analysis). */
function skaleCoeff(blob, f, c, order) {
  const off = 64 + f * 768 + 3 * c;
  const b = blob.slice(off, off + 3);
  return { off, value: order === 'be' ? (b[0] << 16) | (b[1] << 8) | b[2] : b[0] | (b[1] << 8) | (b[2] << 16) };
}
function skaleWithCoeff(blob, f, c, v, order) {
  const out = Uint8Array.from(blob);
  const { off } = skaleCoeff(blob, f, c, order);
  const bytes = order === 'be' ? [(v >> 16) & 255, (v >> 8) & 255, v & 255] : [v & 255, (v >> 8) & 255, (v >> 16) & 255];
  out.set(bytes, off);
  return out;
}

/** The byte order of SKALE's 3-byte coefficients, read off one blob: every coefficient must lie below q. */
function skaleOrder(blob) {
  const n = (blob.length - 64) / 3;
  const fits = (order) => {
    for (let i = 0; i < n; i++) if (skaleCoeff(blob, Math.floor(i / 256), i % 256, order).value >= Q) return false;
    return true;
  };
  const be = fits('be');
  const le = fits('le');
  if (be === le) throw new Error(`cannot tell the SKALE coefficient byte order (be ${be}, le ${le})`);
  return be ? 'be' : 'le';
}

// ------------------------------------------------------------------------------------------------ the run

async function writePins() {
  const roots = skaleRoots();
  const lock = { upstream: EMC_UPSTREAM, files: skalePinnedFiles(roots) };
  writeFileSync(arg('--pins'), JSON.stringify(lock, null, 1) + '\n');
  log('wrote', arg('--pins'), Object.keys(lock.files).length, 'files');
}

async function main() {
  const A = {
    zknox: arg('--zknox'),
    solcZknox: arg('--solc-zknox'),
    solcSkale: arg('--solc-skale'),
    zknoxPins: arg('--zknox-pins'),
    pins: arg('--pins'),
    cases: arg('--cases'),
    out: arg('--out'),
    blobs: arg('--blobs'),
  };
  mkdirSync(A.out, { recursive: true });
  mkdirSync(A.blobs, { recursive: true });
  const roots = skaleRoots();
  const zLock = checkPins(A.zknox, A.zknoxPins);
  const sLock = checkSkalePins(roots, A.pins);
  log('pins OK', Object.keys(zLock.files).length, '+', Object.keys(sLock.files).length);
  const caseText = readFileSync(A.cases);
  const doc = JSON.parse(caseText.toString('utf8'));
  const cases = doc.cases;
  log('cases', cases.length);

  const world = await createWorld('edr');
  const big = await createWorld('edrUnlimitedCode');
  const call = async (w, to, I, fn, args) => I.decodeFunctionResult(fn, await w.call(to, I.encodeFunctionData(fn, args), CALL_GAS));
  const send = async (w, to, I, fn, args) => {
    const r = await w.sendTx({ to, data: I.encodeFunctionData(fn, args) });
    return { status: r.status, gasUsed: r.gasUsed };
  };

  // ---- ZKNOX: helper, three builds (the vendor's compiler and profile)
  const zSolc = solcPathIn(A.solcZknox, VENDOR_COMPILER);
  const helperHex = readFileSync(join(worktreeOf(A.zknox, IMPLS[0]), UPSTREAM.helperHex), 'utf8').trim();
  const helper = await world.deploy(world.rawInitcode(helperHex));
  const deployments = [];
  const zk = {};
  for (const impl of IMPLS) {
    const sources = importClosure(worktreeOf(A.zknox, impl), impl.entry, UPSTREAM.remappings);
    const c = compileSources({ solc: zSolc.path, sources, unit: impl.entry, contract: impl.contract, settings: VENDOR_SETTINGS, remappings: UPSTREAM.remappings });
    const dep = await world.deploy(c.bytecode + abi.encode(['address'], [helper.address]).slice(2));
    zk[impl.id] = { impl, I: new ethers.Interface(c.abi), address: dep.address };
    deployments.push({ id: impl.id, vendor: 'ZKNOX', commit: impl.commit, compiler: c.compilerVersion, runtimeBytes: dep.runtimeBytes, deployGas: dep.gasUsed, runtimeSha512: sha512Hex(unhex(dep.code)), sourceSha512: c.sourceSha512, network: 'edr' });
    log('deployed', impl.id, dep.runtimeBytes);
  }

  // ---- SKALE: factory, a verifier with it and one without, the library probe; plus the forwarding probe
  const sSolc = solcPathIn(A.solcSkale, EMC_VENDOR_COMPILER);
  const compileSkale = (unit, contract) => compileSources({ solc: sSolc.path, sources: skaleClosure(roots, unit), unit, contract, settings: EMC_VENDOR_SETTINGS, remappings: EMC_REMAPPINGS });
  const factoryC = compileSkale('src/MLDSAKeyFactory.sol', 'MLDSAKeyFactory');
  const verifierC = compileSkale('src/MLDSAVerifier.sol', 'MLDSAVerifier');
  const libC = compileSkale('probe/EmcSkaleLib.sol', 'EmcSkaleLib');
  const fwdC = compileSkale('probe/EmcForward.sol', 'EmcForward');
  const F = new ethers.Interface(factoryC.abi);
  const SV = new ethers.Interface(verifierC.abi);
  const L = new ethers.Interface(libC.abi);
  const P = new ethers.Interface(fwdC.abi);
  const factory = await world.deploy(factoryC.bytecode);
  const vFull = await world.deploy(verifierC.bytecode + abi.encode(['address'], [ethers.ZeroAddress]).slice(2));
  const vReg = await world.deploy(verifierC.bytecode + abi.encode(['address'], [factory.address]).slice(2));
  const fwd = await world.deploy(fwdC.bytecode);
  const libRuntime = byteLength(libC.deployedBytecode);
  const libWorld = libRuntime <= MAX_RUNTIME ? world : big;
  const lib = await libWorld.deploy(libC.bytecode);
  const libBig = await big.deploy(libC.bytecode);
  for (const [id, c, d, net] of [['skale-factory', factoryC, factory, 'edr'], ['skale-verifier-full', verifierC, vFull, 'edr'], ['skale-verifier-registered', verifierC, vReg, 'edr'], ['harness-skale-library', libC, lib, libWorld === world ? 'edr' : 'edrUnlimitedCode'], ['harness-forward', fwdC, fwd, 'edr']]) {
    deployments.push({ id, vendor: id.startsWith('harness') ? 'harness' : 'SKALE', commit: id.startsWith('harness') ? '' : EMC_UPSTREAM.verifier.commit, compiler: c.compilerVersion, runtimeBytes: d.runtimeBytes, deployGas: d.gasUsed, runtimeSha512: sha512Hex(unhex(d.code)), sourceSha512: c.sourceSha512, network: net });
  }
  log('SKALE deployed; library probe runtime', libRuntime, 'on', libWorld === world ? 'edr' : 'edrUnlimitedCode');
  const fwdCall = async (to, data) => call(world, fwd.address, P, 'fwd', [to, data]);
  // A forwarded call that ran out of gas is asked again as a direct call carrying the whole cap, as a transaction to
  // the verifier would; if that too runs out of gas, its answer is learned on the uncapped network (deployments
  // mirrored there), and eth_estimateGas there gives what the call would need as a transaction.
  // (only the factory-less verifier is mirrored: the others hold per-key state that the mirror would not have)
  const bigByAddress = {
    [vFull.address]: (await big.deploy(verifierC.bytecode + abi.encode(['address'], [ethers.ZeroAddress]).slice(2))).address,
  };
  const decodeBool = (ret) => (BigInt(ret) === 1n ? 'ACCEPT' : 'REJECT');
  const settle = async (to, data, r) => {
    if (r.outcome !== 'NO_VERDICT') return r;
    try {
      const ret = await world.call(to, data, CALL_GAS);
      const est = await world.estimate(to, data);
      return { outcome: decodeBool(ret), detail: 'answered as a direct call with the whole cap; the forwarded call ran out of gas', gas: r.gas, forwardedNoVerdict: true, txGasEstimate: est.ok ? est.gas : null };
    } catch (e) {
      if (!/out of gas/i.test(String(e.message ?? e))) throw e;
    }
    const bigTo = bigByAddress[to];
    if (!bigTo) return { ...r, detail: 'out of gas under the EIP-7825 cap, also as a direct call' };
    const ret = await big.call(bigTo, data, UNCAPPED_GAS);
    const est = await big.estimate(bigTo, data);
    return { outcome: 'NO_VERDICT', detail: 'out of gas under the EIP-7825 cap, also as a direct call', gas: r.gas,
      uncapped: { outcome: decodeBool(ret), txGasEstimate: est.ok ? est.gas : null, network: 'edrUnlimitedCode (prague, no per-transaction cap)' } };
  };

  // ---- keys: one preparation per (parameter set, public key)
  const keyId = (ps, pkHex) => `${ps}:${sha512Hex(unhex(pkHex)).slice(0, 32)}`;
  const keys = new Map();
  for (const c of cases) if (!keys.has(keyId(c.parameterSet, c.pk))) keys.set(keyId(c.parameterSet, c.pk), { ps: c.parameterSet, pkHex: c.pk });
  const keyRecords = [];
  let skaleByteOrder = null;
  for (const [id, k] of keys) {
    const pk = unhex(k.pkHex);
    const rec = { key: id, parameterSet: k.ps, pkBytes: pk.length, pkSha512: sha512Hex(pk), pkKeccak: keccakHex(pk).slice(2), zknox: {}, skale: {} };
    // ZKNOX: the vendor's own expansion (off chain), then setKey for the code build
    for (const impl of IMPLS.filter((i) => i.parameterSet === k.ps)) {
      const z = zk[impl.id];
      try {
        const blob = await vendorExpand(worktreeOf(A.zknox, impl), impl, pk);
        const r = { prepared: true, blobBytes: blob.length, blobSha512: sha512Hex(blob) };
        if (impl.keyPlacement === 'code') {
          const data = z.I.encodeFunctionData('setKey', [blob]);
          const handle = z.I.decodeFunctionResult('setKey', await world.call(z.address, data))[0];
          const t = await world.sendTx({ to: z.address, data });
          if (t.status !== '0x1') throw new Error(`${impl.id} setKey failed for ${id}`);
          r.setKeyGas = t.gasUsed;
          z[id] = handle;
        } else {
          z[id] = with0x(hex(blob));
          writeFileSync(join(A.blobs, `zknox-${impl.id}-${rec.pkSha512.slice(0, 32)}.bin`), blob);
        }
        rec.zknox[impl.id] = r;
      } catch (e) {
        rec.zknox[impl.id] = { prepared: false, refusal: String(e.message ?? e).split('\n')[0].slice(0, 160) };
      }
    }
    // SKALE: register the precomputation with the factory (A in parts, then T), read it back, compare with the library
    const set = PARAM_SET[k.ps];
    const regs = [];
    for (let part = 0; part < A_PARTS[k.ps]; part++) regs.push({ step: `registerAPart(${part})`, ...(await send(world, factory.address, F, 'registerAPart', [set, pk, part])) });
    regs.push({ step: 'registerT', ...(await send(world, factory.address, F, 'registerT', [set, pk])) });
    rec.skale.registration = regs;
    rec.skale.registered = (await call(world, factory.address, F, 'isRegistered', [set, keccakHex(pk)]))[0];
    if (rec.skale.registered) {
      const blob = unhex((await call(world, factory.address, F, 'load', [set, keccakHex(pk)]))[0]);
      const libBlob = unhex((await call(libWorld, lib.address, L, 'precompute', [set, pk]))[0]);
      skaleByteOrder ??= skaleOrder(blob);
      rec.skale.blobBytes = blob.length;
      rec.skale.blobSha512 = sha512Hex(blob);
      rec.skale.libraryPrecomputeEqual = sha512Hex(libBlob) === rec.skale.blobSha512;
      writeFileSync(join(A.blobs, `skale-${rec.pkSha512.slice(0, 32)}.bin`), blob);
    }
    keyRecords.push(rec);
  }
  log('keys prepared', keyRecords.length, 'SKALE byte order', skaleByteOrder);

  // ---- every case through every entry that serves its parameter set
  const zOut = Object.fromEntries(IMPLS.map((i) => [i.id, boolOutcome(zk[i.id].I, 'verify')]));
  const sOut = boolOutcome(SV, 'verify');
  const fOut = boolOutcome(F, 'verifyWithContext');
  const verdicts = [];
  for (const c of cases) {
    const id = keyId(c.parameterSet, c.pk);
    const [pk, msg, sig, ctx] = [c.pk, c.msg, c.sig, c.ctx].map(unhex);
    const set = PARAM_SET[c.parameterSet];
    const row = { id: c.id, parameterSet: c.parameterSet, noble: nobleVerdict(c.parameterSet, sig, msg, pk, ctx), entries: {} };
    for (const impl of IMPLS.filter((i) => i.parameterSet === c.parameterSet)) {
      const z = zk[impl.id];
      if (!z[id]) {
        row.entries[impl.id] = { outcome: 'KEY_REFUSED', detail: 'the vendor key preparation refused this key', gas: 0 };
        continue;
      }
      const data = z.I.encodeFunctionData('verify(bytes,bytes,bytes,bytes)', [z[id], msg, sig, ctx]);
      row.entries[impl.id] = await settle(z.address, data, zOut[impl.id](await fwdCall(z.address, data)));
    }
    for (const [eid, dep] of [['skale-verifier-full', vFull], ['skale-verifier-registered', vReg]]) {
      if (ctx.length !== 0) {
        row.entries[eid] = { outcome: 'NOT_EXPRESSIBLE', detail: 'this entry takes the empty context only', gas: 0 };
        continue;
      }
      const data = SV.encodeFunctionData('verify(uint8,bytes,bytes,bytes)', [set, pk, msg, sig]);
      row.entries[eid] = await settle(dep.address, data, sOut(await fwdCall(dep.address, data)));
    }
    {
      const data = F.encodeFunctionData('verifyWithContext', [set, keccakHex(pk), ctx, msg, sig]);
      row.entries['skale-factory-ctx'] = await settle(factory.address, data, fOut(await fwdCall(factory.address, data)));
    }
    {
      const args = [set, pk, ctx, msg, sig];
      try {
        const [ok, gas] = await call(libWorld, lib.address, L, 'full', args);
        row.entries['skale-library-full'] = { outcome: ok ? 'ACCEPT' : 'REJECT', detail: ok ? 'true' : 'false', gas: Number(gas) };
      } catch (e) {
        if (!/out of gas/i.test(String(e.message ?? e))) throw e;
        const data = L.encodeFunctionData('full', args);
        const [ok, gas] = L.decodeFunctionResult('full', await big.call(libBig.address, data, UNCAPPED_GAS));
        const est = await big.estimate(libBig.address, data);
        row.entries['skale-library-full'] = { outcome: 'NO_VERDICT', detail: 'out of gas under the EIP-7825 cap', gas: CALL_GAS,
          uncapped: { outcome: ok ? 'ACCEPT' : 'REJECT', gas: Number(gas), txGasEstimate: est.ok ? est.gas : null, network: 'edrUnlimitedCode (prague, no per-transaction cap)' } };
      }
    }
    verdicts.push(row);
  }
  log('verdicts', verdicts.length);

  // ---- derived: what binds the key data each verifier reads to the public key it stands for (synthetic keys only)
  const derived = [];
  const message = shake256(ascii(MSG_LABEL), { dkLen: 371 });
  for (const ps of ['ML-DSA-65', 'ML-DSA-87']) {
    const N = NOBLE[ps];
    const set = PARAM_SET[ps];
    const kA = N.keygen(seed32(`${SEED_LABEL}${ps}/A`));
    const kB = N.keygen(seed32(`${SEED_LABEL}${ps}/B`));
    const sigA = N.sign(message, kA.secretKey, { context: CTX, extraEntropy: false });
    const trA = shake256(kA.publicKey, { dkLen: 64 });
    const trB = shake256(kB.publicKey, { dkLen: 64 });
    // B's secret key with its tr field (bytes 64..128 of skEncode) replaced by A's: signing then computes mu over A's tr
    const skBx = Uint8Array.from(kB.secretKey);
    if (hex(skBx.slice(64, 128)) !== hex(trB)) throw new Error('unexpected secret-key layout');
    skBx.set(trA, 64);
    const sigBx = N.sign(message, skBx, { context: CTX, extraEntropy: false });
    const noble = {
      sigA_underA: nobleVerdict(ps, sigA, message, kA.publicKey, CTX),
      sigBx_underA: nobleVerdict(ps, sigBx, message, kA.publicKey, CTX),
      sigBx_underB: nobleVerdict(ps, sigBx, message, kB.publicKey, CTX),
    };
    // ZKNOX (calldata build of this set): the vendor expansion of A and of B, edited
    const impl = IMPLS.find((i) => i.parameterSet === ps && i.keyPlacement === 'calldata');
    const z = zk[impl.id];
    const zA = await vendorExpand(worktreeOf(A.zknox, impl), impl, kA.publicKey);
    const zB = await vendorExpand(worktreeOf(A.zknox, impl), impl, kB.publicKey);
    const zTr = (blob, tr) => {
      const out = Uint8Array.from(blob);
      out.set(tr, out.length - 64);
      return out;
    };
    const nA = ps === 'ML-DSA-65' ? 30 : 56; // the first t1_hat polynomial: k * l
    const zVals = { a: zknoxCoeff(zA, 0, 0).value, t: zknoxCoeff(zA, nA, 0).value };
    const zCases = [
      ['BX-VALID', 'the vendor expansion of A, A\'s signature', zA, sigA],
      ['BX-A-PLUS-1', 'A_hat[0][0] coefficient 0 increased by 1 mod q', zknoxWithCoeff(zA, 0, 0, (zVals.a + 1) % Q), sigA],
      ['BX-T1-PLUS-1', 't1_hat[0] coefficient 0 increased by 1 mod q', zknoxWithCoeff(zA, nA, 0, (zVals.t + 1) % Q), sigA],
      ['BX-TR-BIT', 'one bit of tr flipped', (() => { const o = Uint8Array.from(zA); o[o.length - 1] ^= 1; return o; })(), sigA],
      ['BX-A-PLUS-Q', 'A_hat[0][0] coefficient 0 written as c + q (same residue, outside [0, q))', zknoxWithCoeff(zA, 0, 0, zVals.a + Q), sigA],
      ['BX-T1-PLUS-Q', 't1_hat[0] coefficient 0 written as c + q (same residue, outside [0, q))', zknoxWithCoeff(zA, nA, 0, zVals.t + Q), sigA],
      ['BX-TR-SUBST', 'B\'s A_hat and t1_hat with A\'s tr; a signature by B\'s key computed over A\'s tr', zTr(zB, trA), sigBx],
      ['BX-TR-SUBST-B', 'the vendor expansion of B (unedited); the same signature', zB, sigBx],
    ];
    for (const [cid, what, blob, sig] of zCases) {
      const data = z.I.encodeFunctionData('verify(bytes,bytes,bytes,bytes)', [with0x(hex(blob)), message, sig, CTX]);
      derived.push({ id: cid, parameterSet: ps, entry: impl.id, what, keySha512: sha512Hex(blob), signatureSha512: sha512Hex(sig), ...zOut[impl.id](await fwdCall(z.address, data)) });
    }
    // SKALE library against caller-supplied key data (precompute of A and B, edited), and the published path
    const sA = unhex((await call(libWorld, lib.address, L, 'precompute', [set, kA.publicKey]))[0]);
    const sB = unhex((await call(libWorld, lib.address, L, 'precompute', [set, kB.publicKey]))[0]);
    const order = skaleByteOrder ?? skaleOrder(sA);
    const sVals = { a: skaleCoeff(sA, 0, 0, order).value, t: skaleCoeff(sA, nA, 0, order).value };
    const sTr = (blob, tr) => {
      const out = Uint8Array.from(blob);
      out.set(tr, 0);
      return out;
    };
    const sCases = [
      ['BX-VALID', 'the library precomputation of A, A\'s signature', sA, sigA],
      ['BX-A-PLUS-1', 'A_hat[0][0] coefficient 0 increased by 1 mod q', skaleWithCoeff(sA, 0, 0, (sVals.a + 1) % Q, order), sigA],
      ['BX-T1-PLUS-1', 't1_hat[0] coefficient 0 increased by 1 mod q', skaleWithCoeff(sA, nA, 0, (sVals.t + 1) % Q, order), sigA],
      ['BX-TR-BIT', 'one bit of tr flipped', (() => { const o = Uint8Array.from(sA); o[63] ^= 1; return o; })(), sigA],
      ['BX-A-PLUS-Q', 'A_hat[0][0] coefficient 0 written as c + q (same residue, outside [0, q))', skaleWithCoeff(sA, 0, 0, sVals.a + Q, order), sigA],
      ['BX-T1-PLUS-Q', 't1_hat[0] coefficient 0 written as c + q (same residue, outside [0, q))', skaleWithCoeff(sA, nA, 0, sVals.t + Q, order), sigA],
      ['BX-TR-SUBST', 'B\'s A_hat and t1_hat with A\'s tr; a signature by B\'s key computed over A\'s tr', sTr(sB, trA), sigBx],
      ['BX-TR-SUBST-B', 'the library precomputation of B (unedited); the same signature', sB, sigBx],
    ];
    for (const [cid, what, blob, sig] of sCases) {
      const [ok, gas] = await call(libWorld, lib.address, L, 'pre', [set, blob, CTX, message, sig]);
      derived.push({ id: cid, parameterSet: ps, entry: 'skale-library-precomputed', what, keySha512: sha512Hex(blob), signatureSha512: sha512Hex(sig), outcome: ok ? 'ACCEPT' : 'REJECT', detail: ok ? 'true' : 'false', gas: Number(gas) });
    }
    // the published path: the factory serves only what it computed from a key with this keccak256
    for (const [cid, what, pkUsed] of [['BX-PUBLISHED-A-UNREGISTERED', 'factory, key A not registered; the substituted signature', kA.publicKey]]) {
      const data = F.encodeFunctionData('verifyWithContext', [set, keccakHex(pkUsed), CTX, message, sigBx]);
      derived.push({ id: cid, parameterSet: ps, entry: 'skale-factory-ctx', what, keySha512: sha512Hex(pkUsed), signatureSha512: sha512Hex(sigBx), ...fOut(await fwdCall(factory.address, data)) });
    }
    for (const part of [...Array(A_PARTS[ps]).keys()]) await send(world, factory.address, F, 'registerAPart', [set, kA.publicKey, part]);
    await send(world, factory.address, F, 'registerT', [set, kA.publicKey]);
    for (const [cid, what, sig] of [['BX-PUBLISHED-A-SUBST', 'factory, key A registered; the substituted signature', sigBx], ['BX-PUBLISHED-A-VALID', 'factory, key A registered; A\'s signature', sigA]]) {
      const data = F.encodeFunctionData('verifyWithContext', [set, keccakHex(kA.publicKey), CTX, message, sig]);
      derived.push({ id: cid, parameterSet: ps, entry: 'skale-factory-ctx', what, keySha512: sha512Hex(kA.publicKey), signatureSha512: sha512Hex(sig), ...fOut(await fwdCall(factory.address, data)) });
    }
    derived.push({ id: 'NOBLE', parameterSet: ps, entry: 'noble', what: 'the off-chain verdicts of the two signatures under the true public keys', ...noble, outcome: 'RECORD', detail: '', gas: 0 });
  }
  log('derived', derived.length);

  // ---- records
  const pkg = (p) => JSON.parse(readFileSync(join(EVM_DIR, 'node_modules', p, 'package.json'), 'utf8')).version;
  writeRecord(join(A.out, 'environment.json'), {
    schema: 'walletwall.quantum-lab/evm-mldsa-conformance-01/environment.v1',
    node: process.version,
    platform: `${process.platform}-${process.arch}`,
    packages: Object.fromEntries(['hardhat', '@nomicfoundation/edr', 'ethers', '@noble/post-quantum', '@noble/hashes'].map((p) => [p, pkg(p)])),
    evm: { client: world.clientVersion, chainId: world.chainId, networks: { edr: 'osaka, EIP-7825 cap, EIP-170 and EIP-3860 limits', edrUnlimitedCode: 'prague, no per-transaction cap and no contract size limits: only to learn the answer of a call that had none under the cap, and for the library probe if it does not fit' } },
    solc: { zknox: zSolc.record, skale: sSolc.record },
    zknoxPins: { lockSha512: sha512Hex(readFileSync(A.zknoxPins)), files: Object.keys(zLock.files).length },
    skalePins: { lockSha512: sha512Hex(readFileSync(A.pins)), files: Object.keys(sLock.files).length, upstream: EMC_UPSTREAM },
    casesSha512: sha512Hex(caseText),
    entries: ENTRIES,
    skaleCoefficientByteOrder: skaleByteOrder,
    deployments,
  });
  writeRecord(join(A.out, 'keys.json'), { schema: 'walletwall.quantum-lab/evm-mldsa-conformance-01/keys.v1', keys: keyRecords });
  writeRecord(join(A.out, 'verdicts.json'), { schema: 'walletwall.quantum-lab/evm-mldsa-conformance-01/verdicts.v1', verdicts });
  writeRecord(join(A.out, 'derived.json'), { schema: 'walletwall.quantum-lab/evm-mldsa-conformance-01/derived.v1', seedLabel: SEED_LABEL, messageLabel: MSG_LABEL, messageBytes: message.length, context: hex(CTX), derived });
  log('done');
}

(has('--write-pins') ? writePins() : main()).catch((e) => {
  console.error(e);
  process.exit(1);
});
