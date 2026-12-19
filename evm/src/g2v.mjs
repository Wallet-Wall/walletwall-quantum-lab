// Gen-2 verifier conformance 01: the ML-DSA-65 verifier that the experimental Generation-2 closures of the public Vault
// repository call, on a local simulated EVM. Two phases:
//   world  build the verifier from the lab's pinned upstream checkout, compare that build with the one the Vault
//          records, deposit three synthetic keys, deploy the two closures as the Vault compiles them and read the
//          authorization messages and contexts they compute. Nothing of a closure is executed except view functions.
//   run    build the same world again (it must come out identical), put every case of the case file to the verifier
//          through the forwarding probe of EVM ML-DSA conformance 01, and replay that study's ML-DSA-65 battery.
// Local simulated EVM only; synthetic keys only; nothing upstream and nothing of the Vault is modified.
//
// Usage (from evm/, after the supported install):
//   node src/g2v.mjs --phase world --plan ../experiments/g2v01/plan.json --zknox DIR --zknox-pins upstream.lock.json
//        --vault-published DIR --vault-unpublished DIR --pins g2v-vault.lock.json
//        --solc-zknox DIR --solc-vault DIR --solc-probe DIR --out DIR
//   node src/g2v.mjs --phase run   (the same arguments) --world WORLD.json --cases CASES.json --battery EMC-CASES.json
//   node src/g2v.mjs --write-pins --plan PLAN --vault-published DIR --vault-unpublished DIR --pins g2v-vault.lock.json
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { join } from 'node:path';
import { ethers } from 'ethers';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { shake256 } from '@noble/hashes/sha3.js';
import { IMPLS, UPSTREAM, VENDOR_COMPILER, VENDOR_SETTINGS, worktreeOf } from './impls.mjs';
import { compileSources, importClosure, splitCbor } from './compile.mjs';
import { checkPins } from './pins.mjs';
import { createWorld } from './world.mjs';
import { nobleVerdict, vendorExpand } from './inputs.mjs';
import { ascii, byteLength, calldataGas, hex, keccakHex, sha256Hex, sha512Hex, unhex, with0x, writeRecord } from './lib.mjs';
import { EMC_REMAPPINGS, EMC_VENDOR_COMPILER, EMC_VENDOR_SETTINGS } from './emc_upstream.mjs';
import {
  CREDENTIAL_RECORDS, CREDENTIAL_UNITS, SPEND_RECORDS, SPEND_UNITS, SPIKE_BUILD_RECORD, SPIKE_SOURCE_PINS, VAULT_FILES,
  SPIKE_FILES, VENDORED_HELPER, VENDORED_JS, VENDORED_UNITS, fieldOffsets, planProblems, readForward,
} from './g2v_rules.mjs';

const has = (name) => process.argv.includes(name);
const arg = (name) => {
  const i = process.argv.indexOf(name);
  if (i < 0 || !process.argv[i + 1]) throw new Error(`missing ${name}`);
  return process.argv[i + 1];
};
const EVM_DIR = new URL('..', import.meta.url).pathname.replace(/\/$/, '');
const abi = ethers.AbiCoder.defaultAbiCoder();
const log = (...a) => console.log(new Date().toISOString(), ...a);
const PS = 'ML-DSA-65';
const IMPL = IMPLS.find((i) => i.id === 'zknox-65-code');
/** The gas every eth_call carries: the EIP-7825 cap. */
const CALL_GAS = 16_777_216;
const plain = (h) => String(h).replace(/^0x/, '');
const keccakPlain = (u8) => plain(keccakHex(u8));

// ------------------------------------------------------------------------------------------------ Vault pins

function vaultRoots() {
  return { published: arg('--vault-published'), unpublished: arg('--vault-unpublished') };
}

function vaultPinnedFiles(plan, roots) {
  const out = {};
  for (const source of ['published', 'unpublished']) {
    const commit = plan.vault[source].commit;
    const head = execFileSync('git', ['-C', roots[source], 'rev-parse', 'HEAD']).toString().trim();
    if (head !== commit) throw new Error(`${roots[source]} is at ${head}, not ${commit}`);
    for (const rel of VAULT_FILES[source]) out[`${commit}/${rel}`] = sha512Hex(readFileSync(join(roots[source], rel)));
  }
  return Object.fromEntries(Object.keys(out).sort().map((k) => [k, out[k]]));
}

function checkVaultPins(plan, roots, lockPath) {
  const lock = JSON.parse(readFileSync(lockPath, 'utf8'));
  const now = vaultPinnedFiles(plan, roots);
  const diffs = [...new Set([...Object.keys(lock.files), ...Object.keys(now)])].filter((k) => lock.files[k] !== now[k]);
  if (diffs.length) throw new Error(`Vault files differ from the pin lock: ${diffs.join(', ')}`);
  return lock;
}

function writePins() {
  const plan = JSON.parse(readFileSync(arg('--plan'), 'utf8'));
  const lock = {
    repository: plan.vault.repository,
    commits: { published: plan.vault.published.commit, unpublished: plan.vault.unpublished.commit },
    note: 'SHA-512 of every Vault file the harness reads. The unpublished commit could not be fetched by a third party when this lock was written.',
    files: vaultPinnedFiles(plan, vaultRoots()),
  };
  writeFileSync(arg('--pins'), JSON.stringify(lock, null, 1) + '\n');
  log('wrote', arg('--pins'), Object.keys(lock.files).length, 'files');
}

// ------------------------------------------------------------------------------------------------ helpers

function solcPathIn(dir, version) {
  const rec = JSON.parse(readFileSync(join(dir, 'solc-record.json'), 'utf8'));
  const b = rec.builds.find((x) => x.version === version);
  if (!b) throw new Error(`no verified solc ${version} in ${dir}`);
  return { path: join(dir, b.path), record: b };
}

/** A plan's settings (decimal and boolean strings) as solc settings. */
function settingsOf(s) {
  return { evmVersion: s.evmVersion, optimizer: { enabled: s.optimizer.enabled === 'true', runs: Number(s.optimizer.runs) } };
}

const word = (v) => ethers.zeroPadValue(ethers.toBeHex(BigInt(v)), 32).slice(2);
const u64 = (v) => ethers.zeroPadValue(ethers.toBeHex(BigInt(v)), 8).slice(2);
const addr = (a) => plain(a).toLowerCase();

const lf = (text) => text.replace(/\r\n/g, '\n');
const crLines = (text) => (text.match(/\r\n/g) ?? []).length;

/** The verifier's sources as the Vault vendors them, under the vendor's source-unit names. */
function vaultSources(vaultRoot) {
  return Object.fromEntries(Object.entries(VENDORED_UNITS).map(([unit, rel]) => [unit, readFileSync(join(vaultRoot, rel), 'utf8')]));
}

/**
 * Which verifier this is. Two builds by the same compiler and settings: one from the sources the Vault vendors (the
 * build under test: it must reproduce the build the Vault records, digest for digest) and one from the lab's pinned
 * upstream checkout (the build EVM ML-DSA conformance 01 ran). What relates them is measured, not assumed: whether
 * the sources are the same bytes, whether they are the same text once line endings are set aside, and whether the
 * two builds are the same code once the compiler's metadata tail is set aside.
 */
function buildIdentity({ zknoxRoot, vaultRoot, upstreamSources, vaultSrc, upstreamBuild, vaultBuild, helperHex }) {
  const record = JSON.parse(readFileSync(join(vaultRoot, SPIKE_BUILD_RECORD), 'utf8')).comparable;
  const pins = JSON.parse(readFileSync(join(vaultRoot, SPIKE_SOURCE_PINS), 'utf8'));
  const pinned = new Set();
  for (const up of Object.values(pins.upstreams)) for (const f of Object.values(up.files)) pinned.add(f.sha256);
  const units = Object.keys(vaultSrc).sort();
  const perUnit = units.map((unit) => {
    const up = upstreamSources[unit] ?? '';
    const v = vaultSrc[unit];
    return {
      unit,
      upstreamSha256: sha256Hex(up),
      vaultVendoredSha256: sha256Hex(v),
      vaultBuildRecordSha256: record.sourceUnits[unit] ?? '',
      vaultSourcePinListed: pinned.has(sha256Hex(v)),
      vaultCrLfLines: crLines(v),
      upstreamCrLfLines: crLines(up),
      byteEqual: up === v,
      equalOnceLineEndingsAreSetAside: lf(up) === lf(v),
    };
  });
  const js = Object.entries(VENDORED_JS).map(([rel, vendored]) => {
    const up = readFileSync(join(zknoxRoot, rel), 'utf8');
    const v = readFileSync(join(vaultRoot, vendored), 'utf8');
    return { file: rel, upstreamSha256: sha256Hex(up), vaultVendoredSha256: sha256Hex(v), vaultCrLfLines: crLines(v), byteEqual: up === v, equalOnceLineEndingsAreSetAside: lf(up) === lf(v) };
  });
  const vaultHelper = readFileSync(join(vaultRoot, VENDORED_HELPER), 'utf8').trim();
  const digests = (c) => {
    const creation = unhex(c.bytecode);
    const runtime = unhex(c.deployedBytecode);
    const split = splitCbor(c.deployedBytecode);
    return { creationBytecodeBytes: creation.length, creationBytecodeSha256: sha256Hex(creation), runtimeBytes: runtime.length, runtimeSha256: sha256Hex(runtime), runtimeSansCborSha256: sha256Hex(unhex(split.code)), cborTailBytes: split.cborBytes };
  };
  const dv = digests(vaultBuild);
  const du = digests(upstreamBuild);
  const labSettings = { ...VENDOR_SETTINGS, remappings: UPSTREAM.remappings };
  const checks = {
    sourceUnitsSameSet: JSON.stringify(units) === JSON.stringify(Object.keys(record.sourceUnits).sort()) && JSON.stringify(units) === JSON.stringify(Object.keys(upstreamSources).sort()),
    vaultSourcesAreWhatItsRecordsName: perUnit.every((u) => u.vaultVendoredSha256 === u.vaultBuildRecordSha256 && u.vaultSourcePinListed),
    vaultBuildRecordDetailsEqual: record.cborTailBytes + 2 === dv.cborTailBytes && JSON.stringify(record.immutableReferences) === JSON.stringify(vaultBuild.immutableReferences),
    sourcesEqualOnceLineEndingsAreSetAside: perUnit.every((u) => u.equalOnceLineEndingsAreSetAside),
    expansionModulesEqualOnceLineEndingsAreSetAside: js.every((f) => f.equalOnceLineEndingsAreSetAside),
    helperEqual: vaultHelper === helperHex,
    compilerEqual: vaultBuild.compilerVersion.startsWith(`${record.solc}+commit.${record.solcCommit}`) && vaultBuild.compilerVersion === upstreamBuild.compilerVersion,
    settingsEqual: JSON.stringify(labSettings) === JSON.stringify({ evmVersion: record.settings.evmVersion, viaIR: record.settings.viaIR, optimizer: record.settings.optimizer, remappings: record.settings.remappings }),
    vaultBuildReproduced: dv.creationBytecodeSha256 === record.creationBytecodeSha256 && dv.creationBytecodeBytes === record.creationBytecodeBytes && dv.runtimeSha256 === record.runtimeSha256 && dv.runtimeBytes === record.runtimeBytes && dv.runtimeSansCborSha256 === record.runtimeSansCborSha256,
    sameRuntimeCodeAsUpstreamBuildOnceMetadataIsSetAside: dv.runtimeSansCborSha256 === du.runtimeSansCborSha256 && dv.runtimeBytes === du.runtimeBytes && dv.cborTailBytes === du.cborTailBytes,
  };
  return {
    checks,
    allHold: Object.values(checks).every(Boolean),
    observations: {
      sourcesByteEqualToUpstream: perUnit.every((u) => u.byteEqual),
      expansionModulesByteEqualToUpstream: js.every((f) => f.byteEqual),
      runtimeByteEqualToUpstreamBuild: dv.runtimeSha256 === du.runtimeSha256,
      creationByteEqualToUpstreamBuild: dv.creationBytecodeSha256 === du.creationBytecodeSha256,
    },
    compiler: vaultBuild.compilerVersion,
    vaultRecord: { solc: record.solc, solcCommit: record.solcCommit, creationBytecodeBytes: record.creationBytecodeBytes, creationBytecodeSha256: record.creationBytecodeSha256, runtimeBytes: record.runtimeBytes, runtimeSha256: record.runtimeSha256, runtimeSansCborSha256: record.runtimeSansCborSha256 },
    vaultBuild: dv,
    upstreamBuild: du,
    helper: { sha256: sha256Hex(helperHex), bytes: helperHex.length / 2 },
    sourceUnits: perUnit,
    expansionModules: js,
  };
}

// ------------------------------------------------------------------------------------------------ the world

async function buildWorld(A, plan) {
  const roots = vaultRoots();
  const world = await createWorld('edr');
  const call = async (to, I, fn, args) => I.decodeFunctionResult(fn, await world.call(to, I.encodeFunctionData(fn, args), CALL_GAS));
  const codeHash = async (a) => keccakPlain(unhex(await world.rpc('eth_getCode', [a, 'latest'])));
  const deployments = [];
  const note = (id, c, d) => deployments.push({ id, address: d.address.toLowerCase(), compiler: c?.compilerVersion ?? '', runtimeBytes: d.runtimeBytes, runtimeSha512: sha512Hex(unhex(d.code)), deployGas: d.gasUsed });

  // the verifier: the helper first, then the build, then the probe
  const zRoot = worktreeOf(A.zknox, IMPL);
  const zSolc = solcPathIn(A.solcZknox, VENDOR_COMPILER);
  const helperHex = readFileSync(join(zRoot, UPSTREAM.helperHex), 'utf8').trim();
  const helper = await world.deploy(world.rawInitcode(helperHex));
  note('keccak-helper', null, helper);
  const upstreamSources = importClosure(zRoot, IMPL.entry, UPSTREAM.remappings);
  const vaultSrc = vaultSources(roots.published);
  const build = (sources) => compileSources({ solc: zSolc.path, sources, unit: IMPL.entry, contract: IMPL.contract, settings: VENDOR_SETTINGS, remappings: UPSTREAM.remappings });
  const upstreamBuild = build(upstreamSources);
  const zC = build(vaultSrc);
  const identity = buildIdentity({ zknoxRoot: zRoot, vaultRoot: roots.published, upstreamSources, vaultSrc, upstreamBuild, vaultBuild: zC, helperHex });
  if (!identity.allHold) throw new Error(`the verifier build is not what the Vault records, or not the upstream code: ${JSON.stringify(identity.checks)}`);
  // the build under test is the Vault's: its sources, its bytes
  const verifier = await world.deploy(zC.bytecode + abi.encode(['address'], [helper.address]).slice(2));
  note('verifier', zC, verifier);
  // the code on chain is that build: its runtime with the helper's address written where the immutable is read
  let expected = plain(zC.deployedBytecode);
  const refs = Object.values(zC.immutableReferences).flat();
  for (const { start, length } of refs) expected = expected.slice(0, start * 2) + plain(abi.encode(['address'], [helper.address])).slice(64 - length * 2) + expected.slice((start + length) * 2);
  identity.checks.deployedCodeIsTheVaultsBuild = refs.length > 0 && expected === plain(verifier.code);
  // the unpublished commit must carry the same verifier: every spike file read is the same bytes in both commits
  identity.checks.bothVaultCommitsCarryTheSameVerifier = SPIKE_FILES.every((rel) => sha512Hex(readFileSync(join(roots.published, rel))) === sha512Hex(readFileSync(join(roots.unpublished, rel))));
  identity.allHold = Object.values(identity.checks).every(Boolean);
  if (!identity.allHold) throw new Error(`the deployed verifier is not the Vault's build in both commits: ${JSON.stringify(identity.checks)}`);
  const Z = new ethers.Interface(zC.abi);

  const pSolc = solcPathIn(A.solcProbe, EMC_VENDOR_COMPILER);
  const fwdC = compileSources({ solc: pSolc.path, sources: { 'probe/EmcForward.sol': readFileSync(join(EVM_DIR, 'probe/EmcForward.sol'), 'utf8') }, unit: 'probe/EmcForward.sol', contract: 'EmcForward', settings: EMC_VENDOR_SETTINGS, remappings: EMC_REMAPPINGS });
  const fwd = await world.deploy(fwdC.bytecode);
  note('harness-forward', fwdC, fwd);
  const P = new ethers.Interface(fwdC.abi);

  // three synthetic keys: noble's KeyGen from a labelled seed, the vendor's own expansion, the vendor's setKey
  const keys = {};
  const keyRecords = [];
  for (const k of plan.keys) {
    const seed = shake256(ascii(plan.labels.seed + k.id), { dkLen: 32 });
    const kp = ml_dsa65.keygen(seed);
    const blob = await vendorExpand(zRoot, IMPL, kp.publicKey);
    const data = Z.encodeFunctionData('setKey', [blob]);
    const handle = Z.decodeFunctionResult('setKey', await world.call(verifier.address, data))[0];
    const t = await world.sendTx({ to: verifier.address, data });
    if (t.status !== '0x1') throw new Error(`setKey failed for ${k.id}`);
    if (byteLength(handle) !== 40) throw new Error(`${k.id}: a handle of ${byteLength(handle)} bytes`);
    const h0 = '0x' + plain(handle).slice(0, 40);
    const h1 = '0x' + plain(handle).slice(40);
    keys[k.id] = { ...kp, handle, h0, h1, blobHash0: await codeHash(h0), blobHash1: await codeHash(h1) };
    keyRecords.push({ id: k.id, role: k.role, seedLabel: plan.labels.seed + k.id, pk: hex(kp.publicKey), pkBytes: kp.publicKey.length, pkSha512: sha512Hex(kp.publicKey), expandedKeyBytes: blob.length, expandedKeySha512: sha512Hex(blob), handle: plain(handle), blobCodeHash0: keys[k.id].blobHash0, blobCodeHash1: keys[k.id].blobHash1, setKeyGas: t.gasUsed });
  }

  // the two closures, compiled as the Vault compiles them; only their view functions are called
  const vSolc = solcPathIn(A.solcVault, plan.vault.compiler);
  const vSettings = settingsOf(plan.vault.settings);
  const compileVault = (root, unit, contract) => compileSources({ solc: vSolc.path, sources: { [unit]: readFileSync(join(root, unit), 'utf8') }, unit, contract, settings: vSettings });
  const synthetic = (name) => ethers.getAddress('0x' + keccakPlain(ascii(plan.labels.address + name)).slice(24)).toLowerCase();
  const signers = { K1: synthetic('ecdsa-signer/K1'), K2: synthetic('ecdsa-signer/K2') };
  const closures = {};
  for (const [source, units, contract, assetContract, records] of [
    ['published', SPEND_UNITS, 'VaultPqSpendClosurePrototype', 'SpendClosureMockAsset', SPEND_RECORDS],
    ['unpublished', CREDENTIAL_UNITS, 'VaultPqCredentialClosurePrototype', 'CredentialClosureMockAsset', CREDENTIAL_RECORDS],
  ]) {
    const aC = compileVault(roots[source], units.asset, assetContract);
    const cC = compileVault(roots[source], units.closure, contract);
    const asset = await world.deploy(aC.bytecode);
    const closure = await world.deploy(cC.bytecode + abi.encode(['address', 'address', 'address', 'bytes'], [asset.address, signers.K1, verifier.address, keys.K1.handle]).slice(2));
    note(`${contract}-asset`, aC, asset);
    note(contract, cC, closure);
    const measured = JSON.parse(readFileSync(join(roots[source], records[1]), 'utf8'));
    closures[contract] = { I: new ethers.Interface(cC.abi), address: closure.address, asset: asset.address, runtimeBytes: closure.runtimeBytes, vaultRecordedRuntimeBytes: measured.limits.closureRuntimeBytes, vaultMeasurements: measured, source };
  }

  // the messages and contexts, read from the closures; each field also obtained without the closure's encoder
  const common = async (c) => ({ chainId: word(world.chainId), closure: addr(c.address), closureCodeHash: await codeHash(c.address), verifier: addr(verifier.address), verifierCodeHash: await codeHash(verifier.address) });
  const credentialFields = (prefix, signer, k) => ({ [`${prefix}ecdsaSigner`]: addr(signer), [`${prefix}keyHandle0`]: addr(k.h0), [`${prefix}keyHandle1`]: addr(k.h1), [`${prefix}keyBlobHash0`]: k.blobHash0, [`${prefix}keyBlobHash1`]: k.blobHash1 });
  const messages = [];
  const profiles = [];
  for (const p of plan.profiles) {
    const c = closures[p.contract];
    const context = plain((await call(c.address, c.I, p.contextGetter, []))[0]);
    const type = plain((await call(c.address, c.I, p.typeGetter, []))[0]);
    const role = plain((await call(c.address, c.I, p.roleGetter, []))[0]);
    const checks = { contextEqual: context === hex(ascii(p.context)), typeEqual: type === keccakPlain(ascii(p.typeString)), roleEqual: role === keccakPlain(ascii(p.roleString)) };
    if (!Object.values(checks).every(Boolean)) throw new Error(`${p.id}: the closure's constants are not the plan's: ${JSON.stringify(checks)}`);
    profiles.push({ id: p.id, source: p.source, contract: p.contract, context, contextBytes: context.length / 2, messageType: type, role, ...checks });
    for (const a of plan.acts) {
      const to = synthetic(a.to);
      let message;
      let fields = { messageType: type, role, ...(await common(c)) };
      if (p.contract === 'VaultPqSpendClosurePrototype') {
        message = (await call(c.address, c.I, p.messageFunction, [to, a.amount, a.nonce, a.deadline]))[0];
        fields = { ...fields, ...credentialFields('', signers.K1, keys.K1), asset: addr(c.asset), to: addr(to), amount: word(a.amount), nonce: word(a.nonce), deadline: u64(a.deadline) };
      } else {
        const generation = (await call(c.address, c.I, 'credentialGeneration', []))[0];
        if (generation !== 0n) throw new Error(`${p.id}: a closure that was never rotated names generation ${generation}`);
        const incoming = (await call(c.address, c.I, 'credentialOf', [signers.K2, keys.K2.handle]))[0];
        const current = credentialFields('signer.', signers.K1, keys.K1);
        const next = credentialFields('signer.', signers.K2, keys.K2);
        fields.generation = u64(generation);
        if (p.messageFunction === 'spendMessage') {
          message = (await call(c.address, c.I, p.messageFunction, [to, a.amount, a.nonce, a.deadline]))[0];
          fields = { ...fields, ...current, asset: addr(c.asset), to: addr(to), amount: word(a.amount), nonce: word(a.nonce), deadline: u64(a.deadline) };
        } else {
          const tuple = [incoming.ecdsaSigner, incoming.pqKeyHandle0, incoming.pqKeyHandle1, incoming.pqKeyBlobHash0, incoming.pqKeyBlobHash1];
          message = (await call(c.address, c.I, p.messageFunction, [tuple, a.nonce, a.deadline]))[0];
          const outgoing = p.messageFunction === 'rotationMessage';
          fields = { ...fields, ...(outgoing ? current : next), ...credentialFields('other.', outgoing ? signers.K2 : signers.K1, outgoing ? keys.K2 : keys.K1), nonce: word(a.nonce), deadline: u64(a.deadline) };
        }
      }
      const offsets = fieldOffsets(p.layout);
      const ordered = p.layout.map(([name]) => {
        if (!(name in fields)) throw new Error(`${p.id}: no value for field ${name}`);
        if (fields[name].length !== offsets[name][1] * 2) throw new Error(`${p.id}: field ${name} is ${fields[name].length / 2} bytes`);
        return [name, fields[name]];
      });
      if (Object.keys(fields).length !== p.layout.length) throw new Error(`${p.id}: fields outside the layout`);
      const rebuilt = ordered.map(([, v]) => v).join('');
      if (rebuilt !== plain(message)) throw new Error(`${p.id}/${a.id}: the closure's message is not the layout's concatenation (${byteLength(message)} bytes read)`);
      messages.push({ id: `${p.id}/${a.id}`, profile: p.id, act: a.id, key: p.signer, context, message: plain(message), messageBytes: byteLength(message), messageSha512: sha512Hex(unhex(message)), fields: ordered });
    }
  }

  const record = {
    schema: 'walletwall.quantum-lab/gen2-verifier-conformance-01/world.v1',
    parameterSet: PS,
    chainId: world.chainId,
    identity,
    deployments,
    keys: keyRecords,
    ecdsaSigners: signers,
    closures: Object.fromEntries(Object.entries(closures).map(([k, c]) => [k, { address: c.address.toLowerCase(), asset: c.asset.toLowerCase(), runtimeBytes: c.runtimeBytes, vaultRecordedRuntimeBytes: c.vaultRecordedRuntimeBytes, source: c.source, vaultMeasurements: c.vaultMeasurements }])),
    profiles,
    messages,
  };
  return { world, record, keys, verifier, fwd, Z, P, zRoot, solc: { zknox: zSolc.record, vault: vSolc.record, probe: pSolc.record } };
}

// ------------------------------------------------------------------------------------------------ the phases

function common() {
  const A = {
    plan: arg('--plan'), zknox: arg('--zknox'), zknoxPins: arg('--zknox-pins'), pins: arg('--pins'),
    solcZknox: arg('--solc-zknox'), solcVault: arg('--solc-vault'), solcProbe: arg('--solc-probe'), out: arg('--out'),
  };
  mkdirSync(A.out, { recursive: true });
  const planText = readFileSync(A.plan);
  const plan = JSON.parse(planText.toString('utf8'));
  const bad = planProblems(plan);
  if (bad.length) throw new Error(`plan: ${bad.join('; ')}`);
  const zLock = checkPins(A.zknox, A.zknoxPins);
  const vLock = checkVaultPins(plan, vaultRoots(), A.pins);
  log('pins OK', Object.keys(zLock.files).length, '+', Object.keys(vLock.files).length);
  return { A, plan, planText, zLock, vLock };
}

async function phaseWorld() {
  const { A, plan } = common();
  const w = await buildWorld(A, plan);
  writeRecord(join(A.out, 'world.json'), w.record);
  log('world', w.record.messages.length, 'messages');
}

async function phaseRun() {
  const { A, plan, planText, zLock, vLock } = common();
  const worldText = readFileSync(arg('--world'), 'utf8');
  const caseText = readFileSync(arg('--cases'));
  const batteryText = readFileSync(arg('--battery'));
  const w = await buildWorld(A, plan);
  const again = join(A.out, 'world.json');
  writeRecord(again, w.record);
  if (readFileSync(again, 'utf8') !== worldText) throw new Error('the world built now is not the world the cases were made for');
  const { world, keys, verifier, fwd, Z, P } = w;
  const fwdCall = async (data) => {
    const [success, ret, gasUsed, gasAvailable] = P.decodeFunctionResult('fwd', await world.call(fwd.address, P.encodeFunctionData('fwd', [verifier.address, data]), CALL_GAS));
    const r = readForward({ success, ret, gasUsed, gasAvailable });
    if (r.outcome === 'REVERT') {
      // the detail EVM ML-DSA conformance 01 recorded: the error's name where the interface names it, else the selector
      r.detail = ret.slice(0, 10);
      try {
        r.detail = Z.parseError(ret)?.name ?? r.detail;
      } catch {
        /* keep the selector */
      }
    }
    // a forwarded call that ran out of gas stays no verdict: a closure forwards the same 63/64 and would have refused
    return r;
  };
  const encode = (handle, msg, sig, ctx) => Z.encodeFunctionData('verify(bytes,bytes,bytes,bytes)', [handle, msg, sig, ctx]);

  // ---- every case of the case file
  const cases = JSON.parse(caseText.toString('utf8')).cases;
  const verdicts = [];
  for (const c of cases) {
    const k = keys[c.key];
    if (!k) throw new Error(`${c.id}: no key ${c.key}`);
    const [msg, sig, ctx] = [c.message, c.signature, c.context].map(unhex);
    const data = encode(k.handle, msg, sig, ctx);
    const row = { id: c.id, family: c.family, profile: c.profile, key: c.key, expect: c.expect, calldataBytes: byteLength(data), evm: await fwdCall(data), noble: nobleVerdict(PS, sig, msg, k.publicKey, ctx) };
    if (c.family === 'positive') {
      const rnd = unhex(c.rnd);
      const mine = ml_dsa65.sign(msg, keys[c.signedBy].secretKey, { context: ctx, extraEntropy: rnd.some((b) => b !== 0) ? rnd : false });
      row.nobleSignatureEqual = hex(mine) === c.signature;
      const tx = await world.directTx(verifier.address, data);
      row.transaction = { status: tx.status, gasUsed: tx.gasUsed, executionGas: tx.executionGas, calldataStandardGas: tx.calldata.standard, calldataFloorGas: tx.calldata.floor, floorBinds: tx.floorBinds };
    }
    verdicts.push(row);
  }
  log('verdicts', verdicts.length);

  // ---- the ML-DSA-65 battery of EVM ML-DSA conformance 01, replayed on this deployment
  const battery = JSON.parse(batteryText.toString('utf8')).cases.filter((c) => c.parameterSet === PS);
  const handles = new Map();
  const batteryKeys = [];
  const replay = [];
  for (const c of battery) {
    const pk = unhex(c.pk);
    const kid = sha512Hex(pk).slice(0, 32);
    if (!handles.has(kid)) {
      try {
        const blob = await vendorExpand(w.zRoot, IMPL, pk);
        const data = Z.encodeFunctionData('setKey', [blob]);
        const handle = Z.decodeFunctionResult('setKey', await world.call(verifier.address, data))[0];
        const t = await world.sendTx({ to: verifier.address, data });
        if (t.status !== '0x1') throw new Error(`setKey failed for battery key ${kid}`);
        handles.set(kid, handle);
        batteryKeys.push({ key: kid, prepared: true, setKeyGas: t.gasUsed });
      } catch (e) {
        if (/setKey failed/.test(String(e.message))) throw e;
        handles.set(kid, null);
        batteryKeys.push({ key: kid, prepared: false, refusal: String(e.message ?? e).split('\n')[0].slice(0, 160) });
      }
    }
    const handle = handles.get(kid);
    const [msg, sig, ctx] = [c.msg, c.sig, c.ctx].map(unhex);
    const row = { id: c.id, noble: nobleVerdict(PS, sig, msg, pk, ctx) };
    row.evm = handle ? await fwdCall(encode(handle, msg, sig, ctx)) : { outcome: 'KEY_REFUSED', detail: 'the vendor key preparation refused this key', gas: 0 };
    replay.push(row);
  }
  log('battery', replay.length);

  const pkg = (p) => JSON.parse(readFileSync(join(EVM_DIR, 'node_modules', p, 'package.json'), 'utf8')).version;
  writeRecord(join(A.out, 'environment.json'), {
    schema: 'walletwall.quantum-lab/gen2-verifier-conformance-01/environment.v1',
    node: process.version,
    platform: `${process.platform}-${process.arch}`,
    packages: Object.fromEntries(['hardhat', '@nomicfoundation/edr', 'ethers', '@noble/post-quantum', '@noble/hashes'].map((p) => [p, pkg(p)])),
    evm: { client: world.clientVersion, chainId: world.chainId, network: 'edr: osaka, EIP-7825 cap, EIP-170 and EIP-3860 limits' },
    solc: w.solc,
    zknoxPins: { lockSha512: sha512Hex(readFileSync(A.zknoxPins)), files: Object.keys(zLock.files).length },
    vaultPins: { lockSha512: sha512Hex(readFileSync(A.pins)), files: Object.keys(vLock.files).length, commits: vLock.commits },
    planSha512: sha512Hex(planText),
    casesSha512: sha512Hex(caseText),
    batterySha512: sha512Hex(batteryText),
    worldSha512: sha512Hex(worldText),
    callGas: CALL_GAS,
    intrinsicGasOfEmptyCalldata: calldataGas(new Uint8Array(0)).standard,
  });
  writeRecord(join(A.out, 'verdicts.json'), { schema: 'walletwall.quantum-lab/gen2-verifier-conformance-01/verdicts.v1', verdicts });
  writeRecord(join(A.out, 'battery.json'), { schema: 'walletwall.quantum-lab/gen2-verifier-conformance-01/battery.v1', entry: IMPL.id, keys: batteryKeys, cases: replay });
  log('done');
}

const run = has('--write-pins') ? async () => writePins() : arg('--phase') === 'world' ? phaseWorld : arg('--phase') === 'run' ? phaseRun : null;
if (!run) throw new Error('unknown --phase');
run().catch((e) => {
  console.error(e);
  process.exit(1);
});
