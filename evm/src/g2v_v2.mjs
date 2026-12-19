// Gen-2 verifier conformance, plan version 2: closures and messages described by the plan instead of written into
// the runner. A plan names its Vault commits, its closures (where each lives, what its constructor takes), its
// principals (a party: one secp256k1 address and one deposited ML-DSA-65 key) and its profiles (one message function
// called with stated arguments, signed by one principal). Only view functions of a closure are called.
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { ethers } from 'ethers';
import { ascii, byteLength, hex, sha512Hex, unhex } from './lib.mjs';
import { addr, keccakPlain, plain, u64, word } from './g2v_build.mjs';
import { SPIKE_FILES, closureFiles, fieldOffsets } from './g2v_rules.mjs';

const abi = ethers.AbiCoder.defaultAbiCoder();
const PARTS = ['ecdsaSigner', 'keyHandle0', 'keyHandle1', 'keyBlobHash0', 'keyBlobHash1'];

/** Every file read from the commit `name` of a version-2 plan: the verifier spike's files and its closures' files. */
export function vaultFilesV2(plan, name) {
  const spike = SPIKE_FILES.map((f) => f.replace('prototype/vnext-kernel/pq-verifier-spike', plan.vault.spike));
  return [...spike, ...plan.closures.filter((c) => c.commit === name).flatMap((c) => closureFiles(c))].sort();
}

export async function closuresAndMessagesV2({ plan, roots, world, call, codeHash, note, keys, verifier, compileVault, synthetic }) {
  // principals: a name, a key and a synthetic secp256k1 address (no ECDSA signature is ever made here)
  const principals = {};
  for (const [name, keyId] of Object.entries(plan.principals)) {
    const k = keys[keyId];
    if (!k) throw new Error(`principal ${name}: no key ${keyId}`);
    principals[name] = { name, key: keyId, signer: synthetic(`ecdsa-signer/${name}`), handle: k.handle, h0: k.h0, h1: k.h1, blobHash0: k.blobHash0, blobHash1: k.blobHash1 };
  }
  const principal = (name) => {
    if (!principals[name]) throw new Error(`no principal ${name}`);
    return principals[name];
  };
  const tuple = (p) => [p.signer, p.h0, p.h1, '0x' + p.blobHash0, '0x' + p.blobHash1];
  const roster = (prefix) => [0, 1, 2].map((i) => principal(`${prefix}${i}`));

  // the closures, compiled as the Vault's configuration states and deployed with the plan's constructor arguments
  const closures = {};
  for (const c of plan.closures) {
    const root = roots[c.commit];
    const aC = compileVault(root, `${c.dir}/${c.assetFile}`, c.asset);
    const cC = compileVault(root, `${c.dir}/${c.contractFile}`, c.contract);
    const asset = await world.deploy(aC.bytecode);
    const resolve = (t) => {
      if (Array.isArray(t)) return t.map(resolve);
      if (t === '$asset') return asset.address;
      if (t === '$verifier') return verifier.address;
      if (t.startsWith('signer:')) return principal(t.slice(7)).signer;
      if (t.startsWith('handle:')) return principal(t.slice(7)).handle;
      throw new Error(`${c.id}: unknown constructor argument ${t}`);
    };
    const I = new ethers.Interface(cC.abi);
    const closure = await world.deploy(cC.bytecode + plain(I.encodeDeploy(c.constructor.map(resolve))));
    note(`${c.contract}-asset`, aC, asset);
    note(c.contract, cC, closure);
    const measured = JSON.parse(readFileSync(join(root, c.dir, 'MEASUREMENTS.json'), 'utf8'));
    const generations = {};
    for (const g of c.generations) {
      const v = (await call(closure.address, I, g, []))[0];
      if (v !== 0n) throw new Error(`${c.id}: a closure on which nothing was executed names ${g} ${v}`);
      generations[g] = u64(v);
    }
    closures[c.contract] = { id: c.id, I, address: closure.address, asset: asset.address, runtimeBytes: closure.runtimeBytes, vaultRecordedRuntimeBytes: measured.limits.closureRuntimeBytes, vaultMeasurements: measured, source: c.commit, generations };
  }

  const profiles = [];
  const messages = [];
  for (const p of plan.profiles) {
    const c = closures[p.contract];
    const context = plain((await call(c.address, c.I, p.contextGetter, []))[0]);
    const type = plain((await call(c.address, c.I, p.typeGetter, []))[0]);
    const role = plain((await call(c.address, c.I, p.roleGetter, []))[0]);
    const checks = { contextEqual: context === hex(ascii(p.context)), typeEqual: type === keccakPlain(ascii(p.typeString)), roleEqual: role === keccakPlain(ascii(p.roleString)) };
    if (!Object.values(checks).every(Boolean)) throw new Error(`${p.id}: the closure's constants are not the plan's: ${JSON.stringify(checks)}`);
    if (principal(p.signerPrincipal).key !== p.signer) throw new Error(`${p.id}: the signing principal's key is not the profile's signer`);
    profiles.push({ id: p.id, source: p.source, contract: p.contract, context, contextBytes: context.length / 2, messageType: type, role, signerPrincipal: p.signerPrincipal, ...checks });
    const offsets = fieldOffsets(p.layout);
    for (const a of plan.acts) {
      const to = synthetic(a.to);
      const arg = (t) => {
        if (t === '$to') return to;
        if (t === '$amount') return a.amount;
        if (t === '$nonce') return a.nonce;
        if (t === '$deadline') return a.deadline;
        if (t === '$seat') return p.seat;
        if (t.startsWith('principal:')) return tuple(principal(t.slice(10)));
        if (t.startsWith('roster:')) return roster(t.slice(7)).map(tuple);
        throw new Error(`${p.id}: unknown argument ${t}`);
      };
      const message = (await call(c.address, c.I, p.messageFunction, p.args.map(arg)))[0];
      // every field again, without the closure's encoder: from the chain, the plan and the act
      const common = { messageType: type, role, chainId: word(world.chainId), closure: addr(c.address), closureCodeHash: await codeHash(c.address), verifier: addr(verifier.address), verifierCodeHash: await codeHash(verifier.address), asset: addr(c.asset), to: addr(to), amount: word(a.amount), nonce: word(a.nonce), deadline: u64(a.deadline), ...c.generations };
      const value = (name) => {
        if (name === 'seat') return ethers.toBeHex(BigInt(p.seat), 1).slice(2);
        if (name in common) return common[name];
        const [who, part] = name.split('.');
        if (!PARTS.includes(part)) throw new Error(`${p.id}: no value for field ${name}`);
        const q = principal(who === 'signer' ? p.signerPrincipal : who);
        return { ecdsaSigner: addr(q.signer), keyHandle0: addr(q.h0), keyHandle1: addr(q.h1), keyBlobHash0: q.blobHash0, keyBlobHash1: q.blobHash1 }[part];
      };
      const ordered = p.layout.map(([name]) => {
        const v = value(name);
        if (v.length !== offsets[name][1] * 2) throw new Error(`${p.id}: field ${name} is ${v.length / 2} bytes`);
        return [name, v];
      });
      const rebuilt = ordered.map(([, v]) => v).join('');
      if (rebuilt !== plain(message)) throw new Error(`${p.id}/${a.id}: the closure's message is not the layout's concatenation (${byteLength(message)} bytes read, ${rebuilt.length / 2} in the layout)`);
      messages.push({ id: `${p.id}/${a.id}`, profile: p.id, act: a.id, key: p.signer, context, message: plain(message), messageBytes: byteLength(message), messageSha512: sha512Hex(unhex(message)), fields: ordered });
    }
  }
  const signers = Object.fromEntries(Object.values(principals).map((q) => [q.name, q.signer]));
  return { signers, closures, profiles, messages, principals: Object.fromEntries(Object.values(principals).map((q) => [q.name, { key: q.key, ecdsaSigner: q.signer }])) };
}
