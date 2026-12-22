// Gen-2 verifier conformance, plan version 2: closures and messages described by the plan instead of written into
// the runner. A plan names its Vault commits, its closures (where each lives, what its constructor takes), its
// principals (a party: one secp256k1 address and one deposited ML-DSA-65 key) and its profiles (one message function
// called with stated arguments, signed by one principal). View functions of a closure are called, and, where the plan
// states a request, exactly one state-changing function, once (see `request` below).
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { ethers } from 'ethers';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { ascii, byteLength, hex, sha512Hex, unhex, with0x } from './lib.mjs';
import { addr, keccakPlain, plain, u64, word } from './g2v_build.mjs';
import { SPIKE_FILES, closureFiles, fieldOffsets } from './g2v_rules.mjs';

const abi = ethers.AbiCoder.defaultAbiCoder();
const PARTS = ['ecdsaSigner', 'keyHandle0', 'keyHandle1', 'keyBlobHash0', 'keyBlobHash1'];

/** Every file read from the commit `name` of a version-2 plan: the verifier spike's files and its closures' files. */
export function vaultFilesV2(plan, name) {
  const spike = SPIKE_FILES.map((f) => f.replace('prototype/vnext-kernel/pq-verifier-spike', plan.vault.spike));
  // a plan may also name documents it quotes: they are pinned with the rest
  const documents = (plan.vault.documents ?? []).filter((d) => d.commit === name).map((d) => d.file);
  // and fixtures it compiles from the pinned sources: stand-ins for a verifier, never a closure
  const fixtures = (plan.vault.fixtures ?? []).filter((f) => f.commit === name).map((f) => f.file);
  return [...new Set([...spike, ...plan.closures.filter((c) => c.commit === name).flatMap((c) => closureFiles(c)), ...documents, ...fixtures])].sort();
}

export async function closuresAndMessagesV2({ plan, roots, world, call, codeHash, note, keys, verifier, compileVault, synthetic }) {
  // principals: a name, a deposited ML-DSA-65 key and a secp256k1 key
  const principals = {};
  for (const [name, keyId] of Object.entries(plan.principals)) {
    const k = keys[keyId];
    if (!k) throw new Error(`principal ${name}: no key ${keyId}`);
    // a secp256k1 key derived from a public label: it signs only where a closure's request has to be recorded
    const ecdsa = new ethers.SigningKey('0x' + keccakPlain(ascii(`${plan.labels.address}ecdsa-key/${name}`)));
    principals[name] = { name, key: keyId, ecdsa, signer: ethers.computeAddress(ecdsa.publicKey).toLowerCase(), handle: k.handle, h0: k.h0, h1: k.h1, blobHash0: k.blobHash0, blobHash1: k.blobHash1, secretKey: k.secretKey };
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
      if (t.startsWith('uint:')) return t.slice(5);
      if (t.startsWith('parameter:')) return c.parameters[t.slice(10)].value;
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
    // the closure's own parameters that its messages name, read from the closure
    const parameters = {};
    for (const [field, q] of Object.entries(c.parameters ?? {})) {
      const got = (await call(closure.address, I, q.getter, []))[0];
      if (got !== BigInt(q.value)) throw new Error(`${c.id}: ${field} is ${got} on chain, the plan says ${q.value}`);
      parameters[field] = u64(q.value);
    }
    // each principal, as the closure itself derives it from a signer and a handle: it must be the party the harness built
    for (const q of Object.values(principals)) {
      const got = (await call(closure.address, I, c.principalGetter, [q.signer, q.handle]))[0];
      const mine = tuple(q).map((x) => String(x).toLowerCase());
      if (JSON.stringify([...got].map((x) => String(x).toLowerCase())) !== JSON.stringify(mine)) throw new Error(`${c.id}: the closure derives another principal for ${q.name}`);
    }
    closures[c.contract] = { id: c.id, I, address: closure.address, asset: asset.address, runtimeBytes: closure.runtimeBytes, vaultRecordedRuntimeBytes: measured.limits.closureRuntimeBytes, vaultMeasurements: measured, source: c.commit, generations, parameters, plan: c };
  }

  const profiles = [];
  const messages = [];
  const requests = {};
  const readProfiles = async (phase) => {
  for (const p of plan.profiles.filter((q) => (q.phase ?? 'before') === phase)) {
    const c = closures[p.contract];
    const context = plain((await call(c.address, c.I, p.contextGetter, []))[0]);
    const type = plain((await call(c.address, c.I, p.typeGetter, []))[0]);
    const role = plain((await call(c.address, c.I, p.roleGetter, []))[0]);
    const checks = { contextEqual: context === hex(ascii(p.context)), typeEqual: type === keccakPlain(ascii(p.typeString)), roleEqual: role === keccakPlain(ascii(p.roleString)) };
    if (!Object.values(checks).every(Boolean)) throw new Error(`${p.id}: the closure's constants are not the plan's: ${JSON.stringify(checks)}`);
    if (principal(p.signerPrincipal).key !== p.signer) throw new Error(`${p.id}: the signing principal's key is not the profile's signer`);
    profiles.push({ id: p.id, source: p.source, contract: p.contract, context, contextBytes: context.length / 2, messageType: type, role, signerPrincipal: p.signerPrincipal, ...checks });
    const offsets = fieldOffsets(p.layout);
    for (const a of plan.acts.filter((x) => !p.acts || p.acts.includes(x.id))) {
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
      const common = { messageType: type, role, chainId: word(world.chainId), closure: addr(c.address), closureCodeHash: await codeHash(c.address), verifier: addr(verifier.address), verifierCodeHash: await codeHash(verifier.address), asset: addr(c.asset), to: addr(to), amount: word(a.amount), nonce: word(a.nonce), deadline: u64(a.deadline), ...c.generations, ...(requests[c.id]?.fields ?? {}), ...(c.parameters ?? {}) };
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
  };

  await readProfiles('before');
  // A closure whose plan states a request: one state-changing call, mined at the block time the plan pins, because
  // some of its messages name what that call recorded (a request's nonce and the window computed from the block time).
  // It is made with real signatures over the closure's own approval message: the secp256k1 keys above and noble.
  for (const c of Object.values(closures)) {
    const r = c.plan.request;
    if (!r) continue;
    const incoming = principal(r.incoming);
    const context = unhex(plain((await call(c.address, c.I, r.contextGetter, []))[0]));
    const sigs = [];
    for (const [seat, who] of r.seats) {
      const message = (await call(c.address, c.I, r.approvalFunction, [seat, tuple(incoming), r.nonce, r.deadline]))[0];
      const digest = (await call(c.address, c.I, 'ecdsaLegDigest', [message]))[0];
      const g = principal(who);
      sigs.push(g.ecdsa.sign(digest).serialized, with0x(hex(ml_dsa65.sign(unhex(message), g.secretKey, { context, extraEntropy: false }))));
    }
    await world.rpc('evm_setNextBlockTimestamp', [ethers.toQuantity(BigInt(r.blockTimestamp))]);
    const t = await world.sendTx({ to: c.address, data: c.I.encodeFunctionData(r.function, [incoming.signer, incoming.handle, r.nonce, r.deadline, r.seats.map(([seat]) => seat), sigs]) });
    if (t.status !== '0x1') throw new Error(`${c.id}: the request was refused`);
    const mined = BigInt((await world.rpc('eth_getBlockByNumber', [t.receipt.blockNumber, false])).timestamp);
    if (mined !== BigInt(r.blockTimestamp)) throw new Error(`${c.id}: the request was mined at ${mined}, not at the pinned time`);
    // the window, computed here from the pinned time and the closure's two parameters, never read from the request
    // (the two parameters are the plan's values, already required to be the closure's)
    const executableAt = mined + BigInt(c.plan.parameters.recoveryDelay.value);
    const expiresAt = executableAt + BigInt(c.plan.parameters.recoveryExpiry.value);
    requests[c.id] = {
      record: { function: r.function, blockTimestamp: r.blockTimestamp, minedAt: mined.toString(), nonce: r.nonce, deadline: r.deadline, seats: r.seats.map(([seat, who]) => ({ seat, principal: who })), incoming: r.incoming, executableAt: executableAt.toString(), expiresAt: expiresAt.toString(), gasUsed: t.gasUsed, calldataBytes: byteLength(c.I.encodeFunctionData(r.function, [incoming.signer, incoming.handle, r.nonce, r.deadline, r.seats.map(([seat]) => seat), sigs])) },
      fields: { requestNonce: word(r.nonce), executableAt: u64(executableAt), expiresAt: u64(expiresAt), boundGuardianGeneration: c.generations.guardianGeneration },
    };
  }
  await readProfiles('after');
  const order = Object.fromEntries(plan.profiles.map((q, i) => [q.id, i]));
  profiles.sort((x, y) => order[x.id] - order[y.id]);
  messages.sort((x, y) => order[x.profile] - order[y.profile]);

  const signers = Object.fromEntries(Object.values(principals).map((q) => [q.name, q.signer]));
  return { signers, closures, profiles, messages, requests: Object.fromEntries(Object.entries(requests).map(([k, v]) => [k, v.record])), principals: Object.fromEntries(Object.values(principals).map((q) => [q.name, { key: q.key, ecdsaSigner: q.signer }])) };
}
