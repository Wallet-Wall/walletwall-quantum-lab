// Gen-2 verifier conformance, plan version 3: messages read across state transitions. A plan states, for each closure,
// a script of steps: state-changing calls of the closure, each mined at a block time the plan pins. A step on the main
// line must be accepted and moves the closure on; a trial is made on a snapshot that is then discarded, whatever its
// outcome, and shows what the closure does with one input in one state. A profile names the step after which its
// message is read, the parties it expects in each role there and the generations it expects, all stated by the plan:
// the expected fields come from the plan, never from the closure, and the runner also holds the plan to its own
// model of the state (who is the credential, who sits in which seat) and to the closure's getters.
//
// Two things are recorded and kept apart: the messages (verifier conformance: what is signed and verified), and the
// outcome of every step (authorization behaviour of the closure, observed, on these inputs only).
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { ethers } from 'ethers';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { ascii, byteLength, hex, sha512Hex, unhex, with0x } from './lib.mjs';
import { addr, keccakPlain, plain, u64, word } from './g2v_build.mjs';
import { fieldOffsets } from './g2v_rules.mjs';

const PARTS = ['ecdsaSigner', 'keyHandle0', 'keyHandle1', 'keyBlobHash0', 'keyBlobHash1'];
const CALL_GAS = 16_777_216;

export async function closuresAndMessagesV3({ plan, roots, world, call, codeHash, note, keys, verifier, compileVault, synthetic }) {
  const principals = {};
  for (const [name, keyId] of Object.entries(plan.principals)) {
    const k = keys[keyId];
    if (!k) throw new Error(`principal ${name}: no key ${keyId}`);
    // a secp256k1 key derived from a public label: it signs the ECDSA leg of the scripted steps
    const ecdsa = new ethers.SigningKey('0x' + keccakPlain(ascii(`${plan.labels.address}ecdsa-key/${name}`)));
    principals[name] = { name, key: keyId, ecdsa, signer: ethers.computeAddress(ecdsa.publicKey).toLowerCase(), handle: k.handle, h0: k.h0, h1: k.h1, blobHash0: k.blobHash0, blobHash1: k.blobHash1, secretKey: k.secretKey };
  }
  // a mixed party, where a plan asks for one: the ECDSA key of one principal with the ML-DSA-65 key of another key
  // id, so that it shares exactly one kind of key with each
  for (const [name, m] of Object.entries(plan.mixedPrincipals ?? {})) {
    const k = keys[m.key];
    const e = principals[m.ecdsaOf];
    if (!k || !e || principals[name]) throw new Error(`mixed principal ${name}: needs a key, a principal for its ECDSA key and a name of its own`);
    principals[name] = { name, key: m.key, ecdsa: e.ecdsa, signer: e.signer, handle: k.handle, h0: k.h0, h1: k.h1, blobHash0: k.blobHash0, blobHash1: k.blobHash1, secretKey: k.secretKey };
  }
  const principal = (name) => {
    if (!principals[name]) throw new Error(`no principal ${name}`);
    return principals[name];
  };
  const tuple = (p) => [p.signer, p.h0, p.h1, '0x' + p.blobHash0, '0x' + p.blobHash1];
  const same = (got, p) => JSON.stringify([...got].map((x) => String(x).toLowerCase())) === JSON.stringify(tuple(p).map((x) => String(x).toLowerCase()));
  const pq = (who, message, context) => with0x(hex(ml_dsa65.sign(unhex(message), principal(who).secretKey, { context, extraEntropy: false })));

  const closures = {};
  const transitions = [];
  const profiles = [];
  const messages = [];

  /** The messages of every profile read at `stage`, each against the fields the plan expects there. */
  const readProfiles = async (c, stage) => {
    for (const p of plan.profiles.filter((q) => q.contract === c.contract && q.stage === stage)) {
      const context = plain((await call(c.address, c.I, p.contextGetter, []))[0]);
      const type = plain((await call(c.address, c.I, p.typeGetter, []))[0]);
      const role = plain((await call(c.address, c.I, p.roleGetter, []))[0]);
      const checks = { contextEqual: context === hex(ascii(p.context)), typeEqual: type === keccakPlain(ascii(p.typeString)), roleEqual: role === keccakPlain(ascii(p.roleString)) };
      if (!Object.values(checks).every(Boolean)) throw new Error(`${p.id}: the closure's constants are not the plan's: ${JSON.stringify(checks)}`);
      // the plan's expectations of this stage against the runner's model: a plan that expects another state is refused
      const bound = (roleName) => principal(p.bind[roleName] ?? '');
      if (principal(p.bind.signer).key !== p.signer) throw new Error(`${p.id}: the signing principal's key is not the profile's signer`);
      if (p.bind.credential && p.bind.credential !== c.model.credential) throw new Error(`${p.id}: the plan expects credential ${p.bind.credential}, the model holds ${c.model.credential}`);
      for (const g of ['credentialGeneration', 'guardianGeneration']) if (String(c.model[g]) !== p.expect[g]) throw new Error(`${p.id}: the plan expects ${g} ${p.expect[g]}, the model holds ${c.model[g]}`);
      for (const f of ['requestNonce', 'executableAt', 'expiresAt', 'boundGuardianGeneration']) if (f in p.expect && String(c.model.request?.[f]) !== p.expect[f]) throw new Error(`${p.id}: the plan expects ${f} ${p.expect[f]}, the model holds ${c.model.request?.[f]}`);
      if (p.seat !== undefined && p.roleString.endsWith('.Guardian') && p.bind.signer !== c.model.roster[Number(p.seat)]) throw new Error(`${p.id}: the plan's signer is not the guardian the model seats in ${p.seat}`);
      if (p.roleString.endsWith('.Credential') && p.bind.signer !== c.model.credential) throw new Error(`${p.id}: the plan's signer is not the credential the model holds`);
      if ('requestNonce' in p.expect && p.roleString.endsWith('.IncomingCredential') && p.bind.signer !== c.model.request?.incoming) throw new Error(`${p.id}: the plan's signer is not the incoming credential of the recorded request`);
      profiles.push({ id: p.id, source: p.source, contract: p.contract, stage, context, contextBytes: context.length / 2, messageType: type, role, signerPrincipal: p.bind.signer, bind: p.bind, expect: p.expect, ...checks });
      const offsets = fieldOffsets(p.layout);
      for (const a of plan.acts.filter((x) => !p.acts || p.acts.includes(x.id))) {
        const to = synthetic(a.to);
        const arg = (t) => {
          if (t === '$to') return to;
          if (t === '$amount') return a.amount;
          if (t === '$nonce') return a.nonce;
          if (t === '$deadline') return a.deadline;
          if (t === '$seat') return p.seat;
          if (t.startsWith('role:')) return tuple(bound(t.slice(5)));
          if (t.startsWith('roster:')) return [0, 1, 2].map((i) => tuple(bound(`${t.slice(7)}${i}`)));
          throw new Error(`${p.id}: unknown argument ${t}`);
        };
        const message = (await call(c.address, c.I, p.messageFunction, p.args.map(arg)))[0];
        const scalars = {
          messageType: type, role, chainId: word(world.chainId), closure: addr(c.address), closureCodeHash: await codeHash(c.address), verifier: addr(verifier.address), verifierCodeHash: await codeHash(verifier.address),
          asset: addr(c.asset), to: addr(to), amount: word(a.amount), nonce: word(a.nonce), deadline: u64(a.deadline), ...c.parameters,
          credentialGeneration: u64(p.expect.credentialGeneration), guardianGeneration: u64(p.expect.guardianGeneration),
          ...('requestNonce' in p.expect ? { requestNonce: word(p.expect.requestNonce), executableAt: u64(p.expect.executableAt), expiresAt: u64(p.expect.expiresAt), boundGuardianGeneration: u64(p.expect.boundGuardianGeneration) } : {}),
        };
        const value = (name) => {
          if (name === 'seat') return ethers.toBeHex(BigInt(p.seat), 1).slice(2);
          if (name in scalars) return scalars[name];
          const [who, part] = name.split('.');
          if (!PARTS.includes(part)) throw new Error(`${p.id}: no value for field ${name}`);
          const q = bound(who);
          return { ecdsaSigner: addr(q.signer), keyHandle0: addr(q.h0), keyHandle1: addr(q.h1), keyBlobHash0: q.blobHash0, keyBlobHash1: q.blobHash1 }[part];
        };
        const ordered = p.layout.map(([name]) => {
          const v = value(name);
          if (v.length !== offsets[name][1] * 2) throw new Error(`${p.id}: field ${name} is ${v.length / 2} bytes`);
          return [name, v];
        });
        const rebuilt = ordered.map(([, v]) => v).join('');
        if (rebuilt !== plain(message)) throw new Error(`${p.id}/${a.id}: the closure's message is not the layout's concatenation of the fields the plan expects`);
        messages.push({ id: `${p.id}/${a.id}`, profile: p.id, act: a.id, key: p.signer, context, message: plain(message), messageBytes: byteLength(message), messageSha512: sha512Hex(unhex(message)), fields: ordered });
      }
    }
  };

  /** The call of one step: the closure's own messages for the step's arguments, signed as the step says. */
  const build = async (c, s) => {
    // the very bytes of an earlier step of the main line, sent again
    if (s.act === 'replay') {
      if (!c.sent[s.of]) throw new Error(`${c.id}/${s.id}: no step ${s.of} was made on the main line`);
      return c.sent[s.of];
    }
    const ctx = async (getter) => unhex(plain((await call(c.address, c.I, getter, []))[0]));
    const legs = async (message, context, ecdsaBy, pqBy) => {
      const digest = (await call(c.address, c.I, 'ecdsaLegDigest', [message]))[0];
      return [principal(ecdsaBy).ecdsa.sign(digest).serialized, pq(pqBy ?? ecdsaBy, message, context)];
    };
    const seats = (s.seats ?? []).map(([seat]) => seat);
    const quorum = async (fn, args, getter) => {
      const context = await ctx(getter);
      const out = [];
      for (const [seat, ecdsaBy, pqBy] of s.seats) {
        // a step that is refused for its seats before any signature is read may carry none: a seat outside the
        // roster has no message to sign
        if (s.unsigned) out.push('0x', '0x');
        else out.push(...(await legs((await call(c.address, c.I, fn, [seat, ...args]))[0], context, ecdsaBy, pqBy)));
      }
      return out;
    };
    if (s.act === 'spend') {
      const to = synthetic(s.to);
      const message = (await call(c.address, c.I, 'spendMessage', [to, s.amount, s.nonce, s.deadline]))[0];
      return c.I.encodeFunctionData('spend', [to, s.amount, s.nonce, s.deadline, ...(await legs(message, await ctx('CONTEXT_SPEND'), s.ecdsaBy, s.pqBy))]);
    }
    if (s.act === 'recover' || s.act === 'initiateRecovery') {
      const incoming = principal(s.incoming);
      const sigs = await quorum('recoveryApprovalMessage', [tuple(incoming), s.nonce, s.deadline], 'CONTEXT_RECOVER');
      if (s.act === 'recover') {
        const possession = (await call(c.address, c.I, 'recoveryPossessionMessage', [tuple(incoming), s.nonce, s.deadline]))[0];
        sigs.push(...(await legs(possession, await ctx('CONTEXT_RECOVER_POSSESSION'), s.possessionBy ?? s.incoming)));
      }
      return c.I.encodeFunctionData(s.act, [incoming.signer, incoming.handle, s.nonce, s.deadline, seats, sigs]);
    }
    if (s.act === 'rotateGuardians') {
      const roster = s.roster.map(principal);
      const tuples = roster.map(tuple);
      const sigs = await quorum('rosterApprovalMessage', [tuples, s.nonce, s.deadline], 'CONTEXT_ROSTER');
      const context = await ctx('CONTEXT_ROSTER_POSSESSION');
      // each incoming seat proves possession itself, unless the step says who signs in its place: one party for
      // both legs, or a pair, the ECDSA leg's signer and then the ML-DSA-65 leg's
      for (let i = 0; i < roster.length; i++) {
        const [ecdsaBy, pqBy] = [s.rosterBy?.[i] ?? roster[i].name].flat();
        sigs.push(...(await legs((await call(c.address, c.I, 'rosterPossessionMessage', [i, tuples, s.nonce, s.deadline]))[0], context, ecdsaBy, pqBy)));
      }
      return c.I.encodeFunctionData('rotateGuardians', [roster.map((r) => r.signer), roster.map((r) => r.handle), s.nonce, s.deadline, seats, sigs]);
    }
    if (s.act === 'executeRecovery') {
      const message = (await call(c.address, c.I, 'recoveryPossessionMessage', []))[0];
      return c.I.encodeFunctionData('executeRecovery', await legs(message, await ctx('CONTEXT_RECOVER_POSSESSION'), s.ecdsaBy, s.pqBy));
    }
    if (s.act === 'cancelRecoveryByQuorum') {
      return c.I.encodeFunctionData('cancelRecoveryByQuorum', [s.nonce, s.deadline, seats, await quorum('quorumCancelMessage', [s.nonce, s.deadline], 'CONTEXT_CANCEL_QUORUM')]);
    }
    if (s.act === 'cancelRecovery') {
      // the classical refusal: the credential's ECDSA signature alone, over the closure's own message
      const message = (await call(c.address, c.I, 'classicalCancelMessage', [s.nonce, s.deadline]))[0];
      const digest = (await call(c.address, c.I, 'ecdsaLegDigest', [message]))[0];
      return c.I.encodeFunctionData('cancelRecovery', [s.nonce, s.deadline, principal(s.ecdsaBy).ecdsa.sign(digest).serialized]);
    }
    throw new Error(`${c.id}/${s.id}: unknown act ${s.act}`);
  };

  /** The name of the error a call reverts with, or ACCEPT. Only an error the closure itself declares counts: a
   *  built-in Error(string) or Panic is not a named refusal. */
  const ask = async (c, data, blockTag) => {
    try {
      await world.rpc('eth_call', [{ from: world.from, to: c.address, data, gas: ethers.toQuantity(CALL_GAS) }, blockTag]);
      return 'ACCEPT';
    } catch (e) {
      for (const candidate of [e?.data, e?.data?.data, e?.error?.data, e?.cause?.data]) {
        if (typeof candidate !== 'string' || !/^0x[0-9a-fA-F]{8,}$/.test(candidate)) continue;
        const parsed = c.I.parseError(candidate);
        if (parsed && c.I.fragments.some((f) => f.type === 'error' && f.name === parsed.name)) return parsed.name + (parsed.args.length ? `(${[...parsed.args].join(',')})` : '');
      }
      return `UNNAMED: ${String(e?.message ?? e).split('\n')[0].slice(0, 120)}`;
    }
  };

  /**
   * Mine one step at its pinned block time. Whether it was accepted is the receipt's. For a refusal the reason is
   * asked twice and the two must be the same named error: before the transaction, against the pending block, which
   * carries the pinned time; and after it, against the very block the transaction was mined in (a refused
   * transaction changes nothing a closure reads, so the same call in that block meets the same state and time).
   */
  const perform = async (c, s) => {
    const data = await build(c, s);
    await world.rpc('evm_setNextBlockTimestamp', [ethers.toQuantity(BigInt(s.at))]);
    const before = await ask(c, data, 'pending');
    const t = await world.sendTx({ to: c.address, data });
    const block = await world.rpc('eth_getBlockByNumber', [t.receipt.blockNumber, false]);
    const mined = BigInt(block.timestamp);
    if (mined !== BigInt(s.at)) throw new Error(`${c.id}/${s.id}: mined at ${mined}, not at the pinned time ${s.at}`);
    const accepted = t.status === '0x1';
    if (accepted !== (before === 'ACCEPT')) throw new Error(`${c.id}/${s.id}: the transaction was ${accepted ? 'accepted' : 'refused'} but the same call asked first answered ${before}`);
    let outcome = before;
    if (!accepted) {
      const after = await ask(c, data, t.receipt.blockNumber);
      if (after !== before || before.startsWith('UNNAMED')) throw new Error(`${c.id}/${s.id}: refused, but the reason asked before (${before}) is not the reason in the mined block (${after})`);
      outcome = after;
    }
    return { outcome, accepted, data, gasUsed: t.gasUsed, calldataBytes: byteLength(data), minedAt: mined.toString(), blockNumber: Number(t.receipt.blockNumber), transactionSha512: sha512Hex(unhex(t.hash)) };
  };

  /** The model's move for an accepted step: who is the credential, who sits where, which request is recorded. */
  const advance = (c, s) => {
    const m = c.model;
    if (s.act === 'spend') {
      m.spendNonce += 1;
      m.balance = (BigInt(m.balance) - BigInt(s.amount)).toString();
    } else if (s.act === 'cancelRecovery') {
      // counted, and accounted in seconds of the request it ends; the guardians' nonce is not touched
      m.cancelNonce += 1;
      m.challengesUsed += 1;
      m.classicalCancellationSecondsUsed = (BigInt(m.classicalCancellationSecondsUsed) + BigInt(s.at) - BigInt(m.request.initiatedAt)).toString();
      m.request = null;
      return;
    } else m.guardianNonce += s.act === 'executeRecovery' ? 0 : 1;
    if (s.act === 'recover') {
      m.credential = s.incoming;
      m.credentialGeneration += 1;
    } else if (s.act === 'rotateGuardians') {
      m.roster = [...s.roster];
      m.guardianGeneration += 1;
    } else if (s.act === 'initiateRecovery') {
      const executableAt = BigInt(s.at) + BigInt(c.plan.parameters.recoveryDelay.value);
      m.request = { incoming: s.incoming, requestNonce: s.nonce, initiatedAt: s.at, executableAt: executableAt.toString(), expiresAt: (executableAt + BigInt(c.plan.parameters.recoveryExpiry.value)).toString(), boundGuardianGeneration: String(m.guardianGeneration) };
    } else if (s.act === 'executeRecovery') {
      m.credential = m.request.incoming;
      m.credentialGeneration += 1;
      m.request = null;
      // the one place the classical count returns to zero
      m.challengesUsed = 0;
      m.classicalCancellationSecondsUsed = '0';
    } else if (s.act === 'cancelRecoveryByQuorum') {
      m.request = null;
    }
  };

  /** What the closure reports, read through its getters, against the model: after every step and every discarded
   *  trial. Returned as two things kept apart: what the closure reported, and what the model holds. */
  const readBack = async (c) => {
    const m = c.model;
    const reports = {
      credentialGeneration: (await call(c.address, c.I, 'credentialGeneration', []))[0].toString(),
      guardianGeneration: (await call(c.address, c.I, 'guardianGeneration', []))[0].toString(),
      spendNonce: (await call(c.address, c.I, 'spendNonce', []))[0].toString(),
      guardianNonce: (await call(c.address, c.I, 'guardianNonce', []))[0].toString(),
      credentialIsTheModels: same(await call(c.address, c.I, 'credential', []), principal(m.credential)),
      rosterIsTheModels: (await call(c.address, c.I, 'guardianRoster', []))[0].every((g, i) => same(g, principal(m.roster[i]))),
    };
    let holds = reports.credentialGeneration === String(m.credentialGeneration) && reports.guardianGeneration === String(m.guardianGeneration) && reports.spendNonce === String(m.spendNonce) && reports.guardianNonce === String(m.guardianNonce) && reports.credentialIsTheModels && reports.rosterIsTheModels;
    if (c.plan.requestGetter) {
      // the recorded request, field by field: its window is the model's, computed from the pinned time
      const r = await call(c.address, c.I, c.plan.requestGetter, []);
      reports.request = r.active ? { incomingIsTheModels: m.request !== null && same(r.incoming, principal(m.request.incoming)), initiatedAt: r.initiatedAt.toString(), executableAt: r.executableAt.toString(), expiresAt: r.expiresAt.toString(), boundGuardianGeneration: r.boundGuardianGeneration.toString(), requestNonce: r.nonce.toString() } : null;
      const q = reports.request;
      holds &&= (q === null) === (m.request === null) && (q === null || (q.incomingIsTheModels && ['initiatedAt', 'executableAt', 'expiresAt', 'boundGuardianGeneration', 'requestNonce'].every((f) => q[f] === String(m.request[f]))));
    }
    if (c.plan.observe) {
      // what a plan asks to be watched as well: the asset the closure holds, and the counters the plan names
      reports.assetBalance = BigInt(await world.rpc('eth_call', [{ to: c.asset, data: `0x70a08231${word(c.address)}` }, 'latest'])).toString();
      holds &&= reports.assetBalance === String(m.balance);
      for (const getter of c.plan.observe) {
        reports[getter] = (await call(c.address, c.I, getter, []))[0].toString();
        holds &&= reports[getter] === String(m[getter]);
      }
      if (c.plan.boundGetter) {
        // the bound the closure itself reports for the seconds of classical cancellation, beside the plan's arithmetic
        const q = c.plan.parameters;
        reports[c.plan.boundGetter] = (await call(c.address, c.I, c.plan.boundGetter, []))[0].toString();
        holds &&= reports[c.plan.boundGetter] === (BigInt(q.challengeLimit.value) * (BigInt(q.recoveryDelay.value) + BigInt(q.recoveryExpiry.value))).toString();
      }
    }
    if (!holds) throw new Error(`${c.id}: the closure's state is not the model's: ${JSON.stringify(reports)} against ${JSON.stringify(m)}`);
    return { closureReports: reports, model: { credential: m.credential, roster: [...m.roster], request: m.request ? { ...m.request } : null } };
  };

  /** The SHA-512 of the closure's first storage slots, as many as the plan says: a refused call must leave it as it
   *  was, and an accepted one must not. */
  const storageDigest = async (c) => {
    const slots = [];
    for (let i = 0; i < Number(plan.storageSlots); i++) slots.push(plain(await world.rpc('eth_getStorageAt', [c.address, ethers.toQuantity(i), 'latest'])).padStart(64, '0'));
    return sha512Hex(unhex(`0x${slots.join('')}`));
  };

  // the first block mined must carry the time the plan pins for it
  const firstBlockTime = BigInt((await world.rpc('eth_getBlockByNumber', ['0x1', false])).timestamp).toString();
  if (firstBlockTime !== String(plan.firstBlockTime)) throw new Error(`the first block was mined at ${firstBlockTime}, not at the pinned ${plan.firstBlockTime}`);

  for (const pc of plan.closures) {
    const root = roots[pc.commit];
    const aC = compileVault(root, `${pc.dir}/${pc.assetFile}`, pc.asset);
    const cC = compileVault(root, `${pc.dir}/${pc.contractFile}`, pc.contract);
    const asset = await world.deploy(aC.bytecode);
    const resolve = (t) => {
      if (Array.isArray(t)) return t.map(resolve);
      if (t === '$asset') return asset.address;
      if (t === '$verifier') return verifier.address;
      if (t.startsWith('signer:')) return principal(t.slice(7)).signer;
      if (t.startsWith('handle:')) return principal(t.slice(7)).handle;
      if (t.startsWith('uint:')) return t.slice(5);
      if (t.startsWith('parameter:')) return pc.parameters[t.slice(10)].value;
      throw new Error(`${pc.id}: unknown constructor argument ${t}`);
    };
    const I = new ethers.Interface(cC.abi);
    const closure = await world.deploy(cC.bytecode + plain(I.encodeDeploy(pc.constructor.map(resolve))));
    note(`${pc.contract}-asset`, aC, asset);
    note(pc.contract, cC, closure);
    // the mock asset credits the closure, so that an accepted spend has something to move
    const A = new ethers.Interface(aC.abi);
    const minted = await world.sendTx({ to: asset.address, data: A.encodeFunctionData('mint', [closure.address, pc.mint]) });
    if (minted.status !== '0x1') throw new Error(`${pc.id}: the mock asset refused to mint`);
    const measured = JSON.parse(readFileSync(join(root, pc.dir, 'MEASUREMENTS.json'), 'utf8'));
    const parameters = {};
    for (const [field, q] of Object.entries(pc.parameters ?? {})) {
      const got = (await call(closure.address, I, q.getter, []))[0];
      if (got !== BigInt(q.value)) throw new Error(`${pc.id}: ${field} is ${got} on chain, the plan says ${q.value}`);
      parameters[field] = u64(q.value);
    }
    for (const q of Object.values(principals)) {
      if (!same((await call(closure.address, I, pc.principalGetter, [q.signer, q.handle]))[0], q)) throw new Error(`${pc.id}: the closure derives another principal for ${q.name}`);
    }
    const c = { id: pc.id, contract: pc.contract, I, address: closure.address, asset: asset.address, runtimeBytes: closure.runtimeBytes, vaultRecordedRuntimeBytes: measured.limits.closureRuntimeBytes, vaultMeasurements: measured, source: pc.commit, parameters, plan: pc,
      sent: {},
      model: { credential: pc.initial.credential, roster: [...pc.initial.roster], credentialGeneration: 0, guardianGeneration: 0, spendNonce: 0, guardianNonce: 0, request: null, balance: pc.mint, cancelNonce: 0, challengesUsed: 0, classicalCancellationSecondsUsed: '0' } };
    closures[pc.contract] = c;
    await readBack(c);

    // the script: the main line moves the closure on; a trial is made on a snapshot and discarded
    for (const s of pc.script) {
      let snapshot = null;
      if (s.trial) snapshot = await world.rpc('evm_snapshot', []);
      const row0 = {};
      const storageBefore = plan.storageSlots ? await storageDigest(c) : null;
      const r = await perform(c, s);
      if (storageBefore !== null) {
        // a refused call leaves the closure's storage as it was; an accepted one does not
        row0.storageUnchanged = (await storageDigest(c)) === storageBefore;
        if (row0.storageUnchanged === r.accepted) throw new Error(`${pc.id}/${s.id}: ${r.accepted ? 'accepted, and the storage read is as before' : 'refused, and the storage read has changed'}`);
      }
      if (r.outcome !== s.expect) throw new Error(`${pc.id}/${s.id}: expected ${s.expect}, observed ${r.outcome}`);
      const row = { closure: pc.id, id: s.id, act: s.act, trial: s.trial === true, what: s.what, at: s.at, minedAt: r.minedAt, blockNumber: r.blockNumber, transactionSha512: r.transactionSha512, expect: s.expect, outcome: r.outcome, gasUsed: r.gasUsed, calldataBytes: r.calldataBytes, ...row0 };
      if (s.trial) {
        // a refused trial: the closure's state is read before the snapshot is restored, and must be the model's still
        if (!r.accepted && plan.storageSlots) row.afterRefusal = (await readBack(c)).closureReports;
        if (r.accepted) {
          // an accepted trial: what it did is read before the snapshot is restored, against the model moved on a copy
          const kept = c.model;
          c.model = structuredClone(kept);
          advance(c, s);
          row.afterTrial = (await readBack(c)).closureReports;
          c.model = kept;
          // a trial may keep its calldata: signed for the state it was made in, to be sent again in a later one
          if (s.keep) c.sent[s.id] = r.data;
        }
        if (!(await world.rpc('evm_revert', [snapshot]))) throw new Error(`${pc.id}/${s.id}: the snapshot could not be restored`);
        row.restored = (await readBack(c)).closureReports;
      } else {
        if (!r.accepted) throw new Error(`${pc.id}/${s.id}: a step of the main line was refused`);
        advance(c, s);
        c.sent[s.id] = r.data;
        row.after = await readBack(c);
        await readProfiles(c, `${pc.id}:${s.id}`);
      }
      transitions.push(row);
    }
  }
  // what a plan quotes from the pinned sources: each quotation is looked for, as written, on one line of its file.
  // A plan may also state that a text is on no line of a file; the runner records what it finds either way.
  const statements = (plan.statements ?? []).map((q) => {
    const lines = readFileSync(join(roots[q.commit], q.file), 'utf8').split(/\r?\n/);
    return { id: q.id, commit: q.commit, file: q.file, text: q.text, ...(q.absent ? { statedAbsent: true } : {}), found: lines.some((ln) => ln.includes(q.text)) };
  });
  const order = Object.fromEntries(plan.profiles.map((q, i) => [q.id, i]));
  if (profiles.length !== plan.profiles.length) throw new Error('a profile names a stage that the scripts never reach');
  profiles.sort((x, y) => order[x.id] - order[y.id]);
  messages.sort((x, y) => order[x.profile] - order[y.profile]);
  const signers = Object.fromEntries(Object.values(principals).map((q) => [q.name, q.signer]));
  return { signers, closures, profiles, messages, requests: {}, transitions, firstBlockTime, ...(plan.statements ? { statements } : {}), principals: Object.fromEntries(Object.values(principals).map((q) => [q.name, { key: q.key, ecdsaSigner: q.signer }])) };
}
