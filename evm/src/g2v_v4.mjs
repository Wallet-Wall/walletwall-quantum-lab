// Gen-2 verifier conformance, plan version 4: the lifecycle of the verifier itself. The closures of the earlier plans
// are born over one verifier and keep it. The two closures read here can change it: one replaces a verifier that
// answers, on the credential's word; the other replaces one that has stopped answering, through a delayed recovery
// approved by the guardians. So a plan of this version states, beside what version 3 states:
//   - several verifiers, by name: further deployments of the build under test (over the same helper: the same code at
//     another address; over another helper: other code), stand-ins given as runtime bytes (one that reverts, one that
//     answers true to everything, ...), fixtures compiled from the pinned Vault sources, and an address with no code;
//   - several closures of one contract, each born with its own verifier, eligible set and parameters;
//   - for every step, which verifier it names, whose handle it offers, who signs each leg and over what.
// As in version 3 a step is mined at a pinned block time; the main line moves a closure on and a trial is made on a
// snapshot that is then discarded. The expected fields of every message come from the plan and from the chain, never
// from a closure's encoder, and the runner holds every closure to its own model after every step: who is the
// credential, which verifier is in place and at which generation, which verifiers are retired, which request is
// recorded and which verifier it names.
//
// Keys are deposited once, at the first deployment. A handle names two blobs of code; nothing here publishes a key
// again unless the plan asks for one (`republished`), and then it is a second handle for the same key.
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { ethers } from 'ethers';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { ascii, byteLength, hex, sha512Hex, unhex, with0x } from './lib.mjs';
import { addr, keccakPlain, plain, u64, word } from './g2v_build.mjs';
import { fieldOffsets } from './g2v_rules.mjs';

const PARTS = ['ecdsaSigner', 'keyHandle0', 'keyHandle1', 'keyBlobHash0', 'keyBlobHash1'];
const CALL_GAS = 16_777_216;
const ZERO32 = `0x${'00'.repeat(32)}`;
/** The getters of the two eligible code hashes, by kind of closure. */
const ELIGIBLE = { verifier: ['admissibleVerifierCodeHash0', 'admissibleVerifierCodeHash1'], verifierRecovery: ['eligibleVerifierCodeHash0', 'eligibleVerifierCodeHash1'] };

export async function closuresAndMessagesV4({ plan, roots, world, call, codeHash, note, keys, verifier, compileVault, synthetic, lifecycle }) {
  const principals = {};
  for (const [name, keyId] of Object.entries(plan.principals)) {
    const k = keys[keyId];
    if (!k) throw new Error(`principal ${name}: no key ${keyId}`);
    // a secp256k1 key derived from a public label: it signs the ECDSA leg of the scripted steps
    const ecdsa = new ethers.SigningKey('0x' + keccakPlain(ascii(`${plan.labels.address}ecdsa-key/${name}`)));
    principals[name] = { name, key: keyId, ecdsa, signer: ethers.computeAddress(ecdsa.publicKey).toLowerCase(), handle: k.handle, h0: k.h0, h1: k.h1, blobHash0: k.blobHash0, blobHash1: k.blobHash1, secretKey: k.secretKey };
  }
  const principal = (name) => {
    if (!principals[name]) throw new Error(`no principal ${name}`);
    return principals[name];
  };
  const tuple = (p) => [p.signer, p.h0, p.h1, '0x' + p.blobHash0, '0x' + p.blobHash1];
  const lower = (xs) => JSON.stringify([...xs].map((x) => String(x).toLowerCase()));
  /** Who a closure names, found among the plan's parties by all five parts; a party the plan does not know is unknown. */
  const whoIs = (got) => Object.values(principals).find((p) => lower(got) === lower(tuple(p)))?.name ?? 'unknown';

  // ---- the known answer: one signature by a key that holds no place, over a fixed message, committed by its hash
  const KA = plan.knownAnswer;
  const kaSign = (text) => ml_dsa65.sign(ascii(text), keys[KA.key].secretKey, { context: ascii(KA.context), extraEntropy: false });
  const committed = kaSign(KA.message);
  // the closure's own damage: one bit of the middle byte
  const damaged = Uint8Array.from(committed);
  damaged[Math.floor(damaged.length / 2)] ^= 0x01;
  const answers = { committed: hex(committed), damaged: hex(damaged), another: hex(kaSign(`${KA.message}/another`)), empty: '' };
  const commitmentOf = (name) => '0x' + keccakPlain(unhex(answers[name]));

  // ---- the verifiers, in the plan's order
  const verifiers = {};
  const helpers = { primary: lifecycle.helper.address };
  const compiled = new Map();
  const compileOnce = (root, unit, contract) => {
    const key = `${root}\n${unit}\n${contract}`;
    if (!compiled.has(key)) compiled.set(key, compileVault(root, unit, contract));
    return compiled.get(key);
  };
  const fixtures = Object.fromEntries((plan.vault.fixtures ?? []).map((f) => [f.id, compileOnce(roots[f.commit], f.file, f.contract)]));
  for (const v of plan.verifiers) {
    let d;
    const extra = {};
    if (v.kind === 'primary') d = verifier;
    else if (v.kind === 'build') {
      if (!helpers[v.helper]) {
        const h = await lifecycle.deployHelper();
        helpers[v.helper] = h.address;
        note(`keccak-helper-${v.helper}`, null, h);
      }
      d = await lifecycle.deployBuild(helpers[v.helper]);
      note(`verifier-${v.id}`, lifecycle.build, d);
    } else if (v.kind === 'raw') {
      d = await world.deploy(world.rawInitcode(v.runtime));
      note(`verifier-${v.id}`, null, d);
    } else if (v.kind === 'fixture') {
      const f = fixtures[v.fixture];
      const I = new ethers.Interface(f.abi);
      const arg = (t) => {
        if (t.startsWith('verifier:')) return verifiers[t.slice(9)].address;
        if (t.startsWith('commitment:')) return commitmentOf(t.slice(11));
        throw new Error(`verifier ${v.id}: unknown fixture argument ${t}`);
      };
      d = await world.deploy(f.bytecode + plain(I.encodeDeploy(v.args.map(arg))));
      note(`verifier-${v.id}`, f, d);
      extra.interface = I;
    } else if (v.kind === 'absent') d = { address: synthetic(`absent-verifier/${v.id}`), code: '0x', runtimeBytes: 0 };
    else throw new Error(`verifier ${v.id}: unknown kind ${v.kind}`);
    if (v.kind === 'absent' && (await world.rpc('eth_getCode', [d.address, 'latest'])) !== '0x') throw new Error(`verifier ${v.id}: the address meant to hold no code holds some`);
    verifiers[v.id] = { id: v.id, kind: v.kind, address: d.address.toLowerCase(), codeHash: v.kind === 'absent' ? '' : await codeHash(d.address), runtimeBytes: d.runtimeBytes, runtimeSha512: v.kind === 'absent' ? '' : sha512Hex(unhex(d.code)), ...(v.helper ? { helper: v.helper } : {}), ...extra };
  }
  const verifierOf = (id) => {
    if (!verifiers[id]) throw new Error(`no verifier ${id}`);
    return verifiers[id];
  };
  const whichVerifier = (address) => Object.values(verifiers).find((v) => v.address === String(address).toLowerCase())?.id ?? 'unknown';
  // what the plan says of the deployments is held to the chain: the same code as the first where it says so, other
  // code where it says so, and for a build the first build's runtime with only the helper's address changed
  const first = verifierOf(plan.verifiers.find((v) => v.kind === 'primary').id);
  for (const v of plan.verifiers) {
    const got = verifiers[v.id];
    if (v.kind === 'build') {
      const sameHelper = v.helper === 'primary';
      if ((got.codeHash === first.codeHash) !== sameHelper) throw new Error(`verifier ${v.id}: a build over ${sameHelper ? 'the same helper has other code' : 'another helper has the same code'}`);
      const code = plain(await world.rpc('eth_getCode', [got.address, 'latest']));
      if (code !== lifecycle.runtimeOver(helpers[v.helper])) throw new Error(`verifier ${v.id}: its code is not the build under test over its helper`);
    } else if (v.kind !== 'primary' && got.codeHash === first.codeHash) throw new Error(`verifier ${v.id}: a stand-in has the code of the build under test`);
  }
  // a key published a second time, at another deployment: another handle, the same key
  const republished = {};
  for (const [name, r] of Object.entries(plan.republished ?? {})) {
    const base = principal(r.of);
    if (principals[name]) throw new Error(`republished ${name}: the name is a principal's`);
    const k = await lifecycle.publish(keys[base.key].publicKey, verifierOf(r.at).address);
    principals[name] = { ...base, name, handle: k.handle, h0: k.h0, h1: k.h1, blobHash0: k.blobHash0, blobHash1: k.blobHash1 };
    republished[name] = { of: r.of, key: base.key, publishedAt: r.at, handle: plain(k.handle), blobCodeHash0: k.blobHash0, blobCodeHash1: k.blobHash1, sameBlobCode: k.blobHash0 === base.blobHash0 && k.blobHash1 === base.blobHash1, otherHandle: plain(k.handle) !== plain(base.handle), setKeyGas: k.setKeyGas };
    if (!republished[name].sameBlobCode || !republished[name].otherHandle) throw new Error(`republished ${name}: a second publication must give another handle to blobs of the same code`);
  }
  const pq = (who, message, context) => with0x(hex(ml_dsa65.sign(unhex(message), principal(who).secretKey, { context, extraEntropy: false })));

  const closures = {};
  const transitions = [];
  const profiles = [];
  const messages = [];
  /** Which fixtures answer: flipped by a step of the main line, and by nothing else. */
  const switches = Object.fromEntries(plan.verifiers.filter((v) => v.switchable).map((v) => [v.id, v.initially]));

  /** The messages of every profile read at `stage`, each against the fields the plan expects there. */
  const readProfiles = async (c, stage) => {
    for (const p of plan.profiles.filter((q) => q.closure === c.id && q.stage === stage)) {
      const m = c.model;
      const context = plain((await call(c.address, c.I, p.contextGetter, []))[0]);
      // a message with no head (the known answer: a fixed text, naming no closure and no party) has no type and no role
      const type = p.headless ? '' : plain((await call(c.address, c.I, p.typeGetter, []))[0]);
      const role = p.headless ? '' : plain((await call(c.address, c.I, p.roleGetter, []))[0]);
      const checks = { contextEqual: context === hex(ascii(p.context)), ...(p.headless ? {} : { typeEqual: type === keccakPlain(ascii(p.typeString)), roleEqual: role === keccakPlain(ascii(p.roleString)) }) };
      if (!Object.values(checks).every(Boolean)) throw new Error(`${p.id}: the closure's constants are not the plan's: ${JSON.stringify(checks)}`);
      const bound = (roleName) => principal(p.bind[roleName] ?? '');
      const named = (roleName) => verifierOf(p.verifiers[roleName] ?? '');
      // the plan's expectations of this stage against the runner's model: a plan that expects another state is refused
      if (principal(p.bind.signer).key !== p.signer) throw new Error(`${p.id}: the signing principal's key is not the profile's signer`);
      if (!p.headless) {
      if (p.bind.credential && p.bind.credential !== m.credential) throw new Error(`${p.id}: the plan expects credential ${p.bind.credential}, the model holds ${m.credential}`);
      if (p.roleString.endsWith('.Credential') && p.head === 'inPlace' && p.bind.signer !== m.credential) throw new Error(`${p.id}: the plan's signer is not the credential the model holds`);
      if (p.seat !== undefined && p.bind.signer !== m.roster[Number(p.seat)]) throw new Error(`${p.id}: the plan's signer is not the guardian the model seats in ${p.seat}`);
      // which verifier the head names, and at which generation: the one in place, the incoming one at the next
      // generation, or the one the recorded request names
      const replacing = p.head === 'incoming' || (p.head === 'request' && m.request?.replacesVerifier === true);
      const headVerifier = p.head === 'request' ? m.request?.verifier : p.head === 'inPlace' ? m.verifier : p.verifiers.verifier;
      if (p.verifiers.verifier !== headVerifier) throw new Error(`${p.id}: the plan's head names verifier ${p.verifiers.verifier}, the model says ${headVerifier}`);
      if (p.head === 'incoming' && p.verifiers.verifier === m.verifier) throw new Error(`${p.id}: an incoming verifier is another than the one in place`);
      if (p.verifiers.verifierInPlace !== undefined && p.verifiers.verifierInPlace !== m.verifier) throw new Error(`${p.id}: the plan expects verifier ${p.verifiers.verifierInPlace} in place, the model holds ${m.verifier}`);
      if (p.expect.verifierGeneration !== String(m.verifierGeneration + (replacing ? 1 : 0))) throw new Error(`${p.id}: the plan expects verifier generation ${p.expect.verifierGeneration}, the model gives ${m.verifierGeneration + (replacing ? 1 : 0)}`);
      if ('credentialGeneration' in p.expect && p.expect.credentialGeneration !== String(m.credentialGeneration)) throw new Error(`${p.id}: the plan expects credential generation ${p.expect.credentialGeneration}, the model holds ${m.credentialGeneration}`);
      for (const f of ['requestNonce', 'executableAt', 'expiresAt']) if (f in p.expect && String(m.request?.[f]) !== p.expect[f]) throw new Error(`${p.id}: the plan expects ${f} ${p.expect[f]}, the model holds ${m.request?.[f]}`);
      if ('requestNonce' in p.expect && p.roleString.endsWith('.IncomingCredential') && p.bind.signer !== m.request?.incoming) throw new Error(`${p.id}: the plan's signer is not the incoming credential of the recorded request`);
      }
      profiles.push({ id: p.id, source: p.source, contract: p.contract, closure: c.id, stage, context, contextBytes: context.length / 2, messageType: type, role, signerPrincipal: p.bind.signer, bind: p.bind, verifiers: p.verifiers, ...(p.headless ? { headless: true } : { head: p.head }), expect: p.expect, ...checks });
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
          if (t.startsWith('handle:')) return bound(t.slice(7)).handle;
          if (t.startsWith('verifier:')) return named(t.slice(9)).address;
          throw new Error(`${p.id}: unknown argument ${t}`);
        };
        const message = (await call(c.address, c.I, p.messageFunction, p.args.map(arg)))[0];
        const scalars = {
          messageType: type, role, chainId: word(world.chainId), closure: addr(c.address), closureCodeHash: await codeHash(c.address),
          asset: addr(c.asset), to: addr(to), amount: word(a.amount), nonce: word(a.nonce), deadline: u64(a.deadline), ...c.parameters,
          ...(p.headless ? { knownAnswerText: hex(ascii(KA.message)) } : { verifierGeneration: u64(p.expect.verifierGeneration) }),
          ...('credentialGeneration' in p.expect ? { credentialGeneration: u64(p.expect.credentialGeneration) } : {}),
          ...('requestNonce' in p.expect ? { requestNonce: word(p.expect.requestNonce) } : {}),
          ...('executableAt' in p.expect ? { executableAt: u64(p.expect.executableAt), expiresAt: u64(p.expect.expiresAt) } : {}),
        };
        // a verifier a message names: its address, and the hash of the code found there now, read by the runner
        for (const roleName of Object.keys(p.verifiers)) {
          scalars[roleName] = addr(named(roleName).address);
          scalars[`${roleName}CodeHash`] = await codeHash(named(roleName).address);
        }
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

  /**
   * The call of one step. Where a step signs, its ECDSA leg is made over the closure's own message for the call as sent. The
   * ML-DSA-65 legs are made over that message too, unless the step says otherwise: over the message for another
   * verifier, another incoming credential, another kind of recovery or another closure (`signedFor`); taken from an
   * earlier step that kept them (`pqFrom`); or left out (`omit`, `unsigned`). The messages of scripted calls are the
   * closure's own: what is rebuilt without its encoder is the message of each profile, read at its stage.
   */
  const build = async (c, s) => {
    if (s.act === 'replay') {
      if (!c.kept[s.of]) throw new Error(`${c.id}/${s.id}: no step ${s.of} was kept`);
      return { to: c.address, data: c.kept[s.of].data, pq: c.kept[s.of].pq };
    }
    if (s.act === 'switch') {
      const v = verifierOf(s.fixture);
      return { to: v.address, data: v.interface.encodeFunctionData('set', [s.to === 'on']), pq: [] };
    }
    const m = c.model;
    const omit = new Set(s.unsigned ? ['ecdsa', 'pq', 'continuity'] : (s.omit ?? []));
    const forC = s.signedFor?.closure ? closures[s.signedFor.closure] : c;
    if (!forC) throw new Error(`${c.id}/${s.id}: no closure ${s.signedFor.closure} to sign for`);
    const taken = s.pqFrom ? [...(c.kept[s.pqFrom]?.pq ?? [])] : null;
    if (s.pqFrom && !c.kept[s.pqFrom]) throw new Error(`${c.id}/${s.id}: no step ${s.pqFrom} was kept`);
    const made = [];
    const context = async (getter) => unhex(plain((await call(c.address, c.I, getter, []))[0]));
    const read = async (from, fn, args) => (await call(from.address, from.I, fn, args))[0];
    const ecdsaLeg = async (message, by) => (omit.has('ecdsa') ? '0x' : principal(by).ecdsa.sign((await call(c.address, c.I, 'ecdsaLegDigest', [message]))[0]).serialized);
    const pqLeg = (which, by, message, ctx) => {
      const sig = taken ? taken.shift() : omit.has(which) ? '0x' : pq(by, message, ctx);
      if (sig === undefined) throw new Error(`${c.id}/${s.id}: the step ${s.pqFrom} kept fewer signatures than this one needs`);
      made.push(sig);
      return sig;
    };
    const done = (data) => ({ to: c.address, data, pq: made });
    const seats = (s.seats ?? []).map(([seat]) => seat);
    /** Two approving seats, each with both legs: `fn(seat, ...args)` is the message of the call, `pqFn(seat, ...pqArgs)` the one the ML-DSA-65 leg is made over. */
    const quorum = async (fn, args, getter, pqFn = fn, pqArgs = args, pqGetter = getter) => {
      const out = [];
      for (const [seat, ecdsaBy, pqBy] of s.seats) {
        // a step that is refused for its seats before any signature is read may carry none: a seat outside the
        // roster has no message to sign
        if (s.unsigned) {
          out.push('0x', pqLeg('pq', ecdsaBy, '0x', new Uint8Array(0)));
          continue;
        }
        const message = await read(c, fn, [seat, ...args]);
        out.push(await ecdsaLeg(message, ecdsaBy), pqLeg('pq', pqBy ?? ecdsaBy, await read(forC, pqFn, [seat, ...pqArgs]), await context(pqGetter)));
      }
      return out;
    };
    if (s.act === 'spend') {
      const args = [synthetic(s.to), s.amount, s.nonce, s.deadline];
      const message = await read(c, 'spendMessage', args);
      return done(c.I.encodeFunctionData('spend', [...args, await ecdsaLeg(message, s.ecdsaBy), pqLeg('pq', s.pqBy ?? s.ecdsaBy, await read(forC, 'spendMessage', args), await context('CONTEXT_SPEND'))]));
    }
    if (s.act === 'replaceVerifier') {
      const handle = principal(s.handle ?? m.credential).handle;
      const args = [verifierOf(s.incomingVerifier).address, handle, s.nonce, s.deadline];
      const forArgs = [verifierOf(s.signedFor?.incomingVerifier ?? s.incomingVerifier).address, handle, s.nonce, s.deadline];
      const message = await read(c, 'replacementMessage', args);
      const e = await ecdsaLeg(message, s.ecdsaBy);
      const p = pqLeg('pq', s.pqBy ?? s.ecdsaBy, await read(forC, 'replacementMessage', forArgs), await context('CONTEXT_REPLACE'));
      // the continuity leg, for the incoming verifier: by the credential over the continuity message, unless the step
      // offers the authorization in its place, signs the right message under the other context, or names another signer
      let cont;
      if (s.continuity === 'authorization' && !taken) made.push((cont = p));
      else {
        // the continuity message may be made for another incoming verifier than the authorization names (`continuityFor`)
        const contArgs = s.continuityFor ? [verifierOf(s.continuityFor.incomingVerifier).address, handle, s.nonce, s.deadline] : forArgs;
        cont = pqLeg('continuity', s.continuityBy ?? m.credential, await read(forC, 'continuityMessage', contArgs), await context(s.continuity === 'replace-context' ? 'CONTEXT_REPLACE' : 'CONTEXT_CONTINUITY'));
      }
      return done(c.I.encodeFunctionData('replaceVerifier', [...args, [e, p, cont]]));
    }
    if (s.act === 'initiateRecovery') {
      const incoming = principal(s.incoming);
      const sigs = await quorum('recoveryApprovalMessage', [tuple(incoming), s.nonce, s.deadline], 'CONTEXT_RECOVER');
      return done(c.I.encodeFunctionData('initiateRecovery', [incoming.signer, incoming.handle, s.nonce, s.deadline, seats, sigs]));
    }
    if (s.act === 'initiateVerifierRecovery') {
      const incoming = principal(s.incoming);
      const to = verifierOf(s.incomingVerifier).address;
      const forIncoming = tuple(principal(s.signedFor?.incoming ?? s.incoming));
      const forTo = verifierOf(s.signedFor?.incomingVerifier ?? s.incomingVerifier).address;
      const ordinary = s.signedFor?.ordinary === true;
      const sigs = await quorum(
        'verifierRecoveryApprovalMessage', [tuple(incoming), to, s.nonce, s.deadline], 'CONTEXT_VERIFIER_RECOVER',
        ordinary ? 'recoveryApprovalMessage' : 'verifierRecoveryApprovalMessage', ordinary ? [forIncoming, s.nonce, s.deadline] : [forIncoming, forTo, s.nonce, s.deadline], ordinary ? 'CONTEXT_RECOVER' : 'CONTEXT_VERIFIER_RECOVER',
      );
      return done(c.I.encodeFunctionData('initiateVerifierRecovery', [incoming.signer, incoming.handle, to, with0x(answers[s.knownAnswer ?? 'committed']), s.nonce, s.deadline, seats, sigs]));
    }
    if (s.act === 'executeRecovery') {
      const message = await read(c, 'recoveryPossessionMessage', []);
      return done(c.I.encodeFunctionData('executeRecovery', [await ecdsaLeg(message, s.ecdsaBy), pqLeg('pq', s.pqBy ?? s.ecdsaBy, message, await context('CONTEXT_RECOVER_POSSESSION'))]));
    }
    if (s.act === 'cancelRecoveryByQuorum') {
      return done(c.I.encodeFunctionData('cancelRecoveryByQuorum', [s.nonce, s.deadline, seats, await quorum('quorumCancelMessage', [s.nonce, s.deadline], 'CONTEXT_CANCEL_QUORUM')]));
    }
    if (s.act === 'cancelRecovery') {
      // the classical refusal: the credential's ECDSA signature alone, over the closure's own message
      return done(c.I.encodeFunctionData('cancelRecovery', [s.nonce, s.deadline, await ecdsaLeg(await read(c, 'classicalCancelMessage', [s.nonce, s.deadline]), s.ecdsaBy)]));
    }
    throw new Error(`${c.id}/${s.id}: unknown act ${s.act}`);
  };

  /** The name of the error a call reverts with, or ACCEPT. Only an error the closure itself declares counts. */
  const ask = async (c, data, blockTag, gas) => {
    try {
      await world.rpc('eth_call', [{ from: world.from, to: c.address, data, gas: ethers.toQuantity(gas) }, blockTag]);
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

  /** Mine one step at its pinned block time, under the gas limit it states or the cap. As in version 3, a refusal's
   *  reason is asked before the transaction and again in the block it was mined in, and the two must agree. */
  const perform = async (c, s) => {
    const { to, data, pq: legs } = await build(c, s);
    const gas = s.gas === undefined ? CALL_GAS : Number(s.gas);
    await world.rpc('evm_setNextBlockTimestamp', [ethers.toQuantity(BigInt(s.at))]);
    const before = s.act === 'switch' ? 'ACCEPT' : await ask(c, data, 'pending', gas);
    const t = await world.sendTx({ to, data, gas });
    const block = await world.rpc('eth_getBlockByNumber', [t.receipt.blockNumber, false]);
    const mined = BigInt(block.timestamp);
    if (mined !== BigInt(s.at)) throw new Error(`${c.id}/${s.id}: mined at ${mined}, not at the pinned time ${s.at}`);
    const accepted = t.status === '0x1';
    if (accepted !== (before === 'ACCEPT')) throw new Error(`${c.id}/${s.id}: the transaction was ${accepted ? 'accepted' : 'refused'} but the same call asked first answered ${before}`);
    let outcome = before;
    if (!accepted) {
      const after = await ask(c, data, t.receipt.blockNumber, gas);
      if (after !== before || before.startsWith('UNNAMED')) throw new Error(`${c.id}/${s.id}: refused, but the reason asked before (${before}) is not the reason in the mined block (${after})`);
      outcome = after;
    }
    return { outcome, accepted, data, legs, gasUsed: t.gasUsed, gasLimit: gas, calldataBytes: byteLength(data), minedAt: mined.toString(), blockNumber: Number(t.receipt.blockNumber), transactionSha512: sha512Hex(unhex(t.hash)) };
  };

  /** The model's move for an accepted step. */
  const advance = (c, s) => {
    // a call sent again moves the model as the step it was kept from, at the time it is sent again
    if (s.act === 'replay') return advance(c, { ...c.kept[s.of].step, at: s.at });
    const m = c.model;
    const window = () => {
      const executableAt = BigInt(s.at) + BigInt(c.plan.parameters.recoveryDelay.value);
      return { requestNonce: s.nonce, initiatedAt: s.at, executableAt: executableAt.toString(), expiresAt: (executableAt + BigInt(c.plan.parameters.recoveryExpiry.value)).toString() };
    };
    if (s.act === 'switch') switches[s.fixture] = s.to;
    else if (s.act === 'spend') {
      m.spendNonce += 1;
      m.balance = (BigInt(m.balance) - BigInt(s.amount)).toString();
    } else if (s.act === 'replaceVerifier') {
      // the verifier and the credential's handle change in one call; the key does not
      m.retired = [...m.retired, m.verifier].sort();
      m.verifier = s.incomingVerifier;
      m.credential = s.handle ?? m.credential;
      m.verifierGeneration += 1;
      m.verifierNonce += 1;
    } else if (s.act === 'initiateRecovery') {
      m.request = { incoming: s.incoming, verifier: m.verifier, replacesVerifier: false, ...window() };
      m.guardianNonce += 1;
    } else if (s.act === 'initiateVerifierRecovery') {
      m.request = { incoming: s.incoming, verifier: s.incomingVerifier, replacesVerifier: true, ...window() };
      m.guardianNonce += 1;
    } else if (s.act === 'executeRecovery') {
      // the credential, and with a replacing request the verifier, in the same call
      m.credential = m.request.incoming;
      m.credentialGeneration += 1;
      if (m.request.replacesVerifier) {
        m.retired = [...m.retired, m.verifier].sort();
        m.verifier = m.request.verifier;
        m.verifierGeneration += 1;
      }
      m.request = null;
      m.challengesUsed = 0;
      m.classicalCancellationSecondsUsed = '0';
    } else if (s.act === 'cancelRecovery') {
      m.cancelNonce += 1;
      m.challengesUsed += 1;
      m.classicalCancellationSecondsUsed = (BigInt(m.classicalCancellationSecondsUsed) + BigInt(s.at) - BigInt(m.request.initiatedAt)).toString();
      m.request = null;
    } else if (s.act === 'cancelRecoveryByQuorum') {
      m.guardianNonce += 1;
      m.request = null;
    } else throw new Error(`${c.id}/${s.id}: the model has no move for ${s.act}`);
  };

  /** What the closure reports through its getters, named by the plan's parties and verifiers and held to the model. */
  const readBack = async (c) => {
    const m = c.model;
    const one = async (getter, args = []) => (await call(c.address, c.I, getter, args))[0];
    const inPlace = String(await one('pqVerifier')).toLowerCase();
    const retired = [];
    for (const v of Object.values(verifiers)) if (await one('retiredVerifier', [v.address])) retired.push(v.id);
    const reports = {
      credential: whoIs(await call(c.address, c.I, 'credential', [])),
      verifier: whichVerifier(inPlace),
      verifierCodeHash: plain(await one('pqVerifierCodeHash')),
      verifierGeneration: (await one('verifierGeneration')).toString(),
      retired: retired.sort(),
      spendNonce: (await one('spendNonce')).toString(),
      assetBalance: BigInt(await world.rpc('eth_call', [{ to: c.asset, data: `0x70a08231${word(c.address)}` }, 'latest'])).toString(),
    };
    let holds = reports.credential === m.credential && reports.verifier === m.verifier && reports.verifierCodeHash === verifierOf(m.verifier).codeHash && reports.verifierGeneration === String(m.verifierGeneration)
      && lower(reports.retired) === lower(m.retired) && reports.spendNonce === String(m.spendNonce) && reports.assetBalance === String(m.balance);
    if (m.kind === 'verifier') {
      reports.verifierNonce = (await one('verifierNonce')).toString();
      holds &&= reports.verifierNonce === String(m.verifierNonce);
    } else {
      reports.credentialGeneration = (await one('credentialGeneration')).toString();
      reports.guardianNonce = (await one('guardianNonce')).toString();
      reports.roster = [...(await one('guardianRoster'))].map(whoIs);
      for (const g of ['cancelNonce', 'challengesUsed', 'classicalCancellationSecondsUsed']) reports[g] = (await one(g)).toString();
      const q = c.plan.parameters;
      reports.classicalCancellationSecondsBound = (await one('classicalCancellationSecondsBound')).toString();
      const r = await call(c.address, c.I, 'recovery', []);
      reports.request = r.active ? { incoming: whoIs(r.incoming), verifier: whichVerifier(r.verifier), verifierCodeHash: plain(r.verifierCodeHash), replacesVerifier: r.replacesVerifier === true, initiatedAt: r.initiatedAt.toString(), executableAt: r.executableAt.toString(), expiresAt: r.expiresAt.toString(), requestNonce: r.nonce.toString() } : null;
      const got = reports.request;
      holds &&= reports.credentialGeneration === String(m.credentialGeneration) && reports.guardianNonce === String(m.guardianNonce) && lower(reports.roster) === lower(m.roster)
        && reports.cancelNonce === String(m.cancelNonce) && reports.challengesUsed === String(m.challengesUsed) && reports.classicalCancellationSecondsUsed === String(m.classicalCancellationSecondsUsed)
        && reports.classicalCancellationSecondsBound === (BigInt(q.challengeLimit.value) * (BigInt(q.recoveryDelay.value) + BigInt(q.recoveryExpiry.value))).toString()
        && (got === null) === (m.request === null)
        && (got === null || (got.incoming === m.request.incoming && got.verifier === m.request.verifier && got.verifierCodeHash === verifierOf(m.request.verifier).codeHash && got.replacesVerifier === m.request.replacesVerifier
          && ['initiatedAt', 'executableAt', 'expiresAt', 'requestNonce'].every((f) => got[f] === String(m.request[f]))));
    }
    if (!holds) throw new Error(`${c.id}: the closure's state is not the model's: ${JSON.stringify(reports)} against ${JSON.stringify(m)}`);
    return reports;
  };

  /** The SHA-512 of the closure's first storage slots, as many as the plan says. */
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
    const aC = compileOnce(root, `${pc.dir}/${pc.assetFile}`, pc.asset);
    const cC = compileOnce(root, `${pc.dir}/${pc.contractFile}`, pc.contract);
    const asset = await world.deploy(aC.bytecode);
    const resolve = (t) => {
      if (Array.isArray(t)) return t.map(resolve);
      if (t === '$asset') return asset.address;
      if (t.startsWith('verifier:')) return verifierOf(t.slice(9)).address;
      if (t === 'codehash:none') return ZERO32;
      if (t.startsWith('codehash:')) return '0x' + verifierOf(t.slice(9)).codeHash;
      if (t.startsWith('signer:')) return principal(t.slice(7)).signer;
      if (t.startsWith('handle:')) return principal(t.slice(7)).handle;
      if (t.startsWith('commitment:')) return commitmentOf(t.slice(11));
      if (t.startsWith('uint:')) return t.slice(5);
      if (t.startsWith('parameter:')) return pc.parameters[t.slice(10)].value;
      throw new Error(`${pc.id}: unknown constructor argument ${t}`);
    };
    const I = new ethers.Interface(cC.abi);
    const closure = await world.deploy(cC.bytecode + plain(I.encodeDeploy(pc.constructor.map(resolve))));
    note(`${pc.id}-asset`, aC, asset);
    note(pc.id, cC, closure);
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
    // what was named at birth, read back: the eligible set, and for a recovery closure the known answer
    const eligible = [];
    for (const getter of ELIGIBLE[pc.kind]) eligible.push(plain((await call(closure.address, I, getter, []))[0]));
    const want = pc.eligible.map((id) => (id === 'none' ? plain(ZERO32) : verifierOf(id).codeHash));
    if (lower(eligible) !== lower(want)) throw new Error(`${pc.id}: the eligible set on chain is not the plan's`);
    const born = { eligibleCodeHashes: eligible, eligible: pc.eligible };
    if (pc.kind === 'verifierRecovery') {
      const ka = principal(KA.principal);
      const got = { handle0: addr((await call(closure.address, I, 'knownAnswerHandle0', []))[0]), handle1: addr((await call(closure.address, I, 'knownAnswerHandle1', []))[0]), commitment: plain((await call(closure.address, I, 'knownAnswerCommitment', []))[0]), message: plain((await call(closure.address, I, 'KNOWN_ANSWER_MESSAGE', []))[0]), context: plain((await call(closure.address, I, 'CONTEXT_KNOWN_ANSWER', []))[0]) };
      if (got.handle0 !== addr(ka.h0) || got.handle1 !== addr(ka.h1) || got.commitment !== plain(commitmentOf(pc.knownAnswer)) || got.message !== hex(ascii(KA.message)) || got.context !== hex(ascii(KA.context))) throw new Error(`${pc.id}: the known answer on chain is not the plan's`);
      born.knownAnswer = pc.knownAnswer;
      born.knownAnswerCommitment = got.commitment;
      for (const q of Object.values(principals)) {
        if (lower((await call(closure.address, I, 'principalOf', [q.signer, q.handle]))[0]) !== lower(tuple(q))) throw new Error(`${pc.id}: the closure derives another principal for ${q.name}`);
      }
    } else if (lower((await call(closure.address, I, 'credentialOf', [principal(pc.initial.credential).handle]))[0]) !== lower(tuple(principal(pc.initial.credential)))) throw new Error(`${pc.id}: the closure derives another credential`);
    const c = { id: pc.id, contract: pc.contract, I, address: closure.address, asset: asset.address, runtimeBytes: closure.runtimeBytes, vaultRecordedRuntimeBytes: measured.limits.closureRuntimeBytes, vaultMeasurements: measured, source: pc.commit, parameters, plan: pc, kept: {},
      extra: { contract: pc.contract, kind: pc.kind, born },
      model: { kind: pc.kind, credential: pc.initial.credential, roster: [...(pc.initial.roster ?? [])], verifier: pc.initial.verifier, verifierGeneration: 0, retired: [], credentialGeneration: 0, spendNonce: 0, verifierNonce: 0, guardianNonce: 0, cancelNonce: 0, challengesUsed: 0, classicalCancellationSecondsUsed: '0', request: null, balance: pc.mint } };
    closures[pc.id] = c;
    c.extra.atBirth = await readBack(c);

    // the script: the main line moves the closure on; a trial is made on a snapshot and discarded
    for (const s of pc.script) {
      let snapshot = null;
      if (s.trial) snapshot = await world.rpc('evm_snapshot', []);
      const storageBefore = await storageDigest(c);
      const r = await perform(c, s);
      const storageUnchanged = (await storageDigest(c)) === storageBefore;
      // a refused call leaves the closure's storage as it was; an accepted one does not, unless it was no call of
      // the closure at all (the flip of a fixture)
      if (storageUnchanged === (r.accepted && s.act !== 'switch')) throw new Error(`${pc.id}/${s.id}: ${r.accepted ? 'accepted, and the storage read is as before' : 'refused, and the storage read has changed'}`);
      if (r.outcome !== s.expect) throw new Error(`${pc.id}/${s.id}: expected ${s.expect}, observed ${r.outcome}`);
      const row = { closure: pc.id, id: s.id, act: s.act, trial: s.trial === true, what: s.what, at: s.at, minedAt: r.minedAt, blockNumber: r.blockNumber, transactionSha512: r.transactionSha512, expect: s.expect, outcome: r.outcome, gasUsed: r.gasUsed, gasLimit: r.gasLimit, calldataBytes: r.calldataBytes, storageUnchanged, answering: { ...switches } };
      // a step may keep what it sent: its calldata, and its ML-DSA-65 legs, to be sent again in a later state
      if (s.keep) c.kept[s.id] = { data: r.data, pq: r.legs, step: s };
      if (s.trial) {
        if (!r.accepted) row.afterRefusal = await readBack(c);
        else {
          // an accepted trial: what it did is read before the snapshot is restored, against the model moved on a copy
          const kept = c.model;
          c.model = structuredClone(kept);
          advance(c, s);
          row.afterTrial = await readBack(c);
          c.model = kept;
        }
        if (!(await world.rpc('evm_revert', [snapshot]))) throw new Error(`${pc.id}/${s.id}: the snapshot could not be restored`);
        row.restored = await readBack(c);
      } else {
        if (!r.accepted) throw new Error(`${pc.id}/${s.id}: a step of the main line was refused`);
        advance(c, s);
        c.kept[s.id] = { data: r.data, pq: r.legs, step: s };
        row.after = await readBack(c);
        row.answering = { ...switches };
        await readProfiles(c, `${pc.id}:${s.id}`);
      }
      transitions.push(row);
    }
  }
  // what a plan quotes from the pinned sources: each quotation is looked for, as written, on one line of its file
  const statements = (plan.statements ?? []).map((q) => {
    const lines = readFileSync(join(roots[q.commit], q.file), 'utf8').split(/\r?\n/);
    return { id: q.id, commit: q.commit, file: q.file, text: q.text, ...(q.absent ? { statedAbsent: true } : {}), found: lines.some((ln) => ln.includes(q.text)) };
  });
  const order = Object.fromEntries(plan.profiles.map((q, i) => [q.id, i]));
  if (profiles.length !== plan.profiles.length) throw new Error('a profile names a stage that the scripts never reach');
  profiles.sort((x, y) => order[x.id] - order[y.id]);
  messages.sort((x, y) => order[x.profile] - order[y.profile]);
  const signers = Object.fromEntries(Object.values(principals).map((q) => [q.name, q.signer]));
  return {
    signers, closures, profiles, messages, requests: {}, transitions, firstBlockTime, ...(plan.statements ? { statements } : {}),
    principals: Object.fromEntries(Object.values(principals).map((q) => [q.name, { key: q.key, ecdsaSigner: q.signer }])),
    lifecycle: {
      verifiers: plan.verifiers.map((v) => ({ id: v.id, kind: v.kind, what: v.what, address: verifiers[v.id].address, codeHash: verifiers[v.id].codeHash, runtimeBytes: verifiers[v.id].runtimeBytes, runtimeSha512: verifiers[v.id].runtimeSha512, ...(v.helper ? { helper: v.helper, helperAddress: helpers[v.helper].toLowerCase() } : {}), sameCodeAsTheFirst: verifiers[v.id].codeHash === first.codeHash })),
      knownAnswer: { key: KA.key, principal: KA.principal, message: hex(ascii(KA.message)), context: hex(ascii(KA.context)), signatureBytes: committed.length, signatureSha512: sha512Hex(committed), commitment: plain(commitmentOf('committed')), damagedByte: Math.floor(damaged.length / 2), damagedCommitment: plain(commitmentOf('damaged')) },
      republished,
    },
    verifierAddresses: Object.fromEntries(Object.values(verifiers).map((v) => [v.id, v.address])),
    handles: Object.fromEntries(Object.values(principals).map((q) => [q.name, { key: q.key, handle: q.handle }])),
  };
}
