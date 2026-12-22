// Gen-2 verifier conformance 01: the rules that need nothing installed. Which Vault files the harness reads, how a
// forwarded call is read, and what a plan must satisfy. Import-free on purpose: test/g2v_rules.test.mjs tests it offline.

/** Files read from the PUBLISHED Vault commit, relative to the repository root. */
const SPIKE = 'prototype/vnext-kernel/pq-verifier-spike';
const SPEND = 'prototype/vnext-kernel/generation-2-pq-spend-closure';
const CREDENTIAL = 'prototype/vnext-kernel/generation-2-pq-credential-closure';

/** The verifier's source units, as the vendor's Foundry project names them, and where the Vault vendors each. */
export const VENDORED_UNITS = {
  'src/ZKNOX_dilithium65.sol': `${SPIKE}/vendor/zknox-ethdilithium-4c370bb5/src/ZKNOX_dilithium65.sol`,
  'src/ZKNOX_dilithium65_core_packed.sol': `${SPIKE}/vendor/zknox-ethdilithium-4c370bb5/src/ZKNOX_dilithium65_core_packed.sol`,
  'src/ZKNOX_dilithium_core_packed.sol': `${SPIKE}/vendor/zknox-ethdilithium-4c370bb5/src/ZKNOX_dilithium_core_packed.sol`,
  'src/ZKNOX_dilithium_utils.sol': `${SPIKE}/vendor/zknox-ethdilithium-4c370bb5/src/ZKNOX_dilithium_utils.sol`,
  'src/ZKNOX_NTT_dilithium_mont.sol': `${SPIKE}/vendor/zknox-ethdilithium-4c370bb5/src/ZKNOX_NTT_dilithium_mont.sol`,
  'src/ZKNOX_shake_fast.sol': `${SPIKE}/vendor/zknox-ethdilithium-4c370bb5/src/ZKNOX_shake_fast.sol`,
  'lib/sstore2/contracts/SSTORE2.sol': `${SPIKE}/vendor/sstore2-0a28fe61/contracts/SSTORE2.sol`,
  'lib/sstore2/contracts/utils/Bytecode.sol': `${SPIKE}/vendor/sstore2-0a28fe61/contracts/utils/Bytecode.sol`,
  'lib/InterfaceVerifier/src/IVerifier.sol': `${SPIKE}/vendor/interface-verifier-5ec0596c/src/IVerifier.sol`,
};
/** The vendor's key-expansion modules (upstream path -> the Vault's vendored copy). */
export const VENDORED_JS = {
  'js/mldsa65.js': `${SPIKE}/vendor/zknox-ethdilithium-4c370bb5/js/mldsa65.js`,
  'js/ntt_mldsa.js': `${SPIKE}/vendor/zknox-ethdilithium-4c370bb5/js/ntt_mldsa.js`,
  'js/utils_mldsa.js': `${SPIKE}/vendor/zknox-ethdilithium-4c370bb5/js/utils_mldsa.js`,
};
export const VENDORED_HELPER = `${SPIKE}/vendor/fireblocks-evm-ml-dsa-verifier-cca262b5/helpers/f1600_170.hex`;
export const SPIKE_BUILD_RECORD = `${SPIKE}/results/build.json`;
export const SPIKE_SOURCE_PINS = `${SPIKE}/SOURCE_PINS.json`;

export const SPEND_UNITS = {
  closure: `${SPEND}/contracts/VaultPqSpendClosurePrototype.sol`,
  asset: `${SPEND}/contracts/SpendClosureMockAsset.sol`,
};
export const CREDENTIAL_UNITS = {
  closure: `${CREDENTIAL}/contracts/VaultPqCredentialClosurePrototype.sol`,
  asset: `${CREDENTIAL}/contracts/CredentialClosureMockAsset.sol`,
};
export const SPEND_RECORDS = [`${SPEND}/hardhat.config.ts`, `${SPEND}/MEASUREMENTS.json`, `${SPEND}/README.md`];
export const CREDENTIAL_RECORDS = [`${CREDENTIAL}/hardhat.config.ts`, `${CREDENTIAL}/MEASUREMENTS.json`, `${CREDENTIAL}/README.md`];

/** The verifier spike's files: read from the published commit, and required to be the same bytes in the other. */
export const SPIKE_FILES = [...Object.values(VENDORED_UNITS), ...Object.values(VENDORED_JS), VENDORED_HELPER, SPIKE_BUILD_RECORD, SPIKE_SOURCE_PINS].sort();

/** Every file read, by source: the pin lock lists exactly these. */
export const VAULT_FILES = {
  published: [...SPIKE_FILES, ...Object.values(SPEND_UNITS), ...SPEND_RECORDS].sort(),
  unpublished: [...SPIKE_FILES, ...Object.values(CREDENTIAL_UNITS), ...CREDENTIAL_RECORDS].sort(),
};

/** A forwarded call that fails with no return data after using all but this much of the 63/64 it was given ran out
 *  of gas (EIP-150): the same margin EVM ML-DSA conformance 01 used. */
export const OUT_OF_GAS_MARGIN = 20000;

/**
 * Read one forwarded verification. `ret` is 0x-prefixed hex. ACCEPT is exactly the rule both closures apply: the call
 * succeeded and returned 32 bytes holding 1. A revert is a refusal (REVERT), never a rejection; a call that ran out
 * of gas gave no verdict; anything else that is not 32 bytes holding 0 is UNEXPECTED and is never read as a rejection.
 */
export function readForward({ success, ret, gasUsed, gasAvailable }) {
  const body = String(ret).replace(/^0x/, '');
  const gas = Number(gasUsed);
  if (!success && body === '' && gas + OUT_OF_GAS_MARGIN >= Math.floor((Number(gasAvailable) * 63) / 64)) {
    return { outcome: 'NO_VERDICT', detail: 'out of gas in the forwarded call', gas };
  }
  if (!success) return { outcome: 'REVERT', detail: body === '' ? 'empty' : '0x' + body.slice(0, 8), gas };
  if (body.length !== 64) return { outcome: 'UNEXPECTED', detail: `${body.length / 2} bytes returned`, gas };
  const word = BigInt('0x' + body);
  if (word === 1n) return { outcome: 'ACCEPT', detail: 'true', gas };
  if (word === 0n) return { outcome: 'REJECT', detail: 'false', gas };
  return { outcome: 'UNEXPECTED', detail: 'a word that is neither 0 nor 1', gas };
}

/** Byte offsets of a layout ([[name, width], ...], widths as decimal strings): name -> [offset, width]. */
export function fieldOffsets(layout) {
  const out = {};
  let o = 0;
  for (const [name, width] of layout) {
    if (name in out) throw new Error(`duplicate field ${name}`);
    out[name] = [o, Number(width)];
    o += Number(width);
  }
  return out;
}

/** Everything wrong with a plan, as a list of sentences; empty when it can be run. */
export function planProblems(plan) {
  const bad = [];
  const keyIds = (plan.keys ?? []).map((k) => k.id);
  if (new Set(keyIds).size !== keyIds.length || keyIds.length < 3) bad.push('keys: at least three, with distinct ids');
  const actIds = (plan.acts ?? []).map((a) => a.id);
  if (new Set(actIds).size !== actIds.length || actIds.length === 0) bad.push('acts: at least one, with distinct ids');
  if (!actIds.includes(plan.negativeBaseAct)) bad.push('negativeBaseAct names no act');
  const ids = new Set();
  const contexts = new Set();
  for (const p of plan.profiles ?? []) {
    if (ids.has(p.id)) bad.push(`profile ${p.id}: duplicate id`);
    ids.add(p.id);
    if (contexts.has(p.context)) bad.push(`profile ${p.id}: its context is another profile's`);
    contexts.add(p.context);
    if (!keyIds.includes(p.signer)) bad.push(`profile ${p.id}: signer ${p.signer} is no key`);
    if (!['published', 'unpublished'].includes(p.source)) bad.push(`profile ${p.id}: unknown source`);
    if (!/^[\x20-\x7e]{1,255}$/.test(p.context ?? '')) bad.push(`profile ${p.id}: the context must be 1 to 255 printable ASCII bytes`);
    let sum = 0;
    const names = new Set();
    for (const [name, width] of p.layout ?? []) {
      if (names.has(name)) bad.push(`profile ${p.id}: duplicate field ${name}`);
      names.add(name);
      if (!/^[1-9][0-9]*$/.test(String(width))) bad.push(`profile ${p.id}: field ${name} has no width`);
      sum += Number(width);
    }
    if (String(sum) !== p.messageBytes) bad.push(`profile ${p.id}: the layout is ${sum} bytes, messageBytes says ${p.messageBytes}`);
  }
  if (ids.size === 0) bad.push('no profile');
  return bad;
}

// ------------------------------------------------------------------------------------------------ plan version 2

/** The files a version-2 plan reads for one closure, relative to the repository root. */
export function closureFiles(c) {
  return [c.contractFile, c.assetFile, ...(c.records ?? [])].map((f) => `${c.dir}/${f}`);
}

const PRINCIPAL_PARTS = ['ecdsaSigner', 'keyHandle0', 'keyHandle1', 'keyBlobHash0', 'keyBlobHash1'];
const SCALAR_WIDTH = { messageType: 32, role: 32, chainId: 32, closure: 20, closureCodeHash: 32, verifier: 20, verifierCodeHash: 32, asset: 20, to: 20, amount: 32, nonce: 32, deadline: 8, seat: 1, requestNonce: 32, executableAt: 8, expiresAt: 8, boundGuardianGeneration: 8 };
const PART_WIDTH = { ecdsaSigner: 20, keyHandle0: 20, keyHandle1: 20, keyBlobHash0: 32, keyBlobHash1: 32 };

/**
 * Everything wrong with a version-2 plan, as a list of sentences; empty when it can be run. Beyond the rules of
 * version 1: every principal names a key and no key serves two principals; one key serves none (the other-key
 * cases need it); every field of a layout is one the runner can obtain without the closure's encoder, at its width;
 * and two profiles may share a context only if they are the same message function for different seats.
 */
export function planProblemsV2(plan) {
  const bad = [];
  const keyIds = (plan.keys ?? []).map((k) => k.id);
  if (new Set(keyIds).size !== keyIds.length) bad.push('keys: distinct ids');
  const principals = plan.principals ?? {};
  const used = Object.values(principals);
  for (const [name, key] of Object.entries(principals)) if (!keyIds.includes(key)) bad.push(`principal ${name}: ${key} is no key`);
  if (new Set(used).size !== used.length) bad.push('principals: one key serves two principals');
  if (keyIds.filter((k) => !used.includes(k)).length !== 1) bad.push('keys: exactly one key must serve no principal');
  const actIds = (plan.acts ?? []).map((a) => a.id);
  if (new Set(actIds).size !== actIds.length || actIds.length < 2) bad.push('acts: at least two, with distinct ids');
  if (!actIds.includes(plan.negativeBaseAct)) bad.push('negativeBaseAct names no act');
  const commits = Object.keys(plan.vault?.commits ?? {});
  if (!commits.includes(plan.vault?.spikeFrom)) bad.push('vault.spikeFrom names no commit');
  if (plan.vault?.spike !== SPIKE) bad.push('vault.spike is not the verifier spike the runner reads');
  for (const [name, c] of Object.entries(plan.vault?.commits ?? {})) if (!/^[0-9a-f]{40}$/.test(c.commit ?? '')) bad.push(`vault commit ${name}: not a full commit hash`);
  const closures = Object.fromEntries((plan.closures ?? []).map((c) => [c.contract, c]));
  for (const c of plan.closures ?? []) {
    if (!commits.includes(c.commit)) bad.push(`closure ${c.id}: commit ${c.commit} is not named`);
    if (!(c.records ?? []).includes('MEASUREMENTS.json')) bad.push(`closure ${c.id}: its measurement record is not read`);
    for (const [field, q] of Object.entries(c.parameters ?? {})) if (!q?.getter || !/^[1-9][0-9]*$/.test(String(q?.value ?? ''))) bad.push(`closure ${c.id}: parameter ${field} needs a getter and a value`);
    const ctor = (t) => (Array.isArray(t) ? t.every(ctor) : t === '$asset' || t === '$verifier' || /^uint:[0-9]+$/.test(t) || (/^(signer|handle):/.test(t) && t.split(':')[1] in principals) || (t.startsWith('parameter:') && t.slice(10) in (c.parameters ?? {})));
    if (!Array.isArray(c.constructor) || !c.constructor.every(ctor)) bad.push(`closure ${c.id}: a constructor argument is not one the runner can supply`);
    const r = c.request;
    if (r) {
      // the request is one initiation: mined at a pinned time before its own deadline, approved by two different
      // seats in increasing order, for a principal that exists, in a closure that states its delay and its expiry
      if (!/^[1-9][0-9]{9}$/.test(String(r.blockTimestamp ?? ''))) bad.push(`closure ${c.id}: a request needs a pinned block time`);
      else if (!/^[0-9]+$/.test(String(r.deadline ?? '')) || BigInt(r.deadline) < BigInt(r.blockTimestamp)) bad.push(`closure ${c.id}: the request's deadline is before its block time`);
      const seats = (r.seats ?? []).map(([seat]) => Number(seat));
      if (seats.length !== 2 || !(seats[0] < seats[1])) bad.push(`closure ${c.id}: a request needs two different seats in increasing order`);
      for (const who of [r.incoming, ...(r.seats ?? []).map(([, name]) => name)]) if (!(who in principals)) bad.push(`closure ${c.id}: the request names no principal ${who}`);
      if (!('recoveryDelay' in (c.parameters ?? {})) || !('recoveryExpiry' in (c.parameters ?? {}))) bad.push(`closure ${c.id}: a request needs the closure's delay and expiry`);
      // a message that carries the request's nonce beside an act's nonce: in the base act the two must differ, or
      // the two equal-width fields could change places unseen
      if ((plan.acts ?? []).find((a) => a.id === plan.negativeBaseAct)?.nonce === r.nonce) bad.push(`closure ${c.id}: the request's nonce is the base act's nonce`);
    }
  }
  const ids = new Set();
  const byContext = new Map();
  for (const p of plan.profiles ?? []) {
    if (ids.has(p.id)) bad.push(`profile ${p.id}: duplicate id`);
    ids.add(p.id);
    const c = closures[p.contract];
    if (!c) bad.push(`profile ${p.id}: unknown contract`);
    else if (c.commit !== p.source) bad.push(`profile ${p.id}: its source is not its closure's commit`);
    if (principals[p.signerPrincipal] !== p.signer) bad.push(`profile ${p.id}: signer ${p.signer} is not the key of principal ${p.signerPrincipal}`);
    if (!/^[\x20-\x7e]{1,255}$/.test(p.context ?? '')) bad.push(`profile ${p.id}: the context must be 1 to 255 printable ASCII bytes`);
    // a context may be shared only by one message function signed from different seats
    const sharing = byContext.get(p.context) ?? [];
    if (sharing.some((q) => q.messageFunction !== p.messageFunction || q.contract !== p.contract || q.seat === undefined || q.seat === p.seat)) bad.push(`profile ${p.id}: its context is another profile's`);
    byContext.set(p.context, [...sharing, p]);
    if (!['before', 'after', undefined].includes(p.phase)) bad.push(`profile ${p.id}: unknown phase`);
    const argOk = (t) => ['$to', '$amount', '$nonce', '$deadline', '$seat'].includes(t) || (t.startsWith('principal:') && t.slice(10) in principals) || (t.startsWith('roster:') && [0, 1, 2].every((i) => `${t.slice(7)}${i}` in principals));
    if (!Array.isArray(p.args) || !p.args.every(argOk)) bad.push(`profile ${p.id}: an argument is not one the runner can supply`);
    // a field that a request records exists only after the request, and only in a closure whose plan states one
    const recorded = (p.layout ?? []).some(([name]) => ['requestNonce', 'executableAt', 'expiresAt', 'boundGuardianGeneration'].includes(name));
    if (recorded && (p.phase !== 'after' || !c?.request)) bad.push(`profile ${p.id}: a field of a request is read before any request`);
    if (p.phase === 'after' && !c?.request) bad.push(`profile ${p.id}: read after a request its closure does not make`);
    for (const a of p.acts ?? []) if (!actIds.includes(a)) bad.push(`profile ${p.id}: act ${a} is no act`);
    if (p.acts && !p.acts.includes(plan.negativeBaseAct)) bad.push(`profile ${p.id}: its acts leave out the base act of the invalid cases`);
    const usesSeat = (p.args ?? []).includes('$seat');
    if (usesSeat !== /^[0-9]+$/.test(String(p.seat ?? ''))) bad.push(`profile ${p.id}: a seat is stated exactly when the message function takes one`);
    let sum = 0;
    const names = new Set();
    for (const [name, width] of p.layout ?? []) {
      if (names.has(name)) bad.push(`profile ${p.id}: duplicate field ${name}`);
      names.add(name);
      const [who, part] = name.split('.');
      const want = part === undefined ? (SCALAR_WIDTH[name] ?? ((c?.generations ?? []).includes(name) || name in (c?.parameters ?? {}) ? 8 : undefined)) : PRINCIPAL_PARTS.includes(part) && (who === 'signer' || who in principals) ? PART_WIDTH[part] : undefined;
      if (want === undefined) bad.push(`profile ${p.id}: field ${name} is not one the runner can obtain`);
      else if (String(want) !== String(width)) bad.push(`profile ${p.id}: field ${name} is ${want} bytes, the layout says ${width}`);
      sum += Number(width);
    }
    if (String(sum) !== p.messageBytes) bad.push(`profile ${p.id}: the layout is ${sum} bytes, messageBytes says ${p.messageBytes}`);
  }
  if (ids.size === 0) bad.push('no profile');
  return bad;
}

// ------------------------------------------------------------------------------------------------ plan version 3

const ACTS = {
  spend: ['to', 'amount', 'nonce', 'deadline', 'ecdsaBy', 'pqBy'],
  recover: ['incoming', 'nonce', 'deadline', 'seats'],
  initiateRecovery: ['incoming', 'nonce', 'deadline', 'seats'],
  rotateGuardians: ['roster', 'nonce', 'deadline', 'seats'],
  executeRecovery: ['ecdsaBy', 'pqBy'],
  cancelRecoveryByQuorum: ['nonce', 'deadline', 'seats'],
  // the very calldata of an earlier step of the main line, sent again
  replay: ['of'],
  // the classical refusal: the credential's ECDSA signature alone
  cancelRecovery: ['nonce', 'deadline', 'ecdsaBy'],
};
const COUNTERS = ['cancelNonce', 'challengesUsed', 'classicalCancellationSecondsUsed'];
const REQUEST_FIELDS = ['requestNonce', 'executableAt', 'expiresAt', 'boundGuardianGeneration'];
const DECIMAL = /^(0|[1-9][0-9]*)$/;

/**
 * Everything wrong with a version-3 plan. Its closures carry a script instead of one request: every step has a known
 * act with the arguments that act needs, a pinned block time, and an expected outcome; block times never go back
 * along the main line, and a trial is made after the step it follows; a step of the main line must expect to be
 * accepted. A profile is read after a step of the main line of its own closure, binds every role its layout names
 * to a principal, and states the generations it expects.
 */
export function planProblemsV3(plan) {
  const bad = [];
  const keyIds = (plan.keys ?? []).map((k) => k.id);
  if (new Set(keyIds).size !== keyIds.length) bad.push('keys: distinct ids');
  const principals = plan.principals ?? {};
  const used = Object.values(principals);
  for (const [name, key] of Object.entries(principals)) if (!keyIds.includes(key)) bad.push(`principal ${name}: ${key} is no key`);
  if (new Set(used).size !== used.length) bad.push('principals: one key serves two principals');
  if (keyIds.filter((k) => !used.includes(k)).length !== 1) bad.push('keys: exactly one key must serve no principal');
  const actIds = (plan.acts ?? []).map((a) => a.id);
  if (new Set(actIds).size !== actIds.length || actIds.length < 2) bad.push('acts: at least two, with distinct ids');
  if (!actIds.includes(plan.negativeBaseAct)) bad.push('negativeBaseAct names no act');
  const commits = Object.keys(plan.vault?.commits ?? {});
  if (!commits.includes(plan.vault?.spikeFrom)) bad.push('vault.spikeFrom names no commit');
  if (plan.vault?.spike !== SPIKE) bad.push('vault.spike is not the verifier spike the runner reads');
  for (const [name, c] of Object.entries(plan.vault?.commits ?? {})) if (!/^[0-9a-f]{40}$/.test(c.commit ?? '')) bad.push(`vault commit ${name}: not a full commit hash`);
  // mixed parties: the ECDSA key of one principal with the ML-DSA-65 key of a key id, for rosters only
  const mixed = plan.mixedPrincipals ?? {};
  for (const [name, m] of Object.entries(mixed)) {
    if (name in principals || !keyIds.includes(m?.key) || !(m?.ecdsaOf in principals) || principals[m.ecdsaOf] === m.key) bad.push(`mixed principal ${name}: a name of its own, a key, and another principal's ECDSA key`);
  }
  const who = (name) => typeof name === 'string' && name in principals;
  const seatable = (name) => who(name) || (typeof name === 'string' && name in mixed);
  const closures = Object.fromEntries((plan.closures ?? []).map((c) => [c.contract, c]));
  const stages = new Set();
  // who held each role before its last change, at each stage: the key a profile must name as superseded
  const before = new Map();
  if (!/^[1-9][0-9]{9}$/.test(String(plan.firstBlockTime ?? ''))) bad.push('firstBlockTime: the time of the chain\'s first block is not pinned');
  let clock = /^[0-9]+$/.test(String(plan.firstBlockTime ?? '')) ? BigInt(plan.firstBlockTime) : 0n;
  if (plan.storageSlots !== undefined && !(DECIMAL.test(String(plan.storageSlots)) && Number(plan.storageSlots) >= 33 && Number(plan.storageSlots) <= 256)) bad.push('storageSlots: from 33 to 256 slots (the recovery closure declares 33)');
  if ((plan.closures ?? []).some((c) => c.observe !== undefined) !== (plan.storageSlots !== undefined) || ((plan.closures ?? []).some((c) => c.observe !== undefined) && !(plan.closures ?? []).every((c) => c.observe !== undefined))) bad.push('storageSlots: a plan that watches counters also reads the storage around every step, and watches every closure');
  for (const c of plan.closures ?? []) {
    if (!commits.includes(c.commit)) bad.push(`closure ${c.id}: commit ${c.commit} is not named`);
    if (!(c.records ?? []).includes('MEASUREMENTS.json')) bad.push(`closure ${c.id}: its measurement record is not read`);
    if (!who(c.initial?.credential) || (c.initial?.roster ?? []).length !== 3 || !(c.initial?.roster ?? []).every(who)) bad.push(`closure ${c.id}: its initial credential and roster must be principals`);
    if (!DECIMAL.test(String(c.mint ?? ''))) bad.push(`closure ${c.id}: the amount minted to it is not stated`);
    const ids = new Set();
    const made = new Set();
    const holder = { credential: c.initial?.credential, roster: [...(c.initial?.roster ?? [])], credentialBefore: undefined, rosterBefore: [] };
    for (const s of c.script ?? []) {
      const at = `closure ${c.id}, step ${s.id}`;
      if (ids.has(s.id)) bad.push(`${at}: duplicate id`);
      ids.add(s.id);
      if (!(s.act in ACTS)) {
        bad.push(`${at}: unknown act`);
        continue;
      }
      for (const f of ACTS[s.act]) if (!(f in s)) bad.push(`${at}: ${s.act} needs ${f}`);
      if (s.act === 'replay' && (!made.has(s.of) || !s.trial)) bad.push(`${at}: a replay is a trial of an earlier step of the main line`);
      // an accepted trial may keep its calldata, to be sent again later as if it were a step made
      if (s.keep !== undefined && !(s.keep === true && s.trial === true && s.expect === 'ACCEPT')) bad.push(`${at}: only an accepted trial keeps its calldata`);
      if (s.keep === true) made.add(s.id);
      for (const f of ['nonce', 'deadline', 'amount']) if (f in s && !DECIMAL.test(String(s[f]))) bad.push(`${at}: ${f} is not a number`);
      for (const f of ['incoming', 'ecdsaBy', 'pqBy', 'possessionBy']) if (f in s && !who(s[f])) bad.push(`${at}: ${f} names no principal`);
      if ('roster' in s && (s.roster.length !== 3 || !s.roster.every(seatable))) bad.push(`${at}: a roster is three principals`);
      // a mixed party is seated in trials only: the runner's model and the profiles know principals alone
      if ('roster' in s && !s.trial && s.roster.some((n) => n in mixed)) bad.push(`${at}: a mixed party is seated in a trial only`);
      if (s.rosterBy !== undefined && !(s.act === 'rotateGuardians' && s.trial === true && Array.isArray(s.rosterBy) && s.rosterBy.length === 3 && s.rosterBy.every((x) => who(x) || (Array.isArray(x) && x.length === 2 && x.every(who))))) bad.push(`${at}: rosterBy names who signs for each incoming seat of a trial roster replacement`);
      if ('seats' in s) {
        const seats = s.seats.map(([seat]) => Number(seat));
        // two different seats in increasing order, except in a trial made to show that anything else is refused
        const proper = seats.length === 2 && seats[0] < seats[1] && seats[1] <= 2;
        // (or, with `alsoBadSeats`, that something checked earlier refuses first)
        const shown = s.trial === true && (s.expect === 'BadSeats' || s.alsoBadSeats === true);
        if (seats.length !== 2 || proper === shown) bad.push(shown ? `${at}: a trial of bad seats gives seats that are in order` : `${at}: two different seats in increasing order`);
        if (s.alsoBadSeats !== undefined && !(s.trial === true && s.alsoBadSeats === true && s.expect !== 'BadSeats' && s.expect !== 'ACCEPT')) bad.push(`${at}: alsoBadSeats marks a trial refused for something checked before its seats`);
        if (s.unsigned !== undefined && !(shown && s.unsigned === true)) bad.push(`${at}: only a trial of bad seats may go unsigned`);
        if (!s.seats.every(([, e, p]) => who(e) && (p === undefined || who(p)))) bad.push(`${at}: a seat is signed by no principal`);
      }
      // every transaction is mined at a time the plan pins, and time never goes back
      if (!/^[1-9][0-9]{9}$/.test(String(s.at ?? ''))) {
        bad.push(`${at}: no pinned block time`);
        continue;
      }
      if (BigInt(s.at) <= clock) bad.push(`${at}: its block time is not after the chain's`);
      if (!s.trial) clock = BigInt(s.at);
      if (typeof s.expect !== 'string' || s.expect === '') bad.push(`${at}: no expected outcome`);
      if (!s.trial && s.expect !== 'ACCEPT') bad.push(`${at}: a step of the main line must be accepted`);
      if (typeof s.what !== 'string' || s.what === '') bad.push(`${at}: it does not say what it shows`);
      if (!s.trial) {
        stages.add(`${c.id}:${s.id}`);
        made.add(s.id);
        const pending = holder.pending;
        if (s.act === 'recover') Object.assign(holder, { credentialBefore: holder.credential, credential: s.incoming });
        if (s.act === 'initiateRecovery') holder.pending = s.incoming;
        if (s.act === 'executeRecovery') Object.assign(holder, { credentialBefore: holder.credential, credential: pending, pending: undefined });
        if (s.act === 'cancelRecoveryByQuorum' || s.act === 'cancelRecovery') holder.pending = undefined;
        if (s.act === 'rotateGuardians') Object.assign(holder, { rosterBefore: holder.roster, roster: [...(s.roster ?? [])] });
        before.set(`${c.id}:${s.id}`, { credential: holder.credentialBefore, roster: [...holder.rosterBefore] });
      }
    }
    if (ids.size === 0) bad.push(`closure ${c.id}: no script`);
    // a script with the classical cancellation watches its three counters and states the limit
    const classical = (c.script ?? []).some((x) => x.act === 'cancelRecovery');
    if (classical && !(COUNTERS.every((g) => (c.observe ?? []).includes(g)) && DECIMAL.test(String(c.parameters?.challengeLimit?.value ?? '')) && typeof c.boundGetter === 'string')) bad.push(`closure ${c.id}: a script with the classical cancellation watches its counters and states its limit`);
    if (c.observe !== undefined && !(Array.isArray(c.observe) && c.observe.every((g) => COUNTERS.includes(g)))) bad.push(`closure ${c.id}: observe names something that is no counter`);
    if ((c.script ?? []).some((x) => x.act === 'initiateRecovery') !== (typeof c.requestGetter === 'string')) bad.push(`closure ${c.id}: the getter of its recorded request is stated exactly when its script initiates one`);
  }
  const ids = new Set();
  const byContext = new Map();
  for (const p of plan.profiles ?? []) {
    if (ids.has(p.id)) bad.push(`profile ${p.id}: duplicate id`);
    ids.add(p.id);
    const c = closures[p.contract];
    if (!c) bad.push(`profile ${p.id}: unknown contract`);
    else if (c.commit !== p.source) bad.push(`profile ${p.id}: its source is not its closure's commit`);
    if (!stages.has(p.stage) || (c && !String(p.stage).startsWith(`${c.id}:`))) bad.push(`profile ${p.id}: its stage is no step of the main line of its closure`);
    const bind = p.bind ?? {};
    if (!who(bind.signer) || principals[bind.signer] !== p.signer) bad.push(`profile ${p.id}: signer ${p.signer} is not the key of its signing principal`);
    for (const [role, name] of Object.entries(bind)) if (!who(name)) bad.push(`profile ${p.id}: role ${role} is bound to no principal`);
    for (const g of ['credentialGeneration', 'guardianGeneration']) if (!DECIMAL.test(String(p.expect?.[g] ?? ''))) bad.push(`profile ${p.id}: it does not state the ${g} it expects`);
    if (!/^[\x20-\x7e]{1,255}$/.test(p.context ?? '')) bad.push(`profile ${p.id}: the context must be 1 to 255 printable ASCII bytes`);
    // a context may be shared only by one message function of one closure: from different seats, or at different stages
    const sharing = byContext.get(p.context) ?? [];
    if (sharing.some((q) => q.messageFunction !== p.messageFunction || q.contract !== p.contract || (q.stage === p.stage && (q.seat === undefined || q.seat === p.seat)))) bad.push(`profile ${p.id}: its context is another profile's`);
    byContext.set(p.context, [...sharing, p]);
    const argOk = (t) => ['$to', '$amount', '$nonce', '$deadline', '$seat'].includes(t) || (t.startsWith('role:') && t.slice(5) in bind) || (t.startsWith('roster:') && [0, 1, 2].every((i) => `${t.slice(7)}${i}` in bind));
    if (!Array.isArray(p.args) || !p.args.every(argOk)) bad.push(`profile ${p.id}: an argument is not one the runner can supply`);
    for (const a of p.acts ?? []) if (!actIds.includes(a)) bad.push(`profile ${p.id}: act ${a} is no act`);
    if (p.acts && !p.acts.includes(plan.negativeBaseAct)) bad.push(`profile ${p.id}: its acts leave out the base act of the invalid cases`);
    const usesSeat = (p.args ?? []).includes('$seat');
    if (usesSeat !== /^[0-9]+$/.test(String(p.seat ?? ''))) bad.push(`profile ${p.id}: a seat is stated exactly when the message function takes one`);
    const names = new Set();
    let sum = 0;
    let recorded = false;
    for (const [name, width] of p.layout ?? []) {
      if (names.has(name)) bad.push(`profile ${p.id}: duplicate field ${name}`);
      names.add(name);
      const [role, part] = name.split('.');
      recorded ||= REQUEST_FIELDS.includes(name);
      const want = part === undefined ? (SCALAR_WIDTH[name] ?? (['credentialGeneration', 'guardianGeneration'].includes(name) || name in (c?.parameters ?? {}) ? 8 : undefined)) : PRINCIPAL_PARTS.includes(part) && role in bind ? PART_WIDTH[part] : undefined;
      if (want === undefined) bad.push(`profile ${p.id}: field ${name} is not one the runner can obtain`);
      else if (String(want) !== String(width)) bad.push(`profile ${p.id}: field ${name} is ${want} bytes, the layout says ${width}`);
      sum += Number(width);
    }
    // a field of a recorded request needs the request the profile expects, whole
    if (recorded ? !REQUEST_FIELDS.every((f) => DECIMAL.test(String(p.expect?.[f] ?? ''))) : REQUEST_FIELDS.some((f) => f in (p.expect ?? {}))) bad.push(`profile ${p.id}: the fields of a request are expected exactly when its layout names one`);
    if (String(sum) !== p.messageBytes) bad.push(`profile ${p.id}: the layout is ${sum} bytes, messageBytes says ${p.messageBytes}`);
    if ('superseded' in p && !keyIds.includes(p.superseded)) bad.push(`profile ${p.id}: the superseded key is no key`);
    if ('superseded' in p && p.superseded === p.signer) bad.push(`profile ${p.id}: the superseded key is the signer's`);
    // a message that names a request and an act's nonce side by side: the two must differ, or the slots are not told apart
    if ((p.layout ?? []).some(([n]) => n === 'requestNonce') && (p.layout ?? []).some(([n]) => n === 'nonce') && (plan.acts ?? []).some((a) => String(a.nonce) === String(p.expect?.requestNonce))) bad.push(`profile ${p.id}: an act's nonce equals the request's nonce`);
    // the superseded key is derived from the script: the holder of this role (and seat) before its last change
    const was = before.get(p.stage);
    const role = String(p.roleString ?? '');
    const previous = !was ? undefined : role.endsWith('.Credential') ? was.credential : role.endsWith('.Guardian') ? was.roster[Number(p.seat)] : undefined;
    if (principals[previous] !== p.superseded) bad.push(`profile ${p.id}: its superseded key must be ${principals[previous] ?? 'absent'}, the holder of its role before the last change`);
  }
  if (ids.size === 0) bad.push('no profile');
  // documents a plan quotes are pinned under a named commit; a quotation is one line of a pinned file
  const pinned = new Set((plan.closures ?? []).flatMap((c) => closureFiles(c).map((f) => `${c.commit}/${f}`)));
  for (const d of plan.vault?.documents ?? []) {
    if (!commits.includes(d?.commit) || typeof d?.file !== 'string' || d.file === '' || d.file.includes('..')) bad.push(`document ${d?.file}: a file under a named commit`);
    else pinned.add(`${d.commit}/${d.file}`);
  }
  const statementIds = new Set();
  for (const q of plan.statements ?? []) {
    if (statementIds.has(q.id)) bad.push(`statement ${q.id}: duplicate id`);
    statementIds.add(q.id);
    if (!pinned.has(`${q.commit}/${q.file}`)) bad.push(`statement ${q.id}: its file is not one the plan pins`);
    if (typeof q.text !== 'string' || q.text.length < 12 || /[^\x20-\x7e]/.test(q.text)) bad.push(`statement ${q.id}: a quotation is at least twelve printable ASCII characters of one line`);
    if (q.absent !== undefined && q.absent !== true) bad.push(`statement ${q.id}: absent is stated as true or not at all`);
  }
  // what a plan says of an earlier study and of the findings it answers is checked by the analysis; here only its shape
  const CLASSES = ['Independently confirmed', 'Behavior changed and verified', 'Documentation clarification confirmed', 'Unresolved', 'Outside measured scope'];
  const stepIds = new Set((plan.closures ?? []).flatMap((c) => (c.script ?? []).map((x) => `${c.id}:${x.id}`)));
  const findingIds = new Set();
  for (const f of plan.dispositions ?? []) {
    if (findingIds.has(f.id)) bad.push(`disposition ${f.id}: duplicate id`);
    findingIds.add(f.id);
    if (!CLASSES.includes(f.class)) bad.push(`disposition ${f.id}: unknown class`);
    for (const x of f.steps ?? []) if (!stepIds.has(x)) bad.push(`disposition ${f.id}: ${x} is no step`);
    for (const x of f.statements ?? []) if (!statementIds.has(x)) bad.push(`disposition ${f.id}: ${x} is no statement`);
    for (const key of ['finding', 'engineering', 'observed']) if (typeof f[key] !== 'string' || f[key] === '') bad.push(`disposition ${f.id}: no ${key}`);
    // a part of a finding that the class does not cover is said so: unresolved, or outside what was measured
    for (const part of f.parts ?? []) if (!CLASSES.slice(3).includes(part?.class) || typeof part?.what !== 'string' || part.what === '') bad.push(`disposition ${f.id}: a part is classed as unresolved or outside measured scope, and says what it is`);
  }
  if ((plan.dispositions !== undefined || plan.statements !== undefined) && typeof plan.previous?.evidence !== 'string') bad.push('previous: a plan that answers findings names the study they came from');
  // what each step that tells the two revisions apart answers on the earlier sources, for the control that runs there
  for (const [key, outcome] of Object.entries(plan.previous?.onTheEarlierSources ?? {})) if (!stepIds.has(key) || typeof outcome !== 'string' || outcome === '') bad.push(`previous: ${key} names a step and what it answers on the earlier sources`);
  for (const d of plan.previous?.differences ?? []) if (!stepIds.has(`${d.closure}:${d.id}`) || typeof d.was !== 'string' || typeof d.now !== 'string' || typeof d.why !== 'string') bad.push(`previous: the difference ${d.closure}:${d.id} names a step, what it was, what it is and why`);

  return bad;
}

// ------------------------------------------------------------------------------------------------ plan version 4

/** The acts a version-4 plan scripts, by kind of closure, with the fields each needs. */
const ACTS_V4 = {
  verifier: {
    spend: ['to', 'amount', 'nonce', 'deadline', 'ecdsaBy'],
    replaceVerifier: ['incomingVerifier', 'nonce', 'deadline', 'ecdsaBy'],
    replay: ['of'],
    switch: ['fixture', 'to'],
  },
  verifierRecovery: {
    spend: ['to', 'amount', 'nonce', 'deadline', 'ecdsaBy'],
    initiateRecovery: ['incoming', 'nonce', 'deadline', 'seats'],
    initiateVerifierRecovery: ['incoming', 'incomingVerifier', 'nonce', 'deadline', 'seats'],
    executeRecovery: ['ecdsaBy'],
    cancelRecoveryByQuorum: ['nonce', 'deadline', 'seats'],
    cancelRecovery: ['nonce', 'deadline', 'ecdsaBy'],
    replay: ['of'],
    switch: ['fixture', 'to'],
  },
};
const VERIFIER_KINDS = ['primary', 'build', 'raw', 'fixture', 'absent'];
const VERIFIER_ROLES = ['verifier', 'incomingVerifier', 'verifierInPlace'];
const HEADS = ['inPlace', 'incoming', 'request'];
const OMIT = ['ecdsa', 'pq', 'continuity'];
const ANSWERS = ['committed', 'damaged', 'another', 'empty'];
/** What a recovery closure may commit to at birth: the valid signature, or one of two that are not valid for the text. */
const COMMITTED = ['committed', 'damaged', 'another'];
const SCALAR_WIDTH_V4 = {
  messageType: 32, role: 32, chainId: 32, closure: 20, closureCodeHash: 32, verifier: 20, verifierCodeHash: 32, verifierGeneration: 8, credentialGeneration: 8,
  incomingVerifier: 20, incomingVerifierCodeHash: 32, verifierInPlace: 20, verifierInPlaceCodeHash: 32,
  asset: 20, to: 20, amount: 32, nonce: 32, deadline: 8, seat: 1, requestNonce: 32, executableAt: 8, expiresAt: 8,
};
const REQUEST_FIELDS_V4 = ['requestNonce', 'executableAt', 'expiresAt'];
const DEPENDS = ['genesis configuration', 'verifier correctness', 'verifier availability'];

/**
 * Everything wrong with a version-4 plan. Beyond version 3: the verifiers are named, exactly one being the first
 * deployment, and the deployments a plan calls supported are builds of the code under test; a closure states its kind,
 * the verifier it is born over and its eligible set, which begins with that verifier; a step names only verifiers,
 * parties and kept steps that exist, a fixture is flipped on the main line only, and a call that goes unsigned or
 * leaves a leg out is a trial; a profile states which verifier its head names and at which generation; and the one
 * key that serves no party is the first that signs no profile, so that the invalid cases made with "a key that holds
 * no role" are made with it.
 */
export function planProblemsV4(plan) {
  const bad = [];
  const keyIds = (plan.keys ?? []).map((k) => k.id);
  if (new Set(keyIds).size !== keyIds.length) bad.push('keys: distinct ids');
  const principals = plan.principals ?? {};
  const used = Object.values(principals);
  for (const [name, key] of Object.entries(principals)) if (!keyIds.includes(key)) bad.push(`principal ${name}: ${key} is no key`);
  if (new Set(used).size !== used.length) bad.push('principals: one key serves two principals');
  const free = keyIds.filter((k) => !used.includes(k));
  if (free.length !== 1) bad.push('keys: exactly one key must serve no principal');
  const signing = new Set((plan.profiles ?? []).map((p) => p.signer));
  if (free.length === 1 && keyIds.find((k) => !signing.has(k)) !== free[0]) bad.push('keys: the key that serves no principal must be the first that signs no profile');
  const actIds = (plan.acts ?? []).map((a) => a.id);
  if (new Set(actIds).size !== actIds.length || actIds.length < 2) bad.push('acts: at least two, with distinct ids');
  if (!actIds.includes(plan.negativeBaseAct)) bad.push('negativeBaseAct names no act');
  const commits = Object.keys(plan.vault?.commits ?? {});
  if (!commits.includes(plan.vault?.spikeFrom)) bad.push('vault.spikeFrom names no commit');
  if (plan.vault?.spike !== SPIKE) bad.push('vault.spike is not the verifier spike the runner reads');
  for (const [name, c] of Object.entries(plan.vault?.commits ?? {})) if (!/^[0-9a-f]{40}$/.test(c.commit ?? '')) bad.push(`vault commit ${name}: not a full commit hash`);
  if (!/^[1-9][0-9]{9}$/.test(String(plan.firstBlockTime ?? ''))) bad.push('firstBlockTime: the time of the chain\'s first block is not pinned');
  let clock = /^[0-9]+$/.test(String(plan.firstBlockTime ?? '')) ? BigInt(plan.firstBlockTime) : 0n;
  if (!(DECIMAL.test(String(plan.storageSlots ?? '')) && Number(plan.storageSlots) >= 48 && Number(plan.storageSlots) <= 256)) bad.push('storageSlots: from 48 to 256 slots (the verifier-recovery closure declares more than 40)');
  const who = (name) => typeof name === 'string' && name in principals;

  // the fixtures and the verifiers
  const fixtureIds = new Set();
  for (const f of plan.vault?.fixtures ?? []) {
    if (fixtureIds.has(f?.id) || !commits.includes(f?.commit) || typeof f?.file !== 'string' || f.file.includes('..') || typeof f?.contract !== 'string') bad.push(`fixture ${f?.id}: an id of its own, a file under a named commit and a contract`);
    fixtureIds.add(f?.id);
  }
  const verifiers = {};
  for (const [i, v] of (plan.verifiers ?? []).entries()) {
    if (typeof v?.id !== 'string' || v.id in verifiers || v.id === 'none') bad.push(`verifier ${v?.id}: an id of its own`);
    if (!VERIFIER_KINDS.includes(v?.kind)) bad.push(`verifier ${v?.id}: unknown kind`);
    if ((v?.kind === 'primary') !== (i === 0)) bad.push(`verifier ${v?.id}: the first verifier, and only the first, is the first deployment`);
    if (v?.kind === 'build' && (typeof v.helper !== 'string' || v.helper === '')) bad.push(`verifier ${v.id}: a build names its helper`);
    if (v?.kind === 'raw' && !/^([0-9a-f]{2})+$/.test(String(v.runtime ?? ''))) bad.push(`verifier ${v.id}: a stand-in states its runtime code`);
    if (v?.kind === 'fixture' && (!fixtureIds.has(v.fixture) || !Array.isArray(v.args) || !v.args.every((t) => (/^verifier:/.test(t) && t.slice(9) in verifiers) || (/^commitment:/.test(t) && ANSWERS.slice(0, 3).includes(t.slice(11)))))) bad.push(`verifier ${v.id}: a fixture names a pinned fixture and arguments the runner can supply`);
    if (v?.switchable !== undefined && !(v.switchable === true && v.kind === 'fixture' && ['on', 'off'].includes(v.initially))) bad.push(`verifier ${v.id}: only a fixture can be switched, and it states how it starts`);
    if (typeof v?.what !== 'string' || v.what === '') bad.push(`verifier ${v?.id}: it does not say what it is`);
    if (typeof v?.id === 'string') verifiers[v.id] = v;
  }
  if (Object.keys(verifiers).length === 0) bad.push('no verifier');
  const isBuild = (id) => ['primary', 'build'].includes(verifiers[id]?.kind);
  const supported = plan.supported ?? [];
  if (supported.length < 2 || new Set(supported).size !== supported.length || verifiers[supported[0]]?.kind !== 'primary' || !supported.every(isBuild)) bad.push('supported: the first deployment and at least one other build of the code under test, each once');
  for (const [name, r] of Object.entries(plan.republished ?? {})) if (name in principals || !who(r?.of) || !supported.includes(r?.at) || r.at === supported[0]) bad.push(`republished ${name}: a name of its own, a principal, and a supported deployment other than the first`);
  const party = (name) => who(name) || (typeof name === 'string' && name in (plan.republished ?? {}));
  const ka = plan.knownAnswer ?? {};
  if (!keyIds.includes(ka.key) || principals[ka.principal] !== ka.key || !/^[\x20-\x7e]{12,255}$/.test(ka.message ?? '') || !/^[\x20-\x7e]{1,255}$/.test(ka.context ?? '')) bad.push('knownAnswer: a key, the principal that holds it, a message and a context');

  const closures = Object.fromEntries((plan.closures ?? []).map((c) => [c.id, c]));
  if (Object.keys(closures).length !== (plan.closures ?? []).length) bad.push('closures: distinct ids');
  // which fixtures answer: one state for the whole plan, as on the chain
  const answering = Object.fromEntries(Object.values(verifiers).filter((v) => v.switchable).map((v) => [v.id, v.initially]));
  const stages = new Set();
  const before = new Map();
  const stepIds = new Set();
  for (const c of plan.closures ?? []) {
    const acts = ACTS_V4[c.kind];
    if (!acts) {
      bad.push(`closure ${c.id}: unknown kind`);
      continue;
    }
    const recovery = c.kind === 'verifierRecovery';
    if (!commits.includes(c.commit)) bad.push(`closure ${c.id}: commit ${c.commit} is not named`);
    if (!(c.records ?? []).includes('MEASUREMENTS.json')) bad.push(`closure ${c.id}: its measurement record is not read`);
    if (!who(c.initial?.credential) || !(c.initial?.verifier in verifiers)) bad.push(`closure ${c.id}: its initial credential is a principal and its initial verifier a verifier`);
    if (recovery !== ((c.initial?.roster ?? []).length === 3 && (c.initial?.roster ?? []).every(who))) bad.push(`closure ${c.id}: a recovery closure, and no other, has a roster of three principals`);
    if (!Array.isArray(c.eligible) || c.eligible.length !== 2 || c.eligible[0] !== c.initial?.verifier || !(c.eligible[1] === 'none' || c.eligible[1] in verifiers)) bad.push(`closure ${c.id}: its eligible set is the verifier it is born over and one other, or none`);
    if (!DECIMAL.test(String(c.mint ?? ''))) bad.push(`closure ${c.id}: the amount minted to it is not stated`);
    for (const [field, q] of Object.entries(c.parameters ?? {})) if (!q?.getter || !DECIMAL.test(String(q?.value ?? ''))) bad.push(`closure ${c.id}: parameter ${field} needs a getter and a value`);
    if (recovery && !(['recoveryDelay', 'recoveryExpiry', 'challengeLimit', 'probeGas'].every((f) => f in (c.parameters ?? {})) && COMMITTED.includes(c.knownAnswer) && (c.constructor ?? []).includes(`commitment:${c.knownAnswer}`))) bad.push(`closure ${c.id}: a recovery closure states its delay, its expiry, its limit, its probe allowance and the known answer it commits to`);
    const ctor = (t) => (Array.isArray(t) ? t.every(ctor) : t === '$asset' || t === 'codehash:none' || /^uint:[0-9]+$/.test(t) || (/^(verifier|codehash):/.test(t) && t.split(':')[1] in verifiers) || (/^(signer|handle):/.test(t) && who(t.split(':')[1])) || (/^commitment:/.test(t) && COMMITTED.includes(t.slice(11))) || (t.startsWith('parameter:') && t.slice(10) in (c.parameters ?? {})));
    if (!Array.isArray(c.constructor) || !c.constructor.every(ctor)) bad.push(`closure ${c.id}: a constructor argument is not one the runner can supply`);
    if ((ka.principal !== undefined && (c.initial?.credential === ka.principal || (c.initial?.roster ?? []).includes(ka.principal)))) bad.push(`closure ${c.id}: the party of the known answer holds a place`);
    const ids = new Set();
    const kept = new Set();
    const holder = { credential: c.initial?.credential, credentialBefore: undefined, pending: undefined };
    for (const s of c.script ?? []) {
      const at = `closure ${c.id}, step ${s.id}`;
      if (ids.has(s.id)) bad.push(`${at}: duplicate id`);
      ids.add(s.id);
      stepIds.add(`${c.id}:${s.id}`);
      if (!(s.act in acts)) {
        bad.push(`${at}: unknown act for a closure of this kind`);
        continue;
      }
      for (const f of acts[s.act]) if (!(f in s)) bad.push(`${at}: ${s.act} needs ${f}`);
      for (const f of ['nonce', 'deadline', 'amount', 'gas']) if (f in s && !DECIMAL.test(String(s[f]))) bad.push(`${at}: ${f} is not a number`);
      for (const f of ['incoming', 'ecdsaBy', 'pqBy', 'continuityBy', 'handle']) if (f in s && !party(s[f])) bad.push(`${at}: ${f} names no party`);
      if ('incomingVerifier' in s && !(s.incomingVerifier in verifiers)) bad.push(`${at}: it names no verifier`);
      if (s.act === 'replay' && (!kept.has(s.of) || !s.trial)) bad.push(`${at}: a replay is a trial of an earlier step that was kept`);
      if (s.pqFrom !== undefined && !(kept.has(s.pqFrom) && s.trial === true)) bad.push(`${at}: signatures are taken from an earlier step that was kept, in a trial`);
      if (s.keep !== undefined && s.keep !== true) bad.push(`${at}: keep is stated as true or not at all`);
      if (s.omit !== undefined && !(Array.isArray(s.omit) && s.omit.length > 0 && s.omit.every((x) => OMIT.includes(x)) && s.trial === true)) bad.push(`${at}: a leg is left out in a trial only, and it is one of ${OMIT.join(', ')}`);
      if (s.unsigned !== undefined && !(s.unsigned === true && s.trial === true && s.expect !== 'ACCEPT')) bad.push(`${at}: only a trial that is refused may go unsigned`);
      if (s.continuity !== undefined && !(s.act === 'replaceVerifier' && s.trial === true && ['authorization', 'replace-context'].includes(s.continuity))) bad.push(`${at}: another continuity leg is offered in a trial replacement only`);
      if (s.continuityFor !== undefined && !(s.act === 'replaceVerifier' && s.trial === true && s.continuityFor?.incomingVerifier in verifiers && Object.keys(s.continuityFor).length === 1)) bad.push(`${at}: a continuity leg made for another verifier is offered in a trial replacement only, and names that verifier`);
      if (s.knownAnswer !== undefined && !(s.act === 'initiateVerifierRecovery' && ANSWERS.includes(s.knownAnswer))) bad.push(`${at}: a known answer is offered to a replacing initiation, and it is one of ${ANSWERS.join(', ')}`);
      if (s.signedFor !== undefined) {
        const f = s.signedFor;
        const fine = s.trial === true && f && typeof f === 'object' && Object.keys(f).length > 0 && Object.keys(f).every((k) => ['incomingVerifier', 'incoming', 'ordinary', 'closure'].includes(k))
          && (f.incomingVerifier === undefined || f.incomingVerifier in verifiers) && (f.incoming === undefined || party(f.incoming)) && (f.ordinary === undefined || (f.ordinary === true && s.act === 'initiateVerifierRecovery'))
          && (f.closure === undefined || (f.closure in closures && closures[f.closure].contract === c.contract && (plan.closures ?? []).findIndex((x) => x.id === f.closure) < (plan.closures ?? []).findIndex((x) => x.id === c.id)));
        if (!fine) bad.push(`${at}: signedFor names, in a trial, another verifier, another incoming credential, the ordinary recovery, or an earlier closure of the same contract`);
      }
      if ('seats' in s) {
        const seats = s.seats.map(([seat]) => Number(seat));
        const proper = seats.length === 2 && seats[0] < seats[1] && seats[1] <= 2;
        const shown = s.trial === true && (s.expect === 'BadSeats' || s.alsoBadSeats === true);
        if (seats.length !== 2 || proper === shown) bad.push(shown ? `${at}: a trial of bad seats gives seats that are in order` : `${at}: two different seats in increasing order`);
        if (shown && s.unsigned !== true) bad.push(`${at}: a trial of bad seats goes unsigned`);
        if (s.alsoBadSeats !== undefined && !(s.trial === true && s.alsoBadSeats === true && s.expect !== 'BadSeats' && s.expect !== 'ACCEPT')) bad.push(`${at}: alsoBadSeats marks a trial refused for something checked before its seats`);
        if (!s.seats.every(([, e, p]) => who(e) && (p === undefined || who(p)))) bad.push(`${at}: a seat is signed by no principal`);
      }
      if (s.act === 'switch') {
        if (s.trial || !(s.fixture in answering) || !['on', 'off'].includes(s.to) || answering[s.fixture] === s.to) bad.push(`${at}: a fixture that can be switched is flipped, on the main line`);
        else answering[s.fixture] = s.to;
      }
      // every transaction is mined at a time the plan pins, and time never goes back
      if (!/^[1-9][0-9]{9}$/.test(String(s.at ?? ''))) {
        bad.push(`${at}: no pinned block time`);
        continue;
      }
      if (BigInt(s.at) <= clock) bad.push(`${at}: its block time is not after the chain's`);
      if (!s.trial) clock = BigInt(s.at);
      if (typeof s.expect !== 'string' || s.expect === '') bad.push(`${at}: no expected outcome`);
      if (!s.trial && s.expect !== 'ACCEPT') bad.push(`${at}: a step of the main line must be accepted`);
      if (typeof s.what !== 'string' || s.what === '') bad.push(`${at}: it does not say what it shows`);
      if (s.keep === true || !s.trial) kept.add(s.id);
      if (!s.trial) {
        stages.add(`${c.id}:${s.id}`);
        const pending = holder.pending;
        if (s.act === 'initiateRecovery' || s.act === 'initiateVerifierRecovery') holder.pending = s.incoming;
        if (s.act === 'executeRecovery') Object.assign(holder, { credentialBefore: holder.credential, credential: pending, pending: undefined });
        if (s.act === 'cancelRecoveryByQuorum' || s.act === 'cancelRecovery') holder.pending = undefined;
        before.set(`${c.id}:${s.id}`, { credential: holder.credentialBefore });
      }
    }
    if (ids.size === 0) bad.push(`closure ${c.id}: no script`);
  }

  const ids = new Set();
  const byContext = new Map();
  for (const p of plan.profiles ?? []) {
    if (ids.has(p.id)) bad.push(`profile ${p.id}: duplicate id`);
    ids.add(p.id);
    const c = closures[p.closure];
    if (!c) bad.push(`profile ${p.id}: unknown closure`);
    else if (c.commit !== p.source || c.contract !== p.contract) bad.push(`profile ${p.id}: its source and contract are not its closure's`);
    if (!stages.has(p.stage) || (c && !String(p.stage).startsWith(`${c.id}:`))) bad.push(`profile ${p.id}: its stage is no step of the main line of its closure`);
    const bind = p.bind ?? {};
    if (!party(bind.signer) || (principals[bind.signer] ?? principals[plan.republished?.[bind.signer]?.of]) !== p.signer) bad.push(`profile ${p.id}: signer ${p.signer} is not the key of its signing party`);
    for (const [role, name] of Object.entries(bind)) if (!party(name)) bad.push(`profile ${p.id}: role ${role} is bound to no party`);
    const named = p.verifiers ?? {};
    for (const [role, id] of Object.entries(named)) if (!VERIFIER_ROLES.includes(role) || !(id in verifiers)) bad.push(`profile ${p.id}: ${role} names no verifier`);
    if (!/^[\x20-\x7e]{1,255}$/.test(p.context ?? '')) bad.push(`profile ${p.id}: the context must be 1 to 255 printable ASCII bytes`);
    // a context may be shared only by one message function of one contract: from different seats, at different stages
    // or in different closures
    const sharing = byContext.get(p.context) ?? [];
    if (sharing.some((q) => q.messageFunction !== p.messageFunction || q.contract !== p.contract || (q.closure === p.closure && q.stage === p.stage && (q.seat === undefined || q.seat === p.seat)))) bad.push(`profile ${p.id}: its context is another profile's`);
    byContext.set(p.context, [...sharing, p]);
    const argOk = (t) => ['$to', '$amount', '$nonce', '$deadline', '$seat'].includes(t) || (/^(role|handle):/.test(t) && t.split(':')[1] in bind) || (t.startsWith('verifier:') && t.slice(9) in named);
    if (!Array.isArray(p.args) || !p.args.every(argOk)) bad.push(`profile ${p.id}: an argument is not one the runner can supply`);
    for (const a of p.acts ?? []) if (!actIds.includes(a)) bad.push(`profile ${p.id}: act ${a} is no act`);
    if (p.acts && !p.acts.includes(plan.negativeBaseAct)) bad.push(`profile ${p.id}: its acts leave out the base act of the invalid cases`);
    const usesSeat = (p.args ?? []).includes('$seat');
    if (usesSeat !== /^[0-9]+$/.test(String(p.seat ?? ''))) bad.push(`profile ${p.id}: a seat is stated exactly when the message function takes one`);
    const names = new Set();
    let sum = 0;
    let recorded = false;
    if (p.headless) {
      // the one message with no head: a fixed text
      if (p.headless !== true || JSON.stringify(p.layout) !== JSON.stringify([['knownAnswerText', String((ka.message ?? '').length)]]) || p.context !== ka.context || p.signer !== ka.key || (p.acts ?? []).length !== 1) bad.push(`profile ${p.id}: a message with no head is the known answer's text, signed by its key under its context, read once`);
      sum = (ka.message ?? '').length;
    } else {
      if (!HEADS.includes(p.head) || !('verifier' in named)) bad.push(`profile ${p.id}: it does not say which verifier its head names`);
      if (!DECIMAL.test(String(p.expect?.verifierGeneration ?? ''))) bad.push(`profile ${p.id}: it does not state the verifier generation it expects`);
      if ((c?.kind === 'verifierRecovery') !== DECIMAL.test(String(p.expect?.credentialGeneration ?? ''))) bad.push(`profile ${p.id}: a credential generation is expected exactly in a recovery closure`);
      for (const [name, width] of p.layout ?? []) {
        if (names.has(name)) bad.push(`profile ${p.id}: duplicate field ${name}`);
        names.add(name);
        const [role, part] = name.split('.');
        recorded ||= REQUEST_FIELDS_V4.includes(name);
        const verifierField = VERIFIER_ROLES.find((r) => name === r || name === `${r}CodeHash`);
        const want = part === undefined ? (verifierField && !(verifierField in named) ? undefined : (SCALAR_WIDTH_V4[name] ?? (name in (c?.parameters ?? {}) ? 8 : undefined))) : PRINCIPAL_PARTS.includes(part) && role in bind ? PART_WIDTH[part] : undefined;
        if (want === undefined) bad.push(`profile ${p.id}: field ${name} is not one the runner can obtain`);
        else if (String(want) !== String(width)) bad.push(`profile ${p.id}: field ${name} is ${want} bytes, the layout says ${width}`);
        sum += Number(width);
      }
      // a message may name the recorded request by its nonce alone (a withdrawal) or whole, with its window (the proof
      // of possession, whose head then names the verifier the request names): each field named is expected, and no other
      for (const f of REQUEST_FIELDS_V4) if (names.has(f) !== DECIMAL.test(String(p.expect?.[f] ?? ''))) bad.push(`profile ${p.id}: ${f} is expected exactly when its layout names it`);
      const whole = REQUEST_FIELDS_V4.every((f) => names.has(f));
      if (recorded && !whole && !(names.has('requestNonce') && names.size > 0 && !names.has('executableAt') && !names.has('expiresAt'))) bad.push(`profile ${p.id}: a message names a request by its nonce, or whole`);
      if ((p.head === 'request') !== whole) bad.push(`profile ${p.id}: a head that names the request's verifier belongs to a message that names the whole request`);
      if ((p.layout ?? []).some(([n]) => n === 'requestNonce') && (p.layout ?? []).some(([n]) => n === 'nonce') && (plan.acts ?? []).some((a) => String(a.nonce) === String(p.expect?.requestNonce))) bad.push(`profile ${p.id}: an act's nonce equals the request's nonce`);
    }
    if (String(sum) !== p.messageBytes) bad.push(`profile ${p.id}: the layout is ${sum} bytes, messageBytes says ${p.messageBytes}`);
    if ('superseded' in p && (!keyIds.includes(p.superseded) || p.superseded === p.signer)) bad.push(`profile ${p.id}: the superseded key is another key`);
    // the superseded key is derived from the script: the credential before the last executed recovery. No other
    // role changes hands in these closures (a replacement keeps the credential's key).
    const was = before.get(p.stage);
    const previous = was && String(p.roleString ?? '').endsWith('.Credential') ? was.credential : undefined;
    if (principals[previous] !== p.superseded) bad.push(`profile ${p.id}: its superseded key must be ${principals[previous] ?? 'absent'}, the holder of its role before the last change`);
  }
  if (ids.size === 0) bad.push('no profile');

  const pinned = new Set((plan.closures ?? []).flatMap((c) => closureFiles(c).map((f) => `${c.commit}/${f}`)));
  for (const d of plan.vault?.documents ?? []) {
    if (!commits.includes(d?.commit) || typeof d?.file !== 'string' || d.file === '' || d.file.includes('..')) bad.push(`document ${d?.file}: a file under a named commit`);
    else pinned.add(`${d.commit}/${d.file}`);
  }
  const statementIds = new Set();
  for (const q of plan.statements ?? []) {
    if (statementIds.has(q.id)) bad.push(`statement ${q.id}: duplicate id`);
    statementIds.add(q.id);
    if (!pinned.has(`${q.commit}/${q.file}`)) bad.push(`statement ${q.id}: its file is not one the plan pins`);
    if (typeof q.text !== 'string' || q.text.length < 12 || /[^\x20-\x7e]/.test(q.text)) bad.push(`statement ${q.id}: a quotation is at least twelve printable ASCII characters of one line`);
    if (q.absent !== undefined && q.absent !== true) bad.push(`statement ${q.id}: absent is stated as true or not at all`);
  }
  // what the plan says a property rests on: each row names what it depends on, and the steps and quotations behind it
  const rowIds = new Set();
  for (const b of plan.boundaries ?? []) {
    if (rowIds.has(b.id)) bad.push(`boundary ${b.id}: duplicate id`);
    rowIds.add(b.id);
    if (typeof b.property !== 'string' || b.property === '' || typeof b.observed !== 'string' || b.observed === '') bad.push(`boundary ${b.id}: it states a property and what was observed`);
    // "dependsOn": varied here, and the property changed with it; "read": the sources say so, and nothing here varied it
    const read = b.read ?? [];
    if (!Array.isArray(b.dependsOn) || !Array.isArray(read) || b.dependsOn.length + read.length === 0 || ![...b.dependsOn, ...read].every((d) => DEPENDS.includes(d))) bad.push(`boundary ${b.id}: it depends on one or more of ${DEPENDS.join(', ')}`);
    else if (read.some((d) => b.dependsOn.includes(d))) bad.push(`boundary ${b.id}: what was varied here is not also given as read`);
    if (!Array.isArray(b.steps) || b.steps.length === 0) bad.push(`boundary ${b.id}: no step is named`);
    for (const x of b.steps ?? []) if (!stepIds.has(x)) bad.push(`boundary ${b.id}: ${x} is no step`);
    for (const x of b.statements ?? []) if (!statementIds.has(x)) bad.push(`boundary ${b.id}: ${x} is no statement`);
  }
  // a figure of a closure's measurement record, set beside the scripted call most like it
  for (const f of plan.recordedFigures ?? []) {
    if (!(f?.closure in closures) || typeof f?.record !== 'string' || f.record === '' || !stages.has(f?.step) || !String(f.step).startsWith(`${f.closure}:`) || typeof f?.what !== 'string' || f.what === '') bad.push(`recorded figure ${f?.record}: a closure, a figure of its measurement record, a step of its main line and what it is`);
  }
  // what the plan hands to engineering: each discrepancy names its steps and the quotations it is measured against
  const KINDS = ['Documentation', 'Behaviour', 'Open decision'];
  const findingIds = new Set();
  for (const f of plan.discrepancies ?? []) {
    if (findingIds.has(f.id)) bad.push(`discrepancy ${f.id}: duplicate id`);
    findingIds.add(f.id);
    if (!KINDS.includes(f.kind)) bad.push(`discrepancy ${f.id}: unknown kind`);
    for (const key of ['stated', 'measured', 'action']) if (typeof f[key] !== 'string' || f[key] === '') bad.push(`discrepancy ${f.id}: no ${key}`);
    if (!Array.isArray(f.steps) || f.steps.length === 0) bad.push(`discrepancy ${f.id}: no step is named`);
    for (const x of f.steps ?? []) if (!stepIds.has(x)) bad.push(`discrepancy ${f.id}: ${x} is no step`);
    for (const x of f.statements ?? []) if (!statementIds.has(x)) bad.push(`discrepancy ${f.id}: ${x} is no statement`);
  }
  return bad;
}
