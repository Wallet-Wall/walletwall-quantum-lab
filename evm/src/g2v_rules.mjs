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
