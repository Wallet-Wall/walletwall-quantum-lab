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
