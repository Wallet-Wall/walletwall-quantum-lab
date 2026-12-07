// The reading rules of the SLH-DSA measurement (src/slh.mjs), kept free of imports so that they are tested offline
// (test/slh_rules.test.mjs). They turn a call's raw result into one of ACCEPT, REJECT, OUT_OF_GAS, FAILED or
// UNEXPECTED, and decide whether a case's results are consistent with what was expected of it.
//
// The rule that matters most: a call that ran out of gas gave NO verdict. It is never read as a rejection.

/** EIP-7825 (Osaka): the most gas one transaction may carry. */
export const TX_GAS_CAP = 16_777_216;

/** One call's verdict as the harness reads it: a 32-byte boolean, or a failed call. `ret` is 0x-prefixed hex. */
export function verdictOf(success, ret) {
  const h = String(ret).replace(/^0x/, '');
  if (!success) return { outcome: 'FAILED', detail: h.length === 0 ? 'no return data' : '0x' + h.slice(0, 8) };
  if (h.length !== 64) return { outcome: 'UNEXPECTED', detail: `${h.length / 2} bytes returned` };
  const v = BigInt('0x' + h);
  if (v === 1n) return { outcome: 'ACCEPT', detail: 'true' };
  if (v === 0n) return { outcome: 'REJECT', detail: 'false' };
  return { outcome: 'UNEXPECTED', detail: 'not a boolean' };
}

/**
 * What a case's result under the cap means, given its result without the cap. A call that fails with no return data
 * under the cap, while the same call completes without it and needs more gas than the capped call consumed, ran out
 * of gas. Any other failure stays a failure. The gas compared is that of the forwarded call, which receives at most
 * 63/64 of what its caller has left: whether a direct transaction fits under the cap is decided separately, by the
 * status of that transaction (`capHeadroom` and the direct transactions of src/slh.mjs).
 */
export function cappedOutcome(capped, uncapped) {
  if (capped.outcome !== 'FAILED') return capped.outcome;
  const completed = uncapped.outcome === 'ACCEPT' || uncapped.outcome === 'REJECT';
  return capped.detail === 'no return data' && completed && uncapped.gas > capped.gas ? 'OUT_OF_GAS' : 'FAILED';
}

/**
 * The consistency rule for one case; returns a reason when it is broken, else null.
 * - without the cap, the on-chain verdict must be the expected one;
 * - under the cap it must be the expected one or no verdict at all (out of gas), never the opposite verdict;
 * - every off-chain implementation that gave an opinion must have given the expected one. `unsupported` is no
 *   opinion: it neither supports nor contradicts an expectation. `refused` (the input never reached the primitive)
 *   contradicts an expected acceptance, and agrees with an expected rejection only when the input is malformed: a
 *   well-formed input must have been rejected by the primitive itself;
 * - at least two implementations must have given an opinion, unless the case is marked as one that cannot be put to
 *   an off-chain implementation at all.
 */
export function caseProblem(c, uncapped, cappedOut) {
  if (c.expect !== 'ACCEPT' && c.expect !== 'REJECT') return `unknown expectation ${c.expect}`;
  if (typeof c.wellFormed !== 'boolean') return 'the case does not say whether its input is well formed';
  if (uncapped.outcome !== c.expect) return `uncapped outcome ${uncapped.outcome}, expected ${c.expect}`;
  if (cappedOut !== c.expect && cappedOut !== 'OUT_OF_GAS') return `capped outcome ${cappedOut}, expected ${c.expect} or OUT_OF_GAS`;
  let opinions = 0;
  for (const [name, v] of Object.entries(c.offchain ?? {})) {
    if (v === 'unsupported') continue;
    const ok = c.expect === 'ACCEPT' ? v === 'accepted' : v === 'rejected' || (v === 'refused' && !c.wellFormed);
    if (!ok) return `${name} said ${v}, expected ${c.expect}`;
    opinions += 1;
  }
  if (c.notExpressibleOffChain === true) return opinions === 0 ? null : 'a case marked as not expressible off-chain carries opinions';
  if (opinions < 2) return `only ${opinions} off-chain opinions`;
  return null;
}

/** Whether a completed transaction's gas fits under the cap, and by how much (negative: the excess). */
export function capHeadroom(gasUsed) {
  return { fitsCap: gasUsed <= TX_GAS_CAP, headroom: TX_GAS_CAP - gasUsed };
}
