// Diverse authorization 01: the reading rules of the SLH-DSA measurement. Node.js built-ins only, offline.
// Run: node --test evm/test/slh_rules.test.mjs
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { TX_GAS_CAP, caseProblem, capHeadroom, cappedOutcome, verdictOf } from '../src/slh_rules.mjs';

const TRUE = '0x' + '0'.repeat(63) + '1';
const FALSE = '0x' + '0'.repeat(64);

test('a verdict is a 32-byte boolean and nothing else', () => {
  assert.deepEqual(verdictOf(true, TRUE), { outcome: 'ACCEPT', detail: 'true' });
  assert.deepEqual(verdictOf(true, FALSE), { outcome: 'REJECT', detail: 'false' });
  assert.equal(verdictOf(true, '0x').outcome, 'UNEXPECTED');
  assert.equal(verdictOf(true, '0x01').outcome, 'UNEXPECTED');
  assert.equal(verdictOf(true, '0x' + '0'.repeat(63) + '2').outcome, 'UNEXPECTED');
  assert.equal(verdictOf(true, TRUE + '00').outcome, 'UNEXPECTED');
  // a failed call is never a rejection, whatever it returned
  assert.deepEqual(verdictOf(false, '0x'), { outcome: 'FAILED', detail: 'no return data' });
  assert.equal(verdictOf(false, FALSE).outcome, 'FAILED');
  assert.equal(verdictOf(false, TRUE).outcome, 'FAILED');
});

test('running out of gas under the cap is no verdict, and only that failure is read as running out of gas', () => {
  const failed = { outcome: 'FAILED', detail: 'no return data', gas: 16_230_450 };
  assert.equal(cappedOutcome(failed, { outcome: 'ACCEPT', gas: 26_589_484 }), 'OUT_OF_GAS');
  assert.equal(cappedOutcome(failed, { outcome: 'REJECT', gas: 26_589_484 }), 'OUT_OF_GAS');
  // a verdict under the cap is kept as it is
  assert.equal(cappedOutcome({ outcome: 'REJECT', detail: 'false', gas: 30_000 }, { outcome: 'REJECT', gas: 30_000 }), 'REJECT');
  assert.equal(cappedOutcome({ outcome: 'ACCEPT', detail: 'true', gas: 1_899_261 }, { outcome: 'ACCEPT', gas: 1_899_261 }), 'ACCEPT');
  // a failure that the uncapped run does not explain stays a failure
  assert.equal(cappedOutcome(failed, { outcome: 'ACCEPT', gas: 1_899_261 }), 'FAILED');
  assert.equal(cappedOutcome(failed, { outcome: 'FAILED', gas: 99_000_000 }), 'FAILED');
  assert.equal(cappedOutcome({ outcome: 'FAILED', detail: '0x08c379a0', gas: 16_230_450 }, { outcome: 'ACCEPT', gas: 26_589_484 }), 'FAILED');
});

test('a case is consistent only with its expected verdict, or with no verdict under the cap', () => {
  const accept = { id: 'x', expect: 'ACCEPT', offchain: { a: 'accepted', b: 'accepted' } };
  const reject = { id: 'y', expect: 'REJECT', offchain: { a: 'rejected', b: 'refused' } };
  assert.equal(caseProblem(accept, { outcome: 'ACCEPT' }, 'ACCEPT'), null);
  assert.equal(caseProblem(accept, { outcome: 'ACCEPT' }, 'OUT_OF_GAS'), null);
  assert.equal(caseProblem(reject, { outcome: 'REJECT' }, 'REJECT'), null);
  assert.equal(caseProblem(reject, { outcome: 'REJECT' }, 'OUT_OF_GAS'), null);
  // the opposite verdict, on either network
  assert.match(caseProblem(accept, { outcome: 'REJECT' }, 'REJECT'), /uncapped outcome REJECT/);
  assert.match(caseProblem(reject, { outcome: 'ACCEPT' }, 'ACCEPT'), /uncapped outcome ACCEPT/);
  assert.match(caseProblem(reject, { outcome: 'REJECT' }, 'ACCEPT'), /capped outcome ACCEPT/);
  assert.match(caseProblem(accept, { outcome: 'ACCEPT' }, 'REJECT'), /capped outcome REJECT/);
  // without the cap there must be a verdict: running out of gas or failing there is a problem
  assert.match(caseProblem(accept, { outcome: 'FAILED' }, 'OUT_OF_GAS'), /uncapped outcome FAILED/);
  assert.match(caseProblem(reject, { outcome: 'REJECT' }, 'FAILED'), /capped outcome FAILED/);
  assert.match(caseProblem({ expect: 'MAYBE' }, { outcome: 'ACCEPT' }, 'ACCEPT'), /unknown expectation/);
});

test('an off-chain opinion must be the expected one; unsupported is no opinion', () => {
  const ok = { outcome: 'ACCEPT' };
  assert.match(caseProblem({ expect: 'ACCEPT', offchain: { a: 'accepted', b: 'rejected' } }, ok, 'ACCEPT'), /b said rejected/);
  // a refusal agrees with an expected rejection and contradicts an expected acceptance
  assert.match(caseProblem({ expect: 'ACCEPT', offchain: { a: 'refused' } }, ok, 'ACCEPT'), /a said refused/);
  assert.equal(caseProblem({ expect: 'REJECT', offchain: { a: 'refused' } }, { outcome: 'REJECT' }, 'REJECT'), null);
  assert.match(caseProblem({ expect: 'REJECT', offchain: { a: 'accepted' } }, { outcome: 'REJECT' }, 'REJECT'), /a said accepted/);
  // unsupported neither helps nor hurts; any other word is a problem
  assert.equal(caseProblem({ expect: 'ACCEPT', offchain: { a: 'accepted', b: 'unsupported' } }, ok, 'ACCEPT'), null);
  assert.match(caseProblem({ expect: 'ACCEPT', offchain: { a: 'disagreement' } }, ok, 'ACCEPT'), /a said disagreement/);
  assert.match(caseProblem({ expect: 'REJECT', offchain: { a: 'aborted' } }, { outcome: 'REJECT' }, 'REJECT'), /a said aborted/);
  assert.equal(caseProblem({ expect: 'REJECT' }, { outcome: 'REJECT' }, 'REJECT'), null);
});

test('the cap is the EIP-7825 figure and headroom is measured against it', () => {
  assert.equal(TX_GAS_CAP, 2 ** 24);
  assert.deepEqual(capHeadroom(TX_GAS_CAP), { fitsCap: true, headroom: 0 });
  assert.deepEqual(capHeadroom(TX_GAS_CAP + 1), { fitsCap: false, headroom: -1 });
  assert.deepEqual(capHeadroom(1_920_857), { fitsCap: true, headroom: 14_856_359 });
});
