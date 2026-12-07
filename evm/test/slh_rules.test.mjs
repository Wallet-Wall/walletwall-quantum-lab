// Diverse authorization 01: the reading rules of the SLH-DSA measurement. Node.js built-ins only, offline.
// Run: node --test evm/test/slh_rules.test.mjs
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { TX_GAS_CAP, caseProblem, capHeadroom, cappedOutcome, verdictOf } from '../src/slh_rules.mjs';

const TRUE = '0x' + '0'.repeat(63) + '1';
const FALSE = '0x' + '0'.repeat(64);
const two = (v) => ({ a: v, b: v });

test('a verdict is a 32-byte boolean and nothing else', () => {
  assert.deepEqual(verdictOf(true, TRUE), { outcome: 'ACCEPT', detail: 'true' });
  assert.deepEqual(verdictOf(true, FALSE), { outcome: 'REJECT', detail: 'false' });
  assert.equal(verdictOf(true, '0x').outcome, 'UNEXPECTED');
  assert.equal(verdictOf(true, '0x01').outcome, 'UNEXPECTED');
  assert.equal(verdictOf(true, '0xeeeeeeee').outcome, 'UNEXPECTED');
  assert.equal(verdictOf(true, '0x' + '0'.repeat(63) + '2').outcome, 'UNEXPECTED');
  assert.equal(verdictOf(true, TRUE + '00').outcome, 'UNEXPECTED');
  // a failed call is never a rejection, whatever it returned
  assert.deepEqual(verdictOf(false, '0x'), { outcome: 'FAILED', detail: 'no return data' });
  assert.equal(verdictOf(false, FALSE).outcome, 'FAILED');
  assert.equal(verdictOf(false, TRUE).outcome, 'FAILED');
  assert.notEqual(verdictOf(false, '0xeeeeeeee').detail, 'no return data');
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
  // a call that returned something that is not a verdict is not out of gas either
  assert.equal(cappedOutcome({ outcome: 'UNEXPECTED', detail: '0 bytes returned', gas: 2_600 }, { outcome: 'ACCEPT', gas: 26_589_484 }), 'UNEXPECTED');
});

test('a case is consistent only with its expected verdict, or with no verdict under the cap', () => {
  const accept = { id: 'x', expect: 'ACCEPT', wellFormed: true, offchain: two('accepted') };
  const reject = { id: 'y', expect: 'REJECT', wellFormed: true, offchain: two('rejected') };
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
  assert.match(caseProblem(reject, { outcome: 'REJECT' }, 'UNEXPECTED'), /capped outcome UNEXPECTED/);
  assert.match(caseProblem({ expect: 'MAYBE', wellFormed: true }, { outcome: 'ACCEPT' }, 'ACCEPT'), /unknown expectation/);
  assert.match(caseProblem({ expect: 'REJECT', offchain: two('rejected') }, { outcome: 'REJECT' }, 'REJECT'), /well formed/);
});

test('an off-chain opinion must be the expected one; unsupported is no opinion', () => {
  const ok = { outcome: 'ACCEPT' };
  const no = { outcome: 'REJECT' };
  const A = (offchain) => ({ expect: 'ACCEPT', wellFormed: true, offchain });
  assert.match(caseProblem(A({ a: 'accepted', b: 'rejected' }), ok, 'ACCEPT'), /b said rejected/);
  assert.match(caseProblem(A({ a: 'refused', b: 'accepted' }), ok, 'ACCEPT'), /a said refused/);
  assert.match(caseProblem(A({ a: 'disagreement', b: 'accepted' }), ok, 'ACCEPT'), /a said disagreement/);
  assert.match(caseProblem({ expect: 'REJECT', wellFormed: true, offchain: { a: 'accepted', b: 'rejected' } }, no, 'REJECT'), /a said accepted/);
  assert.match(caseProblem({ expect: 'REJECT', wellFormed: false, offchain: { a: 'aborted', b: 'rejected' } }, no, 'REJECT'), /a said aborted/);
  // a refusal agrees with an expected rejection of a malformed input, and with nothing else
  assert.equal(caseProblem({ expect: 'REJECT', wellFormed: false, offchain: { a: 'refused', b: 'rejected' } }, no, 'REJECT'), null);
  assert.equal(caseProblem({ expect: 'REJECT', wellFormed: false, offchain: two('refused') }, no, 'REJECT'), null);
  assert.match(caseProblem({ expect: 'REJECT', wellFormed: true, offchain: { a: 'refused', b: 'rejected' } }, no, 'REJECT'), /a said refused/);
});

test('an expectation needs two opinions, and unsupported is not one of them', () => {
  const ok = { outcome: 'ACCEPT' };
  const no = { outcome: 'REJECT' };
  assert.equal(caseProblem({ expect: 'ACCEPT', wellFormed: true, offchain: { a: 'accepted', b: 'accepted', c: 'unsupported' } }, ok, 'ACCEPT'), null);
  assert.match(caseProblem({ expect: 'ACCEPT', wellFormed: true, offchain: { a: 'accepted', b: 'unsupported' } }, ok, 'ACCEPT'), /only 1 off-chain opinions/);
  assert.match(caseProblem({ expect: 'ACCEPT', wellFormed: true, offchain: { a: 'unsupported', b: 'unsupported' } }, ok, 'ACCEPT'), /only 0/);
  assert.match(caseProblem({ expect: 'REJECT', wellFormed: false, offchain: {} }, no, 'REJECT'), /only 0/);
  assert.match(caseProblem({ expect: 'REJECT', wellFormed: false }, no, 'REJECT'), /only 0/);
  // the one kind of case that rests on the construction alone has to say so, and then carries no opinion
  assert.equal(caseProblem({ expect: 'REJECT', wellFormed: false, notExpressibleOffChain: true, offchain: {} }, no, 'REJECT'), null);
  assert.match(caseProblem({ expect: 'REJECT', wellFormed: false, notExpressibleOffChain: true, offchain: two('rejected') }, no, 'REJECT'), /carries opinions/);
});

test('the cap is the EIP-7825 figure and headroom is measured against it', () => {
  assert.equal(TX_GAS_CAP, 2 ** 24);
  assert.deepEqual(capHeadroom(TX_GAS_CAP), { fitsCap: true, headroom: 0 });
  assert.deepEqual(capHeadroom(TX_GAS_CAP + 1), { fitsCap: false, headroom: -1 });
  assert.deepEqual(capHeadroom(1_920_857), { fitsCap: true, headroom: 14_856_359 });
});
