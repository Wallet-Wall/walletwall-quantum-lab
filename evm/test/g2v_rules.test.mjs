// Gen-2 verifier conformance 01: the rules that need nothing installed (node --test, offline).
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { CREDENTIAL_UNITS, OUT_OF_GAS_MARGIN, SPEND_UNITS, SPIKE_FILES, VAULT_FILES, VENDORED_UNITS, closureFiles, fieldOffsets, planProblems, planProblemsV2, readForward } from '../src/g2v_rules.mjs';

const here = (rel) => new URL(rel, import.meta.url);
const plan = () => JSON.parse(readFileSync(here('../../experiments/g2v01/plan.json'), 'utf8'));
const lock = JSON.parse(readFileSync(here('../g2v-vault.lock.json'), 'utf8'));
const ONE = '0x' + '0'.repeat(63) + '1';
const ZERO = '0x' + '0'.repeat(64);
const fwd = (success, ret, gasUsed = 1_000_000, gasAvailable = 16_000_000) => readForward({ success, ret, gasUsed, gasAvailable });

test('a forwarded call is an acceptance only for 32 bytes holding 1', () => {
  assert.equal(fwd(true, ONE).outcome, 'ACCEPT');
  assert.equal(fwd(true, ZERO).outcome, 'REJECT');
  // what the closures refuse as well: another word, another length, a failed call
  assert.equal(fwd(true, '0x' + '0'.repeat(63) + '2').outcome, 'UNEXPECTED');
  assert.equal(fwd(true, '0x' + 'f'.repeat(64)).outcome, 'UNEXPECTED');
  assert.equal(fwd(true, '0x' + '0'.repeat(62)).outcome, 'UNEXPECTED');
  assert.equal(fwd(true, ONE + '00').outcome, 'UNEXPECTED');
  assert.equal(fwd(true, '0x').outcome, 'UNEXPECTED');
  assert.equal(fwd(false, ONE).outcome, 'REVERT');
});

test('a revert is a refusal and running out of gas is no verdict: neither is a rejection', () => {
  assert.deepEqual(fwd(false, '0x12345678aa'), { outcome: 'REVERT', detail: '0x12345678', gas: 1_000_000 });
  assert.equal(fwd(false, '0x').outcome, 'REVERT');
  const available = 16_000_000;
  const all = Math.floor((available * 63) / 64);
  assert.equal(fwd(false, '0x', all, available).outcome, 'NO_VERDICT');
  assert.equal(fwd(false, '0x', all - OUT_OF_GAS_MARGIN, available).outcome, 'NO_VERDICT');
  assert.equal(fwd(false, '0x', all - OUT_OF_GAS_MARGIN - 1, available).outcome, 'REVERT');
  // return data means the callee ended by itself, however much gas it used
  assert.equal(fwd(false, '0x12345678', all, available).outcome, 'REVERT');
});

test('the committed plan can be run, and each kind of defect in it is named', () => {
  assert.deepEqual(planProblems(plan()), []);
  const broken = [
    [(p) => (p.profiles[0].messageBytes = '437'), /messageBytes says 437/],
    [(p) => p.profiles[1].layout.pop(), /the layout is 436 bytes/],
    [(p) => (p.profiles[2].context = p.profiles[1].context), /another profile's/],
    [(p) => (p.profiles[3].signer = 'K9'), /is no key/],
    [(p) => (p.profiles[0].context = ''), /printable ASCII/],
    [(p) => (p.profiles[0].context = 'a'.repeat(256)), /printable ASCII/],
    [(p) => p.profiles[0].layout.push(['to', '20']), /duplicate field to/],
    [(p) => (p.negativeBaseAct = 'A9'), /names no act/],
    [(p) => p.keys.pop(), /at least three/],
    [(p) => (p.profiles[1].id = p.profiles[0].id), /duplicate id/],
    [(p) => (p.profiles[0].source = 'elsewhere'), /unknown source/],
    [(p) => (p.profiles = []), /no profile/],
  ];
  for (const [edit, want] of broken) {
    const p = plan();
    edit(p);
    assert.match(planProblems(p).join('; '), want);
  }
});

test('field offsets follow the layout', () => {
  const p = plan().profiles[0];
  const o = fieldOffsets(p.layout);
  assert.deepEqual(o.messageType, [0, 32]);
  assert.deepEqual(o.deadline, [428, 8]);
  assert.equal(Object.keys(o).length, 17);
  assert.throws(() => fieldOffsets([['a', '1'], ['a', '1']]), /duplicate/);
});

test('the pin lock lists exactly the files the harness reads, under the commits the plan names', () => {
  const p = plan();
  const want = [
    ...VAULT_FILES.published.map((f) => `${p.vault.published.commit}/${f}`),
    ...VAULT_FILES.unpublished.map((f) => `${p.vault.unpublished.commit}/${f}`),
  ].sort();
  assert.deepEqual(Object.keys(lock.files).sort(), want);
  assert.deepEqual(lock.commits, { published: p.vault.published.commit, unpublished: p.vault.unpublished.commit });
  for (const d of Object.values(lock.files)) assert.match(d, /^[0-9a-f]{128}$/);
  assert.equal(Object.keys(VENDORED_UNITS).length, 9);
  for (const f of Object.values(SPEND_UNITS)) assert.ok(VAULT_FILES.published.includes(f));
  for (const f of Object.values(CREDENTIAL_UNITS)) assert.ok(VAULT_FILES.unpublished.includes(f) && !VAULT_FILES.published.includes(f));
  // the verifier's files are pinned under both commits, and the lock holds the same digest for each under both
  assert.equal(SPIKE_FILES.length, 15);
  for (const f of SPIKE_FILES) {
    assert.ok(VAULT_FILES.published.includes(f) && VAULT_FILES.unpublished.includes(f));
    assert.equal(lock.files[`${p.vault.published.commit}/${f}`], lock.files[`${p.vault.unpublished.commit}/${f}`]);
  }
});

test('every profile of the unpublished commit says so, and the spend closure does not', () => {
  for (const p of plan().profiles) assert.equal(p.source, p.contract === 'VaultPqSpendClosurePrototype' ? 'published' : 'unpublished');
});

// ---- plan version 2 (Gen-2 guardian conformance 01)
const plan2 = () => JSON.parse(readFileSync(here('../../experiments/g2g01/plan.json'), 'utf8'));
const lock2 = JSON.parse(readFileSync(here('../g2g-vault.lock.json'), 'utf8'));

test('the committed version-2 plan can be run, and each kind of defect in it is named', () => {
  assert.deepEqual(planProblemsV2(plan2()), []);
  const broken = [
    [(p) => (p.principals.incoming = 'K1'), /one key serves two principals/],
    [(p) => (p.principals.incoming = 'K9'), /K9 is no key/],
    [(p) => p.keys.pop(), /exactly one key must serve no principal/],
    [(p) => p.keys.push({ id: 'KY', role: '' }), /exactly one key must serve no principal/],
    [(p) => (p.profiles[1].signer = 'G2'), /is not the key of principal guardian0/],
    [(p) => (p.profiles[1].seat = '1'), /its context is another profile's/],
    [(p) => (p.profiles[3].seat = '0'), /its context is another profile's/],
    [(p) => (p.profiles[1].phase = 'later'), /unknown phase/],
    [(p) => p.profiles[0].args.push('$block'), /an argument is not one the runner can supply/],
    [(p) => (p.profiles[1].args[1] = 'principal:nobody'), /an argument is not one the runner can supply/],
    [(p) => (p.profiles[5].args[1] = 'roster:guardian9'), /an argument is not one the runner can supply/],
    [(p) => p.closures[0].constructor.push('$self'), /a constructor argument is not one the runner can supply/],
    [(p) => (p.closures[1].constructor[6] = 'parameter:nothing'), /a constructor argument is not one the runner can supply/],
    [(p) => delete p.closures[1].parameters.recoveryDelay.value, /parameter recoveryDelay needs a getter and a value/],
    [(p) => (p.closures[1].request.blockTimestamp = '21'), /a request needs a pinned block time/],
    [(p) => (p.closures[1].request.deadline = '2099999999'), /deadline is before its block time/],
    [(p) => (p.closures[1].request.seats = [['1', 'guardian1'], ['0', 'guardian0']]), /two different seats in increasing order/],
    [(p) => (p.closures[1].request.seats = [['0', 'guardian0'], ['0', 'guardian0']]), /two different seats in increasing order/],
    [(p) => (p.closures[1].request.incoming = 'nobody'), /the request names no principal nobody/],
    [(p) => (p.closures[1].request.nonce = '7'), /the request's nonce is the base act's nonce/],
    [(p) => delete p.closures[1].request, /a field of a request is read before any request/],
    [(p) => (p.profiles.find((q) => q.id === 'recovery/recover-possession').phase = 'before'), /a field of a request is read before any request/],
    [(p) => (p.profiles[0].phase = 'after'), /read after a request its closure does not make/],
    [(p) => (p.profiles[0].acts = ['A2']), /leave out the base act/],
    [(p) => (p.profiles[0].acts = ['A1', 'A9']), /act A9 is no act/],
    [(p) => (p.profiles[0].contract = 'Other'), /unknown contract/],
    [(p) => (p.closures[0].commit = 'elsewhere'), /commit elsewhere is not named/],
    [(p) => (p.vault.spike = 'somewhere/else'), /not the verifier spike the runner reads/],
    [(p) => p.profiles.push(structuredClone(p.profiles[0])), /duplicate id/],
    [(p) => p.profiles[0].layout.push(['to', '20']), /duplicate field to/],
    [(p) => (p.profiles[0].context = ''), /printable ASCII/],
    [(p) => (p.negativeBaseAct = 'A9'), /names no act/],
    [(p) => (p.keys[1].id = 'K1'), /distinct ids/],
    [(p) => (p.profiles[4].context = p.profiles[0].context), /its context is another profile's/],
    [(p) => delete p.profiles[1].seat, /a seat is stated exactly when/],
    [(p) => (p.profiles[0].seat = '0'), /a seat is stated exactly when/],
    [(p) => (p.profiles[0].layout[7][1] = '32'), /credentialGeneration is 8 bytes, the layout says 32/],
    [(p) => (p.profiles[0].layout[9][0] = 'nobody.ecdsaSigner'), /not one the runner can obtain/],
    [(p) => (p.profiles[0].layout[9][0] = 'signer.secret'), /not one the runner can obtain/],
    [(p) => p.profiles[0].layout.pop(), /the layout is 444 bytes, messageBytes says 452/],
    [(p) => (p.profiles[0].source = 'elsewhere'), /its source is not its closure's commit/],
    [(p) => (p.vault.spikeFrom = 'nowhere'), /spikeFrom names no commit/],
    [(p) => (p.vault.commits.guardian.commit = '9891c747'), /not a full commit hash/],
    [(p) => (p.closures[0].records = ['README.md']), /its measurement record is not read/],
    [(p) => (p.acts = [p.acts[0]]), /at least two/],
    [(p) => (p.profiles = []), /no profile/],
  ];
  for (const [edit, want] of broken) {
    const p = plan2();
    edit(p);
    assert.match(planProblemsV2(p).join('; '), want);
  }
});

test('a version-2 pin lock lists exactly the files the plan reads, under the commits it names', () => {
  const p = plan2();
  const want = [];
  for (const [name, c] of Object.entries(p.vault.commits)) {
    for (const f of SPIKE_FILES) want.push(`${c.commit}/${f}`);
    for (const closure of p.closures.filter((x) => x.commit === name)) for (const f of closureFiles(closure)) want.push(`${c.commit}/${f}`);
  }
  assert.deepEqual(Object.keys(lock2.files).sort(), want.sort());
  assert.deepEqual(lock2.commits, Object.fromEntries(Object.entries(p.vault.commits).map(([n, c]) => [n, c.commit])));
  for (const d of Object.values(lock2.files)) assert.match(d, /^[0-9a-f]{128}$/);
  // the verifier's files are the bytes the first study pinned
  for (const f of SPIKE_FILES) assert.equal(lock2.files[`${p.vault.commits[p.vault.spikeFrom].commit}/${f}`], lock.files[`${plan().vault.published.commit}/${f}`]);
});
