// Gen-2 verifier conformance 01: the rules that need nothing installed (node --test, offline).
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { CREDENTIAL_UNITS, OUT_OF_GAS_MARGIN, SPEND_UNITS, SPIKE_FILES, VAULT_FILES, VENDORED_UNITS, closureFiles, fieldOffsets, planProblems, planProblemsV2, planProblemsV3, readForward } from '../src/g2v_rules.mjs';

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

// ---- plan version 3 (Gen-2 stateful conformance 01)
const plan3 = () => JSON.parse(readFileSync(here('../../experiments/g2s01/plan.json'), 'utf8'));
const step = (p, closure, id) => p.closures[closure].script.find((s) => s.id === id);
const profile = (p, id) => p.profiles.find((q) => q.id === id);

test('the committed version-3 plan can be run, and each kind of defect in it is named', () => {
  assert.deepEqual(planProblemsV3(plan3()), []);
  const broken = [
    [(p) => delete step(p, 0, 'g1').at, /step g1: no pinned block time/],
    [(p) => (step(p, 0, 'g2').at = step(p, 0, 'g1').at), /step g2: its block time is not after the chain's/],
    [(p) => (step(p, 0, 'g1-credential-spends').at = '2100000100'), /its block time is not after the chain's/],
    [(p) => (step(p, 0, 'g1').expect = 'BadNonce'), /a step of the main line must be accepted/],
    [(p) => delete step(p, 0, 'g1-superseded-credential').expect, /no expected outcome/],
    [(p) => delete step(p, 0, 'g1').what, /does not say what it shows/],
    [(p) => (step(p, 0, 'g1').act = 'upgrade'), /unknown act/],
    [(p) => delete step(p, 0, 'g1').incoming, /recover needs incoming/],
    [(p) => (step(p, 0, 'g1').incoming = 'nobody'), /incoming names no principal/],
    [(p) => (step(p, 0, 'g1').seats = [['1', 'g1'], ['0', 'g0']]), /two different seats in increasing order/],
    [(p) => (step(p, 0, 'g1').seats = [['0', 'g0'], ['3', 'g1']]), /two different seats in increasing order/],
    [(p) => (step(p, 0, 'g1').seats[0][1] = 'nobody'), /a seat is signed by no principal/],
    [(p) => (step(p, 0, 'g2').roster = ['h0', 'h1']), /a roster is three principals/],
    [(p) => (step(p, 0, 'g1').nonce = 'zero'), /nonce is not a number/],
    [(p) => (step(p, 1, 'r3').pqBy = 'nobody'), /pqBy names no principal/],
    [(p) => p.closures[0].script.push(structuredClone(step(p, 0, 'g1'))), /duplicate id/],
    [(p) => (p.closures[0].script = []), /no script/],
    [(p) => (p.closures[0].initial.roster = ['g0', 'g1']), /initial credential and roster must be principals/],
    [(p) => delete p.closures[0].mint, /the amount minted to it is not stated/],
    [(p) => (profile(p, 'guardian@g3/spend').stage = 'guardian:g9'), /its stage is no step of the main line/],
    [(p) => (profile(p, 'guardian@g3/spend').stage = 'guardian:g1-credential-spends'), /its stage is no step of the main line/],
    [(p) => (profile(p, 'guardian@g3/spend').stage = 'recovery:r5'), /its stage is no step of the main line of its closure/],
    [(p) => (profile(p, 'guardian@g3/spend').bind.signer = 'c1'), /is not the key of its signing principal/],
    [(p) => (profile(p, 'guardian@g3/recover-approval/seat0').bind.incoming = 'nobody'), /role incoming is bound to no principal/],
    [(p) => delete profile(p, 'guardian@g3/recover-approval/seat0').bind.incoming, /not one the runner can (obtain|supply)/],
    [(p) => delete profile(p, 'guardian@g3/spend').expect.guardianGeneration, /does not state the guardianGeneration it expects/],
    [(p) => delete profile(p, 'recovery@r4b/recover-possession').expect.executableAt, /fields of a request are expected exactly when/],
    [(p) => (profile(p, 'guardian@g3/spend').expect.requestNonce = '0'), /fields of a request are expected exactly when/],
    [(p) => (profile(p, 'guardian@g3/spend').stage = 'guardian:g1'), /its context is another profile's/],
    [(p) => (profile(p, 'guardian@g3/spend').superseded = 'C2'), /the superseded key is the signer's/],
    [(p) => (profile(p, 'guardian@g3/spend').superseded = 'C9'), /the superseded key is no key/],
    [(p) => (profile(p, 'guardian@g3/spend').layout[7][1] = '32'), /credentialGeneration is 8 bytes, the layout says 32/],
    [(p) => profile(p, 'guardian@g3/spend').layout.pop(), /the layout is 444 bytes, messageBytes says 452/],
    [(p) => (profile(p, 'recovery@r2/recover-possession').acts = ['A2']), /leave out the base act/],
    [(p) => (p.principals.c1 = 'C0'), /one key serves two principals/],
    [(p) => delete p.closures[1].requestGetter, /the getter of its recorded request is stated exactly when its script initiates one/],
    [(p) => (p.closures[0].requestGetter = 'recovery'), /the getter of its recorded request is stated exactly when/],
    [(p) => (p.acts[0].nonce = '3'), /quorum-cancel\/seat0: an act's nonce equals the request's nonce/],
    [(p) => delete p.firstBlockTime, /the time of the chain's first block is not pinned/],
    [(p) => (p.firstBlockTime = '2100000010'), /step g0-credential-spends: its block time is not after the chain's/],
    [(p) => (profile(p, 'guardian@g3/spend').superseded = 'C0'), /its superseded key must be C1, the holder of its role before the last change/],
    [(p) => delete profile(p, 'guardian@g3/recover-approval/seat1').superseded, /its superseded key must be G1/],
    [(p) => (profile(p, 'recovery@r5/roster-approval/seat2').superseded = 'H2'), /its superseded key must be I2/],
    [(p) => (profile(p, 'recovery@r2/spend').superseded = 'KX'), /its superseded key must be absent/],
    [(p) => (profile(p, 'guardian@g3/roster-possession/seat0').superseded = 'H0'), /its superseded key must be absent/],
    [(p) => (step(p, 0, 'g1-recovery-replayed').of = 'g2'), /a replay is a trial of an earlier step of the main line/],
    [(p) => (step(p, 0, 'g1-recovery-replayed').of = 'g0-credential-spends'), /a replay is a trial of an earlier step of the main line/],
    [(p) => delete step(p, 1, 'r3-executed-again').trial, /a replay is a trial of an earlier step of the main line/],
    [(p) => delete step(p, 1, 'r3-executed-again').of, /replay needs of/],
    [(p) => (p.vault.spike = 'elsewhere'), /not the verifier spike the runner reads/],
    [(p) => (p.profiles = []), /no profile/],
  ];
  for (const [edit, want] of broken) {
    const p = plan3();
    edit(p);
    assert.match(planProblemsV3(p).join('; '), want);
  }
});

test('the version-3 plan reads the commits and files the version-2 plan pinned, and reaches distinct nonzero generations', () => {
  const p = plan3();
  assert.deepEqual(p.vault.commits, plan2().vault.commits);
  assert.deepEqual(p.closures.map((c) => closureFiles(c)), plan2().closures.map((c) => closureFiles(c)));
  for (const c of p.closures) {
    const last = c.script.filter((s) => !s.trial).at(-1).id;
    const read = p.profiles.filter((q) => q.stage === `${c.id}:${last}`);
    assert.ok(read.length >= 10);
    for (const q of read) assert.deepEqual([q.expect.credentialGeneration, q.expect.guardianGeneration], ['2', c.id === 'recovery' ? '3' : '1']);
  }
  // every trial that expects a refusal names an error, and there are controls that expect acceptance
  const trials = p.closures.flatMap((c) => c.script.filter((s) => s.trial));
  assert.ok(trials.filter((s) => s.expect === 'ACCEPT').length >= 8 && trials.filter((s) => s.expect !== 'ACCEPT').length >= 15);
});

// ---- a version-3 plan that watches the closures' state (Gen-2 stateful conformance 02)
const plan4 = () => JSON.parse(readFileSync(here('../../experiments/g2s02/plan.json'), 'utf8'));

test('the committed watching plan can be run, and each kind of defect in it is named', () => {
  assert.deepEqual(planProblemsV3(plan4()), []);
  const broken = [
    [(p) => delete step(p, 1, 'r7').ecdsaBy, /cancelRecovery needs ecdsaBy/],
    [(p) => (step(p, 1, 'r7').ecdsaBy = 'nobody'), /ecdsaBy names no principal/],
    [(p) => (step(p, 1, 'r7').expect = 'BadSignature'), /a step of the main line must be accepted/],
    [(p) => delete p.closures[1].observe, /a script with the classical cancellation watches its counters and states its limit/],
    [(p) => p.closures[1].observe.pop(), /watches its counters and states its limit/],
    [(p) => delete p.closures[1].parameters.challengeLimit, /watches its counters and states its limit/],
    [(p) => p.closures[0].observe.push('owner'), /observe names something that is no counter/],
    [(p) => delete p.storageSlots, /a plan that watches counters also reads the storage around every step/],
    [(p) => (p.storageSlots = '32'), /storageSlots: from 33 to 256 slots/],
    [(p) => (p.storageSlots = '257'), /storageSlots: from 33 to 256 slots/],
    [(p) => delete p.closures[0].observe, /and watches every closure/],
    [(p) => delete p.closures[1].boundGetter, /watches its counters and states its limit/],
    [(p) => (step(p, 0, 'g4-seats-0-and-2').alsoBadSeats = true), /alsoBadSeats marks a trial refused for something checked before its seats/],
    [(p) => (step(p, 0, 'g4-one-seat-twice').alsoBadSeats = true), /alsoBadSeats marks a trial refused/],
    [(p) => (step(p, 0, 'g4-nonce-before-seats').seats = [['0', 'h0'], ['1', 'h1']]), /a trial of bad seats gives seats that are in order/],
    [(p) => (step(p, 1, 'r7').keep = true), /only an accepted trial keeps its calldata/],
    [(p) => (step(p, 1, 'r6-classical-cancel-nonce-ahead').keep = true), /only an accepted trial keeps its calldata/],
    [(p) => delete step(p, 1, 'r14-classical-cancel-kept').keep, /a replay is a trial of an earlier step of the main line/],
    [(p) => (step(p, 0, 'g4-one-seat-twice').seats = [['0', 'h0'], ['1', 'h1']]), /a trial of bad seats gives seats that are in order/],
    [(p) => (step(p, 0, 'g4-seats-0-and-2').seats = [['2', 'h2'], ['0', 'h0']]), /two different seats in increasing order/],
    [(p) => (step(p, 0, 'g4-seats-0-and-2').unsigned = true), /only a trial of bad seats may go unsigned/],
    [(p) => (step(p, 0, 'g4-seat-outside-the-roster').unsigned = false), /only a trial of bad seats may go unsigned/],
    [(p) => (step(p, 0, 'g4').seats = [['1', 'h1'], ['1', 'h1']]), /two different seats in increasing order/],
    [(p) => step(p, 0, 'g4-one-seat-twice').seats.pop(), /a trial of bad seats gives seats that are in order|two different seats/],
    [(p) => (step(p, 1, 'r8-cancellation-of-the-earlier-request-replayed').of = 'r9'), /a replay is a trial of an earlier step of the main line/],
  ];
  for (const [edit, want] of broken) {
    const p = plan4();
    edit(p);
    assert.match(planProblemsV3(p).join('; '), want);
  }
});

test('the watching plan keeps the first stateful plan as its beginning, on the same commits', () => {
  const [a, b] = [plan3(), plan4()];
  assert.deepEqual(b.vault.commits, a.vault.commits);
  a.closures.forEach((c, i) => assert.deepEqual(b.closures[i].script.slice(0, c.script.length), c.script));
  assert.deepEqual(b.profiles, a.profiles);
  assert.notDeepEqual(b.labels, a.labels);
  // every function that takes a deadline has a trial in the second of it and one a second after, in each closure
  for (const [i, acts] of [[0, ['spend', 'recover', 'rotateGuardians']], [1, ['spend', 'initiateRecovery', 'rotateGuardians', 'cancelRecovery', 'cancelRecoveryByQuorum']]]) {
    for (const act of acts) {
      const of = b.closures[i].script.filter((s) => s.act === act && s.trial);
      assert.ok(of.some((s) => s.at === s.deadline && s.expect === 'ACCEPT'), `${act} in the second of its deadline`);
      assert.ok(of.some((s) => BigInt(s.at) === BigInt(s.deadline) + 1n && s.expect === 'Expired'), `${act} a second after`);
    }
  }
});

// ---- a plan that follows an earlier study on a later revision (Gen-2 stateful conformance 03)
const plan5 = () => JSON.parse(readFileSync(here('../../experiments/g2s03/plan.json'), 'utf8'));
const finding = (p, id) => p.dispositions.find((f) => f.id === id);

test('the committed revision plan can be run, and each kind of defect in it is named', () => {
  assert.deepEqual(planProblemsV3(plan5()), []);
  const broken = [
    [(p) => (p.mixedPrincipals['m-ecdsa-of-c0'].key = 'ZZ'), /mixed principal m-ecdsa-of-c0: a name of its own, a key, and another principal's ECDSA key/],
    [(p) => (p.mixedPrincipals['m-ecdsa-of-c0'].ecdsaOf = 'nobody'), /mixed principal m-ecdsa-of-c0/],
    [(p) => (p.mixedPrincipals['m-ecdsa-of-c0'].ecdsaOf = 'i0'), /mixed principal m-ecdsa-of-c0/],
    [(p) => (p.mixedPrincipals.c0 = { key: 'I0', ecdsaOf: 'c1' }), /mixed principal c0/],
    [(p) => (step(p, 1, 'r19').roster = ['m-ecdsa-of-c0', 'i1', 'i2']), /a mixed party is seated in a trial only/],
    [(p) => (step(p, 1, 'r17-roster-sharing-the-incoming-ecdsa-key').roster = ['m-unknown', 'i1', 'i2']), /a roster is three principals/],
    [(p) => (step(p, 1, 'r16-roster-incoming-seat-proved-by-another').rosterBy = ['i0', 'i0']), /rosterBy names who signs for each incoming seat/],
    [(p) => (step(p, 1, 'r16-roster-incoming-seat-proved-by-another').rosterBy = ['i0', 'nobody', 'i2']), /rosterBy names who signs/],
    [(p) => (step(p, 1, 'r19').rosterBy = ['i0', 'i1', 'i2']), /rosterBy names who signs/],
    [(p) => (step(p, 1, 'r21').rosterBy = ['i0', 'i1', 'i2']), /rosterBy names who signs/],
    [(p) => (step(p, 1, 'r16-roster-incoming-seat-pq-by-another').rosterBy[1] = ['i1', 'nobody']), /rosterBy names who signs/],
    [(p) => (step(p, 1, 'r16-roster-incoming-seat-pq-by-another').rosterBy[1] = ['i1', 'i0', 'i2']), /rosterBy names who signs/],
    [(p) => (p.statements.find((q) => q.id === 'S-A5-recovery').absent = false), /statement S-A5-recovery: absent is stated as true or not at all/],
    [(p) => (finding(p, 'T-A5').parts[0].class = 'Independently confirmed'), /disposition T-A5: a part is classed as unresolved or outside measured scope/],
    [(p) => delete finding(p, 'T-A8').parts[0].what, /disposition T-A8: a part is classed as unresolved or outside measured scope, and says what it is/],
    [(p) => (p.previous.onTheEarlierSources['recovery:r99'] = 'ACCEPT'), /previous: recovery:r99 names a step and what it answers on the earlier sources/],
    [(p) => (p.previous.onTheEarlierSources['recovery:r18'] = ''), /previous: recovery:r18 names a step and what it answers on the earlier sources/],
    [(p) => (p.vault.documents[0].commit = 'elsewhere'), /a file under a named commit/],
    [(p) => (p.vault.documents[0].file = '../outside.md'), /a file under a named commit/],
    [(p) => p.vault.documents.shift(), /statement E-A1: its file is not one the plan pins/],
    [(p) => (p.statements[0].file = 'prototype/elsewhere.md'), /statement S-A1: its file is not one the plan pins/],
    [(p) => (p.statements[0].text = 'too short'), /statement S-A1: a quotation is at least twelve printable ASCII characters of one line/],
    [(p) => (p.statements[0].text = 'one line\nand another line'), /statement S-A1: a quotation is at least twelve/],
    [(p) => p.statements.push(structuredClone(p.statements[0])), /statement S-A1: duplicate id/],
    [(p) => (finding(p, 'T-A7').class = 'Resolved'), /disposition T-A7: unknown class/],
    [(p) => finding(p, 'T-A7').steps.push('recovery:r99'), /disposition T-A7: recovery:r99 is no step/],
    [(p) => finding(p, 'T-A7').statements.push('S-none'), /disposition T-A7: S-none is no statement/],
    [(p) => delete finding(p, 'T-A7').observed, /disposition T-A7: no observed/],
    [(p) => (finding(p, 'T-A7').engineering = ''), /disposition T-A7: no engineering/],
    [(p) => p.dispositions.push(structuredClone(p.dispositions[0])), /disposition T-A1: duplicate id/],
    [(p) => delete p.previous, /a plan that answers findings names the study they came from/],
    [(p) => (p.previous.differences[0].id = 'r99'), /the difference recovery:r99 names a step/],
    [(p) => delete p.previous.differences[0].why, /the difference recovery:r18 names a step, what it was, what it is and why/],
  ];
  for (const [edit, want] of broken) {
    const p = plan5();
    edit(p);
    assert.match(planProblemsV3(p).join('; '), want);
  }
});

test('the revision plan is the previous plan on one later commit, but for the declared step and what follows it', () => {
  const [a, b] = [plan4(), plan5()];
  assert.deepEqual(b.labels, a.labels);
  assert.deepEqual(b.keys, a.keys);
  assert.deepEqual(b.principals, a.principals);
  assert.deepEqual(b.profiles, a.profiles);
  assert.equal(new Set(Object.values(b.vault.commits).map((c) => c.commit)).size, 1);
  assert.notDeepEqual(b.vault.commits, a.vault.commits);
  const call = ({ trial, expect, what, keep, ...rest }) => rest;
  const declared = new Set(b.previous.differences.map((d) => `${d.closure}:${d.id}`));
  const removed = new Set(b.previous.removed.map((d) => `${d.closure}:${d.id}`));
  a.closures.forEach((c, i) => {
    const now = new Map(b.closures[i].script.map((s) => [s.id, s]));
    for (const s of c.script) {
      const key = `${c.id}:${s.id}`;
      if (removed.has(key)) assert.ok(!now.has(s.id), key);
      else {
        // the same call; and, unless declared, the same expectation and the same place on or off the main line
        assert.deepEqual(call(now.get(s.id)), call(s), key);
        if (!declared.has(key)) assert.deepEqual([now.get(s.id).expect, now.get(s.id).trial ?? false], [s.expect, s.trial ?? false], key);
      }
    }
    // the main line the two studies share is made in the same order
    const shared = c.script.filter((s) => !s.trial && !declared.has(`${c.id}:${s.id}`)).map((s) => s.id);
    assert.deepEqual(b.closures[i].script.filter((s) => !s.trial && shared.includes(s.id)).map((s) => s.id), shared);
  });
  assert.deepEqual([...declared], ['recovery:r18']);
  assert.deepEqual([step(a, 1, 'r18').expect, step(b, 1, 'r18').expect, step(b, 1, 'r18').trial], ['ACCEPT', 'PrincipalReused', true]);
});
