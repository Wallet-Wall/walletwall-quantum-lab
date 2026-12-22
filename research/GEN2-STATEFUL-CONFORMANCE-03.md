# Gen-2 stateful conformance 03 (R-45)

| | |
|---|---|
| Status | Published research record, for independent review. Nothing here is a production security claim, a selection or an admission. |
| Question | Vault engineering answered the nine ambiguities of Gen-2 stateful conformance 02 in a later public revision, changing one behaviour of the delayed recovery closure and stating the other eight as intended. Measured independently on that revision: does the change do what the response says, does everything the earlier study measured still hold, and what class does each answer earn? |
| Done | The revised commit verified against the public Vault repository, fetched by hash and pinned; its changes inspected. The same harness, the same keys and parties, and the scripts of the earlier study with the one changed step and what depended on it replaced: 199 scripted calls (33 that move a closure on, 166 trials) at pinned block times. Every step and message compared with the earlier study's sealed records under differences declared before the run. Each of the nine findings classed against what was measured, with the response's own words looked for in the pinned sources. Three crossed controls. The four earlier studies reproduced byte for byte. |
| Not done | No change to any contract, no deployment, no proof, no admission decision. What engineering intends is quoted and not assessed. Nothing is concluded about calls that were not made, about the Vault's own tests, or about closures this study did not read. |
| Evidence | `evidence/gen2-stateful-conformance-03`, identity `96208bf2f8599ec2f091ba6a11c032c30f2b460ce169c1505adaa3794f232c99775da5031e6b35d6b7f7cc288b1a864c8f5a73c165d786df663b0ea539e44e8f`, produced from commit `43230b24b51de1e64f1128a32c2bc4a0518b845e`. Tables: `research/gen2-stateful-conformance-03-results.md` (generated). Handoff for Vault engineering: `research/gen2-stateful-conformance-03-handoff.md`. |

Labels used throughout: **Measured** (observed on the harness in this study), **Read** (stated by a cited source: here,
what the revised sources and the engineering response say), **Derived** (arithmetic or inference on measured or read
facts, stated with its inputs). Sources are cited by the ids of the package's `inputs/sources.json` (S-01 to S-12),
listed with their status in `research/SOURCES.md`.

## 1. What is verified, and what is not

Gen-2 stateful conformance 02 handed nine ambiguities to Vault engineering as questions. The response (S-11) changes
the delayed recovery closure in one place and writes the other eight answers into the sources. By the lab's own rule
(R-41) the earlier evidence describes the revision it pinned and not this one.

This study measures the revised closure. It keeps three things apart:

- **Observed behaviour** is what the closures did with the scripted calls (Measured).
- **Engineering intent** is what the response and the revised sources say the closures are meant to do (Read). The
  lab quotes it and checks that each quotation is in the pinned files. It does not say whether an intent is right.
- **Verifier conformance** is carried by the harness unchanged and re-measured; it is not the subject.

A class given to a finding in section 6 is the lab's reading, held to the steps the plan names under that finding:
the plan cannot call a behaviour changed unless one of those steps answered differently in the earlier study, nor
call it a clarification if one of them did. Apart from the steps a finding names, the comparison of section 5.2
covers every step of the earlier study.

## 2. What was read

- **The revised commit (S-03, S-04)**, one commit of the public Vault repository for both closures and the verifier's
  vendored sources, the head of its draft pull request when read. Verified against the public repository before
  pinning, fetched by its hash, and pinned file by file in `evm/g2s03-vault.lock.json`. After the plan and the lock
  were written the pull request's head moved to a merge commit on top of the pinned one. The lab fetched it and found
  the tree of every file under the directory it reads identical at both (`inputs/environment.json`). The study pins
  the commit, not the branch.
- **The engineering response (S-11)**: `QUANTUM_LAB_STATEFUL_02_DISPOSITION.md` at that commit, and the one row of
  `VERIFIER_TRUST_BOUNDARIES.md` it points to for an owner decision. Both are pinned with the rest.
- **Gen-2 stateful conformance 02 (S-10)**: its sealed plan, world record, analysis and pin lock, read from the
  package and compared with this study's.
- **The revisions the earlier studies pinned (S-12)**, unchanged, for the replays and two crossed controls.
- **FIPS 204 (S-01)** and the other sealed packages (S-07 to S-09), as before.

## 3. The revision, inspected (Read and Derived)

Of the 27 files pinned, 21 are the same bytes as in the earlier lock, four changed and two are read for the first time
(results section 10). The verifier's vendored sources, pins and build record are unchanged. The guardian closure's
contract is unchanged; its README gained a section. In the delayed recovery closure the contract, the README and the
measurement record changed. The commit changes other files as well (the Vault's own suites, other closures, coverage
documents); the harness does not read them and they are outside this study.

The contract's diff has two changes of behaviour and otherwise comments:

- In the roster replacement, after the deadline, the nonce, the seats and the roster's own consistency are checked
  and before any signature is read, a roster is refused if any seat shares a key with the incoming credential of a
  request that is live. Live means recorded, not cancelled or executed, and not yet expired.
- In the execution, the check that the incoming credential shares no key with a seated guardian is removed. The
  comment gives the reason: initiation refuses such a credential and the roster replacement now refuses such a roster
  while the request is live.

No declaration differs: every function signature, message layout, context, error and event is as it was. One error
is raised in a new place and no longer in an old one: the roster replacement now answers `PrincipalReused` for the
new reason, and the execution no longer answers it. Because every message names the closure's code hash, every
message of the recovery closure differs from the earlier revision's in that field (Derived; measured in section 5.2).

## 4. Method

**The same harness, the same parties.** The runner, the case builder, the analysis and the table generator are those
of the earlier studies. The plan (`experiments/g2s03/plan.json`) uses the earlier study's labels on purpose. The
analysis compares the keys, the parties, the closures' addresses and the chain of the two studies and requires them
to be the same, so that a step or a message that differs from the earlier study's differs because the pinned sources
do.

**The script.** Every step of the earlier study is kept as the same call, except three. "The same call" means the
same closure, the same step and everything the plan says of the call: who signs what, with which nonce, deadline,
seats and roster, at which block time. The roster replacement that seated a pending request's incoming credential
was accepted there and moved the closure on; here it is a trial expected to be refused. The two steps made in the
state it left are gone. From that point the script has a new end. The scenarios the revision calls for are added as
trials at the states the script already reaches.

**Differences are declared before the run.** The plan states which steps are expected to answer differently, which
are no longer made, which message fields differ and which closure's code differs. The analysis compares every step,
the state each left, and every message with the earlier study's sealed record. An undeclared difference fails the
comparison, and so does a declared one that is not observed.

**Parties that share one kind of key.** The revised check compares three things: the ECDSA signer, the pair of key
handles and the pair of key hashes. Two mixed parties are built for trials, one sharing only its ECDSA signer with the
incoming credential and one sharing only its ML-DSA-65 key handles and hashes.

**Quotations.** For each finding the plan quotes the response and the revised sources. The runner looks for each
quotation, as written, on one line of the pinned file. In one place the plan states that a text is on no line of a
file, and the runner checks that as well.

**Classes.** Each of the nine findings is given one of five classes, and a part of a finding the class does not cover
is classed apart as unresolved or outside what was measured. The analysis holds the first three classes to the steps
named: *Behavior changed and verified* needs one of them to be a step of the earlier study that answers differently
now, as declared, and the change quoted from the sources; *Documentation clarification confirmed* needs its
quotations in the pinned sources and none of those steps, measured before, to answer differently; *Independently
confirmed* needs those steps to have gone as expected and none measured before to have changed.

**Crossed controls.** A difference between two studies could be the sources, or a harness that no longer tells the
revisions apart. Three plans are derived (`tools/g2v_revision_controls.py`) and run with the ordinary runner. The
earlier study's script on the revised sources, and this study's script on the earlier sources, must each stop at the
declared step with the other revision's outcome. Those two stop there, so a third runs this study's script on the
earlier sources to the end, with the expectation of each of the nine steps that tell the revisions apart replaced by
what the plan states the earlier sources answer.

**Reproducibility and the other controls.** As before: every block time is pinned; two full runs must give identical
records; the four earlier studies are replayed and must equal their sealed records byte for byte; deliberate defects
must each make the test written for that rule fail.

## 5. Results (Measured)

### 5.1 The harness reproduces the four earlier studies

All seven records of each of the four earlier Gen-2 studies, produced again by this commit's code, are identical byte
for byte to the sealed ones (`verification/replay-of-the-earlier-studies.json`).

### 5.2 The regression against the earlier study

All 199 scripted calls did what the plan expected (results section 9): 33 on the main line, and 166 trials of which
43 were accepted and 123 refused.

The two studies have the same 17 keys, the same parties under the same names, and the same closure and asset
addresses. Of the 160 calls made in both studies, each the same call, 159 gave the same outcome. The one that did not
is the declared one, and it is also the only call that moved a closure on in one study and is a trial in the other.
Two calls are no longer made and 39 are new (results section 10). All 27 calls that moved a closure on in both
studies left the same reported state: generations, nonces, balance, the classical count and seconds, and the recorded
request. All 132 trials with the same outcome in both left, and restored, the same reported states.

The guardian closure's deployed code is the same bytes. All 49 of its earlier calls gave the same outcome, the 14
accepted in both used the same gas, and all 36 of its messages are the same bytes as before. The recovery closure's
code differs (16,146 bytes against 16,037). All 47 of its messages differ from the earlier ones in the closure's code
hash and in no other field.

### 5.3 A pending recovery and a roster replacement

With a request live:

- The roster replacement the earlier study saw accepted is refused, though fully signed and carrying the incoming
  credential's own proof of possession. It is refused with that credential in each of the three seats.
- A roster is refused when one seat shares only its ECDSA signer with the incoming credential, and when one seat
  shares only its ML-DSA-65 key handles and hashes.
- The refusal comes before any signature is read: the same roster approved by an outsider in both seats is refused for
  the roster, while a roster that seats nobody the request names, approved by the same outsider, is refused for the
  signature. It comes after the deadline, the nonce and the seats, each shown by a call carrying two faults.
- A roster that seats nobody the request names is accepted, and the request stays recorded, bound to the generation
  that approved it.

The boundary is the request's expiry. The same roster was refused at 2,207,261,299, one second before the request
expired, and accepted at 2,207,261,300. The two mixed rosters were accepted in that second as well. After a quorum's
withdrawal and after a classical cancellation, a roster seating the credential the request had named was accepted,
each observed twice at different states.

### 5.4 Credential separation

While a request was live its incoming credential could not be seated, by the roster that approved it or by the
roster that replaced that one. An initiation to the credential in place or to a seated guardian was refused, as
before. After the execution, a roster seating the credential then in place was refused.

A party that no longer holds a place can be given one again. The main line of this script does so: the first
credential, superseded by the first recovery, was recorded as incoming by a roster that had itself been superseded
and seated again, executed its request, became the credential in place at generation 4, and spent. A roster seating
the credential that execution superseded was accepted when the seated quorum approved it on that credential's own
proof of possession. Calls signed by parties holding no place were refused: a spend by the credential just
superseded, and an initiation by a superseded roster.

### 5.5 Execution after a permitted roster change

After a permitted roster replacement the request, approved by the superseded roster, executed in the second it
became executable; the credential generation became 4 with the guardian generation at 5. The new roster could also
withdraw it. Before any roster change the same request executed in a trial.

In the earlier study an execution could be refused because the roster had come to seat the incoming credential. Here
the one path that led there stops at the roster replacement. That no path leads there is a statement about every
input and is not shown.

### 5.6 Cancellation and expiry

Unchanged in every call repeated from the earlier study: the classical cancellation's signer, its boundaries, its
count against the limit of 2, the count standing across a quorum's cancellation, a roster replacement and an expiry,
and its reset at execution. In the epoch after the last execution of this script, a classical cancellation was
counted 1 and accounted 50 seconds. The closure reported the same bound of 3,628,800 throughout.

### 5.7 Generations and nonces

After every one of the 33 calls of the main line the closure reported the derived generations and nonces. The
cancellation nonce went on across the two executions that followed the first cancellations: the credential installed
by one used nonce 2, and the credential installed by the next used nonce 3. A cancellation with nonce 0 by a new
credential was refused.

### 5.8 Timing boundaries

Every boundary the earlier studies measured was repeated with the same outcome: the eight deadline pairs, the first
and last second of the execution window, and cancellation one second before and in the second of expiry. The revision
adds one boundary, measured in section 5.3.

### 5.9 The crossed controls

The earlier study's script on the revised sources stopped at the declared step, expecting acceptance and observing the
refusal. This study's script on the earlier sources stopped at the same step, expecting the refusal and observing
acceptance. With the expectations the plan states for the earlier sources, this study's script ran all 199 steps on
them: each of the nine steps that tell the revisions apart answered there as stated, eight accepted and one refused
for its signatures, and every other step answered as it does on the revised sources
(`verification/revision-controls.json`). The pin lock written for each control agrees file for file with the
committed lock of the sources it reads.

### 5.10 Verifier conformance, re-measured

The same 2,766 cases as in the earlier study, with every party's class on every case unchanged: 166 valid signatures
accepted by every party, none of 2,600 invalid cases accepted, 116 level differences of the two known kinds. The
battery's 225 cases again match the sealed baseline (results sections 1 to 8).

## 6. The nine findings against the engineering response

"Engineering says" is Read; "Measured here" is Measured. The class is this study's, held to the measurement as
section 4 describes. The quotations behind each row, and where each was found, are in results section 11.

| Finding | Engineering says | Measured here | Class | Parts classed apart |
|---|---|---|---|---|
| T-A1 cancellation nonce not reset at execution | Intended: the nonce is continuous | Unchanged; continuous across two executions; nonce 0 by a new credential refused | Documentation clarification confirmed | none |
| T-A2 seconds include the executable window | Intended: from initiation to cancellation | Unchanged | Documentation clarification confirmed | none |
| T-A3 the bound cannot be reached | Intended: an upper bound | Unchanged; one second short per cancellation | Documentation clarification confirmed | Outside measured scope: the attainable maximum over a whole epoch |
| T-A4 a spent count is refused before nonce or signature | Intended; engineering infers that nothing is disclosed, since the count and the limit are public | The premise holds: the order is unchanged and both values are readable through public getters with no key. The inference is engineering's | Independently confirmed | none |
| T-A5 what error arguments mean | Said to be stated for both closures and left as they are | Both errors of an incoming seat measured for the first time, in both closures, each naming the incoming seat; the constant for an incoming credential unchanged | Independently confirmed | Unresolved: the arguments are stated in the guardian closure's README only. Outside measured scope: a later closure |
| T-A6 one expired request answers three ways | Intended: each call is told why it cannot proceed | Unchanged | Documentation clarification confirmed | Outside measured scope: that a cancelled request keeps its fields |
| T-A7 a roster seating a pending request's incoming credential | Not intended; changed | Refused while the request is live, in every seat and for each kind of shared key measured; accepted from the second of expiry and after either cancellation; the request executes after a permitted replacement | Behavior changed and verified | Outside measured scope: that no input reaches the removed check; a seat sharing only key hashes |
| T-A8 superseded parties can return | Intended: no authority, and reappointment only by the current quorum on fresh proof | Unchanged where measured before; here a superseded credential was installed again and spent, and a superseded roster's initiation was refused | Documentation clarification confirmed | Unresolved: whether to forbid reappointment, which engineering lists as an owner decision |
| T-A9 deadlines are inclusive | Intended, now in the READMEs | Unchanged in all eight functions; stated in both READMEs read | Documentation clarification confirmed | Outside measured scope: a third README |

No finding is classed *Unresolved* or *Outside measured scope* as a whole. Eight parts are: two unresolved and six
outside what was measured. The two unresolved parts differ in kind. One is a decision engineering itself leaves to
the owner. The other is a difference between the response and the pinned sources: the response says the error
arguments are stated for both closures, and the delayed recovery closure's README names none of those errors.

## 7. What the response says that this study did not measure

These are statements of the response (Read) that fall outside what was measured. They are neither confirmed nor
doubted here.

| Statement of the response | Why it is outside the measurement |
|---|---|
| A classical cancellation in the same block as its request's initiation accounts zero seconds | The harness mines one call per block at a later pinned time |
| A limit of zero accepts no classical cancellation; a delay and a window at other values | One limit, one delay and one expiry were deployed |
| The attainable maximum is the bound less one second per cancellation, shown by arithmetic at three cancellations | One limit was deployed; the script's epoch does not reach its maximum |
| The roster check at execution is unreachable | A statement about every input; one path was tried |
| The old roster cannot reappoint the old credential | A superseded roster's initiation was refused here, to another credential; this pairing was not scripted |
| The Vault's suite pins each answer with a test | The suite was not run by the lab |
| A later closure gives two errors no argument, states the deadline rule, and covers a verifier that stops answering | That closure was not read |
| The earlier revision stays fetchable from the history of its pull request | Not part of the sealed measurement; the lab's checkout of it predates the response |

## 8. What this does and does not show

It shows that, on 199 calls at one pinned revision, the one behaviour engineering says it changed is changed as it
says, within the cases tried; that every other call repeated from the earlier study answers as it did; and that the
answers quoted are in the pinned sources in the words quoted, with the one exception section 6 names.

It does not show that the change is right, that the revised closure refuses everything it should, or that any
Generation-2 requirement is met. It is not end-to-end authorization assurance and not a review or an audit. The lab
changed no contract and decides nothing about admission.

## 9. Limitations

- The calls are finite, in one order, with one delay, one expiry and one limit.
- Of the three kinds of key the revised check compares, two were told apart: the ECDSA signer, and the ML-DSA-65
  key handles together with the key hashes. A party sharing only its key hashes, at other handles, was not built.
  The mixed parties were tried against a live request's incoming credential only, not against the credential in
  place or a seated guardian.
- A quotation found in a pinned file shows that the sources say it. It does not show that the sources are complete or
  that the behaviour is as stated beyond the calls made. A text stated to be absent was looked for as one string.
- The comparison rests on the same labels in both studies, and checks that they gave the same keys, parties and
  addresses. It compares outcomes, reported states, message fields, deployed code and gas; it does not compare traces.
- The classes are the lab's reading of nine answers. The analysis refuses a class that the steps named contradict; it
  cannot show that a class is the best one.
- The third control states what the earlier sources answer for nine steps; that statement is the lab's prediction,
  confirmed by the control's run.
- Not exercised: a wrong ML-DSA-65 proof of possession of the guardian closure's incoming credential; a
  cancellation signature by the right key that is malformed or made for another deadline; a spend to the zero
  address; an asset that misreports a transfer; a key blob or a verifier whose code changes.
- The limits of the earlier studies apply unchanged: a refusal's reason is asked and not traced; a refused call
  leaving the state unchanged is the EVM's doing; closures compiled here; a simulated EVM; gas that is not a fee; a
  commit that was the head of a draft pull request; a verifier its authors call unaudited research code.

## 10. Open questions and proposals

| Id | Question | Status |
|---|---|---|
| G2S2-U1 | The ambiguities of the earlier study | Answered by engineering; each answer classed in section 6 |
| G2S3-U1 | Does any input still reach a state in which a recorded request cannot execute for the roster? | Not shown either way; one path closed |
| G2S3-U2 | Should a superseded party be reappointable? | An owner decision, by engineering's own account |
| G2S3-U3 | Where are the error arguments of the delayed recovery closure stated? | The response says in both closures; found in the guardian closure's README only |
| G2S3-U4 | The statements of section 7 | Not measured |

R-40 and R-41 stay as they are: a later change to either closure makes this evidence describe something else.

## 11. Independent review and dispositions

One independent review by an AI reviewer (not an audit), before anything was sealed. It read the harness changes, the
plan, the tests, the revised sources and the response, a development run's records, and drafts of this record and of
the handoff. It confirmed the description of the diff, traced every new or changed step against the revised Solidity
and found each expected outcome right for the reason given, confirmed the counts and all quotations, and found no
change to the four earlier plans. It raised sixteen findings, two of the highest level, both on one row of section 6.

| # | Level | Finding | Disposition |
|---|---|---|---|
| 1 | HIGH | T-A5: the response says the error arguments are stated for both closures; only the guardian closure's README states them, and the draft missed it | Applied: the plan states that the text is on no line of the recovery closure's README and the runner checks it; the part is classed Unresolved; the handoff has a note |
| 2 | HIGH | T-A5 measured one of the two errors of an incoming seat | Applied: a signer per leg for an incoming seat; the ML-DSA-65 error measured in both closures |
| 3 | MEDIUM | "Every call repeated answers as it did" was false by one | Applied: "every other call" |
| 4 | MEDIUM | The class guard was described as wider than it is | Applied: described as holding the steps a finding names; the comparison covers the rest |
| 5 | MEDIUM | The same keys, parties and addresses were asserted and not checked; nor a step leaving the main line, trial states, or a message no longer read | Applied: four checks added to the comparison, each with a refusing test and a control |
| 6 | MEDIUM | The lists of what was not exercised had dropped items | Applied: restored in the tables, section 9 and the handoff |
| 7 | MEDIUM | T-A8: the owner decision was not quoted, and the script's own re-installation of a superseded credential was not reported | Applied: the file is pinned and quoted; the re-installation is reported (section 5.4); the part is classed Unresolved |
| 8 | MEDIUM | T-A4 read as the lab endorsing "nothing is disclosed" | Applied: the premise is confirmed and the inference is engineering's |
| 9 | MEDIUM | The controls' locks were not compared with the study's; both controls stop at one step, so later steps never ran on the earlier sources | Applied: lock agreement recorded and required; a third control runs to the end with the earlier sources' answers stated for nine steps |
| 10 | MEDIUM | Section 7 omitted statements of the response | Applied: added |
| 11 | LOW | "Live" omitted not cancelled; one error is raised in a new place | Applied (section 3) |
| 12 | LOW | "At no state did one party hold two places" was not computed and not true of a trial at expiry | Applied: removed; section 5.4 states what was observed |
| 13 | LOW | No single-fault control for outsider approvals of a roster replacement | Applied: added |
| 14 | LOW | T-A9 named three of eight deadline pairs; T-A6 left a part unanswered | Applied: all eight pairs named; the part classed apart |
| 15 | LOW | No refusing test for reading the earlier package; wording | Applied to the wording; reading the earlier package is exercised by the sealed-package tests and the runs |
| 16 | LOW | Raw control logs carry local paths | Not in the package: only the controls' result is kept |

The pull request's later head (section 2) was read after the review.

## 12. Evidence and reproduction

`evidence/gen2-stateful-conformance-03` (identity `96208bf2f8599ec2f091ba6a11c032c30f2b460ce169c1505adaa3794f232c99775da5031e6b35d6b7f7cc288b1a864c8f5a73c165d786df663b0ea539e44e8f`, produced from commit `43230b24b51de1e64f1128a32c2bc4a0518b845e`)
holds the plan, the pin lock of the revised commit, the three compiler records, the cited sources, the execution
environment, the world record (every scripted step and the quotations looked for), the case index, each
implementation's keys, signatures and opinions, the three records of the measurement, the analysis with the
comparison and the classes, the reproduction record (two identical runs), the replay of the four earlier studies, the
crossed controls, the negative controls and the test runs. Commands are in `docs/WORKFLOW.md` and `evm/README.md`.
