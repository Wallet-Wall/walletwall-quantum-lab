# Gen-2 stateful conformance 01 (R-43)

| | |
|---|---|
| Status | Published research record, for independent review. Nothing here is a production security claim, a selection or an admission. |
| Question | After the experimental Generation-2 guardian closure and delayed recovery closure of the public Vault repository have actually changed state (a recovery executed, a roster replaced), are the messages they compute still the fields an independent reading expects, with each generation in its own slot; do independent ML-DSA-65 implementations and the verifier still agree on them; and is a key that held a role before the change refused? |
| Done | The harness of the two earlier studies extended with a third plan format: a script of state-changing calls per closure, each mined at a pinned block time in an isolated local EVM, with trials on snapshots that are discarded. 46 scripted calls (10 that move a closure on, 36 trials). 29 message profiles read at five states, 83 messages, each compared with fields obtained without the closure's encoder; every message function of both closures read where every generation it carries is nonzero and no two are the same. 2,766 cases put to six implementations, noble and the verifier. Both earlier studies run again by the extended code, each of their sealed records reproduced byte for byte. |
| Not done | Nothing concluded about the closures' authorization logic beyond what each scripted call did on its inputs (results section 9, a verdict of its own). Not exercised: the classical cancellation and its bound, the counting of seats and the threshold, deadlines other than the initiation's, value transfer beyond one spend per trial. No change to the Vault repository, no deployment, no admission decision. |
| Evidence | `evidence/gen2-stateful-conformance-01`, identity `6f343aa86a8fc206c16aa6b52011bbb013130e68cec1965726ba2780ef98abf637ee583b4fef308aa681b3f49f79fc390145115b066aded793ecb49dbd905423`, produced from commit `c0e575875429ca5c97b9c6ed3dfb974eb68ff2ae`. Tables: `research/gen2-stateful-conformance-01-results.md` (generated). Handoff for Vault engineering: `research/gen2-stateful-conformance-01-handoff.md`. |

Labels used throughout: **Measured** (read on the harness in this study), **Read** (stated by a cited source),
**Derived** (arithmetic or inference on measured or read facts, stated with its inputs). Sources are cited by the ids
of the package's `inputs/sources.json` (S-01 to S-09), listed with their status in `research/SOURCES.md`.

## 1. The gap, and why this one

Gen-2 guardian conformance 01 read every message of the two closures before anything had happened to them. Every
generation was zero, so a message that carried the credential generation in the guardian generation's slot would
have equalled the expected one, and the record said so (its open question G2G-U1). It executed no recovery and
replaced no roster, so it could not ask whether a key that used to hold a role is refused afterwards, and it left
the boundaries of the recovery window untouched.

This study executes those calls. It keeps two things apart throughout:

- **Verifier conformance** (results sections 1 to 8): the messages a closure computes in each state, the signatures
  over them, and the verdicts of six implementations, noble and the verifier.
- **Authorization behaviour observed** (results section 9): what the closures did with each scripted call. This is
  an observation on stated inputs, with its own verdict. It is not a review of the closures and it does not enter
  the conformance verdict.

## 2. What was read

- **FIPS 204 (S-01)**, as in the earlier studies.
- **The guardian closure (S-03)** and **the delayed recovery closure (S-04)**, at the two public commits Gen-2
  guardian conformance 01 pinned, unchanged: the same lock file, the same SHA-512 of every file read. Read again for
  this study: the functions that change state, the order of their checks, and what the sources say of time. The
  README of the recovery closure states that a request survives a roster replacement and stays bound to the roster
  generation that approved it; the comparisons in the code state that a call is refused after its deadline and not
  in the second of it, that a request is executable from the second it becomes executable and no longer in the
  second it expires, that another request is not initiated while one has not expired, and that a quorum cancels a
  request only while it has not expired.
- **The two earlier packages (S-08, S-09)** and **EVM ML-DSA conformance 01 (S-07)**.

## 3. Method

**The harness.** The runner, the case builder, the analysis and the table generator are those of the earlier
studies. A plan of version 3 (`experiments/g2s01/plan.json`) gives each closure a script. A step names a call, the
parties that sign it, the block time it is mined at, the outcome expected and what it is meant to show. A step of
the main line must be accepted and moves the closure on. A trial is made on a snapshot of the chain that is then
restored, after which the closure's state is read again and must be what it was.

**Time.** Every block time a result depends on is pinned: the chain's first block, and every scripted call
(`evm_setNextBlockTimestamp`). A call that was not mined at its pinned time stops the run. Two runs therefore give
the same request windows, the same messages, the same signatures and the same gas.

**A model kept beside the closure.** The runner holds its own account of each closure: who holds the credential and
each seat, both generations, both nonces and the recorded request with its window, computed from the plan. After
every step and every restored snapshot the closure's getters must report the same. The analysis derives the
generations, the windows and the timing rule of each step a third time, from the plan alone.

**Messages.** A profile is read after a named step of the main line. The plan states the party in each role and the
generations it expects there; the runner builds the expected message from those fields and the layout, without the
closure's encoder, and the closure's message must be the same bytes. Each message function of each closure must be
read at least once where every generation its message carries is nonzero and no two are the same. The possession
message of the recovery closure carries the generation its request is bound to, and not the closure's current
guardian generation; it must be read where those two differ as well. In the recovery closure that needed the roster
to be replaced three times: at the state read, the credential generation is 1, the request is bound to 2 and the
current guardian generation is 3.

**Superseded keys.** Where a role or seat has changed hands, the profile names the key that held it before; the plan
rules derive that key from the script and refuse a plan that names another. Two invalid cases are added per such
profile: a valid signature over the same message by the superseded key, and the current signer's signature checked
against the superseded key. These are verifier cases. Separately, the script makes calls signed by superseded
credentials and guardians, which is behaviour of the closures.

**Refusals.** Whether a scripted call was accepted is read from its receipt. The reason for a refusal is asked
twice, by the same call before the transaction and again in the block it was mined in, and the two must be the same
error named by the closure's interface.

**Cases, parties, verdicts, battery.** As in the earlier studies: every valid signature from six implementations
must be the same bytes, every case is put to all six, to noble and to the verifier through the forwarding probe, and
the ML-DSA-65 battery is replayed against the sealed baseline.

**Controls.** Both earlier studies are run again by this commit's code, from their own plans and pins, in the
sealing run; each of their seven records must equal the sealed one byte for byte. Two full runs of this study must
give identical records. Deliberate defects, one at a time, must each make the test written for that rule fail.

## 4. Results (Measured)

### 4.1 The extended harness reproduces both earlier studies

All seven records of Gen-2 verifier conformance 01 and all seven of Gen-2 guardian conformance 01, produced again by
this commit's code, are identical byte for byte to the sealed ones
(`verification/replay-of-the-earlier-studies.json`).

### 4.2 The verifier and the closures

The verifier's twelve checks hold (results section 1). The battery's 225 cases again have the sealed baseline's
outcome, detail and gas, 221 of them reaching the verifier (results section 2). Both closures have the runtime size
the Vault records, 11,752 and 16,037 bytes.

### 4.3 Message encoding across state transitions

All 83 messages of the 29 profiles equal their layouts (results section 3), at five states:

| State read | Credential generation | Guardian generation | Request bound to |
|---|---|---|---|
| guardian closure after one recovery | 1 | 0 | no request |
| guardian closure after a recovery, a roster replacement and a second recovery | 2 | 1 | no request |
| recovery closure with a request recorded, then the roster replaced | 0 | 1 | 0 |
| recovery closure after an executed recovery and three roster replacements, a second request recorded before the third | 1 | 3 | 2 |
| recovery closure after the second request is executed | 2 | 3 | no request |

Each of the eleven message functions is read in at least one profile where its generation slots are told apart. This
answers G2G-U1 for these two commits: each generation is in the slot the sources state, and the possession message
of the recovery closure carries the generation the request was approved under, not the current one. The head is 340
bytes in every message. The second request's possession message carries the window computed from the block time of
its initiation; that window ends at 2,202,419,310.

### 4.4 Signature interoperability

All six implementations derived the same 17 keys as noble. All 166 valid signatures are the same bytes from all six
and from noble, and every party accepts every one (results section 4).

### 4.5 Rejection, including superseded keys

None of the 2,600 invalid cases is accepted by any party (results section 5). 2,484 are rejected by every party. On
the other 116 the parties differ in level only, in the two ways the earlier studies found: a signature of the wrong
length reverts on chain and is refused by the four Rust builds where the others answer false (87 cases), and the
OpenSSL command line refuses an empty message (29). The 812 cases in which one profile's valid signature is offered for another now include profiles of the same message
function read at different states. For the 19 profiles
whose role or seat changed hands, a valid signature by the superseded key and the signer's signature checked against
the superseded key are rejected by every party.

### 4.6 Cost

One accepted verification used 1,705,623 to 1,799,481 gas through the forwarding probe, rising with the message's
length as before (results section 7). Depositing one key cost 8,709,961 to 8,710,429.

### 4.7 Authorization behaviour observed (not verifier conformance)

All 46 scripted calls did what the plan expected, at their pinned block times (results section 9): the 10 of the
main line were accepted; of the 36 trials, 13 controls were accepted and 23 were refused, each with the named
error expected. On these inputs:

- **Superseded credentials.** After a recovery, a spend carrying the new credential's ECDSA signature and the
  superseded credential's ML-DSA-65 signature was refused by the closure with the verifier's rejection, and a spend
  signed wholly by the superseded credential was refused at the ECDSA leg, in both closures; the same spend by the
  current credential was accepted.
- **Superseded guardians.** After a roster replacement, calls approved by guardians of the superseded roster were
  refused at the first seat given: a recovery, a roster replacement and a cancellation signed by them on both legs,
  and a recovery and an initiation in which only the ML-DSA-65 leg was theirs. The same kinds of call approved by the
  seated roster were accepted.
- **Replays.** The calldata of an accepted recovery, sent again, was refused for its nonce; the calldata of an
  accepted execution, sent again, was refused because no request was recorded.
- **The window.** With a request executable at 2,200,604,810 and expiring at 2,201,814,410, execution was refused at
  2,200,604,809, accepted at 2,200,604,810 and at 2,201,814,409, and refused at 2,201,814,410. An initiation was
  accepted in the second of its deadline and refused one second later. With the second request expiring at
  2,202,419,310, another initiation and a cancellation at 2,202,419,309 were refused and accepted respectively, and
  the cancellation at 2,202,419,310 was refused.
- **A request across a roster replacement.** A request approved by one roster was executed after that roster had
  been replaced, as the README of the recovery closure says it should be.

Every one of the 46 steps on which a timing rule speaks agrees with the rule derived from the plan; in 8 the rule
requires a refusal.

## 5. What this does and does not show

It shows that, on these inputs and at these two commits, the messages the closures compute after executed
recoveries and roster replacements are the fields their sources state, generation by generation; that six
implementations, noble and the verifier agree on them; and that no party accepts a signature by a key that held the
role before.

Section 4.7 is a set of observations. It shows what the closures did with 46 calls. It is not end-to-end
authorization assurance: it does not show that no other call would be accepted, that the threshold is counted
correctly, or that the classical cancellation is bounded as documented. It is not a review of the verifier or of
the closures, and it does not bear on any Vault requirement or admission.

## 6. Limitations

- The cases and the scripted calls are finite. The invalid cases have no published expectation.
- One script per closure, with one delay and one expiry (the values the Vault's measurement record states;
  experimental, admitted nowhere). Other orders of the same acts were not tried.
- Not exercised: the classical cancellation and its bound; repeated or decreasing seats and the threshold beyond two
  valid approvals (every guardian refusal observed is at the first seat given); deadlines of functions other than
  the initiation, and any deadline of the guardian closure; an incoming credential or roster sharing a key with a
  seated party.
- Deadline behaviour is read from the comparison in the code; neither README states whether a deadline is inclusive.
- The reason for a refusal is read by calling again in the mined block, not from a trace of the transaction itself.
- Not observed either: an execution or an initiation after a cancellation by quorum; a wrong nonce other than one
  replayed recovery; a wrong ECDSA signature of the incoming credential.
- The pinned block times must lie after the simulated chain's clock; the values chosen do until May 2033.
- The closures were compiled here; their runtime sizes equal the Vault's records, and their code hashes are this
  build's.
- Every key is the vendor's expansion of a key from KeyGen, and every key handle is the one `setKey` returns.
- noble is not independent of the verifier's key expansion; the two libcrux builds are one code base.
- A simulated EVM is not a mainnet client. Gas is execution gas, not a fee.
- The verifier's authors state that it is unaudited research code.
- The two Vault commits were the heads of draft pull requests when read. A later change to a closure's messages or
  functions, to the verifier pin or to the vendored sources makes this evidence describe something else.

## 7. Open questions and proposals

| Id | Question | Status |
|---|---|---|
| G2G-U1 | Do the generation slots hold after a recovery and after a roster replacement? | Answered here for the two pinned commits (section 4.3) |
| G2S-U1 | Do the closures refuse what they should beyond these 46 calls (threshold, seat order, classical cancellation and its bound, deadlines of every function)? | Not measured: proposed as R-40 |
| G2S-U2 | Does the verifier answer correctly beyond these cases? | Unresolved, as G2V-U3 |

R-40 (the closures end to end) and R-41 (run again when the Vault changes) stay proposed.

## 8. Independent review and dispositions

Two independent reviews by an AI reviewer (not an audit), both before anything was sealed. The first read the
extension, the plan, the tests, both Vault sources and a development run's records. It confirmed every expected
outcome of the script against the order of checks in the Solidity and found no accepted invalid case; it raised
thirteen findings. The second read the fixes only; it raised no finding of the highest level and eight others.

| # | Level | Finding | Disposition |
|---|---|---|---|
| 1 | HIGH | The two messages only the recovery closure has were never read where their generation slots differ: in every possession message the credential generation equalled the bound one | Applied: two more roster replacements in the script; a state read with the three generations all different; the check is now per message function and includes the bound generation |
| 2 | MEDIUM | A refusal's name came from a call made before the transaction only | Applied: asked again in the mined block; both must be the same error declared by the closure; block and transaction recorded |
| 3 | MEDIUM | After a step or a restored snapshot only generations and holders were read back | Applied: both nonces and the recorded request, field by field, as well |
| 4 | MEDIUM | Behaviour of the closures was part of the conformance verdict | Applied: a verdict of its own; the tables and the exit code need both |
| 5 | MEDIUM | "Documented" overstated the deadline rule, and the behaviour section named no limits | Applied: the rules are stated as read from the pinned sources; the section lists what was not exercised |
| 6 | MEDIUM | Nothing checked that a profile's superseded key was the right one | Applied: derived from the script by the plan rules; required where one exists, refused elsewhere |
| 7 | MEDIUM | The timing rule said nothing of cancellation and nothing where a step was permitted | Applied: cancellation and liveness added, with trials on both sides of the expiry; a rule now requires, permits or does not apply |
| 8 | LOW | Two "replay" trials signed fresh messages | Applied: a replay sends the stored calldata of the accepted step |
| 9 | LOW | The error name could be taken from other hexadecimal text | Applied: error data only, parsed by the closure's interface |
| 10 | LOW | Rules and analysis paths without a failing test | Applied for the rules this study adds; controls raised from 47 to 73 |
| 11 | LOW | The chain's first block time came from the wall clock | Applied: pinned in the plan, and the first mined block is read back |
| 12 | LOW | The plan's signer was not checked against the runner's model for two roles | Applied |
| 13 | LOW | The superseded-key cases are other-key cases with a chosen key | Stated: sections 3 and 4.5 describe them as that |
| 14 | MEDIUM | What an accepted trial did was not read before its snapshot was restored | Applied: read against the model moved on a copy |
| 15 | MEDIUM | The list of what was not exercised left out what finding 14 leaves unobserved | Applied: added to the tables, to section 6 and to the handoff's scope |
| 16 | LOW | A rule of the second plan format (a request's nonce differing from an act's) was not carried over | Applied, with a test and a control |
| 17 | LOW | Built-in errors could be taken for named refusals | Applied: only errors the closure declares |
| 18 | LOW | The first block time was echoed from the plan | Applied: read from the first mined block |
| 19 | LOW | One timing refusal of any kind satisfied the behaviour verdict | Applied: every timing refusal the scripted functions can give must be required of a step |
| 20 | LOW | A message naming a request at a state without one raised an unhandled error | Applied |
| 21 | LOW | The rule's record of a pending credential was not cleared | Applied |

## 9. Evidence and reproduction

`evidence/gen2-stateful-conformance-01` (identity `6f343aa86a8fc206c16aa6b52011bbb013130e68cec1965726ba2780ef98abf637ee583b4fef308aa681b3f49f79fc390145115b066aded793ecb49dbd905423`, produced from commit `c0e575875429ca5c97b9c6ed3dfb974eb68ff2ae`)
holds the plan, both pin locks, the three compiler records, the cited sources, the execution environment, the world
record (the build comparison, the keys, the parties, every scripted step with its block, outcome and the state read
after it, the contexts and the 83 messages), the case index, each implementation's keys, signatures and opinions,
the three records of the measurement, the analysis, the reproduction record (two identical runs), the replay of both
earlier studies, the negative controls and the test runs. Commands are in `docs/WORKFLOW.md` and `evm/README.md`.
