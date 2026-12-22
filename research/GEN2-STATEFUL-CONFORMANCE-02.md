# Gen-2 stateful conformance 02 (R-44)

| | |
|---|---|
| Status | Published research record, for independent review. Nothing here is a production security claim, a selection or an admission. |
| Question | Gen-2 stateful conformance 01 listed the authorization behaviour of the experimental Generation-2 guardian closure and delayed recovery closure that it did not exercise. What do the two closures, at the same pinned revisions, do with those calls: the classical cancellation and its boundaries, seats that are repeated, out of order or outside the roster, approvals of which only one is valid, a deadline boundary of every function that takes one, execution and initiation after a cancellation; and what state does a refused call leave? |
| Done | The same harness and the same two public Vault commits. The scripts of the first stateful study kept unchanged as a beginning, then extended: 162 scripted calls in all (28 that move a closure on, 134 trials), each mined at a pinned block time. After every call, refused or accepted, the closure's state is read and compared with a state derived from the plan alone. 103 refused calls and 59 accepted ones. The three earlier studies run again by the extended code, each of their sealed records reproduced byte for byte. |
| Not done | No change to any contract, no deployment, no proof, no admission decision. Nothing is concluded about what the closures do with calls that were not made. What the sources state as intended is reported as Read and is not a requirement the lab sets or assesses. |
| Evidence | `evidence/gen2-stateful-conformance-02`, identity `50aa477d488b06df9302fe0d3aa8451b084b4d8dbdd5c7cdd6bad36c8c8256dd8eef9618c1cee0da9f8665146b1e1113d23fc7c263608568281836809006634f`, produced from commit `541b00cfb0f6f1dfd7fb2b3a51b7bc955e0c1c74`. Tables: `research/gen2-stateful-conformance-02-results.md` (generated). Handoff for Vault engineering: `research/gen2-stateful-conformance-02-handoff.md`. |

Labels used throughout: **Measured** (observed on the harness in this study), **Read** (stated by a cited source: here,
what the pinned README or source comments say the closure is meant to do), **Derived** (arithmetic or inference on
measured or read facts, stated with its inputs). Sources are cited by the ids of the package's `inputs/sources.json`
(S-01 to S-10), listed with their status in `research/SOURCES.md`.

## 1. The gap, and why this one

Gen-2 stateful conformance 01 executed recoveries and roster replacements and recorded what the closures did with 46
calls. Its record named what it had not exercised: the classical cancellation and its bound, repeated or decreasing
seats and the threshold, deadlines other than the initiation's, an execution or an initiation after a cancellation.
It also read the state only after accepted calls and after a snapshot was restored, so it could not say what a
refused call leaves behind.

This study makes those calls. Its subject is authorization behaviour, observed. Two distinctions are kept throughout:

- **Measured behaviour and intended behaviour are different things.** The Vault's README and source comments say
  what the closures are meant to do (Read). The harness records what they did (Measured). Section 5 sets the two side
  by side. Where they agree, that is agreement on the inputs tried and not a proof; where a source is silent or two
  readings are possible, section 6 reports it to Vault engineering as an ambiguity and does not resolve it.
- **Behaviour and verifier conformance are different verdicts**, as in the first stateful study. The conformance part
  (results sections 1 to 8) is carried by the harness unchanged and is a re-measurement with fresh keys; it is not
  what this study is about.

## 2. What was read

- **The guardian closure (S-03)** and **the delayed recovery closure (S-04)**, at the commits the two earlier studies
  pinned, with the same lock file. Read in full for this study: every state-changing function, the order of its
  checks, what it writes, and the README of each.
- **Gen-2 stateful conformance 01 (S-10)**: its list of what was not exercised, and the sealed records this study
  must reproduce.
- **FIPS 204 (S-01)** and the other sealed packages (S-07 to S-09), as before.

## 3. Method

**The script.** The plan (`experiments/g2s02/plan.json`) keeps both scripts of the first stateful study as its
beginning, step for step, so that the states at which messages are read are the same, and appends the new steps.
Every step names the call, who signs each part of it, the block time it is mined at, the outcome expected and what
it is meant to show. Trials run on a snapshot that is then restored.

**Pairs.** A refusal is paired with a control wherever the scope allows: the same call in the second of its deadline
and one second later; seats in order beside the same seats out of order; one valid approval beside two; a
cancellation one second before a request expires and in the second it expires.

**State, derived three times.** The runner keeps a model of each closure. The analysis derives the state again from
the plan alone: both generations, the nonces, the asset the closure holds, the count and the seconds of classical
cancellation, and the recorded request. After every accepted call the closure's getters must report the derived
state. After every refused call they must report the state the closure had, read before the snapshot is restored.

**What a refusal is.** Every refusal here is a transaction that reverted with an error the closure declares. That a
reverted transaction changes no state is a property of the EVM and not a finding of this study. What is observed is
narrower: that each scripted refusal was such a revert, with the error expected, and not an accepted call that did
nothing. As a check on the harness, the SHA-512 of the closure's first 64 storage slots is taken before and after
every call: it must be unchanged after a refusal and must have changed after an accepted call.

**The order of checks.** From the plan alone the analysis derives which refusal the order of checks in the sources
gives a call before any signature is read: the deadline; whether a request is live, counted out, early or expired;
the nonce; the seats. Where it names a refusal the closure must give exactly that one; where it names none, the
closure must give none of those. An order is only observed where a call carries two faults at once, and the script
has such calls for each adjacent pair it claims.

**Calldata kept.** An accepted trial may keep its calldata, signed for the request recorded then, to be sent against
a later request. That is how a cancellation and a proof of possession made for one request are offered to the next.

**Classical cancellation.** Every accepted classical cancellation is accounted from the plan: the seconds since its
request was initiated and the count in the epoch. The closure must report the same count and seconds, within its
limit and within the bound it reports itself, and that bound must be the plan's arithmetic on the three parameters.

**Refusals, reproducibility, controls.** As in the first stateful study: a refusal is named by the same call asked
before the transaction and again in the mined block; every block time is pinned; two full runs must give identical
records; the three earlier studies are replayed and must equal their sealed records; deliberate defects must each
make the test written for that rule fail.

## 4. Results (Measured)

### 4.1 The extended harness reproduces the three earlier studies

All seven records of each of Gen-2 verifier conformance 01, Gen-2 guardian conformance 01 and Gen-2 stateful
conformance 01, produced again by this commit's code, are identical byte for byte to the sealed ones
(`verification/replay-of-the-earlier-studies.json`).

### 4.2 All 162 calls as expected, and the state after each as derived

All 162 scripted calls did what the plan expected at their pinned block times (results section 9): 28 on the main
line, and 134 trials of which 31 were accepted and 103 refused. Every step agrees with the order of checks derived
from the plan.

### 4.3 State after rejected operations

Each of the 103 refused calls was a revert with the expected named error, after which the closure reported the state
it had before the call: credential, roster, both generations, every nonce, the asset held, the classical count and
seconds, and the recorded request. After each of the 59 accepted calls the closure reported the derived state. Two
things in this that the sources state as intended were looked for specifically: a refused initiation while a request
is live left the guardians' nonce as it was, and a refused classical cancellation left the count as it was.

### 4.4 Classical cancellation

With a limit of 2, a delay of 604,800 seconds and an expiry of twice that, for which the closure reported a
bound of 3,628,800 seconds:

- The credential's ECDSA signature alone cancelled a live request. The same call signed by the superseded
  credential, by a seated guardian or by the request's incoming credential was refused.
- It was accepted in the second its request became executable, 604,800 seconds after initiation, and one second
  before the request expired, at 1,814,399 seconds, and refused in the second of expiry because no request was live.
- Two cancellations on the main line were reported as counts 1 and 2 and as 1,000 and then 1,815,399 seconds. A
  third was refused as exhausted.
- The count stood after everything classical or by quorum that followed: a quorum's cancellation (itself accepted
  with the count spent), a roster replacement, a new initiation, a request left to expire and another recorded over
  it. After each the classical cancellation was still refused as exhausted.
- After a request executed, the closure reported a count and seconds of 0, and the new credential's cancellation was
  counted 1. The cancellation nonce did not return to zero: it went on from 2.
- A cancellation made for one request and sent against the next was refused twice over, in separate trials: with its
  nonce spent, for the nonce; and, kept unsent until a later request was recorded so that its nonce was still
  current, for its signature, because the message names the request.

### 4.5 Seats and the threshold

In both closures and for each function that takes seats (recovery, roster replacement, initiation, quorum
cancellation): one seat given twice, seats in decreasing order, a seat number of 3 and one of 255 were refused for
their seats, 13 trials in all, including where the signatures given were valid ones of seated guardians. With one
seat validly approved, a second seat signed by the first seat's guardian, by a guardian of another seat, by the
credential, or carrying another guardian's ML-DSA-65 signature beside its own ECDSA signature was refused, and the
refusal named the seat number at fault. Valid approvals by seats 0 and 2, and by seats 1 and 2, were accepted.

### 4.6 Deadlines

Every function that takes a deadline was mined once in the second of its deadline and once one second later, the two
calls differing in nothing else: spend, recovery and roster replacement in the guardian closure; spend, initiation,
roster replacement, classical cancellation and quorum cancellation in the recovery closure. Each was accepted in the
second of its deadline and refused one second later.

### 4.7 After a cancellation

After a classical cancellation and after a quorum's cancellation alike: an execution of the cancelled request, in
what would have been its window and with the incoming credential's proof, was refused because no request was
recorded; a further cancellation of either kind was refused for the same reason; and a new initiation was accepted
and recorded a new request. A proof of possession kept from the first request's window, sent in the window of a
second request to the same credential, was refused. A request initiated after both kinds of cancellation executed
in the second it became executable.

### 4.8 The order of checks, where two faults meet

| Call carrying two faults | Refused for |
|---|---|
| Past its deadline, with a wrong nonce (spend) | the deadline |
| Past its deadline, with no request recorded (classical cancellation) | the deadline |
| Past its deadline, while a request is live (initiation) | the deadline |
| While a request is live, with a spent nonce (initiation replayed) | the live request |
| No live request, with the count spent (classical cancellation) | no live request |
| Count spent, with a wrong nonce (classical cancellation) | the count |
| Count spent, signed by a guardian (classical cancellation) | the count |
| Wrong nonce, with one seat twice (recovery, initiation) | the nonce |
| Seats out of order, to the credential in place (recovery, initiation) | the seats |
| To the credential in place, approved by an outsider (recovery, initiation) | the incoming party |

### 4.9 Other refusals observed

A recovery or an initiation to the credential in place or to a seated guardian, and a roster naming one party twice
or seating the credential, were refused. A proof of possession signed by another party was refused. A spend of one
unit more than the closure held was refused. A nonce one ahead or one behind was refused for the guardians' nonce,
and for the spend and cancellation nonces where the state allowed one. A roster replacement that seated the incoming
credential of a recorded request was accepted, with that credential's own proof of possession as an incoming
guardian; the request then could not be executed, and the new roster could withdraw it.

### 4.10 Verifier conformance, re-measured

The 29 profiles of the first stateful study were read at the same five states with fresh keys: 83 messages equal to
their layouts, 166 valid signatures identical from all six implementations and noble and accepted by every party,
none of 2,600 invalid cases accepted, 116 level differences of the two known kinds (results sections 1 to 8). The
battery's 225 cases again match the sealed baseline.

## 5. Intended and measured, side by side

"Read" is what the pinned source says; "Measured" is what the harness observed on the inputs of section 4. Agreement
here is agreement on those inputs.

| Topic | Read (source) | Measured |
|---|---|---|
| A quorum | "Two different seats", "given in strictly increasing order, so one guardian cannot count twice" (S-03 README) | Repeated, decreasing and out-of-range seats refused for their seats; one guardian's signatures for two seats refused at the second |
| Refusals change nothing | "After every refusal: credential, roster, both generations, both nonces, balance and verifier are unchanged" (S-03 README) | All 103 refusals were reverts, after which each closure reported the state it had |
| The classical bound | "At most `challengeLimit` in an epoch"; the count "returns to zero in one place: inside `executeRecovery`"; expiry, the guardians' cancellation, a roster replacement and a new initiation "leave it standing" (S-04 README) | Third cancellation refused at a limit of 2; still refused after a quorum's cancellation, a roster replacement, an expiry and new initiations; 0 after an execution |
| Seconds discarded | Each cancelled request "is at most `recoveryDelay + recoveryExpiry` old"; the suite's cancellations "come within one per cancellation of the derived bound" (S-04 README) | The latest accepted cancellation was 1,814,399 seconds after initiation, one less than the delay and the expiry together |
| Who cancels classically | "Only the credential cancels classically, and only one request" (S-04 README) | Superseded credential, guardian and incoming credential refused; a cancellation made for one request refused against the next, for its nonce and, with the nonce current, for its signature |
| The quorum's cancellation | "Not counted, and neither spends nor refunds the credential's count" (S-04 README) | Accepted with the count spent; count unchanged after it |
| A live request | "Never overwritten, and the refusal burns no nonce" (S-04 README) | An initiation replayed while its request was live refused; the guardians' nonce unchanged |
| The window | "Half-open: `executableAt <= now < expiresAt`" (S-04 README and source) | As in the first stateful study; here also for cancellation: accepted one second before expiry, refused at expiry |
| Deadlines | Not stated in either README. The code refuses when the block time is greater than the deadline (S-03, S-04 source) | Accepted in the second of the deadline, refused one second later, for all eight functions |
| A request and a roster replacement | "An approved request survives a roster replacement"; "a quorum cannot veto its own request by rotating" (S-04 README and source header) | Survived in the first stateful study. Here: a replacement that seated the request's incoming credential was accepted, and the request then could not execute (section 6, A-8) |

## 6. Ambiguities for Vault engineering

These are places where the sources are silent, say two things, or where what was observed may not be what a reader
of the README expects. Each is a question for Vault engineering. The lab changed no contract, proposes no change and
does not say which answer is right.

| Id | What was observed (Measured) | What the sources say (Read) | The question |
|---|---|---|---|
| A-1 | The cancellation nonce is not returned to zero when a recovery executes; the new credential's first cancellation used nonce 2 | The count and the seconds return to zero at execution; the README says nothing of the nonce | Is one cancellation nonce across credentials intended? |
| A-2 | The seconds accounted for a cancellation run from the request's initiation and include time inside its executable window: 604,800 at the first executable second, 1,814,399 in the last | "Seconds of pending recovery that classical cancellation has discarded" | Is time inside the executable window meant to count as discarded pending time? |
| A-3 | The bound the closure reports, 3,628,800, cannot be reached: a cancellation is possible only while a request is live, so each accounts at most 1,814,399 | Each cancelled request "is at most `recoveryDelay + recoveryExpiry` old"; the suite's "come within one per cancellation" | Is the reported bound meant as an upper bound or as the attainable figure? |
| A-4 | A classical cancellation with the count spent is refused as exhausted before its nonce or its signature is read, so anyone can learn that the count is spent without any key | The README does not state an order of checks | Is that order intended? |
| A-5 | An initiation while a request is live is refused before its nonce is read | "The refusal burns no nonce" | Consistent; noted because the order is what makes it so |
| A-6 | `BadGuardianSignature` and `GuardianPqRejected` carry the roster seat number; `BadIncomingSignature(0)` at execution carries a constant | Not stated | Should a reader of an error take its argument as a seat or as a position? |
| A-7 | A request that expires is never cleared: an execution then answers `RecoveryExpired` while both cancellations answer `NoRecovery`, and a cancelled request keeps its fields where an executed one is deleted | "An expired request blocks nothing and needs no sweeper" | Consistent with the README; the three different answers for one expired request may surprise an integrator |
| A-8 | A roster replacement that seats the incoming credential of a recorded request is accepted, and the request then cannot be executed (`PrincipalReused`) | "A quorum cannot veto its own request by rotating"; the execution's comment says the incoming credential "must still be nobody's seat" | The replacement needs that credential's own signatures, so it is not the quorum alone. Is this the intended reading of the two statements together? |
| A-9 | A credential superseded by an earlier recovery can be recorded as the incoming credential of a new request, and a superseded roster can be seated again | Superseded parties "lose authority"; a quorum may choose "any credential that proves possession and is not already in the vault" | Is return of a superseded party by a fresh quorum act intended? |
| A-10 | Deadlines are inclusive in all eight functions | Neither README says | Should the READMEs state it? (Raised in the first stateful study for one function) |

## 7. What this does and does not show

It shows what the two closures, at two pinned commits, did with 162 calls, and that on those calls their behaviour
agrees with what their sources state wherever the sources speak plainly.

It does not show that the closures refuse every call they should, that no other call is accepted, or that the
behaviour is the behaviour a Generation-2 requirement needs. It is not end-to-end authorization assurance, not a
review or an audit of the closures or of the verifier, and it bears on no admission. The lab changed no contract and
proposes no change; the ambiguities of section 6 are questions.

## 8. Limitations

- The calls are finite and in one order. A closure may behave otherwise on calls not made.
- One delay, one expiry and one limit, the values of the earlier studies. A limit of zero and a larger limit were not
  tried; the Vault's own suite states that it tries them.
- That a refused call leaves the state unchanged is the EVM's doing; this study observes only that each scripted
  refusal was a revert with the expected error. The storage hash is a check on the harness. It reads the first 64
  slots, which hold every state variable the two sources declare (the recovery closure uses 33).
- An order of checks is observed only for the pairs of section 4.8.
- The classical cancellation's message and digest are the closure's own; they were not rebuilt independently. The
  recipient's balance after a spend was not read, only the closure's.
- The analysis takes one thing from the runner and not from the plan: that the parties a closure reports are the
  parties the plan names.
- One flag of the conformance verdict, that the generations at each state are the derived ones, rests on the
  scripted calls having been accepted; it is the bridge between the two verdicts and belongs to both.
- Not exercised: a spend to the zero address; an asset that misreports a transfer; a key blob or a verifier whose
  code changes; a wrong proof of possession of an incoming guardian, or of the guardian closure's incoming credential
  in its ML-DSA-65 leg; a party sharing one key and not the others with a seated one; a classical cancellation in
  the second of its request's initiation; a cancellation signature by the right key that is malformed or made for
  another deadline.
- The reason for a refusal is the error the same call gives before the transaction and in the mined block, not a
  trace of the transaction.
- What is "Read" is the prototype's own description of itself at those commits. It is not a requirement, and the lab
  does not decide what the requirement is.
- The limits of the earlier studies apply unchanged: closures compiled here, a simulated EVM, gas that is not a fee,
  commits that were heads of draft pull requests, a verifier its authors call unaudited research code.

## 9. Open questions and proposals

| Id | Question | Status |
|---|---|---|
| G2S-U1 | Do the closures refuse what they should beyond the calls of the first stateful study? | Narrowed here: the classical cancellation, seats and threshold, deadlines and calls after a cancellation were exercised; see sections 4 and 8 for what remains |
| G2S2-U1 | The ambiguities of section 6 | For Vault engineering; the lab does not resolve them |
| G2S2-U2 | Behaviour under other parameters and other orders of the same acts | Not measured |

R-40 (the closures end to end) is narrowed by this study and stays proposed for what section 8 lists. R-41 (run again
when the Vault changes) applies to this package as to the others.

## 10. Independent review and dispositions

One independent review by an AI reviewer (not an audit), before anything was sealed. It read the extended runner, the
rules, the analysis, the plan, the tests, both Vault sources with their READMEs, and a development run's records. It
confirmed that every appended step's expected outcome is what the Solidity gives for the reason the step names, that
the model and the derived rules match both contracts, that the 64 slots cover all declared state, and that the three
earlier plans are unaffected. It raised no finding of the highest level and twelve others, and listed eight
ambiguities, which are in section 6 with two more.

| # | Level | Finding | Disposition |
|---|---|---|---|
| 1 | MEDIUM | "State unchanged after a refusal" was reported as an observation, but a reverted transaction cannot change state | Applied: stated as what it is (section 3, 4.3, 8, the tables); the storage hash is described as a check on the harness |
| 2 | MEDIUM | The bound was the plan's arithmetic; the closure's own bound was never read | Applied: the closure's getter is read after every call, must equal the arithmetic, and the accounting uses what the closure reports |
| 3 | MEDIUM | An order of checks was claimed but shown for three pairs only | Applied: two-fault trials added for each adjacent pair claimed (section 4.8); the text says an order is observed only there |
| 4 | MEDIUM | The replayed cancellation was refused for its nonce, not because the message names the request | Applied: a cancellation kept unsent and offered to a later request with its nonce current is refused for its signature; the same for a proof of possession |
| 5 | MEDIUM | Behaviour within scope not exercised and not listed | Applied in part: the count after an expiry and after a roster replacement, an execution with the incoming credential seated, nonces behind, seats of the recovery closure's roster replacement are now scripted; the rest is listed as not exercised |
| 6 | MEDIUM | One flag of the conformance verdict depends on behaviour | Stated (section 8); unchanged, since it is sealed in the first stateful study |
| 7 | LOW | A plan could read fewer slots than the recovery closure declares | Applied: at least 33, with a test and a control |
| 8 | LOW | The second derivation did not require the request's incoming party to be the plan's | Applied, with a test and a control; what is taken from the runner is stated (section 8) |
| 9 | LOW | A plan watching storage but not every closure would fail late | Applied: refused by the plan rules |
| 10 | LOW | The classical cancellation's message and digest come from the closure under test | Stated (section 8) |
| 11 | LOW | Wording read as requirements; "three nonces" wrong for the guardian closure; only the closure's balance read | Applied to the wording; the balance stated (section 8) |
| 12 | LOW | Paths without a failing test | Applied for the analysis and rule paths (controls raised from 73 to 95); the runner's own refusals to continue are exercised only by the runs |

## 11. Evidence and reproduction

`evidence/gen2-stateful-conformance-02` (identity `50aa477d488b06df9302fe0d3aa8451b084b4d8dbdd5c7cdd6bad36c8c8256dd8eef9618c1cee0da9f8665146b1e1113d23fc7c263608568281836809006634f`, produced from commit `541b00cfb0f6f1dfd7fb2b3a51b7bc955e0c1c74`)
holds the plan, both pin locks, the three compiler records, the cited sources, the execution environment, the world
record (every scripted step with its block, its outcome, the storage comparison and the state read after it), the
case index, each implementation's keys, signatures and opinions, the three records of the measurement, the analysis,
the reproduction record (two identical runs), the replay of the three earlier studies, the negative controls and the
test runs. Commands are in `docs/WORKFLOW.md` and `evm/README.md`.
