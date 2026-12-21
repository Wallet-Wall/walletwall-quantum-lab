# Gen-2 verifier conformance 02: the verifier lifecycle (R-46)

| | |
|---|---|
| Status | Published research record, for independent review. Nothing here is a production security claim, a selection or an admission. |
| Question | Two experimental Generation-2 closures of the public Vault repository can change the verifier a vault trusts: one replaces a verifier that answers, on the credential's word; the other replaces one that has stopped answering, through a delayed recovery. Measured independently: do they behave as their sources state across authorized transitions, refusals, cancellation, expiry and a verifier that answers again; do published key handles keep working across deployments of the verifier; and which properties rest on what was named at genesis, on a verifier's correctness, or on a verifier's availability? |
| Done | One public Vault commit verified against the repository, fetched by hash and pinned file by file; the same closures compared across the three pull requests that carry them. Twenty vaults born over six verifiers (a deployment of the build under test, stand-ins that revert, answer false, answer true or use up their gas, and a switchable fixture) and taken through 227 scripted calls at pinned block times (38 that move a vault on, 189 trials). Every answer derived a second time from the plan alone. 76 messages rebuilt field by field without the closures' encoders and signed by six implementations and noble. 2,432 cases put, under the same key handles, to four deployments of the verifier. Five controls on the instrument. The five earlier Gen-2 studies reproduced byte for byte. |
| Not done | No change to any contract or document of the Vault, no deployment, no proof, no admission decision, no selection of a verifier or of a parameter. Nothing is concluded about calls that were not made, about code other than the build under test, or about the Vault's own suites, which the lab did not run. |
| Evidence | `evidence/gen2-verifier-conformance-02`, identity `1a77163165e87194f7addc856fc75194eac5b8f6e7368c3778c28d9ffe11615a129724260d3210a7ef6d71c0b8b80a9826e341d03be25c2c0bb4e2b6c07470d1`, produced from commit `ecfe8f12fed6bb1ff174f87593dec8d676b89a57`. Tables: `research/gen2-verifier-conformance-02-results.md` (generated). Handoff for Vault engineering: `research/gen2-verifier-conformance-02-handoff.md`. |

Labels used throughout: **Measured** (observed on the harness in this study), **Read** (stated by a cited source: here,
what the pinned Vault sources and documents say), **Derived** (arithmetic or inference on measured or read facts,
stated with its inputs). Sources are cited by the ids of the package's `inputs/sources.json` (S-01 to S-10), listed
with their status in `research/SOURCES.md`.

## 1. What is verified, and what is not

The five Gen-2 studies before this one measured closures that are born over one verifier and keep it. Here the
verifier itself changes. That is the most consequential act such a vault has, by the Vault's own account: whoever
chooses the verifier chooses what a post-quantum signature is.

The analysis gives three verdicts, kept apart:

- **Verifier conformance**: whether the build under test accepts exactly the valid signatures on the cases put to it.
  Carried by the harness of the earlier studies, unchanged, and re-measured on the messages of these two closures.
- **Lifecycle behaviour**: what the two closures did with each scripted call (Measured), beside what their sources
  say they do (Read). It is observed on these inputs only.
- **Measured interoperability**: whether four deployments of the build answer alike, under the same key handles, on
  every case. This is a comparison of answers. Section 7 says why it is not implementation assurance.

A fourth thing is a reading and not a verdict: **what each property rests on**, among what a vault's genesis named,
a verifier being correct, and a verifier being available (section 6). The analysis holds each row to this much:
every step it names answered as expected and as derived, and every quotation it names is in the pinned sources.
That a row is the best reading of those steps is the lab's judgement.

What engineering intends is quoted and not assessed. Where a measurement and a sentence of a pinned document do not
sit together, section 8 says so and the handoff carries it.

## 2. What was read

- **One Vault commit (S-03, S-04)**, the head of the repository's public draft pull request 267 when read. It carries
  both closures, two test fixtures, the documents quoted and the verifier's vendored sources. It was verified against
  the public repository, fetched by its hash and pinned file by file in `evm/g2v02-vault.lock.json` (28 files).
- **The three pull requests the closures arrive by (S-10)**. Their heads were fetched by hash and compared
  (`inputs/environment.json`): the verifier replacement closure is the same tree at the heads of pull requests 264,
  266 and 267; the verifier-independent recovery closure is absent at 264 and its contract is the same file at 266
  and 267; the verifier's vendored sources are the same tree at all three. So one pin describes all three for the
  files the harness reads. The study pins the commit, not the branches. After the pin each of the three pull
  requests was moved once more, by a merge of the repository's main. Those later heads were fetched by hash and
  compared too: the directory that holds every file the study reads is the same tree at each later head as at the
  head read.
- **The trust-boundaries document (S-09)** at that commit, and the two closures' READMEs. 30 quotations from them and
  from the two contracts (sentences, table cells and lines of code) are looked for, as written, each on one line of
  its pinned file.
- **The five sealed Gen-2 packages (S-08)** and the battery's baseline (S-07), read and not changed.
- **FIPS 204 (S-01)**, as before.

## 3. The two closures, as their sources state them (Read)

**The verifier replacement closure** has one credential and two state-changing functions, a spend and a
replacement. A replacement is authorized by the credential with both factors under the verifier in place; the
incoming verifier's runtime code hash must be one of two fixed at the vault's birth; the credential's key must also
verify under the incoming verifier, over a message that names it and the next verifier generation; the key
named at the incoming verifier must be the same key; and a replaced verifier is never admissible again at that
address. Every message names the verifier, its code hash and the verifier generation.

**The verifier-independent recovery closure** is a delayed recovery (two guardian seats of three, each with both
factors; a delay; a window; the credential's counted ECDSA-only cancellation; the guardians' own withdrawal) with one
more initiation. That initiation names an incoming verifier beside the incoming credential, and the guardians'
ML-DSA-65 signatures are checked by the incoming verifier, because the one in place does not answer. It is
narrowed three ways, each read from the chain before any guardian signature: the incoming verifier's code hash must
be one of two fixed at birth; the verifier in place must fail a known answer (one signature, by a key that holds no
place, committed at birth by its hash), under a gas allowance the call must provably have been able to forward; and
the incoming verifier must accept that answer and not accept it with one bit changed. An executed recovery installs
the credential and, for such a request, the verifier, in one call.

## 4. Method

**The same harness.** The world builder, the case builder, the analysis and the table generator are those of the
earlier studies, extended by a fourth plan format (`experiments/g2v02/plan.json`, `evm/src/g2v_v4.mjs`) that states
several verifiers and several vaults of one contract.

**Verifiers.** Six deployments of the build under test: three over the same helper contract (the same code at
three addresses) and three over two further deployments of the helper (other runtime code, because the helper's
address is part of it). Stand-ins given as runtime bytes: one that reverts, one that answers false, one that
answers true, one that uses up its gas. Two fixtures compiled from the pinned Vault sources: a switchable one that
forwards to a deployment of the build while on and reverts while off (three deployments of it), and a weak one that
answers true to everything but the damaged known answer. And an address with no code. None of the stand-ins or
fixtures is a verifier; each stands for one way a verifier can fail. Every key is published once, at the first
deployment; one key is also published a second time, at a build over another helper, which gives it a second handle.

**Vaults and scripts.** Twenty vaults: seven of the replacement closure and thirteen of the recovery closure, each
born with its own verifier, eligible set and parameters (results section 9.2). A script is a list of calls, each
mined at a pinned block time. A step of the main line must be accepted and moves the vault on. A trial is made on a
snapshot that is then discarded, and shows what the closure does with one input in one state. A refusal's reason is
asked before the transaction and again in the block it was mined in, and the two must agree.

**Who signs what.** For every step the plan states who signs each leg and over which message. A trial may leave a
leg out, sign it with another party's key, make the ML-DSA-65 legs over the message for another verifier, another
incoming credential, another kind of recovery or another vault, or send again signatures that an earlier step kept.
Where a trial signs afresh, its ECDSA leg is made over the closure's own message for the call as sent, so that a
refusal at the ML-DSA-65 leg is the verifier's. A spend kept to be sent again after a change is first sent again
before it, under the verifier it was signed for, and must be accepted there. Two vaults are each born with the same
arguments as another and an asset of their own: a signature made for one differs from the other's in the vault it
names, by address and by code hash (the asset is written into a vault's code), and for a spend in the asset.

**A second derivation.** Every answer is derived again from the plan alone, in another language
(`python/walletwall_quantum/g2v/lifecycle.py`), by the order of checks read from the pinned sources: the deadline;
a live request; the nonce; the seats; the parties; the incoming verifier's address and code; the known answer and
the probe; then each party's signature in turn. The state after every accepted call is derived the same way, and
every refusal must leave the state as it was. Where a refusal is decided is derived too: before any signature is
read; at the known answer, which is itself a signature and is hashed or put to a verifier before any party's
signature is read; or at a party's signature. That derivation takes what each verifier does from what the plan says
the verifier is, not from its code. It shares with the runner the plan's own words for who signs what, and the
runner's naming of the addresses a closure reports.

**Messages.** Each of 28 message profiles is read after a step of a main line and rebuilt from the fields the plan
expects in that state: every verifier a message names is read from the chain by its address, every party from the
key handles it was given. Each message function that carries two verifiers is read at least once where their
addresses and code hashes differ, and each that carries the credential generation beside the verifier generation
at least once where those differ. The scripted calls themselves sign whatever the closure's own message functions
return; the message of the classical cancellation, signed with ECDSA alone, has no profile and is not rebuilt.

**Cases at every deployment.** Every profile's messages are signed by six implementations and noble, and each
profile gets its invalid cases as before. Every case is then put, under the handle its key was published under
once, to four deployments of the build: two of the same code and two of other code. The ML-DSA-65 battery of the
baseline is put to the same four.

**Controls on the instrument.** Five plans are derived (`tools/g2v_lifecycle_controls.py`), each the committed plan
with one expectation replaced, and run with the ordinary runner. Each must stop where the expectation was replaced,
with the committed plan's answer observed. Two of them expect what one sentence of a pinned Vault document can be
read to say, where the measurement answers otherwise.

**Reproducibility and the other controls.** As before: every block time is pinned; two full runs must give
identical records; the five earlier studies are replayed and must equal their sealed records byte for byte;
deliberate defects must each make the test written for that rule fail.

## 5. Results (Measured)

### 5.1 The harness reproduces the five earlier studies

All seven records of each of the five earlier Gen-2 studies, produced again by this commit's code, are identical
byte for byte to the sealed ones (`verification/replay-of-the-earlier-studies.json`). Their packages were read and
not changed.

### 5.2 Verifier replacement

All 65 scripted calls of the seven vaults of this closure answered as expected and as derived (results section 9.6).

**Authorized transitions.** A replacement signed by the credential with all three signatures was accepted to
another deployment of the same code, to the second code named at birth, and in the second of its deadline; it was
refused one second later. Each of the three signatures was shown to be needed by leaving it out: without the
ML-DSA-65 authorization the verifier in place refuses, without the continuity signature the incoming verifier
refuses, without the ECDSA signature the closure refuses. An authorization by another holder was refused at
whichever leg was that holder's. The authorization offered a second time as the continuity signature, the
continuity message signed under the authorization's context, and a continuity signature made for another
deployment of the very same code were each refused by the incoming verifier. A vault whose birth named code that
reverts, or code that answers false, as eligible could not be moved to it: the continuity check refused.

**Credential continuity.** After each of the two replacements on the main line of the vault taken through them, the
vault reported the same credential holder and spent under the incoming verifier with the same ECDSA key and the
same ML-DSA-65 key. In the first replacement the credential kept the handle its key was published under at the
first deployment: no publication at the incoming verifier was needed. In the second it named the handle the same
key was published under a second time, at a build over another helper: the handle changed and the key did not, and
a later trial returned to the first handle. A replacement that named another holder's key was refused, with or
without signatures.

**Verifier generation changes.** The generation the vault reported advanced by one at each accepted replacement
(results section 9.3), and every message read after a replacement carried the new verifier, its code hash and the
new generation (results section 3). Changing the last bit of the verifier generation in a message made a signature
over it invalid for every party.

**Eligibility and retirement.** A verifier that answers true to everything, one that reverts, a genuine build of
the verifier whose code was not named at birth and an address with no code were each refused. The first of those
was refused with no signature at all, as was a change of key: the refusal comes before any signature is read. A
replaced verifier was refused as retired, at once and two replacements later, with and without signatures, while
another deployment of the same code at an address never used was accepted. So retirement is of an address and
eligibility of code, as the sources state.

**Superseded authorization.** A spend signed in full and kept was accepted when sent again before the first
replacement and refused when sent again after it, for the ECDSA signature. With a fresh ECDSA signature beside the
earlier ML-DSA-65 signature it was refused by the verifier. A replacement signed in full before the first
replacement, for the nonce that was current after it, was refused the same two ways; that its kept bytes were good
is derived, not shown (section 10). ML-DSA-65 signatures made for another deployment of the very same code, or for
the second vault born with the same arguments, were refused beside fresh ECDSA signatures. That the second refusal
is the verifier's was shown the other way too: in the vault that moved to accept-everything code, a spend kept
before the move was refused whole after it, and its ML-DSA-65 signature beside a fresh ECDSA signature was accepted.

**A verifier that does not answer true.** A vault born over a verifier that reverts, or one that answers false,
could neither spend nor replace it by a working verifier named at birth: the replacement needs the verifier in
place to say yes. Under accept-everything code named at birth, a vault moved to it and then spent on ECDSA alone; a
spend by another holder was still refused there, for its ECDSA signature.

### 5.3 Verifier-independent recovery

All 162 scripted calls of the thirteen vaults of this closure answered as expected and as derived.

**Unavailability of the verifier in place.** While the verifier answered, a replacing initiation was refused,
with the guardians' signatures and with none. Under gas limits of one million and of the probe's own allowance it
was refused as underfunded; under limits of 3,600,000, 5,000,000 and 9,000,000 and under the transaction cap it was
refused because the verifier answered. When the same verifier stopped answering, the credential's spend and an
ordinary recovery were refused and the replacing initiation was accepted. Vaults born over a verifier that reverts,
one that answers false and one that uses up all the gas it is given each accepted a replacing initiation. A vault born
over accept-everything code was read as available: the replacing initiation was refused, and a spend there was
accepted on ECDSA alone.

**Availability of an eligible replacement.** With the verifier unavailable, a replacing initiation was refused to
accept-everything code, to code that reverts, to a genuine build of the verifier that was not named, to an address
with no code, to the verifier in place itself, and to another deployment of the eligible code that does not answer.
A vault whose eligible set names nothing that works stayed shut: the working verifier was not eligible and the
eligible code failed the known answers. A vault whose birth named accept-everything code as eligible could not be
moved to it by this path: it was refused as failing the known answers (by what that code is, it accepts the known
answer and accepts it damaged: Derived). In a vault
whose named replacement answered at the initiation and stopped before the request matured, the execution was
refused and nothing was installed; when the replacement answered again a proof made again for the same message was
accepted.

**Initiation and execution.** An initiation needed the committed known answer (another valid signature, the
damaged one and none were each refused) and both factors of two different seats in order (one seat named twice,
the seats out of order and a seat outside the roster were each refused), checked by the incoming verifier.
Approvals made for an ordinary recovery, for another deployment of the same code, for another incoming credential
or for a second vault born exactly as this one were refused beside fresh ECDSA signatures. What is checked before
any guardian signature was observed in the order the source gives, each link of it by a call carrying two faults:
the deadline, a live request, the nonce, the seats, the parties, the incoming verifier's address and code, the
known answer, the probe's funding, the availability of the verifier in place, the incoming verifier's answers. An
ordinary initiation sent with the guardians' ECDSA signatures and no ML-DSA-65 signature was refused by the verifier
in place. After the request was recorded the vault reported the same credential, verifier and roster as before.
Its execution was refused one second after the initiation and one
second before the delay had passed, accepted in the first second after it and in the last second of the window, and
refused in the second the window closes. It needed both factors of the incoming credential, checked by the verifier
the request names.

**Cancellation and expiry.** The credential's ECDSA-only cancellation was accepted while the verifier in place did
not answer, counted and accounted in seconds; a third in one epoch was refused before its nonce was read. A
cancellation signed for one request and sent against a later one, the cancellation nonce unchanged, was refused.
The guardians' withdrawal was refused while the verifier in place did not answer. An expired request did not block
the next: another initiation was refused in its last live second and accepted in the second it expired. A proof of
possession made for a cancelled request did not execute the next one, whole or with a fresh ECDSA signature.

**The verifier answers again while a request is pending.** In that state the credential spent again, the
guardians' withdrawal was accepted with the same parties and nonce that had been refused (and refused there when
sent without its ML-DSA-65 signatures), and the credential's cancellation was accepted. A second replacing initiation was refused as `RecoveryLive`, as it was while the
verifier did not answer. Nobody having cancelled, the request executed at maturity and replaced a verifier that
was answering. After the guardians' withdrawal on the main line, a replacing initiation was refused as
`VerifierAvailable`. Later on the same main line the verifier answered again with the credential's count spent:
the credential's cancellation was then refused as `ChallengeExhausted`, the guardians' withdrawal was accepted, and,
nobody having withdrawn, the request executed.

**Atomic installation.** Each of the ten executions accepted left the state derived for it (results section
9.4). The eight of replacing requests changed the credential, its generation, the verifier, its generation and the
retired set in the one call. The two of ordinary requests changed the credential and its generation and left the
verifier and its generation as they were. Each of the 15 refused executions left the credential, the verifier and
the request as they were, with the storage slots read unchanged.

**After the installation.** The installed credential spent under the installed verifier. A spend by the superseded
credential was refused; so was the very spend it had signed and kept before, which had been accepted when sent
again under the verifier and the credential it was signed for. Two guardians' approvals of an ordinary recovery,
made before the installation for the nonce still current, were refused after it: sent again whole for the ECDSA
signature, and with fresh ECDSA signatures by the verifier, the guardians holding the same seats and keys. A replacing initiation was refused
while the installed verifier answered, and one that named the retired verifier was refused as retired. The
guardians then approved an ordinary recovery under the installed verifier with the handles their keys were
published under at the first deployment; it executed, changing the credential and not the verifier. The
cancellation nonce went on across the first execution. Last, the quorum recorded a recovery to the first credential,
superseded two recoveries earlier; it proved possession, was installed again at credential generation 3, and
spent.

### 5.4 Interoperability

**Key handles across deployments.** All 2,432 cases had the same outcome, of the same kind, at each of the three
other deployments as at the first: 152 valid cases accepted at each, and none of 2,280 invalid cases accepted at
any. The gas used in the forwarded call was the same at each as well; it is reported and not required. Every key
was published once, at the first deployment. The 50 valid cases of the key published a second time were accepted
at all four deployments under the second handle. The 221 battery cases that reach the verifier had the same
outcome, detail and gas at each. Inside the closures the same holds on the calls made: the credential's first
handle was accepted by three other deployments in replacements, and the guardians' and the credentials' handles by
the verifier a recovery installed.

**Message encoding and verification outcomes.** Each of the 76 messages is the concatenation of the fields the
plan expects, at the widths the layouts state, and the head of every message that has one is the length its
closure's source states (332 bytes in one closure and 340 in the other). The six implementations and noble derived
the same eight keys and produced the same 152 signatures, accepted by every party. None of the 2,280 invalid cases
was accepted by any party. 112 show the two known level differences: a signature of another length reverts on
chain where some implementations reject, and one implementation's command line refuses the empty message. The
answer the vaults commit to is the signature of its case, the same bytes from all seven.

**Call sizes.** A replacement, a replacing initiation and an execution carried 7,204, 10,852 and 3,556 bytes of
calldata, the figures the Vault's measurement records state. Gas depends on the addresses of a deployment and is
set beside the Vault's figures in results section 9.4, not compared.

### 5.5 The controls

Each of the five control plans stopped the runner where its expectation had been replaced, and wrote no world
record (`verification/lifecycle-controls.json`). Four replace the expected answer of one call, and the runner
observed the committed plan's answer there: expecting `VerifierAvailable` of a second replacing initiation while a
request is pending, it observed `RecoveryLive`; expecting a committed answer that is not a valid signature to let a
replacing initiation through, it observed `VerifierFailsKnownAnswers`. The fifth replaces a generation a message is
expected to carry, and is stopped by the runner's own model before any message is read from the closure.

### 5.6 Verifier conformance, re-measured

On the 2,432 cases of these two closures: no false acceptance, no false rejection, no answer that is neither. The
battery's 225 cases again match the sealed baseline in outcome, detail and gas (results sections 1 to 8).

## 6. Trust boundaries

Each row is the lab's reading of what was measured, held to the steps and quotations named in results section 11.
"yes" means a vault or a call was varied in that respect and the property changed with it. "read" means the pinned
sources say the property rests on it and nothing here varied it. "not shown" means nothing here shows the property
to rest on it; it does not mean the property is independent of it.

| Property | Genesis configuration | Verifier correctness | Verifier availability | What was measured |
|---|---|---|---|---|
| Which code a vault can name as its incoming verifier | yes | not shown | not shown | Two code hashes named at birth decide it before any party's signature. A vault whose birth named accept-everything code moved to it |
| That the calls the sources make hybrid need a post-quantum signature | yes | yes | not shown | Under the build under test, each of the six kinds of hybrid call sent without one was refused. Under accept-everything code a spend was accepted on ECDSA alone; under the weak fixture named at birth an initiation, and separately an execution, were accepted with no ML-DSA-65 signature of a guardian or of the incoming credential |
| That a vault can spend | not shown | not shown | yes | Refused while the verifier in place did not answer true, in each of the three ways tried; accepted when it answered again |
| That the credential can replace the verifier | yes | not shown | yes | Needs the verifier in place to say yes, and eligible incoming code that says yes too |
| That the replacing recovery is shut while the verifier in place answers | yes | not shown | yes | Refused while it answered its known answer, accept-everything code included. Accepted under a working verifier in a vault born with a probe allowance of 100,000 gas |
| That a replacing recovery can be completed | yes | yes | yes | Completed with code named at birth that passed both known answers at the initiation and said yes at the execution: the build under test, and the weak fixture, which is not a correct verifier. Refused where the set held nothing that works, where it held accept-everything code, in the one vault whose committed answer was not a valid signature, and at the execution while the replacement named did not answer |
| That the guardians can withdraw a pending request | not shown | not shown | yes | Refused while the verifier in place did not answer; accepted when it answered again |
| That a recorded replacing request is carried out at maturity | not shown | not shown | yes | Executed at maturity while the verifier in place still did not answer and while it answered again, the credential's count spent or not. Refused while the replacement the request names did not answer, and accepted once it answered again |
| That a published key handle keeps working when the verifier changes | read | read | not shown | Held for every deployment of the build tried. Nothing it rests on was varied here: that every eligible verifier must read the same key blobs is the Vault's statement |
| That an authorization made under a superseded verifier is refused | not shown | yes | not shown | The whole call was refused for its ECDSA signature. The ML-DSA-65 signature alone, beside a fresh ECDSA signature, was refused by a build and accepted by accept-everything code |

Three things follow. Each is stated by the Vault's own document (S-09); what was measured of each is said.

- **Genesis is the root of the rest.** The eligible set, the known answer and the probe allowance are named once,
  by whoever deploys, and nothing on chain checks them. Each was varied in a vault of its own, and each decided a
  property the other checks did not restore.
- **Availability is not correctness.** A verifier that did not answer stranded spending, replacement and the
  guardians' withdrawal, which says nothing of its correctness. A verifier that answers can be wrong: accept-everything
  code in place passed the availability probe and let a spend through on ECDSA alone.
- **On the replacing path the incoming verifier validates its own installation.** It checks the known answers, the
  guardians' signatures and the incoming credential's proof. With the weak fixture named at birth, an initiation
  was accepted on the guardians' ECDSA signatures alone, and the execution of a fully signed request on the incoming
  credential's ECDSA signature alone. The known answer the initiation carried is the committed signature, which
  anyone can send. An execution there whose ECDSA signature was another's was still refused. One recovery carried from its
  initiation to its execution on ECDSA alone was not run, nor one delayed by the credential's cancellations.

## 7. Measured interoperability is not implementation assurance

Section 5.4 measures that four deployments of one build answer alike on 2,432 cases and a battery, and that seven
implementations agree with them. It does not show more than that:

- The four deployments are one source, one compiler and one set of settings. Two differ from the other two only in
  the address of a helper contract written into their code. Agreement among them is agreement of code with itself
  at other addresses. It says nothing of another implementation, and the closures' rule for "the same key" (the
  same blob code) would not reach a verifier that stores keys another way.
- The cases are finite and made by stated changes to valid cases. They are evidence about those inputs.
- The verifier is third-party code its authors call unaudited research code. No review of it, or of its
  composition with the vault, is part of this study or stands behind it.
- The lifecycle behaviour is observed on 227 calls in one order. That a call was refused does not show that every
  call that should be refused is.

What assurance of the implementation would need is listed by the Vault's own document (S-09, its section 4) in the
order the requirement gives. None of it is here, and this study is no part of it.

## 8. Where a document and the measurement do not sit together

Four items are handed to Vault engineering (results section 12; the handoff). Two concern a sentence of a pinned
document; two are open decisions the documents already name, with the baseline measured.

| Id | Kind | Stated (Read) | Measured |
|---|---|---|---|
| L-1 | Documentation | One row of the recovery closure's README lists, for a verifier that answers again while a replacing request is pending, that the credential spends again, that the guardians can withdraw, and that a second replacing initiation is refused as `VerifierAvailable`. The next row says no second request is accepted while one is live | Ambiguous as written. After the guardians' withdrawal a replacing initiation was refused as `VerifierAvailable`: read as a sequence, the row is what was measured. While the request was still pending it was refused as `RecoveryLive` |
| L-2 | Documentation | The trust-boundaries document: if the known answer is not a valid signature, the verifier in place always fails it and the replacing path is open from birth; if the key's blobs were malformed, no verifier passes and the path never opens | Incomplete as written. In a vault born committing to a signature that is not valid for the known answer's text, one fully approved replacing recovery to one working eligible verifier was refused as `VerifierFailsKnownAnswers` |
| L-3 | Open decision | Availability is tested at initiation and not again; by then the credential and the guardians each have a refusal that works | As stated of the test: the request executed and replaced a verifier that was answering, and the guardians' withdrawal was accepted in that state. The sentence on the two refusals held of the credential only while its count allowed: its cancellation was accepted with the count unspent and refused once it was spent |
| L-4 | Open decision | A probe allowance that is too low makes a working verifier look unavailable, and nothing checks the value | As stated: with an allowance of 100,000 gas a replacing initiation was accepted under a verifier that answered a spend in the same state |

By the source (Read), the incoming verifier of L-2 is put the same answer as the verifier in place, so the sentence
holds of the availability check alone. Beyond these four, no statement of the documents that the scripts reached
was measured otherwise. Statements they did not reach are listed in section 10 and in the handoff.

## 9. What this does and does not show

It shows that, on 227 calls at one pinned revision, the two closures answered as their contracts' order of checks
gives in every case tried; that every answer is the one a second derivation gives; that an executed recovery
installed whole or not at all on the calls made; that the key handles published once were accepted by every
deployment of the build tried; that two sentences of the documents can be read to say something the contracts do
not do; and that a third, on the refusals left to the credential and the guardians, held of the credential only
while its count was not spent.

It does not show that either closure is correct, that it refuses everything it should, that any eligible verifier
is sound, or that any Generation-2 requirement is met. It is not end-to-end authorization assurance and not a
review or an audit. The lab changed no contract and decides nothing about admission.

## 10. Limitations

- The calls are finite, in one order, with one delay, one window, one limit and two probe allowances.
- What each verifier does is taken, in the second derivation, from what the plan says it is. The stand-ins and the
  fixtures are not verifiers; they stand for ways a verifier can fail. An outage is modelled by a fixture that
  reverts. A verifier that answers its known answer and refuses everything else, one whose answers change with
  state it reads, and one that fails only above some cost were not built.
- Where a refusal is decided is derived from the order of the source. It is observed only where a call that
  carries no signature, or two faults, shows it. A refusal's reason is asked of the node and not traced.
- The second derivation does not model the refusals no scripted call met, nor the code-hash half of the probe. Its
  bounds on what one verification costs are the lab's, from its own measurements of this build, not the sources'.
- The probe was tried at two gas limits that cannot fund it and at four that certainly do. The narrow band between,
  where the source's own comparison decides, was not tried, and the second derivation refuses to derive there. So
  that the probe cannot be starved at any limit is not shown.
- The probe allowance of 100,000 gas is far below one verification. Where the boundary lies was not measured, and
  on a simulated EVM it would not be a figure for any network.
- In the recovery closure the verifier changes only together with the credential, so an authorization made under
  the superseded verifier there also names a superseded credential, its generation and another verifier code hash;
  the guardians' approvals isolate as much as the closure allows.
- That kept bytes were good was shown for a spend, in three vaults: the same calldata was accepted before the
  change and refused after it. The kept replacement, the kept approvals and the kept proof of possession were first
  sent where the call is refused before any signature is read; that they would have been accepted is derived.
- The two vaults born with another's arguments differ from it in address, in code hash and in asset together; no
  trial separates those three.
- Not exercised: a key blob or a verifier whose code changes after it was pinned; a spend to the zero address; an
  asset that misreports a transfer; a handle of another length; a constructor refusing its arguments; the least gas
  under which a call completes; a limit of zero; a withdrawal by the guardians kept and sent against a later
  request; one recovery carried from initiation to execution on ECDSA alone; a verifier of another key format. The
  errors each contract declares that no scripted call met are listed in results section 9.5.
- A quotation found in a pinned file shows that the sources say it. A refused call leaving the state unchanged is
  the EVM's doing; what is observed is that each refusal was a revert with an error the closure declares, and that
  the storage slots read (the first 64) were as before.
- The limits of the earlier studies apply unchanged: closures compiled here; a simulated EVM; gas that is not a
  fee; a commit that was the head of a draft pull request; a verifier its authors call unaudited research code.

## 11. Open questions

| Id | Question | Status |
|---|---|---|
| G2V2-U1 | Should a replacing request be tested again for availability at execution? | An owner decision, by the Vault's own account; the baseline is measured (L-3) |
| G2V2-U2 | How does a verifier of another key format, or one that answers its known answer and nothing else, behave on these paths? | Not measured |
| G2V2-U3 | Where is the least probe allowance under which a working verifier still answers, and is the probe funded at every gas limit above it? | Not measured |

R-40 and R-41 stay as they are: a later change to either closure makes this evidence describe something else.

## 12. Independent review and dispositions

One independent review by an AI reviewer (not an audit), before anything was sealed. It read the plan and its
generator, the runner and its rules, the second derivation, the controls, the table generator, a development run's
tables, drafts of this record and of the handoff, and the Vault sources; it ran nothing. The draft it read had
twelve vaults and 179 scripted calls. It traced every one of them against the two contracts and found each expected
outcome right, with every gas figure fitting; it confirmed the counts, the head
lengths, the calldata sizes, the order of checks of the second derivation line by line for all seven functions, and
that the texts carry no local path. It raised 28 findings, ten of the highest level. None was a wrong outcome: all
concern what the texts claimed of the outcomes, or calls that had not been made. All were accepted.

| # | Level | Finding | Disposition |
|---|---|---|---|
| 1 | HIGH | "Before any signature" was said of refusals decided after the known answer, itself a signature, had been hashed or verified | Applied: such refusals are derived, counted and labelled apart, "at the known answer"; the texts say "before any guardian signature" |
| 2 | HIGH | "Every call without an ML-DSA-65 signature was refused" was false: the classical cancellation needs none | Applied: four kinds of call named; the cancellation said to need none by design |
| 3 | HIGH | That eligible code must pass both known answers was listed as measured; only the first answer had ever decided | Applied: a vault whose birth names accept-everything code as eligible, refused as failing the known answers (by what that code is, the second of them) |
| 4 | HIGH | "The probe cannot be starved" was listed as measured on two gas limits that cannot test it | Applied in part: three limits above the allowance added; the band where the source's comparison decides is stated as not tried, and the statement as not shown |
| 5 | HIGH | One row of the trust table had its dependence backwards | Applied: the row restated; executions shown both ways |
| 6 | HIGH | Refusal of superseded authorization was claimed in both closures on steps that did not isolate it | Applied: a replacement and two guardians' approvals kept across the change and sent again; the steps that did not isolate it dropped from the row |
| 7 | HIGH | Code that reverts was said refused as ineligible in both closures; the recovery closure had no such step | Applied: step added |
| 8 | HIGH | The weak-fixture claims said more than was done | Applied: "an initiation, and separately an execution"; the known answer said to be the committed signature; one recovery carried through on ECDSA alone listed as not run |
| 9 | HIGH | L-1 is an ambiguity of one sentence, not a document at variance | Applied: restated as ambiguous; the whole line and the next row quoted; the control renamed |
| 10 | HIGH | A handoff note was wrong about what the README says of handles | Applied: rewritten on what was found, that no publication at the incoming verifier is needed |
| 11 | MEDIUM | L-2 is an incompleteness; its measured column carried derived universals; the committed answer was the contract's own damaged one | Applied: restated; both sentences quoted; the vault commits to a signature over another text |
| 12 | MEDIUM | "No" cells of the trust table asserted an independence that was not shown | Applied: "not shown" |
| 13 | MEDIUM | What a key handle's survival rests on was marked as measured | Applied: said to be the Vault's statement; a key published at a build over another helper; a further step cited |
| 14 | MEDIUM | No incorrect verifier in place had been put the availability probe | Applied: a vault born over accept-everything code |
| 15 | MEDIUM | "Two different seats" had no step | Applied: step added |
| 16 | MEDIUM | "Four verdicts" are three | Applied |
| 17 | MEDIUM | One link of the order of checks had no call behind it | Applied: two steps added |
| 18 | MEDIUM | The plan's note overstated which messages are rebuilt | Applied: the profiles' messages; the cancellation's message said not to be rebuilt |
| 19 | MEDIUM | The handoff said no contract change is proposed and described two | Applied: removed; no change to a contract is proposed |
| 20 | MEDIUM | Section 7 edged into the verifier's key handling | Applied: a pointer to the Vault's own document |
| 21 | MEDIUM | Trials of what an authorization binds were weakly isolated | Applied: two vaults born exactly as another; the continuity signature made for another deployment; approvals made for another vault |
| 22 | MEDIUM | Seven things in scope were not measured | Applied to five, and to half of a sixth: eligible code that does not answer true in the replacement closure; a replacement that stops answering before execution; the count spent when the verifier answers again; a verifier in place that answers false; the execution of the last request; and the credential's cancellation sent against a later request. A kept withdrawal by the guardians and a limit of zero are listed as not exercised |
| 23 | MEDIUM | Measured steps were not reported | Applied (sections 5.2, 5.3 and 6) |
| 24 | LOW | A sentence on continuity covered a vault with no spend on its main line | Applied: limited to the vault taken through two replacements |
| 25 | LOW | One control is stopped by the runner's model, not by the closure's message | Applied: said so (section 5.5) |
| 26 | LOW | No single-fault control of the probe's funding while the verifier does not answer | Applied: step added |
| 27 | LOW | Wording, ten places | Applied |
| 28 | LOW | A bound of the second derivation comes from measurement; a fixture's inner verifier was assumed | Applied: the bound is stated as the lab's (section 10); the derivation refuses a fixture over anything but a build |

The revision added eight vaults and 41 calls, and changed some existing ones (a trial of a nonce, the two trials
signed for another vault, the answer one vault commits to, and where a key is published a second time). A second pass by an AI reviewer,
again reading only, then read the revised plan, a development run's tables, the record and the handoff against the
first review's findings. It traced the added calls against the contracts and found every expected outcome right,
and found the record and the handoff free of local paths and of any discussion of the verifier's key data. It
confirmed 21 of the 28 dispositions as carried out, found seven carried out only in part (8, 10, 11, 13, 19, 21 and
27, since completed), and raised 19 findings of its own, two of the highest level, both on rows of the table of
section 6. All were accepted.

| # | Level | Finding of the second pass | Disposition |
|---|---|---|---|
| 1 | HIGH | The row on completing a replacing recovery stated a need that the recovery completed under the weak fixture contradicts | Applied: the row says what completed and what was refused |
| 2 | HIGH | The row on recording a replacing request was contradicted by the vault born with a small probe allowance | Applied: the row is narrowed to the execution of a recorded request |
| 3 | MEDIUM | "yes" was marked where nothing had been varied, and where no verifier that is not correct had been tried | Applied: "read" for what the sources state and nothing here varied; a superseded signature put to accept-everything code |
| 4 | MEDIUM | The vaults born as another differ from it in more than the vault named | Applied: address, code hash and asset; said in sections 4 and 10 |
| 5 | MEDIUM | Nothing kept had been shown acceptable before the change it was refused after | Applied for a spend, in three vaults; stated as derived for the rest (section 10) |
| 6 | MEDIUM | A handoff note attributed a sentence of the README to the wrong message | Applied |
| 7 | MEDIUM | A handoff row left out that the initiation carried the committed known answer; an execution carries none | Applied |
| 8 | MEDIUM | Four of the six kinds of hybrid call had been sent without their ML-DSA-65 signatures | Applied: the other two added |
| 9 | MEDIUM | L-3 was labelled as stated while one sentence it quotes did not hold with the count spent | Applied: L-3 and section 9 restated |
| 10 | MEDIUM | An open question still read as a proposed change to a contract | Applied: removed |
| 11 to 19 | LOW | Wording in nine places: a confirmation that said too much, one sentence quoted of two, sentences of the sources in cells of measurements, universals drawn from a few calls, two step descriptions, the steps a row cites, a total no table carried | Applied |

The seven calls the second pass asked for were added after it, and one change to the runner that lets it carry a
call sent again and accepted. They were not read again by a reviewer; they are held, like every call, to the plan,
the second derivation and the closure.

## 13. Evidence and reproduction

`evidence/gen2-verifier-conformance-02` (identity `1a77163165e87194f7addc856fc75194eac5b8f6e7368c3778c28d9ffe11615a129724260d3210a7ef6d71c0b8b80a9826e341d03be25c2c0bb4e2b6c07470d1`, produced from commit `ecfe8f12fed6bb1ff174f87593dec8d676b89a57`)
holds the plan, the pin lock, the three compiler records, the cited sources, the execution environment (with the
comparison of the three pull requests), the world record (every verifier, every vault, every scripted step and the
quotations looked for), the case index, each implementation's keys, signatures and opinions, the three records of
the measurement (every case at four deployments), the analysis with its three verdicts, the reproduction record
(two identical runs), the replay of the five earlier studies, the controls, the negative controls and the test
runs. Commands are in `docs/WORKFLOW.md` and `evm/README.md`.
