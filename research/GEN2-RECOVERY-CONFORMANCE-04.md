# Gen-2 recovery conformance 04 (R-49)

| | |
|---|---|
| Status | Research record, for independent review. It is not a production claim and it admits nothing: no selection, no deployment, no change to any admission state. |
| Question | Gen-2 documentation review 01 listed, as its findings N-1 to N-10, statements of the Vault's corrected documents that the lab had not measured. This study takes up N-2 and N-3 with four questions. What happens when the credential's cancellation allowance is zero? Do both published recovery closures do what their documents state? Once the verifier answers again, does a new request get the documented answer after a withdrawal, a cancellation and an expiry? Are deadlines and expiries the same everywhere? |
| Done | The Vault's main pinned by commit. Five vaults, two of the delayed recovery closure and three of the verifier-independent one, taken through 299 calls at set seconds on a local simulated EVM with synthetic keys. The answer expected of every call, what the documents say of it, 18 claims and 51 pairs of calls one second apart were committed before the first run. 19 controls. The scripts of the two latest sealed studies made again at this pin. The world record of each of the six sealed Gen-2 conformance studies made again, byte for byte, at its own pin. |
| Not done | No contract, document or setting of the Vault was changed and no change is proposed. No decision of the Vault's owner is taken or argued. The Vault's own suites were not run. |
| Evidence | `evidence/gen2-recovery-conformance-04`, identity `3b32099cff0b02f004bbc2f313830aed258db16754750cb3395666739d0ca37527d822811a1face4f96c13a34ba069e7d64d20d70b978efad4f5f5a2a92e14ed`, produced from commit `26ac53f1aa5c1bc141598db2b3bfe9ba3c88689b`. Tables: `research/gen2-recovery-conformance-04-results.md` (generated). For Vault engineering: `research/gen2-recovery-conformance-04-handoff.md`. |

Labels used throughout: **Measured** (observed on the harness in this study), **Read** (stated by a file pinned here),
**Derived** (inferred from measured or read facts, with its inputs), **Assumed** (taken as given; nothing here tests
it). Names such as `ve/e7-replacing-initiation` are a vault and a call of the sealed scripts.

"The credential's cancellation" is `cancelRecovery`: one ECDSA signature, no verifier. `challengeLimit` limits it, and
is the cancellation allowance the questions ask about; the count is how much of it an epoch has used. "The guardians'
withdrawal" is `cancelRecoveryByQuorum`: two seats of the roster, both signatures each, checked by the verifier in
place, not counted. A "replacing" request replaces the credential and the verifier; an "ordinary" one replaces the
credential only. A request is live from its initiation until it is executed, cancelled or withdrawn, or expires; its
maturity is the first second it can be executed. A verifier's known answer is a signature fixed at a vault's birth,
which the replacing path asks of it to learn whether it still answers.

## 1. Answers

| # | Question | Answer, on the calls made |
|---|---|---|
| 1 | An allowance of zero | **Measured.** In both closures the credential can cancel nothing: its cancellation, inside its deadline, is refused as `ChallengeExhausted` at every time tried while a request is live, from one second after the initiation in the delayed closure and two in the other, to the last live second. The guardians' withdrawal is accepted as at an allowance of two, while the verifier in place answers. A request nobody withdraws can be executed after its delay. In the verifier-independent closure, with the verifier in place dead as well, neither refusal is accepted. |
| 2 | Behaviour against documents | **Measured.** Every call for which the three documents settle an answer got that answer. For 86 of those they say only that the call is refused, and any refusal counts as agreement. For 27 of the 299 calls they settle none (section 7). No discrepancy with the documents was found. Three comments of one contract are contradicted by calls made here; the Vault already lists them. |
| 3 | A new request once the verifier answers again | **Measured**, in the verifier-independent closure, the one of the two that can replace a verifier. After a withdrawal, a cancellation and an expiry alike, a replacing request is refused as `VerifierAvailable` and an ordinary one is accepted. While the earlier request is live, both are refused as `RecoveryLive`. |
| 4 | Deadlines and expiries | **Measured.** Every deadline includes its own second and every expiry excludes it, in every state-changing function of both closures that has one. |

These are statements about 299 calls in the orders scripted. No finite script shows a statement about every call.

Rows 1 and 3 settle N-3 and N-2, and with them N-1: an ordinary request while a replacing one is live and the verifier
answers again. Each came out as documented. N-4 to N-10 stay open as documentation review 01 has them; N-10, and parts
of others, are about every case, which no script can close. The review is not edited: it says what was on record when it
was written.

## 2. What was pinned

- **The Vault** at `bd930014c24757731b08d77d62d16adc765432b6`, the head of its public main when read anonymously on
  2026-12-23, fetched by its hash. Every file the three plans read is pinned by SHA-512 in
  `evm/g2r04-delayed-vault.lock.json` and `evm/g2r04-verifier-vault.lock.json`, among them the two contracts, the
  switchable fixture, the verifier's vendored sources and the three documents quoted. The sealed scripts run again here
  (section 8) read 12 more files of the Vault, which are fixed by that commit alone: the locks those runs wrote are not
  in the package.
- **Why a new pin.** Both contracts are the same Git objects as at the pins of Gen-2 stateful conformance 03 and Gen-2
  verifier conformance 02. The documents are not: the Vault corrected them after those studies. A sealed study
  describes the revision it pinned (R-41), so this is a new study and none of the earlier ones is edited.
- **The harness** is that of the earlier studies, unchanged: the runner, its plan formats and the lab's earlier reading
  of both contracts. New here are three plans, the expectations, the comparison (`python/walletwall_quantum/g2r`), the
  controls and the tables.

| Vault | Closure | Allowance | What it is for |
|---|---|---|---|
| `dz` | delayed recovery | 0 | question 1 |
| `dc` | delayed recovery | 2 | the control: the calls of `dz`, then a count spent and given back |
| `vz` | verifier-independent recovery | 0 | question 1, with the verifier in place dead and then answering |
| `vc` | verifier-independent recovery | 2 | the control: the calls of `vz` |
| `ve` | verifier-independent recovery | 2 | question 3: five endings of a request |

Each vault has a delay of seven days (604,800 seconds) and a window of fourteen. The verifier that dies and answers
again is the Vault's own switchable fixture, a copy for each of the three verifier-independent vaults; `dz` and `dc` ask
the real verifier. The deployed sizes are those the Vault records, 16,146 and 17,249 bytes.

## 3. What was declared before the first run

The scripts, the answer expected of each call, the claims, the pairs, the controls and the pins were committed as
`f1febc8dc9ca0fba5d354d2ea1c6954834ccac6e` before anything was executed. The first run was made from that commit, and
its records are byte for byte the sealed ones. Before the run each call had the answer its plan expects and, where the
documents settle one, the answer they give. For 230 of the calls the lab's earlier reading of the contracts derives a
third from the plan alone: every call of the verifier-independent closure, and in the delayed one the refusals that come
before any party or signature is read. The answers are reported apart.

One change followed the first run, and the package was produced from it. The comparison with the sealed studies first
said only that quoted sentences differed between two pins; it now names them. That commit changes no plan, no
expectation, no control and no pin, and the package records which files it did change.

Nine claims are worded wider than the calls made for them, and stay as declared. **Z-1** says one second after the
initiation; in `vz` the first cancellation came two seconds after. **Z-8** was measured with the verifier in place
answering. **Z-9** rests on one request, in `vz`. **Z-11** tried an invalid cancellation of a spent count, and an
execution that gives it back, in `dc` only. **A-1** was not tried with an ordinary request under a dead verifier in the
last live second. **A-2** speaks of the verifier answering again before a withdrawal or after it; a withdrawal needs the
verifier, so only before was tried. **A-3** has its accepted twin for the five refusals in `ve`, not for those in `vz`
and `vc`. **A-5** has no spend beside three of its answers. **A-6** says "with no request before it, or after an
executed one"; both of its calls followed an executed one.

That the declaration came first rests on the date of the commit and on this lane's log. Nobody else attests it.

## 4. An allowance of zero (N-3)

**Measured.** Both constructors accept it, and both vaults report a bound of 0 seconds of classical cancellation where
the allowance of 2 reports 3,628,800. **Read**, in a comment of the delayed closure's contract: "zero is allowed: it
means no classical cancellation at all."

| What was tried at zero | Answer | The same at two |
|---|---|---|
| The credential's cancellation, correctly signed and inside its deadline, from the first second tried to the last live one (Z-1, Z-2) | `ChallengeExhausted`, 12 of 12 | accepted, 12 of 12 |
| The same under a wrong nonce, or signed by another party (Z-3, Z-4) | `ChallengeExhausted`: the allowance is read first | `BadNonce` or `BadSignature`, each for its own fault |
| A cancellation past its deadline, or with no live request (Z-5) | `Expired`, `NoRecovery`: both are read before the allowance | the same |
| The guardians' withdrawal, to the last live second, the verifier in place answering (Z-8) | accepted | the same |
| Execution, in the first second it can be and in the last (Z-6) | accepted | the same |
| A cancellation by the credential that a recovery installed (Z-7) | `ChallengeExhausted`: the recovery gives nothing back | accepted, also after a spent count (`dc/k7-cancellation-by-the-new-credential`) |
| A spend while a request is pending, the verifier in place answering (Z-10) | accepted | the same |

**Measured.** `dz` and `dc` were sent 57 calls alike; `vz` and `vc` 63, and one switch of the verifier. In each pair 11
were answered otherwise, all of them credential cancellations of a live request. Where the two answered alike, the
reports of `dz` and `dc` differ in the reported bound only. Those of `vz` and `vc` differ also in the addresses of their
copies of the verifier and in the times of their requests, because the two scripts start at different seconds. An
allowance of zero answers like a count that is spent (Z-11), with one difference: an executed recovery gives a spent
count back, measured in `dc` and, for the other closure, on record in verifier conformance 02.

**Measured (Z-9).** In `vz`, with the verifier in place dead, the credential's cancellation is refused for the
allowance and the guardians' withdrawal is refused as `GuardianPqRejected(0)`, early in the request and in its last
live second. The request is executed at its maturity on the incoming credential's proof. **Derived**, from that and
from the two refusals a request has: at an allowance of zero, nobody can refuse a replacing request for as long as the
verifier in place does not answer. It is executed, or it expires. **Read:** the trust-boundaries document says of a
spent count and of an allowance of zero alike that the guardians' withdrawal is the one refusal left, and of that
withdrawal that it works only while the verifier in place answers.

## 5. After a request has ended (N-2), and while it is live (N-1)

In `ve` four replacing requests were recorded while the verifier in place did not answer, and each was ended. The last
two rows are one request, seen at its expiry and about 100 seconds later.

| Ended by | The verifier answers again | Replacing request | Ordinary request | The same replacing bytes, verifier dead |
|---|---|---|---|---|
| the guardians' withdrawal | before the end | `VerifierAvailable` | accepted | accepted |
| the credential's cancellation | before the end | `VerifierAvailable` | accepted | accepted |
| the credential's cancellation | after the end | `VerifierAvailable` | accepted | accepted |
| the expiry | before the end | `VerifierAvailable` | accepted | accepted |
| the expiry | after the end | `VerifierAvailable` | accepted | accepted |

**Measured.** A withdrawal has one row because it needs the verifier in place. The last column is the control: the
refused bytes are accepted when only the verifier's answer differs, so nothing else about the call refuses it. Beside
each of these five refusals a spend shows the verifier answering; beside `ve/e10-replacing-initiation`, the control of
the third row, no spend was made, and the switch and the record show the verifier dead. The last two rows share one
control, `ve/e15-the-same-initiation-at-the-expiry`, made in the second of the expiry and so 102 seconds before the
refusal of the last row. In `vz` and `vc` a replacing request was refused in the same way at an expiry, without a spend
or an accepted twin beside it.

**Measured.** While a replacing request is live, a second request of either kind is refused as `RecoveryLive`, with
the verifier dead and with it answering: 17 calls in three vaults. The case N-1 named is among them, an ordinary
request while the verifier answers again (`vz/p2-second-ordinary-initiation`, `ve/e2-ordinary-initiation`). In the last
live second three of the four combinations were tried, and not an ordinary request under a dead verifier.

**Measured (A-7).** A replacing request recorded while the verifier was dead was executed after the verifier answered
again, and replaced it, at both allowances. The documents say so and list it as an open decision of the owner.

## 6. The boundaries

Each cell is the answer in the last second and one second later.

| Function | Its deadline | The request's expiry |
|---|---|---|
| `spend` | accepted, `Expired` | - |
| `initiateRecovery` | accepted, `Expired` | `RecoveryLive`, accepted |
| `initiateVerifierRecovery` | accepted, `Expired` | `RecoveryLive`, `VerifierAvailable`; accepted instead if the verifier is dead |
| `cancelRecovery`, allowance of two | accepted, `Expired` | accepted, `NoRecovery` |
| `cancelRecovery`, allowance of zero | `ChallengeExhausted`, `Expired` | `ChallengeExhausted`, `NoRecovery` |
| `cancelRecoveryByQuorum` | accepted, `Expired` | accepted, `NoRecovery` |
| `rotateGuardians` (delayed closure only) | accepted, `Expired` | `PrincipalReused`, accepted: a roster that seats the incoming credential |
| `executeRecovery` | takes none (**Read**) | accepted, `RecoveryExpired` |

**Measured**, in 51 pairs, six of them at maturity: execution is refused as `TooEarly` one second before it and accepted
in that second. Where both closures have a function, the second at which its answer changes is the same in both. The
view `recoveryIsLive()`, which changes at the expiry, was read and not called.

## 7. The documents, sentence by sentence (question 2)

80 sentences of the three documents and 7 comments of the two contracts were looked for in the pinned files, and all are
there. The sentences were chosen by hand before the run: those on initiating, cancelling, withdrawing, executing and
expiring a request, on the count and the deadlines, and on who holds authority. Other rows on the same acts were not
chosen, among them those section 9 names.

72 of the 87 are covered by calls of this study: 39 settle at least one call, a claim names the calls for 16 more, the
declaration names the calls for 10, and 7 are checked on the states the vaults reported, such as the count, the seconds
accounted and the bound. Of the other 15, five are on record in an earlier sealed study, three were only read, two are
assumptions, two are not measured (section 9), and three, the contract comments below, are contradicted by calls made
here. Five of these 15 settle calls here as well. Some of the 72 are covered only in part. Among them are a superseded
roster, which is on record in stateful conformance 03; "refused whatever is signed", tried with valid signatures only;
an early execution, tried one second before the maturity only; and a superseded credential's "pre-signed" spends, of
which none was sent. The entry for "Holds no authority" names the calls that appoint a superseded credential again;
those that refuse its spends and cancellations are credited to another sentence.

The tables give, for each sentence, how many calls are credited to it and the claims that name it. A call is credited by
the act a sentence is about, not by the state it describes, so the count is an upper bound: the row that an expired
request needs no sweeper is credited with 16 calls, 4 of them over an expired request.

- **Where the documents settle no answer: 27 calls.** 24 were made with no request recorded and answered `NoRecovery`;
  three cancellations under a wrong nonce were answered `BadNonce`. Where both closures were tried, they answer alike.
  The contracts say this and the documents, by the reading declared before the run, do not; claim Z-11 nevertheless
  counts one of the three (`dc/k7-cancellation-with-nonce-zero`) with a sentence on the nonce. The rules that decide
  what a sentence settles are uneven at the edges: that an executed request is deleted, for one, was taken to settle a
  second execution and not a cancellation after it. The answers are the same either way.
- **Where the documents say "refused" without a name: 86 calls.** Any refusal was counted as agreement. They were
  answered `Expired` (34), `NoRecovery` (11), `BadSignature` (9), `PqRejected` (8), `ChallengeExhausted` (7),
  `GuardianPqRejected(0)` (6), `RecoveryExpired` (5), `TooEarly` (4) and `PrincipalReused` (2). `Expired`,
  `BadSignature`, `PqRejected` and `PrincipalReused` are printed in none of the three documents, and `NoRecovery`,
  `TooEarly` and `RecoveryExpired` for the delayed closure only, though the other gives them too. The seven
  `ChallengeExhausted` are cancellations with a second fault at an allowance of zero, where no document says which fault
  is read first.
- **An allowance of zero together with a dead verifier.** The verifier-independent closure's README, in its row on a
  dead verifier, says that the credential's cancellation "still works, while its count for the epoch is not spent" and
  leaves an allowance of zero unsaid there. Its rows on a cancelled or expired recovery and on a spent count state it,
  and so does the trust-boundaries row "A recovery is cancelled". Read together they give the measured answer (Z-9), so
  this is not a discrepancy.
- **Three comments of the verifier-independent closure's contract are contradicted by calls made here.** A working
  verifier "cannot be replaced by this path": in `vz/p3` and `vc/p3` one that answered again was replaced. The
  cancellation "works when the verifier is dead": at an allowance of zero it does not
  (`vz/p1-cancellation-with-the-verifier-dead`). With a dead verifier "the request expires": in
  `vz/p1-execution-with-the-verifier-dead` it was executed. The Vault lists all three as overstated in
  `generation-2-pq-coverage/QUANTUM_LAB_VERIFIER_02_STATEFUL_03_DISPOSITION.md`. It leaves them because a comment
  changes the code hash, and their correction is decision 5 there, its owner's.

## 8. Controls and regressions

- **19 controls, 23 runs, each as declared.** Five expect a wrong answer, and the runner stops at that call. Twelve
  alter one fragment of a closure, and this study's script stops where it is meant to. Four of those twelve are
  defects at an allowance of zero, after a cancellation or at an expiry, and the earlier sealed script runs past each
  of them to its end: those studies could not have seen them. Two make the sealed scripts again.
- **The sealed scripts at this pin.** The 199 calls of stateful conformance 03, and the 218 calls and nine switches of
  the verifier of verifier conformance 02, give the same answers and states. Only the quotations differ: the seven that
  documentation review 01 read.
- **The sealed studies at their own pins.** The world record of each of the six was made again byte for byte. Their
  cases, verdicts and analyses were not made again here. No sealed package, plan, lock, record or handoff was changed.
- **This study twice.** Two runs and two analyses gave the same bytes. 77 of 77 single changes to its analysis,
  controls and tables were caught by the test written for each.

## 9. Measured, and assumed

| **Measured** here | **Assumed**, and not tested here |
|---|---|
| What the two contracts answered to 299 calls, and the state each reported afterwards | That a call nobody made is answered alike |
| Answers under a verifier that passes every question on to the real one, and under one that answers nothing | That a verifier passing its known answer works. The documents name one that passes it and refuses the rest; none was put in place |
| Answers at each second, on a simulated chain whose clock the runner sets | That a real chain's clock is honest enough, which the documents also assume |
| That the refusals exist and when they are accepted | That the credential or the guardians would use them. The documents say nothing makes them |
| That these scripts answer as documented | That the allowance, delay and window tried are suitable. None is proposed by the Vault or here |

The verifier itself was not measured again. Its deployed code is that of the two latest sealed studies.

**Not covered:** an allowance of five, a cancellation in the second of its own initiation and a cancellation signed by
an outsider, all stated by the documents; a call that leaves a signature out, a guardian approval already used sent
again after a cancellation or an expiry, and a proof made for one request tried on the next, stated by the
verifier-independent closure's README in its rows "Classical-only fails", "Stale approvals" and "A proof names one
request"; a new roster withdrawing a request the old one approved, a spend by a guardian or by the incoming credential,
and a vault with no eligible replacement, also stated by the documents; an execution earlier than one second before its
maturity; a dead verifier under the delayed closure; the view `recoveryIsLive()`, which was read and not called; an
initiation refused for a wrong seat or for a used credential or verifier, and an incoming proof that fails; other orders
of the same acts; the Vault's own suites; any public network.

## 10. Evidence and reproduction

The package holds the plans, expectations, controls and pins; the three world records and the analysis; and the
records of the two runs, the declaration, the six replays, the controls, the single changes and the test runs. The
commands are in `evm/README.md` and `docs/WORKFLOW.md`. The tables and the analysis are checked against the package
without an EVM, by `tools/g2r_report.py --check` and `python/tests/test_g2r04_sealed.py`.

This evidence describes the revision named in section 2. If a later one changes either contract, a document quoted
here or the verifier's sources, it should be run again (R-41).

## 11. Independent review

One AI reviewer that had taken no part in the work read this record, the handoff, the generated tables and the edits to
the project's index files, and then the corrected text once more. It is not an audit. It found no observed answer wrong
and all four questions answered. The first read named nineteen points and the second, of the corrected text, twenty-six
more; in each, seven were sentences false as written. Each point was checked against the sealed records, the pinned
files or the code before the text was changed, and the changes are in this text, the handoff, the index files and the
sealed-package tests. The corrections of the second read were not read again.

It recomputed the figures of sections 4 to 6 and the counts of section 7 from the sealed package, checked the tables
with `tools/g2r_report.py --check`, and read the results of the controls, the single changes, the test runs and the
replays without running them. Of the 27 files the two locks pin, it checked the 12 it had, and not the 15 others. It
checked nothing read from the network and ran no EVM.
