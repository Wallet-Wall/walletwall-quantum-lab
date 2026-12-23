# Gen-2 recovery conformance 04: handoff to Vault engineering

| | |
|---|---|
| From | WalletWall Quantum Lab (research). The lab owns these findings and nothing in the Vault. |
| To | The Vault engineering work on the two experimental Generation-2 recovery closures. |
| Status | Information only. It is not a production claim and it admits nothing. Nothing here decides, selects or requires anything. No contract was changed, nothing was deployed, and no change is proposed. |
| Evidence | `evidence/gen2-recovery-conformance-04`; record `research/GEN2-RECOVERY-CONFORMANCE-04.md`; tables `research/gen2-recovery-conformance-04-results.md`. Every figure below is in those tables or in the record. |
| Vault revision read | `bd930014c24757731b08d77d62d16adc765432b6`, fetched by hash from the public repository; every file the three plans read is pinned by SHA-512. |
| Supersedes | Nothing. The handoffs of Gen-2 stateful conformance 03 and Gen-2 verifier conformance 02 stand for the revisions they pinned. |

## What was tested, in one paragraph

After your pull request that answered the two studies above, the lab read your corrected documents and listed what
they say that it had not measured. This study measures two items of that list, and one more its script passes through:
an allowance of zero for the credential's cancellation, and what a new request is answered once an earlier one has
ended and the verifier answers again. Five vaults of your two recovery closures were taken through 299 scripted calls
at set seconds in an isolated local EVM. The answers expected, and what your documents say of each call, were
committed before the first run.

**No discrepancy with your three documents was found.** Calls made here contradict three comments of the
verifier-recovery contract, which you already list as overstated (W-N5). Nothing is asked of you.

## Results

| Id | Your documents say | Measured | Where |
|---|---|---|---|
| W-1 | With a limit of zero the credential's cancellation is refused as `ChallengeExhausted` (both closures), and the request can be executed after its delay (your verifier-recovery README; for the delayed closure this follows from its row on the delay and the window) | As stated, in both. Inside its deadline it was refused at every time tried, from one second after the initiation in the delayed closure and two in the other to the last live second, and also under a wrong nonce or another party's signature. The guardians' withdrawal stays accepted while the verifier in place answers. Vaults with a limit of 2 accept the same valid cancellations | Z-1 to Z-8 |
| W-2 | Once a request has been withdrawn or cancelled, or has expired, a replacing initiation is refused as `VerifierAvailable` while the verifier in place passes its known answer | As stated, after each of the three. After a cancellation and after an expiry the verifier was tried answering again both before the end and after it; a withdrawal needs the verifier, so only before was tried. An ordinary initiation is accepted in the same states. The same replacing bytes are accepted when the verifier is dead | A-2 to A-5 |
| W-3 | While a request is live, a second initiation of either kind is refused as `RecoveryLive`, whether the verifier answers or not | As stated, in all four combinations. In the last live second three of them were tried, and not an ordinary initiation under a dead verifier | A-1 |
| W-4 | Deadlines are inclusive and expiries exclusive | As stated, to the second, in every state-changing function of both closures that has one: 51 pairs of calls one second apart, six of them at the maturity | record 6 |
| W-5 | Your correction changed documents and tests, and no contract | The scripts of the two sealed studies give the same answers and states at this revision, 199 calls and 218 with nine switches of the verifier, and the deployed sizes are those you record, 16,146 and 17,249 bytes | record 2 and 8 |

## Notes

Neither defects nor requests.

| Id | Note |
|---|---|
| W-N1 | In the verifier-recovery closure, at a limit of zero and under a dead verifier, neither refusal is accepted, and the request is executed at its maturity (Z-9, one request). The verifier-recovery README, in its row on a dead verifier, says the credential's cancellation "still works, while its count for the epoch is not spent" and leaves a limit of zero unsaid there. Its rows on a cancelled or expired recovery and on a spent count state it, and so does the trust-boundaries row "A recovery is cancelled". Read together they give the measured answer. |
| W-N2 | Five refusals met here have names that the two READMEs and the trust-boundaries document do not print: `Expired`, `BadSignature`, `PqRejected`, `BadNonce`, `PrincipalReused`. Three more, `NoRecovery`, `TooEarly` and `RecoveryExpired`, are in the delayed-recovery README only; the other closure answers with the same names. |
| W-N3 | By the reading declared before the run, the documents do not settle what a cancellation or a withdrawal is answered when no request is recorded, because none ever was or because one was withdrawn, cancelled or executed; nor an execution when none ever was; nor, in the verifier-recovery closure, a second execution. Each such call sent here, 24 of them, was answered `NoRecovery`: with none ever recorded, all three in both closures; after an execution, a cancellation in both, and a second execution in the verifier-recovery closure (sent in the delayed one too, where your README settles it); after a withdrawal and after a cancellation, a cancellation and a withdrawal in the delayed closure. A withdrawal after an execution was sent in neither. By the same reading they do not settle a cancellation under a wrong nonce while the count allows one; the three sent were answered `BadNonce`. **Read:** each function checks for a request before anything but its own deadline. |
| W-N4 | The verifier-recovery README's list of what your suite shows names a withdrawal and an expiry before a refused replacing initiation. Its "Recovery availability" section also names a cancellation. The lab did not run your suite; the cancellation is on record here (`ve/e7-replacing-initiation`, `ve/e11-the-same-initiation-sent-again`). |
| W-N5 | The three contract comments you list as overstated are each contradicted by calls made here (record 7); the one on the cancellation now also at a limit of zero, where it does not work under a dead verifier because there is no count to use. Whether to correct them stays decision 5 of your `QUANTUM_LAB_VERIFIER_02_STATEFUL_03_DISPOSITION.md`, your owner's. |
| W-N6 | Your open decisions on re-testing availability at execution, and on a withdrawal under a dead verifier, are not touched. This study only shows the baseline again, at limits of zero and 2: a request recorded during an outage was executed under a verifier that answered again (A-7). |

## What must not be said on the strength of this

- Not that either closure is correct, safe or audited, or that any Generation-2 requirement is met. This is behaviour
  observed on scripted calls.
- Not that a limit of zero, or any other parameter tried, is suitable or unsuitable.
- Not that the documents are complete or true of every case. Each sentence was set beside the calls that bear on it.
- Not that the verifier was tested again. It is the same deployed code as in the sealed studies.

## What was not covered

A limit of five; a cancellation in the same block as its initiation, or signed by an outsider; a call that leaves a
signature out, a guardian approval already used sent again after a cancellation or an expiry, and a proof made for one
request tried on the next, which your verifier-recovery README states in its rows "Classical-only fails", "Stale
approvals" and "A proof names one request"; a new roster withdrawing a request the old one approved; a spend by a
guardian or by the incoming credential; a vault with no eligible replacement; an execution earlier than one second
before its maturity; a dead verifier under the delayed-recovery closure; `recoveryIsLive()`, which was read and not
called; a verifier that passes its known answer and refuses the rest; other orders of the same acts; your own suites;
anything on a public network.

## Reproducing

Commands are in `evm/README.md`. If a later revision changes either contract, a document quoted here or the verifier's
sources, this evidence no longer describes it and the study should be run again (R-41).
