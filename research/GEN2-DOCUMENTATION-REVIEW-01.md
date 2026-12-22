# Gen-2 documentation review 01 (R-48)

| | |
|---|---|
| Status | Research note. A reading of documents: no study was run, and nothing of the Vault was compiled or executed. Nothing here is a production security claim, a selection or an admission. |
| Question | Gen-2 evidence continuity 01 found that, at the Vault's main after its pull request 268, every source the two latest Gen-2 studies pinned is unchanged, five documents they pinned are changed, one document was added beside them and seven of their quotations are no longer as recorded. It named the sentences and did not read them. Read against the two studies' sealed records: for every row the studies handed to Vault engineering, and for each of the seven quotations, does the corrected document now say what the study measured? |
| Done | The five changed documents and the added one compared, sentence by sentence, between the commit each study pinned and that main, from a full local copy of the public Vault history, read as Git objects. Every row of the two handoffs (22 and 25), the open questions of the two records and the seven quotations given one of four statuses and one of five kinds. Every sentence quoted here, every statement of the two sealed plans, every lab step and every identity named here checked by script against the object, the sealed table or the package it is cited from. One independent review by an AI reviewer (not an audit) before publication, and its check of the corrections (section 14). |
| Not done | No study was run again; the Vault's own suites were not run. No contract is judged. No change to the Vault, and none to any sealed evidence package, plan, pin lock, record or handoff of the lab. No change to the continuity checker or to what it reports. |
| Evidence | None sealed: this note adds no evidence package. It rests on three sealed packages and on public Git objects, each named by its identity or commit in section 2. Section 13 says how to repeat the reading. |

Labels used throughout: **Measured** means recorded as measured in a sealed package of the lab; nothing was measured
for this note. **Read** means stated by a Vault document at the commit named. **Derived** means inferred here from
measured or read facts, with its inputs.

## 1. What this is, and what it is not

Gen-2 stateful conformance 03 (lab pull request 28) and Gen-2 verifier conformance 02 (lab pull request 29) each
handed Vault engineering a list: results, classes, sentences to look at, notes. Vault engineering answered in its
pull request 268, which changes documents, tests, one descriptive sentence of a derivation script and the version
line of the package files and, by its own account and by the lab's checker, no contract, fixture, configuration,
measurement record or vendored source that either study pinned.

By the lab's rule (R-41) a study describes the revision it pinned. The two sealed handoffs therefore still say what
was true at their pins, and are not edited. This note records the later state beside them: what the corrected
documents say, set against what the two studies measured.

It is a reading. It can show that a sentence now says what a sealed record holds, or that it does not. It cannot
show that a sentence is true of anything the lab did not measure, and section 9 lists where the corrected documents
now say more than the lab's records cover.

## 2. The exact revisions, and what was read

**Of the Vault.** Six documents under `prototype/vnext-kernel/`, at three commits of the public repository:

| Commit | What it is |
|---|---|
| `0d4f53364e200eafa970dacf07418bf1f9ab1d23` | the pin of Gen-2 stateful conformance 03 |
| `24ec370dcb5476d4b91914c40389cc17166a779a` | the pin of Gen-2 verifier conformance 02 |
| `abe413870b9d1dc3df5f42ef4332b0188a222a3a` | main, the merge of pull request 268; called "main" below |

| Document | Pinned by, of the two studies | Lines added, removed | SHA-512 at the pin, first 16 | At main, first 16 |
|---|---|---|---|---|
| `generation-2-pq-guardian-closure/README.md` | 28 | 2, 1 | `398fdc205330d89e` | `64645856c8f53922` |
| `generation-2-pq-recovery-closure/README.md` | 28 | 3, 2 | `c4ce5733e5819a2e` | `fb89a5718b96e9f0` |
| `generation-2-pq-verifier-recovery-closure/README.md` | 29 | 39, 20 | `edafface4889aa9a` | `3558d6c92e6041ea` |
| `generation-2-pq-coverage/VERIFIER_TRUST_BOUNDARIES.md` | 28 and 29 | 21, 8 | `0cb0ff7cafea222f` | `d7fe04d1a4bc6beb` |
| `generation-2-pq-coverage/QUANTUM_LAB_STATEFUL_02_DISPOSITION.md` | 28 | 1, 1 | `4cfabae4c8fe11c7` | `9a644166caac5a27` |
| `generation-2-pq-coverage/QUANTUM_LAB_VERIFIER_02_STATEFUL_03_DISPOSITION.md` | neither: added | 110, 0 | not there | `f2672ab890c34fc9` |

The digests of the five changed documents are those of the continuity report, computed again here; that of the
added document, which the report names by path and Git object id without a SHA-512, was computed here. Each of the
five changed documents has the same bytes at the two pins (Derived: the same SHA-512 at both), so one comparison
serves both studies. One file of source was also read, for its comments only: the contract of the verifier-recovery
closure, which is the same Git object at the pin and at main (section 8).

**Of the lab.** Three sealed packages, by the manifest identity each records and its published record states, and
the files read from them:

| Package | Manifest identity | Read from it |
|---|---|---|
| `evidence/gen2-stateful-conformance-03` | `96208bf2f8599ec2f091ba6a11c032c30f2b460ce169c1505adaa3794f232c99775da5031e6b35d6b7f7cc288b1a864c8f5a73c165d786df663b0ea539e44e8f` | the 22 quotations of `inputs/plan.json` |
| `evidence/gen2-verifier-conformance-02` | `1a77163165e87194f7addc856fc75194eac5b8f6e7368c3778c28d9ffe11615a129724260d3210a7ef6d71c0b8b80a9826e341d03be25c2c0bb4e2b6c07470d1` | the 30 quotations of `inputs/plan.json` |
| `evidence/gen2-evidence-continuity-01` | `fff9d45a9e1385a1f40b2c6be7f1a44e3556dfaec9c6dbf636fd128789bfabf1795530525d615774cc44973158f23d4109f45c709402ca146987c4bda3441d8d` | `records/reports/main.json`, whose SHA-512 is `e84242a569e1f7e04b073dcaf290c1117d6f308ecbdc78624f4dc5da57f08ed0cee4c56c31843e5dd6e735f65be5421336a9ccda35853c66b0b2c9d7cc7e8bc5`: the paths, the digests and the ids of the quotations |

And, beside the packages: the records `research/GEN2-STATEFUL-CONFORMANCE-03.md` and
`research/GEN2-VERIFIER-CONFORMANCE-02.md`, their handoffs, and their generated tables, which the hosted
verification holds to the packages.

What the changes are (Read):

| Document | What changed |
|---|---|
| Guardian closure README | The count of the suite's tests, and one row added on error arguments in the account of what the suite shows |
| Delayed recovery closure README | A row "Error arguments" added to its table of conventions; the count of tests; the suite's row on conventions extended by the error arguments |
| Verifier-recovery closure README | The second narrowing and the paragraph on what is left, reworded; a paragraph added on a known answer that is not a valid signature; two rows of what the closure cannot do, reworded; the count of tests and the fixtures; one row of what the suite shows reworded and four added; two rows on recovery availability reworded; one differing convention added; the list of unresolved assumptions extended; one sentence on where the coverage entry is |
| Trust-boundaries document | A note at its head; in section 1 the row of the known answer rewritten; in section 5 two rows reworded and one added, assumptions 3 and 6 reworded and an assumption 8 added; in section 6 the baseline of decision 1 extended |
| Earlier disposition | The row of T-A5 gained a correction |
| Added disposition | The Vault's answer to the two studies: four findings answered (V-A1, V-A2, V-C13, T-A5), twelve adjacent statements corrected, seven things read and left as they are, five decisions left to the owner, and a section on what the change means for the lab's evidence |

## 3. Method

Each row of a handoff, each open question and each quotation is asked two things: what the correction did to it,
and what kind of matter it is.

**One status per row: what the correction did.**

| Status | Meaning |
|---|---|
| **Says** | A changed sentence now says what the study measured |
| **Differs** | A sentence still differs from what was measured |
| **Cannot be told** | No changed sentence says what was measured of the row, and one now says something of its subject that the lab's records do not cover: whether it holds cannot be told from documents alone |
| **Not addressed** | The correction does not address it: no changed sentence answers the row or changes what the row records. A changed sentence may still name the row |

**One kind per row: what it is, and what would settle it.**

| Kind | Meaning | What would settle it |
|---|---|---|
| **Corrected** | Corrected documentation: a sentence was changed, and it now says what was measured | The wording is settled by the correction |
| **Unchanged** | An unchanged statement that required no correction: a measurement on which nothing was owed, a note that asked for nothing, or a sentence still as recorded that sits with what was measured | Nothing to settle |
| **Unmeasured** | An unmeasured claim: something a Vault document says of what a closure does that the lab's sealed records do not cover | A measurement of the case, on a new pin |
| **Decision** | An outstanding decision, which the Vault's own documents leave to the Vault's owner | The Vault's owner |
| **Outside** | A matter outside documentary verification: one that no reading settles and no finite script either, or on which no document says what to expect. A statement about every input; a limit of the lab's own scripts where no outcome is claimed | Not by reading |

The statuses are taken in that order. A row whose changed sentence says what was measured is "Says" even where the
sentence also says more; the excess is then an unmeasured claim of section 9. "Not addressed" is not a complaint:
most rows of a handoff are measurements on which nothing was owed, and their kind is "Unchanged". A row has one
kind, by what the row chiefly is. Where a row also carries an unmeasured claim or
a decision, sections 9 and 10 list that part on its own and name the rows that carry it. A sentence that still
differs from a measurement is none of the five kinds: section 8 holds those.

**What counts as measured.** Only what the sealed tables of the two studies hold. Steps are named by their labels,
as in those tables.

**Quotations.** At most the changed sentence is quoted, with its file and commit. A quotation is the words of one
line of the file as Git holds it; where it is marked "wrapped", it is the words of consecutive lines with the line
breaks folded to spaces. Markup is kept as in the file, so a quotation may carry the file's own bold type, code
type or quotation marks inside the marks set around it here.

**Checks.** A short script, which is not part of this repository, read the objects with `git cat-file` and
compared strings:

- all 52 statements of the two sealed plans, at their own pins (52 as recorded) and at main (not as recorded: 1 of
  22, and 6 of 30, the same seven ids as the continuity report; of the six, five are gone and one is found once
  line breaks are folded);
- every sentence and phrase quoted in this note from the Vault, at the commit it is quoted from (39, each also
  compared with the text of this note);
- every lab step named in this note, in the generated tables of the two studies (36 rows, each with the outcome
  stated here);
- the two lab commits the added document names;
- the three manifest identities of section 2, against the identity each package records and the one its published
  record states, and the digest of the report, against the file. The repository's own verification recomputes each
  identity from its package: `python -m walletwall_quantum.gec integrity` for the two studies, and the sealed test
  of the continuity package for the third.

## 4. Summary

By status:

| | Rows | Says | Differs | Not addressed | Cannot be told |
|---|---|---|---|---|---|
| Handoff of Gen-2 stateful conformance 03 | 22 | 2 | 0 | 19 | 1 |
| Handoff of Gen-2 verifier conformance 02 | 25 | 7 | 0 | 17 | 1 |
| Open questions of the two records not already a row of a handoff | 4 | 0 | 0 | 3 | 1 |
| The seven quotations | 7 | 6 | 0 | 1 | 0 |

By kind:

| Kind | Stateful 03 | Verifier 02 | Open questions | Quotations |
|---|---|---|---|---|
| **Corrected** documentation | U-D5, U-N6 | V-A1, V-A2, V-C6, V-C9, V-C13, V-C15, and V-N3 in part | none | `S-A5-recovery`, `R-4`, `R-5`, `T-2`, `T-6`, `T-8` |
| **Unchanged**, no correction required | U-R1 to U-R6, U-D1 to U-D4, U-D6 to U-D9, U-N1, U-N7 | V-C1 to V-C5, V-C7, V-C8, V-C10 to V-C12, V-N1, V-N2, V-N5, V-N8 | none | `R-10` |
| **Unmeasured** claims | U-N3, U-N4 | V-N7 | G2S3-U4, G2V2-U2, G2V2-U3 | none |
| Outstanding **decisions** | U-N5 | V-C14 | G2V2-U1 | none |
| **Outside** documentary verification | U-N2 | V-N4, V-N6 | none | none |

- Both sentences handed over to look at (V-A1, V-A2) and the sentence that held only with a condition (V-C13) are
  corrected, and each now says what was measured. So is the part of T-A5 the lab had recorded as unresolved.
- Among the changed lines of the five documents and the sentences the two handoffs point at, none still differs
  from a measurement, the reworded baseline of `T-6` being read with the question of its own row (section 5).
- Two of three comment sentences in a pinned contract do differ (section 8). The Vault left them on purpose, says
  why, and lists the matter as an owner decision.
- At least ten statements the corrected documents now make go beyond what the lab measured (section 9). They are
  unmeasured claims, carried mostly by rows whose own kind is "Corrected".
- No new architectural decision is raised here. The outstanding decisions are the Vault's own (section 10).

## 5. The seven quotations

"Recorded" is the quotation of the sealed plan, found on one line of the file at the study's pin. "At main" is the
file at `abe413870b9d1dc3df5f42ef4332b0188a222a3a`.

| Id | Study and file | Recorded at the pin | At main | Status | Kind | Answers |
|---|---|---|---|---|---|---|
| `S-A5-recovery` | Stateful 03; delayed recovery closure README | Recorded as absent: the text `BadIncomingSignature` was on no line of the file | A row "Error arguments" was added to the table of conventions. Its second sentence: "`BadIncomingSignature` and `IncomingPqRejected` carry the incoming seat in a roster replacement, and a constant 0 for the incoming credential at execution, which has no seat." | **Says.** Measured in that closure: `r16-roster-incoming-seat-proved-by-another` and `r16-roster-incoming-seat-pq-by-another` named incoming seat 1; `r6-execution-ecdsa-by-another` and `r1-other-possession` carried 0. The row's third sentence says more: N-9 | Corrected | U-N6; the unresolved part of T-A5 |
| `R-4` | Verifier 02; verifier-recovery closure README | "The credential spends again; the guardians can withdraw the request, which they could not while it was dead; a second replacing initiation is refused as `VerifierAvailable`." | The last clause became two sentences: "For as long as the request is live, a second initiation of either kind is refused as `RecoveryLive`, whether the verifier answers or not: an initiation checks its own deadline first and a live request second. Once the request has been withdrawn or cancelled, or has expired, an otherwise valid replacing initiation is refused as `VerifierAvailable` while the verifier in place passes its known answer." | **Says.** Measured: `RecoveryLive` while the request was live (`b3-second-replacing-initiation` and `b3-ordinary-initiation` with the verifier not answering, `b4-second-replacing-initiation` with it answering again); `VerifierAvailable` after the guardians' withdrawal (`b5-replacing-initiation-after-the-withdrawal`). The two sentences say more in two places: N-1, N-2 | Corrected | V-A1 (L-1) |
| `R-5` | Verifier 02; the same row of the same file | "**If nobody cancels, the request still executes after its delay and replaces a verifier that is answering.**" | "**Unless the guardians withdraw it, or the credential cancels it with a cancellation it still has, the request can be executed after its delay, on the incoming credential's proof, and that replaces a verifier that is answering.**" | **Says.** Measured: nobody having cancelled, the request executed and replaced a verifier that was answering (`b4-execution-with-the-verifier-answering`); with the count spent the cancellation was refused (`b11a-classical-cancellation-with-the-count-spent`), the withdrawal accepted (`b11a-quorum-withdrawal`) and, nobody having withdrawn, the request executed (`b11a-execution-with-the-count-spent`) | Corrected | V-C13 (L-3) |
| `T-2` | Verifier 02; trust-boundaries document, section 1 | "If it is not a valid signature, the verifier in place always "fails" it and the replacing path is open from birth. If the key's blobs were malformed, no verifier passes and the path never opens" | Rewritten as eight sentences. The one that answers the finding: "But the incoming verifier is put the same answer and must accept it, so one that verifies correctly is refused as `VerifierFailsKnownAnswers`, and a valid signature offered instead is refused as `BadKnownAnswer`, because it is not the one committed." | **Says.** Measured in the one vault born committing to a signature that is not valid: `k0-spend` accepted, `k0-replacing-initiation-with-the-committed-answer` refused as `VerifierFailsKnownAnswers`, `k0-replacing-initiation-with-the-valid-signature` refused as `BadKnownAnswer`. The rewritten text also speaks of every verifier and of further cases: N-4, N-5, N-10 | Corrected | V-A2 (L-2) |
| `T-6` | Verifier 02; trust-boundaries document, section 6 | The row of decision 1, whose baseline was the four words "Tested at initiation only" | The question is unchanged. The baseline now reads: "Tested at initiation only. After that a request can be refused by the guardians' withdrawal, or by the credential's cancellation while its count is not spent" | **Says**, read with the question of its row, the verifier answering again: the withdrawal accepted and the cancellation refused once the count was spent (the three `b11a` steps above), the cancellation accepted while the count allowed (`b4-classical-cancellation`). Read apart from that question the added sentence would not hold: while the verifier in place did not answer, the withdrawal was refused (`b3-quorum-withdrawal-while-unavailable`). The cell does not repeat that condition; the same document states it in assumption 6 and in decision 4 of the same table | Corrected, in the wording of the baseline. The decision the row records is outstanding and stays the owner's | G2V2-U1; V-C13 (L-3) |
| `T-8` | Verifier 02; trust-boundaries document, section 5, assumption 3 | "refusal that works by then, and nothing makes either use it." | The assumption was rewritten. The sentence that carries the correction (wrapped): "The credential's cancellation works only while its count for the epoch is not spent: with the count spent, or a limit of zero, it is refused as `ChallengeExhausted`, and the guardians' withdrawal is the one refusal left." | **Says.** Measured as for `R-5`. The words "or a limit of zero" say more than was measured (N-3), and so does another sentence of the rewritten assumption (N-7) | Corrected | V-C13 (L-3) |
| `R-10` | Verifier 02; verifier-recovery closure README | "holder of the guardians' ECDSA keys alone, with no ML-DSA-65 key of anybody's, takes a stranded vault after the delay." | The same words (wrapped): the line now breaks inside the sentence, which is why the checker no longer finds it on one line. Two other sentences of its paragraph were reworded | **Not addressed.** The words are unchanged and nothing was owed. The study holds the sentence as a quotation behind one of its trust-boundary rows. It measured an initiation (`w0-initiation-with-ecdsa-alone`) and, separately, an execution on ECDSA alone, and did not run one recovery from end to end | Unchanged. What the sentence claims from end to end was not measured by the lab, at the pin or since. Its row V-C15 is "Says" for another sentence of the same paragraph | V-C15 |

## 6. Gen-2 stateful conformance 03: every row of the handoff

Quotation ids are those of the study's sealed plan; "as recorded" means found at main as the plan records them.

| Id | What the handoff records | Status | Kind | Basis | Open after this reading |
|---|---|---|---|---|---|
| U-R1 | Of 160 repeated calls, 159 gave the same outcome | Not addressed | Unchanged | A measurement. Nothing was owed and no changed sentence speaks of it | no |
| U-R2 | The same reported states after the calls made in both studies | Not addressed | Unchanged | As U-R1 | no |
| U-R3 | The guardian closure: the same code, outcomes, gas and messages | Not addressed | Unchanged | As U-R1. That closure's README changed only in its account of the Vault's suite | no |
| U-R4 | The recovery closure's messages differ in the code hash and in no other field | Not addressed | Unchanged | As U-R1 | no |
| U-R5 | Three crossed controls | Not addressed | Unchanged | As U-R1 | no |
| U-R6 | 2,766 conformance cases, each class as before | Not addressed | Unchanged | As U-R1 | no |
| U-D1 | T-A1, the cancellation nonce is continuous: documentation clarification confirmed | Not addressed | Unchanged | Nothing was owed. `S-A1` and `E-A1` as recorded | no |
| U-D2 | T-A2, the seconds run from initiation to cancellation: the same class | Not addressed | Unchanged | Nothing was owed. `S-A2` and `E-A2` as recorded | no |
| U-D3 | T-A3, the bound is an upper bound: the same class | Not addressed | Unchanged | Nothing was owed. `S-A3` and `E-A3` as recorded | no |
| U-D4 | T-A4, the premise holds; that nothing is disclosed is engineering's inference | Not addressed | Unchanged | Nothing was owed. `S-A4` and `E-A4` as recorded | no |
| U-D5 | T-A5, both errors of an incoming seat named that seat, in both closures; where they are stated: U-N6 | **Says** | Corrected | See U-N6. `S-A5` and `E-A5` as recorded | no |
| U-D6 | T-A6, one expired request answers by what is asked | Not addressed | Unchanged | Nothing was owed. `S-A6` and `E-A6` as recorded | no |
| U-D7 | T-A7, the roster replacement: behavior changed and verified | Not addressed | Unchanged | Nothing was owed. `S-A7`, `S-A7-code` and `E-A7` as recorded; the contract has the bytes the study pinned (continuity report) | no |
| U-D8 | T-A8, superseded parties hold no authority and may be reappointed by the current quorum; see U-N5 | Not addressed | Unchanged | `S-A8`, `E-A8` and `E-A8-owner` as recorded | its open part is the decision of U-N5 |
| U-D9 | T-A9, deadlines are inclusive, stated in both READMEs read | Not addressed | Unchanged | Nothing was owed. `S-A9`, `S-A9-guardian` and `E-A9` as recorded | no |
| U-N1 | The new refusal comes after the deadline, the nonce and the seats and before any signature; the README does not state this order | Not addressed | Unchanged | A note, by the handoff's own word neither a defect nor a request. The README's changed lines concern error arguments and the count of tests; the order is still not stated there | as before: a note |
| U-N2 | "The roster check at execution is unreachable" is neither confirmed nor doubted | Not addressed | Outside | No changed sentence bears on it. The earlier disposition states it, in a row that did not change. It is a statement about every input, which no reading and no finite script settles | yes: not shown either way (G2S3-U1) |
| U-N3 | A party sharing only key hashes at other handles was not built | Not addressed | Unmeasured | No changed sentence bears on it. The earlier disposition says, in a row that did not change, that a roster is refused when any seat shares a key with the incoming credential of a live request. Of the three kinds of key the lab told two apart | yes: not measured |
| U-N4 | The response covers a same-block cancellation and a limit of zero in the Vault's suite; the lab measured neither | **Cannot be told** | Unmeasured | Of a limit of zero a changed sentence now says more, and of both recovery closures. Section 5 of the trust-boundaries document, row "A recovery is cancelled", said at the pin: "By the credential, classically, with the verifier dead or not, counted." At main: "By the credential, classically, with the verifier dead or not, at most `challengeLimit` times in an epoch: with that count spent, or a limit of zero, its cancellation is refused as `ChallengeExhausted`." The lab measured no limit of zero (N-3). Of a same-block cancellation no sentence changed: the README's row still names it. The lab does not run the suite | yes: not measured |
| U-N5 | Whether a superseded party may be appointed again is an owner decision; that part of T-A8 is unresolved | Not addressed | Decision | The added document lists it as read and left: an owner decision, decision 3 of section 6 of the trust-boundaries document, whose row is unchanged | yes: the owner's (G2S3-U2) |
| U-N6 | The response said the error arguments were stated for both closures; the delayed recovery closure's README named none of the four errors; that part of T-A5 is unresolved | **Says** | Corrected | The delayed recovery closure's README now carries them (`S-A5-recovery`, section 5), and of a guardian: "`BadGuardianSignature` and `GuardianPqRejected` carry the roster seat of the approving guardian, not its position in the call." Measured for a guardian in that closure: a second approval named 1 for seats 0 and 1 (`r5-initiation-one-guardian-for-two-seats`) and 2 for seats 0 and 2 (`r5-initiation-guardian-in-the-wrong-seat`), which no count of positions gives for both (Derived). Measured in the guardian closure: `g4-roster-incoming-seat-proved-by-another` and `g4-roster-incoming-seat-pq-by-another` named incoming seat 2, `g4-possession-by-another` carried 0; its README gained a row for the Vault's new test, "The error arguments are as the conventions below state". The earlier disposition corrects its own row in place: "When this row was written the statement stood in the guardian closure's README only, and no test read an error's argument, although "stated" above means pinned by a test." | no: G2S3-U3 is answered. It carries the unmeasured claims N-6 and N-9 |
| U-N7 | The pull request's head moved after the pin; every file read was identical | Not addressed | Unchanged | Nothing was owed, and no matter of wording. Gen-2 evidence continuity 01 gives the same answers at the pin and at the four later revisions up to the main integration commit (its finding E-5) | no |

One open question of the record is not a row of the handoff:

| Id | What the record says | Status | Kind | Basis | Open after this reading |
|---|---|---|---|---|---|
| G2S3-U4 | The statements of the response that the study did not measure (record, section 7) | **Cannot be told** | Unmeasured | Three of them are touched. The response said the Vault's suite pins each answer with a test; the corrected row of T-A5 now says that, for the error arguments, no test did, and that one in each of three suites now does (N-6). The lab runs no suite of the Vault. Of a limit of zero a changed sentence now says more (U-N4). And that a later closure gives two errors no argument is now also stated by that closure's README (wrapped): "`BadIncomingSignature` and `IncomingPqRejected` carry no argument here, where the guardian and delayed-recovery closures give them one." Gen-2 verifier conformance 02 holds 4 and 11 refusals by those two errors, each with no argument (its results, section 9.5). The one statement of that section about every input is U-N2 | yes: not measured, except the last. The sentence quoted stands beside N-8 |

## 7. Gen-2 verifier conformance 02: every row of the handoff

L-1 to L-4 are the record's names for V-A1, V-A2, V-C13 and V-C14.

| Id | What the handoff records | Status | Kind | Basis | Open after this reading |
|---|---|---|---|---|---|
| V-A1 (L-1) | One sentence of the README could be read to say that a second replacing initiation is refused as `VerifierAvailable` while a request is pending. Measured: `RecoveryLive` then, `VerifierAvailable` after the withdrawal | **Says** | Corrected | `R-4` (section 5). Of the two actions the handoff suggested, the second was taken: both answers are named, with when each applies. Section 5 of the trust-boundaries document says the same in its row on a verifier that answers again | no. It carries the unmeasured claims N-1 and N-2 |
| V-A2 (L-2) | The trust-boundaries document said that with a known answer that is not a valid signature the replacing path is open from birth. Measured: a fully approved replacing recovery to a working eligible verifier refused as `VerifierFailsKnownAnswers` | **Says** | Corrected | `T-2` (section 5). The sentence the handoff asked for is there in substance. The README gained a paragraph saying the same, and section 5 of the trust-boundaries document an assumption 8 | no. It carries the unmeasured claims N-4, N-5 and part of N-10. That the known answer is an input of an unsigned genesis is a decision (section 10) |
| V-C1, V-C2, V-C3, V-C5 | The verifier replacement closure: three signatures each needed; admissibility, the unchanged key and no return read before any signature; retirement of an address and eligibility of code; a dead verifier can neither spend nor be replaced | Not addressed | Unchanged | Nothing was owed. That closure's directory is the same tree at the pin and at main; `V-1` to `V-8` as recorded | no |
| V-C4 | Every message names the verifier, its code hash and the verifier generation, so what was signed before a change was refused after it; in a vault that had moved to accept-everything code the earlier ML-DSA-65 signature beside a fresh ECDSA signature was accepted, so that refusal is the verifier's (`t1-earlier-pq-signature-with-a-fresh-ecdsa`) | Not addressed | Unchanged | Nothing was owed. `V-3` as recorded. No changed sentence speaks of it | no |
| V-C6 | The replacing recovery was refused while the verifier answered, under four gas limits that fund the probe. The band just above the allowance was not tried: that the probe cannot be starved at any limit is not shown | **Says**, in the second narrowing | Corrected | The README's second narrowing now says that while the verifier in place passes its known answer "no replacing request can be **opened**". Measured: refused as `VerifierAvailable` while the verifier answered, with the guardians' signatures and with none (`b1-replacing-initiation-while-the-verifier-answers`, `b1-replacing-initiation-unsigned`). Of the probe, the README's account of its suite said at the pin: "The probe cannot be starved, at any gas limit." At main: "The probe is not starved at any gas limit the suite tries." That sentence is about the Vault's suite, which the lab did not run, so the status does not rest on it; it no longer claims every gas limit, which the lab's four limits do not show either. The section title `### The probe cannot be starved` is unchanged; the added document says it states what the guard is for | yes: what the unchanged title says of every gas limit is an unmeasured claim (G2V2-U3). It carries N-6 and part of N-10 |
| V-C7 | Eligibility is read from the incoming verifier's code; eligible code must still pass both known answers | Not addressed | Unchanged | Nothing was owed. `R-14` as recorded | no |
| V-C8 | The credential and the verifier are installed in one call; a refused execution installs neither | Not addressed | Unchanged | Nothing was owed. `R-1` and `R-2` as recorded | no |
| V-C9 | The guardians' withdrawal was refused while the verifier in place did not answer; the credential's cancellation needs no verifier and is counted | **Says** | Corrected | Of a request the guardians cannot withdraw, the README's row said at the pin: "The request expires instead." At main: "A replacing request stands: it can be executed after its delay on the incoming credential's proof, which the incoming verifier checks, and expires if nobody executes it." Measured: the withdrawal was refused (`b3-quorum-withdrawal-while-unavailable`), and such a request was executed at maturity while the verifier in place still did not answer (`b3-execution-at-maturity`). And of the cancellation, at main: "The credential's classical cancellation needs no verifier and still works, while its count for the epoch is not spent". Measured: accepted while the verifier did not answer (`b3-classical-cancellation-while-unavailable`), and a third in one epoch refused (`b11-third-classical-cancellation`). The handoff had not raised the earlier sentence | the wording: no. Whether the guardians should be able to withdraw under a dead verifier is a decision, the owner's (section 10) |
| V-C10 | An expired request blocks nothing; deadlines are inclusive and expiries exclusive | Not addressed | Unchanged | Nothing was owed. Measured with the verifier not answering (`b3-initiation-at-expiry`, accepted). What answers such an initiation when the verifier answers is N-2, which V-A1 carries | no |
| V-C11 | No key is republished; the handles published once were accepted by every deployment of the build | Not addressed | Unchanged | Nothing was owed. `R-3` as recorded | no |
| V-C12 | The lengths the source states for its encoder | Not addressed | Unchanged | Nothing was owed | no |
| V-C13 (L-3) | Availability is tested at initiation and not again. That the credential and the guardians each have a refusal that works by then held of the credential only while its count allowed | **Says** | Corrected | `R-5`, `T-8` and `T-6` (section 5). The README's rows on what the closure cannot do and on recovery availability carry the same condition | the wording: no. Whether to test again, and whether a count is the right form of the bound, are decisions, the owner's (G2V2-U1; section 10). The contract's own comment still differs: section 8. It carries the unmeasured claims N-3, N-7 and part of N-10 |
| V-C14 (L-4) | A probe allowance that is too low makes a working verifier look unavailable, and nothing on chain checks it. Measured as stated, with 100,000 gas | Not addressed | Decision | The statement is unchanged and was measured as stated (`T-3` as recorded; the row of `probeGas` in section 1 of the trust-boundaries document is unchanged). What stays open is no wording: the allowance is an input of an unsigned genesis, which the Vault's documents list as open | yes: the owner's |
| V-C15 | Admissible is not sound: under the weak fixture named at birth an initiation, and separately an execution, were accepted on ECDSA alone; the fixture was not reachable while the verifier in place answered | **Says**, in the sentence that changed | Corrected | At main (wrapped): "A request to the same weak verifier cannot be opened while the verifier in place answers its known answer." Measured: `x0-replacement-by-the-weak-fixture-while-the-verifier-answers` refused as `VerifierAvailable`. The added document lists this as an adjacent statement, not as an answer to V-C15. `R-10` is unchanged in its words (section 5) | yes, as before: one recovery from initiation to execution on ECDSA alone is an unmeasured claim. It carries N-4 |
| V-N1 | No publication at the incoming verifier was needed; a second handle for the same key was accepted | Not addressed | Unchanged | The verifier replacement closure's README is unchanged (`V-8` as recorded) | no |
| V-N2 | The two closures name the incoming verifier's refusal differently for the same rule | Not addressed | Unchanged | A note, not a request. The added document leaves the names: they are part of what the lab pinned | no |
| V-N3 | The order of what a replacing initiation checks before any guardian signature, observed link by link; the README does not state the whole order | **Says**, for the first two links only | Corrected, in part | The first of the two sentences that replaced `R-4` (section 5) ends by naming them: the deadline first and a live request second, as observed (`b3-deadline-before-the-live-request`, `b3-live-request-before-the-nonce`). No changed sentence of the README gives any of the eight links after them a place in the order. Its unchanged sentences say, as at the pin, that the three narrowings are read before any guardian signature, that a known answer other than the one committed is refused before any verifier is asked, and that the call is refused unless the probe's allowance could have been forwarded; they do not set these in one order. The added document, not the README, reads further links from the source. The whole order is still not listed in the README; the added document says so | as before: a note. The other links are unchanged and nothing was asked |
| V-N4 | The boundary of the probe allowance was not found | Not addressed | Outside | A limit of the lab's own script. The documents say that the allowance must be more than a verification costs; where the boundary lies no document says. No change was asked | yes: not measured |
| V-N5 | The two closures treat accept-everything code named at birth differently | Not addressed | Unchanged | A note. No changed sentence speaks of it | no |
| V-N6 | Five declared errors were met by no scripted call | Not addressed | Outside | A limit of the lab's own script; no document says when each is met | yes: not measured |
| V-N7 | Statements the lab did not measure: a limit of zero; the least gas of an initiation and an execution; a verifier that answers its known answer and refuses everything else; that counted cancellations delay a recovery under a weak eligible verifier and do not stop it | **Cannot be told** | Unmeasured | The documents now say more of a limit of zero (N-3) and name the test that pins it. The lab ran no suite of the Vault. The other three statements are unchanged | yes: not measured |
| V-N8 | The four deployments compared are one build | Not addressed | Unchanged | A note on what the comparison shows: agreement of one build with itself says nothing of another implementation. The README's row on one key format is as it was | no. Another implementation is G2V2-U2 |

The open questions of the record that are not a row of the handoff:

| Id | Question | Status | Kind | Basis | Open after this reading |
|---|---|---|---|---|---|
| G2V2-U1 | Should a replacing request be tested again for availability at execution? | Not addressed | Decision | An owner decision before and after. The baseline of decision 1 was reworded and now says what was measured (`T-6`, section 5); the question the row records is not answered by a wording, and the added document repeats it with what the findings add | yes: the owner's |
| G2V2-U2 | A verifier of another key format, or one that answers its known answer and nothing else | Not addressed | Unmeasured | No changed sentence speaks of it. The README's rows on one key format and on such a verifier are as they were | yes: not measured |
| G2V2-U3 | The least probe allowance, and whether the probe is funded at every gas limit above it | Not addressed | Unmeasured | The added document names it and says it is measured neither there nor by the lab. The README's suite row no longer claims every gas limit (V-C6); nothing new is claimed. Its first half, where the least allowance lies, is the matter of V-N4 | yes: not measured |

## 8. Sentences left as they were, where a measurement differs

The added document names three comment sentences of
`generation-2-pq-verifier-recovery-closure/contracts/VaultPqVerifierRecoveryClosurePrototype.sol` as the same
overstatements it corrected elsewhere, and leaves them: a comment is part of the source the compiler's metadata
covers, so editing one changes the code hash that every message names and that the lab pinned. Whether to correct
them is its owner decision 5. The file is the same Git object at the pin of Gen-2 verifier conformance 02 and at
main, so the sentences stand as the study pinned them.

| Where | Words, at both commits | Measured | Status |
|---|---|---|---|
| The comment at the head of the contract, on the second narrowing | "a working verifier cannot be replaced by this path" | A request opened while the verifier did not answer was executed after it answered again, and replaced it (`b4-execution-with-the-verifier-answering`, `b11a-execution-with-the-count-spent`) | **Differs**, read of executing a request. The README now speaks of opening one instead |
| The comment on the guardians' withdrawal | "With a dead verifier it cannot succeed: the request expires." | The withdrawal was refused under such a verifier, as the first half says (`b3-quorum-withdrawal-while-unavailable`). A replacing request under it was executed at maturity (`b3-execution-at-maturity`) | **Differs** in its second half, unless nobody executes the request |
| The comment on the credential's cancellation | "`challengeLimit` times in an epoch. It needs no verifier, so it works when the verifier is dead." | Accepted while the verifier in place did not answer and the count allowed (`b3-classical-cancellation-while-unavailable`); refused once the count was spent (`b11-third-classical-cancellation`) | **Says**, read with the bound that stands before it on the same line. The added document lists it with the other two |

So two of the three comment sentences differ, both in commentary and both known to the Vault. This says nothing of
the code beneath the comments, and the lab proposes no change: by R-41 a change to that file would make the study
describe an earlier revision. Whether they are corrected is bound to an outstanding decision (section 10).

One more unchanged sentence is set down for completeness. The added document read it and left it, and neither
handoff raised it. Section 1 of the trust-boundaries document says of the eligible set of both closures:
"A bad hash in the set is a downgrade path that exists from birth and cannot be removed."
Measured: in the replacement closure a vault whose birth named accept-everything code moved to it (`t1`). In the
verifier-recovery closure that code was refused as failing the known answers
(`y0-replacement-by-accept-everything-code-named-at-birth`), and the weak fixture was refused while the verifier in
place answered and accepted when it did not (the `x0` and `w0` steps of sections 5 and 7). So of the second closure
the sentence says more than was measured: the path there was open only under further conditions. The added
document reads it the same way: "The sentence errs toward caution". It is not counted with the two above, because
it overstates a risk and not a protection. The added document also read the verifier replacement closure's README
and found nothing to correct; that file is unchanged.

## 9. Unmeasured claims: what the corrected documents now say that the lab did not measure

At least these ten. The list follows the changed lines that bear on a row of the handoffs, and is not claimed to be
complete: eight were listed before the independent review of section 14, which added N-9 and N-10 and widened N-4
and N-6. Each cannot be told from documents alone, and none is doubted here. The Vault's added document names a
test of its own suite for most of them, and the lab did not run that suite.

| Id | The corrected documents say (Read, at main) | On record at the lab | Not on record | Carried by |
|---|---|---|---|---|
| N-1 | While a request is live, a second initiation "of either kind" is refused as `RecoveryLive`, "whether the verifier answers or not" (README; section 5 of the trust-boundaries document) | Three of the four combinations: a replacing and an ordinary initiation with the verifier not answering, a replacing one with it answering again | An ordinary initiation while a replacing request is live and the verifier answers again | V-A1 (`R-4`) |
| N-2 | Once the request "has been withdrawn or cancelled, or has expired", a replacing initiation is refused as `VerifierAvailable` while the verifier in place passes its known answer | After the guardians' withdrawal | After the credential's cancellation, and at the second of an expiry, with the verifier answering. At the second of expiry the study's initiation was made with the verifier not answering, and was accepted | V-A1 (`R-4`) |
| N-3 | With "a limit of zero" the credential's cancellation is refused as `ChallengeExhausted`, and the request can be executed. The trust-boundaries document says it of both recovery closures | The count spent at a limit of 2, in both studies | A limit of zero, which both studies list as not exercised | V-C13 (`T-8`), V-N7, U-N4 |
| N-4 | With a known answer that is not a valid signature, the vault "can never move to a verifier that verifies correctly by this path"; what is open from birth is the path to eligible code that wrongly accepts it: "An initiation to the suite's weak fixture, eligible code that accepts that signature and every forgery, is accepted on ECDSA signatures alone, under a verifier in place that works and under one that is dead"; and meanwhile: "No other act uses the known answer, so while its own verifier answers the vault works as before" | One vault, its verifier in place answering, one working eligible verifier, three calls, one of them a spend | The same under a verifier in place that does not answer; any initiation to the weak fixture in such a vault; any act but one spend; and "never", which is a statement about every verifier | V-A2 (`T-2`), V-C15 |
| N-5 | If the known-answer key's blobs were malformed, the same follows for every verifier that refuses them | Nothing | Everything. The document itself adds: "No suite runs that case" | V-A2 (`T-2`) |
| N-6 | What the Vault's suites are said to show. A test in each of three suites reads the error arguments from the revert data; the suites now count 32, 41 and 43 tests; the verifier-recovery suite uses (wrapped) "a purpose-built weak verifier fixture, deployed once for each of two known answers"; and four rows were added to the account of what that suite shows | The arguments of the refusals the lab's own calls met, which agree (sections 6 and 7) | The Vault's tests, their fixtures and their counts. Only a run of those suites would show them, and the lab runs none | U-N6, G2S3-U4, V-C6 |
| N-7 | Executing a replacing request "asks nothing of the verifier in place" | Executions accepted with the verifier in place answering and with it not answering | That it holds of every execution. The Vault reads it from the source | V-C13 (`T-8`) |
| N-8 | In the verifier-recovery closure a guardian's refusal carries "the approving guardian's roster seat", as in the other two closures | Refusals naming 0, and two naming 1 at the second approval, by seats 0 and 1: a position gives the same numbers | A call that tells a seat from a position in that closure. The lab's records tell them apart in the delayed recovery closure (U-N6) | G2S3-U4, beside the sentence it quotes |
| N-9 | In the delayed recovery closure: "So a 0 names incoming seat 0 when `rotateGuardians` answers, and the incoming credential when `executeRecovery` does" | In that closure: incoming seat 1 named in a roster replacement, and 0 carried for an incoming credential three times. In the guardian closure: incoming seat 2 named, and 0 carried once | A refusal that names incoming seat 0 in a roster replacement, in either closure | U-N6 (`S-A5-recovery`) |
| N-10 | Statements about every case, of which the lab measured instances. While the verifier in place passes its known answer, "no replacing request can be **opened**". With a known answer that is not valid, "so the availability test never refuses: from birth no replacing initiation is stopped as `VerifierAvailable`". And: "Once the credential's count is spent, only the guardians' withdrawal can refuse such a request" | Eleven refusals as `VerifierAvailable`; one call that passed the availability test with such a known answer (`k0-replacing-initiation-with-the-committed-answer`); the three `b11a` steps | Every case. A script adds instances; no finite script shows a statement about all of them | V-C6, V-A2, V-C13 |

## 10. What remains open, by kind

**Outstanding decisions.** All are the Vault owner's and all were already named by the Vault's own documents. None
is new here, and this note raises no architectural decision. The added document lists five on which a finding
bears: whether a replacing request is tested again at execution (G2V2-U1; behind V-C13); whether a count is the
right form of the classical cancellation bound, the count being one for an epoch and shared by every request
(behind V-C13); whether the guardians should be able to withdraw a request while the verifier in place is dead
(behind V-C9); the unsigned genesis, whose inputs include the probe allowance and the known answer, which nothing
on chain checks (V-C14, V-A2); and, which it calls housekeeping, whether the comment sentences of section 8 are
corrected, which needs a revision with another code hash. A sixth it lists as read and left: whether a superseded
party may be appointed again (U-N5, G2S3-U2). The lab takes no position on any of them.

**Unmeasured claims.** The ten of section 9, at least. And, from before this reading: a same-block cancellation in
the delayed recovery closure (U-N4), and the other statements of the earlier response that the study did not
measure (G2S3-U4); a seat sharing only key hashes (U-N3); one recovery carried from initiation to execution on
ECDSA alone (V-C15, `R-10`); the least gas of a call, a verifier that answers its known answer and nothing else or
reads another key format, and that counted cancellations delay a recovery under a weak eligible verifier and do
not stop it (V-N7, G2V2-U2); whether the probe is funded in the band of gas limits the study did not try (V-C6,
G2V2-U3). A measurement could cover the cases named. It would be a new study on a new pin, not a rerun of a sealed
one. It could not cover what is said of every case (N-10, and the like parts of N-4, N-5 and N-7), and what the
Vault's suites show (N-6) only a run of those suites would.

**Outside documentary verification.** Whether any input still reaches a state in which a recorded request cannot
execute for the roster (U-N2, G2S3-U1): a statement about every input, which no reading and no finite script
settles. And two limits of the lab's own scripts, where no document says what to expect: where the least probe
allowance lies (V-N4), and the five declared errors no call met (V-N6).

**For the lab's own records.**

- The two sealed handoffs still list V-A1 and V-A2 as sentences to look at and U-N6 as unresolved. They describe
  their pins and are not edited. This note is where the later state is recorded.
- The four earlier Gen-2 studies (lab pull requests 24 to 27) are outside this note. Their dispositions at this
  revision are revalidations or a review of their own, and their documents were not read here.

## 11. Evidence continuity

This note is a research record of its own, tied to the three commits and the three identities of section 2. It is
not an input of the continuity checker, and it changes nothing the checker reads: no package, inventory, case,
observation or report of Gen-2 evidence continuity 01.

The checker therefore goes on answering DOCUMENTATION_REVIEW for both studies at this revision, and that answer is
not overridden here. It is the right answer of a tool that compares bytes: it counts a document as read again only
when a later sealed study, whose plan names the earlier one, pins that document as it now stands, and a note is not
such a study. The step of the hosted verification that recomputes the sealed reports from the package's own sealed
inputs, and requires the same bytes, is not changed by this note.

What the two say together: the checker says that five documents moved and which sentences to read; this note says
what a reader found in them. Whether a reading on record should ever become an input of the checker is a question
for R-47 and is not decided here.

**The lab's lockfile since the studies (added after the review; its own reading is at the end of section 14).** Lab
pull request 31, merged as `9f705943df8b25f9864012c5933fc20314c123d2`, replaced `fips204` 0.5.1 by 0.5.2, for
RUSTSEC-2026-0707, and so changed `Cargo.lock`; the six Gen-2 studies recorded the digest it had before. At that
commit the command named in section 3, `python -m walletwall_quantum.gec integrity`, answers for all six studies
`evidence VERIFIED` and `harness CHANGED`, the second by one check alone, `the-cargo-lockfile-is-the-one-recorded`.
That is expected (`docs/DEPENDENCIES.md`), and it is not overridden either.

The first answer is about the sealed packages of the six studies, two of which the rows here rest on. They verify
as before, and so does the third package of section 2, by its own sealed test. The second answer is about the lab's
files at that commit: no fault of the evidence, but a run made with them would be a run by another harness
(section 1 of `research/gen2-evidence-continuity-01-runbook.md`). No study was run for this note, and no status or
kind here depends on that answer.

What `python -m walletwall_quantum.gec evaluate` answers about the Vault does not depend on that answer either. As
section 13 gives the command, without a run record, its answers at the revision read here are for all six studies
those of the sealed report, and its report differs from the sealed one in one field, the digest of the lab's
inventory, which that pull request rebuilt. The rebuilt inventory does matter to a run record made before that pull
request: the record names the harness of its time and the inventory lists another, so the checker does not count
the record (`run-record-names-another-harness`) and recommends MANUAL_REVIEW for each study it covers. The run
record sealed in the continuity package covers all six. That is the checker's rule (section 6 of the same runbook);
no run record is used here.

## 12. What the added document says of the lab, checked

The added document cites the lab's two studies by pull request, by the commit each was merged as, by the first 16
hexadecimal digits of each package's identity, by the Vault revision each read and by its number of scripted calls
(227 and 199). It cites sixteen steps by vault and label with the outcome of each, the lab's rule for a new study,
the open question G2V2-U3, and, among other ids, V-A1, V-A2, V-C6, V-C13, T-A5, U-N5 and U-N6.

Each was compared with the lab's records. The two commits exist and are the ones the two pull requests became. The
identities, the pins and the counts are as the records state. All sixteen steps are in the generated tables with
the outcome the document gives (`b5`, the guardians' withdrawal, and fifteen named in sections 5 to 7). Its
statement about the lab's evidence, "Nothing the lab's harness executes is changed", is what Gen-2 evidence
continuity 01 found independently of it: every source input of both studies at its recorded SHA-512. The note now
at the head of the trust-boundaries document matches where the changes are:
"Sections 1, 5 and 6 were corrected after the WalletWall Quantum Lab's verifier conformance 02."

No sentence was found in it that attributes to the lab a claim the lab did not make. It repeats the lab's caveats
and adds that they are not relaxed.

## 13. Repeating the reading

With a full clone of the public Vault repository (`VAULT.git`) and this repository:

```
cd VAULT.git
K=prototype/vnext-kernel
MAIN=abe413870b9d1dc3df5f42ef4332b0188a222a3a
git diff 0d4f53364e200eafa970dacf07418bf1f9ab1d23 $MAIN -- \
  $K/generation-2-pq-guardian-closure/README.md \
  $K/generation-2-pq-recovery-closure/README.md \
  $K/generation-2-pq-coverage/VERIFIER_TRUST_BOUNDARIES.md \
  $K/generation-2-pq-coverage/QUANTUM_LAB_STATEFUL_02_DISPOSITION.md \
  $K/generation-2-pq-coverage/QUANTUM_LAB_VERIFIER_02_STATEFUL_03_DISPOSITION.md
git diff 24ec370dcb5476d4b91914c40389cc17166a779a $MAIN -- \
  $K/generation-2-pq-verifier-recovery-closure/README.md \
  $K/generation-2-pq-coverage/VERIFIER_TRUST_BOUNDARIES.md
```

and, in this repository:

```
python -m walletwall_quantum.gec evaluate --store VAULT.git --revision abe413870b9d1dc3df5f42ef4332b0188a222a3a --out report.json
python -m walletwall_quantum.gec summary report.json
```

The two comparisons show every changed line read here. The checker gives the paths, the digests and the ids of the
quotations no longer as recorded. The quotations of the two plans are in `inputs/plan.json` of each package, under
`statements`; the steps are in section 9 of each study's generated tables.

## 14. Independent review and dispositions

One independent review by an AI reviewer (not an audit), before publication. It was given the note, the two
handoffs, records, generated tables and sealed plans, the continuity handoff and report, the checker's source, and
the six Vault documents and the contract as Git objects at the three commits; it read only, and ran no study, no
checker and no suite. It was asked to form its own reading of five matters before reading the note's: the partial
correspondence of V-N3, the qualification of `T-6`, the unchanged words of `R-10`, the claims beyond the
measurements, and the comment sentences. It agreed with the note on each of the five, with the changes below. It
found every quotation word for word at the commit stated, every cited step in the tables with the outcome stated,
both summary tables correct by the rows as then written, every count of section 2 correct against the diffs, the
description of the checker in agreement with its source, and the facts of section 12 correct; it tried to show
that the added document attributes to the lab a claim the lab did not make, and could not. It raised twenty
findings, one of the highest level. None reversed a conclusion. All were accepted.

| # | Level | Finding | Disposition |
|---|---|---|---|
| 1 | HIGH | U-N4 was "Not addressed", though a changed sentence of a document the study pinned says more of a limit of zero, and of both recovery closures | Applied: U-N4 is "Cannot be told" with the sentence quoted at the pin and at main; the count of section 4; three statements touched in G2S3-U4; N-3 says both closures |
| 2 | MEDIUM | "Not addressed" was defined as no changed sentence bearing on a row, and three rows so marked cite one | Applied: the status is defined by whether a changed sentence answers the row or changes what it records; "Cannot be told" by whether it says something new of the row's subject. The three rows keep their status under the definition as now written, each with its reason; section 16 says where the line is drawn |
| 3 | MEDIUM | The list of claims beyond the measurements was not complete | Applied: N-9 and N-10 added, N-4 and N-6 widened; the list is said to be at least ten and not complete |
| 4 | MEDIUM | Three of the claims were tied to no row | Applied: section 9 names the rows that carry each, and those rows name the claims |
| 5 | MEDIUM | Statements about every case were sorted two ways | Applied: section 10 says a measurement could cover the cases named and not what is said of every case, and that only a run of the Vault's suites would show what they show |
| 6 | MEDIUM | "Outside" denied that a document makes a claim, where the earlier disposition makes it in an unchanged row; U-N3 could be settled by a measurement | Applied: the kind is reworded; U-N3 is "Unmeasured"; U-N2 stays "Outside" as a statement about every input, and is named once |
| 7 | MEDIUM | Two of the Vault's five owner decisions were left out, and the question of the comments was called architectural | Applied: section 10 lists the five and the sixth read and left, and uses the Vault's word for the fifth; V-C9 and V-C13 name the decisions behind them |
| 8 | MEDIUM | The qualification of `T-6` was understated, and two summary sentences dropped it | Applied: the row says the added sentence would not hold apart from its question, with the step that shows it and decision 4 beside assumption 6; sections 4 and 15 carry the qualification |
| 9 | MEDIUM | "Two discrepancies remain" read as if of every unchanged sentence; one unchanged sentence the note named had no account | Applied: "two of the three comment sentences"; the sentence on a bad hash is set down with what was measured |
| 10 | MEDIUM | The digest of the added document is not in the continuity report | Applied (section 2) |
| 11 | LOW | A sentence of section 11 forecast a hosted run; "or anywhere" claimed too much | Applied: the step is said to be unchanged; "here" |
| 12 | LOW | "Three words" were four | Applied |
| 13 | LOW | Pull request 268 also changes a version line | Applied (section 1) |
| 14 | LOW | The two lab commits are not merge commits; the list of ids cited was not complete | Applied (section 12) |
| 15 | LOW | Wording of the V-N3 row; its two steps not cited | Applied |
| 16 | LOW | The paraphrase of V-C4 dropped the one case measured otherwise | Applied |
| 17 | LOW | Measured statements without their step labels | Applied (section 8, V-C9) |
| 18 | LOW | The fourth statement of V-N7 missing from the open list; V-N8 listed as open and marked not open | Applied: added; V-N8 is a note, kind "Unchanged", and its open part is G2V2-U2 |
| 19 | LOW | Wording in five places | Applied: the status line; the known answer no longer said to be newly named; the whole wrapped sentence quoted in G2S3-U4; what "Says" means of V-C6; what the kind "Corrected" settles |
| 20 | LOW | The two READMEs are pinned by earlier studies too, at other digests | Applied: the column heading |

A second pass by the same reviewer, again reading only, then read the rewritten note and the two rows of
`docs/ROADMAP.md` and `docs/DECISIONS.md` against its twenty findings. It found all twenty carried out, nineteen of
them without reservation, and the three remedies that differ from what it had suggested (for findings 2, 6 and 9)
sound and applied to every row. It found the quotations word for word and the steps in the tables, both summary
tables correct by the rows, and this section an accurate account of its first review but for one phrase. It raised
nine findings of its own, one of the middle level. None reversed a conclusion. All were accepted.

| # | Level | Finding of the second pass | Disposition |
|---|---|---|---|
| 1 | MEDIUM | The status of V-C6 rested on a sentence about the Vault's suite, which the lab did not run | Applied: "Says" rests on the reworded second narrowing and the two refusals measured of it; the row names N-6 and N-10 |
| 2 | LOW | "Says" and "Cannot be told" were not exclusive as defined | Applied: the statuses are taken in order, and section 3 says so |
| 3 | LOW | In the V-N3 row, an unchanged sentence was said to stand on an unchanged line | Applied: the row speaks of sentences |
| 4 | LOW | The continuity report names the added document by Git object id as well as by path | Applied (section 2) |
| 5 | LOW | N-9 mixed what is on record of two closures | Applied |
| 6 | LOW | N-10 pointed to a call of N-4 without saying which | Applied: the step is named |
| 7 | LOW | "Section 12 correct" said more than the first review had found | Applied: "the facts of section 12" |
| 8 | LOW | The roadmap row left out what only a run of the Vault's suites would show | Applied |
| 9 | LOW | "Funded at every gas limit" is itself said of every case; the first half of G2V2-U3 is the matter of V-N4 | Applied (section 10, and the row) |

The corrections made after the second pass, and this account of it, were not read again by a reviewer. They are
held, like every sentence quoted and every step named here, to the script of section 3, which was run on the text
as it now stands.

**Added afterwards.** On 2026-12-22, once lab pull request 31 was merged, the last three paragraphs of section 11
and this account were added; no other line of the note was changed. Another AI reader, which had no part in the
review above, was given the added text and points to test, and read it against the checker's source, the sealed and
the present inventory, the packages and the Git objects. It called the checker's functions in memory, and ran no
study and no suite. It found no number wrong. It raised five findings on the text as first written, which was one
paragraph, and three more on the text as then corrected. All were accepted.

| # | Level | Finding on the added text | Disposition |
|---|---|---|---|
| 1 | MEDIUM | That no answer about the Vault depends on the lab's present files was too wide: the rebuilt inventory decides whether an earlier run record counts | Applied: the sentence is about the command without a run record, and the other case is stated |
| 2 | MEDIUM | The note did not say that the added text had been read, nor with what findings | Applied: this account |
| 3 | LOW | The rows rest on two of the six packages, and on a third that the command does not check | Applied |
| 4 | LOW | "Now" was tied to no commit | Applied: the merge commit is named |
| 5 | LOW | The command meant was not named, and "whose digest" could be read as that of the changed file | Applied |
| 6 | MEDIUM | The corrected text made the harness answer the cause of what an earlier run record changes; the cause is the rebuilt inventory | Applied |
| 7 | MEDIUM | The corrected text said MANUAL_REVIEW for all six studies of any earlier run record; it is for each study the record covers | Applied |
| 8 | LOW | This account did not say that the text had been rewritten after the first reading, nor whether the rewrite was read | Applied: the lines below |

What was changed for findings 6 to 8 was not read again by a reviewer. What the three paragraphs say of the
checker's answers is held to a script, not part of this repository, which put each of those statements to the
checker.

## 15. What this does and does not show

It shows that the sentences the two studies handed over as not sitting with a measurement have been corrected, and
that each corrected sentence now says what the sealed records hold; that among the changed lines of the five
documents and the sentences the handoffs point at none still differs from a measurement, the baseline of `T-6`
being read with the question of its row; that two comment sentences of a pinned contract do, by the Vault's own
choice and for a stated reason; and that the Vault's account of the lab's findings is accurate where it can be
compared.

It does not show that a corrected sentence is complete or true beyond the calls the lab made, that either closure
is correct or safe, or that any Generation-2 requirement is met. It is not a measurement, not end-to-end
authorization assurance, and not a review or an audit of the Vault. The lab changed no document and no contract of
the Vault and proposes no change to either. The Vault's recorded status of the Generation-2 closures,
`GEN2_NOT_ADMITTED`, is not touched by anything here.

## 16. Limitations

- A status and a kind are the lab's reading of a sentence against a record, not a verdict on the Vault. Where a
  row could be given two kinds it has the one the row chiefly is, and that choice is a judgment.
- The line between "Not addressed" and the other statuses is drawn at whether a changed sentence answers the row
  or says something new of its subject. A row that a changed sentence only names, or whose question no wording
  could answer, is "Not addressed".
- "Measured" is taken from sealed tables. A status can be no better than the study it rests on, and every limit the
  two records list applies unchanged.
- A sentence found in a file shows that the file says it. It does not show that the file says nothing else that
  bears on the row: the reading followed the changed lines and the rows of the handoffs, not every sentence of
  every document. Section 9 is therefore a list of at least what goes beyond the measurements.
- "Says" is given where the changed sentence covers what was measured. Where it also covers more, the excess was
  separated by hand (section 9), and that separation is a judgment.
- The review of section 14 was made by an AI reviewer, in two passes. It is not an audit, and the corrections made
  after its second pass were not read again by a reviewer.
- The script that checked the quotations is not part of this repository and no test here repeats it. The commands
  of section 13 use only Git and the lab's published checker.
- Only the two latest studies, at one revision of the Vault. A later revision of any of the six documents makes
  this note describe an earlier one.
