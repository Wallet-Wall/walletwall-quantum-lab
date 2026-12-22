# Gen-2 evidence continuity 01: handoff to Vault engineering

| | |
|---|---|
| From | WalletWall Quantum Lab (research). The lab owns this tool and its findings and nothing in the Vault. |
| To | The Vault engineering work on the experimental Generation-2 closures. |
| Status | Information only. Nothing here decides, selects, admits or requires anything. No contract was changed, nothing was deployed, and no change to the Vault is proposed. The Vault's recorded status of the Generation-2 closures, `GEN2_NOT_ADMITTED`, is not touched by anything here. |
| Evidence | `evidence/gen2-evidence-continuity-01`; record `research/GEN2-EVIDENCE-CONTINUITY-01.md`; tables `research/gen2-evidence-continuity-01-results.md`; operator steps `research/gen2-evidence-continuity-01-runbook.md`. |
| Vault revisions read | Eleven, each by full commit identifier (section 5 of the tables), the last being main at `abe413870b9d1dc3df5f42ef4332b0188a222a3a` (version 0.13.67, the merge of pull request 268). |
| Supersedes | Nothing. The handoffs of the six conformance studies stand for the revisions they pinned. |

## What you can now ask, and get answered without the lab

Give the tool one immutable Vault revision and it reports, for each of the six sealed Gen-2 conformance studies,
whether the bytes that study pinned are the bytes at that revision. It reads a local Git object store (a full
clone is simplest: the store must hold the commits the studies pinned as well as the revision asked about),
compiles and runs nothing, and needs no network:

```
python -m walletwall_quantum.gec evaluate --store VAULT.git --revision COMMIT --out report.json
python -m walletwall_quantum.gec summary report.json
```

The answer is five separate statements per study (sealed evidence, upstream sources, documents, reproduction,
disposition), each with reason codes, and a list of every input that differs with its recorded and present SHA-512.
A report can be recomputed by anyone from what it holds (`verify-report`).

## What it says at main `abe41387`

| Study (lab pull request) | Sources | Documents | Disposition | Rests on |
|---|---|---|---|---|
| Gen-2 verifier conformance 01 (24) | CHANGED | CHANGED | TARGETED_REVALIDATION of the credential closure | E-1 |
| Gen-2 guardian conformance 01 (25) | CHANGED | CHANGED | TARGETED_REVALIDATION of the delayed recovery closure | E-2 |
| Gen-2 stateful conformance 01 (26) | CHANGED | CHANGED | TARGETED_REVALIDATION of the delayed recovery closure | E-2 |
| Gen-2 stateful conformance 02 (27) | CHANGED | CHANGED | DOCUMENTATION_REVIEW; sources superseded by the study of pull request 28 | E-2, E-3 |
| Gen-2 stateful conformance 03 (28) | IDENTICAL | CHANGED | DOCUMENTATION_REVIEW | E-3 |
| Gen-2 verifier conformance 02 (29) | IDENTICAL | CHANGED | DOCUMENTATION_REVIEW | E-3 |

The revalidations and reviews named are the lab's to do or to decline, not the Vault's. A study has one
disposition, the most demanding one. Where it is a revalidation, documents of the study's other units differ as
well and remain to be read: the spend closure's README for the first study, the guardian closure's README for the
second and third.

## Findings (information; nothing is proposed)

**E-1. The credential closure's contract is other bytes than the ones measured, in comments and spacing only.** From
the guardian closure's pinned commit onwards, `generation-2-pq-credential-closure/contracts/VaultPqCredentialClosurePrototype.sol`
has another SHA-512 than the one Gen-2 verifier conformance 01 pinned, and the two texts have the same code once
comments and spacing are set aside: four documentation comments that state byte counts. The closure's README and
measurement record differ too. Because the compiler's metadata commits to the source text, the deployed code's hash
is expected to be another one (nothing was compiled here to confirm it), and that hash is in every message the
closure signs over. No later lab study measured this closure, so the lab's observations of it are observations of
the earlier bytes. This is the expected cost of a correction to a comment, not a defect.

**E-2. The delayed recovery closure was observed at two revisions.** The studies of pull requests 25, 26 and 27
observed the contract at `829f7fa1`; the study of pull request 28 observed the revised contract, which is the one at
main. Each remains a true observation of its own revision. The lab's study of pull request 28 names that of pull
request 27 as the study it follows, so the checker asks for nothing more there; the studies of pull requests 25 and
26 have no such follower, and whether the later study covers what they observed is a judgment the lab has not made.

**E-3. After pull request 268, five pinned documents differ and one document was added beside them.** The five are
the guardian closure's README, the delayed recovery closure's README, the verifier-recovery closure's README, the
verifier trust boundaries document and the earlier disposition document. The added one is the disposition of the
two latest lab studies. The sentences the lab quoted that are no longer as recorded:

| Lab study | Quotations | No longer as recorded | Which |
|---|---|---|---|
| Gen-2 stateful conformance 03 | 22 | 1 | `S-A5-recovery`: recorded as absent from the delayed recovery closure's README, now present |
| Gen-2 verifier conformance 02 | 30 | 6 | `R-4`, `R-5`, `T-2`, `T-6`, `T-8`: reworded, no longer in the file at all; `R-10`: still in the file, no longer on one line |

The checker says which sentences are no longer found as quoted, not whether each correction settles the finding it
answers. Reading the corrected documents against the two studies' records is a documentation review the lab owes;
it has not been done in this increment.

**E-4. Pull request 268's own account of what it left unchanged is confirmed independently.** Its description
states that of the 55 files the lab's two latest pin locks hold, 49 are byte-identical at its head, and that the six
that differ are five documents. The checker, which does not read that description, finds 49 identical entries and 6
that differ, the 6 being 5 distinct documents (one is pinned by both studies), and finds every contract, fixture,
compiler configuration, build record, helper and vendored source of those two studies at its recorded SHA-512.

**E-5. What moves the lab's evidence, as measured on this history.**

| A change of this kind | Moved the lab's evidence to |
|---|---|
| A merge of main into a branch, an integration merge (pull request 267 at three heads, pull request 266's final head, the main integration commit) | nothing: same answers at all five revisions |
| Version line, root lockfile, tests, coverage script, continuous integration | nothing: outside every study's inputs |
| A comment in a pinned contract (E-1) | revalidation of that closure |
| Code in a pinned contract (E-2) | revalidation of that closure, unless a study that follows measured it |
| A pinned README or coverage document (E-3) | documentation review |
| A pinned measurement record, which the lab's harness parses and compares with what it measures | the comparison made again (a targeted revalidation), even with every source unchanged |
| A document added beside pinned documents (E-3) | documentation review |

Pull request 268 leaves three comments in a contract uncorrected for the reason in the third row, and lists that as
an owner decision. Nothing here speaks to that decision.

**E-6. The lab's harness packages descend from an older Vault lockfile.** The lab's npm lockfile was derived from
the Vault's at commit `68ae2c08`, as the lab records. It is the lab's own toolchain and no input of any study, so a
change to the Vault's lockfile moves nothing above; it does mean the Vault's measurement records and the lab's are
made by package sets that may differ.

## What is not claimed

That any contract is correct, safe or fit for use; that equal bytes behave correctly or changed bytes differently;
that the lab's recommended dispositions bind anyone. The checker compares bytes and applies fixed rules. Nothing was
run against a revision later than the ones each study pinned.
