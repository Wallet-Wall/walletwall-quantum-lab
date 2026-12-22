# Gen-2 evidence continuity 01: operator runbook

For anyone who has an immutable revision of the Vault repository and wants to know what the laboratory's Gen-2
evidence still says about it. Commands are run from the laboratory repository's root with its Python environment
(`docs/WORKFLOW.md`, section 1). Nothing here needs a network unless step 2 is used, and nothing from the Vault is
compiled or run.

## 1. Check the laboratory side first (offline)

```
python -m walletwall_quantum.gec inventory --check    # the committed inventory is what the repository gives
python -m walletwall_quantum.gec integrity            # each sealed package against its recorded identities
```

Both must succeed. `integrity` prints one line per study: `evidence VERIFIED` is about the sealed package;
`harness SAME` says the laboratory files the package recorded are the ones present now. A harness that has CHANGED is
not a fault of the evidence, but a run made with it is a run by another harness.

## 2. Have the revision in a local object store

Any of these is a source; the tool only reads objects from it.

- A Git directory you already have: `--store PATH` (a bare repository, or the `.git` of a clone). Use a full copy
  of the history, with the commits the studies pinned: an object or a pinned commit the store lacks is reported as
  such and is never fetched, and the answers that would rest on it are then indeterminate.
- A clean checkout: `--checkout PATH`. It is refused if it has any change or untracked file, and its working files
  are not what is read.
- To fetch one public revision on request (the only command that uses the network):

```
python -m walletwall_quantum.gec acquire --store STORE.git \
    --url https://github.com/Wallet-Wall/walletwall-vault.git --revision COMMIT_OR_BRANCH
```

It prints the full commit identifier it stored. Use that identifier from here on, not the branch name. A store made
this way holds that revision and its history. A study whose pinned commit is not in that history (the revision is
older than the pin, or on another branch) is answered as indeterminate until its pinned commit is in the store too:
run the same command once for each commit identifier the report names as not in the store, or use a full clone.

## 3. Evaluate

```
python -m walletwall_quantum.gec evaluate --store STORE.git --revision COMMIT --out report.json
python -m walletwall_quantum.gec summary report.json
```

One line per study is printed with five separate answers and a standing. Add `--study ID` (repeatable) to report
one study alone. To keep what was read apart from what was concluded, use `observe ... --out observation.json` and
then `evaluate --observation observation.json`: the second step is offline and gives the same bytes every time.

## 4. Read the answers

| If you see | It means | Do |
|---|---|---|
| IDENTICAL, CURRENT, NO_ACTION | every byte the study pinned is at this revision | nothing |
| CHANGED sources, TARGETED_REVALIDATION | some unit's contract, fixture, compiler configuration or verifier input differs; the summary names the unit | run that study's plan again for the unit named, against the new bytes, as a new study |
| FULL_REVALIDATION | every closure of the study is reached (often because the verifier changed) | run the study again as a new study |
| TARGETED_REVALIDATION with every source IDENTICAL | a recorded measurement the harness compares with differs | run the study's comparison again against the new record |
| CHANGED documents only, DOCUMENTATION_REVIEW | a README or coverage document differs, a quoted sentence is gone, or a document was added beside them | read the listed documents and quotations against the study's record |
| NO_ACTION with standing SUPERSEDED | a later study that follows this one measured the bytes now present | nothing; the earlier study stays an observation of its own revision |
| MANUAL_REVIEW, or standing INDETERMINATE | something could not be known: a missing commit, a missing or moved file, an object the store lacks, a moved branch, evidence that does not verify, records that were never reproduced | read the reason codes; never treat as applicable |

A comment-only edit to a contract is reported as CHANGED on purpose: the deployed code's hash changes with it.

## 5. Keep or check a report

```
python -m walletwall_quantum.gec verify-report report.json                    # offline: recompute from what it holds
python -m walletwall_quantum.gec verify-report report.json --store STORE.git  # and read the revision again
```

A report is refused as stale when the inventory, the tool version or the standing of a sealed package has changed
since it was made, or when the name it was asked for now denotes another commit.

## 6. If a study was run again

After running a study with the harness commands of `evm/README.md`, compare what the run wrote with the sealed
records and hand the comparison to the evaluation:

```
python -m walletwall_quantum.gec execution --lab-commit COMMIT --run STUDY_ID=RUN_DIRECTORY --out execution.json
python -m walletwall_quantum.gec evaluate --store STORE.git --revision COMMIT --execution execution.json --out report.json
```

The reproduction status is then REPRODUCED for that study, instead of PREVIOUSLY_REPRODUCED from the sealed records.
The tool does not run anything itself: it takes the record as supplied, and accepts it only if it covers every
record a run writes and names the sealed package and the harness files the inventory lists.

## 7. Recomputing a sealed report later

A sealed package holds the inventory and the integrity results it was made from. To recompute its reports after the
laboratory has changed, name them, so that the laboratory's present state does not enter:

```
P=evidence/gen2-evidence-continuity-01
python -m walletwall_quantum.gec --inventory $P/inputs/inventory.json --integrity $P/records/integrity.json \
    cases --cases $P/inputs/cases.json --observations $P/records/observations --out OUT
```

## 8. When the laboratory adds a study

Add it to `experiments/gec01/definitions.json`, rebuild the inventory (`python -m walletwall_quantum.gec inventory`),
and commit both. A pinned path that no rule classifies stops the build until a rule says what kind of input it is.
