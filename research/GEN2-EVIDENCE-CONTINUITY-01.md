# Gen-2 evidence continuity 01 (R-47)

| | |
|---|---|
| Status | Research infrastructure and its first sealed run. Not an audit, not an admission, not a statement that any contract is fit for use. No admission status is changed by it: the Vault records the Generation-2 closures as `GEN2_NOT_ADMITTED`, experimental and not admitted, and that stands. |
| Question | Given one immutable revision of the Vault repository, which of the six sealed Gen-2 conformance studies still describe the bytes at that revision, which describe bytes that have since changed, and what follows for each, without reconstructing the history of any pull request by hand? |
| Evidence | `evidence/gen2-evidence-continuity-01`, identity `fff9d45a9e1385a1f40b2c6be7f1a44e3556dfaec9c6dbf636fd128789bfabf1795530525d615774cc44973158f23d4109f45c709402ca146987c4bda3441d8d`, produced from commit `130d32ab500635033c1432702caa17e10570dd38` |
| Tables | `research/gen2-evidence-continuity-01-results.md` (generated from the package; every figure below is in it) |
| Handoff | `research/gen2-evidence-continuity-01-handoff.md`; operator steps in `research/gen2-evidence-continuity-01-runbook.md` |
| Code | `python/walletwall_quantum/gec/`, `tools/gec_report.py`, `tools/gec_mutants.py`, `experiments/gec01/` |

## 1. What this is, and what it is not

The six Gen-2 conformance studies each pinned the Vault files they read by SHA-512, under a commit. Vault branches
were then merged forward, restacked, corrected and integrated, and each movement raised the same question by hand: is
the evidence still about these bytes? This increment makes the answer mechanical. It adds a dependency inventory of
the six studies, a checker that compares an inventory with one revision of a local Git object store, and a sealed
run of the checker on eleven revisions of the Vault's real history.

It measures nothing new about the Vault. No contract is compiled, deployed or called by the checker, and nothing
obtained from the Vault repository is executed in order to compare it. The six studies were run again once, each
from its own pinned commits, as a check that the laboratory still reproduces them; nothing was run against a later
revision. A statement here that a study "applies" means that the bytes it pinned are the bytes at the revision
named. It never means that the contract is correct.

Two rules are built in and tested. A different commit identifier alone never makes a study need re-execution: only a
different byte at a path the study depends on does. And a sealed package that verifies is never, by that alone,
evidence about a newer implementation: the comparison with the newer bytes has to be made and has to come out equal.

## 2. The baseline, verified

Read from the public repositories before anything was compared, and again before sealing.

- **Laboratory.** Main at `36deb2e6c1dc7357202bb16a160a7c754373f712`. The six studies are merged under these names
  and pull requests: GEN2-VERIFIER-CONFORMANCE-01 (24), GEN2-GUARDIAN-CONFORMANCE-01 (25), GEN2-STATEFUL-CONFORMANCE-01
  (26), GEN2-STATEFUL-CONFORMANCE-02 (27), GEN2-STATEFUL-CONFORMANCE-03 (28), GEN2-VERIFIER-CONFORMANCE-02 (29).
  Open pull request 23 is not part of this work and was not touched.
- **Vault, as first read.** Main at `9b3084f7a8911a01d34c44b74f5bc42e6fc902ea`, version 0.13.66, the merge of
  pull request 266; the kernel directory `prototype/vnext-kernel` is tree `0f7793469d3148fc2cf367e9836bb8af8c5cc2db`
  there. These are the starting references this work was given, and they held.
- **Vault, as it then moved.** While this work was in progress the Vault published and merged pull request 268
  (branch `prototype/vnext-gen2-assurance-02`): head `df62c99d78363ffef5e0d990fb0b03d566fe83d7`, merged as
  `abe413870b9d1dc3df5f42ef4332b0188a222a3a`, version 0.13.67. Both commits were fetched and are evaluated below;
  the outcome expected at each was written into the cases file, from that pull request's description, before the
  checker was run on them.

## 3. The inventory (Derived)

`experiments/gec01/inventory.json` is built by `python -m walletwall_quantum.gec inventory` and must be the file
the repository gives when built again (a test and a step of the hosted verification check that).

**Where each fact comes from.** A study's upstream inputs are read from the pin lock and the plan inside its own
sealed package, not from the committed copies: those are the inputs the measurement was made under. Its toolchain
and the digests of the laboratory files it used come from the package's environment record; its reproductions from
its own package and from every later package that ran it again; the study it follows, if any, from its plan. What no
record states is in the hand-written `experiments/gec01/definitions.json`: the pull request and roadmap item of each
study, where its documents are committed, and the rules that say what kind of input a path is. A pinned path that no
rule classifies stops the build.

**Five categories**, kept apart because a change in each means something different. What the harness does with a
file decides its category, and it is not the same for all of them:

1. *Executable implementation inputs.* Compiled and deployed from the Vault's copy: the closure contracts and mock
   assets, the fixtures, and the verifier's vendored Solidity sources. Compared, byte for byte or up to line endings,
   with the upstream copy that is the one deployed or run: the Keccak helper's bytecode and the key-expansion
   modules.
2. *Compilation and execution inputs.* Read and compared with the laboratory's own build: the verifier's source pin
   list and the Vault's build record. Hashed only: each closure's compiler configuration (the compiler and settings
   the laboratory uses come from the study's plan). On the laboratory side, the compilers each package records.
3. *Measurement and harness inputs*: the harness is one program for the six studies. Its first-party files are found
   by following the imports of its entry points, not by listing a directory, together with the files it reads by
   name, the lockfiles and the crates the native implementations are built from.
4. *Documentary and interpretive inputs.* Read by people and quoted: the READMEs and the coverage documents. Parsed
   and compared with what the harness measures: the Vault's recorded measurements. A changed measurement record is
   therefore more than a document to read again: the comparison has to be made again, and the checker says so.
5. *Historical regression controls*: the sealed baseline every study replays, the study a later one follows, and
   every sealed run of one study inside a later one.

**Units.** A study is not one measurement. Its inputs are grouped by the directories its plan names: each closure, the
verifier, and the documents. A closure depends on the verifier it calls. An answer is given for each unit, so that a
change to one closure does not put a study's other closure in question, and a change to the verifier reaches every
closure that calls it.

**Completeness is checked, not assumed.** The harness's own test asserts that each pin lock lists exactly the files
the harness reads. The checker adds the one thing that list cannot show: every import of every pinned Solidity file
must resolve, beside the importer or through the harness's remappings, to a file the same study pins at the same
commit. The closures import nothing; the verifier's imports all resolve inside its lock. An import that did not would
make the study's source answer indeterminate.

## 4. The checker (method)

**Reading and judging are separate.** `observe` reads one revision from a Git object store with plumbing commands
only (no checkout, no index, no hooks, no replacement objects, no transport, nothing from a working tree, so
line-ending conversion cannot change a byte) and writes an observation: the commit a name resolved to before reading
and again after, and, for every path of the inventory, the object and the SHA-512 at the target and at each pinned
commit the store holds. `evaluate` is a pure function of an inventory, an observation, the integrity results and,
optionally, a record of runs made now. A report holds the observation it was made from, so anyone can recompute it
offline; the hosted verification does exactly that with the sealed observations and needs no Vault source and no
network.

**Five answers per study, never one colour**, each with reason codes:

| Dimension | Values | What it says |
|---|---|---|
| Historical evidence integrity | VERIFIED, FAILED, UNAVAILABLE | whether the sealed package still verifies against the identities recorded for it |
| Upstream source applicability | IDENTICAL, CHANGED, INDETERMINATE | whether the inputs that are compiled or run are the bytes that were evaluated |
| Documentation correspondence | CURRENT, CHANGED, INDETERMINATE | whether the documents an interpretation rests on are the bytes that were read |
| Reproduction status | REPRODUCED, PREVIOUSLY_REPRODUCED, NOT_RUN, FAILED, UNAVAILABLE | whether a run record supplied with this evaluation reproduces the sealed records, whether they were reproduced earlier, or never |
| Recommended disposition | NO_ACTION, DOCUMENTATION_REVIEW, TARGETED_REVALIDATION, FULL_REVALIDATION, MANUAL_REVIEW | what follows |

An unknown, unreadable or uncovered input gives no affirmative answer: a target that cannot be resolved, a name that
denotes another commit after reading than before, a pinned commit the store does not hold, a recorded digest that is
not the pinned file's, a path the pinned commit lacks, an object the store names and does not hold (at the target or
at a pinned commit), an object that is not a file, a source whose imports were not read, a study with no source
input on record and an incomplete inventory each make the answer INDETERMINATE and the disposition MANUAL_REVIEW,
and no unit of such a study is called identical. A study has an affirmative standing only when it is itself
established (its sealed evidence verifies and its records were reproduced) and none of its answers is indeterminate;
otherwise the standing is indeterminate and no behaviour is called observed. VERIFIED is never taken on a result's
word; it needs checks, and every one must hold. When the sealed evidence does not verify, no reproduction of it is
counted either. The rule behind all of these is one: an answer is never more affirmative with something withheld
than with it present. It has a cost that is accepted. When a pinned commit is not in the store, the digests at the
target are still compared and stay in the report, but no answer is drawn from them, even where they are the recorded
ones.

**Three identities are kept apart for each unit.** *Source identity* is compared, byte for byte, by SHA-512.
*Artifact identity* is only expected: identical sources under the recorded compiler and settings are expected to
give identical code, and a changed contract or helper different code, but the checker compiles nothing; a changed
configuration or record, or a file that is gone, predicts nothing about the artifact and is reported as unknown.
*Behaviour* is "observed on identical inputs" when the unit and everything it calls are unchanged and the study is
established, and "not observed for these inputs" when something changed; it is never inferred for changed bytes.

**How a change is classed.** Every path that differs between a pinned commit and the target is listed and classed:
a recorded input (by its kind), or a path outside every study's dependency set (test, contract source, compiler
configuration, dependency or lockfile, build or measurement record, documentation, continuous integration, other).
Equal tree objects are used as a fast path for the list: two commits with the same tree differ in nothing, and no
list is made. The dependencies themselves are always compared exactly, file by file, against the SHA-512 the lock
records, whatever the trees say.

- A change outside every dependency set disturbs no study. A version bump, a changed lockfile at the repository's
  root and a test file inside a closure's directory are all of this kind.
- *A comment-only edit to Solidity is never harmless.* The compiler's metadata commits to the source text, so the
  deployed code's hash changes, and that hash is named in every authorization message of these closures. The
  checker can tell that two versions differ only in comments and spacing, and reports it as such; the unit is still
  CHANGED and its revalidation is still due. The laboratory has measured the mechanism itself: in Gen-2 verifier
  conformance 01 the Vault's vendored verifier sources differ from the upstream's in line endings only, and the
  two builds have different runtime code that is identical once the compiler's metadata tail is set aside.
- A changed measurement record asks for the comparison to be made again, even when every source is the recorded
  bytes: the harness parses these records and checks what it measures against them.
- A file missing at the target is a matter for a person, and so is a file found at another path: the bytes may be
  the same, but the harness would not find them. A missing file is called removed only when the target descends
  from the pinned commit; on another line of history, or where the relation is not known, it is absent.
- A document added beside the documents a study read asks for a documentation review even when every document read
  is unchanged; a contract added beside the contracts measured is noted and changes no answer.

**Superseded is not wrong.** A study whose inputs changed remains a true observation of the revision it pinned. When
a later study names it as the study it follows (its plan says so) and pins the bytes now at the target, the earlier
study's changed unit is reported as measured again by the later one, and nothing more is asked of it. The later
study stands in only if it is itself established: its own sealed evidence verifies, its own inventory is complete
and its own records were reproduced. It stands in for a unit only if what it measured there is what the target
holds: the unit's sources and the sources of every unit its own measurement called. A chain of followers passes only
through studies that are established. Two things are kept apart, because the Vault's history separated them within
the hour: whether the *sources* were measured again, which is settled unit by unit, and whether a *document* was
read again, which is settled file by file (a measurement record only by a follower that measured that unit; a
follower's row that is itself in doubt settles nothing). A later study that is merely about the same bytes, without
naming the earlier one, supersedes nothing: the matrix says that another study measured these bytes, and that
whether it covers the earlier study's observations is a research judgment.

**Reproduction earlier, or with a run record.** Without anything further the sealed reproductions speak
(PREVIOUSLY_REPRODUCED): a study's own two runs at sealing and every later package that ran it again and names its
identity. A run record handed to the evaluation changes that to REPRODUCED only when its records are byte-identical
to the sealed ones, it covers every record a run writes, and it names the sealed package's identity and the harness
set the inventory lists; an inventory that does not say what a run is accepts no record. The checker runs nothing
itself and cannot know more of a run than its record says, so a record is taken as supplied. The reports of the
sealed package are evaluated without one.

**A report can go stale, and says so.** `verify-report` recomputes a report from what it holds and refuses it when
the inventory, the tool version or the standing of any study's sealed evidence has changed since (not only of the
studies it reports: what a report says of one study can rest on another); given a store, it reads the revision
again and reports a name that now denotes another commit.

**What is identified, and how.** Every new identity is a SHA-512. A Vault file is hashed as the bytes Git stores for
it at a commit: the object is read directly, with no working tree, no line-ending conversion and no filter. The
records this increment writes (the inventory, the observations, the reports and the matrix) are JSON in one
canonical form: keys sorted, no spacing between tokens, ASCII only, every number written as a string, one line feed
at the end; the same content is therefore the same bytes on any machine, and the inventory's identity is the
SHA-512 of those bytes. A report names the repository, the full commit identifier the revision resolved to and its
tree, the tool and its version, the inventory's SHA-512 and version, and the direction of the comparison (from each
study's pinned commit to the target). Identities that already exist are used exactly as recorded and are not
restated in another scheme: each package's manifest identity and SHA-512 sums, the digests the packages record for
their compilers, and Git's own object identifiers. No date, host name, user name or local path enters an
observation, a report or the matrix. The package's environment record follows the laboratory's convention (tool
versions and the time of the sealing run, in UTC); it describes the run, and no report is computed from it.

## 5. Results (Measured)

All figures are in the tables. The eleven revisions, and what every study is expected to be at each, are in
`experiments/gec01/cases.json`, and the sealing run fails if one cell differs; every cell was as declared. How far
those declarations were predictions differs. For the nine revisions up to the main integration commit they were
written after exploratory runs of the checker, and checked against what the studies' records and the Vault's history
say changed. For the two revisions of pull request 268 they were written from that pull request's description
before the checker was run on them.

### 5.1 The sealed packages and their reproduction

All six sealed packages verify against the identities recorded for them, and the laboratory inputs each package
records are the files the repository holds. Run again with this commit's code, each from its own pinned commits, the
six studies gave seven records each, all byte-identical to the sealed ones (section 4 of the tables). The reports
of this package are evaluated without that run record, so their reproduction status is the sealed one; handing the
record in changes that status to REPRODUCED and nothing else.

### 5.2 Case A: a branch that moved without changing

Vault pull request 267 was read at `0d4f5336` (pinned by Gen-2 stateful conformance 03), at `24ec370d` after its
first merge of main (pinned by Gen-2 verifier conformance 02) and at its final head `3c15903f`. The three are one
content class: every path any study pins holds the same bytes at each. Every study has the same five answers at all
three. The two studies that pinned this content are IDENTICAL and CURRENT at each, including the one whose pinned
commit is a later merge than the revision evaluated.

### 5.3 Case B: an implementation that changed

At the earlier delayed-recovery revision `829f7fa1` the three studies that pinned it are IDENTICAL and CURRENT. At
the revised implementation the delayed recovery closure's contract differs in code, with its README and its
measurement record; the guardian closure's contract is the same bytes and only its README differs. So for the
studies of pull requests 25 and 26 the checker asks for a targeted revalidation of the recovery closure and leaves
the guardian closure's source answer alone. For the study of pull request 27 it asks for nothing: the study of pull
request 28 names it as the study it follows and pins the revised bytes, so the earlier study is reported as
superseded, and remains what it was, an observation of the earlier revision. The reverse direction holds as well: at
the earlier revision the later study is the one that is CHANGED.

### 5.4 Case C: integration

The final integration head of pull request 266 (`662fad17`) and the main integration commit (`9b3084f7`) are in the
same content class as the three revisions of pull request 267. The checker therefore reports integration history,
not an implementation change: same answers, no action for the two studies that pinned this content. Between each
pinned commit and these revisions well over a hundred other paths differ, none of them an input of any study.

### 5.5 Case D: the assurance documentation

Pull request 268 says that it changes documents and tests and no contract, and that of the 55 files the two latest
pin locks hold, 49 are byte-identical at its head. The checker, which reads none of that description, finds the
same: at `df62c99d` and at main `abe41387` every executable and compilation input of the studies of pull requests 28
and 29 is IDENTICAL; six pinned entries differ, which are five documents, one of them pinned by both studies; and
one new disposition document lies beside the documents those studies read. The answer for both studies is a
documentation review, not a revalidation.

The quotations make the review concrete. Of the 22 sentences Gen-2 stateful conformance 03 quotes, one is no longer
as recorded: the study recorded that a sentence was *absent* from the delayed recovery closure's README, and it is
now present, which is the correction that study's handoff asked about. Of the 30 sentences Gen-2 verifier
conformance 02 quotes, six are no longer found as quoted: five were reworded by the corrections and are not in the
text at all, and one is still in the text but no longer on one line. Whether each change settles a finding is for
a person to read; the checker says only which sentences to read.

The study of pull request 27 shows why sources and documents are judged apart: its contract is still superseded by
the study of pull request 28, whose contract is unchanged, but that study's documents have now changed too, so the
READMEs the earlier one pinned are no longer read again by anyone, while the measurement record it pinned is. Its
disposition is a documentation review.

### 5.6 A comment-only change, in real history

At every revision from the guardian closure's pin onwards, the credential closure's contract that Gen-2 verifier
conformance 01 pinned differs from the recorded bytes in comments and spacing only; its README and its measurement
record differ as well. No later study measured that closure. The disposition is a targeted revalidation of the
credential closure: the code that study observed is expected not to be, by its hash, the code the repository's
sources now give, although no statement of the contract changed (nothing was compiled here to confirm it). This is
the condition roadmap item R-41 was written for: that study's evidence now describes other bytes than the
repository holds for that closure. At its own pinned commit the study is IDENTICAL, and the commit that could not
be fetched by a third party when the study was sealed is now in the public history with every file at its recorded
digest.

### 5.7 The controls

The checker's own tests are fixtures (a small repository made with git, never Vault source) in which one thing is
changed at a time: identical files under another commit, a merge with identical content, an unrelated edit and a
version bump, one changed byte, a comment-only edit, a changed compiler setting, a changed import, a changed
document, a missing file, a rename, a missing commit, a wrong recorded digest, an incomplete inventory, a modified
record of a sealed package, a package sealed again after modification, a changed harness file, a stale report and a
revision that moves during the evaluation. Each names the check that must notice, and the positive controls show
that the study not concerned is left alone.

Wrong versions of the checker were then made mechanically, each by one change of one of ten kinds to a module that
decides something (the command line and the text rendering are left out), and run against those tests (section 12
of the tables). No mutant reorders the branches of the disposition; the tests of their order are written by hand.
In development, before the sealed run, the first such run found a large number of wrong versions that no test
noticed (mostly answers and reason codes nothing asserted); the tests written in reply found one real fault, in how
the harness's Python imports were followed, and prompted one rule to be made exact. In the sealed run each
remaining survivor is listed with its reason in `experiments/gec01/mutation-justifications.json`.

## 6. The seven questions

- **Which studies remain historically verified?** All six.
- **Which observations remain applicable to the integrated Vault tree?** At main `abe41387`: every source
  observation of the studies of pull requests 28 and 29; the guardian closure's and the verifier's source
  observations of the studies of pull requests 25, 26 and 27; the spend closure's and the verifier's of the study of
  pull request 24. The verifier's vendored sources and build record are the recorded bytes for all six.
- **Which studies describe superseded behaviour?** The delayed recovery closure as the studies of pull requests 25,
  26 and 27 observed it. For the third of these a later study that follows it measured the revised contract; for the
  first two, another study measured those bytes and whether it covers them is a research judgment.
- **Which dependencies require further investigation?** The credential closure (changed in comments only, never
  measured again); the recovery closure for the two studies no later study follows; the documents and quotations of
  the two latest studies after the assurance corrections; and the items of section 8. A study has one disposition,
  the most demanding one, and it can hide a lesser matter: where a revalidation is asked, documents of the study's
  other units differ too (the spend closure's README for the study of pull request 24; the guardian closure's README
  for those of pull requests 25 and 26). The reports list them under the documents still to be read.
- **What future changes require revalidation?** Any byte of a pinned contract, fixture, vendored verifier source,
  helper or key-expansion module, comments included; a closure's compiler configuration; the verifier's pin list or
  build record; and, for the comparison only, a recorded measurement the harness compares with. A change to the
  verifier reaches every closure.
- **What future changes require documentation review only?** A changed README or coverage document that a study
  pins, a quoted sentence that no longer stands, and a document added beside them, when no source input and no
  recorded measurement changed.
- **What can be established without re-running an experiment?** That the bytes are the same or which bytes are not;
  that the sealed packages verify; which units a change reaches; which later study measured the bytes now present;
  which quoted sentences are gone. Not established without a run: what changed code does, or whether changed
  sources compile to other code.

## 7. What this does and does not show

It shows which bytes are equal. It does not show that equal bytes behave correctly, nor that changed bytes behave
differently. Artifact identity is expected, not observed. The checker's dispositions are recommendations derived by
fixed rules; none of them is a decision of the Vault's, and none admits or rejects anything.

## 8. Limitations and the provenance gaps that remain

1. **Producing commits are not on main.** Each study was merged as one squashed commit. The commit that produced a
   package is therefore not an ancestor of main; it is reachable through its pull request's head, which the hosting
   service keeps. The sealing run verified each one there (section 13 of the tables). A tag on each producing commit
   would close this.
2. **The sealing pipeline is not in the repository.** As for the earlier studies, the scripts that ran the suite,
   the mutation run, the re-runs and the assembly, and that wrote the verification records, are kept by the
   laboratory and are not published; the package holds their results, and the commands of section 11 recompute what
   can be recomputed.
3. **The harness set is found statically.** A file the harness opened by a path computed at run time would not be
   found by following imports. The files it reads by name are listed by hand, and an untracked file that matches a
   listed pattern would be picked up from a working tree.
4. **Third-party packages are pinned, not kept.** The npm and Python packages are fixed by lockfiles with digests;
   their availability depends on the registries. Interpreters are identified by the version each package records;
   only the Solidity compilers carry digests.
5. **The harness's npm lockfile descends from an older Vault commit**, as `evm/lock-source.json` records. It is the
   laboratory's own toolchain, not an input read from a pinned commit, so a changed Vault lockfile disturbs no
   study; but the Vault's own measurement records are then made by other package versions than the laboratory's.
6. **The verifier's upstream** is pinned by commit and SHA-512; the Vault's vendored copies are what the checker
   compares. The upstream repository's continued availability is outside the laboratory's control.
7. **Identities are integrity, not authenticity.** A package's identity shows that its files are the ones its
   manifest lists. Nothing is signed. A package sealed again after a change is noticed because the inventory, the
   research record and the later packages that ran the study name the earlier identity; someone who rewrote all of
   those in one tree would not be noticed by this tool.
8. **The evaluation trusts the inventory it is given.** `inventory --check` is the step that ties an inventory to
   the repository; an evaluation with a hand-edited inventory is an evaluation of that inventory.
9. **Quotations are matched as exact bytes on one line.** A sentence that was re-wrapped reads as gone; the record
   above tells the two apart by hand.
10. **The definitions file is hand-written**: path roles, pull request numbers and merge commits. Tests compare the
    roles with what the harness and the plans name; the rest is review.
11. **Succession is only what a plan declares.** Two studies are otherwise unrelated to the checker, however alike.
12. **Comment-only detection is textual and conservative, and says nothing about compiled code.** Spacing between
    operators reads as a code change. A comment can carry an instruction to the compiler; none of the four lines
    that differ in the credential closure does (they correct byte counts in its documentation comments).
13. **A unit is a directory.** A directory that one study pins at two commits with different bytes could never be
    identical at one revision; the one such case here (the verifier, pinned twice by the first study) holds the same
    bytes at both.
14. **Git object identifiers are used for listing changes and finding moved files**; every dependency comparison is
    by SHA-512 of the bytes.
15. **Partial and shallow stores.** An object a store names and does not hold is reported as unreadable or missing
    and is never fetched: every read runs with an empty list of allowed transports, which a store's own configuration
    cannot widen (measured against a real partial store with git 2.43, with a control in which plain git does fetch
    the object). The answers are then indeterminate, not wrong, and a full copy of the history is what the runbook
    asks for. In a shallow store, two commits whose connecting history is cut read as diverged; that relation is a
    label, and the only thing that rests on it is which of two reasons a missing file is given, both for a person.
16. **One platform.** The evidence was produced on Linux; the hosted verification runs on Linux. Nothing was
    measured on Windows.
17. **Git only.** Submodules and large-file pointers are not followed; a path that holds a link to another
    repository is reported as unreadable.

## 9. Open questions

- Whether the studies of pull requests 25 and 26 should be declared as followed by a later study, or revalidated
  against the revised recovery closure, is a research judgment not made here.
- Whether the credential closure is to be measured again at its present bytes.
- Whether each producing commit should be tagged.

## 10. Independent review and dispositions

Two independent AI reviews were made before sealing, each by a reviewer with no part in the work. They are
independent AI reviews, not an external audit.

**First review.** It read the brief, the code, the tests, the documents and a development run, and checked the
conclusions against the Vault's history itself.

It confirmed the conclusions of section 5 against the history: the content classes, what differs between the two
recovery revisions, that the credential closure differs in four documentation comments and nothing else, what pull
request 268 changed, the counts 55, 49, 6 and 5, and which quotations no longer stand. It returned twelve findings,
three of them high. All were accepted. None changed the source answer, the document answer, the disposition or
the standing of any study at any of the eleven revisions; they changed what the checker says when evidence does
not verify, when an input cannot be read, and how a run made now is counted.

| # | Severity | Finding | Disposition |
|---|---|---|---|
| 1 | High | A study was reported as superseded by a later study that was itself not established: its inventory incomplete, or its records not reproduced | Fixed. A follower stands in only if its evidence verifies, its inventory is complete and its records were reproduced; a test for each |
| 2 | High | A study whose sealed evidence did not verify still had the standing "applicable", and its behaviour was called observed | Fixed. The standing is indeterminate and the behaviour unknown unless the evidence verifies |
| 3 | High | A report on one study passed re-verification after the study it rested on had stopped verifying | Fixed. The standing of every study's evidence is compared, not only of the studies reported |
| 4 | Medium | The sealed package's tests and the hosted step compared it with the laboratory's present inventory and harness files, so the next study or dependency change would have broken them | Fixed. Sealed reports are recomputed from the package's own inventory and integrity results, and a report no longer carries what an integrity result says of harness files |
| 5 | Medium | A laboratory file that was gone made every package's evidence unavailable | Fixed. The harness checks stand apart from the evidence checks |
| 6 | Medium | "Offline and never written" did not hold for a partial store, where git fetches a missing object on demand; a checkout's file-system monitor could be started; the caller's environment could point git elsewhere | Fixed. No transport and no fetch on demand on the read path, the monitor is off, the redirecting variables are removed, and an object the store lacks is unreadable instead of stopping the run. Section 8 names partial and shallow stores |
| 7 | Medium | "Reproduced during this evaluation" was bound to nothing, and the hosted step would have repeated it from a sealed file on every run | Fixed. A run record must cover every record a run writes and is described as supplied; the sealed reports are evaluated without it |
| 8 | Medium | Measurement records are parsed and compared by the harness, not only read; and a changed configuration was said to give different code | Fixed. A changed measurement record asks for the comparison to be made again; the artifact expectation follows the kind of input; section 3 says what the harness does with each kind; the test of the categories reads the harness and the plans |
| 9 | Medium | Sentences that said more than was established: six quotations "no longer on one line" (five were reworded); a code hash that "differs" (nothing was compiled); outcomes "declared beforehand" (true of two revisions of eleven); "every" wrong version; a restack listed as measured; document changes hidden behind a revalidation | Reworded in the record, the handoff, the runbook and the other documents; the reports list the documents still to be read |
| 10 | Medium | A quotation from a file the study does not pin could stop standing with no action asked | Fixed. Such a quotation is refused when the inventory is built, and a quotation that no longer stands is an open matter |
| 11 | Medium | VERIFIED was taken on a result's word; reproductions and a follower's identity were compared with the inventory itself | Fixed. VERIFIED needs checks, all holding; reproductions and identities are read again from the packages; a later run must name this package's identity |
| 12 | Low | Two tool modules missing from the harness set; a comment that ends at a carriage return; text decoded lossily; matrix fields keyed by path alone; the exit code on a revision that cannot be read; two table labels; a missing date | Fixed, or stated in section 8 |

The review could not check the sealed package, which did not exist yet; it did not run the suite or the mutation
runner; and it reasoned about git's behaviour on partial stores without running it.

**Second review.** A second reviewer was then given the committed code and the table above and asked whether each
fix holds and whether the fixes opened a new way to an affirmative answer. It confirmed the three high fixes by
tracing the code and by running the evaluation in memory on inputs it built, and named the test that fails without
each. It returned further findings, one of them high, all of one kind: an affirmative answer that still rested on
something not known. All were accepted. For each a test was written first and seen to fail.

| # | Severity | Finding | Disposition |
|---|---|---|---|
| N1 | High | A pinned object that the store names and does not hold was taken to hold the recorded digest, so a wrong recorded digest could read IDENTICAL from a partial store | Fixed. Such a pin is unreadable and the answer indeterminate |
| N2 | Medium | A later study stood in for an earlier one although the verifier its own measurement called had changed since | Fixed. A follower stands in for a unit only if that unit and everything the follower's unit calls are the target's bytes |
| N3 | Medium | Succession passed through a study in between that was itself not established | Fixed. A chain passes only through established studies |
| N4 | Medium | The units of a study with an incomplete inventory were still called identical, with behaviour observed | Fixed. Indeterminate, and unknown |
| N5 | Medium | A follower's row that was itself in doubt, or a measurement record a follower pinned without measuring that unit, settled the earlier study | Fixed. Neither settles anything |
| N6 | Low | A reproduction was counted for evidence that did not verify | Fixed. Unavailable |
| N7 | Low | Defaults that failed open: imports that were not read, a reproduction that does not say which package it is of, an inventory that does not say what a run is, the exit status of `integrity` given a recorded result | Fixed. Each now fails closed |
| N8 | Low | Revisions with an unreadable input were grouped as the same content | Fixed. Such a revision is in a group of its own |
| - | Answers to questions put to it | The standing could be affirmative with a failed reproduction or an unreadable document; a store's own configuration could re-allow a transport that the read path had switched off; ancestry that git could not decide read as a divergence; quoted documents were decoded lossily | Fixed. The standing needs established evidence and no indeterminate answer; reads run with an empty list of allowed transports, measured against a real partial store; such ancestry is unknown; quotations are matched as bytes |

**Third check.** The same reviewer was then given those fixes. It found every one resolved or partly resolved, no
new way to an affirmative answer opened by them, and no clean case made wrongly negative. What it named as still
open was older and of the same kind, and was fixed in the same way, a test first:

| # | Severity | Finding | Disposition |
|---|---|---|---|
| F1 | Medium | With a pinned commit that the store does not hold, the digests alone still gave IDENTICAL, and a later study pinned at such a commit could stand in for an earlier one | Fixed. Nothing is concluded from a pin whose commit is not in the store: the answers are indeterminate, and such a study stands in for nothing |
| F2 | Low | An entry naming a unit its study does not have stopped the evaluation with an error when a follower held that file | Fixed. It settles nothing and stops nothing |
| F3 | Low | Revisions were compared only at the paths an observation held, so observations made of fewer paths could be grouped as the same content | Fixed. Every path of the inventory is compared, and one not observed equals nothing |
| F4 | Low | The matrix named a study as having measured the bytes at the target on the digest alone, even with its evidence failed or its own pin in doubt | Fixed. Only an established study whose pin is not in doubt is named |
| F5 | Low | A missing file was called removed where the relation of the two commits was not known | Fixed. Absent; a shallow store's cut history is named in section 8 |

Neither later review ran the test suite; both reasoned about transports without running git, and that part was
measured here afterwards. The fixes of the second review and of the third check changed no byte of the
observations, the reports or the matrix of the eleven revisions: they concern inputs that are unknown or studies
that are not established, and none of the eleven has one. A first sealing run, made before the second review
returned, was discarded and is not published; the package was sealed again from the corrected producing commit,
after the whole suite and a full mutation run. Three rounds each found something. That is a reason to read these
as reviews by a model of the code as it then was, and not as assurance that nothing of the kind remains.

## 11. Evidence and reproduction

The package was assembled from one pipeline run on a clean checkout of the producing commit: the whole test suite;
the inventory against the repository; the six sealed packages against their recorded identities; the mutation run;
the six studies run again; the eleven revisions evaluated twice from the object store in separate processes and a
third time offline from the first run's observations, each file compared byte for byte; the same observations
evaluated once more with the run record of the six studies handed in (which changes the reproduction status to
REPRODUCED and nothing else); and the last revision observed from a store the tool acquired itself, which gave the
same observation byte for byte. The six conformance packages and every other package in the repository are
unchanged.

To check the package offline, with no Vault source:

```
python -m walletwall_quantum.gec inventory --check
python -m walletwall_quantum.gec integrity
P=evidence/gen2-evidence-continuity-01
python -m walletwall_quantum.gec --inventory $P/inputs/inventory.json --integrity $P/records/integrity.json \
    cases --cases $P/inputs/cases.json --observations $P/records/observations --out OUT
python -I tools/gec_report.py evidence/gen2-evidence-continuity-01 research/gen2-evidence-continuity-01-results.md --check
```

The first two commands check the laboratory as it is now. The third recomputes the sealed reports from the
package's own sealed inputs, so it does not depend on what the laboratory has added since; the files written to
`OUT` must be the package's `records` (all but the run record), byte for byte.
