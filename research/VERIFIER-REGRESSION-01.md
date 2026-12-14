# Verifier regression 01 (R-31)

| | |
|---|---|
| Status | Published research record, for independent review. Nothing here is a production security claim, and no verifier is selected, admitted or recommended. |
| Question | Can the re-run of an on-chain verifier study on every new verifier or battery release (R-31) be a reusable, independently verifiable regression framework rather than another one-off measurement, and what does it find when newer builds of the measured ML-DSA verifiers are compared with the sealed EVM ML-DSA conformance 01 baseline? |
| Done | A versioned framework (`python/walletwall_quantum/vreg`, `evm/src/vreg.mjs`, `experiments/vr01`): suites of pinned verifier builds, a sealed baseline read only after its check, a replay that must reproduce the sealed records, ten observation classes and eight regression classes applied alike to battery cases and binding inputs, a comparison of each candidate with its predecessor, an append-only fixture register, a gas-boundary sweep, a deliberately defective control for every regression class credited only with what it changed, an independent recount in a second language and a release-change detector that is not scheduled. Its first suite: the ZKNOX ML-DSA-65 and ML-DSA-87 verifiers at two newer revisions of the vendor's branch perf/dot-kernels, against the baseline's own builds, on the baseline's 481 cases and its binding inputs. A review of the primary sources for changes since the pinned revisions. |
| Not done | No other verifier was run again or added (the baseline's second verifier is unchanged upstream; the runner reads one upstream repository per suite), and the vendor's stored-key entry, which its pull request 46 concerned, is not a subject; no ML-DSA-44, internal-interface, external-mu or HashML-DSA case (R-30); no fuzzing, formal analysis or source review of the candidates; no SLH-DSA or stateful hash-based suite (designed for, not built); the detector is not activated; no verification ran on a network (the detector only read public branch heads), and nothing in the Vault, the authorization message format, the convergence baseline or any sealed package is changed. |
| Evidence | `evidence/verifier-regression-01`, identity `9908f4ff4861e0e1c224056239043688eaaafe27c122b4a4c05362443e7532fffe79730a59d997006d6832108a5e174d0101ce760081c9d46d59ec5bc83141ec`, produced from commit `1ddd359aa5ae8b660a3e13c88a9a2fb170c39a3f`. Tables: `research/verifier-regression-01-results.md` (generated). |

Labels used throughout: **Measured** (read on the harness in this study), **Read** (stated by a cited source),
**Derived** (arithmetic or a stated check on measured or read material, with its inputs), **Conditional** (holds only
under the stated condition). Sources are cited by the ids of the package's `inputs/sources.json` (S-01 to S-41),
listed with their status in `research/SOURCES.md`.

## 1. Why a framework

EVM ML-DSA conformance 01 (R-29) ran the lab's pinned NIST ACVP and Wycheproof ML-DSA-65 and ML-DSA-87 verification
cases through two published on-chain verifiers and sealed what it saw. One of them is unaudited research code that
changes often (S-20, S-21, S-36), the batteries grow (S-10, S-11), and new defects are published every few weeks
(section 2). Running the study again by hand on each release would repeat a one-off measurement, with nothing to say
whether a difference comes from the verifier, the batteries or the harness. R-31 is therefore built as a framework: the
next release is a new subject in a suite, its comparison with a sealed baseline is a deterministic computation over
sealed records, and a newly found defect is a new fixture that every later run must hold.

## 2. Research baseline: what changed since the pinned revisions (Read, except where marked)

The sources were read on 2026-12-13 against the revisions EVM ML-DSA conformance 01 pinned. The class column keeps
standardized requirements, proposed standards, implementation claims, independently measured behaviour, disclosures,
batteries and research claims apart.

| What | Class | Change since the pins | Sources | What this study did with it |
|---|---|---|---|---|
| FIPS 204 | standardized requirement; proposed standard (its potential updates sheet) | none to the standard; the potential updates sheet was last changed on 2026-07-31: Algorithm 3 would then return false, not an error, for a context over 255 bytes | S-01, S-02, S-03 | fixtures VRF-0001 to VRF-0008 name the checks it requires |
| NIST IR 8547 (final), SP 800-230 (draft) | standardized requirement; proposed standard | IR 8547 final on 2026-10-27; SP 800-230 still the initial public draft | S-04, S-05 | context only |
| NSA CNSA 2.0 | standardized requirement | not read: a scripted request was refused, as in every earlier lane, so any revision since the pins is unknown here | S-06 | nothing depends on it |
| RFC 10073, RFC 10082; RFC 9881 errata | standardized requirement | RFC 10073 and RFC 10082 published in November 2026: composite signatures whose ML-DSA component is signed with a non-empty context; no RFC 9881 erratum in the window | S-07, S-08, S-09 | a published reason why a context entry matters (control DC-04 models its loss) |
| ACVP and Wycheproof | battery | none: the lab's pins are the latest (ACVP-Server v1.1.0.44; Wycheproof's ML-DSA regeneration of 2026-10-12 is inside its pin) | S-10, S-11 | the baseline's cases, rebuilt; their digest must equal the baseline's |
| EIP-8051 | proposed standard | revised on 2026-12-10: ML-DSA-65 and ML-DSA-87 only, the FIPS 204 public key and signature encodings, A_hat and tr recomputed at each verification, the empty context | S-12 | correction C-015 to EVM ML-DSA conformance 01's reading |
| EIP-8355 vectors | proposed standard | the vector file grew from 3 to 60 vectors on 2026-11-07, drawn from Wycheproof with OpenSSL's verdict under the empty context | S-13 | Derived (`tools/eip8355_check.py`, from S-13's copy and the pinned Wycheproof files): of the 19 ML-DSA-65 and 21 ML-DSA-87 vectors, 18 and 20 equal a Wycheproof case and its expectation and 1 each is Wycheproof's case valid only under a non-empty context, expected false under the empty context; the other 20 are 19 ML-DSA-44 vectors and 1 short input; nothing new for ML-DSA-65 and ML-DSA-87 beyond the pinned Wycheproof |
| EIP-8052 (Falcon), a draft ML-DSA-44 verifier | proposed standard | a pull request argues for an inclusive Falcon norm bound; a new ML-DSA-44 draft | S-14, S-15 | recorded for later families and for R-30 |
| ZKNOX ETHDILITHIUM | implementation claim | branch perf/dot-kernels: 54903085, the revision the README on main documented at ebee09cd, and within hours 3c8a728c, two commits later; at f04d3ed5 the README documents the first of them, 5b9a6b4: the z norm checked on eight 32-bit lanes at once, z decoded into a single allocation, w1 packed differently and SampleInBall's signs read by one byte reversal; a branch for-audit whose commit messages add checks to the stored-key entry's key setter; the README states that the NIST KATs and the ACVP sigVer vectors pass | S-20, S-21, S-22, S-36, S-40, S-41 | the first suite's candidates; the vendor's statements are claims, not results |
| ZKNOX disclosures | disclosure | pull request 40: an off-by-one in the norm check of the vendor's ML-DSA-44 and ETHDilithium code, fixed on main; pull request 46: the vendor's stored-key verifiers ignored bytes after their 20-byte key handle, applied on main as f04d3ed5 (the pull request closed unmerged); issue 41: a key helper defect of the ML-DSA-44 JavaScript that its reporter assessed as failing closed | S-17, S-18, S-19, S-41 | fixture VRF-0001 and control DC-01; fixtures VRF-0009 and VRF-0010 carry the class of pull request 46 to the calldata entry's expanded key |
| Other disclosures | disclosure; independently measured | RUSTSEC-2026-0586: a verifier without the norm check on z (PQClean's AVX2 code), which a third party measured giving different verdicts on different CPU code paths; earlier hint-encoding and norm defects; a Linux kernel rule for ML-DSA in PKCS#7 applied beyond the signer it was meant for | S-23, S-24, S-25, S-26, S-27 | fixtures VRF-0002 to VRF-0004 (S-23, S-25, S-26); S-24 and S-27 context only |
| SKALE, Fireblocks | implementation claim | unchanged (088fee22; cca262b5) | S-34, S-35 | the baseline's SKALE verdicts are compared, not re-run |
| New on-chain verifiers | implementation claim | four repositories published in the window, for ML-DSA-44, ML-DSA-65, SLH-DSA and LMS | S-28 to S-31 | candidates for later suites (R-32, R-33); not measured |
| A quantum algorithm for module lattices | research claim | a manuscript with a Lean formalization, by its own README asymptotic and not practical for the ML-DSA parameter sets; EIP-8051's revised rationale mentions such a result without a reference, which this study takes to be this manuscript; an expert group's first assessment recommends continuing the transition at the highest feasible security level | S-32, S-33 | no change to any verification rule |

The first suite takes perf/dot-kernels because that branch rewrites the verification path of the calldata entry the
baseline measured (a new NTT, z decoder, SampleInBall and Keccak-f[1600] helper) and keeps its interface and key
layout; for-audit, by its commit messages, changes the stored-key entry, which this suite does not run.

## 3. The framework

**Suite.** One JSON file (`experiments/vr01/suite.json`, schema `verifier-regression/suite.v1`) names a family, a
sealed baseline by identity, the batteries, the subjects, the cost tolerance, the cases of the gas-boundary sweep, the
binding inputs, the refs the detector watches, the controls, the fixture register and the diversity classifications.
A subject is one verifier build: a commit of the suite's upstream repository, an entry contract, the vendor's compiler
and settings, the key preparation, and the interface the harness calls (never a reimplementation). Its role is
baseline-replay (a build the baseline measured, run again) or candidate (a newer build of the same lineage); a
candidate may name a previous candidate of its lineage. `evm/vreg-upstream.lock.json` pins the SHA-512 of every file
the runner reads, and the runner refuses to compile if any differs; it also checks the compiler binary's SHA-512. The
runner reads one upstream repository per suite, with that vendor's key layout and helper: a verifier of another author
needs a runner adapter of its own.

**Two halves.** The runner (`evm/src/vreg.mjs`, minutes, by hand) reuses EVM ML-DSA conformance 01's case builder, its
forwarding probe compiled exactly as that study compiled it, and the lab's compiler wrapper; it writes records of every
observation, every number in them a decimal string. The comparison (`python -m walletwall_quantum.vreg compare`,
255 and 222 ms in the two evidence runs) reads only sealed or committed records, so CI recomputes a sealed comparison byte for
byte without an EVM, and a second implementation of its rules in Node.js (`evm/tools/vreg_verify.mjs`) recounts it:
it derives every field of the comparison record from the run's records, the package's inputs and the baseline's
records, uses the record it checks only as the expected side of each check, and builds its summary from its own
results. It shares no code with the Python comparison; it was written by the same authors from the same rules.

**Reference rule.** The sealed baseline is used only if the lab's evidence check passes on it and its identity is the
one the suite names. Every lineage is replayed first, and a replay is exact only if all of these hold: the baseline's
own build, compiled and deployed again, gives the sealed outcome and gas on every case and on every binding input the
baseline holds for the lineage (eight here); it deploys the sealed runtime bytes; the forwarding probe every observation
is read through has the sealed runtime bytes; and the run shows the complete key inventory the baseline holds for the
lineage, with no key missing, unexpected or recorded twice, and each with the sealed preparation status and, where
prepared, the sealed key-argument digest. A digest missing on either side is never equal, and a baseline that holds no
key for a lineage establishes no inventory. A candidate is compared with the sealed records only if its lineage's
replay was exact; otherwise every comparison of that lineage is a harness-induced failure and no candidate of it can
receive a passing verdict. Inputs the baseline does not hold (two binding inputs here)
are compared with the replay. A candidate that names a previous candidate is also compared with it in the same run,
and a regression found there counts in its verdict. A run is refused if it is not a run of the suite (another suite
file, other controls, another pin lock, a build of another commit or compiler, another case file, two rows for one
input, or a sweep the suite does not list); a phase it did not execute is reported. The commits a deployment record
names are the suite's own (the runner writes them), so the pin lock is what binds the compiled files; the compiler
settings are not recomputed from the records.

**Observation classes.** An outcome read against the expectation is one of ten classes. Only accepted-valid,
rejected-invalid and refused-invalid pass; a refusal of a valid input, an input the entry cannot take (unsupported), no
verdict, a harness failure and an input nobody ran never count as passed (CR-C5).

**Regression classes.** A comparison reports eight, input by input, by the same rules for battery cases and binding
inputs (a binding input is read against the expectation of the fixture that names it, or held to the reference's
outcome when its fixture records a property): false acceptance and false rejection (the answer contradicts the
expectation); interface refusal (a valid input refused, or a refusal where the reference answered); unsupported input
(an input the reference could take and the candidate cannot); no verdict (out of gas under the EIP-7825 cap, also as a
direct call; S-16); harness-induced failure (an unreadable result, a missing observation, a reference that was not observed, a call
failure the harness cannot explain, an adapter calling a function the build does not have, or an unreproduced
reference); resource-cost
regression (the same outcome as the reference, both calls measured, an answer or a revert, at more than the
reference's gas times 1 + 0.01, the suite's tolerance); and key-binding change (a binding input whose outcome changed on
the same input bytes, with its direction: stricter, looser or level; the same signature under a changed key argument;
or a key the build prepares differently). A persisting failure is reported as well as a new one. Nothing missing
passes: a binding input a fixture names that a build did not run, a gas sweep the suite lists that is missing or holds
no stipend, and a fixture with an input that did not run or ran unreadably are harness-induced failures, and an
unknown outcome code is refused.

**Fixtures.** The register (`experiments/vr01/fixtures-v1.json`) holds thirteen permanent fixtures: published defect
classes mapped to battery cases by file and comment or flag, and the binding inputs. It is append-only: a later version
is a new file that names its predecessor by SHA-512, holds its fixtures byte for byte and adds new ones; a sealed
package records the version it used, so adding a fixture never changes historical evidence. A fixture's status for one
build is held only if every input it names ran and met the expectation; otherwise violated, harness-failure,
no-verdict, unsupported or not-executed (the last two of which make the verdict a harness-induced failure too), or
not-applicable when it names no input of that run (tests in
`python/tests/test_vreg.py` and `python/tests/test_vreg_sealed.py`).

**Gas boundary.** Each listed case is given exact gas stipends through a probe (`evm/probe/VregGas.sol`). Two binary
searches locate a response threshold (a stipend whose outcome is not no verdict, while one gas below gives no verdict)
and an answer threshold (a stipend that gives the full-gas outcome, while one gas below does not). Each is where its
search found a change, not a proven least stipend: the outcome need not change only once as the stipend grows, and the
searches assume it does. Then 8 stipends from half the first threshold up to it, 16 between the two and 6 above the
second. Every stipend tried is recorded, the searches' included; nothing is said of a stipend that was not tried. A
wrong verdict at any tried stipend is a false acceptance or a false rejection, an unreadable result a harness-induced
failure, and an outcome out of the order no verdict, revert, full-gas outcome is reported as an order break.

**Defective controls.** A control is a build of a candidate with one deliberate defect: a patch of its compiler input,
applied in memory, that must match the file it names by SHA-512 exactly once, or an adapter declaration. It is credited
with a regression class only where the defect caused it: the class appears against its unpatched base build in the
same run, on an input whose observation the defect changed, and the base build's own observation of that input does
not already show the class. It is also judged as a candidate would be, against the sealed baseline.

**Chained baselines.** A sealed regression package can be the next run's baseline: its subjects become the baseline's
entries under their ids beside the earlier sealed entries, and its cases are its own baseline's, read through that
baseline's identity check (`test_a_later_run_is_compared_with_this_package_as_its_baseline` runs a comparison so). A
package whose own run did not reproduce its baseline exactly, or missed a phase, is refused as a baseline. The Node.js
recount reads a conformance package as the baseline; a run against a chained baseline is recomputed by the Python
comparison only, until the recount learns to read one (R-32).

**Other families.** A suite names its family and so does each fixture. The vocabulary, the classes, the register, the
crediting of controls and the detector do not depend on the scheme. The rest is written for this family: the
comparison names the eight ML-DSA binding inputs the baseline holds, the baseline reader reads the EVM ML-DSA
conformance and regression package formats, and the key replay reads the vendor's key records. A family therefore adds
a case builder, a runner adapter, its binding inputs, and a baseline reader and replay rule for its first baseline
(R-33):

| Family | Cases (battery) | Runner | Binding and length inputs | Published defect classes for fixtures |
|---|---|---|---|---|
| ML-DSA (this increment) | ACVP sigVer and Wycheproof, through EVM ML-DSA conformance 01's builder | `evm/src/vreg.mjs` | the expanded key's coefficients and tr, its length | sections 2 and 5 |
| SLH-DSA | the ACVP SLH-DSA sigVer groups at the lab's pin; no Wycheproof SLH-DSA vectors exist at its pin (R-21) | diverse authorization 01's SLH-DSA harness | the public seed and root of the key; signature length | a signature shorter than its randomizer (S-37); a signature made without the FIPS 205 domain prefix (S-39) |
| LMS and HSS | the known answers of RFC 8554 and RFC 9858 and NIST's LMS cases, as stateful hash conformance 01 extracts them | stateful hash conformance 01's harness | the type codes and the levels of the key; signature length | a signature and key of one parameter set put to a verifier of another (S-38) |
| XMSS and XMSS^MT | none pinned | none: no verifier for the approved hash functions was found (R-28) | - | - |

## 4. First measured comparison (Measured)

### 4.1 The harness reproduces the sealed baseline exactly

The two baseline builds, replayed, gave the sealed outcome and gas on all 225 ML-DSA-65 and 256 ML-DSA-87 cases and on
the eight binding inputs the baseline holds; showed the baseline's complete key inventory, 36 and 37 keys (32 and 33
prepared with the sealed key argument bytes, 4 each refused by the vendor's key preparation as in the baseline), with
none missing, unexpected or recorded twice; deployed the sealed runtime bytes; and were read through a forwarding probe
whose runtime bytes are the sealed ones (results 1). Any difference a candidate shows is therefore the candidate's.

### 4.2 No regression detected on the executed inputs

Four candidate builds (ML-DSA-65 and ML-DSA-87 at 54903085 and at 3c8a728c) were compared with the sealed baseline,
and each 3c8a728c build also with its 54903085 predecessor: no regression class fired (results 2). Each ML-DSA-65 build
accepted the 82 valid cases and rejected 131 and refused 12 invalid ones; each ML-DSA-87 build accepted 74 and rejected
170 and refused 12; no answer moved between rejection and refusal. Every fixture held on every build (results 5). Case
by case, every candidate agreed with noble, dilithium-py, the replay, the other candidate revision and every sealed
entry of both baseline verifiers, with no disagreement, on the cases each comparator answered or refused (two SKALE
entries did so on 204 of the 225 ML-DSA-65 cases and 235 of the 256 ML-DSA-87 cases, the rest being inputs with a
context they cannot take; a third on 249 of the ML-DSA-87 cases, running out of gas on the other 7; results 6). This
bounds nothing beyond the batteries and the binding inputs.

### 4.3 Verification cost

On the valid cases, the ML-DSA-65 builds used a median of 0.7455 (54903085) and 0.7391 (3c8a728c) of the baseline's gas
on the same case, and the ML-DSA-87 builds 0.7620 and 0.7557; the mean gas of an accepted ML-DSA-65 signature fell from
1,210,254 to 899,734 and 892,029, and of an ML-DSA-87 signature from 1,722,643 to 1,292,845 and 1,282,470 (results 3).
Against its 54903085 predecessor in the same run, 3c8a728c used a median of 0.9914 (ML-DSA-65) and 0.9916 (ML-DSA-87)
of the predecessor's gas on the valid cases; on the invalid inputs no ML-DSA-65 input and 13 ML-DSA-87 inputs cost more,
by at most 3 gas. Of the invalid inputs of each build against the baseline, 13 rejections cost up to 42 to 45 gas more,
8 inputs refused at the signature-length or context-length check cost exactly the same, 118 (ML-DSA-65) or 157
(ML-DSA-87) cost less, and 4 are keys the vendor's key preparation refused, which have no gas. The vendor's README
gives, on its own known-answer test with Forge 1.5.1, 893,611 (ML-DSA-65) and 1,245,746 (ML-DSA-87) gas for 5490308
and 885,906 and 1,235,371 for 5b9a6b4, and says Forge 1.10.1 reports 2,500 more (S-21, Read); its inputs and
measurement are not this study's. The deployed builds are 21,539 to 21,830 bytes. The key argument is byte for byte the
baseline's for every key (results 3), so the calldata of a verification does not change (Derived).

### 4.4 Key binding: unchanged

Every binding input gave the reference's outcome on every candidate (results 4): a changed coefficient or a flipped
bit of tr is rejected; a coefficient written as c + q is accepted, and B's matrix under A's tr verifies a signature
computed over A's tr, as EVM ML-DSA conformance 01 measured on the baseline builds (section 4.5 of that record); an
expanded key one byte longer or shorter is refused (fixtures VRF-0009 and VRF-0010, the class of the vendor's pull
request 46 carried to the calldata entry). The newer builds keep the property EVM ML-DSA conformance 01 reported
(section 4.5 of that record): the key data a caller supplies is neither canonical nor bound by the verifier to one
public key.

### 4.5 Gas boundary: no wrong verdict at any sampled stipend

The 24 sweeps (four cases on each of six builds) tried 1,435 stipends in all, 31 to 74 per sweep (results 7): none gave
a wrong verdict or an unreadable result. At every tried stipend below a build's answer threshold it gave no verdict or
reverted, and at every tried stipend at or above it the full-gas answer. All 625 reverts carry the vendor's `HelperCallFailed()` error (its selector is in the
package's boundary record); by this study's reading of the vendor's code, a call to the Keccak-f[1600] helper that ran
short of gas makes the verifier refuse to go on. On two ML-DSA-65 cases (W65-1 and W65-8), in each of the three
ML-DSA-65 builds, the baseline's own included, one tried stipend between the two thresholds gave no verdict while the
tried stipends on either side of it reverted: both are refusals, so the build still failed closed there, but the
outcome is not monotone in the stipend. The thresholds are where the searches located a change, not proven least
stipends, and nothing is claimed for a stipend that was not tried.

## 5. Deliberately defective controls (Measured)

Each regression class has a control: six source patches of the ML-DSA-65 candidate's compiler input at 54903085 (seven
replacements, DC-01 changing two constants; each names the pinned file it changes by SHA-512 and must match it exactly
once, and no file is changed on disk) and two adapter declarations, run through the same suite (results 8). Each is
credited only with the classes it caused against its unpatched base build (section 3); all 8 were detected as their
target class:

- DC-01 relaxes the strict norm bound on z by one at both ends, the class of the vendor's pull request 40 (S-17), on 2
  changed inputs: Wycheproof's case with a coefficient exactly at the negative bound (W65-139) was accepted, a false
  acceptance; the case at the positive bound (W65-138) passed the relaxed check, was rejected later in the computation
  and cost more, a collateral resource-cost regression. Why it was still rejected was not investigated.
- DC-02 changes the domain separator of M': 83 false rejections (the 82 valid cases and the honest binding input) and 4
  key-binding changes (binding inputs accepted before are rejected: stricter); the 131 other measured cases cost 1 gas
  more.
- DC-03 refuses contexts over 127 bytes: 9 interface refusals (the 2 valid cases with longer contexts and 7 invalid ones
  that were rejected before).
- DC-04 (declaration-level) declares the entry empty-context only: the 31 inputs with a context (21 cases and 10 binding
  inputs) are unsupported. It tests how a declared interface is classified, not the detection of a code change.
- DC-05 consumes all gas for messages of 2,048 bytes or more: no verdict on those 10 cases; the 203 other measured cases
  that reach its check cost 25 gas more.
- DC-06 (declaration-level) wires the harness to a function the build does not have: harness-induced failure on all 235
  inputs. Without the check of the build's interface every call would have read as a refusal.
- DC-07 adds 1,500 Keccak-256 computations at the start of every context verification: 162,045 gas more on each of the
  213 cases that reach it and none on the 8 refused before it, a resource-cost regression on 221 inputs with the
  binding inputs. Judged against the sealed baseline, as a candidate would be, only 65 inputs cross the tolerance: the
  candidate's own saving hides the rest, which is why each candidate is also compared with its predecessor.
- DC-08 refuses key coefficients outside [0, q): the 2 c + q binding inputs change from acceptance to refusal, a
  key-binding change (stricter); the check adds 839,526 gas to each of the 213 cases that reach it (a collateral
  resource-cost regression on 219 inputs).

The controls show that each class is detected when it occurs on these inputs; they do not show that every defect of a
class would be. The framework's code has 65 mutation controls (verification/negative-controls.json): each changed
fragment made the test written for it fail.

## 6. How a newly discovered defect becomes a permanent fixture

A defect is described by its class, its basis (the FIPS 204 step it violates, or the publication that documents it)
and a selector: battery cases by file and comment or flag, or a binding input added to the runner. A new register
version (`fixtures-v2.json`) names `fixtures-v1.json` by its SHA-512, holds its thirteen fixtures unchanged and adds the
new one with `addedIn` 2; `python -m walletwall_quantum.vreg register-check` refuses a version that changes or drops an
earlier fixture, and a test checks every committed version against the one before it. The next suite names the new
version and its package records that version's SHA-512; this package keeps version 1's, and its comparison stays what
it is. Evaluated against this package, a fixture whose inputs it executed is evaluated on its records, one whose inputs
it did not execute is not-executed (and a harness-induced failure of that evaluation), and one whose cases its battery
does not hold is not-applicable: `test_a_fixture_added_later_is_evaluated_against_the_sealed_run_without_changing_it`
runs the whole comparison of this package's records with a temporary version 2, and the package's own comparison
stays as sealed.

## 7. Evidence integrity

- **Reproducible inputs.** Every upstream file read is pinned by SHA-512 (`evm/vreg-upstream.lock.json`; the baseline
  revision's files equal those EVM ML-DSA conformance 01 pinned); the case file is rebuilt from the pinned batteries and
  must have the digest the sealed baseline records; the suite, the register, the controls and the classifications are
  inputs of the package.
- **Deterministic records.** Everything was produced twice in separate processes from a clean checkout of the producing
  commit, and the two runs are identical byte for byte (verification/reproduction.json).
- **Independent verification.** The Node.js recount recomputed every figure and status of the comparison record from
  the raw records and the baseline's, and agreed on all 213 of its checks
  (verification/independent-verification.json). It runs before the package's own digests exist; CI runs it again on
  the sealed package, where it also checks them, and `evm/test/vreg_verify.test.mjs` shows in CI that it reports a
  changed figure. CI also recomputes the comparison in Python and checks that the tables are the package's rendering.
- **The replay gates, through both implementations.** The gates are written twice (`compare.py`;
  `evm/tools/vreg_gates.mjs`). Tests alter a run's records, not its comparison (other runtime bytes or none recorded,
  another forwarding probe, a key missing, unexpected, recorded twice, or with another preparation status or
  key-argument digest), compute the Python comparison again from the altered records and give the same records to the
  Node.js recount: each concludes on its own that the replay is not exact and that no candidate of the lineage passes,
  and they agree on every field (`python/tests/test_vreg.py` on a run built from the sealed baseline's answers;
  `python/tests/test_vreg_sealed.py` and `evm/test/vreg_verify.test.mjs` on this package's records).
- **Commitments.** SHA-512 throughout; the package is a WWIP 0.1 manifest. The lab's Rust and Python checkers, GNU
  sha512sum and the public WWIP 0.1 verifier were run on it before publication (a package cannot record checks of
  itself); CI repeats the Python check.
- **Tests.** 966 Python tests passed and 3 were skipped, each with its reason, and 66 of 66 Node.js
  tests passed (verification/test-runs.json). The tests of the package itself (`python/tests/test_vreg_sealed.py`,
  `evm/test/vreg_verify.test.mjs`) can only run once it exists; CI runs them.

## 8. Implementation and cryptographic diversity (Read, except where marked)

The candidates are newer builds of the baseline's lineage by the same author: their implementation diversity from the
baseline is low (a new NTT, z decoder, SampleInBall, SHAKE256 glue and Keccak-f[1600] helper; the same interface, key
layout and key expansion). The two candidate revisions differ, by the vendor's description, in the z norm check (eight
32-bit lanes at once), the z decoder's allocation, the w1 packing and the reading of SampleInBall's signs, the only
change to the SHAKE256 helper file (S-21, S-36); five pinned source files differ (Derived, from the pin lock). The baseline's SKALE verifier is
independent of them; noble is partly shared (the vendor's key expansion runs on it); dilithium-py is independent of
their code but not of their testing (the vendor's Python reference derives from it). All share everything
cryptographic: the same scheme, parameter sets, hash function and hardness assumptions, so this suite measures no
cryptographic diversity (results 10).

## 9. Sustainable execution and cost (Measured and Derived)

- **The expensive part stays manual.** Wall-clock times, from a clock that can step by about a second. The two
  evidence runs of the runner took 116,530 and 114,614 ms on the
  lab's machine, and the steps of the pipeline before the package was built 607,813 ms in all
  (verification/timings.json; the machine is in the environment record); nothing is paid for.
- **CI stays cheap.** Two steps are added to the existing job, with no new workflow or schedule: the results-table
  check, and the Node.js recount with its positive controls and the runner's rule tests (the recount took 85 ms in
  the evidence run); the new Python tests run in the existing test step.
- **The release-change detector** makes one `git ls-remote` call per watched repository, four in all; the output of its
  first live run is 5,061 bytes (Derived: the four files of `inputs/release-observation/first`). That run, against the
  suite's earlier pins, reported 2 changed refs: the candidates' branch had moved from 54903085 to 3c8a728c and the
  vendor's main from ebee09cd to f04d3ed5. That observation is why the suite has a second candidate revision; it is
  kept in the package with each TAB of git's output written as a space, as the detector now writes it. A second live
  run against the final pins reported no change and is the observation the package evaluates offline (results 11). The
  two captures are byte-identical, as no watched head moved between them; the package keeps both but cannot show when
  either was taken. The
  detector reads branch heads: it cannot tell a documentation commit from a code change, and it trusts the remote.
  Whether it runs on a schedule, in CI or by hand is the owner's decision (R-34).

## 10. Limitations

- The batteries and binding inputs are finite and are the baseline's; no regression detected means none on them.
- One vendor's lineage, through one entry: the baseline's second verifier was not run again, the published verifiers
  of other authors were not added (each needs a runner adapter), and the vendor's stored-key entry is not a subject.
  ML-DSA-44 and the internal-interface groups stay out of scope (R-30), and inputs whose key data does not come from a
  key ML-DSA.KeyGen generated are outside this increment beyond the binding edits above.
- Cost is compared with a reference: the sealed baseline, and the previous candidate of the lineage in the same run.
  Against the sealed baseline alone, a defect cheaper than a candidate's own saving would not show (DC-07).
- The controls are defects of one build; they show detection on these inputs, not of every defect of a class. DC-04
  and DC-06 are declaration-level. One relaxed norm bound was accepted on one of its two boundary cases.
- The gas sweep tries 31 to 74 stipends on each of four cases per build (eight cases in all) and says nothing of the
  others; its thresholds are located changes, not proven least stipends, because the outcomes do not always follow
  one order (section 4.5).
- A simulated EVM (Hardhat EDR, Osaka rules), as in the baseline; gas is execution gas read by the forwarding probe.
- The candidates are unaudited research code by their author's own statement (S-21).
- The comparison of the EIP-8355 vectors with Wycheproof is not in the package; its tool and inputs are named in
  section 2.
- Only the named upstream commits were measured, compiled from their pinned bytes: no other revision, local patch or
  build of these verifiers was, and the results do not carry over to one.
- An empty revert is read as a refusal, as the baseline read it (the replay must reproduce the baseline exactly); a
  harness fault that made a callee revert without data would read the same way, and the exact replay and control DC-06
  are what guard against one. The direct-call reading of a failed call ran only on control DC-05's inputs, which ran out
  of gas again.
- A run's compiler settings are not recomputed from its records: the pin lock and the compiler version bind the build.
- A run against a chained baseline is recomputed by the Python comparison only (section 3); the replay gates apply to
  it there (tested with this package as the baseline).
- The replay gates cover the replayed builds and the forwarding probe. The gas-sweep probe is not gated: a sweep is
  judged on its own stipends, not against a sealed sweep, and the baseline holds none.

## 11. Open questions and proposals

| Id | Question | Status |
|---|---|---|
| VR-U1 | Do the candidates answer correctly beyond the batteries? | Unresolved, as EMC-U1 |
| VR-U2 | Should cost be judged against the sealed baseline, the previous candidate or the latest sealed run? | The previous-candidate comparison and chained baselines make each possible; for the owner of the suite |
| VR-U3 | Should the detector run on a schedule, and who acts on what it reports? | For the owner (R-34) |

Proposed (not started): R-32, the next runs of the suite with this package as their baseline, and the other published
verifiers as subjects through runner adapters; R-33, SLH-DSA and LMS suites; R-34, release-change detection as a
standing check.

## 12. Evidence and reproduction

`evidence/verifier-regression-01` (identity `9908f4ff4861e0e1c224056239043688eaaafe27c122b4a4c05362443e7532fffe79730a59d997006d6832108a5e174d0101ce760081c9d46d59ec5bc83141ec`, produced from commit `1ddd359aa5ae8b660a3e13c88a9a2fb170c39a3f`)
holds the suite, the register, the controls and the classifications as inputs, the pin lock, the compiler records, the
cited sources with their SHA-512, the execution environment, both release observations, the six records of the run, the
comparison record, the reproduction record (two identical runs), the independent verification, the negative controls,
the test runs and the step timings. Commands are in `docs/WORKFLOW.md` and `evm/README.md`.
