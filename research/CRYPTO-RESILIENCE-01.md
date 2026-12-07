# Crypto resilience 01: external conformance batteries on the validated implementations

Status: research record, published for independent review. Roadmap item R-18. Research and engineering, not audit
preparation: nothing here is an audit, a certification or a professional review, and no source cited here has
endorsed this work.

Generated tables: `research/crypto-resilience-01-results.md` (rendered from the sealed package by
`tools/cr_report.py`; every figure in this record is in those tables, in the two input files under
`experiments/cr01/` or in a cited source).

## Scope and limitations in brief

- **Measured:** the six ML-DSA implementations of crypto validation 01, at the versions the lockfiles pin, against
  two external test batteries at pinned upstream revisions: the C2SP Wycheproof ML-DSA vectors and the ML-DSA battery
  of Symbolic Software's Crucible. On one Linux machine (x86_64), with synthetic inputs only.
- **Not measured:** execution time, side channels, fault behaviour, memory safety beyond the panics the batteries
  happen to trigger, the security of ML-DSA or SLH-DSA, how keys are generated or admitted in a deployment, and
  anything about SLH-DSA beyond what crypto validation 01 already ran (no external battery for it exists at the
  pinned revisions).
- **A pass is not an absence.** A battery shows that named defects are not present on the paths it exercises. The
  controls in section 4.3 show which classes each battery can see at all.
- **The OpenSSL results are those of its command line**, which refuses every empty message. Cases with an empty
  message are unsupported for it, whatever the vectors expect; the library behind it was not driven directly.

## 1. Questions

1. Which current external batteries apply to the validated implementations, under which licences, and what exactly
   do they test?
2. How do the six implementations behave on them, with unsupported, unavailable, aborted and unassessed cases kept
   apart from passes?
3. Which batteries can detect which documented classes of ML-DSA software defect?
4. Are the locked versions affected by the defects that primary sources document?
5. What follows for an authorization design that verifies ML-DSA signatures?

## 2. Sources

Classes: **normative** (a standard's requirement), **test-suite expectation** (what a battery expects where the
standard is silent), **published finding** (a defect a primary source documents), **measured** (this study's runs),
**unresolved**. The full list with retrieval status and SHA-512 of each copy read is in the package
(`inputs/sources.json`) and in `research/SOURCES.md`.

| Source | Class | What it contributes |
| --- | --- | --- |
| NIST FIPS 204 (2024) and its potential-updates sheet (last updated 31 July 2026) | normative | Algorithms 3, 8, 21 and 40 are the requirements behind most verification vectors; section 7.2 says private-key decoding is for trusted input only; the sheet lists pending corrections and states they add no technical requirement |
| NIST FIPS 205 (2024) | normative | no errata sheet was listed on the retrieval date; no external battery for it was found |
| C2SP Wycheproof at `c0cfeee0` (29 November 2026), Apache-2.0 | test-suite | nine ML-DSA files, 1138 tests; no SLH-DSA file exists in that tree |
| Symbolic Software Crucible at `0522518e` (10 June 2026), Apache-2.0 as declared in its manifest and README | test-suite | an ML-DSA battery of 20 tests per parameter set, driven over a line protocol; its authors describe it as built from audit findings |
| OSV and the GitHub Advisory Database: every advisory listed for the packages under test; the maintainers' pull requests | published finding | defects in earlier versions of RustCrypto `ml-dsa`, libcrux and the RustCrypto `keccak` crate |
| dilithium-py issue 34; OpenSSL advisory CVE-2025-15469; RustCrypto/signatures issue 1133 | published finding | one defect each in the other families |
| Bernstein, "Exploiting ML-DSA bugs" (2026) | published finding | signing defects that interoperate and pass functionality tests, and which tests see them. Sections 3.2, 5, 6.1 and 6.2 were read (section 5 includes a short description of how its example defect is used); sections 4 and 6.3 were not read, and the demonstration software was not obtained or run |
| Kobeissi, IACR ePrint 2026/192; Lee, Lim, Yoon, IACR ePrint 2026/1032 | published finding | abstracts only; the papers were not read |
| Trail of Bits, zkSecurity | - | searched; no publication on ML-DSA or SLH-DSA implementation defects was found. Trail of Bits appears as a source label on three groups of the pinned Wycheproof signing vectors |

NSA's CNSA 2.0 guidance was not read again here; security margins 01 records, in paraphrase, that it does not accept
pre-hash ML-DSA at present and that the external-mu interface is the permitted alternative. That is why every
Wycheproof signing test that carries `mu` was also run in its external-mu form (486 cases).

## 3. Method

**Pinning.** `experiments/cr01/external-batteries.json` names each battery's repository, revision, tree and licence,
and for every file used its git blob identifier, size and SHA-512. The blob identifiers were compared with the
upstream tree listing for the same revision. The batteries are not copied into this repository. A battery directory
is used only after every pinned file in it matched (`walletwall_quantum.cv.pins`); a changed or missing file stops the
run without a record. Crucible was built from the pinned checkout (`cargo build --release --locked -p crucible-cli`);
only its source files were fetched, and none of the pre-built harness binaries in that repository was downloaded or
run. The executable is identified in the records by its SHA-512; that it was built from the verified source is a
statement about the build procedure, recorded with the environment.

**Adapters.** Both batteries reach the implementations through the existing `wwcv-batch/0.1` interface and the
existing oracles, so nothing about how an implementation is called changed.

- *Wycheproof* (`walletwall_quantum.cv.wycheproof`): a verification test is one verification. A signing test with a
  seed first generates the key and signs with the private key that implementation derived; where the group has a
  32-byte seed and a public key, the public key is compared with the vectors' (103 key generation checks). A valid test passes only on a byte-identical signature. A test that carries `mu` is also run through the
  external-mu interface. Expectations are the vectors' `result` values; a file with any other value is refused.
- *Crucible* (`walletwall_quantum.cv.crucible`): a harness process that speaks Crucible's line protocol and turns
  each request into one batch operation on the internal interface (the battery's message input is M'). It answers
  honestly: unsupported is unsupported, a refusal is an error, nothing is emulated. It writes a transcript without key
  material, from which the driver tells a refusal from a panic and from an adapter fault, which Crucible's own
  `error` verdict does not distinguish.

**Outcomes.** One executed case has exactly one outcome (`walletwall_quantum.cv.outcomes`):

| Outcome | Meaning | Counted as a pass |
| --- | --- | --- |
| accepted-valid | valid input; expected public key, byte-identical signature or accepting verification | yes |
| rejected-invalid | invalid input refused; mode *implementation*, or *interface* when the adapter had to refuse it because the implementation takes fixed-size values | yes |
| composite-pass | a Crucible test, which bundles several checks, passed, with no panic and no adapter fault in its transcript | yes |
| unsupported | the implementation does not provide the operation, or was measured to refuse this kind of input always | no |
| unavailable | the implementation could not be started | no |
| harness-failure | the adapter or the battery driver failed, or a verdict cannot be told from a refusal | no |
| aborted | the implementation panicked instead of answering | no |
| disagreement | a wrong answer; or, with mode *refused*, a valid input that got no answer | no |
| unassessed | not executed (no vector, or a step it depends on produced no input) | no |

A summary is "all passed" only when every case is a pass; a test enforces that no other outcome can enter a pass
count.

**Measured limits.** Before the batteries run, each implementation is asked to sign and to verify a valid empty
message. One that refuses has a measured limit, and a battery case with an empty message that it refuses is
unsupported whatever the vectors expect. Without this, a tool that refuses every empty message would be credited with
correctly rejecting every invalid vector that happens to have one.

**Controls.** Seven deliberately defective wrappers around one correct implementation
(`walletwall_quantum.cv.controls`) change its inputs or outputs the way a documented class of defect would. Both
batteries are run against each. A control counts as noticed by a battery when a case that passed on the unmodified
implementation becomes a disagreement or an abort, and as not noticed only when the run was conclusive: every such
case either still passes or was noticed.

**Published defects.** `experiments/cr01/published-defects.json` lists nineteen documented defects with their
source, the library and version range, and the probes. It is complete, on the review date, for the advisories OSV
lists for the packages under test. A test is a probe for a class where a control of that class makes it fail, or, for
a class no control can express at this interface (the `UseHint` case, the norm bound, the hint counters, an omitted
reduction), where the battery's own description of the test names the class. `walletwall_quantum.cv.defects` derives
one status per defect and implementation from the records by fixed rules, using the versions recorded with the
battery results; the register is refused for versions other than those it was reviewed against.

## 4. Findings

### 4.1 Verification: no wrong answer on any vector (Measured)

On the 631 Wycheproof verification tests, no implementation accepted a signature the vectors mark invalid and none
rejected, after processing it, one they mark valid. That includes every vector added upstream for a published defect:
the repeated hint index, the `use_hint(1, 0)` cases in both directions, the norm-bound cases, the crafted hint
counters and the omitted-reduction pair. Five implementations pass all 631. For the OpenSSL command line 30 of them
have an empty message and are unsupported (4.4).

### 4.2 Signing and key generation: byte-identical to the vectors (Measured)

All 103 key generation checks pass on all six implementations. Every signature an implementation produced for a
valid test is byte-identical to the vectors', in the external form and, where the implementation offers it, the
external-mu form. libcrux does not expose an external mu: 486 cases per back end are unsupported and are not counted
as passes. Crucible's battery compares key pairs and deterministic signatures with its own independent reference
arithmetic and agrees on all six.

### 4.3 What each battery can see (Measured)

| Control | Wycheproof cases no longer passing | Crucible tests no longer passing |
| --- | --- | --- |
| every verification answers "valid" | 404 | 27 |
| the context string is not bound | 6 | 0 |
| a repeated hint index is accepted | 3 | 0 |
| trailing bytes after the signature are ignored | 6 | 0 |
| signing with the secret K cleared | 891 | 3 |
| the caller's signing randomness is dropped | 12 | 3 |
| key generation returns private keys with K cleared | 508 (and none of the 103 key generation checks, which compare public keys) | 6 |

Every control run was conclusive. Wycheproof noticed every control. Crucible, at the pinned revision, did not notice
three: its battery drives the internal interface, which has no context string; its malformed-hint test does not
include a repeated index; and its length test uses all-zero signatures of the wrong length, not a valid signature
with a byte appended. Conversely, Crucible's value here is a second, independent reference for the bytes of keys and
signatures. The two batteries are complements, and a claim of "passes Crucible" does not cover the class of the 2026
repeated-hint advisory and issue.

The signer with K cleared is the instructive case: on all three parameter sets its signatures differ from the correct
ones and are accepted by the unmodified verifier. Sign-then-verify and cross-implementation verification cannot see
that class; a byte-exact known answer does. This is the published argument of Bernstein's paper, shown here on
synthetic keys with a wrapper that clears one field; nothing of the paper's own material was used.

### 4.4 Unsupported inputs, aborts and adapter rejections (Measured)

- **OpenSSL command line, empty message.** `pkeyutl` refuses a zero-length input; the limit was measured with a
  valid empty message before the batteries ran. That makes 42 Wycheproof cases unsupported for OpenSSL: 12 signing
  cases and 30 verification cases, of which 24 are cases the vectors mark invalid. Those 24 would otherwise have
  been counted as correct rejections although the tool never evaluated them. Crucible's empty-message test is
  unsupported on each parameter set for the same reason. The nine valid signing tests concerned pass for OpenSSL in
  their external-mu form, and their key generation checks pass; the verification cases have no other form.
- **Out-of-range expanded private keys** (Wycheproof flag `InvalidPrivateKey`, six tests, twelve cases with the
  external-mu form). `integritychain` and the OpenSSL command line refuse the key. RustCrypto `ml-dsa` 0.1.2 panics,
  as crypto validation 01 reported (upstream issue 1133, closed as not planned; the expanded-key interface is
  deprecated). libcrux and `dilithium-py` sign. FIPS 204 section 7.2 restricts private-key decoding to trusted input,
  so this is a test-suite expectation, not a requirement of the standard; the behaviours still differ three ways.
- **Fixed-size interfaces.** 36 rejections per Rust implementation were made by the adapter, because a Rust interface
  that takes a 32-byte array cannot be handed 31 bytes. They are counted as rejections and reported apart; the
  implementation was not exercised by them, and they decide no defect status.

### 4.5 Coverage that does not exist (Unresolved)

- **SLH-DSA.** The pinned Wycheproof tree has no SLH-DSA vector file, and Crucible has no SLH-DSA battery. The two
  SLH-DSA implementations remain covered only by the NIST vectors of crypto validation 01. OSV lists no advisory for
  either SLH-DSA crate.
- **Pre-hash ML-DSA.** Neither battery has pre-hash cases.
- **The battery's own figures.** Crucible's publication of March 2026 gives 51 ML-DSA tests; the pinned revision runs
  60 cases. The provenance field of every one of its ML-DSA tests is empty. Its "timing" category tests that
  deterministic signing repeats and hedged signing varies; it measures no execution time.

## 5. Published defects and the locked versions

Nineteen register entries. Statuses are computed from the records (see the generated tables for every cell).

| Defects | Class | Status of the locked versions |
| --- | --- | --- |
| PD-01, PD-02 | repeated hint index accepted (RustCrypto `ml-dsa` before 0.1.0-rc.4; `dilithium-py` 1.4.0) | unaffected within the tested conditions, all six |
| PD-03, PD-04 | `UseHint` when the low part is zero (RustCrypto before 0.1.0-rc.5; libcrux AVX2 before 0.0.9) | unaffected within the tested conditions, all six |
| PD-05, PD-06 | norm bound on z; hint counter bounds (libcrux before 0.0.8) | unaffected within the tested conditions, all six |
| PD-07 | omitted modular reductions (published for another library's signing path; the Wycheproof vectors that cite the paper exercise a verifier that omits one) | unaffected within the tested conditions, all six, on those two verification vectors |
| PD-08, PD-09 | signing and key generation defects that still verify | unaffected within the tested conditions, all six, on the paths where the randomness is supplied through the interface |
| PD-10 | out-of-range expanded private key | affected: RustCrypto (aborts), libcrux and `dilithium-py` (sign); unaffected: `integritychain`, OpenSSL |
| PD-11 | secret-dependent division timing (RustCrypto before 0.1.0-rc.3) | fixed upstream, not evaluated locally; unresolved for the other five |
| PD-12 | a wrong multiplication specification under proofs (libcrux AVX2) | unresolved: no version range in the abstract, nothing here inspects proofs |
| PD-13 to PD-19 | hash interface, platform-specific, tool-specific and internal-arithmetic defects that no public interface is known to reach | fixed upstream and not evaluated, or not applicable on this machine |

"Unaffected within the tested conditions" means: at least one probe case was executed and every executed one passed.
It is a statement about those cases, those versions and this machine.

## 6. Implications for Vault architecture research

Research inputs, not adoption decisions.

1. **Gate a verifier on negative vectors, not on interoperability.** Most verification defects in section 5 accept
   something a correct verifier rejects, which no test with honest signers can reveal; one rejects valid signatures,
   but only on rare inputs. A verifier candidate, on chain or off, should be run against the Wycheproof verification
   files for its parameter set before other evidence about it is weighed.
2. **Gate a signer on byte-exact known answers with supplied randomness.** A signer that loses K or repeats its mask
   passes every verification. Signing code in an authorization path should expose the randomness input for testing
   and be compared byte for byte with an independent implementation, as the batteries do here.
3. **Keep seeds, not expanded private keys.** Three different behaviours on a malformed expanded key, one of them an
   abort, is an avoidable class: FIPS 204 allows storing only the 32-byte seed, the Wycheproof documentation calls
   importing expanded keys not recommended, and a seed has no out-of-range encoding.
4. **Treat "passes battery X" as a statement about X.** Section 4.3 is the evidence: one battery missed three of
   seven controls. A battery's coverage of a class has to be shown by a control.
5. **Count what was not executed.** The external-mu interface that current guidance points to is missing from one of
   the five families, and the OpenSSL command line cannot take an empty message. A harness that skips, or credits,
   what it cannot run will report a clean result. Two examples: this study's own first run counted 24 unevaluated
   OpenSSL cases as rejections until its review; and the verification tests of RustCrypto `ml-dsa` skipped every
   Wycheproof case with a non-empty context until October 2026 (pull request 1493).

## 7. Constraints SM-C1 to SM-C6

Security margins 01 proposed six constraints for authorization profiles. They are applied here as follows; none is
modified.

| Constraint | How this study observes it |
| --- | --- |
| SM-C1 (state the binding component) | each result names the interface exercised (external, external-mu, internal) and never speaks of an implementation's strength |
| SM-C2 (no short digest signed in place of a message) | messages are the vectors' own; nothing is pre-hashed by the adapters |
| SM-C3 (512-bit commitments) | every pin, record and package commitment is SHA-512; git blob identifiers are recorded only as upstream names |
| SM-C4 (one profile version, no fallback) | an operation an implementation lacks is unsupported; no adapter falls back to another interface |
| SM-C5 (dual signatures) | not exercised: no dual-signature construction is tested |
| SM-C6 (categories are not attack costs) | no security level is stated or compared anywhere in this record |

## 8. Unresolved

- U-1. SLH-DSA has no external negative battery; the published side-channel and fault literature on hash-based
  signatures was not surveyed.
- U-2. Constant-time behaviour of all six implementations (PD-11) is not evaluated.
- U-3. The OpenSSL library was not driven directly; 42 Wycheproof cases and one Crucible test per parameter set wait
  on that.
- U-4. Signing paths that draw randomness inside the library were not tested: the adapters supply it.
- U-5. Whether the two ML-DSA verifier findings in ePrint 2026/192 are the two libcrux advisories of March 2026 was
  not established; the paper was not read.
- U-6. Beyond the OSV advisories for the packages under test, the register holds what the cited sources document. It
  is not a survey of all ML-DSA defects.
- U-7. The classes with no control (the `UseHint` case, the norm bound, the hint counters, an omitted reduction) rest
  on the batteries' own descriptions of their vectors.

## 9. Reproduction

```text
git clone https://github.com/C2SP/wycheproof && git -C wycheproof checkout c0cfeee0654850a5f407628a00381e6e685227cd
git clone https://github.com/symbolicsoft/crucible && git -C crucible checkout 0522518e19559ef39ed1ff23643f52d2ac606084
(cd crucible && cargo build --release --locked -p crucible-cli)
cargo build --release --locked -p lab-crypto-validation
python -m walletwall_quantum.cv resilience --wycheproof wycheproof --crucible crucible/target/release/crucible \
    --crucible-source crucible --openssl OPENSSL_3_5 --out OUT
python -I tools/cr_report.py PACKAGE research/crypto-resilience-01-results.md --check
```

The command refuses to run if a battery file differs from the pin, or if the `wwcv` binary was not built from the
present lockfile. The whole run takes a few minutes. The tests in `python/tests/test_resilience.py` need neither
battery; two of them run the pinned batteries when the environment names them.

## 10. Evidence

Package `evidence/crypto-resilience-01` (subject `ql-crypto-resilience-01`), manifest identity

`1d396dc6221a8730445e55ff9789d20f51ee1f41aa3573c95f6ed6db4d3124ddb74de440389dd693646cf29dc7eea7449bb782b32a1f15e26ffbc37c028f00f6`

produced from commit `a555a5920c8195bdebf8d6706a2242156a83e439` on Linux (WSL2, x86_64). It holds the four records and the run log, the
environment, the `wwcv` build facts, copies of the two input files, the source list with the SHA-512 of each copy
read, and three verification records: both runs' results are identical; every deliberate change to the new code made
its intended test fail; the whole Python test suite passed at the producing commit. The package verifies with `wwql
evidence check`, its Python twin, GNU `sha512sum -c` and the public WWIP 0.1 verifier. Identity and integrity only:
the package is not signed.

## 11. Limitations and non-claims

- Conformance and negative testing only. No claim about constant-time execution, side-channel resistance, fault
  resistance, memory safety, cryptographic soundness or key-generation assurance.
- A status of "unaffected within the tested conditions" covers the probe cases executed. It does not say the class
  is absent from an implementation.
- One machine, one operating system, one build of each implementation; the AVX2 back end was exercised because this
  processor has AVX2.
- The batteries are other people's work at fixed revisions; their expectations were taken as given, and where an
  expectation goes beyond FIPS 204 this record says so.
- Nothing here changes a production system, adopts an algorithm or recommends a library.
