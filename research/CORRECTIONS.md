# Corrections log (append-only)

Entries are only ever appended. An entry is never edited or removed; a later entry may
supersede an earlier one by naming it. Sealed evidence packages are never modified: a correction
changes interpretations, documents or code, and new results go into new evidence packages.

Each entry: id, date (UTC), what was corrected, why, what it affects, and where the corrected
statement now lives.

---

## C-001 (2026-12-05): CHSH value and the quantum bound

- **Before:** interpretation R0 reported the ideal-simulation CHSH estimate 2.8391 next to the
  Tsirelson bound 2.8284 without saying how the two relate.
- **Correction:** 2.8391 is a finite-shot estimate (8192 shots per setting, standard error
  0.0156). It lies 0.0107 (0.69 standard errors) above 2*sqrt(2), and its 95% interval
  [2.8086, 2.8696] contains 2*sqrt(2). The bound limits the expectation value; sampled estimates
  scatter around it. The simulation does not exceed the quantum bound.
- **Affects:** wording only. Evidence unchanged.
- **Now in:** interpretation R1, section 2.

## C-002 (2026-12-05): kinds of bound in QL-02

- **Before:** R0 called the runtime column a "runtime lower bound" and did not separate the kinds
  of quantity in the model.
- **Correction:** three kinds are distinguished everywhere: algorithmic upper bounds (the source's
  logical qubit and Toffoli counts, "at most"); conditional resource-model outputs (every row);
  and lower bounds that hold only within the model for the given logical counts (physical qubits
  and runtime, because magic-state factories and latencies are omitted). The rows are neither
  upper nor lower bounds on any real attack.
- **Affects:** R0 wording; the sealed artifact's row field `runtimeLowerBoundDays` (model 0.1),
  which must be read as "within-model lower bound for these logical counts". Model 0.2 renames it
  `modelRuntimeDays` and states each quantity's kind in `results.quantityKinds`.
- **Now in:** interpretation R1, section 3; model 0.2.

## C-003 (2026-12-05): the 62.6-day figure

- **Before:** R0 listed 62.6 days as a runtime lower bound.
- **Correction:** 62.6 days is the model's logical depth multiplied by its logical cycle time for
  one parameter set (Clifford error 1e-3, 50 ns two-qubit gates, 100 ns measurement, crossing
  prefactor 0.03, total error budget 1e-3) applied to 2017 upper-bound counts. It is not a
  universal or minimum runtime for any quantum attack.
- **Affects:** wording only.
- **Now in:** interpretation R1, section 3; model 0.2 limitations and non-claims.

## C-004 (2026-12-05): explicit scenario for QL-02

- **Correction:** the curve parameters (256-bit prime field; the source's NIST curves; not
  secp256k1-specific), source algorithm (Shor's algorithm with Roetteler et al. 2017 circuits),
  error-correction assumptions, omitted magic-state factories and hardware timing assumptions are
  stated in the model 0.2 parameter file (`scenario`), in the artifact's assumptions and in R1.
- **Affects:** new parameter file `experiments/ql02/ecdlp-256-surface-code-v0.2.params.json`.
- **Now in:** model 0.2 artifact; interpretation R1, section 3.

## C-005 (2026-12-05): floating-point boundary in the code-distance selection

- **Before:** model 0.1 used the estimator's closed-form inverse formula in f64. A test showed it
  can differ from direct search by one odd step when the required rate equals a (p/p*)^k exactly;
  in principle, rounding just below the boundary could select a distance one step too small.
- **Correction:** model 0.2 selects the smallest odd distance whose computed error rate is at most
  the required rate times (1 - 1e-9). The margin exceeds the f64 evaluation error (about 1e-14 or
  less) by about six orders of magnitude, so a selected distance meets the budget in exact
  arithmetic; at an exact boundary the next odd distance is chosen. Exact rational checks
  (`python/tests/test_ql02_exact.py`, `tools/exact_budget_check.py`) show: every one of the 18
  sealed model 0.1 rows meets its budget exactly and is the exact minimum (so the published
  numbers are unaffected); model 0.2 reproduces the same distances on the published grid; and on
  39 constructed exact and near-boundary budgets model 0.2 never selects a violating distance.
- **Affects:** code (`code_distance_guarded`, model 0.2). Model 0.1 is kept unchanged so its
  sealed results still reproduce.
- **Now in:** model 0.2; interpretation R1, section 3; corrections evidence package.

## C-006 (2026-12-05): simulated noise versus hardware

- **Correction:** "noisy" results are results of a simulation with a synthetic noise model
  (depolarizing gate errors and readout flips at chosen rates). They are not measurements of any
  quantum hardware and are labelled "synthetic-noise simulation" in every current document.
- **Affects:** wording only.
- **Now in:** interpretation R1, section 2; README; docs/LIMITATIONS.md.

## C-007 (2026-12-05): advisory checks are point-in-time

- **Before:** R0 and docs/DEPENDENCIES.md summarized the lock audit as "0 known OSV
  vulnerabilities".
- **Correction:** the result is a point-in-time query (OSV.dev, 2026-12-05T03:14:22Z) for the exact
  versions in `Cargo.lock` and `python/requirements-lock.txt` only. It does not cover the Rust
  toolchain, CPython, the operating system, GitHub Actions or tools outside the lockfiles, and an
  empty answer is not proof that no vulnerability exists.
- **Affects:** wording only. CI repeats the query on every run.
- **Now in:** docs/DEPENDENCIES.md; interpretation R1, section 5.

## C-008 (2026-12-05): internal identifiers removed from public material

- **Correction:** internal workstream and decision identifiers were removed from current documents
  and code comments; decisions are recorded in `docs/DECISIONS.md`. Interpretation R0, the
  pre-publication report reviewed on 2026-12-05 (9984 bytes, SHA-512
  `5e108bb43732a6f99fde14e46e6cd0e8f7b68a620ea854c09ce9e9201e8683d5c364e993fbc529dab3fe04222557d775c08add6b1157cb77ee8690256c338c5b`),
  is superseded by R1; the original is retained unchanged in the reviewed history.
- **Affects:** documents only.

## C-009 (2026-12-05): status of the lab's domain tags

- **Correction:** the tags `walletwall.quantum-lab/0.1/{artifact,inputs,results}` are lab-owned and
  use the WWIP 0.1 construction; they are not registered in WWIP. Registration has been requested
  and is not confirmed. No document claims normative registration.
- **Now in:** docs/EVIDENCE.md, docs/ARTIFACT-CONTRACT.md, docs/DECISIONS.md.

## C-010 (2026-12-05): tested boundary coverage is not a proof of numerical safety

- **Before:** C-005 and interpretation R1 (section 3) said the guarded rule's margin exceeds the
  floating-point evaluation error "by about six orders of magnitude, so a selected distance always
  meets the budget exactly"; `docs/LIMITATIONS.md` said model 0.2 "cannot select a distance
  violating the modeled budget"; the docstring of `python/tests/test_ql02_exact.py` called the
  check a proof.
- **Correction:** two kinds of statement are kept apart.
  - *Verified, on tested inputs only:* exact rational arithmetic shows that the 18 sealed model 0.1
    rows and the 18 model 0.2 rows of the published grid meet their budgets, and that model 0.2
    selected no budget-violating distance on 39 constructed exact and near-boundary budgets. This
    is empirical coverage of those inputs.
  - *Argued, not proven:* that no input can make the guarded rule select a budget-violating
    distance. To first order the rule is safe when the relative errors of the computed error rate,
    the computed required rate and the guard product together stay below the margin 1e-9. IEEE 754
    binary64 bounds each correctly rounded operation by 2^-53, but the error rate is evaluated with
    `f64::powi`, for which the Rust documentation gives no precision guarantee. If `powi` behaves
    like repeated multiplication, the combined error is at most about 111 x 2^-53 (about 1.2e-14)
    for exponents up to 26: roughly five orders of magnitude below the margin (the earlier "six"
    overstated it). The argument rests on that assumption, holds to first order and was not
    machine-checked.
- **Affects:** wording only; no number, artifact or evidence package changes.
- **Now in:** interpretation R2 (amends R1, section 3); docs/LIMITATIONS.md; the docstring of
  python/tests/test_ql02_exact.py; docs/ROADMAP.md (R-13).

## C-011 (2026-12-05): roadmap wording about the measured parameter sets

- **Before:** docs/ROADMAP.md (R-7) called ML-DSA-65 and SLH-DSA-SHA2-192s "the two Vault-relevant
  sets".
- **Correction:** they are the two sets the foundation's scope named. The earlier wording implied a
  relevance to another WalletWall product that this repository does not document.
- **Affects:** wording only.
- **Now in:** docs/ROADMAP.md.

## C-012 (2026-12-05): WWIP 0.1 is published; citation, tag status and a check by its verifier

- **Before:** research/SOURCES.md cited WWIP 0.1 as a draft specification before publication;
  documents said that registering the lab's tags had been requested and was not confirmed, and
  that a WWIP verifier could check the evidence packages "when it exists".
- **Correction:** WWIP 0.1 was published on 2026-12-05 as `spec/INTEGRITY_PROFILE.md` in
  Wallet-Wall/walletwall-copilot (merge commit 3c2474e66fdeb40307c34e7572f358c818ccbfaa), with the
  status experimental, pre-release and unaudited, and is cited that way. The section numbers the
  lab cites are unchanged (JCS-WW is section 3.4, clause TU-4; the L1 construction and the tag
  registry are section 8). The registry is closed (invariant I-5): the lab's three tags remain
  lab-owned tags using the section 8 construction, a WWIP 0.1 verifier never computes an L1 digest
  under them (TU-6), and registering them would need a new WWIP version, a decision not taken.
  The public verifier at that commit (evidence-verify 0.1.0, which passed its own 184 conformance
  vectors) checked both packages from a clean export of this repository with the expected
  identity given: SUCCESS for `evidence/ql-foundation-01`, manifest identity
  `1b4769e7b06b18b57b281e37acdd06cbabf3823d356df05f05901d6cd2ce29a22a7316518836de75b67a4df825b95b965d244edd3d02811aa5998df14e074b00`
  (11 of 11 files), and for `evidence/ql-foundation-01-r1`, manifest identity
  `55d52fe2d582443f650768e5ffb26991aee95cf1e123ce2eb41adcf7c5f3fc169221d96673d9cbb5e39cb15b56165c1c69eada57cae69517baa04e5c37912a1b`
  (5 of 5 files). The identities it computed equal the lab's. A copy with one changed byte gave
  NEGATIVE. This shows format compatibility and agreement on the manifest identity with an
  independent implementation; it shows neither authenticity nor an audit (the verifier states
  that it is unaudited).
- **Affects:** documents only; no evidence package changes.
- **Now in:** research/SOURCES.md, docs/ARTIFACT-CONTRACT.md, docs/EVIDENCE.md,
  docs/LIMITATIONS.md, docs/ROADMAP.md (R-11), docs/DECISIONS.md (D-03 status), README.

## C-013 (2026-12-06): authorization message format 1, profile rule, check orders and class separation (AUTH-R01)

- **Before:** research/AUTHORIZATION-MESSAGE-1.md section 3.2 required every constant of a profile to differ from the
  corresponding constant of every other profile; section 5 said an encoder applies the decoder's field rules "in the
  same order"; section 9, and finding AZ-F5 of research/AUTHORIZATION-01.md, said that the separation of classes with
  identical layouts "rests on the context and the signature alone".
- **Correction (independent review item AUTH-R01):** only the profile-specific tags must be distinct across profiles
  (the domain tag, the context strings, the policy and message tags); other protocol constants need not differ.
  Binary decoding and typed-field validation have different documented orders: the decoder checks the versions
  before the class and the operation, an encoder checks the class, the operation and the field set first, as the
  three reference serializers do; section 8 now refers to the typed-field order. Class separation binds both the
  signed class byte and the class-specific ML-DSA context; the evidence tests each binding on its own and both
  together.
- **Affects:** documentation only. The format, the golden vectors, the reference serializers, the experiment code and
  the sealed package `evidence/authorization-01` are unchanged; the package's `inputs/sources.json` keeps the
  specification's SHA-512 from before this correction.
- **Now in:** research/AUTHORIZATION-MESSAGE-1.md (sections 3.2, 5, 8 and 9, revision note),
  research/AUTHORIZATION-01.md (design table, AZ-F5, section 10), docs/DECISIONS.md (D-16 status).

## C-014 (2026-12-07): FIPS 204 permits storing the seed; it does not recommend it

- **Before:** `research/CRYPTO-VALIDATION-01.md`, finding F-6, ends "Storing the 32-byte seed, as FIPS 204
  recommends, avoids the whole class."
- **Corrected:** FIPS 204 says the seed can be stored for later expansion (section 3.6.3) and that one can store only
  the 32-byte seed to save space (section 4); it makes no recommendation. The statement that importing expanded
  private keys is not recommended is the Wycheproof documentation's (`doc/mldsa.md`), not the standard's.
- **Why:** found by the independent fact check of crypto resilience 01, which had repeated the wording.
- **Affects:** the wording of F-6 only. The observation in F-6 (the implementations treat a malformed expanded
  private key differently, and a seed has no malformed encoding of the right length) and the sealed package
  `evidence/crypto-validation-01` are unchanged.
- **Now in:** research/CRYPTO-RESILIENCE-01.md (section 6, item 3).

## C-015 (2026-12-13): EIP-8051 was revised before EVM ML-DSA conformance 01 was published

- **Before:** `research/EVM-MLDSA-CONFORMANCE-01.md` (sections 2 and 6, and EMC-U3) describes EIP-8051 (Draft) as
  specifying ML-DSA-44 only, with a public key that holds A_hat in expanded form, t1 in the NTT domain and a stored tr.
- **Corrected:** that reading was of the text before its revision of 2026-12-10. EIP-8051 was revised that day (ethereum/EIPs
  commit bdec619a): it now specifies ML-DSA-65 and ML-DSA-87 only, takes the public key and the signature in the FIPS
  204 encodings, recomputes A_hat and tr at each verification, and uses the empty context. The draft therefore no
  longer carries the binding property of section 4.5 into a precompile, which answers EMC-U3 for the current text
  (still a draft).
- **Why:** found by verifier regression 01's review of the sources against their current revisions.
- **Affects:** the reading of one draft only. The measurements, the verifiers' properties and the sealed package
  `evidence/evm-mldsa-conformance-01` are unchanged.
- **Now in:** research/VERIFIER-REGRESSION-01.md (section 2).
