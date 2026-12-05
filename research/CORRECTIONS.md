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
