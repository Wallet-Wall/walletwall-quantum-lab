# Research methodology

The lab's results must be reproducible, transparent, technically rigorous and honest about
uncertainty. These rules apply to every experiment, model, benchmark and document.

## 1. Sources

Prefer, in this order: finalized standards (NIST FIPS and SP), peer-reviewed publications (IACR
venues, journals), technical reports of research groups (IBM Quantum, Google Quantum AI,
Microsoft Quantum, Anthropic, OpenAI), protocol research (Ethereum, Bitcoin), preprints,
independent replications, then the lab's own findings.

Every source in `research/SOURCES.md` records:

- its **class**: standard, peer-reviewed, preprint, technical report, draft proposal,
  implementation (source code), independent replication, or WalletWall finding;
- its **date** (publication, revision or commit) and an identifier (DOI, arXiv id, commit);
- **what the lab takes from it** (a formula, a constant, a count) and where in the source;
- **how it was checked** in this repository (abstract retrieved, source file read at a pinned
  commit, or bibliographic details known but not re-fetched).

Never cite a source that was not read. Never attribute a number to a source that does not state
it. A preprint is labelled a preprint even when widely cited.

## 2. Experiments

1. **Synthetic inputs only.** Marked items, messages and keys are synthetic and stated in the
   parameter file; nothing refers to a real wallet, key or person.
2. **Parameters are data.** Every input lives in a versioned parameter file
   (`experiments/...`) and is committed to by the artifact (`commitments.inputs`).
3. **Seeds and configuration recorded.** Simulator seeds, transpiler seeds, shot counts,
   simulator method and parallelism, and noise parameters are artifact inputs or results.
4. **Bounded by default.** Qubits, shots, circuits, iterations and wall time have conservative
   limits; larger runs need an explicit opt-in flag and are never run in CI.
5. **Independent checks.** Sampled results are compared with values computed another way (exact
   statevector probabilities, closed-form formulas, hand-worked known answers).

## 3. Measurements

- **Raw separately from interpretation.** Raw samples (counts, per-operation timings) are kept
  unaltered; derived statistics are recomputed from them by code that adds no measurement
  (`wwql bench summarize`). Interpretations live in reports, never inside raw artifacts.
- **Uncertainty is part of the result.** Binomial estimates carry exact Clopper-Pearson
  intervals; timings carry order statistics and the median absolute deviation; the conditions
  of the host (isolation, concurrent load, power settings) are stated.
- **One run is one sample.** A 95% interval misses the true value about 5% of the time; tests
  use explicit tolerances (for example 4 standard errors), never coverage assertions on a
  single run.
- **No selective reporting.** Every run that produced evidence is reported, including failures
  and truncated runs.

## 4. Verification

Every capability has known-answer tests, negative tests, schema validation, malformed-input
rejection and tamper detection. Negative controls (`tools/negative_controls.py`) check that an
intentionally wrong implementation makes a named test fail; a mutation that breaks the build or
leaves the file unchanged voids the control rather than counting as a kill.

## 5. Claims

Every artifact lists its limitations and its non-claims. In particular:

- simulation is never presented as physical quantum computation;
- small demonstrations are never extrapolated to cryptographic attack timelines;
- resource-model outputs are model outputs under stated assumptions, not predictions;
- performance measurements are not security validation;
- theoretical query complexity, physical resource estimates and demonstrated attack capability
  are kept apart.

## 6. Ethics

The laboratory exists for defensive security research, education and public understanding. See
`SECURITY.md` for the binding rules (synthetic targets, no key recovery, no exploitation, no
surveillance, no sensationalized claims, responsible disclosure).
