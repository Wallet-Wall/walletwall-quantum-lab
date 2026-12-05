# Interpretation R1: QL foundation 01

**Version R1, 2026-12-05.** This document states what the evidence of the lab's foundation
shows and how to read it. It supersedes interpretation R0, the pre-publication report reviewed
on 2026-12-05 (SHA-512 `5e108bb4...8c5b`, recorded in full in `research/CORRECTIONS.md`). The evidence itself is unchanged: R1 changes only the reading of it
and adds the corrections evidence package. Every change from R0 is listed in
`research/CORRECTIONS.md` (C-001 to C-009).

## 1. Evidence

| Package | Manifest identity (SHA-512, WWIP Manifest 0.1 format) | Content |
| --- | --- | --- |
| `evidence/ql-foundation-01` (sealed, produced from commit 9af45db0) | `1b4769e7b06b18b57b281e37acdd06cbabf3823d356df05f05901d6cd2ce29a22a7316518836de75b67a4df825b95b965d244edd3d02811aa5998df14e074b00` | QL-01, QL-02 (model 0.1), QL-03 raw and summaries, test runs, negative controls, determinism, dependency audit |
| `evidence/ql-foundation-01-r1` (corrections, regenerated from commit 79a8bab1) | `55d52fe2d582443f650768e5ffb26991aee95cf1e123ce2eb41adcf7c5f3fc169221d96673d9cbb5e39cb15b56165c1c69eada57cae69517baa04e5c37912a1b` | QL-02 model 0.2 artifact, exact budget check of models 0.1 and 0.2, determinism of model 0.2, test runs at the corrections commit, regeneration record |

A matching digest establishes integrity relative to these identities only; take the identities
from a trusted record, not from this repository alone.

**The corrections package is a regeneration, not the original.** It was regenerated from the
public commit 79a8bab1. The original package was produced from a commit with the identical source
tree and is kept outside the public history; `research/PROVENANCE.md` gives both identities, and
the package's `verification/regeneration.json` records the comparison (identical inputs and
results commitments; only the recorded source commit, the executable's SHA-512 and the identities
that depend on them differ).

## 2. QL-01: classical simulation with a synthetic noise model

All results come from Qiskit Aer, a classical simulator; nothing is a measurement of quantum
hardware. "Ideal" means the noiseless simulator; "synthetic-noise simulation" means the same
circuits with depolarizing gate errors (0.1% on single-qubit gates, 1% on CX) and 2% readout
flips. These rates are chosen inputs, not properties of any device. 8192 shots per circuit.

| Quantity | Exact (statevector) | Ideal simulation | Synthetic-noise simulation |
| --- | --- | --- | --- |
| Bell correlation P(00)+P(11) | 1 | 1.0 (8192/8192) | 0.9502 [0.9453, 0.9548] |
| CHSH S | 2.8284 (= 2 sqrt 2) | 2.8391, standard error 0.0156, 95% interval [2.8086, 2.8696] | 2.5535, standard error 0.0170 |
| Grover, 2 qubits (N = 4, k = 1) | 1 | 1.0 [0.99955, 1] | 0.9448 [0.9397, 0.9497] |
| Grover, 3 qubits (N = 8, k = 2) | 0.9453 | 0.9436 [0.9384, 0.9485] | 0.7375 [0.7279, 0.7471] |
| Grover, 4 qubits (N = 16, k = 3) | 0.9613 | 0.9617 [0.9573, 0.9657] | 0.4607 [0.4499, 0.4716] |

**The CHSH value does not exceed the quantum bound.** The Tsirelson bound 2 sqrt 2 limits the
expectation value of S. The ideal-simulation value 2.8391 is a finite-shot estimate of that
expectation: it lies 0.0107 (0.69 standard errors) above 2 sqrt 2, its 95% interval contains
2 sqrt 2, and when the true value equals the bound, estimates land above it in about half of all
runs. The exact (statevector) value is 2.8284.

Reading: the exact values match the closed-form theory to 1e-10; ideal sampling agrees with them
within statistical uncertainty; under the synthetic noise model, Grover success falls as the
transpiled two-qubit gate count grows (2, 24 and 84 CX gates), and the synthetic-noise CHSH value
stays above the classical bound 2 by about 32 standard errors. None of this describes hardware,
and none of it may be extrapolated to cryptographic search.

## 3. QL-02: a conditional surface-code resource model

**Scenario.** Discrete logarithm on an elliptic curve over a 256-bit prime field. The source
simulated the NIST curves P-192 to P-521 (P-256 among them) and states its bounds for any curve
over an n-bit prime field; nothing here is specific to secp256k1 or to any deployed key.

**Source algorithm and logical counts (algorithmic upper bounds).** Shor's algorithm with the
reversible point-addition circuits of Roetteler, Naehrig, Svore and Lauter (2017): at most
9n + 2 ceil(log2 n) + 10 = 2330 logical qubits and at most 448 n^3 log2 n + 4090 n^3 =
128,748,355,584 Toffoli gates for n = 256. Each Toffoli is modelled as one CCZ (3 logical cycles,
4 magic states).

**Error-correction assumptions.** Gate-based surface code as implemented by the Azure Quantum
Resource Estimator (Beverland et al. 2022): logical error rate a (p/p*)^((d+1)/2) per logical qubit
per cycle with threshold p* = 0.01 and crossing prefactor a = 0.03 (0.1 as a sensitivity value);
2 d^2 physical qubits per logical patch; 2Q + ceil(sqrt(8Q)) + 1 = 4798 patches; total error
budget split uniformly, one third to logical errors.

**Omitted.** Magic-state factories (their qubits, and any limit their throughput puts on the
runtime), rotation synthesis, routing beyond the layout formula, decoding and classical control
latency.

**Hardware timing (hypothetical).** Two-qubit gate 50 ns and measurement 100 ns, so one logical
cycle lasts (4 x 50 + 2 x 100) ns x d. These are estimator presets, not measurements of any device.

**Three kinds of quantity.** (1) The logical counts are algorithmic upper bounds from 2017.
(2) Every row below is a conditional model output, valid only under the assumptions above.
(3) Within the model, physical qubits and runtime are lower bounds for these logical counts,
because factories and latencies are omitted. The rows are therefore neither upper nor lower
bounds on the cost of any real attack.

| Clifford error rate | Total error budget | Code distance | Physical qubits (algorithm patches only) | Logical cycle | Model runtime |
| --- | --- | --- | --- | --- | --- |
| 1e-3 (preset) | 1e-3 | 35 | 11,755,100 | 14.0 us | 62.6 days |
| 1e-3 | 1e-1 | 31 | 9,221,756 | 12.4 us | 55.4 days |
| 5e-4 (interpolated) | 1e-3 | 27 | 6,995,484 | 10.8 us | 48.3 days |
| 1e-4 (preset) | 1e-3 | 17 | 2,773,244 | 6.8 us | 30.4 days |
| 1e-4 | 1e-1 | 15 | 2,159,100 | 6.0 us | 26.8 days |

(Crossing prefactor 0.03; the artifacts hold all 18 rows.) **The 62.6-day value is not a minimum
runtime for a quantum attack.** It is this model's logical depth times its logical cycle time for
one parameter set applied to 2017 upper-bound counts; later constructions report far lower
logical costs (for example Haener et al. 2020; Litinski 2023), and other codes, architectures and
hardware give different values. It is not a prediction of when, or whether, any key can be
computed.

**Code-distance rounding, resolved.** Model 0.1 (the sealed artifact) selected the distance with
the estimator's closed-form formula in floating point, which can move by one odd step at an exact
boundary. Model 0.2 selects the smallest odd distance whose computed error rate is at most the
required rate times (1 - 1e-9); this margin exceeds the floating-point evaluation error by about
six orders of magnitude, so a selected distance always meets the budget exactly. Exact rational
checks show: all 18 sealed model 0.1 rows meet their budget exactly and are the exact minimum, so
the published numbers are unaffected; model 0.2 reproduces the same 18 distances (artifact
`d53cf7f34a06ca34b18067072949c1ca18e34df51a1b5f379ac665a4367d56068fbf898be38e92a1a3543deed00b4aa1006c6113e6fca227324935cd41e29ba6`); and on 39 constructed exact and near-boundary budgets model 0.2 never selects
a distance that violates the budget (at an exact boundary it is conservative by one odd step).

## 4. QL-03: post-quantum signatures (preliminary timings)

All timings are preliminary: one Windows host, not isolated, no CPU pinning or frequency control.

| Scheme (implementation) | Operation | n | Median | p05 - p95 |
| --- | --- | --- | --- | --- |
| ML-DSA-65 (ml-dsa 0.1.2) | KeyGen | 300 | 193.9 us | 188.9 - 275.1 us |
| | Sign (hedged) | 300 | 460.1 us | 151.0 - 1805.5 us |
| | Verify | 300 | 64.0 us | 63.8 - 101.5 us |
| SLH-DSA-SHA2-192s (slh-dsa 0.2.0) | KeyGen | 10 | 22.25 ms | 21.86 - 23.46 ms |
| | Sign (hedged) | 10 | 232.6 ms | 228.6 - 238.8 ms |
| | Verify | 50 | 196.7 us | 180.7 - 423.7 us |

Sizes match the FIPS tables (ML-DSA-65: public key 1952 B, signature 3309 B; SLH-DSA-SHA2-192s:
public key 48 B, signature 16,224 B). Every honest signature verified; all 518 mutated inputs
were rejected (ML-DSA-65: 11 cases including four malformed-hint cases from FIPS 204 Algorithm
21; SLH-DSA-SHA2-192s: 7 cases). These checks exercise specific malformations only, and
performance is not security validation.

## 5. Verification and dependencies

The foundation's verification (50 Rust and 91 Python tests, 31 reference vectors, 25 fixtures,
22 of 22 negative controls killed, determinism) is recorded in the sealed package; the
corrections commit adds tests for the guarded rule and the exact budget check (recorded in the
corrections package).

Dependency advisories are point-in-time results: OSV.dev returned no known advisory for the exact
versions locked in `Cargo.lock` and `python/requirements-lock.txt` at 2026-12-05T03:14:22Z (72
packages) and again at 2026-12-05T04:36:31Z. This covers only those lockfiles (not the toolchains,
the operating system or GitHub Actions) and is not proof that no vulnerability exists.
