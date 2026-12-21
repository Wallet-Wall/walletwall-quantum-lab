# Architecture

## Components

```text
                      experiments/*.params.json (inputs, number-free JSON)
                                   |
        +--------------------------+---------------------------+
        |                          |                           |
  python -m walletwall_quantum   wwql model surface-code   wwql bench pqc
  run-ql01 (Qiskit, Aer)         (lab-resource-models)     (lab-pqc-bench)
        |                          |                           |
  SIMULATION_RESULT           RESOURCE_ESTIMATE         BENCHMARK_RAW --> BENCHMARK_SUMMARY
        |                          |                           |      (wwql bench summarize)
        +--------------------------+---------------------------+
                                   |
                    research artifacts (contract 0.1, JCS-WW text + LF)
                                   |
             wwql evidence build / python -m walletwall_quantum evidence build
                                   |
       MANIFEST.wwip.json + SHA512SUMS + MANIFEST.wwip.identity.txt (WWIP 0.1 formats)
                                   |
         wwql evidence check  ==  python -m walletwall_quantum evidence check
```

| Crate / package | Responsibility | Depends on |
| --- | --- | --- |
| `lab-core` | strict JSON admission, JCS-WW, SHA-512 L0/L1, the artifact contract, decimal strings, provenance | `sha2`, `serde`, `serde_json` |
| `lab-evidence` | WWIP 0.1 format packages: build, write, consistency check, tamper detection | `lab-core` |
| `lab-resource-models` | QL-02 surface-code model and its sensitivity grid | `lab-core` |
| `lab-pqc-bench` | QL-03 schemes, bounded timing harness, rejection checks, heap counter, artifacts | `lab-core`, `ml-dsa`, `slh-dsa`, `getrandom` |
| `lab-cli` (`wwql`) | the command-line workflow; installs the counting allocator | all crates |
| `walletwall_quantum` (Python) | QL-01 experiment; mirrors of admission, JCS-WW, digests, contract and evidence | `qiskit`, `qiskit-aer`, `numpy`, `scipy`, `jsonschema` |
| `lab-authorization` | authorization message format 1 (proposed): encoding, strict decoding, canonical text form, SHA-512 commitments, ML-DSA signing inputs | `sha2`, `sha3` |
| `walletwall_quantum.authorization` (Python), `typescript/` (TypeScript) | the same serializer in two more languages; the TypeScript one uses only Node.js built-ins and runs without a build step | Python standard library; Node.js 24 |
| `walletwall_quantum.margins` (Python) | QL-04: exact-exponent models of generic attack costs, NIST category references, published lattice estimates and weakest-link composition; a bounded validation run; two contract artifacts (`RESOURCE_ESTIMATE`, `SIMULATION_RESULT`) | Python standard library (`fractions`, `decimal`, `hashlib`) and the contract mirror |
| `walletwall_quantum.cv` additions (Python): `pins`, `outcomes`, `wycheproof`, `crucible`, `controls`, `defects`, `resilience` | crypto resilience 01: pinned external batteries run through the existing batch interface; the outcome vocabulary; a harness for Crucible's line protocol; defect-class controls; the published-defect register and its evaluation | Python standard library; the batteries themselves are external inputs, verified against `experiments/cr01/external-batteries.json` and not part of the repository |
| `walletwall_quantum.cv.diverse` (Python); `evm/src/slh.mjs`, `slh_impls.mjs`, `slh_rules.mjs`, `evm/probe/SlhProbe.sol` | diverse authorization 01: the composition checks (concatenation and strong nesting of an ML-DSA and an SLH-DSA signature) and the inputs of the EVM measurement, through the existing batch interface; the SLH-DSA measurement on the verifier-economics harness, with a second simulated network without the per-transaction gas cap and import-free reading rules that keep an out-of-gas call apart from a rejection | Python standard library; the EVM harness's packages; the measured verifier is external and pinned (`evm/slh-upstream.lock.json`) |
| `walletwall_quantum.hbf` (Python); `evm/src/hbf.mjs`, `hbf_impls.mjs`, `hbf_upstream.mjs`, `hbf_rules.mjs`, `evm/probe/HbfPrimitives.sol`, `evm/probe/Sha512*.sol` | hash-based feasibility 01: the hash functions of the pinned SLH-DSA verifier and four published SHA-512 implementations, measured in isolation on the verifier-economics harness, with a third simulated network without the contract size limits and import-free reading rules that keep a gas figure only with a correct output; parameter sets read from a file and refused unless their stated sizes follow from the formulas of FIPS 205; the sealed measurements of diverse authorization 01 split by hash function, and costs derived as ranges with an out-of-sample check | Python standard library; the EVM harness's packages; the measured sources are external and pinned (`evm/slh-upstream.lock.json`, `evm/sha512-upstream.lock.json`) |
| `walletwall_quantum.shf` (Python); `evm/src/shf.mjs`, `shf_impls.mjs`, `shf_upstream.mjs`, `shf_rules.mjs`, `evm/probe/LmsProbe.sol`; `tools/shf_vectors.py` | stateful hash feasibility 01: a published LMS and HSS verifier measured on the verifier-economics harness through its own entry point and, by a probe that inherits its source unchanged, on whole messages; import-free reading rules that keep a gas figure only with an accepted signature and never read a call that ended without a stated reason as a rejection; exact relations of gas to hash-chain steps, exact step statistics, a count of the digests two signatures under one leaf reveal, hash-call counts for XMSS; synthetic inputs made by two published Python implementations with their random source replaced by a public label | Python standard library and the contract mirror; the harness's existing packages; the verifier, NIST's vectors and the two Python libraries are external inputs, pinned and not part of the repository |
| `walletwall_quantum.shc` (Python); `evm/src/shc.mjs`; `tools/shc_vectors.py` | stateful hash conformance 01: the known answers of RFC 8554 Appendix F and RFC 9858 Appendix A extracted from pinned copies and checked against the committed extraction, cases derived from them by one stated change, synthetic HSS inputs, and two off-chain opinions on each (the tool); every case run through the three published entry points and, by the probe of stateful hash feasibility 01, the published verification function, with no verification code of the harness's own; every answer placed in a category by what the case is and by the scope each contract states (the analysis) | Python standard library; the harness's existing packages, builds, probe and reading rules; the verifier, NIST's vectors, the RFC copies and the two Python libraries are external inputs, pinned and not part of the repository |
| `walletwall_quantum.emc` (Python); `evm/src/emc.mjs`, `emc_upstream.mjs`, `evm/probe/EmcForward.sol`, `evm/probe/EmcSkaleLib.sol` | EVM ML-DSA conformance 01: the case file built from the pinned ACVP and Wycheproof files with dilithium-py's opinion on each case; every case run through the ZKNOX builds of verifier economics 01 and four entries of a second pinned verifier (vendor contracts through one forwarding probe, the library entries through a harness contract), keys prepared by each vendor's own route; the key data each verifier reads decoded and compared with an independent expansion; derived inputs on synthetic keys; every outcome placed in a class against the battery's expectation (the analysis) | Python standard library and dilithium-py (the pinned oracle); the harness's existing packages; both verifiers, the batteries and the OpenZeppelin and interface sources are external inputs, pinned and not part of the repository |
| `walletwall_quantum.g2v` (Python); `evm/src/g2v.mjs`, `g2v_rules.mjs` | Gen-2 verifier conformance 01: the verifier built from the sources the public Vault repository vendors and compared with its build record and with the upstream build; the two experimental closures compiled as the Vault compiles them and only their view functions called, to read the messages and contexts they compute; keys, signatures and opinions from the six validated implementations through the batch format of crypto validation 01; every case put to the verifier through the forwarding probe of EVM ML-DSA conformance 01, read by the acceptance rule the closures apply; that study's ML-DSA-65 battery replayed and compared with its sealed records; `g2v_rules.mjs` imports nothing and is tested offline | `ethers`, `hardhat`, `@noble/post-quantum` (the harness lockfile); `dilithium-py` |
| `evm/src/g2v_v2.mjs`, `g2v_build.mjs`; `experiments/g2g01/plan.json` | Gen-2 guardian conformance 01: the same runner, case builder and analysis reading a second plan format. `g2v_build.mjs` holds the build comparison and compilers both formats share, moved out of `g2v.mjs` unchanged; `g2v_v2.mjs` deploys the closures a plan states with the constructor arguments it states, checks each party against the closure's own derivation, reads each profile's message and compares it with its fields, and, where the plan states a request, makes that one state-changing call at the pinned block time; `g2v_rules.mjs` holds the rules of both plan formats and is tested offline | the same as the row above |
| `evm/src/g2v_v3.mjs`; `experiments/g2s01/plan.json` | Gen-2 stateful conformance 01: the same runner, case builder, analysis and table generator reading a third plan format, in which each closure has a script of state-changing calls. `g2v_v3.mjs` pins the block time of every call, makes trials on snapshots that it restores, keeps a model of each closure (holders, generations, nonces, recorded request) that the closure's getters must match after every step, names a refusal by the same call asked before the transaction and in the mined block, and reads each profile's message after the step the plan names. `planProblemsV3` in `g2v_rules.mjs` refuses a plan whose times go back, whose main line expects a refusal, or whose superseded key is not the one the script implies. The analysis derives generations, windows and timing rules again from the plan alone and reports the closures' behaviour under a verdict of its own. |
| `experiments/g2s02/plan.json` (same runner) | Gen-2 stateful conformance 02: the first stateful plan as a beginning, then the behaviour it left out. The runner gains the classical cancellation, seat trials that go unsigned where a seat has no message, trials marked as carrying two faults, calldata kept from an accepted trial for a later replay, the asset balance and the counters a plan names in its model, the closure's own bound, the state read after a refusal before its snapshot is restored, and a hash of the first storage slots around every call as a check on itself. All of it is switched on by fields only this plan has. The analysis derives the whole state, the refusal the order of checks gives before a signature is read, and the classical accounting from the plan alone (`initial_state`, `applied`, `structural_rule`, `state_matches`). |
| `experiments/g2s03/plan.json`, `evm/g2s03-vault.lock.json`; `tools/g2v_revision_controls.py` | Gen-2 stateful conformance 03: the previous plan on one later Vault commit, with the same labels. New plan fields, each switched on only by this plan: `previous` (the sealed study it follows and the differences declared before the run), `statements` (quotations the runner looks for on one line of a pinned file), `dispositions` (the class given to each finding answered), `vault.documents` (files pinned because they are quoted), `mixedPrincipals` (a party with one principal's ECDSA key and another key id's ML-DSA-65 key) and, on a step, `rosterBy` (who signs for an incoming seat). The analysis gains `revision`: every step, message, deployed code and conformance class compared with the earlier package, read as sealed, and each class held to the measurement; it is a third verdict beside conformance and behaviour. The tool derives the two crossed control plans. |
| `walletwall_quantum.vreg` (Python: `taxonomy`, `baseline`, `register`, `compare`, `detect`, `records`); `evm/src/vreg.mjs`, `vreg_suite.mjs`, `evm/probe/VregGas.sol`; `evm/tools/vreg_verify.mjs`, `vreg_gates.mjs`; `tools/vreg_report.py`, `tools/eip8355_check.py`; `experiments/vr01/` | verifier regression 01 (R-31): a versioned framework that compares verifier builds with a sealed baseline. A suite names the subjects (a pinned commit, compiler and settings, and the interface the harness calls), each a replay of a baseline build or a candidate of the same lineage; the EVM runner (expensive, run by hand) puts the baseline's cases, its binding inputs and a gas-boundary sweep through every subject and through deliberately defective controls, reusing the case builder, the forwarding probe and the compiler wrapper of EVM ML-DSA conformance 01; the comparison (cheap, deterministic) refuses records that are not a run of the suite, checks that the replay reproduced the sealed records (outcome and gas, the runtime bytes of the build and of the forwarding probe, and the baseline's complete key inventory), then classifies every observation and every regression of battery cases and binding inputs alike, compares each candidate with its predecessor, evaluates the append-only fixture register (an input nobody ran is a harness-induced failure, never passed) and credits each control only with the classes it caused against its base build; a second implementation in Node.js recounts it; a release-change detector compares the watched refs with their pins over saved `git ls-remote` output | Python standard library and the lab's evidence checker; Node.js built-ins for the rules, the recount and the tests; the harness's existing packages for the runner; the verifiers and the batteries are external inputs, pinned and not part of the repository |

Why five crates: the four proposed crates plus a binary crate. A binary that links every
research crate cannot live inside `lab-core` without a dependency cycle, and keeping the
cryptographic dependencies out of `lab-core` keeps the evidence code small and auditable.

## Exchange between Rust and Python

Only versioned JSON artifacts cross the language boundary: no shared memory, no bindings (no
PyO3 or maturin). Both sides implement the same contract and are tested against:

- `tests/vectors/jcs-ww-reference.json`: canonical texts and L1 digests produced by the
  WalletWall reference implementation (copilot `canonical.ts` and `preimage.ts`);
- `tests/vectors/artifacts/`: byte-exact valid and invalid artifacts with declared outcomes;
- `python/tests/test_cross_language.py`: artifacts and evidence packages produced by one
  language are verified by the other with identical identities, and the package files the two
  languages write are byte-identical.

The authorization message serializers (Rust, Python, TypeScript) share no code: each is tested
against the golden vectors in `tests/vectors/authorization/`, which the Python reference
generates and the two others must reproduce byte for byte, refusal codes included.

## Determinism and provenance

Every artifact records the git commit and whether the tree was dirty (untracked files under
`evidence/` excepted), the producer version, dependency versions (Rust versions are read from
`Cargo.lock` at build time, together with the SHA-512 of `Cargo.lock`), the platform, the
compiler or interpreter, and the SHA-512 of the `wwql` executable that produced it.

## Isolation from production

No WalletWall production service depends on this repository. Research outputs may inform the
Vault, Quantum Wall, Evidence, the Exposure Journal and assurance research only through
reviewed, versioned artifact interfaces; nothing is admitted into a production security
assessment automatically.
