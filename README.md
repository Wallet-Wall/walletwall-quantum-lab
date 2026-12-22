# WalletWall Quantum Lab

WalletWall's independent research laboratory for quantum computing, post-quantum cryptography,
computational security and cryptographic resilience.

> **Status: experimental research foundation (December 2026). Not audited, and not used by any
> WalletWall production service.** Nothing here is a security assessment of any real system.
> Simulations are not hardware measurements, and model outputs are not predictions.

The lab produces **reproducible, verifiable research artifacts**: every result states its
inputs, assumptions, source revision, dependency versions, environment and limitations, and
carries SHA-512 commitments that any reader can recompute.

## What exists today

| Capability | What it does | Where |
| --- | --- | --- |
| QL-01 quantum simulation | Bell/CHSH entanglement control and Grover search (2-4 qubits) on a classical simulator (Qiskit Aer), ideal versus a synthetic noise model; exact statevector checks, Clopper-Pearson intervals, circuit depth and gate counts | `python/walletwall_quantum/ql01.py` |
| QL-02 resource model | The surface-code model of Beverland et al. (2022), as implemented by the Azure Quantum Resource Estimator, applied to the Roetteler et al. (2017) logical upper bounds for a 256-bit prime-field elliptic curve: conditional model outputs with a sensitivity grid (model 0.2 adds a guarded code-distance rule with an exact-arithmetic check) | `crates/lab-resource-models` |
| QL-03 post-quantum benchmarks | ML-DSA-65 (FIPS 204) and SLH-DSA-SHA2-192s (FIPS 205) with RustCrypto implementations: bounded timing (preliminary), sizes, heap use, and invalid-signature rejection checks | `crates/lab-pqc-bench` |
| Artifact contract | A versioned, number-free JSON envelope shared by Rust and Python, with a JSON Schema | `schemas/`, `crates/lab-core`, `python/walletwall_quantum/artifact.py` |
| SHA-512 evidence | JCS-WW canonical JSON, SHA-512 commitments with domain separation, WWIP 0.1 format manifests | `crates/lab-core`, `crates/lab-evidence`, `python/walletwall_quantum/evidence.py` |
| Authorization message format 1 (proposed) | A fixed-length canonical encoding for future Vault authorizations, with strict decoders, a canonical text form, SHA-512 commitments and ML-DSA signing inputs; reference serializers in Rust, Python and TypeScript tested against one set of golden vectors (research profile only, not adopted) | `research/AUTHORIZATION-MESSAGE-1.md`, `crates/lab-authorization`, `python/walletwall_quantum/authorization.py`, `typescript/`, `tests/vectors/authorization/` |
| EVM verifier economics | Gas, size and capacity of published ML-DSA-65 and ML-DSA-87 EVM verifiers on a local simulated EVM, for the 371-byte authorization message under its class contexts; key storage versus calldata; scheduled and proposed rule changes kept apart from measurements (research only, nothing deployed) | `evm/`, `research/VERIFIER-ECONOMICS-01.md` |
| QL-04 security margins (first increment) | Generic attack costs of hash functions by property, checked against the NIST tables; quantum costs in the query model and under a depth limit; NIST categories as floors with their reference figures; published lattice estimates read against them; a weakest-link model of authorization profiles (digest signing, larger parameter sets, dual signatures, migration windows); every figure labelled normative, guidance, published, derived, conditional, measured or unresolved (arithmetic on published figures; nothing is attacked and no date is predicted) | `python/walletwall_quantum/margins/`, `experiments/ql04/`, `research/SECURITY-MARGINS-01.md` |
| Crypto resilience (external batteries) | The six validated ML-DSA implementations against the pinned Wycheproof ML-DSA vectors and the Crucible ML-DSA battery; nine outcomes of which three are passes; seven deliberately defective controls that show which battery sees which defect class; the status of the locked versions against nineteen published defects | `python/walletwall_quantum/cv/` (`wycheproof`, `crucible`, `controls`, `defects`), `experiments/cr01/`, `tools/cr_report.py` |
| Diverse authorization (two foundations) | Published constructions for joining two signatures, executed with ML-DSA and SLH-DSA on the six implementations (concatenation and strong nesting; what each component verifies as, and where); a published SLH-DSA verifier measured on a local simulated EVM for the six SHA2 parameter sets, alone and beside the ML-DSA verifiers, with out-of-gas kept apart from rejection (research only; no construction defined, no profile selected, nothing deployed) | `python/walletwall_quantum/cv/diverse.py`, `evm/src/slh.mjs`, `tools/da_report.py`, `research/DIVERSE-AUTHORIZATION-01.md` |
| Hash-based feasibility (categories 3 and 5) | The NIST draft that adds SLH-DSA parameter sets limited to 2^24 signatures, read, with its SHA2 sets priced from their counts; the hash functions of the measured SLH-DSA verifier and four published SHA-512 implementations measured one call at a time on a local simulated EVM; the sealed verification measurements split by hash function; native, proof-based and stateful routes described from their specifications (research only; no parameter set, combiner or primitive defined, no profile selected, nothing deployed; every figure for a draft set is derived, not measured) | `python/walletwall_quantum/hbf/`, `evm/src/hbf.mjs`, `tools/hbf_report.py`, `research/HASH-BASED-FEASIBILITY-01.md` |
| Stateful hash feasibility (LMS, HSS, XMSS) | A published, MIT-licensed LMS and HSS verifier measured on a local simulated EVM for the SHA-256 and SHA-256/192 parameter sets: its gas measured as exact relations and its authors' published figures compared with them, cost and size by parameter set, verification of whole messages, what it accepts, rejects, refuses and leaves without a verdict, and that it accepts two signatures under one leaf; NIST SP 800-208, the RFCs and NSA guidance read for what they require of state, hardware and backup; verifier independence assessed in five separate dimensions (research only; synthetic keys; no scheme, parameter set or state-management method defined, no profile selected, nothing deployed) | `python/walletwall_quantum/shf/`, `evm/src/shf.mjs`, `evm/probe/LmsProbe.sol`, `experiments/shf01/`, `tools/shf_vectors.py`, `tools/shf_report.py` |
| Stateful hash conformance (RFC 8554 and RFC 9858 known answers) | The LMS and HSS verifier of stateful hash feasibility 01, pinned and unchanged, against every known answer RFC 8554 Appendix F and RFC 9858 Appendix A publish, NIST's sixteen LMS cases, thirteen single changes to each published SHA-256 and SHA-256/192 signature, and synthetic HSS inputs: every answer sorted, against what each contract states it implements, as accepted, rejected, unsupported and refused, left without a verdict, or not executed; the two published Python signers reproduce the published signatures from the published seeds (research only; no verifier added; no scheme, parameter set or profile defined or selected; nothing deployed) | `python/walletwall_quantum/shc/`, `evm/src/shc.mjs`, `experiments/shc01/`, `tools/shc_vectors.py`, `tools/shc_report.py` |
| EVM ML-DSA conformance (two on-chain verifiers) | The NIST ACVP and Wycheproof ML-DSA-65 and ML-DSA-87 verification cases through the three ZKNOX verifier builds of verifier economics 01 and through a second, independently written on-chain verifier (skalenetwork/mldsa-solidity) in four entries, on a local simulated EVM: every outcome placed against the battery's expectation as accepted, rejected, refused at the interface, without a verdict, or not expressible, beside noble, dilithium-py and the six implementations' sealed outcomes; the key data each verifier reads compared with an independent expansion; what binds that data to the public key, on synthetic keys (research only; no verifier added; no architecture, interface or profile selected; nothing deployed) | `python/walletwall_quantum/emc/`, `evm/src/emc.mjs`, `evm/probe/EmcForward.sol`, `evm/probe/EmcSkaleLib.sol`, `tools/emc_report.py`, `research/EVM-MLDSA-CONFORMANCE-01.md` |
| Gen-2 verifier conformance (the verifier the experimental Generation-2 closures call) | The ML-DSA-65 verifier that two experimental closure prototypes of the public Vault repository call, on a local simulated EVM: which bytes it is (the Vault's build reproduced; the same code as the upstream build once line endings and the compiler's metadata are set aside), the NIST ACVP and Wycheproof ML-DSA-65 cases replayed on it against the sealed records of EVM ML-DSA conformance 01, and signatures over the closures' own spend and rotation messages made by six implementations and put to all of them, to noble and to the verifier, with invalid inputs one stated change away from a valid one; every difference between parties listed; a handoff note for Vault engineering (research only: nothing deployed, selected or admitted) | `evm/src/g2v.mjs`, `python/walletwall_quantum/g2v`, `research/GEN2-VERIFIER-CONFORMANCE-01.md` |
| Gen-2 guardian conformance (guardian and delayed recovery messages) | The same verifier on the messages of the Vault repository's experimental guardian closure and delayed recovery closure, with the first study's harness generalised to read closures, parties and message functions from a plan and shown to reproduce that study's sealed records: 25 message profiles across four roles, each message compared with its fields; signatures from six implementations put to all of them, to noble and to the verifier, with invalid inputs that include a valid signature offered for another role, seat, act or closure; one recovery request made at a pinned block time so that the messages naming it reproduce; a handoff note for Vault engineering (verifier conformance only: nothing deployed, selected or admitted) | `experiments/g2g01/plan.json`, `evm/src/g2v_v2.mjs`, `research/GEN2-GUARDIAN-CONFORMANCE-01.md` |
| Gen-2 stateful conformance (messages across state transitions) | The same harness with a script of state-changing calls per closure, each mined at a pinned block time in an isolated local EVM: recoveries executed and rosters replaced in the Vault repository's experimental guardian closure and delayed recovery closure, then 29 message profiles read at five states and compared with independently built fields, every message function read where its generation slots can be told apart; signatures from six implementations put to all of them, to noble and to the verifier, including signatures by keys that held a role before. What the closures did with each of the 46 scripted calls (superseded parties, replays, the boundaries of the recovery window) is recorded apart, as behaviour observed on those inputs and not as assurance. Both earlier studies are reproduced byte for byte by the extended code. | `research/GEN2-STATEFUL-CONFORMANCE-01.md`, `evidence/gen2-stateful-conformance-01` |
| Gen-2 stateful conformance 02 (remaining authorization behaviour) | The behaviour the first stateful study listed as not exercised, on the same harness and the same pinned Vault revisions: the classical cancellation with its count, its seconds and its boundaries; seats that are repeated, out of order or outside the roster, and approvals of which one is valid; a deadline boundary of every function that takes one; execution and initiation after a cancellation; a cancellation and a proof made for one request offered to the next. 162 scripted calls at pinned block times, the state read after each and compared with one derived from the plan alone. What the Vault sources state as intended is set beside what was measured, and ten ambiguities are reported to Vault engineering without resolving them. Behaviour observed, not assurance; no contract changed. The three earlier studies are reproduced byte for byte. | `research/GEN2-STATEFUL-CONFORMANCE-02.md`, `evidence/gen2-stateful-conformance-02` |
| Gen-2 stateful conformance 03 (the revised recovery closure) | Vault engineering answered the nine ambiguities of the study above in a later public revision, changing one behaviour of the delayed recovery closure and stating eight as intended. This study pins that revision, inspects the change, and repeats the earlier scripts on it with the same keys and parties: 199 scripted calls, every step and message compared with the earlier study's sealed records under differences declared before the run. One step answers differently, the declared one; the guardian closure's deployed code and messages are byte for byte the same. Each of the nine findings is classed against what was measured, with the response's own words looked for in the pinned sources. Three crossed controls show the harness tells the revisions apart. Behaviour observed, not assurance; intent is quoted, not assessed; no contract changed. The four earlier studies are reproduced byte for byte. | `research/GEN2-STATEFUL-CONFORMANCE-03.md`, `evidence/gen2-stateful-conformance-03` |
| Gen-2 verifier conformance 02 (the verifier lifecycle) | Two further closures of the public Vault repository can change the verifier a vault trusts: one replaces a verifier that answers, on the credential's word; the other replaces one that has stopped answering, through a delayed recovery approved by the guardians. One public commit is pinned and compared across the three pull requests that carry the closures. Twenty vaults are born, each over one verifier and with the eligible code named at its birth, among deployments of the build under test, stand-ins that revert, answer false, answer true or use up their gas, and two fixtures of the Vault's own sources; they are taken through 227 scripted calls at pinned block times; every answer is derived a second time from the plan alone. Every case is put, under the key handle published once, to four deployments of the verifier. Each property is set beside what it rests on: what genesis named, a verifier's correctness, or a verifier's availability. Two sentences of the Vault's documents that can be read to say something the contracts do not do, and two open decisions with their baseline measured, are handed to engineering. The study was reviewed independently, twice, before it was sealed. Behaviour observed and interoperability measured, not assurance of the implementation; no contract was changed and no change to one is proposed. The five earlier studies are reproduced byte for byte. | `research/GEN2-VERIFIER-CONFORMANCE-02.md`, `evidence/gen2-verifier-conformance-02` |
| Gen-2 evidence continuity 01 (which evidence still applies) | The six Gen-2 conformance studies pinned the Vault files they read under commits that branches have since left behind. A dependency inventory of the six, derived from their sealed packages, and a checker that reads one revision from a local Git object store answer separately, for each study: does the sealed evidence still verify, are the inputs that are compiled or run the bytes that were evaluated, are the documents the bytes that were read, were the records reproduced (by a run record supplied now, or earlier), and what follows. A moved branch changes nothing; a comment in a pinned contract moves a study to revalidation; a corrected README moves it to a documentation review; an earlier study that a later one follows stays an observation of its own revision. Sealed run on eleven revisions of the Vault's history against the outcome declared for every study at each (for the two newest, before the checker was run on them); the six studies run again and byte-identical; single-change wrong versions of the checker, of ten kinds, run against its tests. Compiles and runs nothing from the Vault. Research infrastructure, not an admission | `research/GEN2-EVIDENCE-CONTINUITY-01.md`, `research/gen2-evidence-continuity-01-runbook.md`, `evidence/gen2-evidence-continuity-01` |
| Verifier regression (a framework, R-31) | A versioned framework that compares verifier builds with a sealed baseline: pinned subjects replayed and compared input by input, ten observation classes of which three pass, eight regression classes, each candidate also compared with its predecessor, an append-only fixture register, a gas-boundary sweep, a deliberately defective control per class, an independent recount in a second language and a release-change detector (not scheduled); its first suite runs two newer revisions of the ZKNOX ML-DSA-65 and ML-DSA-87 verifiers against the EVM ML-DSA conformance 01 baseline on a local simulated EVM (research only; no verifier selected; nothing deployed) | `python/walletwall_quantum/vreg/`, `evm/src/vreg.mjs`, `evm/src/vreg_suite.mjs`, `evm/tools/vreg_verify.mjs`, `evm/tools/vreg_gates.mjs`, `experiments/vr01/`, `tools/vreg_report.py`, `tools/eip8355_check.py`, `research/VERIFIER-REGRESSION-01.md` |

## Quick start (local only)

```text
cargo test --workspace                       # Rust: unit, vector, fixture and tamper tests
cargo build --release -p lab-cli             # the wwql command-line tool
python -m venv .venv
.venv/Scripts/python -m pip install -r python/requirements-lock.txt   (Linux/macOS: .venv/bin/python)
WWQL_REQUIRED=1 python -m pytest             # Python tests, including cross-language checks
node --test typescript/test/authorization.test.ts   # TypeScript serializer (Node.js 24, no dependencies)
```

The full research workflow (every command, in order) is in `docs/WORKFLOW.md`. Current results
and how to read them: `research/interpretations/ql-foundation-01-r1.md`, amended by
`research/interpretations/ql-foundation-01-r2.md`; every correction made
after review: `research/CORRECTIONS.md`; decisions: `docs/DECISIONS.md`; how this public history
maps to the reviewed one: `research/PROVENANCE.md`.
The validation of ML-DSA and SLH-DSA across implementations: `research/CRYPTO-VALIDATION-01.md`.
The conformance validation of ML-DSA public-key handling, and what admission still needs: `research/KEY-ADMISSION-01.md`.
The proposed authorization message format and its cross-language evidence: `research/AUTHORIZATION-MESSAGE-1.md`, `research/AUTHORIZATION-01.md`.
What ML-DSA verification costs inside the EVM, measured: `research/VERIFIER-ECONOMICS-01.md`.
Where an authorization profile's security floor is set, and what moves it: `research/SECURITY-MARGINS-01.md`.
How the validated implementations fare on external test batteries, and what each battery can see: `research/CRYPTO-RESILIENCE-01.md`.
What joining an ML-DSA and an SLH-DSA signature gives and does not give, and what SLH-DSA verification costs inside the EVM: `research/DIVERSE-AUTHORIZATION-01.md`.

## Layout

```text
crates/lab-core            strict JSON, JCS-WW, SHA-512 L0/L1, artifact contract, provenance
crates/lab-evidence        WWIP 0.1 format evidence packages (build and consistency check)
crates/lab-resource-models QL-02 surface-code model
crates/lab-pqc-bench       QL-03 ML-DSA-65 / SLH-DSA-SHA2-192s measurements
crates/lab-cli             the wwql binary
crates/lab-crypto-validation  the wwcv binary: ML-DSA and SLH-DSA across implementations
crates/lab-authorization   authorization message format 1: the Rust reference serializer
python/walletwall_quantum  QL-01 experiment and the Python mirror of the contract
typescript/                authorization message format 1: the TypeScript reference serializer
evm/                       EVM verifier-economics harness (local simulated EVM, research only)
python/walletwall_quantum/cv  OpenSSL and dilithium-py oracles, NIST ACVP runner, experiments
python/walletwall_quantum/margins  QL-04 security-margin model and its validation run
python/tests               Python tests (including Rust <-> Python compatibility)
schemas/                   artifact contract 0.1 (JSON Schema 2020-12)
experiments/               parameter files (the inputs of QL-01, QL-02 and QL-04)
tests/vectors/             reference JCS vectors and the cross-language fixture corpus
evidence/                  generated research artifacts and their SHA-512 manifest
research/                  methodology and sources
docs/                      architecture, contract, evidence, dependencies, limitations, roadmap
tools/                     dependency inventory, vector generators, negative controls, hygiene
```

## Principles

- **Scientific integrity.** Simulation is never presented as physical quantum computation; small
  demonstrations are never extrapolated to attack timelines; every number carries its
  assumptions and uncertainty.
- **SHA-512 by default.** WalletWall-controlled commitments use SHA-512; algorithms fixed by a
  standard or an ecosystem (for example SHAKE inside ML-DSA, SHA-256 checksums in Cargo.lock)
  are kept and recorded as justified exceptions.
- **One evidence architecture.** Canonicalization and the commitment construction are those of
  the WalletWall Integrity Profile (WWIP) 0.1, published in Wallet-Wall/walletwall-copilot
  (experimental, pre-release and unaudited); the lab does not define its own.
- **Synthetic inputs only.** No real wallet, key, person or system is ever a target.
- **Build Before Subscribe.** Local execution, no paid quantum hardware, no cloud accounts.

## Boundaries

No production service may depend on this repository, on Qiskit, or on quantum hardware.
Research results reach WalletWall products only through explicitly reviewed, versioned artifact
interfaces, never automatically. See `SECURITY.md` for the research and disclosure rules.

## License

MIT for original WalletWall code (see `LICENSE`). Third-party dependencies keep their own
licences (`docs/DEPENDENCIES.md`).
