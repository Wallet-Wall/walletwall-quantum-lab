# Decisions

Decisions about this repository, recorded when they are made. Decided on 2026-12-05 after review
of the foundation; status as of that date.

| Id | Decision | Status |
| --- | --- | --- |
| D-01 | Publish the laboratory as the public repository `Wallet-Wall/walletwall-quantum-lab`, after the final publication checks pass. | approved; publication follows the checks |
| D-02 | Keep the research commits and their provenance; make corrections as additive commits. If the public history must be sanitized, preserve the original local history and evidence. | approved |
| D-03 | The domain tags `walletwall.quantum-lab/0.1/{artifact,inputs,results}` are lab-owned and use the WWIP 0.1 construction. Registration with WWIP is requested and is not confirmed; no document claims normative registration. | approved; WWIP 0.1's registry is closed, so the tags stay lab-owned; registering them would need a new WWIP version, a decision not taken (C-012) |
| D-04 | Keep the verified toolchain versions (Rust 1.96.0, CPython 3.13.14) unless a security or compatibility issue requires an upgrade. | approved |
| D-05 | Enable the lightweight CI with every action pinned to a full commit SHA. | approved |
| D-06 | Treat all current benchmark timings as preliminary. | approved |
| D-07 | The QL-02 resource-model results are conditional model outputs, approved subject to the corrections in `research/CORRECTIONS.md`. | approved |
| D-08 | MIT licence, "Copyright (c) 2026 WalletWall"; third-party notices preserved in `THIRD-PARTY-NOTICES.md`. | approved |
| D-09 | Independent cryptographic cross-validation (roadmap R-4) is the next research priority. | approved; first iteration done (crypto validation 01) |
| D-10 | A minimal reproducible report of the slh-dsa 0.2.0 feature-wiring compile failure is prepared and submitted upstream only after review. | approved; not submitted |
| D-11 | Public material contains no private references and no internal operational identifiers. | approved; applied |
| D-12 | No external paid audit before 2027; no recurring costs, quantum hardware spending or warehouse execution. | approved |
| D-13 | Crypto validation 01 uses only established implementations, synthetic keys and messages and no new cryptographic primitive; it is developed separately and published separately from the foundation. | approved |
| D-14 | RUSTSEC-2026-0173 (`proc-macro-error2` unmaintained) is accepted as a research-only exception for the crypto validation: only this advisory, for the exact locked version, enforced by `tools/lock_audit.py`; revisited before any production adoption of libcrux (`docs/DEPENDENCIES.md`). | approved 2026-12-05, conditionally; the three conditions (build-time only, no other known advisory, no compatible maintained alternative) confirmed the same day |
| D-15 | The independence matrix is computed from each record's measurements: every relation is shared, separate or unknown, with its basis (measured, documented, both, or none) and its claim. A relation is separate only when every measured identity of both families is reviewed at its exact name and version; any other identity leaves it unknown, and a different package name or version is never read as independence. Separation is documented, never demonstrated implementation independence (`research/INDEPENDENCE-02.md`). | directed 2026-12-05 (independence 02, review item IND-R01); applied to the crypto validation 01 measurements |
| D-16 | Authorization 01 proposes authorization message format 1 under a lab research profile (every tag and context begins with `walletwall.quantum-lab/authz/1`), so no research vector or signature is valid in a deployment's domain; a deployment defines its own profile. The TypeScript serializer uses only Node.js built-ins with type stripping (no new dependency) and CI runs it with `actions/setup-node` pinned by commit. | accepted 2026-12-06 for this research-only profile, after independent review; no production protocol adoption is authorized |
| D-17 | Verifier economics 01 measures published EVM ML-DSA verifiers (ZKNOX, pinned by commit and file SHA-512) on a local simulated EVM only, with the dependency set the public Vault repository pins: an exact subset of its lockfile, derived and checked at setup and not committed (`evm/lock-source.json`). Measured, derived, estimated and hypothetical figures are labelled apart; the results tables are rendered from the sealed package and checked by CI with Node.js built-ins only. No contract is deployed and nothing is adopted. | proposed 2026-12-06 for independent review |
