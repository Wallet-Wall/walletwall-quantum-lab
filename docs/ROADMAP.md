# Research roadmap

Ordered by value to WalletWall's assurance research. Nothing here has started; each item needs
its own approval.

| Id | Item | Why | Notes |
| --- | --- | --- | --- |
| R-1 | Toolchain refresh | Rust 1.100.1 and CPython 3.13.18 were current at verification | re-run the full verification and compare results commitments |
| R-2 | Linux CI observation | the CI configuration exists but has never run | needs a remote repository |
| R-3 | Cross-check QL-02 against the Azure Quantum Resource Estimator itself | the lab reimplements the estimator's formulas; running the real estimator (local `qsharp` package, MIT) with the same logical counts would confirm them and add magic-state factories | optional extra dependency, local only |
| R-4 | Second implementations for ML-DSA-65 and SLH-DSA-SHA2-192s | cross-implementation interoperability (sign with one, verify with the other) catches bugs such as the 2026 UseHint advisory; candidates: `fips204`/`fips205`, `aws-lc-rs` | add NIST ACVP vectors as known answers |
| R-5 | QL-04 security margins | transparent models of generic classical preimage/collision search, idealized Grover query counts, and their gap to physical resource estimates; lattice versus hash-based assumption diversity | keep query complexity, physical estimates and demonstrated capability apart |
| R-6 | Updated logical estimates for ECDLP-256 | the 2017 upper bounds are far from the best known circuits | only with verified primary-source counts; never a timeline |
| R-7 | ML-DSA-44/87 and further SLH-DSA variants | the original scope lists them; this foundation measured the two Vault-relevant sets | same harness, new profiles |
| R-8 | Benchmark host discipline | isolated runs, CPU pinning, frequency control, repeated sessions, Linux | needed before any absolute timing is quoted outside the lab |
| R-9 | Stack-usage measurement | heap figures miss most of the working state | for example a guarded-stack probe in a child process |
| R-10 | Richer noise models | correlated and coherent errors, device-calibrated snapshots | only as clearly labelled scenarios |
| R-11 | WWIP verifier interoperability | check the lab's packages with the WWIP verifier once it exists | coordinate with the WWIP verifier work |
| R-12 | Signed attestations of evidence packages | authenticity, not only integrity | only after the WWIP and WallPrint attestation decisions |
