# Research roadmap

Ordered by value to WalletWall's assurance research. Nothing here has started; each item needs
its own approval. Independent cryptographic cross-validation (R-4) is the next priority (D-09).

| Id | Item | Why | Notes |
| --- | --- | --- | --- |
| R-1 | Toolchain refresh | Rust 1.100.1 and CPython 3.13.18 were current at verification | re-run the full verification and compare results commitments |
| R-2 | Linux CI observation | the CI configuration exists but has never run | needs the public repository (D-01) |
| R-3 | Cross-check QL-02 against the Azure Quantum Resource Estimator itself | the lab reimplements the estimator's formulas; running the real estimator (local `qsharp` package, MIT) with the same logical counts would confirm them and add magic-state factories | optional extra dependency, local only |
| R-4 | Second implementations for ML-DSA-65 and SLH-DSA-SHA2-192s | first iteration done: crypto validation 01 (`research/CRYPTO-VALIDATION-01.md`) with five more implementations and the NIST ACVP vectors | `aws-lc-rs` and further families remain candidates (R-14) |
| R-5 | QL-04 security margins | transparent models of generic classical preimage/collision search, idealized Grover query counts, and their gap to physical resource estimates; lattice versus hash-based assumption diversity | keep query complexity, physical estimates and demonstrated capability apart; track the CIRG assessment of 2026-11-30 (structured versus unstructured lattices, asymptotic versus concrete cost) from primary sources only |
| R-6 | Updated logical estimates for ECDLP-256 | the 2017 upper bounds are far from the best known circuits | only with verified primary-source counts; never a timeline |
| R-7 | ML-DSA-44/87 and further SLH-DSA variants | the original scope lists them; this foundation measured the two sets its scope named; the CIRG statement of 2026-11-30 recommends the highest security level an application can support, which makes ML-DSA-87 measurements more relevant | crypto validation 01 benchmarks ML-DSA-87 against ML-DSA-65 and runs the NIST vectors for every ML-DSA and SLH-DSA set |
| R-8 | Benchmark host discipline | isolated runs, CPU pinning, frequency control, repeated sessions, Linux | needed before any absolute timing is quoted outside the lab |
| R-9 | Stack-usage measurement | heap figures miss most of the working state | for example a guarded-stack probe in a child process |
| R-10 | Richer noise models | correlated and coherent errors, device-calibrated snapshots | only as clearly labelled scenarios |
| R-11 | WWIP verifier interoperability | first check done: the public WWIP 0.1 verifier accepted both packages (C-012); repeat for every new package and WWIP version | the WWIP verifier is experimental and unaudited |
| R-12 | Signed attestations of evidence packages | authenticity, not only integrity | only after the WWIP and WallPrint attestation decisions |
| R-13 | Code-distance selection that is safe by construction | select the distance in exact rational arithmetic, or bound every floating-point step with a machine-checked argument | turns the error argument of C-010 into a guarantee for every input; model 0.1 and 0.2 stay reproducible |
| R-14 | Crypto validation follow-ups | more families (aws-lc-rs, BoringSSL, mldsa-native, a JavaScript implementation); the OpenSSL library API on empty messages (the command line refuses them); Wycheproof-style edge cases; repeat on every implementation release | constant-time and side-channel properties stay out of scope without dedicated tooling |
| R-15 | Public-key admission assurance for ML-DSA | key admission 01 completed conformance validation only (`research/KEY-ADMISSION-01.md`); what an immutable registry should require before it admits a key is open (Q-1 to Q-7 there) | needs independent professional cryptographic review before any admission policy or Vault requirement is recommended; no policy comparison has been made |
