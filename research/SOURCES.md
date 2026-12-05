# Sources

Verification status:
**A** = abstract and metadata retrieved from the arXiv API on 2026-12-05;
**S** = source code read at the pinned commit;
**R** = registry or advisory database queried on 2026-12-05;
**K** = bibliographic details known to the authors of this file but not re-fetched;
**W** = web page read on 2026-12-05 (its claims are reported, not independently verified).

## Standards

| Source | Class | Date | Used for | Status |
| --- | --- | --- | --- | --- |
| NIST FIPS 204, Module-Lattice-Based Digital Signature Standard (ML-DSA) | standard | Aug 2024 | ML-DSA-65 sizes (Table 2: pk 1952, sk 4032, sig 3309 bytes), Algorithms 1-3, HintBitUnpack (Algorithm 21) | K; sizes also checked against the implementation by unit test |
| NIST FIPS 205, Stateless Hash-Based Digital Signature Standard (SLH-DSA) | standard | Aug 2024 | SLH-DSA-SHA2-192s sizes (Table 2: pk 48, sk 96, sig 16224 bytes), Algorithms 18, 21, 22, 24 | K; sizes checked by unit test |
| NIST FIPS 180-4, Secure Hash Standard | standard | Aug 2015 | SHA-512 known answers ("abc", empty string) | K |
| RFC 8785, JSON Canonicalization Scheme | standard (IETF, Informational) | Jun 2020 | canonical JSON (as restricted by WWIP 0.1) | K |
| RFC 8259 (JSON), RFC 6901 (JSON Pointer), RFC 3339 (timestamps) | standards | 2017 / 2013 / 2002 | document grammar, error pointers, UTC times | K |
| JSON Schema 2020-12 | specification | 2022 | the artifact contract schema | K |

## WalletWall specifications and implementations

| Source | Class | Date / revision | Used for | Status |
| --- | --- | --- | --- | --- |
| WalletWall Integrity Profile (WWIP) 0.1 | specification; experimental, pre-release and unaudited | published 2026-12-05: `spec/INTEGRITY_PROFILE.md` in Wallet-Wall/walletwall-copilot at merge commit 3c2474e66fdeb40307c34e7572f358c818ccbfaa | JCS-WW rules (section 3.4, TU-4), L0 (section 7), L1 construction and the closed tag registry (section 8, TU-6, invariant I-5), Manifest 0.1 schema (section 9.1), RelPath grammar (section 6.1), registry tag `walletwall.integrity/0.1/manifest` | read; both evidence packages checked with its public verifier (C-012) |
| Wallet-Wall/walletwall-copilot `packages/mcp/src/canonical.ts`, `preimage.ts` | implementation | commit e26d3ef1, a parent of main merge 09f842f9 with the identical tree 20368fca (checked with the GitHub API on 2026-12-05) | reference outputs in `tests/vectors/jcs-ww-reference.json` | S (file SHA-512s recorded in the vector file) |

## Quantum resource estimation

| Source | Class | Date | Used for | Status |
| --- | --- | --- | --- | --- |
| M. E. Beverland et al., "Assessing requirements to scale to practical quantum advantage", arXiv:2211.07629 | preprint | 2022-11-14 | the surface-code resource model framework | A |
| microsoft/qsharp, `source/resource_estimator` (Azure Quantum Resource Estimator), MIT licence | implementation | commit 2f390c28 (2026-12-05) | exact formulas and constants: a = 0.03, p* = 0.01, 2 d^2 qubits, (4 t_2q + 2 t_meas) d cycle, 2Q + ceil(sqrt(8Q)) + 1 layout, 3 cycles per CCZ, 4 magic states per CCZ, eps/3 split, inverse distance formula, maximum distance 50, gate-based presets | S |
| M. Roetteler, M. Naehrig, K. M. Svore, K. Lauter, "Quantum resource estimates for computing elliptic curve discrete logarithms", arXiv:1706.06752 (ASIACRYPT 2017) | peer-reviewed (preprint version read) | 2017 (v2 2017-10-31) | logical upper bounds 9n + 2 ceil(log2 n) + 10 qubits, 448 n^3 log2 n + 4090 n^3 Toffoli gates | A |
| A. G. Fowler, M. Mariantoni, J. M. Martinis, A. N. Cleland, "Surface codes: Towards practical large-scale quantum computation", Phys. Rev. A 86, 032324 | peer-reviewed | 2012 | background on the surface code | A |
| T. Haener, S. Jaques, M. Naehrig, M. Roetteler, M. Soeken, "Improved quantum circuits for elliptic curve discrete logarithms", arXiv:2001.09580 | preprint (published at PQCrypto 2020: K) | 2020-01-27 | context: later circuits reduce costs; not modelled | A |
| D. Litinski, "How to compute a 256-bit elliptic curve private key with only 50 million Toffoli gates", arXiv:2306.08585 | preprint | 2023-06-14 | context: active-volume architecture, not comparable with the 2D model; not modelled | A |
| C. Gidney, "How to factor 2048 bit RSA integers with less than a million noisy qubits", arXiv:2505.15917 | preprint | 2025-05-21 | context: current RSA-2048 estimate (0.1% gate error, 1 us cycle, 10 us reaction time); not modelled | A |

## Quantum algorithms and statistics

| Source | Class | Date | Used for | Status |
| --- | --- | --- | --- | --- |
| L. K. Grover, "A fast quantum mechanical algorithm for database search", arXiv:quant-ph/9605043 (STOC 1996) | peer-reviewed | 1996 | Grover search; iteration count | A |
| J. F. Clauser, M. A. Horne, A. Shimony, R. A. Holt, Phys. Rev. Lett. 23, 880 | peer-reviewed | 1969 | the CHSH inequality (classical bound 2) | K |
| B. S. Cirel'son (Tsirelson), Lett. Math. Phys. 4, 93 | peer-reviewed | 1980 | the quantum bound 2 sqrt(2) | K |
| C. J. Clopper, E. S. Pearson, Biometrika 26(4), 404-413 | peer-reviewed | 1934 | exact binomial confidence intervals | K |

## Research context (tracked, not reproduced)

| Source | Class | Date | Relevance | Status |
| --- | --- | --- | --- | --- |
| Cryptography Incident Review Group (CIRG), "Initial Assessment of Anthropic's Findings on Lattice Cryptography", cirg.org/statements/1 | statement of an expert group (not peer-reviewed) | 2026-11-30 | Reports a claimed quantum quasi-polynomial-time algorithm for certain module-lattice problems; assesses its cost for the NIST structured-lattice standards (ML-KEM, ML-DSA) as far beyond practical reach, with asymptotic rather than concrete significance; recommends continuing the transition to post-quantum cryptography, the highest security level an application can support, hybrids across different mathematical foundations, and agility. Relevant to the choice of ML-DSA-65 and to roadmap items R-4, R-5 and R-7. | W |
| RustCrypto/signatures issue 1512 | maintainer tracking issue | 2026-11-29 (closed 2026-12-01) | the ml-dsa maintainers' pointer to the CIRG statement | W |

## Software and advisories (registry state on 2026-12-05, status R)

See `docs/DEPENDENCIES.md` for versions, licences and every advisory considered, including:
GHSA-5x2r-hc65-25f9, GHSA-h37v-hp6w-2pp8, GHSA-hcp2-x6j4-29j7 / RUSTSEC-2025-0144 (ml-dsa, all
fixed before 0.1.2); RUSTSEC-2026-0166 and RUSTSEC-2026-0586 (pqcrypto-mldsa, reason for its
exclusion); GHSA-6m2c-76ff-6vrf and GHSA-fpmr-m242-xm7x (Qiskit QPY decoding).
