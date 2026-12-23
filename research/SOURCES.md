# Sources

Verification status:
**A** = abstract and metadata retrieved from the arXiv API on 2026-12-05;
**S** = source code read at the pinned commit;
**R** = registry or advisory database queried on 2026-12-05;
**K** = bibliographic details known to the authors of this file but not re-fetched;
**W** = web page read on 2026-12-05 (its claims are reported, not independently verified);
**P** = sections of a standard read in a local copy whose SHA-256 and SHA-512 are recorded in the row.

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

## Public-key admission (key admission 01)

The three NIST documents were downloaded from nvlpubs.nist.gov on 2026-11-13 (HTTP 200), unmodified; the
file name is the one shown. Prose that cites them is in `research/KEY-ADMISSION-01.md`.

| Source | Class | Date | Used for | Status |
| --- | --- | --- | --- | --- |
| NIST FIPS 204, `NIST.FIPS.204.pdf`, 3,291,746 bytes, DOI 10.6028/NIST.FIPS.204 | standard | Aug 2024 | sections 3.5, 3.6.1, 3.6.2, 4 and 7.2, Algorithms 2, 3, 6, 7, 8, 22 and 23, Appendix D.3: lengths, pkEncode and pkDecode, KeyGen and tr, signing and verification, seed generation, the absence of a public-key validation procedure | P; SHA-256 `57239b9f84c03227eda3ca0991204dc7764c79af9ce2e6824eda774918d46b6b`, SHA-512 `bf839a1d8f4f2a212e41b7e5e16906656a9e891a3492f8f87fe7fc4aad0aaadb41c9a4726a38d097b86ae0d429d4707807f28c7ed0db77c8d7937caf367beb8c` |
| NIST FIPS 186-5, `NIST.FIPS.186-5.pdf`, 1,844,414 bytes | standard | Feb 2023 | section 3.3 (assurances before a verified signature is accepted) and the definition of assurance of public-key validity | P; SHA-256 `fbb9c7c2ba442f03c57b63b43c888311903c9d0f29f89b06efdebd9b619140c5`, SHA-512 `14129b0c3fd283c17014ff091f1d62d2593553ed6f0420d632003cfd2238d531bca9dd6cc1d56574ecc615b2cb63de5a4cb882947f8abf5eecd1a87d9e44e4f6` |
| NIST SP 800-89, Recommendation for Obtaining Assurances for Digital Signature Applications, `nistspecialpublication800-89.pdf`, 226,272 bytes | standard (recommendation) | Nov 2006 | sections 5 (public-key validity: 5.1, 5.2, 5.3), 6 (possession: 6.1, 6.3.1.1, 6.3.2) and 7 | P; SHA-256 `5fe82a3a38701547d96f3f0e810b7df5637d5c6723b7c30e17bc9caf4b613810`, SHA-512 `8e4a2f2c2b7208596630bfa5e715d29c7327c940c89f7d4d0b2fe955044a2cf47c6535d313f69ba174c0c55c05ae7684b525bf6055cd6ac6e27454c50a8d46fe` |
| RFC 9881, ML-DSA algorithm identifiers and key formats for X.509 certificates and CRLs (J. Massimo, P. Kampanakis, S. Turner, B. E. Westerbaan), rfc-editor.org | standard (IETF, Standards Track) | Oct 2025 | sections 2 to 4, 6, 8 and 9: raw public-key encoding, empty context, private-key forms and consistency check, properties beyond unforgeability | W; sections 1 to 9 read on 2026-12-05, the appendices were not |
| C. Cremers, S. Duzlu, R. Fiedler, M. Fischlin, C. Janson, "BUFFing signature schemes beyond unforgeability and the case of post-quantum signatures", IEEE S&P 2021, IACR ePrint 2020/1525 (version 1.4.1) | peer-reviewed | 2021 (version of 2023-10-23) | the analysis that RFC 9881 section 9 cites for properties beyond unforgeability | W; abstract page only, its scheme-specific analysis was not read |
| usnistgov/ACVP-Server at commit c719d09ba78c58c8a2083f0967c23fafb2e088bc, `gen-val/json-files/ML-DSA-keyGen-FIPS204` and `ML-DSA-sigVer-FIPS204` (`internalProjection.json`) | official test vectors | release 1.1.0.44 | the 255 key pairs used by the conformance steps | R; each file's SHA-512 equals the value in `evidence/crypto-validation-01/inputs/acvp-download-record.json` (step `ka-vectors`) |

## Authorization message (authorization 01)

Prose that cites these sources is in `research/AUTHORIZATION-MESSAGE-1.md` and `research/AUTHORIZATION-01.md`.

| Source | Class | Date | Used for | Status |
| --- | --- | --- | --- | --- |
| NIST FIPS 204 (the local copy listed above, same SHA-512) | standard | Aug 2024 | section 5.2 and Algorithm 2 line 10 (the formatted message M', context of at most 255 bytes, empty by default, footnote 4), Algorithm 3, section 5.4 (pure ML-DSA preferred; one version per key pair; a non-empty context indicated by the identifier or the application), Algorithm 6 line 9 (tr), Algorithms 7 and 8 line 6 (mu, which may be computed in a different cryptographic module) | P |
| Wallet-Wall/walletwall-vault at commit 342d94e1665372f43822fbad18f950bd77300f09 (public) | implementation and documentation | 2026-12-05 | the Vault's current authorization format: `contracts/WalletWallVault.sol` (the EIP-712 types `Withdrawal` and `RotateCredentials`, `hashWithdrawal`, the post-quantum check `pqVerifier.verify(digest, ...)` over the 32-byte EIP-712 digest, the inclusive deadline `block.timestamp > deadline` reverts), `docs/THREAT_MODEL.md` (Replay and Domain Separation) and `docs/Security_Assumptions.md` (section 6; the attestation verifier) | S |
| EIP-155 (chain id), EIP-712 (typed structured data hashing and signing), EIP-1052 (EXTCODEHASH; the code hash of an account without code) | Ethereum standards | 2016 / 2017 / 2018 | the chain identifier, the comparison with the Vault's current format, `EMPTY_CODE_HASH` | K |
| Unpublished WalletWall Vault research drafts | internal research, not public | 2026-12 | compared with this proposal for compatibility before it was written; not reproduced, summarized or cited here | not public |

## EVM verifier economics (verifier economics 01)

Prose that cites these sources is in `research/VERIFIER-ECONOMICS-01.md`. The SHA-512 and git blob id of every
commit-pinned file below, the fetch record of every web page, and the raw answers of the chain reads are listed in
`evidence/verifier-economics-01/inputs/public-sources.json`. Status **S** and **W** here refer to 2026-12-06.

| Source | Class | Date / revision | Used for | Status |
| --- | --- | --- | --- | --- |
| ZKNoxHQ/ETHDILITHIUM (MIT): branch `mldsa-65` at 4c370bb5ff90d98e1ce8fb96f867126f0fbb9046 and branch `mldsa87` at d46aa70004de4ef9cd39c37a14154189d258495a | implementation, untagged branches | 2026-09-16 / 2026-10-30 | the three measured verifier builds, their key-expansion modules, the Keccak-f[1600] helper runtime, the KAT count-0 vectors; `VERSION.md` (the vendor's stated figures, first table) and `DECISIONS.md` (ADR-007, ADR-012: the calldata-key decisions and their rationale) | S (31 files pinned in `evm/upstream.lock.json`) |
| fireblocks-labs/evm-ml-dsa-verifier, `README.md` at cca262b537a5ac2ee55efb427e5c61de0308e566 | implementation (ML-DSA-44 only) | main on 2026-12-06 | the existence and scope of the other published EVM ML-DSA verifier, its stated gas figure | S (read, not run) |
| Wallet-Wall/walletwall-vault at 68ae2c08bca2a6c31b459ee31a4b46cf00e4f753 (public): `package-lock.json`, `package.json`, `prototype/vnext-kernel/pq-verifier-spike/` (`SPIKE_RECORD.md`, `fixtures/generated-vectors.json`, `results/measurements.json`, `results/build.json`, `harness/SpikeProbe.sol`) | implementation and records | main on 2026-12-06 | the harness's dependency set (exact lockfile subset), the positive control (its figures reproduced) | S (git blob ids checked) |
| EIP-170, EIP-2028, EIP-3860, EIP-7623, EIP-7825 at ethereum/EIPs a3b04ff809594e7b451a3f1bad2e875f4431879c | Ethereum standards (Final) | 2026-12-05 | size limits, calldata pricing, the calldata floor, the per-transaction gas cap | S |
| EIP-7773 (Glamsterdam meta, Last Call), EIP-7976, EIP-8037, EIP-7954, EIP-2780, EIP-8038, EIP-7778, EIP-7981, EIP-7907, EIP-8261 at the same commit | Ethereum proposals | 2026-12-05 | the scheduled rule changes and their parameters (estimates only), the Sepolia activation and the absence of a mainnet date, the gas-limit schedule | S |
| EIP-8051, EIP-8355, EIP-7932, EIP-8141, EIP-7885, EIP-7951 at the same commit | Ethereum proposals (Draft, except EIP-7951) | 2026-12-05 | the proposed native ML-DSA verification (interfaces, contexts, gas), related transaction-level proposals | S |
| ethereum/go-ethereum `core/txpool/legacypool/legacypool.go` at 91bc0a9482cbab7c2f05696eb73dd4b9a0fea5b1; paradigmxyz/reth `crates/transaction-pool/src/validate/constants.rs` at b25b79de93674c99d8dc3a423e3da016ec8ec182 | client source | main on 2026-12-06 | the 128 KiB per-transaction pool size (`txMaxSize`, `DEFAULT_MAX_TX_INPUT_BYTES`) | S |
| Base documentation: Azul execution engine, throughput and limits, network fees (docs.base.org); OP Stack documentation: Osaka on L2 (docs.optimism.io) | operator documentation | fetched 2026-12-06 | EIP-7825 on Base since Azul and deposit exemption; 40,000,000 gas per 200 ms block; the L1 security fee and its inputs; EIP-7825 on OP Stack chains through Karst | W |
| Public JSON-RPC endpoints (Ethereum: three providers; Base: two; OP Mainnet: one) | chain state, read only | 2026-12-06 02:57Z and 03:23Z | the block gas limits in force (one `eth_getBlockByNumber("latest")` each; no transaction) | read; raw answers kept |
| Solidity release list, binaries.soliditylang.org/linux-amd64/list.json | compiler distribution | fetched 2026-12-06 | the sha256 and keccak256 against which both compilers were accepted; the latest release | read |
| OSV.dev querybatch | advisory database | 2026-12-06 | advisories for the 97 harness package versions | R |
| GHSA-mrhx-c7xc-m3w5 / CVE-2023-54404 (GitHub advisory database, via `gh api /advisories`) and colinhacks/zod commit a0ebf970f2d752e5f58527cd2942ff48be4f46bd | advisory and its fix | published 2026-10-01; fix 2026-10-09 | the zod advisory's identity, severity, affected and patched ranges; the fix's scope (v4 sources only) | R; S (file list of the fix) |
| npm registry metadata for zod and hardhat (registry.npmjs.org) | package registry | 2026-12-06 | no zod 3 release after 3.25.76; the zod range declared by every Hardhat 3 release from 3.14.0 to 3.24.0 | R |
| OSV.dev advisory record GHSA-mrhx-c7xc-m3w5 (api.osv.dev/v1/vulns) | advisory database | retrieved 2026-12-06T04:36:56Z; record modified 2026-10-23T18:30:09Z | the advisory fields exception VE-X1 pins in `tools/advisory-exceptions.json` (aliases, affected ranges, CVSS vectors, database severity, CWE ids, SHA-512 of the summary and of the details) and that it was not withdrawn; CI's audit compares them with OSV's current record on every run | R |
| Unpublished WalletWall Vault research measurements | internal research, not public | 2026-12 | not used for any figure here | not public |

## Security margins 01

Prose that cites these sources is in `research/SECURITY-MARGINS-01.md`. The SHA-512 and size of every local copy are in
`evidence/security-margins-01/inputs/sources.json`. Status **P**, **W**, **A** and **S** here refer to 2026-12-07;
"abstract" means that only the abstract was read and nothing else of the work is relied on.

| Source | Class | Date / revision | Used for | Status |
| --- | --- | --- | --- | --- |
| NIST, Submission Requirements and Evaluation Criteria for the Post-Quantum Cryptography Standardization Process | agency guidance | Dec 2016 | section 4.A.5: the five security categories and their reference attacks, MAXDEPTH (2^40, 2^64, 2^96), the reference gate counts (2^170/MAXDEPTH or 2^143 for AES-128; 2^146 for SHA3-256; 2^233/MAXDEPTH or 2^207; 2^210; 2^298/MAXDEPTH or 2^272; 2^274 for SHA3-512) | P |
| NIST FIPS 180-4, Secure Hash Standard | standard | Aug 2015 | Figure 1: message size limits (2^64 and 2^128 bits), block and digest sizes | P |
| NIST FIPS 202, SHA-3 Standard | standard | Aug 2015 | Appendix A.1, Table 4 (security strengths of SHA-1, SHA-2 and SHA-3 functions) and the text below it; the sponge parameters | P |
| NIST SP 800-107 Revision 1, Recommendation for Applications Using Approved Hash Algorithms | standard (recommendation) | Aug 2012 | section 4.2 Table 1, section 5.1 (truncation), Appendix A (second-preimage strength and message length, with its worked example) | P |
| NIST FIPS 204 (the local copy listed under key admission 01, same SHA-512) | standard | Aug 2024 | section 4 and Table 1 (parameters, lambda, claimed categories; "security strength is not described by a single number"), section 5.4 and footnote 6 (the digest that is signed needs lambda bits of collision and second-preimage strength, hence 2 lambda bits), Appendix D.1 | P |
| NIST FIPS 205, Stateless Hash-Based Digital Signature Standard | standard | Aug 2024 | section 10.2 and footnote 18 (the same digest rule; collisions on a signed digest "can result in forged messages"), section 11 and Table 2 (categories), section 11.2 (SHA-512 in categories 3 and 5) | P |
| NIST SP 800-57 Part 1 Revision 5 | standard (recommendation) | May 2020 | Table 2: 128 bits for elliptic-curve keys of 256 to 383 bits | P |
| NIST IR 8547, Transition to Post-Quantum Cryptography Standards | agency guidance | Oct 2026 (final) | section 3.2.2 (hybrid signatures), section 4.1 and Table 1 (categories), Table 2 (quantum-vulnerable signature algorithms deprecated after 2030, disallowed after 2035), Table 3 (classical strength and category of each ML-DSA and SLH-DSA parameter set; a pre-hash digest must match the parameter set's strength), Table 8 (collision and preimage strength and category of each hash function) | P |
| CRYSTALS-Dilithium, Algorithm Specifications and Supporting Documentation (Version 3.1) | designers' specification | 2021-02-08 | Table 1 (block sizes, Core-SVP figures, refined gate and memory estimates), Table 2 (parameters), Table 4 and appendix C.5 (refined estimates and the stated uncertainty), appendix C.1 (the three exponent constants) | P |
| pq-crystals/security-estimates, `MLWE_security.py` and `model_BKZ.py` at commit 75c26949a902ca297b181375bfb7cfaf22cce784 | implementation, without a licence file | 2021-03-16 | how the published Core-SVP figures are computed: a search for the block size under each cost constant, the integer part printed | S (read, not run, not redistributed) |
| NSA, Commercial National Security Algorithm Suite 2.0 and Quantum Computing Frequently Asked Questions, version 2.2 (media.defense.gov) | agency guidance | Oct 2026 | HashML-DSA not allowed at present, external mu instead (paraphrased: read on screen, so no wording is quoted); NSA will not require hybrids and names their complications; cryptocurrencies are typically not national security systems | W; pages 15-16 and 27-28 of 31 read on screen on 2026-12-07; the host refuses scripted download, so there is no local copy and no digest |
| A. Becker, M. Jenkins (NSA), Commercial National Security Algorithm (CNSA) Suite 2.0 Profile for TLS 1.3, draft-becker-cnsa2-tls-profile-06 | Internet-Draft by NSA authors; not an IETF standard | 2026-10-30 | the composition of the CNSA 2.0 suite (ML-DSA-87, ML-KEM-1024, SHA-384, SHA-512, AES-256, LMS, XMSS); external mu permitted, HashML-DSA not permitted; only ML-DSA-87 accepted | W |
| Cryptography Incident Review Group, "Initial Assessment of Anthropic's Findings on Lattice Cryptography" (the entry under research context, read again) | statement of an expert group (not peer-reviewed) | 2026-11-30; no later statement on its site on 2026-12-07 | the reported quantum quasi-polynomial algorithm for certain module-lattice problems; its assessed cost for ML-KEM and ML-DSA ("vastly more computation than the best previously known attacks"; more than 2^1000 quantum operations for the smallest sets; asymptotic in the ring degree, which the standards keep at 256); its recommendations | W |
| Anthropic, "Galactic quasi-polynomial quantum algorithms for integral and module lattices", in anthropics/formal-math, `lattices/` | manuscript, not peer-reviewed | Nov 2026 | the authors' statement that the algorithms "are not practical for the parameter sets of ML-KEM and ML-DSA" and that the Module-SIS parameters of ML-DSA are not treated | P; the abstract and those two sentences only, of 283 pages |
| R. Riedinger, "Thermodynamic limits of a quasi-polynomial quantum algorithm for module lattices", arXiv:2612.02416 | preprint, third party | 2026-12-01 | context: an independent cost assessment of that algorithm | A |
| NIST, "NIST Statement on Implications of Recent Research on Cryptographic Security" (nist.gov) | agency statement | 2026-12-03 | NIST "remains confident in the security of our post-quantum cryptography standards"; projections for "quantum-vulnerable encryption algorithms and standards" should be re-evaluated; NIST "will soon release a revised and more aggressive deprecation timeline" | W |
| Joint statement of United States agencies on recent advances in cryptographic and cybersecurity capabilities (copy published by CISA); joint statement of Anthropic and OpenAI | agency and vendor statements | 2026-12-02; 2026-12-05 | context only: disclosed findings that are stated not to affect NIST's post-quantum standards; no technical content is taken | W |
| X. Zhang, Z. Zhou, L. Qu, "Refined Approx-SVP Rank Reduction Conditions and Adaptive Lattice Reduction for MSIS Security Estimation", IACR ePrint 2026/607 | preprint page | 2026 | an example of a published revision of Dilithium's estimates (3.65 to 6.09 bits below the Core-SVP baseline) | W (abstract) |
| L. K. Grover (listed above); M. Boyer, G. Brassard, P. Hoyer, A. Tapp, "Tight bounds on quantum searching", arXiv:quant-ph/9605034 (Fortschr. Phys. 46, 1998); C. Zalka, "Grover's quantum searching algorithm is optimal", arXiv:quant-ph/9711070 (Phys. Rev. A 60, 1999); C. H. Bennett, E. Bernstein, G. Brassard, U. Vazirani, arXiv:quant-ph/9701001 (SIAM J. Comput. 26, 1997) | peer-reviewed (preprint metadata read) | 1996 - 1999 | the closed-form success probability and iteration count; optimality; that search "cannot be parallelized better than by assigning different parts of the search space to independent quantum computers" | A |
| G. Brassard, P. Hoyer, A. Tapp, "Quantum Algorithm for the Collision Problem", arXiv:quant-ph/9705002 (LATIN 1998); M. Zhandry, "A Note on the Quantum Collision and Set Equality Problems", arXiv:1312.1027; S. Aaronson, arXiv:quant-ph/0111102 | peer-reviewed and preprint (metadata read) | 1997; 2013; 2001 | collisions in order N^(1/3) evaluations; the matching lower bound for random functions | A |
| A. Chailloux, M. Naya-Plasencia, A. Schrottenloher, "An Efficient Quantum Collision Search Algorithm and Implications on Symmetric Cryptography", IACR ePrint 2017/847 (published at ASIACRYPT 2017: K) | preprint page | 2017 | collisions in time of order 2^(2n/5) with order n qubits and 2^(n/5) classical memory; the earlier speed-up called "illusory" | W (abstract) |
| D. J. Bernstein, "Cost analysis of hash collisions: Will quantum computers make SHARCS obsolete?" (cr.yp.to) | workshop paper | 2009-08-23 | the argument that the N^(1/3) algorithm has a worse price-performance ratio than classical parallel collision search | P (abstract) |
| P. C. van Oorschot, M. J. Wiener, "Parallel collision search with cryptanalytic applications", J. Cryptology 12 | peer-reviewed | 1999 | the classical parallel collision search the two entries above compare against | K |
| J. Kelsey, B. Schneier, "Second Preimages on n-bit Hash Functions for Much Less than 2^n Work", IACR ePrint 2004/304 (published at EUROCRYPT 2005: K) | preprint page | 2004 | the long-message second-preimage attack: about k 2^(n/2+1) + 2^(n-k+1) work for a message of 2^k blocks | W (abstract) |
| M. Amy, O. Di Matteo, V. Gheorghiu, M. Mosca, A. Parent, J. Schanck, "Estimating the cost of generic quantum pre-image attacks on SHA-2 and SHA-3", arXiv:1603.09383 | preprint (published at SAC 2016: K) | 2016-03-30 | a fault-tolerant estimate of a Grover preimage search: SHA-256 about 2^153.8 surface-code cycles deep on 2^12.6 logical qubits (2^166.4 logical-qubit-cycles), SHA3-256 2^146.5 on 2^20 (2^166.5); "as much as 275 billion times more expensive" than the query analysis | A |
| M. Grassl, B. Langenberg, M. Roetteler, R. Steinwandt, arXiv:1512.04965; S. Jaques, M. Naehrig, M. Roetteler, F. Virdia, "Implementing Grover oracles for quantum key search on AES and LowMC", arXiv:1910.01700 | preprints (metadata read) | 2015; 2019 | context: the circuits behind NIST's 2016 reference figures for AES, and later, lower estimates for each category; no figure is taken from either | A |
| R. Perlner, J. Kelsey, D. Cooper, "Breaking Category Five SPHINCS+ with SHA-256", IACR ePrint 2022/1061 (PQCrypto 2022) | peer-reviewed (preprint page read) | 2022 | a forgery that reduced the classical security of category-five parameter sets by about 40 bits: a hash choice capping a category | W (abstract) |
| D. J. Bernstein, "Exploiting ML-DSA bugs" (cr.yp.to) | preprint | 2026-06-01 | documented classes of ML-DSA software defects that interoperate with correct ML-DSA and pass typical tests; which tests catch them | P (abstract; sections 3.2.5 and 5 in part). Its attack demonstrations were not obtained, run or studied |
| N. Kobeissi, "Verification Theatre: False Assurance in Formally Verified Cryptographic Libraries", IACR ePrint 2026/192 | preprint page | 2026 | thirteen reported defects in a formally verified library and a companion library, among them two FIPS 204 violations in an ML-DSA verifier | W (abstract only; the PDF was refused). Affected and fixed versions were not determined |
| S. Lee, H. Lim, S. Yoon, "When Removing Reductions Goes Wrong: Auditing Reduction Placement in Production ML-DSA Implementations", IACR ePrint 2026/1032 | preprint page | 2026 | an arithmetic defect in one library's memory-optimized ML-DSA signing path that survived its known-answer tests | W (abstract) |
| Symbolic Software, "Crucible: Forging Post-Quantum Implementations in the Fire of Real Audit Findings" (symbolic.software) | vendor publication | 2026-03-23 | an open-source conformance battery for ML-KEM and ML-DSA built from audit findings (51 ML-DSA tests in six categories, JSON line protocol over standard input and output); its reported results for fifteen implementations | W; the battery was not obtained or run |
| Wallet-Wall/walletwall-vault at 68ae2c08bca2a6c31b459ee31a4b46cf00e4f753 (the commit listed under verifier economics 01): `contracts/WalletWallVault.sol` (git blob 1cf450af817c54c1ae8a9233fa98b319502322c9), `docs/THREAT_MODEL.md` (blob bc0ae323fd8cf952ddba9d1506ad11be8ee54d6f), `docs/Security_Assumptions.md` (blob e2a44c5d9392c8ca96933d0c01013e312199530b) | implementation and documentation (public research prototype) | 2026-12-05 | the interface of the digest-then-sign profile: one EIP-712 Keccak-256 digest, handed to ECDSA recovery and to a pluggable post-quantum verifier; that the merged verifiers (a structural mock, an attestation verifier, a proof wrapper) do not verify ML-DSA on chain; the threat model's assumption that Keccak-256 is not broken at its output size | S (the contract's verification paths and the two documents' sections on verifiers and adversary assumptions) |
| Unpublished WalletWall Vault research | internal research, not public | 2026-12 | not used for any figure or profile here | not public |

Trail of Bits and zkSecurity were searched for published work bearing on these questions: the first appears here only
through the Crucible publication, which lists a Trail of Bits ML-DSA implementation among those it tested; no zkSecurity
publication on post-quantum signature margins was found. Neither is cited for a figure.

## Crypto resilience 01

Prose that cites these sources is in `research/CRYPTO-RESILIENCE-01.md`. The retrieval status, SHA-512 and size of
every local copy are in `evidence/crypto-resilience-01/inputs/sources.json`. Retrieval date 2026-12-07. "Abstract"
means that only the abstract page was read and nothing else of the work is relied on.

| Source | Kind | Date | Used for | Status |
| --- | --- | --- | --- | --- |
| NIST, FIPS 204 potential updates (errata) sheet | standard, pending corrections | 2026-07-31 | the sheet states its corrections add no technical requirement; it corrects, among others, the return value of verification on an over-long context and the description of Montgomery reduction | read |
| C2SP Wycheproof, commit c0cfeee0654850a5f407628a00381e6e685227cd | test vectors, Apache-2.0 | 2026-11-29 | the nine ML-DSA vector files (1138 tests) and `doc/mldsa.md` | read; pinned by SHA-512 |
| Symbolic Software Crucible, commit 0522518e19559ef39ed1ff23643f52d2ac606084 | test battery, Apache-2.0 as declared | 2026-06-10 | the ML-DSA battery and its harness protocol | sources read; pinned by SHA-512; built and run locally |
| GitHub Advisory Database: GHSA-5x2r-hc65-25f9, GHSA-h37v-hp6w-2pp8, GHSA-hcp2-x6j4-29j7, GHSA-fhvh-vw7h-9xf3, GHSA-cp57-fq8g-qh6v, GHSA-xrf2-5r3p-5wgj, GHSA-q29p-9pfr-j652, GHSA-2cgv-28vr-rv6j, GHSA-3288-p39f-rqpv | advisories | 2025-12 to 2026-05 | the published-defect register | read |
| OSV: package queries for the eleven crates under test and for dilithium-py; RUSTSEC-2026-0126, RUSTSEC-2026-0207, RUSTSEC-2026-0208 | advisories | 2026-04 to 2026-05 | completeness of the register; three advisories that have no GitHub identifier | read |
| cryspen/libcrux pull requests 1347, 1348, 1352, 1398; C2SP/wycheproof pull requests 234 and 255 | upstream records | 2026 | what each defect was, and that the pinned vectors include the cases added for it | descriptions read |
| GiacomoPope/dilithium-py issue 34 and release 1.5 | upstream record | 2026-09-29 | a repeated hint index accepted by release 1.4.0, found with Wycheproof; release 1.5 is titled as fixing a bug found through Wycheproof tests | read |
| RustCrypto/signatures issue 1133 and pull request 1493 | upstream records | 2026-01, 2026-10 | the panic on a malformed expanded private key; verification vectors with a context that the crate's own tests had skipped | read |
| OpenSSL vulnerabilities, 3.5 series: CVE-2025-15469 | advisory | 2026-01-27 | the only entry naming ML-DSA or SLH-DSA | read |
| D. J. Bernstein, "Exploiting ML-DSA bugs" (cr.yp.to) | preprint | 2026-06-01 | which signing defects interoperate and which tests see them | sections 3.2, 5, 6.1 and 6.2 read (section 5 includes a short description of how its example defect is used). Sections 4 and 6.3 were not read; the demonstration software was not obtained or run |
| N. Kobeissi, IACR ePrint 2026/192; S. Lee, H. Lim, S. Yoon, IACR ePrint 2026/1032 | preprint pages | 2026 | two register entries | abstracts only; the papers were refused to a scripted retrieval and were not read |
| NSA, CNSA 2.0 FAQ | guidance | 2026 | why the external-mu form was run | not read again; the paraphrase recorded by security margins 01 is relied on |

Trail of Bits and zkSecurity were searched on the retrieval date for published work on ML-DSA or SLH-DSA
implementation defects; none was found. Trail of Bits appears only as a source label on three groups of the pinned
Wycheproof signing vectors and through its ML-DSA implementation in Crucible's published results. No published
conformance defect in an SLH-DSA implementation was found.

## Diverse authorization 01

Prose that cites these sources is in `research/DIVERSE-AUTHORIZATION-01.md`. The retrieval status, SHA-512 and size
of every local copy are in `evidence/diverse-authorization-01/inputs/sources.json`. Retrieval date 2026-12-07.
"Abstract" means that only the abstract page was read and nothing else of the work is relied on.

| Source | Kind | Date | Used for | Status |
| --- | --- | --- | --- | --- |
| NIST FIPS 204; NIST FIPS 205 | standards | 2024-08-13 | the context string of both schemes; the unforgeability notion each standard states; FIPS 205 Table 2, section 11.2 (hash functions of the SHA2 parameter sets) and its note on SP 800-230 | read in part (the copies of earlier studies) |
| NIST IR 8547, Transition to Post-Quantum Cryptography Standards | agency guidance | Oct 2026 (final) | section 3.2.2, dual signatures; the categories of the parameter sets | read in part (the copy of security margins 01) |
| NIST, Post-Quantum Cryptography FAQs, dual-signature entries | agency guidance | entry updated 2024-11-18 | the definition of a dual signature, the accommodation in FIPS 140 validation, the statement on long-term use | read (those entries) |
| RFC 9955, Hybrid Signature Spectrums (Bindel, Hale, Connolly, Driscoll) | IETF, Informational | July 2026 | weak and strong non-separability, simultaneous verification; concatenation, nesting, fused; component algorithm forgery and key reuse | read in part (sections 1.3, 2, 3, 5 and 6); the last Internet-Draft was read first and the quoted passages checked against the RFC |
| RFC 10073, Composite Module-Lattice-Based Digital Signature Algorithm (ML-DSA) for Use in X.509 Public Key Infrastructure (Ounsworth, Gray, Pala, Klaussner, Fluhrer) | IETF, Standards Track | November 2026 | the published composite construction, its labels, its registered pairs, sections 9.2 and 9.3 | read in part (sections 2, 3, 5, 6 and 9) |
| RFC 9794, Terminology for Post-Quantum Traditional Hybrid Schemes (Driscoll, Parsons, Hale) | IETF, Informational | June 2025 | terminology | read in part |
| Bindel, Herath, McKague, Stebila, "Transitioning to a quantum-resistant public key infrastructure", PQCrypto 2017 | paper (the author's copy) | 2017 | the concatenation and nesting combiners, Theorems 1 to 5, non-separability | read in part (sections 1, 3 and 4, Table 1); its Greek letters were lost in text extraction, so nothing of it is quoted |
| Bindel, Hale, "A Note on Hybrid Signature Schemes", IACR ePrint 2023/423; the ePrint page of the 2017 paper (2017/460) | papers | 2023; 2017 | named as the origin of the vocabulary RFC 9955 uses | abstract; the paper files were refused (403) |
| Kobeissi (Symbolic Software), Post-Quantum Migration Playbook, v0.3 | vendor publication | 2026-12-02 | its advice on hybrid signatures and its description of SLH-DSA | read in part (sections 3.4 and 4) |
| zkSecurity, "Post-Confusion: Disentangling Post-AI and Post-Quantum Cryptography" | vendor publication | 2026-12-01 | the argument for diverse foundations and its stated limits | read |
| Trail of Bits, "We wrote the code, and the code won"; "How we avoided side-channels in our new post-quantum Go cryptography libraries" | vendor publications | 2024-08-15; 2025-11-14 | the origin of the RustCrypto `slh-dsa` crate; the comparative difficulty of constant-time ML-DSA and SLH-DSA | read |
| skalenetwork/slhdsa-solidity at `30b9d8bdeb2cf28a6fb7f8885b83f14b07049dc6`; skalenetwork/pq-verifier-interface at `6efa8e3eed3d89c301856e3fa8bb74b63eaa9f02` | software, MIT | 2026-10-08 | the SLH-DSA verifier measured; its README states its gas figures and that it is unaudited | sources read; pinned by SHA-512; compiled and run locally |
| Kysil, Seres, Kutas, Kelecsenyi, "poqeth: Efficient, post-quantum signature verification on Ethereum", IACR ePrint 2025/091 | paper | 2025 | that full on-chain verification of post-quantum signatures is often prohibitively costly | abstract |
| EIP-7825, Transaction Gas Limit Cap; EIP-7623, Increase calldata cost | Ethereum improvement proposals | - | the per-transaction gas cap and the calldata floor of the rules in force | read |
| NIST SP 800-230 (initial public draft), Additional SLH-DSA Parameter Sets for Limited Signature Use Cases (named in FIPS 205, reference 24, under an earlier title) | agency publication, draft | 2026-04-13 | the study itself relied only on FIPS 205, footnote 20 and reference 24; the publication page is cited in the record's addendum and in R-23 | not read when the package was sealed: NIST's site answered 503, or not at all, at every attempt. The publication page (https://csrc.nist.gov/pubs/sp/800/230/ipd: title, status, announcement and abstract) was read on 2026-12-07, after sealing; the draft itself was not studied |
| NSA, CNSA 2.0 FAQ | guidance | - | - | not read (403); the paraphrase recorded by security margins 01 is relied on |

Other published SLH-DSA or SPHINCS+ verifiers for the EVM were seen in a search and not measured; some replace the
standard's hash functions and are therefore not FIPS 205. Trail of Bits and zkSecurity were searched for published
work on combining ML-DSA with SLH-DSA; none was found.

## Category 3 and 5 hash-based verification (hash-based feasibility 01)

Retrieved on 2026-12-08 (UTC). The SHA-512 of each copy read is in the package (`evidence/hash-based-feasibility-01/inputs/sources.json`). Prose that cites them is in `research/HASH-BASED-FEASIBILITY-01.md`. An Ethereum improvement proposal is named with the status its own header carried on that day.

| Source | Class | Date | Used for | Status |
| --- | --- | --- | --- | --- |
| NIST SP 800-230 (initial public draft), Additional SLH-DSA Parameter Sets for Limited-Signature Use Cases | draft standard | 2026-04 | the six additional parameter sets, their limit of 2^24 signatures per key, the usage and security requirements | read |
| NIST CSRC, publication page of SP 800-230 (initial public draft) | guidance | 2026-04-13 | publication status: the comment period and that it is closed | read |
| NIST CSRC news item, NIST Releases Initial Public Draft (IPD) SP 800-230 | guidance | 2026-04-13 | publication date; that the sets are not approved for general-purpose use | read |
| NIST pqc-forum, Call for comments: ipd SP 800-230 (thread) | public comment | 2026-04-13 to 2026-07-01 | NIST's call; a comment by T. Wiggers; NIST's note of 2026-07-01 that the comments were posted | read |
| NIST pqc-forum, Public comments on SP 800-230 (thread) | public comment | 2026-06-16 to 2026-07-01 | the comment of NSA Cybersecurity (M. Stern) on the draft; a comment by C. Fenner with figures for use beyond the limit | read |
| Ericsson (J. Preuss Mattsson), comments on SP 800-230 ipd | public comment | 2026-05-04 | requests that the final text state the hash functions of each set and the security up to the limit | read |
| NIST FIPS 205, Stateless Hash-Based Digital Signature Standard | normative | 2024-08-13 | parameter sets and sizes; the hash functions of each SHA2 set; the 2^64 signature bound; message-bound signatures; the note on SP 800-230 | read-in-part (sections 9 to 11, Table 2, footnotes 20 and 22) |
| NIST FIPS 180-4, Secure Hash Standard | normative | 2015-08 | the padding and the block size of SHA-512 | read-in-part (sections 5.1.2 and 6.4) |
| NIST IR 8547, Transition to Post-Quantum Cryptography Standards | guidance | 2026-10 | security categories of SLH-DSA, LMS, HSS, XMSS and XMSS^MT parameter sets | read-in-part (Table 3 and the text on stateful hash-based signatures) |
| NIST SP 800-208, Recommendation for Stateful Hash-Based Signature Schemes | normative | 2020-10 | the conditions NIST attaches to LMS and XMSS: intended applications, hardware modules, no export of keys | read-in-part (sections 1, 4, 8.1 and 9.2) |
| NSA, CNSA 2.0 and Quantum Computing FAQ | guidance | - | - | not-read (HTTP 403 to a scripted request; the document opens in a browser, 31 pages, of which only the first was seen) |
| NSA, CNSA 2.0 algorithms advisory | guidance | - | - | not-read (HTTP 403) |
| EIP-7825, Transaction Gas Limit Cap (Final) | specification | 2024-11-23 | the per-transaction gas cap | read |
| EIP-170, Contract code size limit (Final) | specification | 2016-11-04 | the runtime size limit in force | read |
| EIP-3860, Limit and meter initcode (Final) | specification | 2021-07-16 | the initcode size limit in force | read-in-part (the size limit) |
| EIP-7623, Increase calldata cost (Final) | specification | 2024-02-13 | the calldata floor in force | read-in-part (the floor) |
| EIP-7954, Increase Maximum Contract Size (Last Call) | specification | 2025-06-09 | the code size limits scheduled for Glamsterdam | read-in-part (abstract and constants) |
| EIP-7976, Increase Calldata Floor Cost (Last Call) | specification | 2025-06-18 | the calldata floor scheduled for Glamsterdam | read-in-part (constants) |
| EIP-7773, Hardfork Meta - Glamsterdam (Last Call) | specification | 2024-09-26 | which proposals are scheduled for that upgrade | read |
| EIP-8081, Hardfork Meta - Hegota (Draft) | specification | 2025-11-11 | which proposals are scheduled for, considered for and declined for that upgrade | read |
| EIP-7723, Network Upgrade Inclusion Stages (Last Call) | specification | 2024-06-12 | what scheduled, considered and declined mean | read-in-part (the stage definitions) |
| EIP-8141, Frame Transaction (Draft) | specification | 2026-01-29 | the protocol-level hash-based verifier proposed for Ethereum, its message, key and limit; the rules for contract verifiers | read-in-part (protocol verifiers, mempool constants, and the rationale and security sections on leanSPHINCS, verifiers and aggregation) |
| EIP-8288, In-mempool signature and proof aggregation (Draft) | specification | 2026-06-03 | the proposed proof-based route and its stated trust assumptions | read-in-part (abstract, motivation, constants, Lean Ethereum integration, rationale, security considerations) |
| EIP-8051, Precompile for ML-DSA signature verification (Draft) | specification | 2025-10-15 | a proposed verification precompile and the message it takes | read-in-part (abstract, motivation, interface, gas) |
| EIP-8355, Precompiles for ML-DSA Verification (Draft) | specification | 2026-07-30 | a proposed verification precompile that takes the whole message; its inclusion status | read-in-part (abstract, motivation, gas) |
| EIP-8200, EVMification (Draft) | specification | 2026-03-21 | the stated cost of precompiles to clients and to proving | read-in-part (abstract and motivation) |
| EIP-665, Add precompiled contract for Ed25519 signature verification (Stagnant) | specification | 2018-03-25 | the only earlier proposal found whose verification needs SHA-512, and its status | read-in-part (header) |
| EIP-8310, Post-Quantum Keystore for Stateful Keys (Draft) | specification | 2026-06-19 | the stated hazard of stateful hash-based keys | read-in-part (abstract and motivation) |
| EIP-7904, Compute Gas Cost Analysis (Last Call, informational) | specification | 2025-02-05 | that no repricing of hashing is specified by it | read-in-part (the statement that it changes nothing, and the KECCAK256 rows) |
| ethereum/EthLib at f0e41b61, Cryptography/Sphincs: README and Proofs/Sphincs/Security/README | specification | - | what leanSPHINCS is and what is claimed for it | read-in-part (parameters, departures from FIPS 205, security statement, what is not proved) |
| ethereum/EthLib at f0e41b61, Cryptography/LeanVm/README | specification | - | the stated security of the proof system the aggregation proposal names | read-in-part (the soundness statement and what is not proved) |
| Ethereum Magicians, EIP-8355: Precompiles for ML-DSA verification (thread) | publication | 2026-07-31 to 2026-11-04 | the positions taken for and against verification precompiles | read-in-part (posts 1, 4, 9, 10, 15, 16 and 20) |
| ethresear.ch, SPHINCS minus: efficient stateless post-quantum signature verification on the EVM | publication | 2026-06-12 | a published variant that leaves FIPS 205, its gas figures and its authors' caveats | read-in-part (post 1) |
| M.-F. Sie, Post-Quantum Authentication of IoT Data on Ethereum: Signatures, the Calldata Floor, and Device-Signed Merkle Roots, arXiv:2611.08108v1 | publication | 2026-11-05 | a published LMS/HSS verifier for the EVM and its gas; the statement that no precompile is proposed for SLH-DSA, LMS or XMSS | read-in-part (abstract, sections 1 to 3, the verifier results, the conclusions) |
| Kysil, Seres, Kutas, Kelecsenyi, poqeth: Efficient, post-quantum signature verification on Ethereum, IACR ePrint 2025/091 | publication | 2025 | full on-chain verification and the optimistic mode, as the abstract states them | abstract |
| Fluhrer, Dang, Smaller Sphincs+, IACR ePrint 2024/018 | publication | 2024 | the work the draft cites for sets with fewer signatures | abstract |
| Kolbl, Philipoom, A note on SPHINCS+ parameter sets, IACR ePrint 2022/1725 | publication | 2022 | that security can degrade slowly beyond a limit, for carefully chosen parameters, as the abstract states | abstract |
| Kudinov, Wagner, Wambsgans, The Exact Bit Security of Hash-Based Signatures, IACR ePrint 2026/2626 | publication | 2026 | a published bound for SLH-DSA-128s | abstract |
| Kobeissi (Symbolic Software), Post-Quantum Migration Playbook v0.3 | publication | 2026-12-02 | when the playbook suggests SLH-DSA and stateful schemes | read-in-part (the sections on signatures) |
| zkSecurity, Post-Confusion: Disentangling Post-AI and Post-Quantum Cryptography | publication | 2026-12-01 | what is and is not assured for hash-based proof systems | read-in-part (the passages on hash-based schemes and on proof systems) |
| Trail of Bits, We wrote the code, and the code won | publication | 2024-08-15 | the use cases Trail of Bits names for SLH-DSA | read-in-part (the passages on SLH-DSA) |
| skalenetwork/slhdsa-solidity at 30b9d8bd (MIT): src/SHA512.sol, src/SLHDSA.sol | software | 2026-10-08 | the measured verifier and its own SHA-512 | read (sources); compiled and run locally through measurement probes |
| get-smooth/crypto-lib at 5d261bd3 (MIT): src/hash/SCL_sha512.sol | software | 2026-11-17 | a published SHA-512 for the EVM | read (the file and its imports); compiled and run locally |
| base/nitro-validator at 0ea0d123 (MIT): src/Sha2Ext.sol | software | 2026-08-05 | a published SHA-512 for the EVM | read (the file and its import); compiled and run locally |
| rarimo/passport-contracts at 49a66b38 (MIT): contracts/utils/SHA512.sol | software | 2026-09-11 | a published SHA-512 for the EVM | read; compiled and run locally |
| rdubois-crypto/FreshCryptoLib at b1bf47c4 (MIT): solidity/src/FCL_sha512.sol | software | 2026-11-17 | a published SHA-512 for the EVM that was not measured | read; not compiled, not run (its header says the work is not working yet) |

Searched and not found: a proposal for a SHA-512 precompile or for native SLH-DSA, LMS or XMSS verification callable by contracts (a keyword search of the proposal repository); a published verifier of the SP 800-230 draft parameter sets for the EVM; published work by zkSecurity or Trail of Bits on verifying hash-based signatures through proofs.

## Stateful hash-based signatures (stateful hash feasibility 01)

Retrieved on 2026-12-08 (UTC). The SHA-512 of each copy read is in the package (`evidence/stateful-hash-feasibility-01/inputs/sources.json`). Prose that cites them is in `research/STATEFUL-HASH-FEASIBILITY-01.md`. An Ethereum improvement proposal is named with the status its own header carried on that day.

| Source | Class | Date | Used for | Status |
| --- | --- | --- | --- | --- |
| NIST SP 800-208, Recommendation for Stateful Hash-Based Signature Schemes | normative | 2020-10 | the approved parameter sets of LMS, HSS, XMSS and XMSS^MT; the conditions on hardware, export, random numbers and the stored leaf index; distributed multi-tree keys; the hazards of key reuse and of 192-bit hashes | read-in-part (sections 1, 4, 5.1, 5.2, 6 to 9) |
| RFC 8554, Leighton-Micali Hash-Based Signatures | specification (IRTF, informational) | 2019-04 | the LMS and HSS algorithms, formats, sizes and formulas; the rule on storing the leaf number; different parameter sets per level | read-in-part (sections 4 to 6 and 9, Appendix B) |
| RFC 9858, Additional Parameter Sets for HSS/LMS Hash-Based Signatures | specification (IRTF, informational) | 2025-10 | the SHA-256/192 and SHAKE256 parameter sets and their type codes; sizes | read-in-part (tables 1 to 3, section 8) |
| RFC 8391, XMSS: eXtended Merkle Signature Scheme | specification (IRTF, informational) | 2018-05 | the XMSS and XMSS^MT algorithms: what one chain step and one tree node hash; sizes | read-in-part (sections 3 to 5) |
| RFC 10033, Hash-Based Signatures: State and Backup Management | guidance (IETF, informational) | 2026-09 | requirements for state handling; the catalogue of state and backup approaches; what a verifier can and cannot know | read |
| NIST IR 8547, Transition to Post-Quantum Cryptography Standards | guidance | 2026-10 | the security categories of LMS, HSS, XMSS and XMSS^MT by hash function | read-in-part (Table 3); copy retrieved for hash-based feasibility 01 |
| NSA, Commercial National Security Algorithm Suite 2.0 and Quantum Computing Frequently Asked Questions, version 2.2 | guidance | 2026-10 | what NSA allows LMS and XMSS for, the parameter set it prefers, that HSS and XMSS^MT are not allowed in national security systems, signing and state management in hardware | read-in-part by hand (pages 11 to 13 of 31, read in a browser and transcribed; every scripted retrieval was refused with HTTP 403; the hash is of the transcription) |
| NSA, Announcing the Commercial National Security Algorithm Suite 2.0 (advisory) | guidance | - | - | not-read (HTTP 403 to every scripted request) |
| NIST pqc-forum, Public comments on SP 800-230 (thread) | public comment | 2026-06-16 | NSA's statement that stateful hash-based signatures are in CNSA and that it has no use case for SLH-DSA; that the draft's parameter sets for a limited number of signatures carry a risk involving state | read-in-part (the comment of NSA Cybersecurity); copy retrieved for hash-based feasibility 01 |
| ETSI TR 103 692 V1.1.1, State management for stateful authentication mechanisms | guidance | 2021-11 | backup and restore, cloning, several signers, state reservation; smart cards; signing on a user device | read-in-part (clauses 6.2, 8.3, 9.3.2 and 9.4) |
| D. McGrew, P. Kampanakis, S. Fluhrer, S.-L. Gazdag, D. Butin, J. Buchmann, State Management for Hash-Based Signatures (ePrint 2016/357) | publication | 2016 | that state synchronization failures are the hazard; the state reservation approach | abstract |
| L. Groot Bruinderink, A. Huelsing, Oops, I did it again: Security of One-Time Signatures under Two-Message Attacks (ePrint 2016/1042) | publication | 2016 | what a second signature under a one-time key does to Winternitz signatures | abstract |
| M.-F. Sie, Post-Quantum Authentication of IoT Data on Ethereum (arXiv:2611.08108v1) | published claim | 2026-11-05 | the measured verifier's published gas, its fitted line and worst case, how it was measured, its authors' remarks on state, the release it names, and its author's declaration on AI assistance | read-in-part (version 1: sections 4 to 6, Table 4, Appendix A, the statement on data and code, the declaration on generative AI) |
| Siemingfong/pq-iot-auth at e2ef8fa2 (release v2.3; MIT): LICENSE | software | 2026 | the licence of the measured verifier | read |
| Siemingfong/pq-iot-auth at e2ef8fa2 (MIT): onchain/LMSVerifier.sol | software | 2026 | the first measured verifier (LMS, n = 32) | read; compiled and run locally |
| Siemingfong/pq-iot-auth at e2ef8fa2 (MIT): onchain/LMSVerifier2.sol | software | 2026 | the second measured verifier (LMS and HSS, n = 32) | read; compiled and run locally |
| Siemingfong/pq-iot-auth at e2ef8fa2 (MIT): onchain/LMSVerifier3.sol | software | 2026 | the third measured verifier (n = 32 and n = 24) and the authors' Meter contract | read; compiled and run locally |
| Siemingfong/pq-iot-auth at e2ef8fa2: onchain/results4/pq4_results.json | published claim | 2026 | the authors' fitted line, its sample and its extremes | read-in-part (the regression) |
| Siemingfong/pq-iot-auth at e2ef8fa2: onchain/results3/pq3_results.json | published claim | 2026 | the authors' earlier readings and fit, for one tree of height 10 and 15 and for two levels | read-in-part (lms_verify and lms_regression) |
| Siemingfong/pq-iot-auth at e2ef8fa2: onchain/pq_gasbench4.mjs, onchain/pq_gasbench3.mjs and onchain/test_lms3.mjs | software | 2026 | how the authors measured: the compiler and its settings, the Meter, the simulated EVM (EthereumJS VM 10.1.3) and calls made straight to the EVM outside a transaction | read; not run |
| Siemingfong/pq-iot-auth at 0926b9cd (the latest commit read; its first entry is an unreleased v2.10): CHANGELOG.md | published claim | 2026 | the authors' later regression and mean number of steps; their statements that the verifier passed the RFC 8554 and RFC 9858 test vectors; that the contract files are unchanged at that commit | read-in-part (the entries from v2.3 to the unreleased v2.10); the three contract files of the same commit compared byte for byte with the pinned ones |
| Siemingfong/pq-iot-auth at e2ef8fa2: onchain/lms_signer.py | software | 2026 | that the authors' signer is hsslms, the library that also signed the synthetic inputs here | read; not run |
| NIST ACVP-Server at c719d09b: LMS-sigVer-1.0 (prompt, expected results, internal projection) | test vectors | 2026 | eight LMS verification cases with NIST's expected results | read; run through the measured function |
| NIST ACVP-Server at c719d09b: LMS-sigVer-SP800-208 (prompt, expected results, internal projection) | test vectors | 2026 | eight more LMS verification cases, with messages up to 8,192 bytes | read; run through the measured function |
| hsslms 0.1.3 (Python Package Index; MIT): LICENSE | software | 2024 | the signer of the synthetic inputs and the first off-chain opinion | read (licence and the modules that sign and verify); run locally as a tool |
| pyhsslms 2.0.1 (Python Package Index; BSD-3-Clause): LICENSE.txt | software | 2026-12-04 | the second off-chain opinion and the recomputation of the small trees' public keys | read (licence and the modules that sign and verify); run locally as a tool |
| IANA, Leighton-Micali Signatures (LMS) registry | specification | 2026-12-08 | the type codes of the SHAKE256 parameter sets used in two negative cases | read |
| EIP-8310, Post-Quantum Keystore for Stateful Keys | specification (Draft) | 2026-06-19 | how a proposal for Ethereum's own consumable keys describes leaf reuse, backups and reserved ranges | read-in-part (abstract, motivation, security considerations) |
| EIP-8450, Post-Quantum Consensus Key Registry | specification (Draft) | 2026-10-15 | that the proposal's XMSS-like scheme is not an SP 800-208 parameter set | read-in-part (the statements on leaf indices) |
| EIP-8530, Post-Quantum Consensus Signatures | specification (Draft) | 2026-12-03 | the proposal's statement on leaf reuse | read-in-part (security considerations) |
| EIP-170, Contract code size limit | specification (Final) | 2016-11-04 | the 24,576-byte limit | read |
| EIP-2929, Gas cost increases for state access opcodes | specification (Final) | 2020-09-01 | the cost of a first and of a later access to an account | read-in-part (parameters) |
| EIP-3860, Limit and meter initcode | specification (Final) | 2021-07-16 | the initcode limit | read-in-part (parameters) |
| EIP-7623, Increase calldata cost | specification (Final) | 2024-02-13 | the calldata floor of a transaction; 16 gas per nonzero calldata byte, which it leaves unchanged for transactions with significant computation | read-in-part (specification) |
| EIP-7825, Transaction Gas Limit Cap | specification (Final) | 2024-11-23 | the per-transaction cap of 16,777,216 gas | read |
| Trail of Bits, lms-go (README) | publication | 2026-12-08 | a vendor's own warnings on LMS state; not used for any figure | read |

Searched and not found: a published verifier of XMSS or XMSS^MT for the EVM with a hash function NIST SP 800-208 approves; a second published LMS or HSS verifier for the EVM; a published account of a signing device for individual key holders that states conformance to SP 800-208 section 8. The search was a web search on 8 December 2026 and is not exhaustive.

## Known answers (stateful hash conformance 01)

The copies stateful hash feasibility 01 retrieved on 2026-12-08 (UTC), read again; their SHA-512 is in the package
(`evidence/stateful-hash-conformance-01/inputs/sources.json`). Prose that cites them is in
`research/STATEFUL-HASH-CONFORMANCE-01.md`.

| Source | Class | Date | Used for | Status |
| --- | --- | --- | --- | --- |
| RFC 8554, Leighton-Micali Hash-Based Signatures | specification (IRTF, informational) | 2019-04 | the two test cases of Appendix F, extracted as the known answers; how an HSS signature is laid out and verified; that levels may use different parameter sets | read-in-part (sections 5 and 6, Appendix F) |
| RFC 9858, Additional Parameter Sets for HSS/LMS Hash-Based Signatures | specification (IRTF, informational) | 2025-10 | the four test cases of Appendix A, extracted as the known answers; the SHA-256/192 and SHAKE256 type codes; what it says of the hash functions within HSS | read-in-part (sections 2 to 6, Appendix A) |
| NIST SP 800-208, Recommendation for Stateful Hash-Based Signature Schemes | normative | 2020-10 | that all parameter sets of one HSS key use the same hash function; the conditions on signers | read-in-part (sections 1, 4 and 8) |
| NIST IR 8547, Transition to Post-Quantum Cryptography Standards | guidance | 2026-10 | the security category of each stateful parameter set by hash function | read-in-part (Table 3) |
| RFC 10033, Hash-Based Signatures: State and Backup Management | guidance (IETF, informational) | 2026-09 | what a verifier can and cannot know about the signer's state | read-in-part (sections 1.1, 4 and 5) |
| Siemingfong/pq-iot-auth at e2ef8fa2 (release v2.3; MIT): onchain/LMSVerifier.sol | software | 2026 | the first published verifier and the scope its header states | read; compiled and run locally |
| Siemingfong/pq-iot-auth at e2ef8fa2 (MIT): onchain/LMSVerifier2.sol | software | 2026 | the second published verifier, the scope its header states, and how it reads an HSS input | read; compiled and run locally |
| Siemingfong/pq-iot-auth at e2ef8fa2 (MIT): onchain/LMSVerifier3.sol | software | 2026 | the third published verifier, its verification function, the scope its header states, and how it reads an HSS input | read; compiled and run locally |
| NIST ACVP-Server at c719d09b: LMS-sigVer-1.0 (prompt, expected results, internal projection) | test vectors | 2026 | eight LMS verification cases with NIST's expected results | read; run through the verification function |
| NIST ACVP-Server at c719d09b: LMS-sigVer-SP800-208 (prompt, expected results, internal projection) | test vectors | 2026 | eight more LMS verification cases with NIST's expected results | read; run through the verification function |
| hsslms 0.1.3 (Python Package Index; MIT): LICENSE | software | 2024 | an off-chain opinion on every case; reproduced the published signatures it implements | read (licence and the modules that sign and verify); run locally as a tool |
| pyhsslms 2.0.1 (Python Package Index; BSD-3-Clause): LICENSE.txt | software | 2026-12-04 | an off-chain opinion on every case; reproduced the published signatures it implements; made the synthetic cases | read (licence and the modules that sign and verify); run locally as a tool |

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

## On-chain ML-DSA verifiers (EVM ML-DSA conformance 01)

Retrieved or reused on 2026-12-13 (UTC); their SHA-512 is in the package
(`evidence/evm-mldsa-conformance-01/inputs/sources.json`). Prose that cites them is in
`research/EVM-MLDSA-CONFORMANCE-01.md`.

| Source | Class | Date | Used for | Status |
| --- | --- | --- | --- | --- |
| NIST FIPS 204 | normative | 2024-08 | what verification computes from the public key; the context limit; the key encoding | read-in-part (Algorithms 3, 6, 8, 21 to 23, 30, 32, 41) |
| NIST, FIPS 204 potential updates sheet; the CSRC page of FIPS 204 | official | 2026-07-31 | Algorithm 3 to return false for an over-long context | read |
| NIST IR 8547 | guidance | 2026-10 | the categories of ML-DSA-65 and ML-DSA-87 (context only) | read-in-part |
| D. J. Bernstein, Exploiting ML-DSA bugs | paper | 2026-06-01 | why verifier defects that interoperate matter | read-in-part |
| GHSA-5x2r-hc65-25f9; Symbolic Software, libcrux ML-DSA findings | advisory; research blog | 2026-02 | published verifier defect classes | read |
| EIP-8051 (Draft); EIP-8355 (Draft) | specification drafts | 2025-10; 2026-07 | the key formats the proposed precompiles take | read-in-part |
| EIP-7825, EIP-7623 | specification | 2024 | the per-transaction gas cap; calldata pricing | read |
| skalenetwork/mldsa-solidity at 088fee22 | implementation (MIT) | 2026-10-08 | the second verifier | read; compiled and run locally |
| ZKNoxHQ/ETHDILITHIUM README | implementation | 2026-12-13 | the first verifier's stated status | read |
| Fireblocks, ML-DSA-44 verifier post | vendor blog | 2026 | a third verifier, ML-DSA-44 only, not measured | read |
| RFC 9881 | standard (IETF) | 2025 | the public key carried as the FIPS 204 encoding | read-in-part |
| NSA CNSA 2.0 FAQ and advisory | official | 2026 | nothing depends on it | not read (scripted retrieval refused in earlier lanes) |

## The verifier the Generation-2 closures call (Gen-2 verifier conformance 01)

Read or reused on 2026-12-19 (UTC); the SHA-512 of each copy is in the package
(`evidence/gen2-verifier-conformance-01/inputs/sources.json`). Prose that cites them is in
`research/GEN2-VERIFIER-CONFORMANCE-01.md`.

| Source | Class | Date | Used for | Status |
| --- | --- | --- | --- | --- |
| NIST FIPS 204 | normative | 2024-08 | the domain separation of pure ML-DSA, HashML-DSA and the internal interface; the signature's length and layout; inputs of another length | read-in-part (section 3.6.2; Table 2; Algorithms 2 to 5, 26, 27) |
| NIST, FIPS 204 potential updates sheet | official | 2026-07-31 | nothing depends on it here | not read again (the copy of EVM ML-DSA conformance 01) |
| ZKNoxHQ/ETHDILITHIUM at 4c370bb5 | implementation (MIT) | 2026-09-16 | the upstream the Vault's vendored sources are compared with; the key expansion | read-in-part; compiled and run locally |
| Wallet-Wall/walletwall-vault at 477da341 | implementation | 2026-12-19 | the verifier build under test; the spend closure and its message | read-in-part; compiled and run locally |
| Wallet-Wall/walletwall-vault at 29d88794 | implementation | 2026-12-19 | the rotation closure and its messages | read-in-part; compiled and run locally; not public when read, published since and found unchanged |
| usnistgov/ACVP-Server at c719d09b; C2SP/wycheproof at c0cfeee0 | vectors | 2026 | the ML-DSA-65 battery | used as data, at the pins of the earlier studies |
| `evidence/evm-mldsa-conformance-01` | sealed evidence of this laboratory | 2026-12-13 | the baseline of the battery replay | read |

## Guardian and recovery messages (Gen-2 guardian conformance 01)

Read or reused on 2026-12-19 (UTC); the SHA-512 of each copy is in the package
(`evidence/gen2-guardian-conformance-01/inputs/sources.json`). Prose that cites them is in
`research/GEN2-GUARDIAN-CONFORMANCE-01.md`.

| Source | Class | Date | Used for | Status |
| --- | --- | --- | --- | --- |
| NIST FIPS 204 | normative | 2024-08 | as in Gen-2 verifier conformance 01 | read-in-part (section 3.6.2; Table 2; Algorithms 2 to 5, 26, 27) |
| ZKNoxHQ/ETHDILITHIUM at 4c370bb5 | implementation (MIT) | 2026-09-16 | the upstream the vendored sources are compared with; the key expansion | read-in-part; compiled and run locally |
| Wallet-Wall/walletwall-vault at 9891c747 | implementation | 2026-12-19 | the verifier build under test; the guardian closure and its messages | read-in-part; fetched by hash from the public repository; compiled and run locally |
| Wallet-Wall/walletwall-vault at 829f7fa1 | implementation | 2026-12-19 | the delayed recovery closure, its messages and the request they name | read-in-part; fetched by hash from the public repository; compiled and run locally |
| usnistgov/ACVP-Server at c719d09b; C2SP/wycheproof at c0cfeee0 | vectors | 2026 | the ML-DSA-65 battery | used as data, at the pins of the earlier studies |
| `evidence/evm-mldsa-conformance-01`; `evidence/gen2-verifier-conformance-01` | sealed evidence of this laboratory | 2026-12 | the baseline of the battery replay; the records the generalised harness must reproduce | read |

## Messages across state transitions (Gen-2 stateful conformance 01)

Read or reused on 2026-12-19 (UTC); the SHA-512 of each copy is in the package
(`evidence/gen2-stateful-conformance-01/inputs/sources.json`). Prose that cites them is in
`research/GEN2-STATEFUL-CONFORMANCE-01.md`.

| Source | Class | Date | Used for | Status |
| --- | --- | --- | --- | --- |
| NIST FIPS 204 | normative | 2024-08 | as in Gen-2 verifier conformance 01 | read-in-part (section 3.6.2; Table 2; Algorithms 2 to 5, 26, 27) |
| ZKNoxHQ/ETHDILITHIUM at 4c370bb5 | implementation (MIT) | 2026-09-16 | the upstream the vendored sources are compared with; the key expansion | read-in-part; compiled and run locally |
| Wallet-Wall/walletwall-vault at 9891c747 | implementation | 2026-12-19 | the verifier build under test; the guardian closure, its messages and its three state-changing functions | read-in-part (the closure and its README in full); compiled and run locally |
| Wallet-Wall/walletwall-vault at 829f7fa1 | implementation | 2026-12-19 | the delayed recovery closure, its messages, its state-changing functions and what its sources say of time | read-in-part (the closure and its README in full); compiled and run locally |
| usnistgov/ACVP-Server at c719d09b; C2SP/wycheproof at c0cfeee0 | vectors | 2026 | the ML-DSA-65 battery | used as data, at the pins of the earlier studies |
| `evidence/evm-mldsa-conformance-01`; `evidence/gen2-verifier-conformance-01`; `evidence/gen2-guardian-conformance-01` | sealed evidence of this laboratory | 2026-12 | the baseline of the battery replay; the records the extended harness must reproduce; the open question answered here | read |

## Remaining authorization behaviour (Gen-2 stateful conformance 02)

Read or reused on 2026-12-19 (UTC); the SHA-512 of each copy is in the package
(`evidence/gen2-stateful-conformance-02/inputs/sources.json`). Prose that cites them is in
`research/GEN2-STATEFUL-CONFORMANCE-02.md`.

| Source | Class | Date | Used for | Status |
| --- | --- | --- | --- | --- |
| NIST FIPS 204 | normative | 2024-08 | as in Gen-2 verifier conformance 01 | read-in-part (section 3.6.2; Table 2; Algorithms 2 to 5, 26, 27) |
| ZKNoxHQ/ETHDILITHIUM at 4c370bb5 | implementation (MIT) | 2026-09-16 | the upstream the vendored sources are compared with; the key expansion | read-in-part; compiled and run locally |
| Wallet-Wall/walletwall-vault at 9891c747 | implementation | 2026-12-19 | the guardian closure: its three state-changing functions, their checks and the order of them; what its README states as intended | read-in-part (the closure and its README in full); compiled and run locally |
| Wallet-Wall/walletwall-vault at 829f7fa1 | implementation | 2026-12-19 | the delayed recovery closure: its six state-changing functions, their checks and the order of them; what its README and comments state as intended | read-in-part (the closure and its README in full); compiled and run locally |
| usnistgov/ACVP-Server at c719d09b; C2SP/wycheproof at c0cfeee0 | vectors | 2026 | the ML-DSA-65 battery | used as data, at the pins of the earlier studies |
| `evidence/evm-mldsa-conformance-01`; `evidence/gen2-verifier-conformance-01`; `evidence/gen2-guardian-conformance-01`; `evidence/gen2-stateful-conformance-01` | sealed evidence of this laboratory | 2026-12 | the baseline of the battery replay; the records the extended harness must reproduce; the list of what was left unexercised | read |

## The revised recovery closure (Gen-2 stateful conformance 03)

Read or reused on 2026-12-20 (UTC); the SHA-512 of each copy is in the package
(`evidence/gen2-stateful-conformance-03/inputs/sources.json`). Prose that cites them is in
`research/GEN2-STATEFUL-CONFORMANCE-03.md`.

| Source | Class | Date | Used for | Status |
| --- | --- | --- | --- | --- |
| NIST FIPS 204 | normative | 2024-08 | as in Gen-2 verifier conformance 01 | read-in-part (section 3.6.2; Table 2; Algorithms 2 to 5, 26, 27) |
| ZKNoxHQ/ETHDILITHIUM at 4c370bb5 | implementation (MIT) | 2026-09-16 | the upstream the vendored sources are compared with; the key expansion | read-in-part; compiled and run locally |
| Wallet-Wall/walletwall-vault at 0d4f5336 | implementation | 2026-12-20 | both closures at the revised commit: the delayed recovery closure's change, compared line by line with the earlier revision; the guardian closure, unchanged in its contract; what the READMEs and comments now state; the verifier build under test | read-in-part (both closures and both READMEs in full); verified against the public repository, fetched by hash; compiled and run locally |
| Wallet-Wall/walletwall-vault at 0d4f5336, `QUANTUM_LAB_STATEFUL_02_DISPOSITION.md` and one row of `VERIFIER_TRUST_BOUNDARIES.md` | implementation | 2026-12-20 | the engineering response to the nine findings; the owner decision it points to | the first read in full, the second in part; both pinned and quoted |
| Wallet-Wall/walletwall-vault at 9891c747 and 829f7fa1 | implementation | 2026-12-19 | the replays of the earlier studies; two crossed controls | read-in-part, as in those studies; unchanged checkouts |
| usnistgov/ACVP-Server at c719d09b; C2SP/wycheproof at c0cfeee0 | vectors | 2026 | the ML-DSA-65 battery | used as data, at the pins of the earlier studies |
| `evidence/evm-mldsa-conformance-01`; the four earlier Gen-2 packages | sealed evidence of this laboratory | 2026-12 | the baseline of the battery replay; the records the harness must reproduce; `evidence/gen2-stateful-conformance-02` as the study compared with, step by step | read |

## The verifier lifecycle (Gen-2 verifier conformance 02)

Read or reused on 2026-12-21 (UTC); the SHA-512 of each copy is in the package
(`evidence/gen2-verifier-conformance-02/inputs/sources.json`). Prose that cites them is in
`research/GEN2-VERIFIER-CONFORMANCE-02.md`.

| Source | Class | Date | Used for | Status |
| --- | --- | --- | --- | --- |
| NIST FIPS 204 | normative | 2024-08 | as in Gen-2 verifier conformance 01 | read-in-part (section 3.6.2; Table 2; Algorithms 2 to 5, 26, 27) |
| ZKNoxHQ/ETHDILITHIUM at 4c370bb5 | implementation (MIT) | 2026-09-16 | the upstream the vendored sources are compared with; the key expansion | read-in-part; compiled and run locally |
| Wallet-Wall/walletwall-vault at 24ec370d | implementation | 2026-12-21 | the verifier replacement closure and the verifier-independent recovery closure: their state-changing functions, their checks and the order of them; the two fixtures; what the READMEs state | read-in-part (both closures, their READMEs and both fixtures in full); compiled and run locally; the suites read in part and not run |
| Wallet-Wall/walletwall-vault at 24ec370d, `VERIFIER_TRUST_BOUNDARIES.md` | implementation | 2026-12-21 | what engineering states of genesis, eligibility, availability and correctness, and the decisions it leaves to the owner | read in full; 30 quotations from it and from the closures' READMEs and sources looked for in the pinned files |
| Wallet-Wall/walletwall-vault at c8cc933b and 27eb6c0b, and at the later heads c82fc0d9, 7e1b22c6 and 3c15903f | implementation | 2026-12-21 | that the pinned commit describes the closures of all three pull requests, and still does after each was moved by a merge of the repository's main | used as data: trees and one blob compared; nothing compiled or run |
| usnistgov/ACVP-Server at c719d09b; C2SP/wycheproof at c0cfeee0 | vectors | 2026 | the ML-DSA-65 battery | used as data, at the pins of the earlier studies |
| `evidence/evm-mldsa-conformance-01`; the five earlier Gen-2 packages | sealed evidence of this laboratory | 2026-12 | the baseline of the battery replay; the records the harness must reproduce | read, not changed |

## Which evidence still applies (Gen-2 evidence continuity 01)

Read on 2026-12-22 (UTC); ids are in the package (`evidence/gen2-evidence-continuity-01/inputs/sources.json`).
Prose that cites them is in `research/GEN2-EVIDENCE-CONTINUITY-01.md`.

| Source | Class | Date | Used for | Status |
| --- | --- | --- | --- | --- |
| Wallet-Wall/walletwall-vault, eleven commits from 477da341 to abe41387 | implementation | 2026-12-22 | the bytes at the paths the six studies pin, and the paths that differ between each pinned commit and each revision | used as data: objects read and hashed; nothing compiled or run |
| Wallet-Wall/walletwall-vault pull request 268, its description | engineering statement | 2026-12-22 | its statement that 49 of the 55 files the two latest pin locks hold are unchanged at its head, compared with what the checker finds | read in full |
| The six sealed Gen-2 packages of this laboratory, with their plans, pin locks and records | sealed evidence of this laboratory | 2026-12 | the dependency inventory; the records each study must reproduce | read, not changed |
| `evidence/gen2-verifier-conformance-01`, the build identity in `records/world.json` | sealed evidence of this laboratory | 2026-12-19 | that source text which differs without changing the code (there, line endings) gives deployed code that differs in the compiler's metadata tail: why a comment-only edit is treated as a change | read |

## A limit of zero, ended requests and boundaries (Gen-2 recovery conformance 04)

Read on 2026-12-23 (UTC); ids, Git objects and SHA-512 digests are in the package
(`evidence/gen2-recovery-conformance-04/inputs/sources.json`). Prose that cites them is in
`research/GEN2-RECOVERY-CONFORMANCE-04.md`.

| Source | Class | Date | Used for | Status |
| --- | --- | --- | --- | --- |
| Wallet-Wall/walletwall-vault at bd930014, the contracts of the two recovery closures | implementation | 2026-12-22 | the contracts under test; what each call is read to answer | read; compiled and run locally, unmodified |
| Wallet-Wall/walletwall-vault at bd930014, both closures' READMEs and `VERIFIER_TRUST_BOUNDARIES.md` | documentation | 2026-12-22 | what the documents say each call is answered | read; 80 sentences of them, and 7 comments of the two contracts, looked for in the pinned files |
| Wallet-Wall/walletwall-vault at bd930014, `QUANTUM_LAB_VERIFIER_02_STATEFUL_03_DISPOSITION.md` | documentation | 2026-12-22 | which comments of a contract the Vault itself lists as overstated and leaves for its owner | read, not quoted by the harness |
| `research/GEN2-DOCUMENTATION-REVIEW-01.md`; Gen-2 stateful conformance 03 and Gen-2 verifier conformance 02 with their handoffs, plans and sealed records | research and sealed evidence of this laboratory | 2026-12 | findings N-1 to N-3; which steps are on record; the records the regression is compared with | read, not changed |
| The sealed records and pins of the six Gen-2 conformance studies | sealed evidence of this laboratory | 2026-12 | the records each study must reproduce at its own pin | read, not changed |
| ZKNoxHQ/ETHDILITHIUM at 4c370bb5 | implementation (MIT) | 2026-09-16 | the verifier the vaults ask; its key expansion | used through the harness's existing pins; not measured again |

## Verifier regression 01

Retrieved or reused on 2026-12-13 (UTC); ids and SHA-512 digests are in the package
(`evidence/verifier-regression-01/inputs/sources.json`). Prose that cites them is in
`research/VERIFIER-REGRESSION-01.md`. Class: standardized requirement, proposed standard, implementation claim,
independently measured, disclosure, battery or research claim.

| Source | Class | Date | Used for | Status |
| --- | --- | --- | --- | --- |
| NIST FIPS 204; its potential updates sheet; its CSRC page | standardized requirement; proposed standard | 2024-08; 2026-07-31 | the checks the fixtures name (Algorithms 3, 8, 21 and 22 read in the earlier lanes' copy; Algorithms 23 and 27, pkDecode and sigDecode, cited by number); no planned change after 2026-07-31 | read-in-part; file metadata read; read |
| NIST IR 8547 (final); NIST SP 800-230 (initial public draft) | standardized requirement; proposed standard | 2026-10-27; 2026-04-13 | context; no final SP 800-230 yet | read-in-part; read |
| NSA CNSA 2.0 FAQ | standardized requirement | unknown | nothing depends on it | not read (HTTP 403 to a scripted request) |
| RFC 10073; RFC 10082; RFC 9881 errata | standardized requirement | 2026-11; 2026-12-13 | published composite signatures whose ML-DSA component carries a context; no erratum in the window | read-in-part; read |
| ACVP-Server v1.1.0.43 to v1.1.0.44; Wycheproof commit 20b25694 | battery | 2026-12-01; 2026-10-12 | the lab's pins are the latest releases and include the regenerated edge cases | read-in-part |
| EIP-8051 at bdec619a; EIP-8355 vectors at 542e62eb; pull requests 12857 (EIP-8052) and 12902 (draft ML-DSA-44 verifier); EIP-7825 | proposed standard; standardized requirement | 2026-12-10; 2026-11-07; 2026-12; 2024 | the revised draft precompile; a vector set drawn from Wycheproof; a norm boundary in another scheme; the gas cap | read; read; read-in-part; read |
| ZKNoxHQ/ETHDILITHIUM pull requests 40 and 46, issue 41, main f04d3ed5 | disclosure | 2026-12-03 to 2026-12-13 | fixture VRF-0001 and control DC-01 (pull request 40); the class of fixtures VRF-0009 and VRF-0010 (pull request 46, which concerned the stored-key entry) | read |
| ZKNoxHQ/ETHDILITHIUM comparisons of the pinned commits and of main ebee09cd...f04d3ed5; README at ebee09cd and at f04d3ed5; branch for-audit | implementation claim | 2026-12-13 | what changed by the vendor's own messages; the vendor's figures and statements; the README's revision from 5490308 to 5b9a6b4 | read |
| RUSTSEC-2026-0586; GHSA-5x2r-hc65-25f9; Symbolic Software, libcrux ML-DSA findings; GHSA-8865-3wcp-2j25 | disclosure | 2026-02 to 2026-11 | the published defect classes fixtures VRF-0002 to VRF-0004 name; context (a Linux kernel rule for ML-DSA in PKCS#7, not an EVM verifier) | read |
| RatioLabsEU pqc-field-notes, ML-DSA AVX2 verifier note | independently measured | 2026-11-25 | why each build relied on is run, not inferred from another | read-in-part |
| On-chain verifiers published in the window (mldsa-evm, clavys-contracts, vantyx-contracts, pq-verify); SKALE and Fireblocks repositories | implementation claim | 2026-12 | candidates for later suites; the baseline's second verifier is unchanged | read-in-part |
| anthropics/formal-math lattices README; Cryptography Incident Review Group, statement 1 | research claim | 2026-11-30 | the result EIP-8051's revised rationale mentions; an expert group's first assessment | read-in-part; read |
| Open Quantum Safe liboqs GHSA-4v62-6gqr-8xw7 and GHSA-xv6c-h66p-6mfq; RatioLabsEU SLH-DSA interoperability note | disclosure; independently measured | 2026-10 to 2026-12 | fixture classes for later SLH-DSA and LMS suites | read; read-in-part |

## Signature margins 01

Retrieved or reused on 2026-12-19 (UTC); ids and SHA-512 digests are in the package
(`evidence/signature-margins-01/inputs/sources.json`). Prose that cites them is in
`research/SIGNATURE-MARGINS-01.md`.

| Source | Kind | Date | Used for | Status |
| --- | --- | --- | --- | --- |
| NIST FIPS 205, Stateless Hash-Based Digital Signature Standard | normative | 2024-08-13 | Table 2; the few-time construction (section 8); the bits of the digest signing uses (section 9); the 2^64 bound, the digest length formula and message-bound signatures with the sets named as exceptions (section 11) | read-in-part, in the copy read by earlier studies |
| NIST SP 800-230 (initial public draft), Additional SLH-DSA Parameter Sets for Limited-Signature Use Cases | draft standard | 2026-04 | Table 1; the limit of 2^24 signatures per key as a strict requirement on the holder; references 3 and 5 | read, in the copy read by hash-based feasibility 01 |
| chrisfenner/slh-dsa-rls at 375c69e6 (Apache-2.0): README.md, pkg/slhdsa/param_test.go, pkg/slhdsa/param.go | implementation and published figures | 2026-06-24 (the draft gives 2026-03-16 as its date of access, so this is not shown to be the revision it cited) | 132 published figures; the formula as the tool computes it and how it rounds | read; pinned by commit, git blob and SHA-512; not run, not carried |
| Boyer, Brassard, Hoyer, Tapp, Tight bounds on quantum searching | published result | 1998 | the iteration count of an ideal Grover search | as used by security margins 01 |
| Fluhrer and Dang, Smaller SPHINCS+ (IACR ePrint 2024/018) | paper | 2024 | nothing depends on it directly; reference 3 of the draft, and a work the cited tool says it is tested against | not read (HTTP 403 to a scripted request) |
| Kolbl and Philipoom, A note on SPHINCS+ parameter sets (IACR ePrint 2022/1725) | paper | 2022 | nothing depends on it; reference 2 of the draft | not read (HTTP 403 to a scripted request) |
| SPHINCS+ submission, round 3.1 specification | specification | 2022 | nothing depends on it; would state the formula at its origin | not read (the server's response could not be parsed) |
| sfluhrer/sphincs-param-set-search | implementation | unknown | nothing depends on it; the cited tool states its computation is a translation of this one | not read |
