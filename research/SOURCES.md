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
