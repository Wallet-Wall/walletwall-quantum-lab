# Third-party notices

Original WalletWall code in this repository is under the MIT License (`LICENSE`).

## Dependencies

No third-party source code is vendored in this repository. Rust crates and Python packages are
fetched by Cargo and pip at the exact versions in `Cargo.lock`, `python/requirements-lock.txt`
and `python/requirements-cv-lock.txt`, each under its own licence. The OpenSSL command line used
by the crypto validation is a system tool, recorded by path, version and SHA-512, and not
distributed here. The versions, licences and the
point-in-time advisory query are listed in `docs/DEPENDENCIES.md`; the evidence package records
the full per-package result (`evidence/ql-foundation-01/verification/lock-audit.json`).

## Formulas and data derived from other works

- **Azure Quantum Resource Estimator** (`microsoft/qsharp`, `source/resource_estimator`, commit
  2f390c2873f839ed84c0072bf06e8e4c686835ad), MIT License, Copyright (c) Microsoft Corporation.
  `crates/lab-resource-models` re-implements the estimator's published formulas and default
  constants and cites each one; no estimator source code is copied.
- **WalletWall copilot reference implementation** (`Wallet-Wall/walletwall-copilot`,
  `packages/mcp/src/canonical.ts` and `packages/mcp/src/preimage.ts`, commit
  e26d3ef14b07255d1ef874d2634a0c65549381d4), Apache License 2.0. The file
  `tests/vectors/jcs-ww-reference.json` contains outputs that this code produced for the listed
  inputs; the generator is `tools/jcs_reference_vectors.mjs`.
- **NIST ACVP test vectors** (`usnistgov/ACVP-Server`, `gen-val/json-files`, commit
  c719d09ba78c58c8a2083f0967c23fafb2e088bc). Used by the crypto validation as test inputs and
  expected outputs; not redistributed. The evidence records their SHA-512 digests and the outcome
  of every test.
- **C2SP Wycheproof** (`C2SP/wycheproof`, commit c0cfeee0654850a5f407628a00381e6e685227cd), Apache License 2.0.
  Its ML-DSA vector files are test inputs of crypto resilience 01 and are not redistributed. The evidence records
  quote, for each test, its identifier, its flags and its one-line comment, as the vectors give them, with the
  SHA-512 of every file.
- **Symbolic Software Crucible** (`symbolicsoft/crucible`, commit 0522518e19559ef39ed1ff23643f52d2ac606084),
  Apache License 2.0 as declared in its workspace manifest and README (the repository holds no licence text file).
  Built locally from source and run as a test battery; no source or binary of it is included here. The evidence
  records quote its test identifiers, names and classifications. The harness in
  `python/walletwall_quantum/cv/crucible.py` implements its documented line protocol and copies no code from it.
- **skalenetwork/slhdsa-solidity** (commit 30b9d8bdeb2cf28a6fb7f8885b83f14b07049dc6) and
  **skalenetwork/pq-verifier-interface** (commit 6efa8e3eed3d89c301856e3fa8bb74b63eaa9f02), MIT License. The
  SLH-DSA verifier measured by diverse authorization 01. Read at the pinned commits and compiled locally; no source
  or build output of either is included here. `evm/probe/SlhProbe.sol` calls the library's public functions and
  copies no code from it. The evidence records quote its parameter-set table and its stated gas figures.
- **get-smooth/crypto-lib** (commit 5d261bd33446a6eb974f4478e36ff7dacf924120), **base/nitro-validator** (commit
  0ea0d12366b4fa44f9e07e4755f2ad36561cb674), **rarimo/passport-contracts** (commit
  49a66b380b7e46a465f3623424b89440f63de50d) and **rdubois-crypto/FreshCryptoLib** (commit
  b1bf47c4c9d120e7cf8502af40f9eed36dd7a6be), MIT License. The SHA-512 implementations read by hash-based feasibility
  01; the first three were compiled locally and measured, the fourth was read only. No source or build output of any
  of them is included here. The probes under `evm/probe/` call their public functions and copy no code from them, and
  `evm/probe/HbfPrimitives.sol` calls functions of skalenetwork/slhdsa-solidity in the same way.
- **Siemingfong/pq-iot-auth** (commit e2ef8fa253de72c413386d1c2db977d22ddb2ed7, its release v2.3), MIT License. The
  LMS and HSS verifier measured by stateful hash feasibility 01, read at the pinned commit and compiled locally; no
  source or build output of it is included here. `evm/probe/LmsProbe.sol` inherits its contract at compile time and
  copies no code from it. `experiments/shf01/published-claims.json` and the evidence records quote figures from its
  authors' paper, result files and change log.
- **hsslms** 0.1.3 (MIT License) and **pyhsslms** 2.0.1 (BSD 3-Clause License). Run as tools, in a Python
  environment of their own, to make and to judge the synthetic inputs of stateful hash feasibility 01
  (`tools/shf_vectors.py`), and to judge the cases of stateful hash conformance 01 and make its synthetic ones
  (`tools/shc_vectors.py`), after they reproduced the published RFC signatures. Neither is a dependency of this
  repository and no code of either is included here. The
  synthetic keys and signatures they produced are in `evidence/stateful-hash-feasibility-01/inputs/vectors.json`.
- **NIST ACVP test vectors for LMS** (`usnistgov/ACVP-Server`, the same commit as above): the LMS signature
  verification files are test inputs of stateful hash feasibility 01 and stateful hash conformance 01 and are not
  redistributed. The evidence records name each case, its expected result and NIST's one-line reason.
- **RFC 8554 and RFC 9858** (IRTF; Copyright (c) 2019 and 2025 IETF Trust and the persons identified as the document
  authors; subject to BCP 78 and the IETF Trust's Legal Provisions Relating to IETF Documents,
  https://trustee.ietf.org/license-info). `experiments/shc01/known-answers.json` and the evidence records of
  stateful hash conformance 01 reproduce, unchanged and as test data, the test cases of RFC 8554 Appendix F and
  RFC 9858 Appendix A (keys, messages, signatures and the published private-key seeds), with this notice.
- **skalenetwork/mldsa-solidity** (MIT; with OpenZeppelin `IERC165.sol`, MIT, and skalenetwork/pq-verifier-interface,
  MIT): compiled and run locally by EVM ML-DSA conformance 01 from a checkout pinned in `evm/emc-upstream.lock.json`.
  No code of it is included here; `evm/probe/EmcSkaleLib.sol` imports its library by name.
- **C2SP Wycheproof and NIST ACVP ML-DSA vectors:** the case index of EVM ML-DSA conformance 01 names each case and
  keeps its byte strings as SHA-512 only; the vectors are not redistributed.
- **ZKNoxHQ/ETHDILITHIUM at newer revisions** (MIT; its Keccak-f[1600] helper credited by the vendor to pq-ratchets,
  MIT, and its sponge glue to fireblocks-labs/evm-ml-dsa-verifier, MIT): compiled and run locally by verifier
  regression 01 from checkouts pinned in `evm/vreg-upstream.lock.json`. No code of it is included here; the defective
  controls in `experiments/vr01/controls.json` quote short fragments of its source as patch targets (single lines, and
  for one control the hex digits of two constants).
- **Standards and papers.** NIST FIPS 180-4, 204 and 205, IETF RFCs and the papers in
  `research/SOURCES.md` are cited, not reproduced. Parameter values taken from them (for example
  key and signature sizes) are attributed where they are used.
