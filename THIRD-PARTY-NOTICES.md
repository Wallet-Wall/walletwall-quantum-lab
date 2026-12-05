# Third-party notices

Original WalletWall code in this repository is under the MIT License (`LICENSE`).

## Dependencies

No third-party source code is vendored in this repository. Rust crates and Python packages are
fetched by Cargo and pip at the exact versions in `Cargo.lock` and
`python/requirements-lock.txt`, each under its own licence. The versions, licences and the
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
- **Standards and papers.** NIST FIPS 180-4, 204 and 205, IETF RFCs and the papers in
  `research/SOURCES.md` are cited, not reproduced. Parameter values taken from them (for example
  key and signature sizes) are attributed where they are used.
