# SHA-512 evidence

Standing WalletWall owner decision: **SHA-512 by default. Exceptions by justification.**

## What is hashed, and how

| Object | Digest | Construction | Defined by |
| --- | --- | --- | --- |
| a file (L0 fingerprint) | SHA-512 of the raw bytes | none | WWIP 0.1 section 7 |
| a research artifact's inputs / results | SHA-512 | `tag 0x00 JCS-WW(object)`, lab tags `.../inputs`, `.../results` | WWIP 0.1 section 8 construction; lab-owned tags, outside WWIP's closed registry (C-012) |
| a research artifact's identity | SHA-512 | same construction, lab tag `.../artifact` | as above |
| an evidence package | SHA-512 | WWIP Manifest 0.1 identity, tag `walletwall.integrity/0.1/manifest` | WWIP 0.1 sections 8-9 |
| a policy descriptor (authorization message format 1, proposed) | SHA-512 | `tag 0x00 descriptor-bytes`, lab tag `walletwall.quantum-lab/authz/1/policy` | WWIP 0.1 section 8 construction over raw bytes; lab-owned tag |
| an authorization message (its identifier) | SHA-512 | `tag 0x00 message-bytes`, lab tag `walletwall.quantum-lab/authz/1/message` | as above |

The lab does not define a canonicalization or a commitment construction of its own. It uses
JCS-WW (RFC 8785 with numbers refused) and the domain-separated preimage of WWIP 0.1, which is
WallPrint's `domainSeparatedPreimage` construction with SHA-512. The test vectors in
`tests/vectors/jcs-ww-reference.json` were produced by the reference implementation
(Wallet-Wall/walletwall-copilot `canonical.ts` and `preimage.ts`), and both lab implementations
reproduce every one of them.

## Evidence package format

A package directory contains the research files and:

- `MANIFEST.wwip.json`: a WWIP Manifest 0.1 (`subject.kind` `EVIDENCE_PACKAGE`; per file `path`,
  `bytes`, `sha512`; `selfPath`; `sidecarPaths`), written as its JCS-WW text plus LF;
- `SHA512SUMS`: the same fingerprints in GNU format, so `sha512sum -c SHA512SUMS` reproduces them;
- `MANIFEST.wwip.identity.txt`: one line, `<manifest identity>  MANIFEST.wwip.json`. This is the
  L1 identity, not a file fingerprint: `sha512sum -c` does not apply to it.

Paths follow the WWIP 0.1 RelPath grammar and path-set rules (sorted, case-fold consistent, no
prefix conflicts). Links are refused.

## Verifying a package

```text
wwql evidence check evidence/ql-foundation-01
python -m walletwall_quantum evidence check evidence/ql-foundation-01
cd evidence/ql-foundation-01 && sha512sum -c SHA512SUMS        (independent tool, L0 only)
```

`wwql evidence check` and its Python twin are the lab's consistency checks. They are not WWIP
0.1 verifiers: WWIP's admission classes, coverage and receipt model, and exit contract belong to
the WWIP verifier. The public WWIP 0.1 verifier checks the same packages (C-012). From a checkout
of Wallet-Wall/walletwall-copilot at a commit you trust:

```text
node scripts/evidence-verify.ts check --manifest PKG/MANIFEST.wwip.json --root PKG --expect-manifest IDENTITY
```

IDENTITY is the full 128-character manifest identity, taken from a trusted record.
`--expect-sums PKG/MANIFEST.wwip.identity.txt` is also admitted (one line), but it only compares
the package with itself. `SHA512SUMS` is a declared sidecar: outside the manifest's coverage and
not read by the WWIP verifier, it remains for GNU `sha512sum -c`. Abbreviated digests in this
repository's prose are presentation only; every tool takes the full value. The WWIP verifier is
itself experimental, pre-release and unaudited.

## What a match establishes, and what it does not

A matching digest establishes **integrity relative to a trusted commitment**: the bytes equal
the bytes that were committed to. It does **not** establish:

- authenticity (who produced the bytes): nothing is signed;
- freshness (that this is the latest version);
- scientific correctness of the content;
- completeness beyond the files the manifest declares.

The manifest identity must be obtained from a trusted channel (for example the owner's review
record) for the check to mean anything: an attacker who can rewrite the package can rewrite its
manifest too. Inside a package, each artifact's own commitments still catch an edited artifact
even after the package manifest was rebuilt (tested in `tamper.rs` and `test_evidence.py`).

## Deterministic verification versus reproduction

- **Deterministic verification**: recomputing digests of the same bytes always gives the same
  answer, on any machine. Every artifact and package supports this.
- **Reproduction**: re-running the experiment. QL-02 results reproduce exactly (closed-form
  model). QL-01 results reproduce exactly for the same seeds, platform and dependency versions.
  QL-03 timings never reproduce exactly; a re-run gives a new sample of a distribution, and
  only the summary is a deterministic function of its raw artifact.

## Exceptions to SHA-512 (justified)

| Where | Algorithm | Why it stays |
| --- | --- | --- |
| inside ML-DSA (FIPS 204) | SHAKE128/SHAKE256 | fixed by the standard |
| inside SLH-DSA-SHA2-192s (FIPS 205) | SHA-256 and SHA-512 | fixed by the standard |
| `Cargo.lock` checksums | SHA-256 | crates.io registry format |
| `python/pylock.toml` hashes | SHA-256 | the hashes PyPI publishes (pip hash-checking mode) |
| `git` object ids | SHA-1 | the repository's object format; recorded as provenance, never as a commitment |
| key identity in the authorization message | SHAKE256 (`tr`, 64 bytes) | the public-key hash FIPS 204 defines and uses inside every signature |
| destination code hash in the authorization message | keccak256 (32 bytes) | the EVM's own code identity (EXTCODEHASH), compared on chain; disclosed as a 128-bit collision level in `research/AUTHORIZATION-01.md` |
| Solidity compiler downloads (verifier economics 01) | sha256 and keccak256 | the two digests the official release list publishes; both must match, and the SHA-512 of each binary is recorded beside them |
| on-chain key commitment measured by verifier economics 01 | keccak256 | the EVM-native hash a calldata-key verifier's caller uses; a measured cost, not a lab commitment |
