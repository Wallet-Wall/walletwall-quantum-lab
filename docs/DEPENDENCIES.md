# Dependencies

Checked against authoritative upstream sources on **2026-12-05** (UTC): crates.io and PyPI
registry APIs, OSV.dev (which includes the RustSec and GitHub advisory databases) and GitHub
repository metadata. Tools: `tools/dependency_inventory.py` (candidates) and
`tools/lock_audit.py` (every locked version).

**Point-in-time advisory result, within the scanned coverage only.** OSV.dev returned no known
advisory for any of the 72 exact versions locked in `Cargo.lock` and
`python/requirements-lock.txt` (44 crates, 28 Python distributions) when queried at
2026-12-05T03:14:22Z and again at 2026-12-05T04:36:31Z; every one of them declares a licence.
The query covers only those lockfiles: not the Rust toolchain, CPython, the operating system,
GitHub Actions or any other tool. An empty answer means no advisory was known to OSV at that
moment; it is not proof that no vulnerability exists. CI repeats the query on every run.

## Toolchains

| Tool | Used | Upstream at verification | Note |
| --- | --- | --- | --- |
| Rust | 1.96.0 (2026-05-25), x86_64-pc-windows-msvc | 1.100.1 (2026-11-27) | the installed toolchain; workspace MSRV 1.88 (sha2 0.11 needs 1.88). Upgrading is roadmap item R-1 |
| CPython | 3.13.14 | 3.13.18 (3.14 and 3.15 also current) | 3.13 is supported until 2029-10 |
| pip | 26.1.2 | | `pip lock` produced `python/pylock.toml` (PEP 751) |

The crypto-validation evidence (`evidence/crypto-validation-01`) was produced under Linux (WSL2) with
the same versions: Rust 1.96.0 for `x86_64-unknown-linux-gnu`, and CPython 3.13.14 built from its
signed release source. Its `inputs/environment.json` records the exact environment.

## Rust: direct dependencies

| Crate | Version | Licence | Released | Role | Advisory history (none affects the used version) |
| --- | --- | --- | --- | --- | --- |
| sha2 | 0.11.3 | MIT OR Apache-2.0 | 2026-11-30 | SHA-512 | RUSTSEC-2021-0100 / GHSA-xpww-g9jx-hp8r (AVX2 backend miscomputation, 2021), GHSA-fc7x-2cmc-8j2g (2022) |
| serde | 1.0.229 | MIT OR Apache-2.0 | 2026-07-18 | parser plumbing | none |
| serde_json | 1.0.154 | MIT OR Apache-2.0 | 2026-10-11 | JSON tokenizer for strict admission | none |
| ml-dsa | 0.1.2 | Apache-2.0 OR MIT | 2026-10-31 | ML-DSA-65 | GHSA-5x2r-hc65-25f9 (accepted repeated hint indices, 2026-01-28), GHSA-h37v-hp6w-2pp8 (UseHint off by two, 2026-02-02), RUSTSEC-2025-0144 / GHSA-hcp2-x6j4-29j7 (timing side channel in decomposition) |
| slh-dsa | 0.2.0 | Apache-2.0 OR MIT | 2026-12-03 | SLH-DSA-SHA2-192s | none (released two days before verification: little field exposure) |
| getrandom | 0.4.3 | MIT OR Apache-2.0 | 2026-06-17 | OS entropy (`sys_rng`) | none |

Features: `ml-dsa` without defaults, with `alloc`, `rand_core`, `zeroize`; `slh-dsa` with its
defaults plus `zeroize` (finding: slh-dsa 0.2.0 does not compile with default features off and
`alloc` on, because its alloc-gated code needs `pkcs8/alloc`); `getrandom` with `sys_rng`.

Transitive crates (from `Cargo.lock`): block-buffer, cfg-if, cmov, const-oid, cpufeatures,
crypto-common, ctutils, der, digest, hmac, hybrid-array, itoa, keccak, libc, memchr,
module-lattice, num-traits, pkcs8, proc-macro2, quote, r-efi (UEFI targets only), rand_core,
serde_core, serde_derive, shake, signature, spki, sponge-cursor, syn, typenum, unicode-ident,
zerocopy, zerocopy-derive, zeroize, zmij and others; the complete list with licences and OSV
results is the lock audit output. Licences: MIT and/or Apache-2.0 for all, plus
BSD-2-Clause alternatives (zerocopy), Unicode-3.0 (unicode-ident) and an LGPL alternative
(r-efi, used under MIT/Apache-2.0).

## Python: direct dependencies

| Package | Version | Licence | Released | Role | Advisory history (none affects the used version) |
| --- | --- | --- | --- | --- | --- |
| qiskit | 2.6.3 | Apache-2.0 | 2026-12-03 | circuits, transpiler, statevector | GHSA-6m2c-76ff-6vrf (code execution decoding QPY < 13), GHSA-fpmr-m242-xm7x (QPY denial of service): the lab never loads QPY |
| qiskit-aer | 0.18.4 | Apache-2.0 | 2026-11-17 | local simulation | none |
| numpy | 2.5.5 | BSD-3-Clause AND 0BSD AND MIT AND Zlib AND CC0-1.0 | 2026-11-15 | numerics | historical only |
| scipy | 1.18.1 | BSD-3-Clause | 2026-08-21 | Clopper-Pearson intervals | historical only |
| jsonschema | 4.26.0 | MIT | 2026-01-07 | JSON Schema check of artifacts | none |
| pytest | 9.2.0 | MIT | 2026-10-27 | tests | GHSA-6w46-j5rx-g56g (tmpdir handling; fixed) |
| ruff | 0.17.6 | MIT | 2026-11-19 | lint, format | none |
| mypy | 2.4.1 | MIT | 2026-10-28 | type checking | none |

All 28 pinned distributions (including transitive ones such as rustworkx 0.18.1, psutil,
dill, stevedore, python-dateutil, attrs, referencing, rpds-py, typing_extensions, pathspec) are
in `python/requirements-lock.txt`; `python/pylock.toml` adds their SHA-256 hashes for the lab
host platform. Licences: permissive (MIT, BSD, Apache-2.0, PSF-2.0) except pathspec (MPL-2.0,
a development-only dependency of mypy, never redistributed).

## Crypto validation: implementations under test and their support crates

Used only by `crates/lab-crypto-validation` and `python/walletwall_quantum/cv`
(`research/CRYPTO-VALIDATION-01.md`). Advisory history from OSV on 2026-12-05 (package-level
queries); none affects the version used.

| Package | Version | Licence | Released | Role | Advisory history |
| --- | --- | --- | --- | --- | --- |
| fips204 | 0.5.0 | MIT OR Apache-2.0 | 2026-10-23 | ML-DSA under test (feature `acvp-internal`) | none |
| fips205 | 0.5.0 | MIT OR Apache-2.0 | 2026-10-23 | SLH-DSA under test (feature `acvp-internal`) | none |
| libcrux-ml-dsa | 0.0.12 | Apache-2.0 | 2026-11-19 | ML-DSA under test, portable and AVX2 (features `acvp`, `simd256`) | RUSTSEC-2026-0076 / GHSA-xrf2-5r3p-5wgj (panic in hint decoding) and RUSTSEC-2026-0077 / GHSA-cp57-fq8g-qh6v (signer-response norm check), fixed in 0.0.8; RUSTSEC-2026-0125 / GHSA-fhvh-vw7h-9xf3 (AVX2 verification edge case) and RUSTSEC-2026-0126 (AVX2 incomplete reduction), fixed in 0.0.9 |
| libcrux-sha3 (transitive) | 0.0.12 | Apache-2.0 | 2026-11-19 | libcrux's SHA-3 | RUSTSEC-2026-0074 / GHSA-q29p-9pfr-j652 (incremental portable SHAKE output), fixed in 0.0.8; RUSTSEC-2026-0207 (repeated squeeze) and RUSTSEC-2026-0208 (AVX2 SHAKE-256 panic), fixed in 0.0.10 |
| libcrux-intrinsics (transitive) | 0.0.10 | Apache-2.0 | | libcrux's SIMD intrinsics | RUSTSEC-2025-0133 / GHSA-2cgv-28vr-rv6j (aarch64 miscalculation), does not affect 0.0.10 |
| sha3 | 0.10.9 | MIT OR Apache-2.0 | | pre-hash digests (already resolved for fips204/fips205) | none |
| hybrid-array, rand_core 0.6.4 and 0.10.1 | | MIT OR Apache-2.0 | | the array type and random-source traits the implementations take | none |
| dilithium-py | 1.5.1 (hash-pinned) | MIT | 2026-10-13 | ML-DSA under test, pure Python, educational | none |
| OpenSSL command line | 3.5.6 | Apache-2.0 | 2026-04-07 | ML-DSA and SLH-DSA under test | not locked; recorded per run by path, version, build and SHA-512 (`records/independence.json`). The evidence run used 3.5.6 built from the signed release source under Linux; earlier Windows runs used Git for Windows' build (mingw64) |

**Accepted exception, research only: RUSTSEC-2026-0173.** OSV reports RUSTSEC-2026-0173
(informational: `proc-macro-error2` is unmaintained; 2.0.1, the locked version, is its last
release). The project owner accepted it on 2026-12-05 for the crypto validation only, on three
conditions, all confirmed that day (decision D-14):

- **Build-time only.** `proc-macro-error2` is a procedural-macro helper: it runs only inside the
  compiler and is never linked into a binary. This repository never sets `cfg(hax)`, so it is not
  even compiled here: `cargo tree` for the host target does not list it, and the lab's build
  directory holds no artifact of it or of `hax-lib`, `hax-lib-macros` or `core-models`.
- **No other known advisory.** OSV lists only RUSTSEC-2026-0173 for `proc-macro-error2`, and nothing
  for its companion `proc-macro-error-attr2` 2.0.0 (queried 2026-12-05).
- **No compatible maintained alternative.** `hax-lib-macros` 0.4.0 and later no longer use the
  crate. But the latest `libcrux-ml-dsa` (0.0.12) and `libcrux-intrinsics` (0.0.10) require
  `core-models` 0.0.7, the latest release, and its `hax-lib ^0.3.7` requirement keeps the 0.3 line
  (crates.io index, 2026-12-05).

Exact path: `lab-crypto-validation` 0.1.0 -> `libcrux-ml-dsa` 0.0.12 -> `core-models` 0.0.7 ->
`hax-lib` 0.3.7 -> `hax-lib-macros` 0.3.7 -> `proc-macro-error2` 2.0.1 -> `proc-macro-error-attr2`
2.0.0. `core-models` is also reached through `libcrux-intrinsics` 0.0.10, both directly from
`libcrux-ml-dsa` and through `libcrux-sha3` 0.0.12. Two edges exist only under `cfg(hax)`, the
formal-verification build: from `libcrux-ml-dsa` and `libcrux-intrinsics` to `core-models`, and
from `hax-lib-macros` to `proc-macro-error2`.

`tools/advisory-exceptions.json` records the exception, and `tools/lock_audit.py` applies it
narrowly. It accepts only this advisory, for this exact package version, and only while OSV still
classes it as informational "unmaintained". It prints the exception on every run. Any other OSV
entry still fails the audit, and so does an exception that no longer matches anything. The audit
also fails, with exit status 2, unless OSV's batch answer holds exactly one well-formed result for
every locked version, so a missing result cannot pass as "no advisories".

Revisit the exception before any production adoption of libcrux, and whenever one of these
happens: the lockfile changes; anything would set `cfg(hax)` (a build flag, a cargo configuration
file, `cargo hax`, a proof or extraction job); OSV publishes another advisory for either crate, or
changes or withdraws this one; or a release of `core-models`, `libcrux-ml-dsa` or
`libcrux-intrinsics` leaves the `hax-lib` 0.3 line.

## EVM harness (verifier economics 01)

`evm/` is research tooling that runs on a developer machine; nothing in the Rust or Python builds or in CI's test steps
depends on it. Its four direct npm dependencies are the exact versions the public Wallet-Wall/walletwall-vault
repository pins, and its lockfile is an exact subset of that repository's lockfile at
68ae2c08bca2a6c31b459ee31a4b46cf00e4f753 (97 packages), derived at setup by `evm/tools/lock_subset.mjs` and checked
against the SHA-512 in `evm/lock-source.json`. The lockfile is not committed, so this repository's dependency graph lists
only the direct dependencies; `npm ci --ignore-scripts` installs exactly the derived lockfile and npm checks every
tarball against its recorded sha512 integrity.

| Package | Version | Role |
| --- | --- | --- |
| hardhat (with @nomicfoundation/edr 0.17.0) | 3.14.0 | the local simulated EVM (Osaka rules) |
| ethers | 6.17.0 | ABI encoding; required by the vendor's key-expansion modules |
| @noble/post-quantum | 0.7.0 | deterministic ML-DSA signing of synthetic inputs and the off-chain verdict of every signature |
| @noble/hashes | 2.3.0 | SHAKE256 reference for the helper outputs, keccak256 for compiler verification |

**Advisory (OSV, all 97 locked versions, 2026-12-06T03:33:17Z):** one, GHSA-mrhx-c7xc-m3w5 / CVE-2023-54404 in
zod 3.25.76 (memory exhaustion when validating oversized arrays; fixed in zod 4.6.6). zod is reached only through
hardhat 3.14.0 (`^3.23.8`), which validates the harness's own local configuration file; no input from outside reaches
it. No version of hardhat 3.14 accepts a fixed zod, the Vault repository pins the same versions, and no exception is
claimed: the advisory is recorded here and in `evm/lock-source.json`. `tools/lock_audit.py` (CI) covers `Cargo.lock`
and the Python locks only.

The Solidity compilers (0.8.30, the vendor's; 0.8.39, the latest release) are official linux-amd64 builds downloaded at
run time and accepted only when both digests of the official release list match; they are not dependencies of the
repository.

## Evaluated and not used

| Candidate | Version | Decision |
| --- | --- | --- |
| pqcrypto-mldsa | 0.1.2 | **Excluded.** RUSTSEC-2026-0166 (unmaintained: upstream PQClean archived) and RUSTSEC-2026-0586 (with the `avx2` feature, verification accepts non-conforming signatures) both affect the latest version. |
| fips204 / fips205 (integritychain) | 0.5.0 | Not used by the foundation's measurements; now used by the crypto validation (section above). |
| aws-lc-rs | 1.19.0 | ML-DSA from a FIPS-validated module lineage; needs a C toolchain and CMake. Candidate for a later comparison (R-4). |
| oqs (liboqs bindings) | 0.11.0 | No release in the year before verification; C build. Not used. |
| criterion | 0.8.2 | Not used: the lab keeps raw per-operation samples in its own artifact format with a small harness, avoiding a large dependency tree. |
| clap | 4.6.10 | Not used: a 40-line argument parser keeps `wwql`'s tree to the research crates. |
| rand | 0.10.4 | Not needed (getrandom directly). Note RUSTSEC-2026-0097 (fixed in current versions). |
| qsharp (Microsoft QDK, includes the Resource Estimator) | 1.31.0 (2026-07-31), MIT (repository licence) | Investigated, not installed. The lab implements only the estimator's documented closed-form surface-code formulas, pinned to commit 2f390c28 and cited line by line; running the real estimator as a cross-check is roadmap item R-3. It runs locally and needs no Azure account for estimation. |
| qiskit-ibm-runtime | 0.52.1 | Deliberately not used: no IBM Quantum account and no hardware access are required by the lab. |

## Hash algorithm exceptions

`Cargo.lock` (SHA-256 checksums) and `python/pylock.toml` (SHA-256 hashes) use the algorithms
their ecosystems publish; they are justified exceptions to SHA-512 by default
(`docs/EVIDENCE.md`). The SHA-512 of `Cargo.lock` is recorded in every benchmark artifact.
