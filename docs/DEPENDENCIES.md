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
| serde_json | 1.0.157 | MIT OR Apache-2.0 | 2026-12-07 | JSON tokenizer for strict admission | RUSTSEC-2026-0649 (deserializing `RawValue` from a `Map` skips JSON validation) and RUSTSEC-2026-0650 (parsing a `Value` from untrusted input can overflow the stack), both published 2026-12-06 and fixed in 1.0.157; see the note below (released on the day of the upgrade: little field exposure) |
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

### serde_json 1.0.154 to 1.0.157: RUSTSEC-2026-0649 and RUSTSEC-2026-0650 (2026-12-07)

RustSec published two advisories for `serde_json` on 2026-12-06, both fixed in 1.0.157:
RUSTSEC-2026-0649 (deserializing `RawValue` from a `Map` skips JSON validation; 1.0.131 and
later) and RUSTSEC-2026-0650 (parsing a `Value` from untrusted input can overflow the stack: an
input that uses serde_json's private `RawValue` key gets past the nesting limit of 128; 1.0.29 and
later). The locked 1.0.154 is in both ranges, so the advisory audit failed, as it is built to. The
remedy is the upgrade: the workspace requirement and `Cargo.lock` name 1.0.157, the first fixed
release, and no other entry of `Cargo.lock` moved. It is a remediation, not an exception: nothing
was added to `tools/advisory-exceptions.json`.

Reassessment of the replaced version, made on 2026-12-07 and limited to this workspace as locked:

- **Features.** `serde_json` resolves with the features `default` and `std` only (`cargo tree -e
  features -i serde_json`, and `cargo metadata` without a platform filter). `lab-core`,
  `lab-crypto-validation` and the tests of `lab-authorization` ask for it without naming a feature;
  so does `hax-lib-macros-types`, which is reached only under `cfg(hax)` and is never built here.
- **Source.** In 1.0.154 the module that defines the private key (`src/raw.rs`) is compiled only
  with the `raw_value` feature, and so is every line that uses it; the key's text occurs in no
  other source file.
- **Observation, with a positive control.** A scratch crate outside this repository ran the inputs
  the two advisories publish. With the default features, 1.0.154 reads them as an ordinary object
  with one string member, an input of 400 layers returns normally, and code that names `RawValue`
  does not compile. With `raw_value` turned on, the same inputs on 1.0.154 do what the advisories
  describe (a `RawValue` holding text that is not one JSON value; 240 nested arrays read past the
  limit; a stack overflow at 400 layers), and 1.0.157 refuses them with an error.

So the affected code was not compiled into the lab's binaries. That is a statement about this
lockfile and these features, not about `serde_json` 1.0.154 in general. The audit is fail-closed
by design, and the upgrade is the remedy whatever the reachability.

The change between the two releases was read in full from the published sources; the 1.0.157
sources equal the upstream repository at tag `v1.0.157` (commit
fb0e0849a5f39efdf2847519d762fd130ec9f290). The dependencies and features are unchanged (one
development dependency of serde_json itself moved), and the fixes are in code compiled only with
`raw_value`. What does change in this workspace's build: the build script also writes two small
generated source files into cargo's output directory; formatting a `Value` with `Display` is
buffered; the error for a map key read as `bool` reports the whole key; and a fallback branch of
the value-skipping loop, unreachable as read here, is gone. No error message changed, so the
mapping in `lab-core` that `tests/admission.rs` pins holds as it was.

The lockfile changed, which is a trigger to revisit the accepted exception RUSTSEC-2026-0173
(below). Revisited on 2026-12-07: its path and versions are the same entries of `Cargo.lock`, the
host build still neither lists nor builds `proc-macro-error2`, OSV still lists that one
informational advisory for it and none for `proc-macro-error-attr2`, and `core-models` 0.0.7 is
still the latest release and still requires `hax-lib ^0.3.7`. The exception stands unchanged.

Sealed evidence keeps the dependency identities of its own time: packages produced before this
change record `serde_json` 1.0.154 and the `Cargo.lock` digest of their run, and are not
rewritten. The reviewed identities of the independence analysis
(`python/walletwall_quantum/cv/reviewed-identities.json`) likewise name 1.0.154, which the sealed
measurement found in the libcrux closure (through `hax-lib-macros-types`). 1.0.157 has not been
reviewed there, so a new measurement of this lockfile reports it as not reviewed and gives
`unknown`, not `separate`, for the four libcrux pairs at the arithmetic and hash levels until it
is. The published analysis, computed from the sealed record, is unchanged.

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
(`research/CRYPTO-VALIDATION-01.md`). Advisory history from OSV on 2026-12-05, updated
for the fips204 security releases of 2026-12-13 and 2026-12-20.

| Package | Version | Licence | Released | Role | Advisory history |
| --- | --- | --- | --- | --- | --- |
| fips204 | 0.5.2 | MIT OR Apache-2.0 | 2026-12-20 | ML-DSA under test (feature `acvp-internal`) | [RUSTSEC-2026-0682](https://rustsec.org/advisories/RUSTSEC-2026-0682.html) (possible verification overflow) and GHSA-76g4-mq38-7mcv (signing branches with overflow checks), fixed in 0.5.1; [RUSTSEC-2026-0707](https://rustsec.org/advisories/RUSTSEC-2026-0707.html) / GHSA-p9j3-gfcv-m6fg (compiler-introduced branches on secret coefficients on some targets), fixed in 0.5.2; see the note below |
| fips205 | 0.5.0 | MIT OR Apache-2.0 | 2026-10-23 | SLH-DSA under test (feature `acvp-internal`) | none |
| libcrux-ml-dsa | 0.0.12 | Apache-2.0 | 2026-11-19 | ML-DSA under test, portable and AVX2 (features `acvp`, `simd256`) | RUSTSEC-2026-0076 / GHSA-xrf2-5r3p-5wgj (panic in hint decoding) and RUSTSEC-2026-0077 / GHSA-cp57-fq8g-qh6v (signer-response norm check), fixed in 0.0.8; RUSTSEC-2026-0125 / GHSA-fhvh-vw7h-9xf3 (AVX2 verification edge case) and RUSTSEC-2026-0126 (AVX2 incomplete reduction), fixed in 0.0.9 |
| libcrux-sha3 (transitive) | 0.0.12 | Apache-2.0 | 2026-11-19 | libcrux's SHA-3 | RUSTSEC-2026-0074 / GHSA-q29p-9pfr-j652 (incremental portable SHAKE output), fixed in 0.0.8; RUSTSEC-2026-0207 (repeated squeeze) and RUSTSEC-2026-0208 (AVX2 SHAKE-256 panic), fixed in 0.0.10 |
| libcrux-intrinsics (transitive) | 0.0.10 | Apache-2.0 | | libcrux's SIMD intrinsics | RUSTSEC-2025-0133 / GHSA-2cgv-28vr-rv6j (aarch64 miscalculation), does not affect 0.0.10 |
| sha3 | 0.10.9 | MIT OR Apache-2.0 | | pre-hash digests (already resolved for fips204/fips205) | none |
| hybrid-array, rand_core 0.6.4 and 0.10.1 | | MIT OR Apache-2.0 | | the array type and random-source traits the implementations take | none |
| dilithium-py | 1.5.1 (hash-pinned) | MIT | 2026-10-13 | ML-DSA under test, pure Python, educational | none |
| OpenSSL command line | 3.5.6 | Apache-2.0 | 2026-04-07 | ML-DSA and SLH-DSA under test | not locked; recorded per run by path, version, build and SHA-512 (`records/independence.json`). The evidence run used 3.5.6 built from the signed release source under Linux; earlier Windows runs used Git for Windows' build (mingw64) |

**ML-DSA verification provenance.** The [upstream fix](https://github.com/integritychain/fips204/commit/b8fe6709a2ddd0e45890a3990c066c73d03cbe68)
reduces inputs before the inverse NTT in FIPS 204 Algorithm 42. All four ML-DSA verification
interfaces in the IntegrityChain adapter reach that transform. RustSec reports no known triggering
input. The 0.5.0 measurements remain observations of that version, including the timings, and those
made with 0.5.1 remain observations of 0.5.1. Use the original checkout and lockfile for historical
replay. New runs record 0.5.2 and the new lockfile digest. The independence inventory retains the
original review for sealed analyses and separately binds each patched release to its crates.io
checksum; the review of a patched release applies to a measurement of exactly that release.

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

### fips204 0.5.1 to 0.5.2: RUSTSEC-2026-0707 (2026-12-22)

RustSec published RUSTSEC-2026-0707 (GHSA-p9j3-gfcv-m6fg) on 2026-12-20: for some targets, code that
has no branch in the source is compiled into conditional branches on secret coefficients. Signing
runs that code, and on some of those targets so do key generation and private-key serialization, so
their timing could depend on values derived from the private key. The advisory says that no timing was
measured and that no attack is known. The locked 0.5.1 is in the affected range, so the advisory audit
failed, as it is built to. The remedy is the upgrade: the requirement of `lab-crypto-validation` and
`Cargo.lock` name 0.5.2, the first fixed release, and no other entry of `Cargo.lock` moved. It is a
remediation, not an exception: nothing was added to `tools/advisory-exceptions.json`.

Reassessment of the replaced version, made on 2026-12-22 and limited to the lab's own builds, which
handle synthetic keys only:

- **Targets.** The advisory lists builds for Cortex-M, big-endian PowerPC, s390x, RISC-V and i586, and
  reports none of these branches in release builds for x86_64 and aarch64. The lab builds for x86_64,
  but with rustc 1.96.0; upstream names 1.85 and 1.100 as the compilers it checked there.
- **Observation, with a positive control.** The `wwcv` command was built for x86_64 Linux with rustc
  1.96.0, and its conditional jumps were traced to their source lines. In the release profile none
  belongs to a line the fix changed, with 0.5.1 or with 0.5.2; when one of those masks is written as a
  branch in a copy of 0.5.1, 226 do. The test profile shows none at those lines either. The release
  builds were read with line tables added; for 0.5.1 the `fips204` code is the same without them.
- **Jumps without a source line.** For some jumps the debug information names no line: 1586 of 26928 in
  the release build of 0.5.1. Those in code of `fips204` or of the lab's own crate were read as well: 60
  in that build and 98 with the test profile, the same ones with 0.5.2. They set up large stack frames,
  control loops, release memory, test a public bound, or check a length, a range or an overflow, and
  none branches on one of those masks. The others are in the standard library and in other crates.

So no such branch was found in the lab's builds. That is a statement about the x86_64 Linux builds that
were read, not about `fips204` 0.5.1 in general, and it is no constant-time claim for either version: no
timing was measured, and builds on Windows were not read. The audit is fail-closed by design, and the
upgrade is the remedy whatever the exposure.

The change between the two releases was read in full from the published sources; the 0.5.2 sources
equal the upstream repository at tag `v0.5.2` (commit efc34cf316af5b28953ae9b1933bfafbfce491ff).
Library code changed in three files: the masks now pass through `core::hint::black_box`, which upstream
itself calls a hint and not a guarantee, and bit packing uses casts instead of absolute values. The
dependencies, the features and the minimum Rust version are unchanged. Upstream states that results are
unchanged, and a script outside this repository checked it for the lab's adapter: 27216 ML-DSA requests
at the three parameter sets (key generation, signing, verification, altered signatures and keys,
malformed input) gave the same results from `wwcv` built with 0.5.1 and with 0.5.2, in both profiles.

The lockfile changed, which is a trigger to revisit the accepted exception RUSTSEC-2026-0173 (above).
Revisited on 2026-12-22: its path and versions are the same entries of `Cargo.lock`, the host build
still neither lists nor builds `proc-macro-error2`, OSV still lists that one informational advisory for
it and none for `proc-macro-error-attr2`, and `core-models` 0.0.7 is still the latest release and still
requires `hax-lib ^0.3.7`. The releases of `libcrux-ml-dsa` (0.0.13) and `libcrux-intrinsics` (0.0.11)
made since still require that `core-models`. The exception stands unchanged.

Sealed evidence keeps the dependency identities of its own time and is not rewritten: the six Gen-2
packages record 0.5.1 and the `Cargo.lock` digest of their run. The present `Cargo.lock` is no longer
that file, so `python -m walletwall_quantum.gec integrity` reports the harness of all six as CHANGED, by
that one check, while their evidence verifies as before
(`research/gen2-evidence-continuity-01-runbook.md`, section 1). `python/tests/test_gec_repo.py` checks
that undoing this update alone gives the recorded files back. The derived
`experiments/gec01/inventory.json` was rebuilt and lists the new digests of `Cargo.lock` and of the
crate's manifest.

## External test batteries (crypto resilience 01)

Not dependencies of the code: inputs and one locally built tool, fetched by revision and never vendored. The pin
file `experiments/cr01/external-batteries.json` holds the revision, the tree, and per file the git blob identifier,
size and SHA-512; a run refuses a battery directory that does not match it.

| Battery | Revision | Licence | Use | Notes |
| --- | --- | --- | --- | --- |
| C2SP Wycheproof | `c0cfeee0654850a5f407628a00381e6e685227cd` (2026-11-29) | Apache-2.0 | nine ML-DSA vector files, read as data | no SLH-DSA vector file exists in that tree |
| Symbolic Software Crucible | `0522518e19559ef39ed1ff23643f52d2ac606084` (2026-06-10) | Apache-2.0 as declared in `Cargo.toml` and the README; no licence text file | the `crucible` command, built with `cargo build --release --locked -p crucible-cli` (Rust 1.96.0) | only source files were fetched; the pre-built harness binaries in that repository were neither downloaded nor run. Its build compiles 22 crates.io packages from its own lockfile (serde, serde_json, thiserror, hex, sha3 and their dependencies); they are not in this repository's lockfiles and are not linked into anything here |

The implementations under test and their versions are unchanged from crypto validation 01. The register
`experiments/cr01/published-defects.json` names, for each published defect, the locked versions it was reviewed
against; the evaluation and a test both fail when a lockfile holds anything else.

## The SLH-DSA verifier measured by diverse authorization 01

Not a dependency of the code: read at a pinned commit and compiled locally, never vendored. `evm/slh-upstream.lock.json`
holds the commits and the SHA-512 of every file read; the measurement refuses any other bytes.

| Source | Revision | Licence | Use | Notes |
| --- | --- | --- | --- | --- |
| skalenetwork/slhdsa-solidity | `30b9d8bdeb2cf28a6fb7f8885b83f14b07049dc6` (2026-10-08) | MIT | the Solidity library and contract for pure SLH-DSA verification (six SHA2 parameter sets), compiled with solc 0.8.37 and 0.8.39 | its authors state that it is unaudited; nothing in it is modified; its pre-built artefacts, if any, are not used |
| skalenetwork/pq-verifier-interface | `6efa8e3eed3d89c301856e3fa8bb74b63eaa9f02` | MIT | three interface files the contract imports | the commit the verifier's own submodule names |

The compilers are the official solc builds, each checked against the sha256 and keccak256 of the release list by
`evm/tools/fetch_solc.mjs`. The npm packages are those of the EVM harness below, unchanged: the committed lockfile is
the one verifier economics 01 sealed, so the exception VE-X1 still applies to it as written.

## The SHA-512 implementations measured by hash-based feasibility 01

Not dependencies of the code: read at a pinned commit and compiled locally, never vendored.
`evm/sha512-upstream.lock.json` holds the commits and the SHA-512 of every file read (11 files); the measurement
refuses any other bytes. The verifier's own SHA-512 is in the table above.

| Source | Revision | Licence | Use | Notes |
| --- | --- | --- | --- | --- |
| get-smooth/crypto-lib | `5d261bd33446a6eb974f4478e36ff7dacf924120` (2026-11-17) | MIT | `src/hash/SCL_sha512.sol` and its two imports, compiled with solc 0.8.37 on both pipelines | not stated by its authors to be audited; nothing in it is modified |
| base/nitro-validator | `0ea0d12366b4fa44f9e07e4755f2ad36561cb674` (2026-08-05) | MIT | `src/Sha2Ext.sol` and its import | as above; does not compile on the IR pipeline with the settings used |
| rarimo/passport-contracts | `49a66b380b7e46a465f3623424b89440f63de50d` (2026-09-11) | MIT | `contracts/utils/SHA512.sol` | as above |
| rdubois-crypto/FreshCryptoLib | `b1bf47c4c9d120e7cf8502af40f9eed36dd7a6be` (2026-11-17) | MIT | `solidity/src/FCL_sha512.sol`, read only | its header says the work is not working yet: not compiled, not run |

No package was installed for the study: the EVM harness's packages and the compiler are those of verifier economics
01 and diverse authorization 01, under the same lockfile and the same advisory exception (D-18).

## The verifier, the vectors and the tools of stateful hash feasibility 01

Not dependencies of the code: read at a pinned commit or run as tools, never vendored. `evm/lms-upstream.lock.json`
holds the commits and the SHA-512 of every file read (20 files); the measurement refuses any other bytes.

| Source | Revision | Licence | Use | Notes |
| --- | --- | --- | --- | --- |
| Siemingfong/pq-iot-auth | `e2ef8fa253de72c413386d1c2db977d22ddb2ed7` (its release v2.3) | MIT, by its `LICENSE` file | `onchain/LMSVerifier.sol`, `LMSVerifier2.sol` and `LMSVerifier3.sol`, compiled with solc 0.8.28 and 0.8.37; its result files, read | each file says "Research code, not audited"; nothing in it is modified; without the IR pipeline it does not compile |
| usnistgov/ACVP-Server | `c719d09ba78c58c8a2083f0967c23fafb2e088bc` | NIST software statement | the two LMS signature verification vector sets (six files) | test inputs with NIST's expected results; not redistributed |
| hsslms | 0.1.3 (Python Package Index) | MIT | signs the synthetic inputs; first off-chain opinion | a tool in its own environment; requires `cryptography`, which nothing here calls |
| pyhsslms | 2.0.1 (Python Package Index) | BSD-3-Clause | second off-chain opinion; recomputes public keys | a tool in the same environment; no further requirements |

The tool environment is described by `evidence/stateful-hash-feasibility-01/inputs/tools-record.json`: every file
downloaded for it, with its size and SHA-512. `tools/shf_vectors.py` refuses any other version of the two libraries.
The compiler release the verifier's authors state (solc 0.8.28) was fetched for the study with
`evm/tools/fetch_solc.mjs`, which accepts a binary only if the sha256 and the keccak256 of the official release list
both match; solc 0.8.37 is the binary of the earlier studies. No package was installed into the EVM harness: its
packages are those of verifier economics 01 under the same lockfile and the same advisory exception (D-18).

## The inputs of stateful hash conformance 01

No new dependency and no new pin. The verifier, NIST's vectors and the two Python libraries are those of stateful
hash feasibility 01, read through `evm/lms-upstream.lock.json` and its tool environment. The two RFC copies the known
answers are extracted from are pinned by SHA-512 in `experiments/shc01/case-plan.json` (the copies stateful hash
feasibility 01 read, with the same digests); `tools/shc_vectors.py` refuses any other copy.

## The inputs of EVM ML-DSA conformance 01

One new pinned source, read and never carried in this repository: skalenetwork/mldsa-solidity at
`088fee22dcacfc788fbf79bcc1b62daf4f26a5cf` (MIT), with the two submodule commits it records,
OpenZeppelin/openzeppelin-contracts at `acd4ff74de833399287ed6b31b4debf6b2b35527` (MIT; only `IERC165.sol` is
compiled) and skalenetwork/pq-verifier-interface at `6efa8e3eed3d89c301856e3fa8bb74b63eaa9f02` (MIT; the pin of
diverse authorization 01). `evm/emc-upstream.lock.json` holds the SHA-512 of every file read, and the harness refuses
to compile if any differs. The ZKNOX builds, the batteries (ACVP and Wycheproof at the pins of crypto validation 01
and crypto resilience 01), the compilers (solc 0.8.30 and 0.8.37) and the harness's packages are those of earlier
lanes, unchanged. No package was installed.

## The inputs of Gen-2 verifier conformance 01

Two commits of the public Vault repository (Wallet-Wall/walletwall-vault), read and never carried in this repository:
`477da34101af4e5b7ffe570359df9966053a1ba7`, the head of a public draft pull request when it was read (the verifier's
vendored sources, source pins and build record, and the spend closure), and
`29d88794658906430fcc6ada92dd0da71976b982`, a Vault engineering branch that was not public when it was read and sealed (the
rotation closure). `evm/g2v-vault.lock.json` holds the SHA-512 of every file read from each, and the harness refuses to
run if any differs. The second commit has since been published as the first commit of the Vault's draft pull request
260, and every file pinned under it was found unchanged there (section 10 of the record). One new
compiler, the official solc 0.8.24 release binary, which the Vault names for its closures, fetched with
`evm/tools/fetch_solc.mjs` and accepted only on both digests of the official release list. The verifier's upstream
(ZKNoxHQ/ETHDILITHIUM at `4c370bb5`, `evm/upstream.lock.json`), solc 0.8.30 and 0.8.37, the batteries, the six
implementations and the harness's packages are those of earlier studies, unchanged; the packages were installed by
`evm/tools/install.mjs` from the committed lockfile.

## The inputs of Gen-2 guardian conformance 01

Two more commits of the public Vault repository, read and never carried in this repository:
`9891c747abc13256dccdf51e50857ef5b2dce7e0` (the guardian closure; the verifier's vendored sources, pins and build
record) and `829f7fa1f4d1edae1fda118df8664499571d9be1` (the delayed recovery closure), each the head of a public draft
pull request when read and each fetched by its hash from the public repository. `evm/g2g-vault.lock.json` holds the
SHA-512 of every file read from each, and the harness refuses to run if any differs. Nothing else is new: the
verifier's upstream, the three compilers, the batteries, the six implementations and the harness's packages are those
of Gen-2 verifier conformance 01, and no package was installed.

## The inputs of Gen-2 stateful conformance 01

Nothing new. The two Vault commits, the lock file `evm/g2g-vault.lock.json`, the verifier's upstream, the three
compilers, the batteries, the six implementations and the harness's packages are those of Gen-2 guardian
conformance 01, and no package was installed. The script uses four JSON-RPC methods of the simulated EVM the harness
already ran: `evm_setNextBlockTimestamp`, `evm_snapshot`, `evm_revert` and `eth_call` against a named block.

## The inputs of Gen-2 stateful conformance 02

Nothing new. The two Vault commits, the lock file, the compilers, the batteries, the six implementations and the
harness's packages are those of the earlier studies, and no package was installed. One more JSON-RPC method of the
simulated EVM is used, `eth_getStorageAt`.

## The inputs of Gen-2 stateful conformance 03

One more commit of the public Vault repository, read and never carried in this repository:
`0d4f53364e200eafa970dacf07418bf1f9ab1d23`, the head of a public draft pull request when read, verified against the
public repository before pinning and fetched by its hash. Both closures, the verifier's vendored sources and the
engineering response are read from it; `evm/g2s03-vault.lock.json` holds the SHA-512 of each of the 27 files read, and
the harness refuses to run if any differs. The two commits the earlier studies pinned are still read, unchanged,
by the replays of those studies and by two crossed controls. Nothing else is new: the compilers, the batteries, the six
implementations and the harness's packages are those of the earlier studies, and no package was installed.

## The inputs of Gen-2 verifier conformance 02

One more commit of the public Vault repository, read and never carried in this repository:
`24ec370dcb5476d4b91914c40389cc17166a779a`, the head of public draft pull request 267 when read, verified against the
public repository before pinning and fetched by its hash. Both closures, two test fixtures, the trust-boundaries
document and the verifier's vendored sources are read from it; `evm/g2v02-vault.lock.json` holds the SHA-512 of each of
the 28 files read, and the harness refuses to run if any differs. The heads of pull requests 264 and 266 were fetched
as well, only to compare the trees of the directories read; no file of them is compiled or run. After the pin each of
the three pull requests was moved once more, by a merge of the repository's main; those later heads were fetched by
hash too, and the directory that holds every file read is the same tree at each as at the head read. The fixtures are
compiled with the closures' compiler and stand for a verifier that fails; they are test code of the Vault and are
never called verifiers here. The commits the earlier studies pinned are still read, unchanged, by the replays of
those studies. Nothing else is new: the compilers, the batteries, the six implementations and the harness's packages
are those of the earlier studies, and no package was installed.

## The inputs of verifier regression 01

Two new pinned revisions of a source earlier lanes already read, never carried in this repository: ZKNoxHQ/ETHDILITHIUM
(MIT) at `549030856caec615f56011a20d379b2e74842b44` and at `3c8a728c0fa795678397f1c81fbd8204ca49aae8` (both on the
branch perf/dot-kernels), each with the InterfaceVerifier submodule commit it records
(`5ec0596c7fad2fcdde8bdb2dd50565858c84007c`), beside the baseline revision
`d46aa70004de4ef9cd39c37a14154189d258495a`. `evm/vreg-upstream.lock.json` holds the SHA-512 of every file the runner
reads at the three revisions (each entry contract's import closure, the vendor's key-expansion modules, the
Keccak-f[1600] helper runtime and the vendor's records), and the runner refuses to compile if any differs; the
baseline revision's files equal the ones `evm/upstream.lock.json` pins. The batteries, the compilers (solc 0.8.30 and
0.8.37) and the harness's packages are those of earlier lanes, unchanged. No package was installed.

## EVM harness (verifier economics 01)

`evm/` is research tooling that runs on a developer machine; nothing in the Rust or Python builds depends on it and CI
never installs it. Its four direct npm dependencies are the exact versions the public Wallet-Wall/walletwall-vault
repository pins. Its lockfile, `evm/package-lock.json` (97 entries, 94 distinct name and version pairs), is committed and
derived by `evm/tools/lock_subset.mjs` from Vault commit 68ae2c08bca2a6c31b459ee31a4b46cf00e4f753.
The tool first checks the complete original subset against its sealed SHA-512. For GHSA-rfgr-cjwv-66j6 it then
updates only the version, registry URL and integrity of Hardhat's semver dependency from 7.8.5 to 7.8.6
(within `^7.8.5`). Review of VE-X1 found no change to either Zod path, the Zod package or harness exposure.
Only its lockfile digest changes. The sealed `evidence/verifier-economics-01` records the pre-update lock.
The offline test reconstructs that lock and checks its digest and installed versions against the seal.

Installation is verified first, programmatically and fail-closed (review item VE-R01). `node evm/tools/install.mjs
(--source-dir DIR | --fetch) [--evidence DIR]` runs `evm/tools/verify_lock.mjs` and only then `npm ci --ignore-scripts`;
a failed check installs nothing. The checks: the source lockfile and package.json match the SHA-512 and git blob ids
pinned in `evm/lock-source.json`; a fresh derivation from that verified source equals the committed `package.json` and
`package-lock.json` byte for byte; the committed lockfile's SHA-512 equals the pinned derived-lock SHA-512; and, with
`--evidence`, the sealed package recorded the same source and derived digests. `evm/test/lock.test.mjs` (CI, offline)
checks the pins against the committed lockfile and the sealed evidence and tests every check with a synthetic fixture,
one positive control and one refusal per check.

**Advisory monitoring.** `tools/lock_audit.py`, the CI advisory step, reads `evm/package-lock.json` beside `Cargo.lock`
and the Python locks (without installing anything) and includes every npm version in its one OSV batch query, with the
same fail-closed rules: an advisory without an accepted exception fails the audit, and a missing or unreadable npm
lockfile exits 3. The one vulnerability it accepts, under exception VE-X1 below, is printed by every audit that accepts
it.

| Package | Version | Role |
| --- | --- | --- |
| hardhat (with @nomicfoundation/edr 0.17.0) | 3.14.0 | the local simulated EVM (Osaka rules) |
| ethers | 6.17.0 | ABI encoding; required by the vendor's key-expansion modules |
| @noble/post-quantum | 0.7.0 | deterministic ML-DSA signing of synthetic inputs and the off-chain verdict of every signature |
| @noble/hashes | 2.3.0 | SHAKE256 reference for the helper outputs, keccak256 for compiler verification |

### Open advisory: GHSA-mrhx-c7xc-m3w5 in zod 3.25.76 (accepted only as research exception VE-X1, until 2027-03-06)

OSV reports one advisory for the harness's lockfile: GHSA-mrhx-c7xc-m3w5 / CVE-2023-54404, severity high (CVSS 3.1
AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H), published 2026-10-01: zod can exhaust memory while validating an oversized
collection whose schema bounds its size, because it parses every element before the bound is applied. Affected:
npm zod < 4.6.6; first patched 4.6.6. The advisory stays open and is not suppressed anywhere. Since 2026-12-06 it is
accepted only as the research-only exception VE-X1 below, on the conditions approved after independent review; until
then, CI's advisory step failed on it.

**Remediation investigated (2026-12-06), none compatible:**

| Path | Finding |
| --- | --- |
| A fixed zod 3 release | none: no zod 3.x release after 3.25.76 exists (npm registry); the fix exists only in 4.6.6 and later |
| A Hardhat release that admits a fixed zod | none: every Hardhat 3 release from 3.14.0 to the latest, 3.24.0 (2026-12-01), declares `zod ^3.23.8`; so does @nomicfoundation/hardhat-zod-utils 3.0.5 |
| The upstream fix | commit a0ebf970 ("fix(v4): check array, set and map size bounds before parsing elements") changes zod's v4 sources only; Hardhat imports zod's root export, which in zod 3 is the v3 API |
| Forcing zod 4.6.7 with an npm override (scratch directory) | outside Hardhat's declared range. The full measurement campaign reproduced all eight sealed records byte for byte, but Hardhat's configuration-error reporting broke: an invalid configuration raised `TypeError: Cannot read properties of undefined (reading 'map')` instead of its `HHE15` validation error. Not compatible; it would also change the measured dependency closure, so it is not applied |

**Exception VE-X1 (research only; proposed and approved 2026-12-06 after independent review; applied; expires 2027-03-06T00:00:00Z):**

| Field | Value |
| --- | --- |
| Advisory | GHSA-mrhx-c7xc-m3w5 (alias CVE-2023-54404), as OSV published it when the exception was approved (record last modified 2026-10-23T18:30:09Z, retrieved 2026-12-06) |
| Dependency identity | npm `zod` 3.25.76, `resolved` https://registry.npmjs.org/zod/-/zod-3.25.76.tgz, `integrity` sha512-gzUt/qt81nXsFGKIFcC3YnfEAx5NkunCfnDlvuBSSFS02bcXu4Lmea0AFIUwbLWxWPx3d9p8S5QoaujKcNQxcQ==, lockfile key `node_modules/zod` in `evm/package-lock.json`, whose full SHA-512 (8ffeae48add1c170...41800d; in full in `tools/advisory-exceptions.json` and `evm/lock-source.json`) the exception is bound to |
| Path | `walletwall-quantum-lab-evm` -> hardhat 3.14.0 (`zod ^3.23.8`) -> zod 3.25.76; and hardhat 3.14.0 -> @nomicfoundation/hardhat-zod-utils 3.0.5 (`zod ^3.23.8`) -> zod 3.25.76 |
| Scope | the research measurement harness `evm/` only, installed by `evm/tools/install.mjs` on a developer machine for isolated local execution with controlled (committed or synthetic) inputs; not installed in CI; never deployed or run as a service |
| Reachability | zod validates (a) Hardhat's configuration when it loads (the committed static `evm/hardhat.config.js`), through the schemas of four built-in plugins, and (b) the parameters of the signing and transaction requests that pass Hardhat's local-accounts handler (`eth_sendTransaction` among them; schemas from hardhat-zod-utils). In the harness every such value is built by the harness itself from committed or synthetic data, none of these requests carries a collection, and the EVM runs in-process with no listening socket. Observed: an invalid `eth_getBalance` address is refused with the same `InvalidArgumentsError` message under zod 3.25.76 and 4.6.7 |
| Mitigation | lockfile verified (source and derived SHA-512) before installation; `npm ci --ignore-scripts`; local runs only, on committed or synthetic inputs; the CI audit keeps failing on any other advisory and on any change of package or version (exact match) |
| Revisit when | `evm/package-lock.json` changes; a zod 3 release fixes the advisory or a Hardhat release admits zod >= 4.6.6; the harness is given input it did not build from committed or synthetic data, or is exposed as a service; OSV changes or withdraws the advisory or publishes another for zod, hardhat or hardhat-zod-utils; the next measurement lane re-derives the lockfile; before any production use of anything measured here; and at expiry, 2027-03-06T00:00:00Z, at the latest |
| Mechanism | `tools/advisory-exceptions.json` holds VE-X1 as the only entry of a second, deliberately narrow kind, `vulnerability`; it is not a general bypass. `tools/lock_audit.py` accepts the advisory only while all of these hold: the exact advisory, ecosystem, package and version; the entry names `evm/package-lock.json`, the only lockfile a vulnerability entry may name (no crate, Python distribution or other lockfile); the SHA-512 the audit computes over that file equals the entry's full SHA-512; the audit runs before 2027-03-06T00:00:00Z UTC (from that instant it fails); and OSV returns the advisory's details, not withdrawn, with every pinned field unchanged: aliases, affected packages with their ranges and listed versions, CVSS vectors, database severity, CWE ids, and the SHA-512 of its summary and of its details (the modification time and the references are not pinned). Otherwise the exception is refused with its reason and the audit fails; an exception that matches no finding is stale and fails the audit too. Every other advisory fails as before, and informational exceptions keep their rules |
| Visibility | every audit that accepts it prints `ACCEPTED VULNERABILITY EXCEPTION` with the advisory, package version, lockfile digest and expiry, and records it in the audit file (`acceptedVulnerabilityExceptions`); the lockfile stays committed, so the dependency graph and the repository's Dependabot alert keep showing the advisory: the alert is not dismissed |
| Tests | `python/tests/test_lock_audit.py`: expiry (just before, at and after the instant), another or truncated lockfile digest, another dependency identity, unavailable or withdrawn advisory details, each material change and changes that are not material, unrelated vulnerabilities beside the exception, the restriction to the EVM harness lockfile, malformed entries, staleness, and the printed acceptance |

The advisory stays visible in the dependency graph (the lockfile is committed), in every audit's output and record, and
here.

The Solidity compilers (0.8.30, the vendor's; 0.8.39, the latest release) are official linux-amd64 builds downloaded at
run time and accepted only when both digests of the official release list match; they are not dependencies of the
repository.

## The inputs of Gen-2 evidence continuity 01

No new runtime dependency: the checker is Python standard library plus the `git` command, which it calls for
plumbing only (`rev-parse`, `cat-file`, `ls-tree`, `merge-base`; `init`, `ls-remote` and `fetch` in the one command
that acquires a revision on request). It reads the public Vault repository's history from a local object store and
carries none of its files: the package holds observations (object identifiers and SHA-512 digests at the paths the
six studies pin) at eleven commits, from `477da34101af4e5b7ffe570359df9966053a1ba7` to main at
`abe413870b9d1dc3df5f42ef4332b0188a222a3a`. The six studies were run again with their own inputs, as recorded in
their sections above. The hosted verification needs neither the Vault's history nor a network for these checks.

## The inputs of Gen-2 recovery conformance 04

No new dependency: the harness, its lockfile and the three Solidity compilers are those of Gen-2 verifier conformance
02, and the comparison is Python standard library only. The public Vault repository was read anonymously and fetched by
hash at `bd930014c24757731b08d77d62d16adc765432b6`; the files its three plans read are pinned by SHA-512 in
`evm/g2r04-delayed-vault.lock.json` (20 files) and `evm/g2r04-verifier-vault.lock.json` (24), and none of them is part
of this repository. The verifier is the build of the earlier studies, with the upstream pins of
`evm/upstream.lock.json`. The hosted verification needs neither the Vault's sources nor an EVM for this study.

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
