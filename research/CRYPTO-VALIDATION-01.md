# Crypto validation 01: ML-DSA and SLH-DSA across separately written implementations

**Status: published research record; not an audit.** This study tests whether separately written
implementations of ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) agree with the official NIST test
vectors and with each other, and how they treat malformed input, context strings, pre-hashing and
keys. It is the lab's own engineering evidence and differential testing. It is not an independent
professional cryptographic review, and agreement between implementations is not a proof of
correctness or of security: implementations can share a mistake, and a test suite exercises only
what it contains.

The generated result tables are in `research/crypto-validation-01-results.md` (written by
`tools/cv_report.py` from the evidence records; no figure is typed by hand).

## 1. What was asked

1. Independent ML-DSA-65 implementation interoperability.
2. ML-DSA-87 feasibility benchmarks.
3. Independent SLH-DSA-SHA2-192s implementation interoperability.
4. Official NIST conformance vectors.
5. Cross-implementation signature verification.
6. Malformed-input rejection.
7. Standardized context and pre-hash semantics.
8. Public-key admission research.
9. Common cryptographic dependency analysis.
10. Reproducible benchmark methodology.

Independence is assessed at four levels: source (who wrote the code), algorithm (whether it was
written separately from the standard or follows another implementation), arithmetic (the NTT and
modular reduction code) and hash layer (the Keccak and SHA-2 code). Two libraries that wrap the same
implementation count as one family. Only established implementations are used, no cryptographic
primitive is implemented here, and every key and message is synthetic.

## 2. Implementations under test

| Name in the records | Library | Language | ML-DSA | SLH-DSA |
| --- | --- | --- | --- | --- |
| `rustcrypto` | RustCrypto `ml-dsa` 0.1.2, `slh-dsa` 0.2.0 | Rust | 44, 65, 87 | all 12 sets |
| `integritychain` | IntegrityChain `fips204` 0.5.0, `fips205` 0.5.0 | Rust | 44, 65, 87 | all 12 sets |
| `libcrux-portable` | Cryspen `libcrux-ml-dsa` 0.0.12, portable back end | Rust | 44, 65, 87 | none |
| `libcrux-avx2` | Cryspen `libcrux-ml-dsa` 0.0.12, AVX2 back end | Rust | 44, 65, 87 | none |
| `openssl` | OpenSSL 3.5.6 command line (`genpkey`, `pkeyutl`) | C | 44, 65, 87 | all 12 sets |
| `dilithium-py` | `dilithium-py` 1.5.1 | Python | 44, 65, 87 | none |

The Rust implementations are driven by `wwcv` (crate `lab-crypto-validation`), the others by the
Python package `walletwall_quantum.cv`, all through one operation format (`wwcv-batch/0.1`): key
generation from the standard's seeds, signing with an explicit `rnd` (ML-DSA) or `opt_rand`
(SLH-DSA), and verification; for the external, internal and (ML-DSA) external-mu interfaces, and
for the pre-hash variants an implementation offers. A function an implementation does not offer is
recorded as unsupported; nothing is emulated. Where an API draws `rnd` from a random source, the
adapter hands it a source that yields exactly the test's value and checks that it was drawn exactly
once. `dilithium-py` receives `rnd` the same way, through its own public signing functions.

Lineage, as each project states it (cited in `independence.json`): RustCrypto and IntegrityChain
write from the FIPS documents; Cryspen's portable and AVX2 arithmetic, NTT and serialization are
formally verified with hax; OpenSSL's code cites the FIPS algorithms; `dilithium-py` is an
educational implementation that follows the Dilithium reference implementation and is not
designed against side channels.

## 3. Method

**NIST ACVP vectors.** The `internalProjection.json` files of usnistgov/ACVP-Server at commit
c719d09ba78c58c8a2083f0967c23fafb2e088bc (release 1.1.0.44) for ML-DSA and SLH-DSA key generation,
signature generation and signature verification: 75, 360 and 180 ML-DSA tests, 120, 624 and 504
SLH-DSA tests, covering every parameter set, deterministic and hedged signing, the external and
internal interfaces, external mu, and pre-hashing with all twelve allowed hash functions. Each
downloaded file matched the Git blob identifier GitHub reported for it; their SHA-512 values are in
the evidence package. The files are not redistributed here. A test passes when the output equals
the expected value byte for byte (key generation, signing) or the verdict equals the expected
verdict (verification).

**Interoperability.** Keys from SHAKE-256-derived seeds over public labels; messages of 0, 1, 1000
and 65536 bytes (SLH-DSA: 0 and 1000); context strings of 0, 1, 32 and 255 bytes (SLH-DSA: 0 and
32); deterministic and hedged signing with an explicit, shared `rnd` / `opt_rand`. Each
implementation generates every key and signs every case; keys and signatures are compared byte
for byte; every verifier checks every distinct signature, and a changed message and a changed
context serve as negative controls.

**Malformed input.** From one valid signature per parameter set: empty, truncated and extended
signatures; flipped bits in c-tilde, z and the hint (ML-DSA) or in R, SIG_FORS and SIG_HT
(SLH-DSA); z coefficients placed exactly at the norm bound and just inside it; the four hint
encodings FIPS 204 Algorithm 21 must refuse (decreasing counts, a count above omega, indices not
increasing, non-zero padding); changed and wrongly sized public keys; changed, emptied and
256-byte contexts; a changed message. Every implementation's verdict is recorded with its reason
where the implementation gives one.

**Semantics.** Context binding; 255- and 256-byte contexts; the external interface against the
internal one on M' = 0 || |ctx| || ctx || M; ML-DSA's external mu (computed here with Python's
SHAKE-256) against the external interface; pure signing against HashML-DSA / HashSLH-DSA with
SHA2-512, SHAKE-128, SHA2-256 and SHA3-256: agreement where produced, and that neither form
verifies as the other.

**Key admission.** What each implementation does with an arbitrary byte string of public-key
length, an all-0xFF public key, a private key whose embedded public-key digest (ML-DSA `tr`) or
public root (SLH-DSA `PK.root`) does not match, and an ML-DSA private key with a coefficient of
s1 outside [-eta, eta].

**Benchmarks.** `wwcv bench`: ML-DSA-65 and ML-DSA-87 on the four Rust implementations,
SLH-DSA-SHA2-192s on the two Rust implementations. Identical work per sample (the same derived
seed, key, message and `rnd` / `opt_rand` for every implementation; the run checks that their
signatures are identical, which also means they ran the same number of ML-DSA rejection-loop
iterations); every operation starts from the standard byte encodings and includes decoding;
implementations interleaved in rotated order; warm-up samples discarded; raw samples kept;
nearest-rank medians and percentiles; heap peak and allocation counts from one untimed run; three
separate sessions, compared. The host is a desktop machine that was not isolated, without CPU
pinning or frequency control: timings are preliminary, and ratios measured within one run are more
robust than absolute values.

## 4. What the results can and cannot support

- They can support: these implementations, at these versions and on this host, reproduce the NIST
  vectors listed, agree with each other on the synthetic cases listed, and reject the malformed
  inputs listed.
- They cannot support: that any implementation is correct for all inputs, constant-time, free of
  side channels, or secure; that agreement rules out a mistake shared by several implementations;
  that the timings hold on other hardware; anything about a deployed system.
- Families: RustCrypto and IntegrityChain are separate code bases but use the same project's hash
  crates (RustCrypto Keccak and SHA-2, different major versions); `dilithium-py` uses CPython's
  `hashlib`, which here is OpenSSL's Keccak, so it shares the hash layer with the OpenSSL command
  line. libcrux's two back ends come from one source tree and count as one family with two
  arithmetic code paths.

## 5. Findings

Figures are from the evidence records; the full tables are in `research/crypto-validation-01-results.md`.

- **F-1. NIST conformance.** Across 1,863 ACVP tests (75, 360 and 180 for ML-DSA; 120, 624 and 504
  for SLH-DSA), no implementation failed a test or reported an error. Each passed every test it
  supports: `integritychain` all 1,863; `rustcrypto` and `openssl` 1,272 (the others are pre-hash
  tests they do not offer); `libcrux-portable` and `libcrux-avx2` 357 each (no SLH-DSA, no external
  mu, pre-hash with SHAKE-128 only); `dilithium-py` 468 (no SLH-DSA, no verification from mu,
  pre-hash with SHA2-256, SHA2-512 and SHAKE-128 only).
- **F-2. Interoperability.** From the same seed, every implementation produced the same key pair
  (13 of 13). In each of the 320 signature cases, every implementation of the parameter set got the
  same key, message, context and `rnd` / `opt_rand`. Full agreement, with every implementation
  producing a signature and all of them byte-identical, holds in 232 of the 320 cases. The other 88
  are the cases with a zero-length message: the OpenSSL command line refused to sign them (F-3), and
  the signatures the other implementations produced (five for ML-DSA, two for SLH-DSA) were
  identical. The signatures that were produced therefore agree in 320 of 320 cases, a count that
  includes the 88 cases without an OpenSSL signature. Every verifier accepted every signature it
  could process, none rejected a signature cryptographically, and every negative control (changed
  message, changed context) was rejected.
- **F-3. The OpenSSL command line refuses empty messages.** `openssl pkeyutl -rawin` in 3.5.6 does
  not sign or verify a zero-length message with ML-DSA or SLH-DSA ("Could not allocate 0 bytes for
  oneshot sign/verify buffer"); FIPS 204 and 205 allow empty messages, and the other
  implementations (five for ML-DSA, two for SLH-DSA) handle them identically. Only the command
  line was tested, not the library API (roadmap R-14).
- **F-4. Malformed input.** 85 of 85 cases behaved as expected: no implementation accepted a
  malformed signature, public key or context, including the four hint encodings FIPS 204
  Algorithm 21 must refuse and z coefficients at the norm bound. The reasons differ: libcrux names
  the failing check (`MalformedHintError`, `SignerResponseExceedsBoundError`,
  `CommitmentHashesDontMatchError`, `VerificationContextTooLongError`); RustCrypto refuses some at
  signature decoding; the others return a plain rejection.
- **F-5. Context and pre-hash semantics.** 26 of 26 checks hold: the context is bound; 255-byte
  contexts work everywhere and 256-byte contexts are refused everywhere; the external interface
  equals the internal one on M'; signing the external mu reproduces the external signature in the
  four families that accept mu; pre-hash signatures agree where several implementations produce
  them; and neither a pure nor a pre-hash signature verifies as the other. Support differs widely:
  HashML-DSA with all twelve allowed hash functions only in `integritychain`; SHAKE-128 only in
  libcrux; three in `dilithium-py`; none in RustCrypto and the OpenSSL command line.
- **F-6. Key admission.** Every implementation accepts any byte string of the right length as a
  public key; verification then simply fails. That follows from FIPS 204 and 205, whose public-key
  decoding cannot fail, so admitting a public key needs explicit parameter-set binding and a proof
  of possession rather than a structural check. Private keys are treated differently: the OpenSSL
  command line refuses an expanded ML-DSA key whose `tr` does not match or whose s1 is out of
  range; `fips204` refuses the out-of-range coefficient but not the mismatched `tr`; `fips205`
  refuses an SLH-DSA key whose `PK.root` does not match; the others sign with such keys and produce
  signatures that do not verify. RustCrypto `ml-dsa` 0.1.2 panics on the out-of-range coefficient
  (`assertion failed: z.0 <= (a + b).0` in BitUnPack, reached through the deprecated expanded-key
  API). This is known upstream: RustCrypto/signatures issue 1133, closed as not planned, after which
  the expanded-key API was deprecated in favour of seeds (pull request 1145). Storing the 32-byte
  seed, as FIPS 204 recommends, avoids the whole class.
- **F-7. Independence.** Five families. At the hash layer, RustCrypto and IntegrityChain share the
  RustCrypto Keccak and SHA-2 crates (different major versions), and `dilithium-py` shares OpenSSL's
  Keccak with the OpenSSL command line, because CPython's `hashlib` uses it here. libcrux has its own
  SHA-3. libcrux's two back ends are one family with two arithmetic code paths; both pass
  everything. Apart from the hash layer, the resolved Rust dependency graphs share only generic
  crates (among them zeroize, cfg-if, libc, rand_core and the procedural-macro toolchain).
  `research/INDEPENDENCE-02.md` recomputes the pairwise matrix from these measurements and labels
  each relation measured, documented or unknown: the conclusions above hold, the shared hash layers
  as measured, every separation as documented separation of reviewed identities, which is not
  demonstrated implementation independence.
- **F-8. Verification bugs happen.** OSV lists 2026 advisories against libcrux-ml-dsa (a norm check,
  a hint-decoding panic, AVX2 edge cases) and against RustCrypto ml-dsa (repeated hint indices,
  UseHint). The versions tested are unaffected, but the history is the case for a differential
  corpus run on every release.
- **F-9. ML-DSA-87 feasibility (preliminary).** On this host, measured under Linux (WSL2), ML-DSA-87
  costs 1.35 to 1.38 times ML-DSA-65 to sign, 1.62 to 1.71 times to verify and 1.41 to 1.61 times to
  generate a key, in every implementation (session medians varied by at most 13 percent between
  sessions); keys and signatures
  are 2,592 / 4,896 / 4,627 bytes against 1,952 / 4,032 / 3,309. Every benchmark sample produced
  identical signatures across the four Rust implementations in all three sessions, so their ratios
  compare identical work.
- **F-10. Lockfile advisory: an accepted research-only exception.** The lockfile audit reports
  RUSTSEC-2026-0173 (informational: `proc-macro-error2` is unmaintained). The crate is reached only
  through libcrux's `cfg(hax)` verification build and is never compiled here. The project owner
  accepted it as a research-only exception on three conditions, all confirmed on 2026-12-05
  (decision D-14). `tools/lock_audit.py` accepts exactly that advisory for that version and still
  fails on any other entry. The exact path and the revisit triggers are in `docs/DEPENDENCIES.md`.

## 6. Not shown by this study

No correctness or security proof; no constant-time or side-channel evaluation; nothing about the
OpenSSL library API beyond its command line; nothing about deployed systems; timings only for this
host. `dilithium-py` is educational code and is used here only as a test oracle.

## 7. Evidence

`evidence/crypto-validation-01` (WWIP Manifest 0.1 format), manifest identity
`b1e065d99764c60d0aa0e45433a3bcc16eef997afa44649f51ba5ff66d6027825c46b713385bacfa60302e4846e66969158c0a0d4bc45352c2645f84e3a21fed`.

The package was produced natively under Linux: WSL2 on the lab machine (Ubuntu 24.04.4, kernel
6.18.33.1), on the Linux file system, with Rust 1.96.0 (`x86_64-unknown-linux-gnu`), the pinned Python
lockfiles, and CPython 3.13.14 and the OpenSSL 3.5.6 command line, both built from their signed release
sources. `inputs/environment.json` records that environment: the toolchains and libraries, the hashes
of the binaries and lockfiles, and the sources the toolchains were built from.

Every record names its source: commit `c201d616eab54dd3c5aadf7db0d8d5673f79cca0` (clean), the SHA-512
of the `wwcv` executable, and the OpenSSL executable, whose SHA-512 `independence.json` records. The
package holds the six experiment records (`records/`), the three benchmark sessions with raw samples
and their summary (`bench/`), and the inputs (`inputs/`): the NIST download record with the SHA-512 of
each vector file, `wwcv info` (crate versions, build, platform) and the environment record. No record
holds a private key: keys and signatures appear as SHA-512 digests. The package checks with
`wwql evidence check`, its Python twin, GNU `sha512sum -c SHA512SUMS` and the public WWIP 0.1
verifier.

The records keep the name of the commit they were generated at, `c201d616`. Pull request #2
reached `main` by a rebase merge, which copied each of its commits with a new identifier and an
identical tree: on `main`, `c201d616` is `b13de976a9ab9ff29b9ee245590d5952ad92c703`. `c201d616`
itself stays reachable from the pull request's head, `refs/pull/2/head`
(`521f1e9922b7bd23cfffbc3555d6f42cf6ab27be`). The corrections that followed the merge change how
the lock audit and the independence step fail, and correct wording in this document. They change
no experiment, oracle or benchmark code, so the package was not regenerated. Rerun alone on the
corrected code with the same toolchains, the independence step gave a result identical to the
sealed record's.

Earlier runs of the same research code natively on Windows gave the same values in every
deterministic record. There were two: one from an uncommitted tree, and one sealed from the same code
before it was rebased onto the current foundation. The matching values cover the NIST,
interoperability, malformed-input, semantics and key-admission results, and the dependency graph of
the independence record. Only times, paths, executable hashes and build descriptions differed. No
Windows result is part of this package.

Reproduce (Linux):

1. Run `cargo fetch --locked`. The independence step reads `cargo metadata --offline`, which needs
   every locked package; without them it stops with exit status 1 and writes no record.
2. Run `cargo build --release -p lab-cli -p lab-crypto-validation`.
3. Install `python/requirements-lock.txt` and `python/requirements-cv-lock.txt`.
4. Run `python -m walletwall_quantum.cv run --vectors DIR --out OUT --openssl OPENSSL`. DIR holds the
   six ACVP `internalProjection.json` files under their ACVP-Server directory names; OPENSSL is an
   `openssl` command of version 3.5 or later.
5. Run `wwcv bench --out FILE --label cv01` three times.
