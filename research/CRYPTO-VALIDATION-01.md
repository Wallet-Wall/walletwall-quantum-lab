# Crypto validation 01: ML-DSA and SLH-DSA across separately written implementations

**Status: local research record; not published; not an audit.** This study tests whether separately
written implementations of ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) agree with the official NIST
test vectors and with each other, and how they treat malformed input, context strings, pre-hashing
and keys. It is internal engineering evidence and differential testing. It is not an independent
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
