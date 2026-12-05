# Independence 02: an independence matrix that follows the measurements

**Status: published research record; not an audit.** This note changes how the lab's independence
matrix is computed. It adds no implementation, no cryptographic code and no measurement: the analysis
is recomputed from the measurements the sealed crypto validation 01 record already holds.

The generated tables are in `research/independence-02-results.md` (written by `tools/cv_report.py`
from `research/independence-02-analysis.json`; no figure is typed by hand).

## 1. Why

Crypto validation 01 compares implementations at four levels: source, algorithm, arithmetic and hash
layer (`research/CRYPTO-VALIDATION-01.md`, section 1). Its independence record measured each Rust
implementation's resolved dependency graph and the hash code behind the OpenSSL command and CPython,
but the pairwise matrix did not read those measurements: the hash families were assigned by hand. A
changed dependency, for example libcrux moving to the RustCrypto `sha3` crate, would have left the
matrix saying "separate". This was noticed while the crypto validation was corrected after its
independent review. The independent review of this change then asked (IND-R01) that no unrecognized
dependency, whatever its name, and no new version of a known one can keep a separation in place.

## 2. Method

Each relation in the matrix is shared, separate or unknown. It names what supports it (measured,
documented, both, or none) and the claim it makes; the generated tables define every claim.

**Reviewed identities.** `python/walletwall_quantum/cv/reviewed-identities.json` lists every identity
the crypto validation 01 measurement found: 93 crates (the five Rust implementations and everything
they resolve), the two OpenSSL libraries (behind the `openssl` command and behind CPython's `hashlib`),
`dilithium-py` and CPython. Each is bound to its name and version, and each crate also to its
crates.io source and the checksum the lockfile pins; a test checks those checksums against
`Cargo.lock`. Each was reviewed from its manifest or release metadata (repository, authors,
description) and its place in the measured graph for the code it carries: hash code, lattice
arithmetic, or neither. No source code was read. An implementation's entry names its family, and the
family's lineage statements (`DOCUMENTED`) apply only to exactly those implementation versions.

**Rules.**

1. Measurement can show sharing. Two families share hash code or lattice arithmetic when both run a
   package or library of the same name, in any version, that the review found to carry it (measured
   sharing), or reviewed identities of one project (measured sharing within one documented project).
   They share the source level when their Rust roots name the same repository.
2. A relation is separate only when every measured identity of both families is reviewed at exactly
   its measured name and version, and, for source and algorithm, the documentation applies to the
   measured implementation versions.
3. Anything else is unknown. A dependency of any name that is not in the review, a new version of a
   reviewed dependency or implementation, a package from another source than crates.io (the record
   keeps that source), an `openssl` command built on another library or version, a CPython whose
   `hashlib` runs another backend, or a missing measurement: each leaves the relation unknown, never
   separate. A different package name or version is never read as independence.

**Documented separation is not demonstrated independence.** A separate relation is documented
separation: for hash code and lattice arithmetic, documented provider separation, meaning every
identity of both families is reviewed and their providers differ; for source and algorithm, what each
project states about its own code. None of this shows that two code bases are independent of each
other, which would need the code itself compared; the analysis states that no relation is
demonstrated implementation independence.

The source and algorithm levels rest on what each project states: the standard it implements (the
RustCrypto, IntegrityChain and libcrux READMEs; OpenSSL's code comments) or the implementation it
follows (`dilithium-py`: the Dilithium reference implementation). Such a statement names what an
implementation was written from; it cannot rule out that its authors consulted another
implementation.

## 3. Result on the crypto validation 01 measurements

The analysis reads the sealed record `evidence/crypto-validation-01/records/independence.json`
without changing it (its SHA-512 and source commit head the generated tables). Every identity it
measured is reviewed, and the documentation applies to every implementation version measured. The
published conclusions hold, now with their basis and claim:

- Hash layer: RustCrypto and IntegrityChain share RustCrypto hash code (measured sharing: both
  resolve `keccak`, `sha2`, `digest`, `block-buffer` and `crypto-common`, in different major
  versions). The OpenSSL command line and `dilithium-py` share OpenSSL's hash code (measured sharing:
  OpenSSL 3.5.6 behind the command, OpenSSL 3.0.13 behind CPython's `hashlib`). The other eight pairs
  are documented provider separation.
- Lattice arithmetic: documented provider separation for every pair.
- Source and algorithm: documented separation for every pair.
- No relation is unknown, and none is demonstrated implementation independence.

The packages both Rust families resolve are listed by name. Besides the hash crates RustCrypto and
IntegrityChain share, they are generic: `zeroize`, `cfg-if`, `libc`, `rand_core`, `typenum`,
`getrandom`, `num-traits`, the procedural-macro toolchain, and `cpufeatures`, RustCrypto's
CPU-feature detection, which the review found carries neither hash code nor lattice arithmetic.

## 4. Negative controls

`python/tests/test_independence_matrix.py` changes one measured fact of the sealed record at a time
and checks the conclusion that follows:

| Change | Matrix |
| --- | --- |
| libcrux resolves a dependency with an arbitrary name (`quux`, `fast-permutation`, `util`) | its hash and arithmetic relations are unknown |
| libcrux resolves `libcrux-sha3` 0.0.13 or `zeroize` 1.9.3 instead of the reviewed versions | its hash and arithmetic relations are unknown |
| IntegrityChain resolves `keccak` 0.1.7 | still shares hash code with RustCrypto; its other hash and arithmetic relations are unknown |
| RustCrypto's `ml-dsa` is 0.1.3 | every relation between RustCrypto and libcrux is unknown, the documentation included |
| the `openssl` command reports OpenSSL 3.5.7 | still shares hash code with `dilithium-py`; its relations with RustCrypto are unknown |
| libcrux resolves `libcrux-sha3` from a git source | unknown |
| libcrux resolves RustCrypto `sha3` and `keccak` instead of `libcrux-sha3` | shares hash code with RustCrypto and IntegrityChain |
| libcrux also resolves `tiny-keccak`, `sha3-asm` or `openssl-sys`, a renamed copy, or no hash crate | unknown |
| RustCrypto and IntegrityChain resolve different RustCrypto crates (`keccak`, `sha3`) | shared within one documented project |
| CPython's `hashlib` runs its built-in SHA-3, or the `openssl` command reports LibreSSL | unknown |
| the environment holds no hash measurement | the two families measured through it are unknown |
| libcrux resolves `module-lattice` | lattice arithmetic shared with RustCrypto |
| a Rust root names another family's repository | source shared |
| a family's documented basis is removed | its algorithm relations are unknown |
| a reviewed crate's checksum differs from the lockfile's | the binding test fails |

Golden tests regenerate `research/independence-02-analysis.json` from the sealed record and its tables
from the analysis, so a change to the analysis or the review that is not carried into the committed
record fails CI. Another test checks that the crypto validation 01 tables still render, byte for
byte, from its sealed package.

## 5. Limits

- The review read manifests and release metadata, not code. A crate it found to carry neither hash
  code nor lattice arithmetic could still contain some.
- Sharing by name assumes a package name on crates.io is one project's code across its versions.
- Crates are bound to their crates.io checksums through the lockfile. The libraries, `dilithium-py`
  and CPython are bound by name and version only: another build of OpenSSL 3.5.6 counts as the same
  identity.
- Unknown is neither shared nor separate: it says the lab cannot tell from what it measured and
  reviewed. Any lockfile change makes the changed identities unknown until they are reviewed.
- Nothing here bears on correctness, side channels or security.

## 6. Evidence and reproduction

The crypto validation 01 package and its generated tables are unchanged. Its record keeps the earlier
pairwise matrix, written when the hash families were assigned by hand, as part of its sealed history.
The new analysis is a derived record, regenerated deterministically:

```sh
python -m walletwall_quantum.cv reanalyze-independence --record evidence/crypto-validation-01/records/independence.json --out research/independence-02-analysis.json
python -I tools/cv_report.py --independence-analysis research/independence-02-analysis.json research/independence-02-results.md
```

New runs of `python -m walletwall_quantum.cv run` write the same analysis into their independence
record, and identities they find that the review does not list make the affected relations unknown.
