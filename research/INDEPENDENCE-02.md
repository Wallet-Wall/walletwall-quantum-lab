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
independent review.

## 2. Method

Each relation in the matrix is shared, separate or unknown, and names what supports it:

- **measured**: the resolved Rust dependency graph or the recorded environment shows it;
- **documented**: the lineage statements show it (each family's project, what it was written from,
  whose arithmetic it runs: `DOCUMENTED` in `python/walletwall_quantum/cv/independence.py`);
- **measured and documented**: measured components whose providers the documentation names;
- **none**: nothing supports a conclusion, so the relation is unknown.

Three rules decide the relation:

1. Measurement can show sharing. Two families share the hash layer when they run hash code of one
   documented project; when they run the same crate or library, in any version, the basis is measured
   alone. The same holds for arithmetic crates and for the repositories the Rust roots name.
2. A relation is separate only when documentation covers every component involved. Each hash crate
   and library has a documented provider (`HASH_PROVIDERS`: RustCrypto, Cryspen, OpenSSL Project, as
   each crate's own manifest names its repository and authors, read with `cargo metadata` from the
   locked graph on 2026-12-05).
3. Anything else is unknown: a crate whose name marks it as hash code (parts such as sha, keccak,
   shake, sponge, hmac, blake, openssl or ring) but has no documented provider; a family with no
   measured hash code; an `openssl` command built on another library; a CPython whose `hashlib` runs
   its built-in SHA-3. A different package name or version is never read as independence.

The source, algorithm and arithmetic levels cannot be measured from a dependency graph beyond shared
repositories and shared arithmetic crates, so they rest on documentation. Each family states the
standard it implements (the RustCrypto, IntegrityChain and libcrux READMEs; OpenSSL's code comments)
or the implementation it follows (`dilithium-py`: the Dilithium reference implementation). Such a
statement names what an implementation was written from; it cannot rule out that its authors
consulted another implementation. A documented basis is therefore weaker than a measured one, and the
tables say which applies.

## 3. Result on the crypto validation 01 measurements

The analysis reads the sealed record `evidence/crypto-validation-01/records/independence.json`
without changing it (its SHA-512 and source commit head the generated tables) and reaches the
published conclusions, now with their basis:

- Hash layer: RustCrypto and IntegrityChain share RustCrypto hash code (measured: both resolve
  `keccak`, `sha2`, `digest`, `block-buffer` and `crypto-common`, in different major versions). The
  OpenSSL command line and `dilithium-py` share OpenSSL's hash code (measured: OpenSSL 3.5.6 behind
  the command, OpenSSL 3.0.13 behind CPython's `hashlib`). The other eight pairs are separate
  (measured components, documented providers).
- Source, algorithm and arithmetic: separate for every pair (documented).
- No relation is unknown: every measured hash component has a documented provider.

The packages both Rust families resolve are listed by name. Besides the hash crates RustCrypto and
IntegrityChain share, they are generic: `zeroize`, `cfg-if`, `libc`, `rand_core`, `typenum`,
`getrandom`, `num-traits`, the procedural-macro toolchain, and `cpufeatures`, RustCrypto's
CPU-feature detection, which is not hash code.

## 4. Negative controls

`python/tests/test_independence_matrix.py` changes one measured fact of the sealed record at a time
and checks the conclusion that follows:

| Change | Matrix |
| --- | --- |
| libcrux resolves RustCrypto `sha3` and `keccak` instead of `libcrux-sha3` | libcrux shares the hash layer with RustCrypto and IntegrityChain |
| libcrux also resolves `tiny-keccak`, `sha3-asm` or `openssl-sys` | its hash relations are unknown |
| libcrux resolves a renamed copy (`sha3-fork`, `libcrux-sha3-copy`) | unknown, not separate |
| libcrux resolves no hash crate | unknown |
| RustCrypto and IntegrityChain resolve different RustCrypto crates (`keccak`, `sha3`) | shared (measured and documented) |
| CPython's `hashlib` runs its built-in SHA-3 | `dilithium-py` is unknown against every family |
| the `openssl` command reports LibreSSL | the OpenSSL family is unknown against every family |
| the environment holds no hash measurement | the two families measured through it are unknown |
| libcrux resolves `module-lattice` | arithmetic shared with RustCrypto (measured) |
| a Rust root names another family's repository | source shared (measured) |
| a family's documented basis is removed | its algorithm relations are unknown |

Golden tests regenerate `research/independence-02-analysis.json` from the sealed record and its tables
from the analysis, so a change to the analysis code that is not carried into the committed record
fails CI. Another test checks that the crypto validation 01 tables still render, byte for byte, from
its sealed package.

## 5. Limits

- Providers are documented by crate and library name. Crate manifests are self-declared and were read
  once; a crate renamed or moved upstream needs the table updated, and until then it is unknown.
- The safety net that marks unlisted crates as hash code works on name parts. It can make a relation
  unknown without cause; it cannot make one separate.
- Unknown is neither shared nor separate: it says the lab cannot tell from what it measured and
  documented.
- Algorithm and arithmetic independence rest on what each project states (section 2); no code was
  compared.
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
record.
