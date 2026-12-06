# Key admission 01: ML-DSA public-key conformance, and what an admission decision still needs

**Status: research record for independent review; not an audit.** A system that records ML-DSA
(FIPS 204) public keys as authorization keys has to decide what a key must show before it is
*admitted*. This study validates, for ML-DSA-44, ML-DSA-65 and ML-DSA-87 on six implementations, the
standard-conformant behaviour that such a decision can rely on, and states from the standards which
assurances that behaviour does not provide. It does not recommend an admission policy: that part is
unresolved and needs independent professional cryptographic review (section 7). It is the lab's own
engineering evidence. Agreement between implementations is not a proof of correctness or security.

## Scope and limitations in brief

| | |
| --- | --- |
| Completed | Conformance validation (section 5): parameter-set binding, one standard encoding per public key, the public-key hash tr that binds a key into every signature, and the behaviour of a possession-style test message. The 255 official key pairs and labelled synthetic ones, six implementations, two identical runs, one sealed evidence package. |
| Not done | An admission-policy comparison; recommended Vault requirements; assurance of legitimate key generation; any statement about public keys that were not produced by ML-DSA.KeyGen. |
| Boundary | Standards conformance only. In the evidence, every key used to sign or verify came from ML-DSA.KeyGen (official vectors or labelled synthetic seeds). The only other inputs are arbitrary byte strings that were decoded and re-encoded and never used to verify, and the empty string. No signature was forged, no deployed system was tested, and no cryptographic mechanism was introduced. |
| Consequence | Nothing here shows that conformant verification or a possession check is sufficient for admission. Sufficiency is unresolved. |

Every statement below carries one of four labels:

- **Documented**: a cited standard or source states it (section given; sources in `research/SOURCES.md`).
- **Observed**: this study's evidence package shows it, for the implementations, versions and inputs
  listed in section 4, and for nothing else.
- **Inferred**: it follows from documented statements by the argument given here; nobody has
  reviewed the argument.
- **Unresolved**: an assumption this study relies on, or a question it cannot settle (section 7).

The generated result tables are in `research/key-admission-01-results.md`, written by
`tools/ka_report.py` from the evidence records; no figure is typed by hand.

## 1. Question and scope

The intended application is an authorization registry for ML-DSA keys whose records may be
immutable once written, such as a future Vault authorization design. This record serves three
questions:

1. What do FIPS 204, FIPS 186-5, SP 800-89 and RFC 9881 say about key generation, public-key
   encoding and decoding, verification, and the assurances around a public key? (section 3)
2. For ML-DSA-44, ML-DSA-65 and ML-DSA-87, what do six implementations do, on keys produced by
   ML-DSA.KeyGen, with the checks that an admission policy could rely on? (sections 4 and 5)
3. What does that leave open? (section 7)

## 2. Four assurances that must not be confused

| Assurance | The question it answers | Standard basis | Evidence here |
| --- | --- | --- | --- |
| 1. Encoding validity | Are these bytes a well-formed public key of the stated parameter set? | FIPS 204 section 3.6.2, Algorithms 22 and 23 | KA-F1, KA-F2 |
| 2. Standard verification | Does a given signature verify under the key? | FIPS 204 Algorithms 3 and 8 | KA-F1; crypto validation 01 (F-1, F-4, F-6) |
| 3. Assurance of possession | Can the registrant produce a signature under this key, now, over a challenge the verifier chose? | FIPS 204 section 3.5; SP 800-89 section 6 | KA-F4 (a test message only) |
| 4. Assurance of legitimate generation | Was the key produced by ML-DSA.KeyGen on a fresh seed from an approved RBG? | FIPS 204 section 3.6.1; SP 800-89 section 5 | none (Q-2) |

A fifth decision, whether an admitted key is authorized for a given identity and role, belongs to
the application (FIPS 186-5 section 3.3; SP 800-89 section 7) and is not studied here.

These are separate questions and none implies another. A key can have a valid encoding without any
signature verifying under it; a signature can verify without the verifier knowing who holds the
key; and a possession check says nothing about how the key was generated. SP 800-89 section 6
requires assurance of public-key validity before or together with assurance of possession, so a
possession check cannot stand in for validity (Documented).

## 3. What the standards say

**FIPS 204 (August 2024; Documented).**

- Section 3.6.2: an implementation that can accept a public key or signature of another length
  shall return false whenever the length differs from the one the standard specifies; not checking
  lengths may interfere with properties such as strong unforgeability.
- Section 7.2, Algorithms 22 and 23: pkEncode packs rho and the ten-bit coefficients of t1;
  pkDecode is its inverse and returns coefficients that are always in the correct range, and it may
  run on input from an untrusted source. By contrast, skDecode can return out-of-range values for a
  malformed private key and should run only on trusted input.
- Algorithm 6 (ML-DSA.KeyGen_internal): line 1 hashes the seed together with single-byte encodings
  of k and l, so that a seed expanded under the wrong parameter set gives an unrelated key (the
  standard's footnote and Appendix D.3 give this reason); line 9 sets tr = H(pk, 64) with H =
  SHAKE-256, and the private key carries tr.
- Algorithms 7 and 8: signing uses the stored tr and verification recomputes it from the public-key
  bytes; both hash tr with the formatted message into the message representative mu, so every
  signature depends on the exact public-key bytes.
- Section 3.6.1: the seed shall be fresh and come from an approved RBG whose security strength is
  at least 192 bits for ML-DSA-65 and 256 bits for ML-DSA-87 (ML-DSA-44: at least 128 bits, and
  preferably 192). Section 4 notes that a private key can be stored as its 32-byte seed alone.
- Section 3.5: binding a public key to an identity requires proof of possession of the private
  key; methods for the assurances of identity and possession are in SP 800-89. The standard's
  definition of signature validation includes obtaining assurances such as public-key validity and
  private-key possession.
- Algorithms 2 and 3: the external signing and verification functions take a context string of at
  most 255 bytes, empty by default.
- The text contains no public-key validation procedure. Searching it for "validity" and
  "validation" finds public-key validity only in the definition of signature validation.

**FIPS 186-5 (February 2023) and SP 800-89 (November 2006; Documented).**

- FIPS 186-5 section 3.3: before accepting a verified signature as valid, a verifier shall have
  assurance of the signatory's identity, of the public key's validity and of the signatory's
  possession of the private key; the methods are in SP 800-89. Its definition of assurance of
  public-key validity is confidence that the public key is arithmetically correct.
- SP 800-89 section 5: owners and verifiers shall have assurance of public-key validity. An owner
  obtains it by generating the key pair itself, by cooperative generation with a trusted third
  party (TTP), by its own explicit validation, by a TTP's validation, or by TTP generation (section
  5.1); a verifier by its own explicit validation, by a TTP's assurance of validation, or by a TTP's
  assurance of generation or regeneration (section 5.2). Explicit validation (section 5.3) is
  specified for DSA and ECDSA; RSA has only a partial validation, and the document calls full RSA
  validation an area of research. The document predates ML-DSA and specifies nothing for it.
- SP 800-89 section 6: assurance of possession is required by the owner, by a verifier before it
  accepts a verified signature, and by a TTP that vouches for it; assurance of public-key validity
  is to be obtained before or together with it. Section 6.1: assurance decays with time.
  Section 6.3.1.1: an assurance message shall include the signatory's identity, the intended
  verifier's identity, a trusted timestamp or a verifier-supplied nonce (or both) whose entropy is
  at least the key's security strength, and the public key (unless the signatory committed to the
  key pair earlier). Section 6.3.2: possession can also be assured by regenerating the key pair
  from private-key material with different routines or on a different processor.

**RFC 9881, ML-DSA in X.509 (October 2025; Documented; sections 1 to 9 read, the appendices not).**
The subject public key is the raw pkEncode output (section 4), and sections 1 to 9 specify no
public-key validation beyond its length. Certificates and CRLs are signed with the empty context
string (section 3). A private key may be a seed, an expanded key or both; when both are present a
consistency check by regeneration should be performed and an inconsistent key must be rejected
(section 8.2); the seed format is recommended (section 8.1). Section 9 names three properties
beyond unforgeability (exclusive ownership, message-bound signatures and non-resignability) and
refers to the analysis by Cremers et al. (IEEE S&P 2021), whose abstract, but not its scheme-specific
analysis, was read here.

**What follows for admission (Inferred).**

- Every byte string of the right length decodes to some (rho, t1) with every coefficient in range,
  and re-encodes to the same bytes, because each ten-bit value is a valid t1 coefficient. Each
  ML-DSA public key therefore has exactly one standard encoding, and a structural check of a public
  key cannot go beyond its length and parameter set. The X.509 wrapper adds DER, whose canonical
  form is a separate question that this study did not examine.
- FIPS 204 specifies no explicit public-key validation of the kind SP 800-89 section 5.3 gives for
  DSA and ECDSA, while FIPS 186-5 section 3.3 and SP 800-89 require assurance of public-key
  validity. For ML-DSA that assurance would have to come from how the key was generated or from a
  party the verifier trusts (the routes of SP 800-89 section 5.2), or the application would have to
  accept a residual risk. Which of these is adequate is not settled by the standards (Q-1).

## 4. Method

**Implementations.** The six implementations of crypto validation 01 (`research/CRYPTO-VALIDATION-01.md`,
section 2), at the same versions: RustCrypto `ml-dsa` 0.1.2, IntegrityChain `fips204` 0.5.0, Cryspen
`libcrux-ml-dsa` 0.0.12 (portable and AVX2 back ends), the OpenSSL 3.5.6 command line and
`dilithium-py` 1.5.1, all through the `wwcv-batch/0.1` operation format. The `wwcv` executable has the
same SHA-512 as the one that crypto validation 01's records name.

**Inputs.** The official ACVP-Server ML-DSA key-generation and signature-verification files at commit
c719d09ba78c58c8a2083f0967c23fafb2e088bc, used only as a source of key pairs: 75 and 180 pairs, 85 per
parameter set. Each file's SHA-512 equals the one in crypto validation 01's download record
(`evidence/crypto-validation-01/inputs/acvp-download-record.json`); the files are not redistributed.
Synthetic seeds, nonces, identities and messages are SHAKE-256 over public labels. For each parameter
set, 256 arbitrary byte strings of public-key length are decoded and re-encoded and never used to verify.

**Steps** (`python/walletwall_quantum/cv/admission_conformance.py`; expected outcomes come from the
standards, not from the code under test):

- **E-1 Parameter-set binding.** An honest signature is verified under the signer's key (positive
  control), under an empty key and under an honest key of each other parameter set. Expected:
  accepted, then refused (FIPS 204 section 3.6.2).
- **E-2 Encoding round trip.** pkDecode, then pkEncode, on every official public key and on the
  synthetic byte strings, and the decoder on strings one byte short and one byte long. Expected:
  identical bytes, and refusal (Algorithms 22 and 23).
- **E-3 Key generation and tr.** Every implementation generates keys from the same three seeds per
  parameter set; tr is compared with SHAKE-256(pk, 64) in those keys and in every official private
  key; one seed is expanded under all three parameter sets. Expected: identical keys, matching tr,
  three different keys (Algorithm 6, lines 1 and 9).
- **E-4 Possession test message.** Every implementation signs a test message with the fields of
  SP 800-89 section 6.3.1.1 (intended verifier, signatory, a 32-byte verifier nonce and the public
  key, in fixed-length fields) under a dedicated non-empty context string, and every implementation
  verifies every distinct signature. Negative controls, each verified by every implementation: a
  changed nonce, signatory, intended verifier or context; an empty context; another honest key of
  the same parameter set; the same message signed through the internal interface. Expected: accepted,
  and every control rejected (Algorithms 2, 3, 7 and 8). The message layout is a test fixture, not a
  proposed format.

**Not repeated.** The ACVP pass and fail results (crypto validation 01, F-1); public keys one byte short,
one byte long or with a changed byte (F-4); arbitrary byte strings of public-key length at verification
(F-6); and all benchmarks.

**Execution.** Natively under Linux (WSL2) from a clean, detached checkout, run twice; the records come
from the first run and the comparison of the two runs is in the package (section 8).

## 5. Findings: completed conformance validation

Figures come from the evidence records; the full tables are in `research/key-admission-01-results.md`.

- **KA-F1. Parameter-set binding (Observed).** In 12 cases (each of the three parameter sets, with its
  own key, an empty key and the honest keys of the two other sets) all six implementations accepted
  the 3 positive controls and refused the other 9. Five implementations name the public-key length as
  the reason; the OpenSSL command line fails to load the key. FIPS 204 section 3.6.2 requires this
  (Documented). The three lengths, 1312, 1952 and 2592 bytes, identify the ML-DSA parameter set but not
  the algorithm, so a registry that holds keys of other schemes needs its own algorithm identifier
  (Inferred).
- **KA-F2. One encoding per public key (Observed, and Inferred).** All 255 official public keys and all
  768 synthetic byte strings returned the same bytes after pkDecode and pkEncode, and the decoder
  refused strings one byte short or long. With Algorithm 23's range guarantee (Documented), byte equality
  of encodings is equality of keys. The decoder used here is `dilithium-py`'s own; the other
  implementations do not expose pkDecode.
- **KA-F3. tr binds the key into signatures (Observed, and Documented).** All 255 official private keys
  carry tr equal to SHAKE-256(pk, 64). Keys from 9 synthetic seeds (3 per parameter set) are
  byte-identical across the six implementations and carry the matching tr. One seed expanded under
  the three parameter sets gave three different keys with different rho, as the domain separation in
  Algorithm 6 line 1 intends (Documented). A signature is therefore tied to the exact public-key bytes
  it verifies under (Algorithms 7 and 8; Documented).
- **KA-F4. The possession test message binds what the interface specifies (Observed).** For each
  parameter set all six implementations produced the same signature over the test message and all six
  accepted it. Of the 126 negative-control verdicts (7 controls, 3 parameter sets, 6 implementations)
  none accepted. This shows that the signing interface binds message, context and key as FIPS 204
  specifies, for keys produced by KeyGen. It shows nothing about whether such a message is an adequate
  assurance of possession (Q-3).
- **KA-F5. The runs reproduce (Observed).** Two runs from the same clean commit gave identical results
  and provenance in all five step records; only the start, finish and duration fields differ
  (`verification/reproduction.json`).

## 6. Limits of what was shown

- Honest keys only. Nothing here concerns a public key that was not produced by ML-DSA.KeyGen, and no
  such key was constructed or tested. The unit tests of the public-key encoder
  (`python/tests/test_keyadmission.py`) encode hand-built coefficient patterns to check the byte layout
  against the standard; no such key is used to sign or verify.
- Six implementations at fixed versions. E-2 used one decoder, and only the OpenSSL command line was
  tested, not its library interface. Agreement among implementations is not correctness: they can share
  a mistake (crypto validation 01, section 4).
- The official vectors serve here as a source of honest key pairs; their pass and fail results are not
  repeated. Context strings, nonces, identities and the test-message layout are fixtures.
- No constant-time, side-channel or performance evaluation; nothing about any deployed system.
- Standards: the PDFs identified in `research/SOURCES.md` were read for the sections cited; RFC 9881
  sections 1 to 9 were read, its appendices were not; errata or later revisions were not reviewed.

## 7. Unresolved: public-key admission assurance (for professional cryptographic review)

This record completes conformance validation. It does not establish what an immutable registry should
require before it admits an ML-DSA public key. The questions below are open, none is answered by this
record, and no policy is recommended. Questions that depend on public keys not produced by
ML-DSA.KeyGen are outside the boundary of this study and were deliberately not examined (section 1);
independent review would have to cover them.

- **Q-1. Public-key validity.** SP 800-89 section 5 requires assurance of public-key validity but
  defines no validation for ML-DSA, and FIPS 204 defines none. Which of the routes SP 800-89 lists
  (generation by the owner or a trusted party, or a trusted party's assurance) can a registry require,
  and is any check on the public key itself meaningful? The evidence shows only that every string of
  the right length is a decodable key (KA-F2).
- **Q-2. Legitimate generation.** What evidence can a registrant give that a key came from KeyGen on a
  fresh seed from an approved RBG (FIPS 204 section 3.6.1), who can verify it, and how does that interact
  with hardware wallets, custodians, seed-based recovery and the regeneration route of SP 800-89
  section 6.3.2? No evidence was gathered.
- **Q-3. Possession.** Is a signature over a message of the SP 800-89 section 6.3.1.1 form, under a
  dedicated context string, adequate here? Does the tr binding of KA-F3 meet the requirement to include
  the public key, and what must a registry bind in addition (chain, contract, nonce lifetime, the time
  limits of section 6.1)? KA-F4 shows the interface behaves as specified, not that the design suffices.
- **Q-4. Properties beyond unforgeability.** Which of the properties RFC 9881 section 9 names (exclusive
  ownership, message-bound signatures, non-resignability) does the application rely on, and does ML-DSA
  provide them in its admission and recovery flows? The analysis that RFC cites was read only as an
  abstract.
- **Q-5. Immutability, recovery and migration.** If admission rules cannot change once deployed, how are
  later revisions of the standard, parameter-set migration, key rotation and recovery handled without a
  mutable authority? Not studied.
- **Q-6. Encodings and cost.** Which encoding does a registry store and verify, the standard one or an
  expanded form proposed for a platform, what does each admission step cost there, and does the choice
  change what can be checked? Not studied.
- **Q-7. Assumptions relied on without support.** That the six implementations' behaviour on keys from
  KeyGen carries over to other versions and implementations; that signatures bind the exact public-key
  bytes in every implementation as Algorithms 7 and 8 describe (observed for these six only); and that
  an application can obtain the identity assurances of SP 800-89 section 7 outside the registry.

## 8. Evidence and reproduction

`evidence/key-admission-01-conformance` (WWIP Manifest 0.1, 10 files), subject
`ql-key-admission-01-conformance`, manifest identity
`9416f98da31fb6d819044228ac9bb61c0f237d4de76fb21313fc4fd4204f1615f522d81c1fee0bd24f8f38b8c1a9495a09fae9d69d4b98a29901f475242f82d2`.

The records were produced natively under Linux (WSL2, Ubuntu 24.04.4, kernel 6.18.33.1, on the Linux
file system) from a clean, detached checkout of commit `a9916712c5a33afa79f6d0a3b4414b0b979e2398` (tree
`04835d29767fc20d47202d3a40a65608a008fffc`), with Rust 1.96.0, CPython 3.13.14, the pinned Python
lockfiles and the OpenSSL 3.5.6 command line, the last two built from their signed release sources as in
crypto validation 01. `inputs/environment.json` records the environment, including the SHA-512 of
`Cargo.lock`, both Python lockfiles and the executables. The package holds the five step records and the
run log (`records/`), the `wwcv` build description and the environment (`inputs/`), and the comparison of
the two runs and the derivation record (`verification/`). No record holds a seed or a private key: keys
and signatures appear as SHA-512 digests, and every count is a decimal string.

**Derivation.** This package is derived from an earlier sealed package of the same two runs (subject
`ql-key-admission-01`, manifest identity
`dec2341d349bd536a421a9b88b41a0e6073e7a5f21ccb841111d5e3ade1c056cdd63ceeb4355d892fdb352954128618d55f5fc85bd940943d481b3a60ef47876`),
which stays in the history of this pull request and of which the maintainers keep a private copy, by omitting
one record that is outside the approved publication scope. Seven records are byte-for-byte copies. The run
log and the comparison of the two runs were recomputed over the retained steps from the unmodified records
of the two runs; each recomputed comparison row equals the earlier package's row. No experiment was rerun.
`verification/derivation.json` lists every file with its digest here and in the earlier package, and the
SHA-512 of the source text of the 31 definitions and 1 file that the retained steps depend on, as they were
in the producing commit. `python -I tools/ka_derivation.py evidence/key-admission-01-conformance` and a test
compare those digests with the repository, so the claim that the retained steps are unchanged is checked
on every commit. The command-line orchestration differs from the producing commit only by the removal of
the omitted step and is not digest-checked.

The records name `a9916712`, whose code produced them. The later commits add the package, the table
generator and its tests, and remove the omitted step from the code, tests and documents.

The package checks four ways: `wwql evidence check evidence/key-admission-01-conformance`, its Python twin
`python -m walletwall_quantum evidence check evidence/key-admission-01-conformance`, GNU
`sha512sum -c SHA512SUMS` run inside the package, and the public WWIP 0.1 verifier (`docs/EVIDENCE.md`).
A match shows integrity relative to the manifest identity, not authenticity, freshness or scientific
correctness. The comparison of the two runs was made by a lane tool that is not part of this repository;
its output is `verification/reproduction.json`.

The four mutations `P-KA-*` in `tools/negative_controls.py` were run on their own under WSL2: all four
were killed by named tests. That run's report is not part of the package;
`python tools/negative_controls.py SCRATCH_DIR OUT.json` repeats it together with the repository's other
mutations.

Reproduce (Linux):

1. `cargo build --release --locked -p lab-cli -p lab-crypto-validation`.
2. Install `python/requirements-lock.txt` and `python/requirements-cv-lock.txt`.
3. Put the ACVP-Server `internalProjection.json` files for ML-DSA key generation and signature
   verification, at commit c719d09b, under `DIR/ML-DSA-keyGen-FIPS204` and `DIR/ML-DSA-sigVer-FIPS204`.
4. `python -m walletwall_quantum.cv key-admission --vectors DIR --out OUT --openssl OPENSSL`, with an
   OpenSSL command of version 3.5 or later. Results and provenance are deterministic; only the start,
   finish and duration fields differ between runs.
5. `python -I tools/ka_report.py evidence/key-admission-01-conformance OUT.md` renders the tables.
