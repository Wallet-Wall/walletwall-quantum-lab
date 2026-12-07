# Diverse authorization 01: two signatures on different foundations

Status: research record, published for independent review. Roadmap item R-19. Research and engineering, not audit
preparation: nothing here is an audit, a certification or a professional review, and no source cited here has
endorsed this work. No signature combiner is defined here and no authorization profile is selected.

Generated tables: `research/diverse-authorization-01-results.md` (rendered from the sealed package by
`tools/da_report.py`; every measured figure in this record is in those tables or in the accepted package of verifier
economics 01).

## Scope and limitations in brief

- **Read:** the published constructions for joining two signatures and the standards and guidance that bear on
  them (section 2). No source read here specifies or analyses the pair ML-DSA with SLH-DSA.
- **Measured, off-chain:** what an ML-DSA and an SLH-DSA signature verify as, and where, when they are joined by the
  two published constructions that need nothing beyond the two schemes' own interfaces. Six implementations,
  synthetic keys, 90 checks.
- **Measured, on a local simulated EVM:** the gas of one published, unaudited Solidity verifier of FIPS 205 for the
  six SHA2 parameter sets, alone and beside the ML-DSA verifiers of verifier economics 01, on 49 cases per set.
- **Not measured, not claimed:** the security of any construction; the correctness or soundness of the on-chain
  verifier beyond the cases run; fees on any network; the SHAKE parameter sets; pre-hash signing; execution time;
  side channels; how two keys are generated or admitted.
- **Figures above the transaction cap are not transactions.** The category 3 and 5 sets were priced on a simulated
  network without Ethereum's per-transaction gas cap. Under the rules in force the verifier measured returns no
  verdict for any well-formed input of those sets.
- **A check that holds is an observation of behaviour.** Section 4.7 lists the properties no check here bears on.

## 1. Questions

1. Which published constructions join two signatures that rest on different foundations, and what do their
   authors prove or claim?
2. What happens when ML-DSA and SLH-DSA are joined by them: which component verifies where?
3. What can be said about non-separability, message binding, key independence and resistance to downgrade?
4. Can SLH-DSA be verified inside the EVM, and at what cost, alone and beside ML-DSA?
5. Which parameter sets trade what, under NIST and NSA guidance?
6. What follows for a future WalletWall authorization profile?

## 2. Sources

Classes: **normative** (a standard's requirement), **guidance** (an agency's or a standards body's informational
text), **published result** (a theorem or analysis in a paper), **vendor statement**, **measured** (this study),
**derived** (arithmetic or a short argument on the above), **unresolved**. The full list with retrieval status and
the SHA-512 of each copy read is in the package (`inputs/sources.json`) and in `research/SOURCES.md`.

| Source | Class | What it contributes |
| --- | --- | --- |
| NIST FIPS 204 and FIPS 205 (2024) | normative | both schemes take a context string of at most 255 bytes; FIPS 204 says ML-DSA is designed to be strongly unforgeable and "is designed to satisfy additional security properties" beyond unforgeability; FIPS 205 states its categories for existential unforgeability with at most 2^64 signatures per key, and says what it does not give (section 4.6); its section 11.2 fixes the hash functions of each SHA2 parameter set, and Table 2 the sizes |
| NIST IR 8547, section 3.2; NIST post-quantum FAQ (dual-signature entry updated 18 November 2024) | guidance | dual signatures are "two or more signatures on a common message" and verification "requires all of the component signatures to be successfully verified"; NIST accommodates them "provided that at least one component digital signature algorithm is NIST-approved" and leaves the choice to each application. IR 8547 adds that hybrid solutions add complexity, are typically expected to be temporary, and that "the security properties of hybrid signatures are complex and need to be carefully analyzed" |
| RFC 9955, Hybrid Signature Spectrums (July 2026, Informational) | guidance | the vocabulary: weak and strong non-separability, simultaneous verification; the categories concatenation, nesting and fused; it allows the combination of several post-quantum algorithms and "intentionally does not propose concrete hybrid signature combiners" |
| RFC 10073, Composite ML-DSA for X.509 (November 2026, Standards Track) | normative for its own algorithms | one published composite construction; all 18 pairs it registers join ML-DSA with RSA, ECDSA, Ed25519 or Ed448; none joins two post-quantum schemes and SLH-DSA does not occur in it |
| RFC 9794 (June 2025, Informational) | guidance | terminology; names a hybrid of post-quantum schemes only and does not develop it |
| Bindel, Herath, McKague, Stebila, "Transitioning to a quantum-resistant public key infrastructure", PQCrypto 2017 | published result | the concatenation and nesting combiners, their unforgeability and their separability |
| Bindel, Hale, IACR ePrint 2023/423 | published result | abstract only; the paper was not read |
| Kobeissi (Symbolic Software), Post-Quantum Migration Playbook v0.3 (2 December 2026) | vendor statement | "Hybrid signatures are not a sound default"; SLH-DSA rests on its hash function only, is the slowest and has the largest signatures; "Do not invent your own combiner" is said there of key exchange |
| zkSecurity, "Post-Confusion: Disentangling Post-AI and Post-Quantum Cryptography" (1 December 2026) | vendor statement | problems with little assumed structure, such as hash-based schemes, face only a generic quantum speed-up as far as known; this "is only a heuristic", and such schemes "are not completely immune"; it advises "preferring hybrid solutions", which it describes as a guard against a classical attack on one of the two schemes |
| Trail of Bits, posts of 15 August 2024 and 14 November 2025 | vendor statement | its SLH-DSA implementation in Rust was contributed to RustCrypto (the `slh-dsa` crate validated here as `rustcrypto`); SLH-DSA "is relatively easy to implement without introducing side channels", ML-DSA needs more care |
| skalenetwork/slhdsa-solidity at `30b9d8bd` (MIT) | vendor statement | the verifier measured; its documentation states its gas figures, that the category 3 and 5 sets do not fit a transaction, and that the code is unaudited |
| Kysil, Seres, Kutas, Kelecsenyi, "poqeth", IACR ePrint 2025/091 | published result | abstract only: full on-chain verification of post-quantum signatures "is often prohibitively costly" |
| EIP-7825, EIP-7623 | normative for the EVM rules | the per-transaction gas cap and the calldata floor |

Not read: NIST SP 800-230 (NIST's site answered 503, or not at all, at every attempt; it is known here only through
footnote 20 of FIPS 205, which says it specifies additional parameter sets that sign fewer messages); NSA's CNSA 2.0
questions and answers (retrieval refused; the paraphrase recorded by security margins 01, section 4.7, is relied on:
NSA will not require hybrids and notes what they add). Two IACR papers are cited from their abstracts only.

## 3. Method

### 3.1 Composition (off-chain)

`python -m walletwall_quantum.cv diverse --steps composition` (module `diverse`). For each of three pairs, ML-DSA-65
with SLH-DSA-SHA2-128s, ML-DSA-65 with SLH-DSA-SHA2-192s and ML-DSA-87 with SLH-DSA-SHA2-256s, it derives two keys
per scheme from public labelled seeds, signs deterministically and verifies on every implementation that provides the
scheme: six for ML-DSA, three for SLH-DSA.

Two constructions are executed, as published:

- **concatenation**: each scheme signs the same message under the same context (the 2017 paper's first combiner; in
  NIST's words two signatures on a common message);
- **strong nesting**: one scheme signs the message, the other signs the message followed by that signature (the
  2017 paper's section 4.2; RFC 9955 writes the nested input as `m || sig_1`). Both orders are run.

RFC 9955 writes a hybrid algorithm identifier in front of the message. Here that role is played by the context
string of FIPS 204 and FIPS 205, the standards' own mechanism for separating uses, and the way RFC 10073 passes its
label to ML-DSA. The context strings are test labels of this experiment: one for the pair, one for each scheme
alone, one for each nesting order. They are not proposed identifiers.

Every expected rejection has an accepted twin that differs in the tested variable only, so a rejection cannot be the
harness failing. Each check holds when at least two implementations gave the expected answer and none gave another.
Every input of these checks is well formed, so only a rejection by the primitive counts as the expected rejection: a
refusal does not. An unsupported operation counts for nothing; a wrong answer is recorded and makes its check fail; a
panic or a harness failure stops the run.

### 3.2 SLH-DSA on a simulated EVM

`evm/src/slh.mjs` reuses the harness of verifier economics 01 (Hardhat's simulated EVM, the pinned compilers, the
record format). The verifier is skalenetwork/slhdsa-solidity at one pinned commit: a Solidity library for pure
SLH-DSA verification (FIPS 205 Algorithm 24 with a context string, and the internal Algorithm 20) for the six SHA2
parameter sets, MIT, stated by its authors to be unaudited. Nothing upstream is modified; 11 files are pinned by
SHA-512 and refused on any difference. It is compiled with the vendor's own profile and, for sensitivity, with a
second compiler.

The measurement probe (`evm/probe/SlhProbe.sol`) exposes the library's two entry points and forwards calls while
reading the gas counter. It implements no rule about which verdicts are required.

Two simulated networks are used. The first runs the rules in force (Osaka), which cap one transaction at
16,777,216 gas. The simulator refuses any call above that cap, so a second network runs the rules before the cap
(Prague) with a larger block. Wherever the first network returns a verdict, the two networks must have charged the
same gas for it, and they did: the second network prices this code as the first does. Every case is run on both.

Inputs per parameter set (49 cases), built by the `slh-inputs` step with the validated implementations:

- three published authorization messages (authorization message format 1, 371 bytes, one per class, each under its
  class context) and one 32-byte message under the empty context, signed here. The format defines no SLH-DSA
  profile: its messages and contexts are used as realistic inputs only;
- 17 vectors made from the first of these: a changed message, context, key or signature region, wrong lengths, an
  over-long context, the wrong interface, another parameter set, a set number the library does not define, and one
  control that must be accepted;
- the 28 NIST verification vectors of the set (pure signing and the internal interface), from the file crypto
  validation 01 downloaded and recorded. The 14 NIST pre-hash vectors of each set are not run, because the library
  implements pure SLH-DSA only: they are counted as not run.

An input is **well formed** when its key, signature and context have the sizes FIPS 205 prescribes for the parameter
set it is offered under; 34 of the 49 are, and 15 are malformed. Every expectation rests on at least two off-chain
implementations giving it, and for a well-formed input a refusal is not counted as a rejection. One input per set
(the undefined set number) cannot be put to an off-chain implementation; it rests on the construction alone and is
marked. The JavaScript library used by the harness is asked as well. Signatures are deterministic, and every signer
produced the same bytes.

A case's result under the cap is read by one rule (`evm/src/slh_rules.mjs`): a call that fails without return data
under the cap, while the same call completes without the cap using more gas, ran out of gas. It gave no verdict. It
is never read as a rejection.

### 3.3 Controls

- The composition checks and the input builder are run against a toy scheme that lacks one property at a time (it
  ignores the context; it accepts everything; it refuses instead of rejecting; its signers disagree; it panics; it
  answers under foreign identifiers): the checks about that property stop holding or the run stops
  (`python/tests/test_diverse.py`).
- Single deliberate changes to the new code are each caught by the test written for that behaviour (results,
  section 6).
- The vendor's stated gas figures are checked against its pinned text and set beside this harness's figures.
- Every record is produced twice in separate processes and compared.

## 4. Findings

### 4.1 What is published, and what is not (Published result, Guidance)

| Construction | Who signs what | Proved or stated | Separability |
| --- | --- | --- | --- |
| Concatenation (2017 paper, section 4.1) | each scheme signs the message | unforgeable if either scheme is (random oracle model) | non-separable for neither component: each signature is at once a signature of its own scheme |
| Strong nesting (2017 paper, section 4.2) | the second scheme signs the message together with the first signature | unforgeable if either scheme is | the first signature is separable; the second is non-separable relative to a recogniser of the nested input, if the second scheme is unforgeable |
| Weak nesting (2017 paper, Table 1) | the second scheme signs only the first signature | Table 1 gives its unforgeability as that of the first scheme; it has no section of its own in the copy read | not executed here: its second signature does not cover the message |
| Composite ML-DSA (RFC 10073) | both components sign a prefix, a per-algorithm label, the application context and a hash of the message; ML-DSA also takes the label as its context | unforgeable if at least one component is and the hash is collision resistant; not strongly unforgeable against a quantum adversary | weak non-separability for both components and "a limited form" of strong non-separability for ML-DSA |
| Fused constructions (RFC 9955) | one signature that cannot be split | depends on the scheme pair | strong non-separability, possibly with simultaneous verification |

No source read here defines or analyses the pair ML-DSA with SLH-DSA. RFC 9955 admits hybrids of two post-quantum
schemes in its vocabulary and proposes no construction. RFC 10073 defines none. NIST's accommodation is stated for a
dual signature with at least one approved component; with FIPS 204 and FIPS 205 both components are approved
schemes, each used as its standard specifies. A fused construction for this pair would be new cryptography and is
outside this study.

The 2017 paper remarks that, starting from scratch, it might be preferable to build combiners that include domain
separation in their construction. RFC 9955 says of the concatenation without any artifact that non-separability is
not achieved, and of a concatenation in which both components sign an algorithm identifier with the message that it
shows weak non-separability, given a verifier defined accordingly, but not strong non-separability.

### 4.2 In a concatenation each component is a complete signature (Measured, Published result)

In all three pairs each component verified over the common message and context on every implementation (results,
section 2, rows `CAT-ACCEPT`). That is what makes the pair valid, and it is also the separability the 2017 paper
states: either signature can be lifted out and presented alone as a valid signature of its scheme over the same
bytes. Whether that matters is decided outside the signatures: by whether any verifier, anywhere, accepts that key
with that scheme alone over those bytes. RFC 9955 calls the resulting risk a component algorithm forgery and notes
that the verifier at risk "may even be in an entirely different system".

### 4.3 The standards' context string separates the settings tried (Measured)

A component signed under the pair's label was rejected, on every implementation, under the empty context, under a
label naming its scheme alone and under another pair's label; a signature made under the single-scheme label was
rejected when offered as a component of the pair. The twins made under each label verified under it. 24 of the 90
checks are of this kind and all held, for ML-DSA on six implementations and for SLH-DSA on three.

This is the mechanism RFC 10073 relies on for its ML-DSA component. In a pair of FIPS 204 and FIPS 205 schemes both
components have it (Derived: both standards define the context string the same way). It is evidence of behaviour on
the inputs tried. In RFC 9955's terms a labelled concatenation shows weak non-separability at most, and nothing here
is evidence of strong non-separability, which quantifies over every adversary and every output message. It also
binds nothing by itself: a verifier that accepts the same key under a second label, or under none, undoes it. RFC
10073 says that "The risks of key reuse can be somewhat mitigated, but not eliminated, by using an appropriate ctx
value" and does not endorse such uses; RFC 9955 says of the rule against key reuse that it "is still a policy
requirement and not a cryptographic assurance".

### 4.4 A component over another message or by another key does not complete the pair (Measured)

A component over a second message was rejected for the common message, and a component by a second key was rejected
under the first key; the twins verified. Two signatures that are each valid, but not over the same bytes or not by
the expected keys, do not make a pair when each is checked against the common message. This is the "common message"
of NIST's definition, observed on these inputs. It is not the property section 4.6 is about.

### 4.5 Strong nesting moves the separability to one side (Measured, Published result)

In both orders the inner signature verified alone over the message, and the outer signature verified over the
message followed by the inner signature, was rejected over the message alone, and was rejected when one bit of the
inner signature changed or the message was replaced. This matches the 2017 paper: the inner signature is separable,
the outer is not a signature on the message by itself. The outer signature remains a valid signature of its own
scheme over the longer byte string.

Nesting changes what the outer scheme hashes: 3,680 bytes instead of 371 when ML-DSA-65 is inside, 8,227 to 30,163
bytes when SLH-DSA is inside (results, section 2). It also orders the signers: the outer signer needs the inner
signature first. Constraint SM-C5 (each signature binds the message itself) is met by concatenation and by strong
nesting, and not by weak nesting.

### 4.6 Message-bound signatures: what FIPS 205 says SLH-DSA lacks, the lattice component is designed to have (Normative, Derived)

FIPS 205, section 11, describes message-bound signatures as the property that it is infeasible for anyone, the key
owner included, to create a public key and a signature that are valid for two different messages. It notes that the
unforgeability definition behind the security categories does not require this, and that for SLH-DSA the key owner
could do it by finding a collision, at a cost below the claimed category for every parameter set except the two 128f
sets. It advises applications that need the property to take that cost into account or to apply a transformation.
FIPS 204 says ML-DSA "is designed to satisfy additional security properties" beyond unforgeability, and sizes one of
its values for this property.

Derived, not measured, and not stated for this pair in any source read: where a pair is accepted only if both
components verify over the same message, a pair that is valid for two different messages contains an ML-DSA
signature that is valid for two different messages under one key. So such a pair is message-bound to the extent
ML-DSA is, for concatenation and for strong nesting in either order. The argument is about the acceptance rule: it
says nothing for a verifier that accepts either component alone, and it rests on FIPS 204's design statement, not on
a proof read here.

### 4.7 What no check here shows (Unresolved)

- **Unforgeability.** The theorems are the paper's, in the random oracle model. Nothing executed here bears on them.
- **Strong non-separability and simultaneous verification.** RFC 9955 notes that with separately verified components
  "it is not possible to enforce" simultaneous verification. A verifier of a concatenation can stop after one
  component unless its own logic prevents it.
- **Strong unforgeability of the pair.** FIPS 204 says ML-DSA is designed to be strongly unforgeable; FIPS 205 states
  its categories for existential unforgeability. RFC 10073 notes for its own composites that a failure of strong
  unforgeability in one component passes to the composite and that two strongly unforgeable components are not in
  general sufficient. No source read here claims that the bytes of a dual signature are unique.
- **Key independence.** Whether two keys came from independent randomness is not visible in the keys or in any
  signature. RFC 10073 requires of its composites that component keys "MUST NOT be used in any other type of key or
  as a standalone key"; that is a rule for key generation and admission, which no verification can check.
- **Downgrade resistance.** Which signatures a verifier requires is its policy. The checks show what a component is
  valid for, not what a system accepts.

### 4.8 SLH-DSA with the verifier measured: category 1 fits one transaction, categories 3 and 5 do not (Measured)

One verification of an authorization-sized message, as a transaction straight to the library target (results,
section 4.3):

| Parameter set | NIST category | Signature bytes | Transaction gas | Network | Multiple of the cap |
| --- | --- | --- | --- | --- | --- |
| SLH-DSA-SHA2-128s | 1 | 7,856 | 2,100,272 | both; succeeds under the cap | 0.13 |
| SLH-DSA-SHA2-128f | 1 | 17,088 | 6,008,714 | both; succeeds under the cap | 0.36 |
| SLH-DSA-SHA2-192s | 3 | 16,224 | 26,815,206 | without the cap only; fails under it | 1.60 |
| SLH-DSA-SHA2-192f | 3 | 35,664 | 43,666,194 | without the cap only; fails under it | 2.60 |
| SLH-DSA-SHA2-256s | 5 | 29,792 | 37,617,243 | without the cap only; fails under it | 2.24 |
| SLH-DSA-SHA2-256f | 5 | 49,856 | 52,973,279 | without the cap only; fails under it | 3.16 |

The last four figures are not transactions Ethereum accepts today. Over all accepted cases of a set the forwarded
call ranged from 1,931,670 to 1,993,886 gas (128s) up to 51,738,604 to 55,002,038 gas (256f), the latter on the
network without the cap.

What differs between category 1 and the others, and bears on the EVM, is documented. FIPS 205 section 11.2.1
instantiates every function of the category 1 sets with SHA-256, for which the EVM has a precompiled contract.
Section 11.2.2 instantiates the message hash, the tree-node hash and the multi-block hash of the category 3 and 5
sets with SHA-512, for which it has none; the vendor's documentation attributes the cost of those sets to this. This
study did not isolate the hash function's share of the cost: the tree parameters differ between the sets as well.
Within a category the `f` sets cost more to verify than the `s` sets and carry larger signatures.

In the vendor's setting (a 32-byte message, the empty context) this harness's target is within 2.0 percent of each of
the vendor's six stated figures (results, section 4.8). For the SHA-512 sets the harness's target costs 2.4 to 2.7
percent more than the vendor's own contract, which contains the same library; the cause was not investigated
(Unresolved).

### 4.9 Under the cap the verifier measured gives no verdict on a well-formed input of a category 3 or 5 set (Measured)

Run as calls with the cap as their gas limit, each of the four larger sets returned a verdict for 15 of its 49
cases, all of them malformed inputs, and none for the 34 well-formed ones: 9 that should be accepted and 25 that
should be rejected ran out of gas. The 15 are refused by the library before any hashing, at no more than 43,811
gas. So under the rules in force this verifier can answer "malformed" for those sets and nothing else.

In the two-verification transactions of section 4.11 this took a second form: the transaction was mined and the
ML-DSA call returned its verdict, while the SLH-DSA call inside it had run out of gas. Reading the transaction's
status, or reading a failed inner call as a rejection or as an acceptance, would misread it.

### 4.10 A well-formed forgery costs as much to reject as a signature costs to accept (Measured)

For every set, the rejection of a well-formed input (a changed message, context, key or signature) used the gas of
a full verification: for 128s between 1,814,426 and 2,080,542 gas to reject, against 1,931,670 to 1,993,886 to
accept (results, section 4.2). Only malformed input is cheap to refuse: at most 43,811 gas over all sets. Verifier
economics 01 found the same for ML-DSA. Whoever pays for a failed verification of a well-formed input pays for all of
it.

### 4.11 Two verifications in one transaction (Measured)

One ML-DSA verification and one SLH-DSA verification of the same message under the same context, forwarded in
sequence (results, section 5). Of 18 combinations, the 6 with a category 1 SLH-DSA set returned both verdicts under
the cap:

| ML-DSA verifier (verifier economics 01) | With SLH-DSA-SHA2-128s | With SLH-DSA-SHA2-128f |
| --- | --- | --- |
| ML-DSA-65, key held as code | 3,835,839 | 7,746,497 |
| ML-DSA-65, key in calldata | 3,982,405 | 7,891,711 |
| ML-DSA-87, key in calldata | 4,825,269 | 8,734,575 |

These leave between 8,042,641 and 12,941,377 gas under the cap. Adding the two single-verification transactions,
one from the accepted package of verifier economics 01 and one from section 4.8, predicts each measured figure to
within 20,163 gas. The 12 combinations with a category 3 or 5 set cost 28,552,776 to 55,702,215 gas on the network
without the cap, and under the cap their SLH-DSA call gives no verdict.

### 4.12 The on-chain verifier agreed with every expectation on the cases run (Measured)

On all 294 cases (49 per set) the on-chain verdict without the cap was the expected one: 54 acceptances and 240
rejections, of which 150 were rejections of well-formed inputs after a full verification and 90 were refusals of
malformed inputs before any hashing. All 168 NIST vectors run are among them. The off-chain implementations gave
162 accepted, 612 rejected and 90 refused opinions and no other, and no refusal on a well-formed input; they differ
in how they say no to a malformed one (results, section 3). This is agreement on 294 inputs, not a statement that
the verifier is correct: it is unaudited, the NIST pre-hash vectors do not apply to it, and no negative battery for
SLH-DSA exists upstream (R-21 stays open).

## 5. Parameter sets: what trades against what

Security margins 01 (section 4.7, a conditional model) gives the frame: requiring two signatures gives the floor of
the stronger while both foundations hold, and what the second signature buys is a hedge, at the strength of the
component that remains if the other foundation fails. That model assumes a sound way of combining the signatures
(its U-5), which this study does not supply.

| Option | Categories claimed | Signatures (bytes) | Both verified in one transaction today, verifiers measured | Component left if the lattice foundation fails | Component left if SHA-2 fails |
| --- | --- | --- | --- | --- | --- |
| ML-DSA-65 alone | 3 | 3,309 | one verification | none | category 3 |
| ML-DSA-65 with SLH-DSA-SHA2-128s | 3 and 1 | 11,165 | yes, 3,835,839 to 3,982,405 gas | category 1 | category 3 |
| ML-DSA-65 with SLH-DSA-SHA2-128f | 3 and 1 | 3,309 + 17,088 | yes, 7,746,497 to 7,891,711 gas | category 1 | category 3 |
| ML-DSA-65 with SLH-DSA-SHA2-192s | 3 and 3 | 19,533 | no | category 3 | category 3 |
| ML-DSA-87 with SLH-DSA-SHA2-128s | 5 and 1 | 4,627 + 7,856 | yes, 4,825,269 gas | category 1 | category 5 |
| ML-DSA-87 with SLH-DSA-SHA2-256s | 5 and 5 | 34,419 | no | category 5 | category 5 |

The categories are those NIST IR 8547 lists for each parameter set, and a category is a floor, not a cost (SM-C6).
ML-DSA rests on module lattices and on Keccak; the SHA2 parameter sets of SLH-DSA rest on SHA-2. Security margins 01
classifies these as sharing no assumption family; that is a classification of documented assumptions, not a
measurement of independence. The table lists options that were measured. It ranks none of them.

- **With the verifiers measured, the hash-based component that fits one transaction is two categories below a
  category 3 lattice signature, and four below a category 5 one.** A category-matched hash-based component costs
  1.60 to 3.16 times the transaction cap in this verifier.
- **`s` against `f`.** FIPS 205 names the `s` sets for relatively small signatures and the `f` sets for relatively
  fast signing. On chain, where only verification runs, 128s costs less gas and less calldata than 128f. The 128f
  sets are the ones for which FIPS 205 reports no shortfall in message-bound signatures (section 4.6).
- **Signing volume.** FIPS 205's sets are specified for up to 2^64 signatures per key, far more than an authorization
  key produces. FIPS 205 notes that NIST SP 800-230 specifies additional sets that sign fewer messages. It was not
  read; whether those sets would be cheaper to verify on chain is open (Unresolved).
- **Guidance.** NIST treats dual signatures as an application's choice, cautions that hybrid solutions add
  complexity and that their security properties need careful analysis, and says of their long-term use that "Future
  experience will help to decide". NSA, as paraphrased by security margins 01, does not require hybrids. The
  Symbolic Software playbook advises against hybrid signatures as a default and reserves them for long-lived keys;
  its hybrids, like zkSecurity's, pair a classical scheme with a post-quantum one, which is not the pair studied
  here. None of the sources read recommends, or advises against, ML-DSA with SLH-DSA.
- **Implementation effort.** Trail of Bits reports that SLH-DSA is comparatively easy to implement without side
  channels and that ML-DSA needs more care. Whether a second verifier lowers or raises the overall implementation
  risk of a design was not measured: it is also a second component to get right.

## 6. Implications for future authorization profiles

Observations for the owner of profile design. None is a selection or a recommendation, and none changes
authorization message format 1.

1. **A two-signature profile would be a new profile, and the format's rules would need a decision.** Section 3.2 of
   the format says a profile fixes one signature algorithm and parameter set. Its other rules already give the
   separation section 4.3 observed: distinct context strings across profiles, one profile per key pair.
2. **Both constructions executed here need nothing beyond the two schemes, and both leave a component separable.**
   What sections 4.2 and 4.5 describe therefore rests, for either, on SM-C4 (one profile per authority, no fallback)
   and on keys never being admitted under a second profile. A labelled concatenation is weakly non-separable at
   most, in RFC 9955's terms.
3. **Whether both keys belong to one profile and to nothing else** is a rule for key generation and admission (the
   key admission study's subject), not something a verifier can see.
4. **A verifier of two signatures has three outcomes to tell apart**: accepted, rejected, and no verdict. In the
   measurement a transaction was mined while one verification inside it had run out of gas (section 4.9).
5. **Budget, with the verifiers measured.** A category 3 lattice signature with SLH-DSA-SHA2-128s costs 3.8 to 4.0
   million gas and 11,165 bytes of signatures per authorization; with SLH-DSA-SHA2-128f, 7.7 to 7.9 million gas and
   3,309 + 17,088 bytes. A category-matched hash-based signature did not fit one transaction with this verifier.
   Other routes to it were not studied.
6. **Failed verifications of well-formed input are not cheap** (section 4.10). That bears on whoever relays or
   sponsors authorizations.
7. **Message-boundness comes from the lattice side** for every SHA2 set but 128f (section 4.6), and no source read
   claims that the bytes of a dual signature are unique (section 4.7).
8. **The on-chain verifier measured is unaudited research code.** These figures size a design space; they do not
   qualify a component.

## 7. Guardrails applied

| Id | How it was applied here |
| --- | --- |
| SM-C1 | not fully applicable: no profile is defined, so no per-goal floor in bits is stated. Section 5 gives signature categories only, and says so |
| SM-C2 | whole messages are signed and verified; the 32-byte case is the vendor's setting, reproduced for comparison only |
| SM-C4, SM-C5 | sections 4.2 to 4.6 and section 6 are stated against them; weak nesting is not executed because it fails SM-C5 |
| SM-C6 | no category is written as a cost |
| CR-C1 | 40 negative cases per parameter set against the on-chain verifier: 16 made here and 24 from NIST, beside 9 that must be accepted |
| CR-C2 | every signature is deterministic and byte-identical across all signers, off-chain and in the harness |
| CR-C3 | every ML-DSA key is derived from a public labelled seed at each run; no private key or secret seed is kept in any record of the package |
| CR-C4 | toy schemes lacking one property, and single-change controls on the new code |
| CR-C5 | out of gas is no verdict; a refusal is kept apart from a rejection and settles nothing for a well-formed input; rejections are tabled by kind; pre-hash vectors are not run and not counted |
| CR-C6 | the verifier, its interface, both compilers and the vector file are pinned; a change of any of them voids the figures |

## 8. Unresolved

- U-1. No analysis of ML-DSA with SLH-DSA as a pair was found in the sources read, for any construction.
- U-2. RFC 9955 concludes that a labelled concatenation shows weak but not strong non-separability. Whether the FIPS
  context string, which each primitive checks itself, gives more than that for this pair is analysed in no source
  read here.
- U-3. NIST SP 800-230 was not read; the parameter sets it adds were not measured.
- U-4. NSA's current position on SLH-DSA and on dual signatures was not re-read.
- U-5. The gas difference between the vendor's contract and this harness's target for the SHA-512 sets is unexplained.
- U-6. How the cost of the SHA-512 sets grows with message length, and how much of their cost is the hash function,
  were not isolated (results, section 4.7).
- U-7. Only one on-chain SLH-DSA verifier was measured. Others exist, including variants that replace the standard's
  hash functions; those are not FIPS 205 and were not measured. Every statement about cost here is about this one.
- U-8. No external negative battery for SLH-DSA exists at the pinned revisions (R-21).
- U-9. The argument of section 4.6 is a short derivation, not a published result.

## 9. Reproduction

```text
cargo build --release --locked -p lab-crypto-validation
python -m walletwall_quantum.cv diverse --acvp ACVP_DIR --evm-inputs INPUTS.json --openssl OPENSSL_3_5 --out OUT
git clone https://github.com/skalenetwork/slhdsa-solidity V && git -C V checkout 30b9d8bdeb2cf28a6fb7f8885b83f14b07049dc6
git clone https://github.com/skalenetwork/pq-verifier-interface I && git -C I checkout 6efa8e3eed3d89c301856e3fa8bb74b63eaa9f02
cd evm    # after the install path and the upstream checkout of evm/README.md
node tools/fetch_solc.mjs SOLC_DIR 0.8.37 0.8.39
node src/slh.mjs --verifier V --interface I --solc-dir SOLC_DIR --pins slh-upstream.lock.json \
     --inputs INPUTS.json --mldsa-upstream UPSTREAM --mldsa-solc-dir SOLC_DIR_VE \
     --mldsa-pins upstream.lock.json --repo .. --out OUT/evm
python -I tools/da_report.py PACKAGE research/diverse-authorization-01-results.md --check
```

`ACVP_DIR` holds the NIST vector files as crypto validation 01 fetched them; a file that differs from that study's
download record is refused. The first command also refuses to run if an implementation is unavailable or the `wwcv`
binary was not built from the present lockfile; the measurement refuses any upstream file that differs from its pin.
The whole run takes about ten minutes.

## 10. Evidence

Package `evidence/diverse-authorization-01` (subject `ql-diverse-authorization-01`), manifest identity

`be60ade70a4acf76240363aff37c97444a950da7b3ab1f66a364356061067fbe04d2fb63b63d43f65ed19bcc680eeeaece02f9f0cb1bd0e1f0a3ddf7a0eeb2f9`

produced from commit `546bdd9f8c89f7fed686fe6f9b00894823d45a57` on Linux (WSL2, x86_64). It holds the two off-chain records and the run log,
the six records of the EVM measurement, the environment, the pin lock of the measured verifier, the compiler
verification record, the source list with the SHA-512 of each copy read, and three verification records: both runs
are identical; every deliberate change to the new code made its intended test fail; the test suites passed at the
producing commit. The package verifies with `wwql evidence check`, its Python twin, GNU `sha512sum -c` and the
public WWIP 0.1 verifier. Identity and integrity only: the package is not signed.

## 11. Limitations and non-claims

- This record defines no combiner, recommends no pair and selects no profile.
- Checks that hold are observations on finite inputs. They prove no security property.
- Gas is gas on a local simulated EVM under the stated rules: not fees, not a benchmark of soundness. Figures above
  the cap come from a network that Ethereum does not run today.
- The on-chain verifier is third-party, unaudited research code at one commit, compiled with one profile. Agreement on
  294 cases is not a correctness claim, and every cost stated here is that verifier's, not SLH-DSA's in general.
- Only the SHA2 parameter sets and pure signing were measured.
- The off-chain implementations are the reference for the cases made here, not their subject: this study adds no
  conformance evidence about them beyond the signatures they made identically.
- The measured empty-message limit of crypto resilience 01 is specific to the interfaces and configurations tested
  there; no case here uses an empty message.
- Nothing here concerns a real key, a wallet, a network or a production system.

## 12. Addendum after acceptance (2026-12-07)

The project owner accepted this study as experimental research and decided what follows from it (D-23 in
`docs/DECISIONS.md`). Sections 1 to 11 are unchanged by this addendum, and so is the package.

### 12.1 Historical measurements and the current build

Everything measured in this record, and every record of the package, was produced at commit
`546bdd9f8c89f7fed686fe6f9b00894823d45a57` with the dependency identities of that commit, which the package
records: `Cargo.lock` with SHA-512

`72e6dd843c8921c27ae1bb35c168bc6d8d35bb169ccc63d0fcd74c83a86e0de8a821c7717015483ab6178480681753a3876feb76dcff39f3e78aebd28d67cc99`

(serde_json 1.0.154), the EVM harness lockfile, the compilers and the pinned verifier sources. Those identities are
historical facts about the measurement. They are not rewritten.

After the study, two advisories were published against serde_json 1.0.154 (RUSTSEC-2026-0649 and RUSTSEC-2026-0650).
A separate maintenance change on the main branch (`15d91b73f5bc5259339a78d5b253205f52986fc6`) moved the workspace
to serde_json 1.0.157, and this branch was then merged with main. Its `Cargo.lock` now has SHA-512

`c7a8e87cdfd7accaa1e6e86e15e08d379bbac5fcd6a9ceb1b901f53301ba4aa5af451a77061339074836214c3ff946ccb6a7bbea1976a5f9ec89090341f14983`

and differs from the producing commit's in the serde_json entry only. So:

- the `wwcv` and `wwql` binaries built from the current tree are not the binaries that produced the package: they
  link another serde_json;
- the campaign was not run again because the lockfile changed. The package, its manifest identity and its producing
  commit are as section 10 states them, and the tests that read the package compare it with its own contents, with
  the committed tables and with the files it pins, not with the current `Cargo.lock`;
- no cryptographic implementation, vector, compiler, pinned verifier source or EVM harness package changed, and no
  code of this study changed after the producing commit. What a run on the current tree would differ in was not
  measured, and nothing here claims that it would differ in nothing;
- the reassessment of the replaced version is in `docs/DEPENDENCIES.md`. It is a statement about the historical build.

The reviewed identities of the independence analysis (`python/walletwall_quantum/cv/reviewed-identities.json`) are not
changed by this branch. They name serde_json 1.0.154; 1.0.157 is unreviewed there, so a future independence
measurement of the current lockfile reports it as not reviewed and classifies the pairs it reaches as unknown, not as
separate, until it has been reviewed. That classification is kept as it is.

### 12.2 Decisions, and what is carried into convergence (D-23)

Authorization message format 1 is unchanged. Versioned multi-signature profiles may be considered prospectively, as a
design question, during Vault convergence. No combiner, parameter pair or production profile is selected, and the
target security category is not lowered to fit the EVM's current limits. SM-C1 to SM-C6 and CR-C1 to CR-C6 are
preserved; R-20 to R-24 stay queued. Carried into that work, as findings and not as a design:

- the measured gas costs, with the verifiers measured (sections 4.8 to 4.11);
- the limits on message binding: what FIPS 205 says SLH-DSA lacks, and that the pair's message-boundness rests on
  the lattice component and on requiring both signatures over the same message (section 4.6);
- the key independence requirements: whether two keys are independent and belong to one profile only is a rule for
  key generation and admission, which no verifier can check (section 4.7; section 6, items 2 and 3);
- the no-verdict semantics: accepted, rejected and no verdict are three outcomes, and a mined transaction is not a
  verdict (section 4.9).

### 12.3 NIST SP 800-230

The official draft is at https://csrc.nist.gov/pubs/sp/800/230/ipd. Its publication page, read on 2026-12-07 after
the package was sealed, describes an initial public draft of 13 April 2026, "Additional SLH-DSA Parameter Sets for
Limited Signature Use Cases": six additional parameter sets for security levels 1, 3 and 5, with a strict limit of
2^24 signatures per signing key, which the page says are not approved for general-purpose use. The draft itself was
not studied, and nothing in sections 1 to 11 relies on it. R-23 stays queued.
