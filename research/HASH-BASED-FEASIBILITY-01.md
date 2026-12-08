# Hash-based feasibility 01: category 3 and 5 hash-based signature verification in the EVM

Status: research record, published for independent review. Roadmap items R-23 and R-24. Research and engineering,
not audit preparation: nothing here is an audit, a certification or a professional review, and no source cited here
has endorsed this work. No parameter set, signature combiner or cryptographic primitive is defined here, no
authorization profile is selected, and the target security category is not lowered anywhere to fit a transaction.

Generated tables: `research/hash-based-feasibility-01-results.md` (rendered from the sealed package by
`tools/hbf_report.py`; every measured or derived figure in this record is in those tables, in the accepted package of
diverse authorization 01, or in a named source).

## Scope and limitations in brief

- **Read:** the NIST draft that adds SLH-DSA parameter sets with a lower signature limit, the public comments on it,
  the Ethereum proposals that bear on native hashing, native verification and proof-based verification, and the
  published material listed in section 2.
- **Measured, on a local simulated EVM:** the gas of the hash functions of the SLH-DSA verifier measured by diverse
  authorization 01, one call at a time, and the gas, size and correctness of four published SHA-512 implementations.
- **Derived:** how much of each sealed verification is SHA-512, and what a verification would cost under stated
  assumptions, for the six SHA2 parameter sets of FIPS 205 and the three SHA2 sets of the draft.
- **Not measured, not claimed:** any verifier of the draft's parameter sets (none was found, and the verifier
  measured cannot verify them); the security of any scheme, proof system or route; fees on any network; the SHAKE
  parameter sets; signing; side channels.
- **A derived figure is not a measurement.** Every figure for a draft parameter set is arithmetic on counts and on
  per-call costs measured for other sets. It is labelled, given as a range, and may be wrong in ways section 4.6
  names.
- **A draft may change.** NIST SP 800-230 is an initial public draft. Its parameter sets, its conditions of use and
  its hash functions are as the draft states them on the day it was read.

Labels used below: **Draft standard**, **Normative**, **Specification** (an Ethereum proposal, with its status),
**Published claim** (a statement by its authors, not checked here), **Measured**, **Derived**, **Unresolved**.

## 1. Questions

1. What does NIST SP 800-230 specify, what is its status, and does it suit a Vault recovery credential that signs
   rarely?
2. How much of the SLH-DSA verification cost measured by diverse authorization 01 is SHA-512?
3. What do published SHA-512 implementations for the EVM cost, how large are they, and what follows against the
   limits of a transaction?
4. Which other routes are published (native hashing or verification, proof-based verification, others), and what
   does each add in trust assumptions, proof-system security, failure domains and operational dependencies?
5. Which routes are compatible with authorization over the whole message and with an independent verifier?

Two terms, as this record uses them. **Full-message authorization** is the rule of authorization message format 1:
the signature is over the whole message, never a digest of it. Constraint SM-C2 is a weaker rule beside it: no digest
shorter than twice the parameter set's strength is signed in place of a message, and a profile that signs a 32-byte
digest is documented as category 2 for chosen content. **Independent verifier** is this record's reading, not a definition found
in the repository: the contract that enforces an authorization reaches its own verdict from the message, the public
key and the signature, by a computation anyone can repeat, and depends on no other party's statement (a prover, an
aggregator, a challenger) to reach it. Whether the profile owner means more than that is open (U-9).

## 2. Sources

The full list, with retrieval status and the SHA-512 of each copy read, is in the package (`inputs/sources.json`) and
in `research/SOURCES.md`. Every copy was retrieved on 8 December 2026 (UTC).

| Source | Class | What it contributes |
| --- | --- | --- |
| NIST SP 800-230, initial public draft (April 2026), with its publication page and news item | draft standard | six additional SLH-DSA parameter sets, a limit of 2^24 signatures per key, the conditions of use; comment period 13 April to 12 June 2026, closed |
| NIST pqc-forum: the call for comments and the thread of public comments (April to July 2026); Ericsson's comments (4 May 2026) | public comment | the comment of NSA Cybersecurity on the draft; requests that the final text state the hash functions and the security up to the limit; a commenter's figures for use beyond the limit |
| NIST FIPS 205 (2024) | normative | Table 2; section 11.2 (which hash function each function of a SHA2 set uses); the bound of 2^64 signatures; footnote 20 on SP 800-230; section 11 on message-bound signatures |
| NIST FIPS 180-4 (2015) | normative | the block size and padding of SHA-512 |
| NIST IR 8547 (October 2026), Table 3 | guidance | the security categories of the SLH-DSA, LMS, HSS, XMSS and XMSS^MT parameter sets |
| NIST SP 800-208 (October 2020) | normative | the conditions attached to the stateful schemes LMS and XMSS |
| EIP-7825, EIP-170, EIP-3860, EIP-7623 (all Final) | specification | the per-transaction gas cap, the code size limits and the calldata floor in force |
| EIP-7773 (Glamsterdam, Last Call) and EIP-8081 (Hegota, Draft), with EIP-7723, EIP-7954, EIP-7976, EIP-7904 | specification | which proposals are scheduled, considered or declined for the next two upgrades; the limits scheduled to change |
| EIP-8141, Frame Transaction (Draft) | specification | the hash-based verifier the protocol would run itself (leanSPHINCS), and the rules for contract verifiers |
| EIP-8288, In-mempool signature and proof aggregation (Draft) | specification | the proposed proof-based route and the trust assumptions it states |
| EIP-8051 and EIP-8355 (ML-DSA precompiles, Draft), EIP-8200 (Draft), EIP-665 (Stagnant), EIP-8310 (Draft); the Ethereum Magicians thread on EIP-8355 | specification; published claim | proposed verification precompiles and their status; the stated case against precompiles; a keystore proposal for stateful keys |
| ethereum/EthLib at `f0e41b61`: the leanSPHINCS and leanVM documents | specification | what leanSPHINCS is, where it departs from FIPS 205, what is claimed and what is not proved |
| ethresear.ch, "SPHINCS minus" (12 June 2026) | published claim | a variant that leaves FIPS 205 to become cheap to verify, with its authors' caveats |
| M.-F. Sie, arXiv:2611.08108 (5 November 2026) | published claim | an LMS/HSS verifier for the EVM and its gas; the statement that no precompile is proposed for SLH-DSA, LMS or XMSS |
| IACR ePrint 2025/091 (poqeth), 2024/018, 2022/1725, 2026/2626 | published claim | abstracts only |
| Kobeissi (Symbolic Software), Post-Quantum Migration Playbook v0.3 (2 December 2026) | published claim | when it suggests SLH-DSA; its summary of what CNSA 2.0 specifies for signatures |
| zkSecurity, "Post-Confusion" (1 December 2026) | published claim | what is and is not assured for hash-based proof systems |
| Trail of Bits, post of 15 August 2024 | published claim | the use cases it names for SLH-DSA |
| skalenetwork/slhdsa-solidity at `30b9d8bd`; get-smooth/crypto-lib at `5d261bd3`; base/nitro-validator at `0ea0d123`; rarimo/passport-contracts at `49a66b38`; rdubois-crypto/FreshCryptoLib at `b1bf47c4` (all MIT) | software | the SHA-512 implementations read; the first four were measured |

Not read: NSA's CNSA 2.0 questions and answers and its algorithms advisory. The site refuses a scripted request; the
questions and answers open in a browser (31 pages), where only the first page was seen. Nothing is quoted from either.
NSA's position enters this record through its own public comment on the draft (section 4.1). Four IACR papers are
cited from their abstracts only: the paper files were refused. zkSecurity's and Trail of Bits' publication indexes
were searched for work on verifying hash-based signatures through proofs or on the soundness of such proof systems;
beyond the posts listed, none was found.

## 3. Method

### 3.1 The verifier's own hash functions, one call at a time

`evm/src/hbf.mjs` reuses the harness of verifier economics 01 and diverse authorization 01: the same simulated EVM,
the same verified compiler, the same pinned verifier (skalenetwork/slhdsa-solidity, unmodified, 11 files compared
with their pinned SHA-512). A probe (`evm/probe/HbfPrimitives.sol`) calls the library's own `F`, `H` and `T` of FIPS
205 section 11.2 in a loop and reports the gas of the loop. For each of the six SHA2 parameter sets the loop is run
for several lengths; a per-call figure is kept only when all readings differ by the same whole number of gas per
call. It includes the probe's loop step. Every output is compared with the formula of FIPS 205 computed outside the
EVM with Node's SHA-256 and SHA-512.

### 3.2 SHA-512 of whole messages, by published implementation

Four published implementations, each pinned to one commit and to the SHA-512 of every file read
(`evm/sha512-upstream.lock.json`, 11 files), each behind a probe with one entry point: the measured verifier's own, and
those of get-smooth/crypto-lib, base/nitro-validator and rarimo/passport-contracts. A fifth, FreshCryptoLib, is read
and not measured: its header says the work is "still WIP, not working yet". Each probe is compiled twice with the
verifier's pinned compiler: with the verifier's own settings (the IR pipeline) and with the same settings on the
legacy pipeline. Each is run on 11 message lengths around the padding boundaries of SHA-512 and on a ladder of whole
blocks. A reading carries gas only when its digest equals the SHA-512 of the same bytes computed outside the EVM.

Three simulated networks are used: the rules in force, with the per-transaction gas cap; the rules before the cap,
with a larger block; and the latter without the contract size limits, for code that the limits in force refuse to
deploy. A reading taken on the first two must agree. A figure from the third belongs to code that cannot be deployed
today and is labelled so.

### 3.3 Splitting the sealed verifications

Whole verifications are not measured again. They are read from the sealed package of diverse authorization 01,
which stays as it is. `python -m walletwall_quantum.hbf analyze` counts the hash calls of one verification from the
parameter set (FIPS 205 Algorithms 8, 11, 13, 17 and 20) and multiplies them by the per-call costs of 3.1. One
compression costs more inside the verifier's own build than in a probe contract of its own, so the cost in context
is fitted from the verifier's own `H` and `T` readings, as a fixed part per call plus a cost per block; the
difference to the probe's figure is carried as a context penalty. The number of `F` calls depends on the signature;
its expectation over uniform digits is used, computed exactly, with its range. What the hash calls do not explain is
reported as a remainder. A second reading comes from the sealed package alone: its 34 well-formed cases per set have
messages of many lengths, and the slope of their gas over the number of blocks of the message hash is fitted.

### 3.4 Derived costs

Parameter sets are read from `experiments/hbf01/parameter-sets.json`, which copies FIPS 205 Table 2 and Table 1 of
the draft. A row is refused unless its stated signature size, key size and digest length follow from its other values
by the formulas of FIPS 205 section 11; that is what ties a transcribed row to its table. Costs are then derived in
two different ways, and every row of the tables says which.

- **A set that was measured is not modelled.** A what-if for it starts from its sealed transaction and exchanges the
  cost of its SHA-512 compressions, nothing else. A compression that was only measured in a probe of its own is
  priced as a range, from its probe figure to that figure plus the context penalty.
- **A set that was not measured is priced from its counts**, between two stated bounds on what a verification
  costs beyond its hash calls. The low end takes the smallest remainder per expected `F` call seen on the measured
  sets. The high end takes the whole remainder of the measured set with the same n and the smallest signature, which
  has more tree layers, more chains and more signature bytes. The high end is an assumption, not a result.

The counting is checked out of sample on the six measured sets, each predicted from the other five. That checks sets
of the FIPS 205 shape only.

### 3.5 Controls

- Known answers: every digest and every `F`, `H` and `T` output is compared with an independent computation (CR-C2).
- A gas figure without a correct output is refused at three places: the measurement, the analysis and the package
  assembly.
- Twenty deliberate changes to the new code are each caught by the test written for that behaviour (results,
  section 7).
- Every record is produced twice in separate processes and compared byte for byte.

## 4. Findings

### 4.1 SP 800-230 is a draft with a closed comment period, and it specifies six sets limited to 2^24 signatures (Draft standard)

**Status.** The document is an initial public draft dated April 2026, by Quynh Dang and Dustin Moody. Its
publication page gives the comment period as 13 April to 12 June 2026 and marks it closed. On 1 July 2026 NIST wrote
on its forum that the comments received had been posted. No final publication was found on 8 December 2026, and no
date for one was found in what was read. FIPS 205, footnote 20, already points to it for additional parameter sets
that sign fewer messages.

**Content.** The draft specifies six parameter sets as an extension of FIPS 205: one SHA2 and one SHAKE set at each
of security categories 1, 3 and 5. The values of its Table 1, for the SHA2 sets, beside the smallest-signature sets
of FIPS 205 at the same category:

| Set | Source | Category | n | h | d | h' | a | k | lg_w | Signature bytes | Signatures per key |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| SLH-DSA-SHA2-128s | FIPS 205 | 1 | 16 | 63 | 7 | 9 | 12 | 14 | 4 | 7,856 | 2^64 |
| SLH-DSA-SHA2-128-24 | draft | 1 | 16 | 22 | 1 | 22 | 24 | 6 | 2 | 3,856 | 2^24 |
| SLH-DSA-SHA2-192s | FIPS 205 | 3 | 24 | 63 | 7 | 9 | 14 | 17 | 4 | 16,224 | 2^64 |
| SLH-DSA-SHA2-192-24 | draft | 3 | 24 | 21 | 1 | 21 | 25 | 9 | 3 | 7,752 | 2^24 |
| SLH-DSA-SHA2-256s | FIPS 205 | 5 | 32 | 64 | 8 | 8 | 14 | 22 | 4 | 29,792 | 2^64 |
| SLH-DSA-SHA2-256-24 | draft | 5 | 32 | 21 | 1 | 21 | 25 | 12 | 2 | 14,944 | 2^24 |

The three draft signature sizes follow from the draft's other values by the size formula of FIPS 205, as do the six
of FIPS 205 (checked by the tests of this study). Every draft set has a single tree (d = 1) and a Winternitz
parameter below that of FIPS 205.

**Conditions of use.** The abstract says the "sets are not approved for general-purpose use". The draft names the
intended uses as signing software, firmware and digital certificates, states that signing is slower than with the
FIPS 205 sets, and makes the limit a requirement on the operator: users must perform a rigorous and complete
evaluation, which should account for the number of devices that share a key, how fast each can sign, how often
signatures are made and the life of the key, and where the limit cannot be guaranteed the sets "must not be used". It
allows an implementation to cache part or all of the tree and says that this does not affect the security
properties. Ericsson's comment observes that caching raises the speed of signing and so bears on guaranteeing the
limit.

**What the draft does not say.** It does not restate which hash function each function uses: it extends section 11
of FIPS 205, and one public comment asks NIST to state the mapping. This study assumes the mapping of FIPS 205
section 11.2 for the same n, and says so wherever a draft set is priced. It does not say what happens to security
beyond the limit. On that the public comments disagree. NSA's comment says "any overuse will immediately lead to a
security degradation". Chris Fenner, replying to it on 24 June 2026, says the sets were chosen partly for having a
cushion and gives figures for the category 3 set (128 bits at 2^31.75 signatures, 112 bits at 2^33.5, 80 bits at
2^37), noting that the draft itself does not mention the matter. Those figures are a commenter's and were not checked
here; NIST has stated neither position.

**NSA on the draft (Public comment).** NSA's comment to NIST, posted to the forum on 16 June 2026, says: "As ML-DSA
and stateful hash-based signatures are contained in CNSA, we do not have a use case for SLH-DSA." It adds that the
proposed sets "carry risk involving state", and states its concern: "Our main concerns revolve around the
enforcement of the signature limit." It suggests weaker forms of the restrictions of SP 800-208, for example use in
physical modules or no export of keys except for a secure backup, and asks that the paragraph on caching be removed.

### 4.2 A rarely used recovery credential sits far below the limit; whether it is an intended use is open (Derived, Unresolved)

Derived, from the draft's text and not stated by it for this case:

- **The limit is not the binding quantity.** 2^24 is 16,777,216 signatures. A credential that signed once a day
  would need about 45,900 years to reach it. What the draft asks for is an argument that the limit cannot be
  exceeded, and that argument is about every place the key can sign from, not about intent.
- **No counter to keep, but a total to bound.** Unlike a stateful scheme, the signer keeps no index whose repetition
  breaks the key, so restoring such a key from a backup does not by itself harm it. The obligation is a ceiling on
  total use. NSA's comment reads that ceiling as a risk of its own kind ("carry risk involving state"): a key that
  several devices or copies can sign with must have its use bounded across all of them.
- **Sign rarely, verify at a cost that matters.** The draft trades slower signing for smaller signatures and faster
  verification. That is the direction an on-chain verifier wants. Trail of Bits describes SLH-DSA as "most
  appropriate for use cases with infrequent messages and long-lived keys, such as firmware signing".

Open:

- The draft does not list authorization or recovery credentials among its uses, and it is not approved for
  general-purpose use. Whether a recovery credential is within the approved use is NIST's to say, and the final text
  may add conditions; NSA has asked for some (U-1).
- Signing time on the devices that would hold such a credential was not measured, and no implementation of the
  draft sets was run here (U-2).
- What FIPS 205 says SLH-DSA lacks in message-bound signatures (diverse authorization 01, section 4.6) is not
  addressed by the draft and was not re-examined for its sets (U-3).

### 4.3 The draft halves the signature and keeps about 70 percent of the SHA-512 work (Derived)

FIPS 205 section 11.2.2 uses SHA-512 for `H`, `T` and the message hash of the category 3 and 5 SHA2 sets, and
SHA-256 for `F`. Counted for one verification of the authorization-sized message (results, section 5):

| | 192s | 192-24 (draft) | 256s | 256-24 (draft) |
| --- | --- | --- | --- | --- |
| Signature bytes | 16,224 | 7,752 | 29,792 | 14,944 |
| `H` calls | 301 | 246 | 372 | 321 |
| `F` calls, expected | 2750.2 | 244.0 | 4069.4 | 212.0 |
| SHA-512 compressions, seed state saved | 382 | 268 | 530 | 367 |

The draft removes six or seven of the tree layers and with them most `F` calls, which are the cheap ones in the EVM.
Its forest of few-time trees is taller (a = 25 against 14), so the `H` calls, which are the expensive ones, fall by
less than a fifth. Signature bytes and verification gas are different quantities.

### 4.4 SHA-512 compressions are 81 to 89 percent of the measured category 3 and 5 verifications (Measured, Derived)

Measured, per call in the pinned verifier (results, section 3): `F` costs 460 gas in every set. `H` costs 742 gas
where it uses the SHA-256 precompile (n = 16) and 62,928 gas where it uses SHA-512 in contract code (n = 24 and 32):
84.8 times as much.

Derived from those readings: the `H` and `T` calls of the SHA-512 sets lie on one line, 1,295 gas per call plus
61,662 gas per block, and no reading is further than 30 gas from it. One compression therefore costs 61,662 gas
inside the verifier's build. The same source in a probe contract of its own reads 59,806 (section 4.5): 1,856 less.
The same code costs differently in different contracts, and a figure from a probe is the lower reading.

Derived, by counting calls (results, section 4):

| Set | Category | Measured gas (sealed) | Gas of the SHA-512 compressions | Share, percent |
| --- | --- | --- | --- | --- |
| SLH-DSA-SHA2-192s | 3 | 26,535,771 | 23,554,798 | 88.8 |
| SLH-DSA-SHA2-192f | 3 | 43,081,963 | 34,777,241 | 80.7 |
| SLH-DSA-SHA2-256s | 5 | 37,124,866 | 32,680,741 | 88.0 |
| SLH-DSA-SHA2-256f | 5 | 52,167,508 | 43,594,875 | 83.6 |

This answers what diverse authorization 01 left open (its U-6): the hash function is the cost. The rest is the fixed
part of the `H` and `T` calls, `F` through the precompile, and a remainder of 451.1 to 513.5 gas per expected `F`
call for loops, address arithmetic and copies.

The sealed data agree without the probe. Across the 34 well-formed sealed cases of each set the gas rises by 60,391
to 62,238 per block of the message hash. That slope also carries the copies of a longer message, so it is not a
reading of one compression, but it sits where the in-context figure says it should. So in these sets each further
128 bytes of message cost about as much as one tree node: verifying a whole message, as full-message authorization
requires, is priced by the byte at roughly 470 to 490 gas in these sets. The category 1 sets hash the message with
the SHA-256 precompile; what that costs per byte was not isolated here.

### 4.5 Published SHA-512 implementations differ by a factor of nine, and one of them by a factor of sixteen with the compiler (Measured)

Each implementation is measured in a probe contract of its own; inside a verifier a compression costs somewhat more
(section 4.4).

Gas per further 128-byte block, runtime size of the probe, and whether it deploys under the limit in force (results,
section 2):

| Implementation | Compiler pipeline | Gas per block | Runtime bytes | Deployable |
| --- | --- | --- | --- | --- |
| the measured verifier's own | IR | 59,806 | 2,085 | yes |
| the measured verifier's own | legacy | 76,066 | 2,198 | yes |
| get-smooth/crypto-lib | legacy | 42,122 to 42,131 | 3,274 | yes |
| get-smooth/crypto-lib | IR | 663,483 to 663,493 | 37,004 | no |
| base/nitro-validator | legacy | 270,516 to 270,517 | 4,456 | yes |
| rarimo/passport-contracts | IR | 234,553 to 234,587 | 3,989 | yes |
| rarimo/passport-contracts | legacy | 372,911 to 372,945 | 4,106 | yes |

Every digest of every measured build was correct. base/nitro-validator does not compile under the IR pipeline.

- **The cheapest measured is 30 percent below the verifier's own**, each in a probe, at 42,122 gas per block: crypto-lib, on the
  legacy pipeline. On the IR pipeline the same source costs 663,483 gas per block and grows to 37,004 bytes, which
  the 24,576-byte limit refuses. Why was not diagnosed here. The verifier's author reports a similar sensitivity
  in its own source: "A plain loop on purpose: unrolling the rounds made the IR pipeline spill the" working variables
  to memory. A gas figure for SHA-512 in the EVM belongs to a source, a compiler and its settings together.
- **Written in assembly or not.** The two implementations in assembly cost 42,122 and 59,806 gas per block at their
  best; the two in high-level Solidity cost 234,553 and 270,516.
- **A saved state is worth as much as a cheaper compression.** Every `H` and `T` of the category 3 and 5 sets
  starts with one whole block that depends only on the key. The measured verifier computes it once and resumes from
  it, which its source calls the one thing a precompile could not offer: "a state that can be saved after a block
  and resumed". The cheapest implementation hashes a whole message and offers no such state. Used as published it
  would spend two blocks on every `H`: 86,816 gas by its own readings (44,694 for one block and 42,122 for the
  next), before any cost of the call around it, against the verifier's 62,928.

### 4.6 With published code no category 3 or 5 set fits one transaction; the draft's category 3 set lands just above the cap (Derived)

Only the first column of the first two rows is a measurement. Transaction gas for the authorization-sized message,
in millions, with the percentage of the cap of 16,777,216 gas (results, section 6):

| Set | Category | The measured verifier's costs | Cheapest measured compression with a saved state | Cheapest measured as published | SHA-512 at the SHA-256 path's price |
| --- | --- | --- | --- | --- | --- |
| 192s | 3 | 26.8, measured (160 percent) | 19.4 to 20.1 (115 to 120) | 32.3 to 33.6 (193 to 200) | 3.1 (18.5) |
| 256s | 5 | 37.6, measured (224 percent) | 27.3 to 28.2 (163 to 168) | 43.3 to 45.0 (258 to 268) | 4.7 (28.3) |
| 192-24 (draft) | 3 | 17.2 to 18.4 (103 to 110) | 12.0 to 13.7 (71 to 82) | 22.4 to 24.6 (133 to 146) | 0.6 to 1.8 (3 to 11) |
| 256-24 (draft) | 5 | 23.5 to 25.5 (140 to 152) | 16.3 to 19.0 (97 to 113) | 29.9 to 33.2 (178 to 198) | 0.7 to 2.7 (4 to 16) |

What the four columns assume, and what exists:

1. **The measured verifier's costs.** For the FIPS 205 sets this is the sealed measurement. For the draft sets it is
   a verifier of the same design that does not exist: the measured one fixes lg_w = 4 and cannot verify them.
2. **The cheapest measured compression, with a saved seed state.** No published code combines the two. The
   compression is priced from its probe figure, 42,131 gas, to that figure plus the context penalty, 43,987.
3. **The cheapest measured implementation as published**, with its whole-message interface. This is what could be
   assembled from published parts, and it costs more than the measured verifier.
4. **SHA-512 at the gas measured for the SHA-256 path.** A hypothetical native SHA-512. No such precompile is
   proposed (section 4.8).

Read across. With published code, no category 3 or 5 set fits one transaction. A category 3 verification of the
draft's set, by a verifier of the measured design, would land 3 to 10 percent above the cap; with a cheaper
compression and a saved state, which nobody has published, it would fit. For the draft's category 5 set even that
combination is not settled: its range straddles the cap. A native SHA-512 would bring every set far below it.

The gas per SHA-512 compression at which a verification with a saved state would meet the cap (results, section 6).
Measured for comparison: 61,662 in the verifier's own build, 59,806 for the same source in a probe, 42,131 for the
cheapest in a probe.

| Set | Category | SHA-512 compressions | Break-even gas per compression |
| --- | --- | --- | --- |
| 192s | 3 | 382 | 35,384 |
| 256s | 5 | 530 | 22,340 |
| 192-24 (draft) | 3 | 268 | 55,487 to 60,027 |
| 256-24 (draft) | 5 | 367 | 37,902 to 43,349 |

**How far to trust the draft rows.** The figures for the two FIPS 205 sets rest on their measurements. The figures
for the draft sets rest on counts and on two bounds for what a verification costs beyond its hash calls (section
3.4). The low end assumes that cost scales with the `F` calls as it does on the measured sets; a draft set has one
tree layer and short chains, where costs that do not scale that way weigh more, so the low end is likely too low.
The high end assumes that a draft set cannot cost more in that respect than the measured set of the same n with the
smallest signature; that is plausible and unproved. Out of sample, the counting reproduces four of the six measured
transactions inside its range and misses the other two by 0.3 percent each (results, section 4.1), but those are all
sets of the FIPS 205 shape. Whether a verifier written for the draft's category 3 set would fit one transaction is
not settled here (U-4): the range begins 3 percent above the cap, and a design made for that set could differ from
the one measured.

### 4.7 Limits of a transaction and of a contract (Specification)

- **Gas.** EIP-7825 (Final) caps one transaction at 16,777,216 gas. EIP-8141 keeps the same cap for a frame
  transaction.
- **Code size.** EIP-170 (Final) limits deployed code to 24,576 bytes. The whole measured verifier is 7,051 bytes
  (diverse authorization 01, sealed); its SHA-512 alone, behind a probe, is 2,085. Size is not what stops the
  FIPS 205 sets. EIP-7954, scheduled for Glamsterdam and in Last Call, would raise the limit to 65,536 bytes; the one
  build that exceeds the limit today is also the most expensive measured. EIP-8141 holds a contract verifier to the
  same size limit and says of it that "a scheme that does not fit belongs in a protocol verifier".
- **Calldata.** The floor of EIP-7623 (Final) does not bind a verification of millions of gas. EIP-7976, scheduled
  for Glamsterdam, raises the floor to 64 gas per byte, which for a 7,752-byte signature is about half a million gas
  and still below the execution cost of any route measured here. Neither was measured under the scheduled rules: the
  harness runs the rules in force.
- **Validation in the public mempool.** EIP-8141 sets `MAX_VERIFY_GAS` to 100,000 for the validation part of a
  frame transaction in the public mempool. A frame transaction whose validation runs a contract verifier costing
  millions of gas is, in the proposal's words about a comparable case, "valid but not eligible for the public
  mempool".

### 4.8 Native routes: nothing is proposed for SHA-512 or SLH-DSA, and the protocol's own hash-based verifier is another scheme (Specification, Published claim)

- **Native hashing.** No proposal for a SHA-512 precompile was found. A keyword search of the proposal repository
  on 8 December 2026 found none, which is not proof of absence. The one earlier proposal found whose verification
  needs SHA-512 is EIP-665 (Ed25519, 2018), and it is Stagnant.
- **Native verification.** A November 2026 paper states that "no precompile has been proposed for SLH-DSA, LMS or
  XMSS". The proposed verification precompiles are for ML-DSA: EIP-8051 (one parameter set, a 32-byte message) and
  EIP-8355 (three parameter sets, the whole message). EIP-8355 is listed as declined for the Hegota upgrade.
- **A stated case against precompiles.** EIP-8200 (Draft) proposes to replace three existing ones with EVM code
  because "Ethereum's precompiles impose ongoing maintenance costs and increase the risk of consensus bugs across
  client implementations." It is itself listed as declined for Hegota, so it shows an argument that is being made,
  not a decision.
- **What the protocol would verify itself.** EIP-8141, scheduled for Hegota and still a Draft, defines three
  protocol verifiers, one of them hash-based: leanSPHINCS, at 13,200 gas for a 7,740-byte signature. Its
  specification describes it as SLH-DSA on Keccak-256 with stated departures: "Where leanSPHINCS departs from
  FIPS 205, the file says so." The hash is Keccak-256 truncated to 16 bytes, the message is 32 bytes, a key signs at
  most 2^30 messages, and the security statement is "127 bits of classical security". Its documents describe it as
  post-quantum; the only quantified security statement found is the classical one, and no NIST category is claimed
  for it.

Derived: a hash of 16 bytes is the size FIPS 205 uses at category 1. leanSPHINCS is not a category 3 or 5 route, is
not a NIST parameter set, and takes a 32-byte value where full-message authorization needs the message. The same
holds for the forum proposal "SPHINCS minus", whose authors say it "is non-standard: keccak256 instead of SHAKE256
(breaks FIPS 205)".

### 4.9 Proof-based routes replace the verifier's computation with trust in a proof system (Specification, Published claim, Derived)

- **What is proposed.** EIP-8288 (Draft) lets a transaction declare a signature or a proof as a dependency and
  requires one recursive proof per block that covers all of them. For schemes other than leanSPHINCS it says users
  must verify them in the clear or "wrap them client-side in a STARK". The scheme identifier for such wrapped proofs
  is reserved and invalid until defined. The dependency carries a 32-byte value, not a message.
- **What it rests on, in its own words.** Its trust assumptions are the soundness of the circuits, of the hash used
  for the dependency digest, and of recursion: a proof of a proof must be sound, of which it says "This is widely
  believed to be true". The proposal relies on Lean Ethereum tooling and mentions its proof virtual machine, leanVM.
  That machine's own document, in the repository EIP-8141 cites for leanSPHINCS, describes itself as unfinished:
  "none of the theorems it names is proved yet", and "Security against a quantum adversary is out of scope." Its
  stated soundness bound has a leading term of about 2^-125 per query, which the document itself works out as about
  2^-61 for 2^64 queries, against a classical adversary. That this is the proof system the proposal would use is
  this record's reading of the two documents.
- **Cost outside aggregation.** The same proposal says that a hash-based proof is over 128 kB and that "a STARK
  will take many millions of gas to verify".
- **Vendor research.** zkSecurity notes that "STARKs in their current form are not guaranteed by Minicrypt alone":
  they rest on the collision resistance of a hash function and on a Fiat-Shamir transform analysed in the random
  oracle model.
- **Optimistic verification.** The poqeth abstract reports that "the Naysayer verification mode is generally the
  cheapest, at the cost of additional trust assumptions."

Derived. A proof-based route changes what the enforcing contract knows. It no longer computes that the signature is
valid; it accepts that someone proved a program accepted it. The authorization is then no stronger than the weakest
of the signature, the proof system's soundness, the correctness of the circuit that encodes verification, and the
verifier of the proof. No source read claims a proof system whose soundness matches category 3 or 5, and the one
specification read puts quantum adversaries out of scope. On the evidence read, a proof-based route is not shown to
preserve category-matched security, and it adds a prover as an operational dependency: without a proof there is no
verdict. An optimistic route adds a challenger and a waiting period instead.

### 4.10 Other published approaches (Normative, Published claim, Derived)

- **Stateful hash-based signatures.** NIST IR 8547 lists LMS, HSS, XMSS and XMSS^MT at category 3 with 192-bit
  hashes and at category 5 with 256-bit hashes, and they use SHA-256, which the EVM has natively. One paper reports
  a standard-compliant verifier in Solidity: "Our standard-compliant LMS verifier costs about 0.27 million gas"
  on average, for a tree of 2^10 signatures with 256-bit hashes; its worst case is 429,900 gas, and the paper says a
  two-level tree doubles the cost. Those figures were not reproduced here: the paper names a repository, its licence
  was not established, and its authors call the code experimental and unaudited. It is the only published route
  found that puts a standardized category 3 or 5 hash-based verification inside one transaction. Its price is state.
  SP 800-208 says such "HBS schemes are not suitable for general use because they require careful state management
  that" is often difficult to assure, and requires key and signature generation in hardware modules that do not
  export keys, even in encrypted form. A recent keystore proposal for Ethereum's consensus keys puts the hazard
  plainly: "an XMSS key is destroyed by leaf reuse". Derived, and an assumption about how a recovery credential is
  kept: if it is kept as a backup that can be restored, restoring it can repeat a leaf, and SP 800-208 does not
  permit that kind of backup in the first place. Whether a recovery credential can live under those conditions is a
  question for the profile owner. The Symbolic Software playbook, summarising CNSA 2.0, reports that it specifies LMS
  or "XMSS for software/firmware signing where statefulness is acceptable."
- **Variants that leave the standard.** Section 4.8.
- **One verification over several transactions.** No published design was found in the sources read. It would carry
  partial verification state on chain between transactions. Not assessed (U-6).

### 4.11 Which routes keep full-message authorization and an independent verifier (Derived)

An assessment against the two terms of section 1. It ranks nothing and selects nothing.

| Route | Category 3 or 5 hash-based security | Whole message verified | Independent verifier | State of the route |
| --- | --- | --- | --- | --- |
| FIPS 205 SHA2 sets, contract verifier | yes | yes | yes | measured: 1.60 to 3.16 times the cap (diverse authorization 01) |
| SP 800-230 draft sets, contract verifier | yes, if finalized as drafted | yes | yes | draft; no verifier exists; derived: category 3 just above the cap, category 5 well above it |
| The same with a cheaper SHA-512 in contract code | yes | yes | yes | cheapest measured is 30 percent lower and lacks a saved state; not enough for FIPS 205 sets |
| Native SHA-512 | yes | yes | yes | not proposed; derived: every set would fit |
| Native SLH-DSA verification | yes | depends on its interface | yes | not proposed |
| Protocol verifier leanSPHINCS (EIP-8141) | no: 16-byte hash, not a NIST set | no: a 32-byte value | yes while every node verifies the signature itself; no once an aggregate proof stands in for it (EIP-8288) | Draft, scheduled for Hegota |
| Signature wrapped in a proof (EIP-8288 or a contract proof verifier) | no better than the proof system; none read is category-matched | not as proposed: a 32-byte value | no: depends on a prover and on proof soundness | Draft; the wrapped-proof scheme is reserved |
| Optimistic verification | as the scheme, if challenged | not established (abstract only) | no: depends on a challenger and a window | published research |
| Stateful LMS or HSS, contract verifier | yes (IR 8547) | yes | yes | published at about 0.27 million gas on average for one tree of 2^10 signatures, not measured here; stateful, under the conditions of SP 800-208 |

On the reading of section 1, the routes that keep category-matched security, the whole message and an independent
verifier together are verifiers of standardized hash-based schemes: in contract code, or with a native hash or a
native verification that nobody has proposed. Among those that exist, the stateless ones do not fit one transaction
with published code, and the stateful one fits, on its published figures, at the cost of state.

### 4.12 What each route adds in trust, failure and operation (Derived)

Read from the specifications and records named above; nothing in this table was tested.

| Route | What must be trusted beyond the signature scheme | How it fails | What it depends on to operate |
| --- | --- | --- | --- |
| Contract verifier with SHA-512 in contract code | the verifier contract and its compiler (third-party code, not stated to be audited) | a verification that runs out of gas gives no verdict, which must never be read as a rejection (diverse authorization 01, section 4.9) | the gas cap; for the draft sets, the holder's enforcement of the signature limit |
| Native SHA-512 or native verification | every client's implementation of the new precompile | a defect is a consensus defect, the cost EIP-8200 cites against precompiles | a network upgrade that nobody has proposed |
| Protocol verifier leanSPHINCS | a scheme outside the NIST standards, with a 16-byte hash and a stated classical security of 127 bits | a signature limit of 2^30 that the protocol does not count | the upgrade that carries EIP-8141; the mempool rules it defines |
| Signature wrapped in a proof | the soundness of the proof system and of recursion, and the correctness of the circuit that encodes verification | a soundness or circuit defect would concern every authorization that relies on the proof system, not one key; without a proof there is no verdict | a prover; proofs of over 128 kB |
| Optimistic verification | that someone honest checks and can challenge in time | an invalid signature stands if nobody challenges within the window | a challenge period before an authorization is final |
| Stateful LMS or HSS, contract verifier | nothing beyond the hash function and the verifier contract | a one-time key used twice allows forgery; a restored copy or a second device can cause it, which is why SP 800-208 forbids exporting the key | state kept as SP 800-208 requires; a number of signatures fixed when the key is made |

## 5. Implications for future authorization profiles

Observations for the owner of profile design. None is a selection or a recommendation, and none changes
authorization message format 1.

1. **The category target and one transaction cannot both be met today with a stateless NIST hash-based signature and
   published code.** That is a statement about SHA-512 in contract code, not about SLH-DSA.
2. **The draft changes the margin, not the conclusion.** Its category 3 set would cost about two thirds of the
   FIPS 205 set and land 3 to 10 percent above the cap; its category 5 set stays 40 percent or more above it. Both
   are derived for sets that may change.
3. **Three things would each move a category 3 set under the cap**, and none is in this laboratory's hands: a final
   SP 800-230 with a verifier written for it and a compression cheaper than the one measured; a native SHA-512; a
   higher cap.
4. **Cheaper routes that exist change the security objective.** leanSPHINCS, hash-swapped variants and proof-wrapped
   signatures are cheaper because they use a 16-byte hash, sign a 32-byte value, or move verification to a prover.
   Each is a different claim from the one D-23 preserves.
5. **A stateful scheme is the one standardized route found that fits, and it brings the conditions of SP 800-208
   with it.** Whether a recovery credential can be kept under them is not settled here. The figure for the route is
   a published claim, not a measurement of this laboratory.
6. **Message length is a cost at categories 3 and 5.** Roughly 470 to 490 gas per message byte in the measured
   verifier. A profile that keeps messages short keeps that term small; a profile that pre-hashes to shorten it gives
   up the whole-message rule of format 1, and under SM-C2 a digest shorter than twice the strength lowers the
   category for chosen content.
7. **A limit of 2^24 signatures is far above what a recovery credential signs**, and it is an obligation the holder
   must be able to argue for every place the key can sign from.

## 6. Guardrails applied

| Id | How it was applied here |
| --- | --- |
| SM-C1 | no profile is defined, so no per-goal floor in bits is stated; section 4.11 states, per route, which component would bound it |
| SM-C2 | every verification priced here is of the whole message; routes that take a 32-byte value are marked, and under SM-C2 such a profile is category 2 for chosen content |
| SM-C3 | not exercised: no commitment is defined |
| SM-C4, SM-C5 | no profile, fallback or dual-signature design is proposed |
| SM-C6 | no category is written as a cost; categories are those the standards assign |
| CR-C1 | the probes are measurement code, not verifiers; the verifier's 240 negative cases stand in the sealed package and are not repeated |
| CR-C2 | every digest and every `F`, `H` and `T` output is compared with a reference computed outside the EVM |
| CR-C3 | no secret key exists in this study; inputs are public derived bytes |
| CR-C4 | twenty single-change controls on the new code, each caught by its intended test |
| CR-C5 | a build that does not compile, a build that cannot be deployed and an implementation that was only read are each reported as such and carry no figure, or a labelled one |
| CR-C6 | every upstream is pinned by commit and file hash; a change of any of them, of the compiler or of the sealed package voids the figures |

## 7. Unresolved

- U-1. Whether an authorization or recovery credential is within the use NIST will approve for the limited-signature
  sets, and under what conditions.
- U-2. Signing time and memory of the draft sets on realistic signers; whether the validated implementations support
  the draft sets. Not tested.
- U-3. Message-bound signatures for the draft sets.
- U-4. Whether a verifier written for the draft's category 3 set fits one transaction. Derived at 103 to 110 percent
  of the cap for a verifier of the measured design, between two bounds of which the upper is an assumption.
- U-5. The final content of SP 800-230: its parameter sets, its hash functions and its conditions may differ from the
  draft.
- U-6. Verification split over several transactions: no published design was found and none was assessed.
- U-7. The LMS verifier's published gas was not reproduced, and its licence was not established.
- U-8. NSA's CNSA 2.0 documents were not read; its position is taken from its public comment on the draft, and what
  CNSA 2.0 specifies for signatures from a vendor's summary of it.
- U-9. What "independent verifier" must mean for a WalletWall profile beyond the reading of section 1.
- U-10. The SHAKE sets. FIPS 205 uses SHAKE256 for every function of those sets, including `F`; the EVM's
  KECCAK256 opcode is not SHAKE256. Not measured.

## 8. Reproduction

```text
git clone https://github.com/skalenetwork/slhdsa-solidity V && git -C V checkout 30b9d8bdeb2cf28a6fb7f8885b83f14b07049dc6
git clone https://github.com/skalenetwork/pq-verifier-interface I && git -C I checkout 6efa8e3eed3d89c301856e3fa8bb74b63eaa9f02
# EXT holds one checkout per SHA-512 upstream, named NAME-COMMIT (evm/src/hbf_upstream.mjs)
cd evm    # after the install path of evm/README.md
node tools/fetch_solc.mjs SOLC_DIR 0.8.37
node src/hbf.mjs --verifier V --interface I --sha512-ext EXT --solc-dir SOLC_DIR --pins slh-upstream.lock.json \
     --sha512-pins sha512-upstream.lock.json --out OUT/evm
cd ..
python -m walletwall_quantum.hbf analyze --package evidence/diverse-authorization-01 --evm OUT/evm \
     --params experiments/hbf01/parameter-sets.json --out OUT
python -I tools/hbf_report.py PACKAGE research/hash-based-feasibility-01-results.md --check
```

The measurement refuses any upstream file that differs from its pin. The whole run takes under a minute.

## 9. Evidence

Package `evidence/hash-based-feasibility-01` (subject `ql-hash-based-feasibility-01`), manifest identity

`9c1db98cc26a9f577bbfa846453f46ecc4189fb4586ed58d3c50115da7c9c42f74153dfdce10cbfc5f287b3ddbb4c6a2fa511d56e6f54295ec0e75e1b2e239d6`

produced from commit `7053bbc9060054552a7d5e0271e513262b5f039b` on Linux (WSL2, x86_64). It holds the four records of the measurement, the
analysis record, the environment, the parameter file, the two pin locks, the compiler verification record, the source
list with the SHA-512 of each copy read, and three verification records: both runs are identical; every deliberate
change to the new code made its intended test fail; the test suites passed at the producing commit. The package
verifies with `wwql evidence check`, its Python twin, GNU `sha512sum -c` and the public WWIP 0.1 verifier. Identity
and integrity only: the package is not signed. The sealed package of diverse authorization 01 is read and not
changed.

## 10. Limitations and non-claims

- This record defines no parameter set, combiner or primitive, recommends no route and selects no profile.
- Gas is gas on a local simulated EVM under the stated rules: not fees. Figures above the cap come from a network
  Ethereum does not run today.
- Every figure for a draft parameter set is derived. No verifier of those sets was run, and the draft may change.
- The SHA-512 implementations are third-party code at one commit, none stated by its authors to be audited. A
  correct digest on the inputs tried is not a correctness claim, and a cost is that of one source under one compiler
  profile.
- Statements about proposals describe their text and status on 8 December 2026. Proposals change.
- Statements labelled as published claims were not checked here.
- Only the SHA2 parameter sets and pure signing are covered.
- Nothing here concerns a real key, a wallet, a network or a production system.
