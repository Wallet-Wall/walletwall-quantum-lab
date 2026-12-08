# Stateful hash feasibility 01: LMS, HSS, XMSS and XMSS^MT as an authorization or recovery credential

Status: research record, published for independent review. Roadmap item R-26. Research and engineering, not audit
preparation: nothing here is an audit, a certification or a professional review, and no source cited here has
endorsed this work. No signature scheme, parameter set, combiner or state-management method is defined here, no
authorization profile is selected, no integration is proposed, and the Vault convergence baseline and authorization
message format 1 are not changed.

Generated tables: `research/stateful-hash-feasibility-01-results.md` (rendered from the sealed package by
`tools/shf_report.py`; every measured or derived figure in this record is in those tables or in a named source).

## Scope and limitations in brief

- **Question.** Can a standardized stateful hash-based signature give a practical category 3 or 5 authorization or
  recovery credential that is independent of the lattice signature beside it?
- **Read:** NIST SP 800-208, RFC 8554, RFC 9858, RFC 8391, RFC 10033, NIST IR 8547 (Table 3), three pages of the
  NSA's CNSA 2.0 questions and answers, ETSI TR 103 692 (in part), and the published material listed in section 2.
- **Measured, on a local simulated EVM:** a published, MIT-licensed LMS and HSS verifier in three versions: gas by
  parameter set, size, what it accepts, rejects and refuses, and what it does when it runs out of gas; the same
  verification function on whole messages; NIST's own LMS verification vectors.
- **Derived:** the cost at the fewest and the most hash-chain steps, at heights that were not measured, and of the
  transaction around it; how many message digests two signatures under one leaf reveal; hash-call counts for XMSS.
- **Not measured, not claimed:** any XMSS or XMSS^MT verifier (none was found for the approved hash functions); the
  SHAKE256 parameter sets; signing, key generation or state keeping on any hardware (none was bought or examined);
  the correctness of the verifier beyond the inputs tried; fees on any network.
- **The answer has two halves that do not meet.** Verification is cheap and fits one transaction with room to spare
  (measured, and derived for the most steps a digest can need). Keeping the signing state is what the standards
  restrict, and the hardware they require was not available to examine. Section 5 keeps the two apart.
- **Synthetic keys only.** Every key, randomizer and message is derived from a public label. A leaf is used twice on
  purpose in three pairs of inputs, to measure what a verifier accepts; no forgery is constructed anywhere.

Labels used below: **Normative** (a standard, or a requirement a specification states), **Specification** (an RFC
that defines a scheme, an IANA registry, or an Ethereum proposal with its status), **Guidance** (NIST IR 8547, NSA,
ETSI, RFC 10033), **Public comment**, **Published claim** (a statement by its authors, not checked unless said),
**Measured**, **Derived**, **Unresolved**.

## 1. Questions and terms

1. Is the published LMS verifier's licence established, and do its published gas figures match a measurement of it?
2. What do verification, signatures, keys and contract code cost and weigh at category 3 and at category 5, and what
   can be checked when a key is admitted?
3. Is whole-message authorization possible?
4. What do one-time-key reuse, rollback, concurrent signing, interrupted signing, device loss and restoration do to
   such a credential, and what do the standards require of hardware?
5. Can a recovery credential stay recoverable under those requirements?
6. Does the scheme add failure domains that several credentials would share?
7. In which senses would such a verifier be independent of another credential's?

**Full-message authorization** is the rule of authorization message format 1: the signature is over the whole
371-byte message, never a digest of it. Constraint SM-C2 is the weaker rule beside it: no digest shorter than twice
the parameter set's strength is signed in place of a message, and a profile that signs a 32-byte digest is documented
as category 2 for chosen content.

**Verifier independence** was an open term of hash-based feasibility 01 (its U-9). This record does not use it as one
property. It is split into five, each assessed on its own in section 4.12 and none implying another:

| Dimension | Two credentials are independent in this sense when |
| --- | --- |
| Credential | no secret, seed, identifier, device, backup or state record of one is shared with, or derived from, the other's |
| Implementation | the code that verifies one shares no source, author or defect with the code that verifies the other |
| Mathematical | no single cryptanalytic result breaks both: they rest on different assumptions and share no primitive |
| Infrastructure | what executes and delivers the verification of one (chain, client, precompile, compiler, limits) is not what the other's uses |
| Operational | the people, procedures and events that can lose or misuse one cannot lose or misuse the other |

## 2. Sources

The full list, with retrieval status and the SHA-512 of each copy read, is in the package (`inputs/sources.json`) and
in `research/SOURCES.md`. Copies were retrieved on 8 December 2026 (UTC).

| Source | Class | What it contributes |
| --- | --- | --- |
| NIST SP 800-208 (October 2020) | normative | the approved parameter sets of LMS, HSS, XMSS and XMSS^MT; the conditions on key generation, signing, hardware and export; the hazards it names |
| RFC 8554 (LMS and HSS), RFC 9858 (the 192-bit and SHAKE256 sets and their type codes), RFC 8391 (XMSS and XMSS^MT) | specification (IRTF, informational) | the algorithms, formats, sizes and formulas |
| RFC 10033 (September 2026), state and backup management | guidance (IETF, informational) | when a stateful scheme may fit; requirements for state handling; a catalogue of approaches and what each costs |
| NIST IR 8547 (October 2026), Table 3 | guidance | the security categories of the stateful schemes by hash function |
| NSA, CNSA 2.0 questions and answers, version 2.2 (October 2026), pages 11 to 13 | guidance | what NSA allows these schemes for, which it prefers, that HSS and XMSS^MT are not allowed in national security systems, and what it asks of signers and of backup |
| NSA's comment on the draft of SP 800-230, posted on NIST's forum on 16 June 2026 | public comment | that stateful hash-based signatures are in CNSA and that NSA has no use case for SLH-DSA |
| ETSI TR 103 692 (November 2021), clauses 6.2, 8.3, 9.3.2 and 9.4 | guidance | state management risks: backup, cloning, several signers, state reservation; smart cards; signing on a user device |
| McGrew and others, state management for hash-based signatures; Groot Bruinderink and Huelsing, two-message attacks | publication (abstracts read) | the failure modes of state; what a second signature under a one-time key does |
| arXiv:2611.08108, version 1, and its repository `Siemingfong/pq-iot-auth` at release v2.3, which that version names | publication, code (MIT) | the measured verifier, its authors' figures and result files, their harness (read, not run), their signer, and the author's declaration on AI assistance |
| The change log of the same repository at the latest commit read (`0926b9cd`), whose first entry is an unreleased v2.10 | published claim | a later regression of the authors; their statements on the RFC test vectors; the contract files at that commit |
| NIST ACVP-Server, LMS signature verification vectors | test vectors | sixteen cases with NIST's expected results |
| `hsslms` 0.1.3 (MIT), `pyhsslms` 2.0.1 (BSD-3-Clause) | code | the signer of the synthetic inputs and the second opinion on every one of them |
| EIP-8310 (Draft), EIP-8450 (Draft), EIP-8530 (Draft) | specification | how Ethereum's own proposals describe consumable keys |
| EIP-170, EIP-2929, EIP-3860, EIP-7623, EIP-7825 | specification | the size limits, the cost of a first and a later account access, the price and floor of calldata, the per-transaction cap |

The change log ties a second version of the paper to release v2.4. That version was not read: the figures compared
here are those of version 1 and of the result files at release v2.3.

One primary NSA document was read only in part and by hand. Every scripted retrieval of the questions and answers
and of the CNSA 2.0 advisory was refused; the questions and answers were opened in a browser and pages 11 to 13 were
transcribed. The advisory was not read (U-12).

## 3. Method

### 3.1 Synthetic inputs made by two published implementations

`tools/shf_vectors.py` drives `hsslms` to generate every key and signature of `experiments/shf01/vector-plan.json` and
asks `pyhsslms` for a second opinion on each. Both libraries' random source is replaced by SHA-512 of a public label
and a counter, so that two runs write the same bytes and every private key is public by construction. The public
keys of the small trees are recomputed by the second library from the same seed. The plan holds valid LMS signatures
for both digest lengths, the four Winternitz parameters and tree heights 5, 10 and 15, under leaves the plan names so
that the authentication paths measured run from no right turn to all of them; messages of nine lengths; HSS
signatures of one and two levels, some made by the library and some composed from LMS signatures in the way SP
800-208 section 7.1 describes; sixty-six negative cases, each one change to a valid input; four signatures made with
a leaf counter set back; and three HSS signatures that a conforming signer would not make (one top leaf certifying
two trees; levels with different hash functions). A valid input must be accepted by both libraries or the tool
stops, and the tool refuses a leaf that was used before except in the cases that exist to use one twice.

### 3.2 The published entry point, with its authors' measuring contract

The verifier is compiled with a verified solc binary of the release its authors state (0.8.28) and with their
settings, and again with the compiler the laboratory's other hash-based measurements use (0.8.37). The authors' own
`Meter` contract, unmodified, reads the gas around one call of the entry point `pk || sig || msg32`. A second
contract of this harness makes the same call and returns what the call gave back, so that the outcome is read from
the returned bytes and not from a flag. Each reading is taken on two simulated networks (the rules in force with the
per-transaction cap, and the rules before it) and must be identical on both. A gas figure is kept only with an
accepted signature: no reading is kept for any other outcome. One direct transaction per valid input with a
32-byte message gives the cost a transaction carries.

The authors' harness (read, not run) differs in two ways that matter when figures are compared. It runs the
EthereumJS VM (version 10.1.3, Osaka rules), and it calls the `Meter` straight through the EVM, outside any
transaction, one call after another on the same state. This harness runs Hardhat's EDR and takes each reading in an
`eth_call` of its own, at whose start the verifier's account is cold. EIP-2929 makes a later access to an account
cheaper than the first, so the two set-ups can read the same verification differently (section 4.3).

### 3.3 The verification function on whole messages

The entry point verifies a 32-byte value. The function behind it takes a message of any length. A probe contract
inherits the published source unchanged and exposes that function with a gas reading around it; it adds no check of
its own. The compiler generates different code for the function inside the probe than inside the published contract,
so figures read through the probe are that build's, and the difference is measured and reported. NIST's sixteen LMS
verification cases, whose messages are 1 to 8,192 bytes, run through it.

### 3.4 What is derived, and by which rule

- **Relations.** For each contract, digest length and Winternitz parameter, gas is fitted as a fixed part per tree
  height, a part per hash-chain step and a part per level of the authentication path that puts the sibling on the
  left. A relation is fitted only with at least one reading to spare, and used only if every reading lies on it to
  the gas unit. What it gives at a step count no signature was measured at, the fewest and the most among them, is
  derived. The steps and the right turns of each input are computed outside the EVM, in two languages, from the
  signature bytes.
- **Step counts.** The number of steps over a random digest is computed exactly, by convolution, not sampled. It also
  gives the step counts that are possible at all: for w = 4 a verification walks a multiple of 15 steps, and not
  every multiple (285, 540 and 795 are impossible with n = 32).
- **Unmeasured heights.** Their fixed part continues the measured increments of w = 4, and only for a w whose five
  levels cost exactly what those of w = 4 cost. Such rows are labelled derived and carry no transaction.
- **Published figures** are compared with the relations and never fitted to. A published single reading is tested
  against every possible reading of the relation: a possible step count, a whole number of right turns, cold or warm.
  The authors' own range of steps marks solutions and removes none.
- **Two signatures under one leaf.** The digests whose signature could be assembled from the two are counted. As a
  control, one signature alone must count exactly one digest.

### 3.5 Controls

Forty single-change controls on the new code, each caught by the test written for that behaviour; an analysis of a
synthetic world that must give back the costs it was built from; the whole pipeline run twice from a clean checkout
with identical bytes, the synthetic inputs included.

## 4. Findings

### 4.1 The standards approve these schemes for a narrow use, and the multi-tree forms less widely still (Normative, Guidance)

SP 800-208 approves LMS, HSS, XMSS and XMSS^MT with SHA-256, SHA-256/192, SHAKE256/256 and SHAKE256/192. NIST IR 8547
lists them at category 3 with the 192-bit functions and at category 5 with the 256-bit ones. SP 800-208 also says
what they are for: "Stateful HBS schemes are not suitable for general use because they require careful state
management that is often difficult to assure", and it names the authentication of firmware updates as an
application that may fit. RFC 10033 says most applications "should use _stateless_ hash-based signature schemes like
SLH-DSA", and states when a stateful one may still fit: "if run time, implementation size, or signature or key sizes
of stateless alternatives are prohibitive, and the specific use case allows a very tight control of the signing
environment, using Stateful HBS may be an appropriate solution". It considers it likely that in many scenarios "it
is only possible to meet the requirements set out in Section 4 when using purpose-designed hardware such as
hardware-security modules".

NSA's answers go the same way and one step further. NSA "allows certain NIST SP 800-208 standardized stateful
hash-based signatures to secure firmware and software and their update processes", prefers "LMS with SHA-256/192",
and on the multi-tree forms: "NSA has only approved LMS and XMSS for use in NSS. The multi-tree algorithms HSS and
XMSSMT are not allowed." Its comment on the draft of SP 800-230 gives the other side: "As ML-DSA and stateful
hash-based signatures are contained in CNSA, we do not have a use case for SLH-DSA."

ETSI finds signing documents on a user's laptop or phone non-suitable, and adds that even where SP 800-208 need not
be met, "state management on a user device is difficult." Among applications that do not conform to SP 800-208 it
names PKI-enabled smart cards as "potentially suitable", with a warning: "there is an increased risk of insecure
state index reuse if one uses S-HBS schemes on smart cards".

Derived: an authorization credential and a recovery credential of a wallet are not among the uses any of these
documents names. RFC 10033's condition fits the verifying side of this case: the stateless hash-based alternative,
SLH-DSA at categories 3 and 5, exceeds the per-transaction cap (section 4.4). It does not fit the signing side without
hardware that was not examined here. Nothing read forbids such a use outside national security systems; nothing read
supports it (U-1).

### 4.2 The verifier's licence is established, and its authors call it unaudited research code (Published claim)

The repository's `LICENSE` file at the pinned commit is the MIT licence, and each contract carries the MIT
identifier. The commit is release v2.3, which the version of the paper read here names. Three contracts were
measured: `LMSVerifier` (LMS with n = 32; its own comment states heights 5 to 25), `LMSVerifier2` (adds HSS; the
paper's specialized verifier) and `LMSVerifier3` (adds n = 24; the paper's generalized verifier). Each file says of
itself: "Research code, not audited." Nothing of it is carried in this repository: the harness reads a checkout at
the pinned commit and refuses any file whose SHA-512 differs from the pin.

The latest commit of the repository read (`0926b9cd`) carries the same three contract files byte for byte. Its
change log reports that the verifier passed the RFC 8554 Appendix F test vectors at release v2.6 and the RFC 9858
Appendix A vectors at v2.7 (Published claim; not run here, and the contract files of those releases were not
compared).

### 4.3 The published single readings are consistent with the measured relation; the fitted lines are not reproduced (Measured, Published claim)

**The cost is an exact relation.** For every contract, digest length and Winternitz parameter measured, every
accepted LMS signature lies on one relation with a largest residual of 0 gas (results, section 2); so do the fifteen
two-level HSS signatures of each digest length with trees of height 10, and the smaller HSS groups were too few to
test. For `LMSVerifier2` with a tree of height 10 and w = 4: 117,057 gas, plus 315 per hash-chain step, less 10 per
right turn, read with the verifier's account cold, on 21 signatures of heights 5, 10 and 15 whose paths take from no
right turn to every level. A second reading inside the same call, when the account is already warm, is 2,500 gas
lower for every one of the 430 accepted readings, HSS included, which is the difference EIP-2929 sets between a first
and a later access.

**Nine of the ten published single readings are possible warm readings of that relation.** The authors published ten
single readings (smallest, median and largest readings of several runs). Nine of them equal a possible reading of
the measured relation, each at a step count a digest can produce, and every one of the nine as a warm reading; none
is a possible cold reading. For a whole number drawn at random between the least and the most possible reading, the
chance of being one is about 1 in 154 to 1 in 241 (results, section 3). A warm reading is what a measurement taken
after the verifier's account was first touched would give; whether that is how the authors took theirs was not
established, since their harness was not run (section 3.2). The tenth, the largest of the forty readings behind the
paper's line (294,342 gas), is no possible reading of the relation, cold or warm (U-10).

**The published lines are fits, and the one the paper quotes departs further from the relation.** The paper states
"111,315 gas plus 322 gas per step", from forty signatures (coefficient of determination 0.996 in the paper, 0.9956
in the result file), and a worst case of 429,900 gas at 990 steps. The relation measured here is exact, so the line
is not the relation: at 990 steps the relation gives 428,807 to 428,907 gas cold and 426,307 to 426,407 warm, so the
published worst case is 0.23 percent above the measured cold figure and 0.82 percent above the warm one. An earlier
result file of the same authors holds a second fit, 114766.598 + 314.745 per step, which agrees with the measured warm
relation to within 0.04 percent at every point compared; that file gives its own fit a largest residual of 4870.638
gas. The change log at the latest commit read reports a later regression of 315 gas per step at a mean of 505.9
steps, for signatures it describes as LMS-H15, and names no contract: 315 is exactly the measured part per step of
`LMSVerifier` and `LMSVerifier2` (that of `LMSVerifier3` is 339), and 505.9 is the exact mean for n = 32 and w = 4
computed here (results, section 3). The fitted lines themselves were not reproduced: the authors' signatures were not
available and their harness was not run.

The paper's "about 0.27 million gas on average" is in line with the relation: at the expected number of steps it
gives 276,373 gas with the account cold and 2,500 less warm. The paper's two-level figures (557,297, 581,403 and
605,010 gas) lie inside what the measured two-level relation gives for any digest, a wide range. Against the fifteen
two-level signatures read here (531,171 to 578,822 gas cold) the smallest lies inside their warm range and the median
and the largest above it; on the measured relation those two would need more hash-chain steps than any signature
signed here (Derived).

### 4.4 A category 3 or 5 verification fits one transaction many times over (Measured, Derived)

All figures are for `LMSVerifier3`, the only one of the three that takes both digest lengths, built as its authors
build it. The other compiler gives the same code and the same readings.

| | Category 5: SHA-256, n = 32, w = 4, height 10 | Category 3: SHA-256/192, n = 24, w = 4, height 10 |
| --- | --- | --- |
| Public key, signature | 56 and 2,508 bytes | 48 and 1,500 bytes |
| Signatures per key | 1,024 | 1,024 |
| Hash-chain steps: least, expected, most | 45, 505.9, 990 | 45, 390.5, 750 |
| Call gas the relation gives at those steps (Derived) | 172,414, 328,742 and 492,919 | 140,913, 258,099 and 380,058 |
| Call gas read (Measured) | 314,869 to 350,509 (12 signatures, 465 to 570 steps) | 242,613 to 273,228 (6 signatures, 345 to 435 steps) |
| One transaction (Measured) | 379,451 gas | 311,378 gas |
| That transaction at the most steps (Derived) | 552,341 gas, 3.3 percent of the cap | 423,248 gas, 2.5 percent of the cap |

- **Height costs little.** Five more levels add about 5,350 gas (n = 32) or 5,475 (n = 24) and 160 or 120 bytes of
  signature: the tree height sets how many signatures a key can make, not what one costs to verify.
- **The Winternitz parameter is the lever.** With w = 8 the signature shrinks to 1,452 bytes (n = 32, height 10) and
  the expected call grows to 1,597,182 gas, with 2,942,388 at the most steps: 17.8 percent of the cap as a
  transaction. With w = 1 the signature is 8,844 bytes and the expected call 608,146 gas.
- **The cost of one verification is not one number.** It depends on the message digest: for w = 4 and n = 32, from
  172,414 to 492,919 gas. A random digest exceeds 720 steps with probability at most 2^-32, but the signer chooses
  the randomizer, so a gas limit that is safe against every signature has to be set for the most steps.
- **Code size is small.** The three contracts are 2,290, 5,808 and 7,265 bytes, against the 24,576 bytes EIP-170
  allows. Without the IR pipeline none of them compiles with solc 0.8.37, the one release tried that way.
- **HSS doubles the verification.** Two trees of height 10 (w = 4): a 5,076-byte signature, 605,319 to 654,579 gas
  read on fifteen signatures, and 345,039 to 963,369 gas from the relation for any digest, with 646,632 at the
  expected steps (Derived), for n = 32; for n = 24, 3,052 bytes and 281,717 to 743,087 gas from the relation.

For scale: the accepted record of diverse authorization 01 measured 26.8 to 53.0 million gas for the category 3 and 5
parameter sets of SLH-DSA, above the per-transaction cap, and hash-based feasibility 01 found SHA-512 compressions to
be 81 to 89 percent of those verifications. The stateful schemes use SHA-256 only, which the EVM has as a precompile;
that accounts for most of the difference.

### 4.5 Key admission: the key is small, and it does not fix everything a profile would need fixed (Measured, Derived)

An LMS public key is 56 bytes (n = 32) or 48 bytes (n = 24): two type codes, a 16-byte identifier and the root. An
HSS key adds four bytes for the number of levels. The published contracts store no key: the key arrives with every
call, so a wallet would have to keep the key itself and bind the call to it. That was not built.

What the measured verifier checks about a key, by the negative cases (results, section 7.1): a type code it does not
implement is refused, the SHAKE256 codes that SP 800-208 approves included (refused, not rejected: the verifier does
not implement them); a one-time type and a tree type of different digest lengths are refused; a key of the wrong
length is refused; a changed root or identifier is rejected by the signature check. None of the sixty-six negative
cases was accepted by any contract that takes it, by the function, or by either off-chain library.

What it cannot check, and what admission would have to settle elsewhere:

- **The category is in the key, and the verifier takes either.** `LMSVerifier3` accepts a category 3 key and a
  category 5 key alike. A profile with one target category has to refuse the other at admission.
- **The lower levels of an HSS key are not in the key.** An HSS public key names only its top tree. RFC 8554 says
  "We specifically allow different LMS levels to use different parameter sets", and SP 800-208 narrows that:
  "Different LMS and LM-OTS parameter sets may be used at different levels, as long as all chosen parameter sets use
  the same hash function." The measured verifier accepted an HSS signature whose top tree uses SHA-256 and whose
  lower tree uses SHA-256/192, as did both libraries (results, section 8). The weaker tree is chosen by whoever holds
  the top key, at signing time, and nothing fixed at admission can prevent it. A verifier that must hold a category
  would have to check every level's type codes at verification; this one does not.
- **How the key was generated and where its state lives.** No verifier can see whether a key was made in a hardware
  module, whether its seed exists elsewhere, or what leaf its holder will use next. Key-admission assurance stays
  unresolved, as in the earlier records.

### 4.6 Whole-message authorization is possible with the function and not with the published entry point (Measured, Derived)

The published entry point takes a 32-byte value. A profile that hashed the message to 32 bytes and passed the digest
would fall under SM-C2: category 2 for chosen content, whatever the key's category.

The function behind the entry point takes the whole message, and LMS hashes it once, together with the key's
identifier, the leaf number and a randomizer the signer chooses. Measured through the probe, a 371-byte message costs
207 gas more than a 32-byte one (n = 32) or 205 more (n = 24), and a 4,096-byte message 2,476 or 2,447 more (results,
section 5). Those are differences within the probe build, whose compiled code costs 15 gas less per hash-chain step
than the published `LMSVerifier3`. Carrying the 339 more bytes as calldata costs more than hashing them: at most
5,424 gas at 16 gas per nonzero byte, the price EIP-7623 leaves for transactions with significant computation
(Derived). Neither changes the picture of section 4.4.

Three things stay open for a profile and are not settled here:

- **The context strings of format 1 have no counterpart.** Format 1 binds each message class twice: by a field
  inside the signed bytes and by an ML-DSA context string. RFC 8554 and RFC 8391 have no context input (U-4).
- **With the 192-bit sets a very well-resourced signer may find collisions.** SP 800-208 section 9.2 says it "may be
  possible for a signer with access to an extremely large amount of computing resources to sample" enough inputs to
  find a collision of the 192-bit functions, a "weakening of the verifier's assurance that the signer will not be
  able to change the message once" the signature is revealed. Category 3 is stated against an outside forger.
  Whether a profile needs assurance against the signer is a profile question (U-5).
- **Format 1 carries a nonce.** What a nonce can and cannot do for a one-time key is section 4.8.

### 4.7 A verdict needs a stated reason, and the published measuring contract does not record one (Measured)

The verifier answers in one of four ways (results, section 7): it returns 1; it reverts stating that a signature
check failed; it reverts stating that the input's form is not one it takes; or it ends without a stated reason (no
return data, or a panic). The last happens with an empty input, with an input of 31 bytes, with an input of 32 bytes
on `LMSVerifier` and `LMSVerifier2`, and whenever the gas runs out. Offered three quarters, half or a quarter of what
the authors' `Meter` read for a valid signature, the valid signature ends with no return data. An input that the
signature check rejects (one message bit changed), offered what the `Meter` read for the valid input it came from,
also ends with no return data: its digest needs 495 hash-chain steps where the valid input's needs 480. With twice
that it is rejected. The three contracts behave alike. The authors' `Meter` reports only whether the call succeeded,
which is the same answer for a rejection and for an exhausted call. Under CR-C5 a call that ends without a stated
reason is no verdict; it is recorded as such here and never as a rejection. Because the cost varies with the digest
(section 4.4), a gas limit set from typical signatures turns some valid signatures into no verdict.

On NIST's sixteen LMS verification cases the function agrees with NIST on all sixteen: the four unmodified ones are
accepted, eight are rejected by the signature check and four are refused for their header. Those cases cover n = 24
with w = 1 and w = 2 only; no published known answer was run here for n = 32 or for w = 4 or 8 (U-7).

### 4.8 One leaf used twice is accepted, and an on-chain counter does not prevent it (Measured, Derived, Normative, Guidance)

**What the standards and the guidance require.** RFC 8554: "If the LMS private key is maintained in nonvolatile
memory, then the implementation MUST ensure that the incremented value has been stored before releasing the
signature." SP 800-208 section 8.1 requires the module to "store the incremented leaf index value in nonvolatile
storage before exporting a signature value". RFC 10033 asks that the update be atomic, isolated and durable: "The
system must ensure that no two signing operations can ever be issued from the same state." The reason is in SP
800-208: with two signatures under one one-time key "it would become computationally feasible for that attacker to
forge signatures on arbitrary messages".

**Measured: the verifier accepts both signatures.** Two different messages were signed under leaf 7 of one key, the
leaf counter having been set back between them as a restored backup or a lost write would leave it. Every contract
that takes the input (all three for n = 32, `LMSVerifier3` for n = 24), the function and both libraries accept both
(results, section 8). The verifier is a function of its input and keeps nothing: it cannot know that a leaf was used
before. RFC 10033 says as much: "On the verifier side, no state management is required. However, the verifier needs
to trust the signer to not have reused the state."

**Derived: what the two signatures reveal.** From a revealed value of a hash chain every later value can be
computed. The two measured signatures with n = 32 together reveal enough for one digest in 2^59.3; the pair with
n = 24, one in 2^43.7. Over sixty-five pairs of digests derived from a public label the share ranges from one in
2^30.1 to one in 2^82.9 with a median of one in 2^60.5 (n = 32), and from one in 2^32.5 to one in 2^59.2 with a
median of one in 2^46.6 (n = 24). One signature alone reveals exactly its own digest. These are counts of digests,
not attack costs; a forger also chooses the randomizer, and nothing was assembled. The published analysis reads the
same way: for the Winternitz scheme "typical parameters do not provide any reasonable level of security under
two-message attacks".

**Derived: why a counter on chain does not close this.** A contract could refuse a leaf it has already accepted; the
verifier's authors propose that. Such a counter sees only signatures that reach it:

- A signature that was released and never accepted (dropped, outbid, expired, out of gas) has used its leaf. If the
  signer's state is then set back, or the signer signs other content for the same position, two signatures under one
  leaf exist while the chain still regards the leaf as unused. Whoever holds both can then present, under that leaf,
  any message whose digest the two reveal, and the counter accepts it. Replacing a pending transaction with other
  content at the same nonce is ordinary practice with stateless signatures; with a leaf assigned per nonce it is a
  reuse. RFC 10033 describes assigning states to numbered objects and adds that "operators must ensure that versions
  can only be minted a single time."
- A key admitted in more than one place (several chains, several vaults) has one leaf space and as many counters.
- In HSS a counter on the lower index does not see the top tree. Two different lower trees certified by one top leaf
  were both accepted (results, section 8). The two certificates reveal enough for one digest in 2^64.9, and a forged
  certificate would hand over a whole tree of fresh leaves.

RFC 10033 notes that a verifier can detect reuse "if the verifier has access to all signatures issued by the
signer". A chain holds the signatures it accepted, not the ones that were issued.

**The other state hazards, as the guidance states them.** Concurrent signing: EIP-8310, a draft for Ethereum's own
consumable keys, says "Running the same key on two hosts without disjoint reserved ranges guarantees reuse." ETSI
says of several signers sharing one key that it "does not propose explicit solutions to this issue". Interrupted
signing: a signature released before the counter is durable is reused after a restart; SP 800-208 notes that an
operating system may cache the write, so that a loss of power or a crash loses the update. Reserving a range of
leaves ahead avoids the write on every signature, and a restart loses the whole range reserved (RFC 10033 section
5.9); a tree of height 5 has only thirty-two leaves in all. ETSI notes that "such techniques appear to be
non-conformant with the NIST Special Publication", whose section 8.1 wants the stored index advanced before each
signature, and reports that NIST has "expressed agreement that it is compliant with the intention, if not the letter,
of NIST SP 800-208". Cloning: ETSI advises that such schemes "should not be run in cloneable VMs".

### 4.9 Hardware and non-exportability: what is required, and what could not be examined (Normative, Guidance, Unresolved)

SP 800-208 requires key generation and signing in "cryptographic modules that do not allow secret keying material
to be exported, even in encrypted form", validated to FIPS 140 level 3 or higher for physical security, with the
entropy source inside the module and the leaf index stored before a signature leaves it. NSA's answers agree that
"one should implement signing and state management in hardware, such as an HSM", and go further than the text of SP
800-208 on backup: "Backup flows, which may involve transferring keys between modules, must prevent state re-use."
How that sits with a requirement against export even in encrypted form was not established (U-13). Signers that are
national security systems must produce signatures according to SP 800-208, with hardware validated by NIST's
Cryptographic Module Validation Program "or via other NSA guidance. Waivers for this will not be granted."

No hardware was bought or examined for this record, so whether any signing device a wallet holder could own meets
those conditions is not known here (U-2). Four things can be said from the documents alone. First, ETSI's view of
signing on a laptop or a phone: "The user's device probably does not meet the cryptographic module requirements of
NIST SP 800-208". Second, ETSI's view of smart cards, the class of device closest to a hardware wallet: "on-card key
generation does not meet the requirements of NIST SP 800-208", and smart cards can be vulnerable to fault injection,
which raises the risk of reusing a state. Third, a signing device whose secret is recoverable from a written seed
exports its key by design, which is the opposite of the condition. EIP-8310 states the consequence for consumable
keys: "Backups protect the seed but not the state." Fourth, the conditions bind signers only: NSA validates
verification separately, and a verifier needs no hardware at all.

### 4.10 A recovery credential is recoverable only in ways that give up either the backup or the text of the standard (Derived)

A recovery credential exists to be used after something was lost, usually once, often after years, and usually from
a backup. A stateful key and a backup are at odds. SP 800-208: "simply copying the private key would create a risk
of OTS key reuse". ETSI: "If a S-HBS private key without state index data is backed-up and then later restored, then
the system it is restored to cannot know which state indices have already been used and thus, cannot safely use any
index." RFC 10033 defines backup management as taking "special care to avoid state reuse by not rolling back to a
state in which already-used OTS keys are still available".

The approaches the documents offer, read against a recovery credential:

| Approach | Source | What it means for a recovery credential |
| --- | --- | --- |
| Several independent keys, each made and kept in its own module, all accepted | SP 800-208 section 7; RFC 10033 section 5.1 | Conforms. Each loss is final and another key takes over; the wallet admits several 56-byte or 48-byte keys. No state is shared. |
| One HSS key whose lower trees sit in different modules | SP 800-208 section 7.1; RFC 10033 section 5.2 | Conforms to SP 800-208; not allowed by NSA in national security systems. A lost lower module loses only its tree; the top module is a single point of failure for new trees; verification doubles (section 4.4). The verifier measured does not constrain the lower trees (section 4.5). |
| Keys transferred between modules in a backup flow | NSA questions and answers, page 12; RFC 10033 sections 5.4 and 6 | Contemplated by NSA, which requires that the flow prevent state reuse; the text of SP 800-208 forbids export even in encrypted form (U-13). RFC 10033 notes that the source can fail before the transfer. |
| Seeds of unused, already certified lower trees kept as backups | RFC 10033 section 6 | Goes beyond SP 800-208, by its own title. A restore is safe only while the seed was never used and is then deleted from the backup. |
| One key's leaves divided among modules, each with a disjoint range | EIP-8310; RFC 10033 section 5.9 | Needs one key's one-time keys spread over several modules, which SP 800-208 section 7 says "is not an option for cryptographic modules that conform to this recommendation". |
| One tree whose sectors have independent seeds | RFC 10033 section 5.3 | Not described in SP 800-208; whether it conforms depends on where each sector's seed is made, and was not established here. A lost device loses its sector. |
| A leaf per numbered object, or per time window | RFC 10033 sections 5.7 and 5.8 | Moves the state into the numbering. Any second signature for a number, or a clock set back, is a reuse (section 4.8). |

Derived: the two approaches that keep the conditions of SP 800-208 (the first two rows) recover from a lost module by
never having copied anything: another key, or another lower tree made in its own module from the start, takes over.
Every approach in which a credential is restored from a copy or moved between modules goes beyond the text of SP
800-208, and there the restore or the transfer is itself the moment a leaf can be used twice. A record on chain of
the leaves already accepted helps reconstruct the state only for signatures that reached the chain. Whether several
keys or several lower trees, none of them ever copied, is an acceptable shape for a recovery credential is a
decision for the owner of profile design, not an engineering result.

### 4.11 The scheme adds failure domains, and some of them would be shared (Derived)

Compared with a stateless credential at the same category:

| Failure domain | What is new | Shared with |
| --- | --- | --- |
| State | A lost write, a restore, a clone or a second signer has the effect of a key compromise without any attacker acting first | every place the key is admitted; the backup procedure; any other key whose state lives in the same device or store |
| Exhaustion | A key signs a fixed number of times; every signature that fails, expires or is replaced uses one | every use of the key; whoever can cause signatures to be made and wasted |
| Hash function | Every step is SHA-256, whole or truncated | SLH-DSA's SHA2 sets beside it (which also use SHA-512 at categories 3 and 5), and much else on the platform |
| Precompile | All of the verification's hashing goes through one precompile | every contract and every credential verified on the same chain |
| Verifier code | One published implementation, unaudited, with one author | nothing here; no second on-chain implementation was found to compare it with |
| Gas limit | The cost varies with the digest; a limit set too low yields no verdict | whoever sets the limit for several credentials at once |
| Signing hardware | The conditions of SP 800-208 put key and state in one module | every key kept in the same module or made by the same vendor |

The first has no counterpart in ML-DSA or SLH-DSA. The second has one only in the draft SP 800-230's parameter sets
for a limited number of signatures, read by hash-based feasibility 01, of which NSA's comment says that they "carry
risk involving state". The state domain is the one to weigh: it is reached by ordinary events (a restore, a crash, a
replaced transaction), and its result is not loss of the credential but forgery with it.

### 4.12 Verifier independence, one dimension at a time (Derived)

The assessment is of an LMS or HSS credential verified by the measured code, beside an ML-DSA credential. It ranks
nothing and selects nothing. No row implies another.

| Dimension | Assessment | Basis |
| --- | --- | --- |
| Credential | Possible, not observable. SP 800-208 requires a separate identifier and seed per LMS instance; a key derived from the same seed, kept in the same device or covered by the same backup as the other credential is not independent of it. Nothing on chain can tell. | Normative; section 4.5 |
| Implementation | The verifier shares no code with an ML-DSA verifier. It is one unaudited implementation with no second on-chain implementation to compare it with. Two off-chain implementations agree with it on every input tried, but one of them, `hsslms`, is the library its authors validated it against and the one that signed every input here; `pyhsslms` and NIST's sixteen cases are the opinions independent of both. Its author declares that Claude (Anthropic) assisted in writing its contracts and benchmark code; the code of this study was written with an assistant of the same family, so a blind spot common to the verifier and to the code that measured it cannot be excluded. The compiler is shared. | Measured; sections 4.5 and 4.7; the paper's declaration |
| Mathematical | Independent of lattice assumptions: security rests on SHA-256 only. Not independent of SLH-DSA's SHA2 sets, which use SHA-256 too (alongside SHA-512 at categories 3 and 5). The 192-bit sets add the signer's collisions (section 4.6). | Normative |
| Infrastructure | Not independent. The same chain, clients, transaction limits and compiler, and one SHA-256 precompile for every hash call. | Read from the published source: every hash call goes to the precompile |
| Operational | Different, which is not the same as independent. Keeping state is an operation the other credential does not have, so its failures are its own; but a credential held by the same person on the same devices and backups is not operationally independent whatever the scheme. | Guidance; sections 4.8 to 4.10 |

In one sentence: such a credential would be mathematically independent of a lattice credential and could be made
credential-independent by how it is generated and kept; it would not be infrastructure-independent on the same chain,
its implementation independence rests on a single unaudited verifier, and its operational independence is bought with
a new operation that is itself the main hazard.

### 4.13 XMSS and XMSS^MT: no verifier to measure, and about three and a half times the hash calls (Derived, Published claim)

No published verifier of XMSS or XMSS^MT with the hash functions SP 800-208 approves was found, in the sources read
or by search on 8 December 2026. The paper of the measured verifier compares itself with a "Keccak-based XMSS
verifier", which is not one of those parameter sets. From RFC 8391, one hash-chain step is three hash calls where
LMS makes one, and every tree node is four. Counted for a 32-byte message, XMSS-SHA2_10_256 makes 1,823 SHA-256 calls
at the expected steps against 519 for the comparable LMS set, with a signature of 2,500 bytes against 2,508 (results,
section 9). At the expected steps the relation of `LMSVerifier3` gives 3.41 times what its precompile calls alone
cost, each at its own input length; no such factor is known for a verifier that does not exist, so the table gives
only what XMSS's hash calls alone would cost through the precompile, and no estimate of a verifier's gas.

The SHAKE256 parameter sets were not measured for either scheme: the EVM has no SHAKE256, and its KECCAK256 opcode is
a different function (U-6).

## 5. What this adds up to

- **Verification is not the obstacle.** A category 5 LMS verification costs about a third of a million gas and at
  most about half a million (derived for the most steps), in 7,265 bytes of contract code, with published
  MIT-licensed code; nine of its authors' ten published single readings are possible readings of the relation
  measured here. Verifying a whole message instead of a 32-byte value adds little (section 4.6). A category 3
  verification is about a fifth cheaper.
- **State is the obstacle, and it is not an engineering detail.** The standards approve these schemes for signers
  that keep a counter in hardware that cannot export it. A wallet's authorization credential signs often, replaces
  what it signed, and is used on more than one chain; each of those is a way to reuse a leaf. A recovery credential
  is kept as a backup; restoring a backup is another.
- **An on-chain nonce limits reuse on chain and does nothing about reuse off chain.** This record does not assume
  otherwise anywhere.
- **Independence is partial and has to be stated per dimension** (section 4.12).
- **Nothing is selected.** Whether a credential that can be recovered only by holding several never-copied keys or
  lower trees is useful, and whether any hardware a holder could own keeps state as SP 800-208 requires, are
  decisions and questions for the owner of profile design. The target category is not lowered, format 1 is unchanged,
  and no integration is proposed.

## 6. Guardrails applied

| Id | How it was applied here |
| --- | --- |
| SM-C1 | no profile is defined; sections 4.5 and 4.6 name the components that would set a credential's floor: the weakest level of an HSS key, a 32-byte value at the entry point, and, against the signer, the 192-bit hash |
| SM-C2 | the published entry point takes a 32-byte value and is marked as such; whole-message verification was measured separately (section 4.6) |
| SM-C3 | an LMS key's root is 256 bits (category 5) or 192 bits (category 3); a profile following SM-C3 would not use it as the key's identity, but a commitment to the whole public key of at least 512 bits at category 5 (384 at category 3). No identity is defined here |
| SM-C4, SM-C5 | no profile, fallback or dual-signature design is proposed; section 4.12 says which assumption family the scheme rests on |
| SM-C6 | no category is written as a cost; the digest counts of section 4.8 are stated as counts and not as attack costs |
| CR-C1 | sixty-six negative cases on every contract that takes their key, and the LMS ones on the function too; NIST's sixteen cases on the function; none accepted |
| CR-C2 | in part: the signers' randomness is controlled and both runs give the same bytes, and every input has two off-chain opinions, but no signer output was compared with a published known answer (RFC 8554 Appendix F and RFC 9858 Appendix A were not used); the signers are tools here, not the object of study |
| CR-C3 | not applicable to ML-DSA here; no secret key exists in this study |
| CR-C4 | forty single-change controls on the new code, each caught by its intended test |
| CR-C5 | a call that ended without a stated reason is no verdict; a refusal of the input's form is kept apart from a rejection; an unsupported type code is reported as refused; a build that does not compile carries no figure |
| CR-C6 | the verifier, the vectors and the two libraries are pinned by commit, version and file hash; a change of any of them or of the compiler voids the figures |

## 7. Unresolved

- U-1. Whether an authorization or recovery credential is a use the standards bodies would regard as fitting. The
  documents read name firmware and software signing.
- U-2. Whether any signing hardware a wallet holder could own meets SP 800-208 section 8. None was examined.
- U-3. What a profile would do about a signature that was released and never accepted on chain.
- U-4. Format 1's context strings have no counterpart in RFC 8554 or RFC 8391.
- U-5. Whether a profile needs assurance against the signer's own collisions with the 192-bit sets.
- U-6. XMSS and XMSS^MT (no verifier found) and the SHAKE256 sets (no SHAKE256 in the EVM) were not measured.
- U-7. The verifier is one unaudited implementation. Agreement on the inputs tried is not a correctness claim, and no
  published known answer was run here for n = 32 or for w = 4 or 8; the authors state that the verifier passed the
  RFC test vectors at later releases, and the contract files at the latest commit read are the ones measured.
- U-8. The lower levels of an HSS key are unconstrained in the measured verifier, and admission cannot fix them.
- U-9. The `Meter` reading exceeds the execution gas of a direct transaction by 2,838 or 2,839 gas. One rule fits
  every input length measured (one more word of memory in the measuring contract), but it was derived from the
  readings, not read from the compiled code.
- U-10. Why one published reading, the largest of the forty behind the paper's line, is no possible reading of the
  relation, and why that line departs from it. The authors' harness was not run.
- U-11. Key generation and signing times, and what they cost on signing hardware, were not measured.
- U-12. NSA's CNSA 2.0 advisory was not read, and of its questions and answers only pages 11 to 13, by hand.
- U-13. How NSA's note on backup flows that transfer keys between modules fits SP 800-208's requirement that keys not
  be exported even in encrypted form.

## 8. Reproduction

```text
# EXT holds one checkout per upstream, named DIRECTORY-COMMIT (evm/src/shf_upstream.mjs)
git clone https://github.com/Siemingfong/pq-iot-auth EXT/pq-iot-auth-e2ef8fa253de72c413386d1c2db977d22ddb2ed7
git -C EXT/pq-iot-auth-e2ef8fa253de72c413386d1c2db977d22ddb2ed7 checkout e2ef8fa253de72c413386d1c2db977d22ddb2ed7
git clone https://github.com/usnistgov/ACVP-Server EXT/acvp-lms-c719d09ba78c58c8a2083f0967c23fafb2e088bc
git -C EXT/acvp-lms-c719d09ba78c58c8a2083f0967c23fafb2e088bc checkout c719d09ba78c58c8a2083f0967c23fafb2e088bc
# a separate Python environment with exactly hsslms 0.1.3 and pyhsslms 2.0.1 (TOOLS)
TOOLS/bin/python -I tools/shf_vectors.py experiments/shf01/vector-plan.json OUT/vectors.json
cd evm    # after the install path of evm/README.md
node tools/fetch_solc.mjs SOLC_DIR 0.8.28 0.8.37
node src/shf.mjs --ext EXT --solc-dir SOLC_DIR --pins lms-upstream.lock.json --vectors OUT/vectors.json --out OUT/evm
cd ..
python -m walletwall_quantum.shf analyze --evm OUT/evm --vectors OUT/vectors.json \
     --params experiments/shf01/parameter-sets.json --claims experiments/shf01/published-claims.json --out OUT
python -I tools/shf_report.py PACKAGE research/stateful-hash-feasibility-01-results.md --check
```

The measurement refuses any upstream file that differs from its pin. The whole run takes under a minute.

## 9. Evidence

Package `evidence/stateful-hash-feasibility-01` (subject `ql-stateful-hash-feasibility-01`), manifest identity

`31a742e7571616cec0fe515668ab77d69b58ea79ed61cff6734e3164d0bf5cc48971c28df08dbc1d075a9f7cb22eb09ef98aee3a2e385ed4d3f76c063a6e7618`

produced from commit `9f523ce0ac77f9ad862ce1c0c05dc2bb07a6f6d2` on Linux (WSL2, x86_64). It holds the eight records of the measurement, the
analysis record, the synthetic inputs and the plan they were made from, the environment, the parameter file, the
published figures as transcribed, the pin lock, the compiler verification record, the list of the tool files with
their SHA-512, the source list with the SHA-512 of each copy read, and three verification records: both runs are
identical, the synthetic inputs included; every deliberate change to the new code made its intended test fail; the
test suites passed at the producing commit. The package verifies with `wwql evidence check`, its Python twin, GNU
`sha512sum -c` and the public WWIP 0.1 verifier. Identity and integrity only: the package is not signed. No other
evidence package is changed.

## 10. Limitations and non-claims

- This record defines no scheme, parameter set, combiner or state-management method, recommends no route and selects
  no profile. It does not say that a stateful credential should or should not be used.
- Gas is gas on a local simulated EVM under the stated rules: not fees.
- The verifier is third-party research code at one commit, which its authors call unaudited. Agreement with two
  libraries and with NIST's vectors on the inputs tried is not a correctness claim, and a cost is that of one source
  under one compiler and its settings.
- The authors' published figures were compared with the measurement, not reproduced: their signatures were not
  available and their harness was not run.
- Figures at the fewest and the most steps, at unmeasured heights and for a transaction at the most steps are
  derived from exact relations, and labelled. Figures for XMSS are counts, not costs.
- The digest counts of section 4.8 say how much two signatures reveal. They are not attack costs, and no forgery was
  constructed.
- The keys are synthetic and public by construction. Setting a leaf counter back was done to them on purpose; it must
  never be done to a real key.
- Nothing here examines signing hardware, signing software, key generation or backup procedures. Statements about
  them come from the documents cited.
- Statements about standards, guidance and proposals describe their text on 8 December 2026. One NSA document was
  read by hand and in part.
- Nothing here concerns a real key, a wallet, a network or a production system.
