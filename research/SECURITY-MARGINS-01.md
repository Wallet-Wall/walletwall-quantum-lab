# Security margins 01: generic attack costs, category references and weakest-link composition

**Status: research record for independent review; not an audit.** This study is the first implementation of QL-04
(cryptographic security margins). It is arithmetic on published formulas and published figures, checked against the
standards' own tables, plus a small computational check of those formulas at toy sizes. It establishes **what the cited
standards, guidance and publications imply for the components named here, under the modelling choices stated here, and
nothing else**. It attacks nothing, predicts no date, and does not show that any implementation is correct. No
production code changed and nothing is adopted.

## Scope and limitations in brief

| | |
| --- | --- |
| Completed | A hash-strength model (collision, preimage, second preimage) checked against 96 cells typed from FIPS 202 Table 4, SP 800-107 Rev. 1 Table 1 and NIST IR 8547 Table 8. Quantum costs in the query model, a search under a depth limit, and one published fault-tolerant estimate beside its query count. NIST's categories as floors with NIST's 2016 reference figures; the designers' published lattice estimates for ML-DSA-44, -65 and -87 read against them; what a larger parameter set buys under an exponential cost model. The digest rule of FIPS 204 and FIPS 205 as a table. A weakest-link model of eight authorization profiles: the authorization interface of a published research prototype with an ML-DSA-65 verifier assumed behind it, the authorization 01 proposal, and six further hypothetical variants (parameter set raised, two dual-signature designs, a migration window, a classical fallback). A validation run at toy sizes, two identical runs, thirty mutation controls, one sealed evidence package. A reading of the guidance and research published up to 2026-12-07. |
| Not done | No lattice estimate was recomputed (the designers' script was read, not run). No circuit, logical or physical resource estimate was made for any hash function. No hybrid construction was analysed for soundness. No implementation was tested, and no side channel. Nothing about key generation or key admission beyond pointing at the open item. No Vault design was evaluated, and no deployed system: every profile is a model of an interface, a research proposal or a hypothetical variant, and only the goals named in each profile are modelled. |
| Boundary | Published standards, guidance and papers; synthetic strings; established formulas. No custom cryptography, no key, signature or digest of any real system. |
| Consequence | The results say where a design's floor is set and which single change would move it. They are inputs to architecture decisions, not a security result for any system. |

Every figure carries one of seven kinds, in the artifacts and in this record:

| Kind | Meaning |
| --- | --- |
| **Normative** | stated in a NIST standard (FIPS or SP) |
| **Guidance** | stated by NIST or NSA outside a standard's normative text |
| **Published estimate** | a figure stated in a cited publication |
| **Derived** | arithmetic on stated formulas and figures, with no modelling choice beyond them |
| **Conditional model output** | depends on the modelling choices named in section 3 |
| **Measured** | observed in this laboratory's computation on synthetic inputs |
| **Unresolved** | an open assumption; the model takes no position |

Strengths are base-2 exponents ("bits"): a cost of 2^x is written x. The generated tables are in
`research/security-margins-01-results.md`, rendered by `tools/margins_report.py` from the evidence package; no figure
there is typed by hand. The model is `python/walletwall_quantum/margins/`; its inputs are
`experiments/ql04/security-margins-01.params.json` and `experiments/ql04/generic-attack-validation.params.json`.

## 1. Questions

1. What does it cost, generically, to attack the hash functions this research relies on, property by property, and
   what does a quantum query count leave out?
2. What does a NIST security category mean for the ML-DSA and SLH-DSA parameter sets, which reference figures has NIST
   published, and where do the designers' published estimates sit against them? How does NSA's CNSA 2.0 read?
3. How do component strengths compose in an authorization profile, and which component sets the floor?
4. What do a larger parameter set, a second signature, a migration window or a fallback path do to that floor?
5. Which documented implementation failures and which current developments bear on these margins?

## 2. Sources

Listed with their class, date and how each was read in `research/SOURCES.md` (section "Security margins 01"); the
SHA-512 of every local copy is in `evidence/security-margins-01/inputs/sources.json` (one source has no local copy and
is marked so). In brief: NIST FIPS 180-4, 202, 204 and 205, SP 800-107 Rev. 1 and SP 800-57 Part 1 Rev. 5 (Normative);
NIST's 2016 call for proposals and NIST IR 8547 of October 2026 (Guidance); NSA's CNSA 2.0 questions and answers,
version 2.2 of October 2026, and an NSA-authored Internet-Draft (Guidance); the CRYSTALS-Dilithium specification,
version 3.1 (Published estimate); peer-reviewed and preprint work on quantum search and collision finding; an expert
group's assessment of 30 November 2026 of reported results in lattice cryptanalysis, the authors' manuscript, and
NIST's statement of 3 December 2026; published research on ML-DSA implementation failures. Two further statements of
2 and 5 December 2026 concern other, undisclosed weaknesses in cryptography in use, which their authors say do not
affect NIST's post-quantum standards; they are read as context for open assumption U-8 and nothing technical is taken
from them.

## 3. Method

**Exact exponents.** Costs are exact rationals wherever the formula is rational (n/2, n/3, 2n/5, s - L). The
irrational constants (log2 of pi/4 and of the square roots of 3/2, 13/9 and 4/3) are computed with decimal arithmetic
in an explicit 50-digit context and fixed at 12 places, so every host computes the same results.

**Hash strengths (Derived, checked against Normative).** Two formulas. For a Merkle-Damgard function with output n,
chaining value s and a message of 2^L blocks: collision n/2, preimage n, second preimage min(n, s - L), the last term
being the long-message attack of Kelsey and Schneier. For a sponge with output n and capacity c: collision
min(n/2, c/2), preimage and second preimage min(n, c/2). The parameter file carries 96 cells typed from FIPS 202
Table 4, SP 800-107 Rev. 1 Table 1 and NIST IR 8547 Table 8 (where a table states a formula, a cell is that formula
evaluated by hand at a stated message or output length); the model recomputes every one and fails if any differs.
Keccak-256 with the original padding, the EVM's hash, is in no NIST table; it is given the generic strengths of its
sponge parameters and its rows are conditional model outputs.

**Quantum costs (Derived).** Query counts only: about (pi/4) 2^(n/2) Grover iterations for one target among 2^n. For
collisions the sources state orders, not numbers: order 2^(n/3) evaluations with a table of the same size readable in
superposition; order 2^(2n/5) time with small quantum memory; the classical birthday bound of order 2^(n/2); and a
matching lower bound of order 2^(n/3). The model evaluates each published exponent at n and drops constants and
polylogarithmic factors, so its collision rows are leading terms. They disagree by design, and none is a circuit
size, a number of logical qubits or a physical resource.

**Search under a depth limit (Derived).** NIST's 2016 call suggests limiting quantum circuit depth (MAXDEPTH: 2^40,
2^64, 2^96 logical gates). The model reads such a limit as a limit on Grover iterations per run, each counted as depth
one, which favours the attacker. Two strategies are given. Splitting the space so that each part is searched fully
takes (pi/4)^2 2^n / 2^D iterations in total and finds the target almost surely; Zalka showed that search cannot be
parallelized better than by assigning parts of the space to independent machines. Repeating a run of 2^D iterations
over the whole space takes about 2^n / 2^(D+2) iterations in expectation, 1.303 bits less, but with no guarantee:
spending the work of the full split on repeats succeeds with probability 0.915195, so repeating costs less than the
full split for a target probability below that, and more above it. (A split stopped early is a third strategy, which
the model does not include; it would lower that threshold.) What both share is the law that total work times allowed
depth is about 2^n.

**Categories (Guidance).** A NIST category is a floor defined by a reference attack (key search on AES-128, -192, -256;
collision search on a 256-bit or 384-bit hash), in every cost metric NIST considers relevant. FIPS 204 section 4 says
that with this approach security strength "is not described by a single number". NIST's 2016 reference gate counts are
used only to compare a published estimate with a published reference in the same unit. Hash properties are mapped to
categories by steps that reproduce NIST IR 8547 Table 8: collision strength of 128, 192 and 256 bits gives categories
2, 4 and 5; an output-limited preimage strength of 128, 192 and 256 bits gives 1, 3 and 5; a capacity-limited preimage
follows the collision steps. For truncations, chosen output lengths and Keccak-256, which are not rows of that table,
the same steps are this study's reading and the tables say so row by row.

**Lattice estimates (Published estimate, then Derived).** The designers' figures for Dilithium 3.1 are taken as
stated: block sizes and Core-SVP exponents for the LWE problem, for the SIS problem, and for the SIS problem of the
strongly unforgeable version (ML-DSA is designed to be strongly unforgeable, FIPS 204 section 3.1); the refined gate
and memory estimates, which exist for the LWE problem only; and the stated uncertainty. They apply to ML-DSA because
the lattice parameters in the designers' Table 2 and in FIPS 204 Table 1 are identical; both tables are typed in the
parameter file and compared by the model. Arithmetic added: the product of each block size with the three exponent
constants of the Core-SVP methodology (classical sieving, quantum sieving, and the geometric floor below which, the
designers write, a theoretical breakthrough would be needed), and the difference between the refined gate estimate
and NIST's reference figure for the claimed category.

**Composition (Conditional model output).** A profile is a set of goals; each goal is a tree. Components a goal
depends on jointly are in *series* and take the minimum. Signatures that must all be forged are a *hybrid* and take the
maximum, on the assumptions that the combination is sound and that the legs share no failure; a component both legs use
is modelled once, in series, outside the hybrid. *Alternatives* that a verifier accepts take the minimum. Two measures
are composed side by side and never converted into one another: classical security strength in bits, and the category
floor. Signature components carry the strength and category NIST IR 8547 Table 3 states (128, 192, 256 bits and
categories 2, 3, 5 for ML-DSA-44, -65, -87); ECDSA on a 256-bit curve carries 128 bits and category 0, because it is
quantum-vulnerable. Two settings: *chosen-content*, where an attacker can influence what the signer signs, so a digest
computed before signing must resist collisions; and *fixed-content*, where it cannot, so only second preimages matter.
For every goal the model also reports which components bind and what the floor would be if one component alone were
arbitrarily strong. The model sees generic attacks on correct implementations and nothing else.

**Validation run (Measured, with one Derived table).** At sizes where it can be observed, the formulas are compared
with computation: the number of evaluations until the first repeated value of SHA-512 and SHAKE256 truncated to 16 to
32 bits (against the exact mean and variance of the birthday distribution), the number until a truncated target is met
(8 to 16 bits, against the geometric distribution), 256 trials each; and Grover's closed-form success probability
against an explicit amplitude simulation up to 2^10 items. The two depth-limit strategies are evaluated exactly at 2^12
and 2^14 items (Derived) and their success probabilities checked against the simulation. Sizes and trial counts were
fixed before the first run. Inputs are counters under a fixed label, so the run is deterministic.

**Verification.** The standards tables are the oracle for the hash model; profile results are worked by hand; every
measured or simulated quantity is recomputed another way; the sealed QL-01 Grover values are reproduced. Thirty
mutations of the model, one fragment each, were each caught by the test written for that behaviour. Both artifacts
were produced twice in separate processes with identical results, and recomputed a third time from their own inputs.
Two independent reviews (of the claims against the source texts, and of the code) were made before the package was
sealed; their corrections are in the model, the tests and this record.

## 4. Findings

### 4.1 The hash model reproduces the standards, and SHA-512's long-message term never binds (Derived)

Of the 96 typed cells, 94 are reproduced exactly: FIPS 202 Table 4, SP 800-107 Rev. 1 Table 1 and NIST IR 8547
Table 8, categories included. The other two are SHA-1's collision strength in two of the tables, where the standard
states less than the generic 80 bits because collisions have been published; the model flags them and does not count
them as reproduced. For SHA-512 the second-preimage strength falls with message length, from 512 bits to 496 for an
8 MiB file (the largest artifact the lab admits) and to 394 at the function's length limit. It never comes near the
collision strength of 256 bits, so collision resistance is the binding property of every SHA-512 commitment in this
research, at any admissible length; NIST IR 8547 Table 8 places both properties of SHA-512 in category 5. A 256-bit
digest (SHA-256, SHA3-256, and by its parameters Keccak-256) has 128 bits of collision strength: category 2.

### 4.2 A quantum query count is far from a cost (Derived, Published estimate)

A preimage search on a 256-bit function needs about 2^127.6515 sequential Grover iterations, and on a 512-bit function
2^255.6515. Under a depth limit the advantage shrinks to the allowed depth: for a 256-bit target at NIST's largest
example limit, 2^96, splitting needs 2^159.303 iterations in 2^63.303 runs and repeating 2^158 in expectation; at 2^64,
2^191.303 or 2^190; at 2^40, 2^215.303 or 2^214. For a 512-bit target at 2^96: 2^415.303 or 2^414. These count each
iteration as depth one.

One published fault-tolerant estimate shows the size of what a query count omits (Amy, Di Matteo, Gheorghiu, Mosca,
Parent and Schanck, abstract): a Grover preimage circuit for SHA-256 about 2^153.8 surface-code cycles deep on about
2^12.6 logical qubits, 2^166.4 logical-qubit-cycles in all, and for SHA3-256 2^146.5 cycles deep on 2^20 logical
qubits. Against the query count that is about 2^26.1 and 2^18.8 surface-code cycles per iteration. The authors conclude
that the attacks "may be as much as 275 billion times more expensive than one would expect from the simple query
analysis". A surface-code cycle is not a logical gate, so these depths are not compared here with NIST's depth limits.
No such estimate was verified for SHA-512 or for Keccak-256 as the EVM uses it (open assumption U-3), and none is
extrapolated.

For collisions the leading terms span n/3 to n/2: for a 256-bit digest 85.3333 (evaluations, with a table of the same
size readable in superposition), 102.4 (time, with small quantum memory) and 128 (the classical birthday bound).
Bernstein argued in 2009 that the first has a worse price-performance ratio than classical collision-search circuits;
Chailloux, Naya-Plasencia and Schrottenloher call that speed-up "illusory" and give the second. NIST's reference
figures for categories 2 and 4 are classical gate counts only. Which model describes a realistic attacker is open
(U-1); the composition model below therefore uses the classical strength and the category floor, and no quantum
collision figure.

### 4.3 Published estimates lie 9.7 to 13.4 bits above NIST's reference figures; where an uncertainty is stated, it is larger (Published estimate, Derived)

| Parameter set | Claimed category | NIST 2016 reference, log2 classical gates | Designers' refined estimate (LWE), log2 gates | Difference | Designers' stated uncertainty |
| --- | --- | --- | --- | --- | --- |
| ML-DSA-44 | 2 | 146 (collision search on SHA3-256) | 158.6 | 12.6 | 16 bits either way |
| ML-DSA-65 | 3 | 207 (key search on AES-192) | 216.7 | 9.7 | none stated |
| ML-DSA-87 | 5 | 272 (key search on AES-256) | 285.4 | 13.4 | none stated |

The published refined estimates lie 9.7 to 13.4 bits above NIST's reference figures. For the classical hardness of LWE
at Levels 1 and 2 the designers state that the true cost is estimated to be no more than 16 bits away from their
estimate, in either direction: an interval larger than the 12.6-bit difference for ML-DSA-44, their Level 2 set. Three
qualifications belong with the table. The refined estimate covers the LWE problem only; the specification gives none
for the SIS problem and says one is planned. The gate estimate comes with a memory estimate (2^97.8, 2^138.7 and
2^187.4 bits) that the difference ignores. And the designers give the 16-bit interval by reference to the Kyber
Round 3 analysis, which was not read here.

This is not a finding that any parameter set misses its category. FIPS 204 and NIST IR 8547 state the categories; a
category is a claim in every relevant metric and not one gate count; and later work has moved both sides (lower
quantum costs for the AES reference attacks, Jaques, Naehrig, Roetteler and Virdia; an estimate of Dilithium's SIS
security 3.65 to 6.09 bits below the Core-SVP baseline, Zhang, Zhou and Qu, abstract). It is a statement about
precision: nobody should read a category as an attack cost known to within a few bits (U-4).

The Core-SVP figures are not comparable with the references: they count one call to a lattice-sieving subroutine with
an exponent constant, not gates. The lowest published classical figures are those for the strongly unforgeable
version at ML-DSA-44 and ML-DSA-65: 121 and 176, against 123 and 182 for the LWE problem; at ML-DSA-87 the LWE figure,
252, is the lowest. Every published classical figure equals the integer part of the constant times the published
block size; one published quantum figure (229 for ML-DSA-87) is one above it (228.9), which this study does not
resolve because the designers' script was read and not run.

### 4.4 What a larger parameter set buys, and what it does not (Derived, Unresolved)

From ML-DSA-65 to ML-DSA-87 the published LWE block size grows from 624 to 863, a factor of 1.383. Under any cost of
the form 2^(c b) that adds 69.9 bits with the classical sieving constant, 63.4 with the quantum one and 49.6 at the
geometric floor; at that floor the exponents would be 129.5 and 179.1. For the strongly unforgeable SIS figures the
factor is 1.4419 (602 to 868). The ratio does not depend on the constant, so an improvement of the constant leaves
ML-DSA-87 ahead by the same factor, as long as the published block sizes stand.

That holds for attacks whose cost is exponential in the block size and for no others. The Cryptography Incident Review
Group's assessment of 30 November 2026 reports a claimed quantum quasi-polynomial-time algorithm for certain
module-lattice problems, and states that applied to ML-KEM and ML-DSA it "requires vastly more computation than the
best previously known attacks", that even 2^1000 quantum operations would be far below its cost for the smallest
parameter sets, that its significance is asymptotic, and that the speed-up applies as the ring degree grows whereas the
standards raise the module rank at a fixed degree of 256. The authors' manuscript says the same of practicality and
that the Module-SIS parameters of ML-DSA are not treated. NIST stated on 3 December 2026 that it "remains confident in
the security of our post-quantum cryptography standards". The group also writes that it is reasonable to expect
improvements and that the key question is whether they will reduce the cost for practical systems; its statement
mentions, separately, recent classical attacks on structured lattices that run in slightly subexponential time, which
were not read or assessed here. Both lie outside this model (U-2). The group recommends the highest security level an
application can support, hybrids across different mathematical foundations, and agility; sections 4.5 to 4.8 say what
each of those does to a profile's floor.

### 4.5 A digest signed in place of a message caps the profile at the digest (Normative, Conditional model output)

FIPS 204 section 5.4 and FIPS 205 section 10.2 state the rule: when content is hashed at the application level, or
with the pre-hash variant, the digest that is signed needs to come from an approved hash function with as many bits of
collision and second-preimage strength as the parameter set's strength, which takes a digest of twice that many bits.
FIPS 205 adds that collisions on such a digest "can result in forged messages". By strength alone:

| Digest | ML-DSA-44 (128) | ML-DSA-65 (192) | ML-DSA-87 (256) |
| --- | --- | --- | --- |
| 256 bits (SHA-256, SHA3-256; Keccak-256 has the length but is not an approved function) | strong enough | not | not |
| 384 bits (SHA-384) | strong enough | strong enough | not |
| 512 bits (SHA-512, SHAKE256 at 512 bits) | strong enough | strong enough | strong enough |

SLH-DSA-SHA2-192s follows the ML-DSA-65 column. SHA-384 is not strong enough for ML-DSA-87 although both belong to
the CNSA 2.0 suite; NSA's guidance does not rely on that pairing: its questions and answers (version 2.2) say the
pre-hash variant is not allowed at present, and its TLS profile draft permits the external-mu mechanism of FIPS 204
instead, in which the 512-bit SHAKE256 message representative is computed over the whole message.

Applied to a design that computes one 32-byte Keccak-256 digest and verifies an ECDSA signature and an ML-DSA-65
signature over it. This is the authorization interface of the public Vault research prototype (one EIP-712 digest,
handed to ECDSA recovery and to a pluggable post-quantum verifier) in the mode that requires both signatures, with an
ML-DSA-65 verifier assumed behind it. The verifiers merged in that repository are a structural mock, an attestation
verifier and a proof wrapper, none of which verifies ML-DSA on chain, so the rows below describe the interface and not
that repository's present protection; its other modes, its recovery path and its verifier rotation are alternatives in
the sense of section 4.8 and are not modelled.

| Setting | Floor (bits / category) | Binding component | Floor if one component alone were arbitrarily strong |
| --- | --- | --- | --- |
| chosen-content | 128 / 2 | the digest | the digest: 192 / 3 |
| fixed-content | 192 / 3 | the ML-DSA-65 signature | either signature: 256 / 5 |

Where an attacker can influence what is signed, the profile is one category below its signature. Both signatures are
over the same digest, so a collision serves both at once: the second signature adds nothing against it. The
prototype's threat model states the dependency as an assumption (the adversary cannot break Keccak-256 at the output
sizes used); what the model adds is the level at which that assumption holds: 128 bits of collision strength,
category 2, whatever stands behind the verifier interface. Raising the signature to ML-DSA-87 with the digest unchanged
leaves the chosen-content floor at 128 / 2, three categories below the parameter set; only a wider digest moves it.
Verifier economics 01 measured that verifying the 371-byte message costs 7.7% to 10.4% more gas than the 32-byte
digest path; this is what that saving buys and what it gives up.

### 4.6 Signing the whole message reaches the parameter set, for the goals modelled (Conditional model output)

For authorization message format 1 (pure ML-DSA over all 371 bytes, SHA-512 policy commitment, 512-bit key identity)
four goals are modelled. Three of them, authorization integrity, policy binding and key identity, have the
signature's floor, 192 / 3 in both settings. Signed with ML-DSA-87 these three reach 256 / 5, and there the 512-bit
commitment and key identity bind together with the signature: they are exactly sufficient, with nothing to spare, and
no shorter commitment would do.

The fourth stays lower whatever the signature: the destination's code identity, which the format keeps as the chain's
own 32-byte Keccak-256 code hash, has a chosen-content floor of 128 / 2. Authorization 01 disclosed this as a 128-bit
collision level; the model shows that no choice of signature raises it.

These four are not all the format relies on. It names vaults, assets, recipients and destinations by 160-bit account
addresses, whose generic collision strength is 80 bits (below category 1). No goal built on address collision
resistance is modelled, because it is not settled whether any goal of the format rests on it (U-9).

### 4.7 Two signatures: the floor is the stronger, the hedge depends on the foundations (Conditional model output)

Requiring an ML-DSA-65 and an SLH-DSA-SHA2-192s signature gives 192 / 3, the same floor as either alone: against known
generic attacks a second signature of the same strength buys nothing. What it buys is a hedge, and only if the two
rest on different assumptions: these two share no assumption family (module lattices and Keccak on one side, SHA-2 on
the other), whereas ML-DSA-65 with ML-DSA-87 share both. This is a classification of documented assumption families,
not a measurement of independence, and it assumes a sound way of combining the signatures (U-5). NIST IR 8547 says the
security properties of hybrid signatures "are complex and need to be carefully analyzed"; NSA will not require hybrids
and notes that they add negotiation, error handling and a second transition.

A classical signature beside a post-quantum one gives the post-quantum signature's floor in this model, no more. The
model cannot see the argument made for keeping it: Bernstein's 2026 paper argues that, because of defects in new
post-quantum software, an elliptic-curve signature combined with ML-DSA leaves far fewer breakable keys than ML-DSA
alone, even years after a first quantum attack. That is a hedge against implementation failure, which a model of
generic attacks on correct implementations does not count. In the other direction, how long the classical algorithm
itself stays adequate is open: NIST said on 3 December 2026 that projections for "quantum-vulnerable encryption
algorithms and standards" should be re-evaluated and that it "will soon release a revised and more aggressive
deprecation timeline"; NIST IR 8547 lists ECDSA among the quantum-vulnerable signature algorithms (U-8).

### 4.8 Accepted alternatives set the floor at the weakest (Conditional model output)

A verifier that accepts ML-DSA-65 or ML-DSA-87 authorizations has the floor of ML-DSA-65, 192 / 3, for as long as it
accepts both: a migration raises nothing until the older version is refused. A dual-signature path beside a path that
accepts the classical signature alone has category floor 0: the fallback decides. Authorization message format 1
already fixes one version with no negotiation, range or fallback; NSA's TLS profile draft takes the same position for
its setting (any signature algorithm other than ML-DSA-87 must not be accepted).

### 4.9 The formulas hold where they can be observed (Measured, Derived)

All 13 statistical rows lie within 4 standard errors of the expectation (the largest deviation is 1.67), and Grover's
closed form matches the amplitude simulation in all 28 rows that were simulated. Evaluated exactly at 2^12 and 2^14
items under iteration limits of 4 to 16 (Derived), the repeat strategy's expected work is within a tenth of its
formula (203.6 against 202.3, 116.1 against 113.4, 65.8 against 60.2, 456.2 against 453.5), and the split plan found by
search needs fewer iterations than its continuous formula (412 against 631.7, 256 against 315.8, 144 against 157.9,
1008 against 1263.3), because at such small limits iteration counts are whole numbers; the formula is meant for large
limits. These small evaluations first exposed that the split strategy's total is not a lower bound on the work of a
depth-limited search, as an earlier draft of the model had it, and the model was corrected before sealing to state the
shared law and the two strategies. The run supports no statement about the full-length functions.

### 4.10 Implementation failures are documented, and so are the tests that catch them (reports of the cited publications)

A margin computed here assumes a correct implementation. Published work documents how that fails. The first two
columns restate each source; the third is this study's reading of what kind of check addresses it, except where the
source says so itself.

| Source | What it reports | Kind of check |
| --- | --- | --- |
| Bernstein, "Exploiting ML-DSA bugs" (preprint, 1 June 2026) | small accidental changes in ML-DSA software that interoperate with correct ML-DSA, pass typical tests and are exploitable; one "can't be caught by interoperability tests and other conventional tests" | the paper names the checksums of one benchmarking framework and similar tests in some libraries, that is, outputs compared with known answers under fixed randomness |
| Kobeissi, "Verification Theatre" (IACR ePrint 2026/192, abstract) | thirteen defects in a formally verified library and a companion library, among them two FIPS 204 violations in an ML-DSA verifier and a wrong multiplication specification | conformance tests against the specification (this study's reading); the affected versions were not determined here |
| Lee, Lim and Yoon (IACR ePrint 2026/1032, abstract) | an omitted modular reduction in one library's memory-optimized signing path that survived its known-answer tests | the paper's method: bound analysis of every reduction site |
| Symbolic Software, Crucible (23 March 2026) | an open-source conformance battery built from audit findings: 51 ML-DSA tests in six categories, driven over a JSON line protocol | the battery itself |
| Perlner, Kelsey and Cooper (PQCrypto 2022, abstract) | a forgery that lowered category-five SPHINCS+ with SHA-256 by about 40 bits; FIPS 205 uses SHA-512 in categories 3 and 5 | analysis (this study's reading); a case of a hash choice capping a category |

Crypto validation 01 ran NIST's ACVP known-answer vectors for key generation, signing and verification across six
implementations, each on the tests it supports: known-answer tests of the kind the first row describes, for the builds
and platform it covered. It did not run the Crucible battery or the Wycheproof vectors and tested no side channel. Two of
its six implementations are builds of the library the second row concerns, at a version whose status against those
findings this study did not determine.

## 5. Implications for Vault architecture research

These are inputs for review, not decisions, and nothing here is adopted.

1. **Sign the message, not a short digest of it.** A design that signs a 256-bit digest is a category 2 design
   wherever content can be influenced, whatever signature it uses (4.5). Pure ML-DSA over the whole message, or the
   external-mu mechanism, keeps the parameter set's strength for the goals modelled (4.6); verifier economics 01
   measured full-message verification at 7.7% to 10.4% more gas than the digest path.
2. **A larger parameter set is only worth its cost above a wide enough digest.** ML-DSA-87 measured 32.7% more gas
   than ML-DSA-65 inside the call (verifier economics 01). Over a 256-bit digest that buys nothing in the
   chosen-content setting (4.5); over the whole message it buys two categories (4.6) and, under an exponential cost
   model with the published block sizes, about 50 to 70 bits (4.4).
3. **A second signature over the same digest does not protect the digest.** If two signatures are used, each should
   bind the message itself; otherwise the shared digest is a single point both legs depend on (4.5).
4. **A classical signature beside a post-quantum one is a hedge, not a floor.** It adds nothing to the post-quantum
   floor and its own adequacy is under re-evaluation; its published value is as a hedge against defects in new
   post-quantum software, which this model does not measure (4.7).
5. **A hedge against lattice cryptanalysis needs a different foundation**, for example a hash-based signature; a
   second lattice signature is not one (4.7). The cost of verifying SLH-DSA inside the EVM is unmeasured.
6. **One accepted profile version at a time.** Accepting an older version or a fallback path sets the floor there
   (4.8). Retire versions by state, not by negotiation.
7. **Keep 512-bit commitments.** At category 5 a 512-bit SHA-512 commitment is exactly sufficient (4.6).
8. **EVM-native 256-bit identities are category 2 components, and 160-bit addresses are weaker still.** Where a
   goal needs more than a code hash can give, bind the object by a 512-bit commitment as well (4.6); whether any goal
   rests on address collision resistance should be settled explicitly (U-9).
9. **Implementation assurance comes before parameter choices.** The published failures in 4.10 remove margins that
   no parameter set restores.

## 6. Engineering constraints proposed for adoption

Proposed as decision D-19 (`docs/DECISIONS.md`); not adopted.

| Id | Constraint | Basis |
| --- | --- | --- |
| SM-C1 | A profile states, for each goal, the component that sets its floor, in bits and as a category, in both settings. A profile is never described by its signature's category alone. | 4.5, 4.6 |
| SM-C2 | No digest shorter than twice the parameter set's strength is signed in place of a message. Where an EVM-native 32-byte digest must be signed, the profile is documented as category 2 for chosen content. | FIPS 204 section 5.4; 4.5 |
| SM-C3 | Commitments and key identities are at least 512 bits wherever category 5 is the target, and are never truncated below twice the target strength. | 4.6 |
| SM-C4 | A verifier accepts exactly one profile version for an authority at a time; there is no fallback path and no negotiation. | 4.8 |
| SM-C5 | In a dual-signature design each signature binds the message itself. A second signature is counted as a hedge against cryptanalysis only if it rests on a different assumption family, and a classical signature is never counted towards the post-quantum floor. | 4.5, 4.7 |
| SM-C6 | A NIST category is never written as a number of bits of attack cost, and a quantum query count is never written as a cost without its omissions. | 4.2, 4.3 |

## 7. Unresolved assumptions

| Id | Open point |
| --- | --- |
| U-1 | Which cost model describes quantum collision search. |
| U-2 | Whether improvements to the reported quasi-polynomial quantum algorithm for module lattices will reduce the cost for ring degree 256; the separately mentioned classical, slightly subexponential attacks on structured lattices were not assessed. |
| U-3 | The gate count and depth of a Grover iteration for SHA-512 and Keccak-256. |
| U-4 | The distance between published lattice estimates and true attack cost. |
| U-5 | Whether a given way of combining two signatures is sound. |
| U-6 | Whether a registered key was generated honestly: a category is a claim about honestly generated keys, and key generation and admission assurance remain an open roadmap item (R-15). |
| U-7 | How far the fixed structure of a typed message restricts collision search; the generic bound is used, which a restriction could only raise. |
| U-8 | How long the published strengths of quantum-vulnerable public-key algorithms stay adequate. |
| U-9 | Whether any goal of an authorization profile rests on the collision resistance of 160-bit account addresses. |

Two points need a decision and not more research: whether third-party estimator code that carries no licence file may
be run locally to recompute the lattice estimates (it was read, not run), and whether SM-C1 to SM-C6 are adopted.

## 8. Reproduction

```text
python -m walletwall_quantum.margins model --params experiments/ql04/security-margins-01.params.json
python -m walletwall_quantum.margins validate --params experiments/ql04/generic-attack-validation.params.json
python -m walletwall_quantum.margins check FILE...
python -I tools/margins_report.py evidence/security-margins-01 research/security-margins-01-results.md --check
python -m pytest python/tests/test_margins.py python/tests/test_margins_sealed.py
```

The model runs in under a second and the validation run in about a minute. The model is deterministic on any host.
In the validation run every evaluation count is identical on any host; the Grover probabilities use the platform's
sine and arcsine and are recorded to six decimal places. `check` recomputes an artifact's results from its own inputs.

## 9. Evidence

`evidence/security-margins-01` (10 files, its manifest and two sidecars included): the two artifacts (`ql04/`), the
execution environment and the list of sources with the SHA-512 of each local copy (`inputs/`), and the reproduction
record, the mutation controls and the test summary (`verification/`). Manifest identity:

`3205c80f002da46f8639a3d3fa3870183160cde64f0b2956656bf825fe006d174c9e9955e337cad81601a8ccb7ee08cc34ec0cd36f08f75fa774039cbc51807e`

Checked by `wwql evidence check`, its Python twin, GNU `sha512sum -c` and the public WWIP 0.1 verifier. Produced on
Linux (WSL2) from commit `93df362960ca55a999c7d7208bc8a866b596a2b1` with a clean tree; nothing in it was measured on Windows. A matching digest
shows integrity relative to that identity, not authenticity and not scientific correctness (`docs/EVIDENCE.md`).

## 10. Limitations and non-claims

- Every figure is a generic or published cost. None is the cost of an attack anyone can run, and none predicts when,
  or whether, any system will be broken. No date for any quantum computer is given or implied.
- A category is not turned into an attack cost anywhere; the comparison in 4.3 is between two published figures in the
  same unit, for one of the two lattice problems, without the memory estimate.
- Quantum rows are query counts or leading terms of published orders. The one fault-tolerant estimate quoted is the
  authors', for two functions that are not the ones used here, read in its abstract.
- The lattice figures are the designers' for Dilithium 3.1, published in 2021, not recomputed. Sources published
  after 2026-12-07 are not reflected.
- The composition model assumes sound combination and correct implementations and covers generic attacks only. Side
  channels, implementation errors, key generation and operational failures are outside it, and so is the value of a
  second signature as a hedge against them.
- The profiles are the interface of a public research prototype with a verifier assumed behind it, a research proposal
  and hypothetical variants, each with the goals named and no others. Nothing here is a statement about a deployed
  system or about the present protection of any repository.
- Category floors for Keccak-256, for truncations and for chosen output lengths are this study's steps, not NIST
  statements.
- The toy-size run cannot be extrapolated: the model's large-size rows are arithmetic on formulas.
- Several sources were read in part: abstracts only where marked in `research/SOURCES.md`; four pages of NSA's
  questions and answers on screen, with no local copy, so what is reported from it is paraphrased and could not be
  checked against a saved text.
