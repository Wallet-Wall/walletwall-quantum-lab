# Stateful hash conformance 01: the published LMS and HSS verifier against the known answers of RFC 8554 and RFC 9858

Status: research record, published for independent review. Roadmap item R-28, first increment. Research and
engineering, not audit preparation: nothing here is an audit, a certification or a professional review, and no source
cited here has endorsed this work. No verifier is added, no scheme, parameter set or state-management method is
defined, no authorization profile is selected, stateful signatures are not integrated into the Vault, and ML-DSA
remains the convergence baseline. Authorization message format 1 is not changed.

Generated tables: `research/stateful-hash-conformance-01-results.md` (rendered from the sealed package by
`tools/shc_report.py`; every measured figure in this record is in those tables or in a named source).

## Scope and limitations in brief

- **Question.** Does the LMS and HSS verifier measured by stateful hash feasibility 01 (`Siemingfong/pq-iot-auth` at
  release v2.3, MIT; pinned and unchanged) give the answers RFC 8554 and RFC 9858 publish, and where does conformance
  of the primitive stop short of what an authorization profile would need?
- **Run, on a local simulated EVM:** every test case of RFC 8554 Appendix F and RFC 9858 Appendix A, each LMS
  signature they hold at its own level through the published verification function, and each case as a whole through
  the three published entry points; NIST's sixteen ACVP sample cases for LMS verification; thirteen single changes to
  each published SHA-256 and SHA-256/192 signature (to the signature, its key or what it signs); the levels field of a
  published key; synthetic HSS signatures; less and less gas; one input sent twice.
- **Off chain:** two published Python implementations judged every case made from the known answers and every
  synthetic case (108 of the 124 cases); NIST's sixteen ran on the function only, against NIST's expected results. They
  reproduced the published signatures where a case publishes its seeds, they implement every level's parameter set and
  every tree is of height 10 at most.
- **Not run, and why:** HSS verification of a whole message (the published code has no interface for it, and none was
  composed); a whole-message function of `LMSVerifier` (it has none) and of `LMSVerifier2` (it has one, internal, which
  was not probed); changes to the two SHAKE256 known answers, whose parameter sets the verifier does not implement (the
  answers themselves were run, and refused); a second verifier, XMSS and signing hardware (deferred by the owner).
- **The answer in short.** The verification function gives the published answer on every known answer it implements
  (six signatures of four parameter sets) and on NIST's sixteen cases, and refuses the two SHAKE256 ones as
  unsupported. No published entry point can take a published known answer. No changed or negative case is accepted on
  the simulated EVM or by either library. The verifier enforces no per-level policy, and one contract reports an input
  it does not implement as a failed signature check. Section 4.8 sets primitive conformance against profile
  suitability.

Labels used below: **Normative** (a standard, or a requirement a specification states), **Specification** (an RFC
that defines a scheme or its test cases), **Guidance** (NIST IR 8547, RFC 10033), **Measured**, **Derived**,
**Unresolved**.

## 1. Questions and terms

1. Does the verifier accept the published known answers of the parameter sets it implements?
2. What do the standardized negative cases, and cases derived from the known answers by one change, receive?
3. Can a whole message be verified, through which interface, and what does the 32-byte entry point do with a published
   case?
4. What does the verifier do with HSS signatures that mix parameter sets, and what would a profile have to enforce per
   level?
5. How are malformed inputs, rejections and calls without a verdict told apart?
6. What separates conformance of the primitive from suitability for an authorization profile?

**Categories.** Every answer is placed by what the case is (a valid signature, or one changed by a stated rule), by
whether the target states that it implements the case's form and parameter sets, and by the outcome:

| The case | Within the stated scope | Outside the stated scope |
| --- | --- | --- |
| Valid | accepted; wrongly rejected; wrongly refused; no verdict | unsupported, refused; unsupported, reported as rejected; accepted beyond its stated scope; no verdict |
| Changed | rejected; refused; wrongly accepted; no verdict | (the same) |

A rejection is a stated failed signature check; a refusal is a stated unreadable or unimplemented form; no verdict is a
call that ended without a stated verdict (no return data, a panic, a reason the reading rules do not list, or an
unexpected return value). What was not run is listed as unexecuted, with the reason. In the brief's terms: supported
cases are the first column, unsupported cases the second, rejected cases are rejections, and unexecuted cases are listed
apart.

**The stated scope** is read from each contract's header and code: the key forms, digest lengths, heights, Winternitz
parameters and levels it implements, and the 32-byte message of its entry point. Two readings are made explicit.
`LMSVerifier3`'s notice gives the key sizes of 32-byte digests while its title and its code take 24-byte ones as well:
both lengths are read as within its scope. Its title names SP 800-208, whose rule that one HSS key uses one hash
function is stated for key generation; SP 800-208's section on signature verification asks for no such check, so a
verifier that accepts a mixture is not read as acting outside its scope (section 4.5).

## 2. Sources

The full list, with the SHA-512 of each copy read, is in the package (`inputs/sources.json`) and in
`research/SOURCES.md`. Every copy is the one stateful hash feasibility 01 read on 8 December 2026 (UTC).

| Source | Class | What it contributes |
| --- | --- | --- |
| RFC 8554, Appendix F and sections 5 and 6 | specification (IRTF, informational) | two test cases, both two-level HSS; the HSS layout and verification; what an implementation must support |
| RFC 9858, Appendix A and sections 1 to 6 | specification (IRTF, informational) | four test cases, one level each: two SHA-256/192, two SHAKE256; its intent to be compatible with SP 800-208 |
| NIST SP 800-208, sections 1, 4 and 8 | normative | that one HSS key uses one hash function, required at key generation; that each tree's root is signed only once; what verification must support |
| NIST IR 8547, Table 3 | guidance | the security category of each parameter set by hash function |
| RFC 10033, sections 1.1, 4 and 5 | guidance (IETF, informational) | what a verifier can and cannot know of the signer's state |
| `Siemingfong/pq-iot-auth` at e2ef8fa2: the three contracts | software (MIT) | the verifier, and the scope each contract's header and code state |
| NIST ACVP-Server at c719d09b: LMS signature verification sample vectors | test vectors | sixteen cases with NIST's expected results |
| `hsslms` 0.1.3 (MIT), `pyhsslms` 2.0.1 (BSD-3-Clause) | software | two off-chain opinions on every case made here; the signers checked against the published signatures |

## 3. Method

### 3.1 The known answers, extracted from pinned copies

`tools/shc_vectors.py` reads the test-case appendices of the two RFC copies, each refused unless its SHA-512 is the one
`experiments/shc01/case-plan.json` names, and concatenates the values of each figure, as both appendices define the
objects. The extraction is committed (`experiments/shc01/known-answers.json`), done again in every run and compared
with the committed one. Every extracted key and signature has exactly the length the RFC formulas give, every level
parses, and both libraries accept every case whose parameter sets they implement.

### 3.2 The published signers against the published signatures

Where a case publishes its SEED and I, the library implements every level's parameter set, and every tree is of height
10 at most, the library rebuilt the keys from them, signed what each level signs at the published leaf with the
published randomizer, and the result was compared with the published public key and signature byte for byte
(guardrail CR-C2). The synthetic cases below were made by pyhsslms only after it reproduced the published signatures.

### 3.3 The targets, and what the harness does not do

- **The verification function.** `LMSVerifier3` contains RFC 8554 Algorithm 6a as an internal function that takes a
  message of any length. The probe of stateful hash feasibility 01 (`evm/probe/LmsProbe.sol`), unchanged, inherits
  the published source and calls it. Each LMS signature of a known answer is verified at its own level, on what that
  level signs: the encoded public key of the level below, or the message. `LMSVerifier2` has a function of the same
  kind for 32-byte digests, which was not probed; `LMSVerifier` verifies only inside its entry point.
- **The entry points.** The three contracts read their input as public key || signature || a 32-byte message (the two
  HSS contracts take its last 32 bytes). Each known answer is given as published, and with SHA-256 of its message in
  the message's place.
- **Not composed.** The published code verifies HSS only inside its entry points, with a 32-byte value as the
  message. The harness does not put the levels back together on a whole message: that would be a verifier of its own.

### 3.4 Derived, malformed and synthetic cases

Thirteen single changes are made to each of the six SHA-256 and SHA-256/192 LMS signatures of the known answers: seven
changes of a value (a bit of what the level signs, of the randomizer, of y[0] and of the last path node; the leaf number
plus one; a bit of the key's root and of its identifier), and six that make the input unreadable for its form (the leaf
number one past the last leaf; the signature's LM-OTS type and LMS type; a SHAKE256 type in the key; the signature one
byte shorter and one byte longer). The levels field of one published key is set to 0, 3, 5 and 9, with SHA-256 of its
message in the message's place: two changes from the published case. Six synthetic HSS signatures with a 32-byte
message are made from keys and randomizers derived from a public label: one level of each digest length, two levels
with one hash function and Winternitz parameters 4 and 8, two levels mixing SHA-256 and SHA-256/192 in each order, and
three levels. Every case made here is judged by both libraries.

### 3.5 Readings and controls

Each case is read on two simulated networks and under the two builds that compile (the authors' compiler and the
laboratory's), and every reading must agree: 168 pairs of a case and a target, 336 readings. Twenty-two single-change
controls on the new code were each caught by the test written for that behaviour; a synthetic world of records must be
read back as it was written; the whole pipeline runs twice from a clean checkout with identical bytes.

## 4. Findings

### 4.1 The function accepts every published signature of a parameter set it implements (Measured, Specification)

| Known answer | Level | Parameter set | Signs | Function | Gas |
| --- | --- | --- | --- | --- | --- |
| RFC 8554, Test Case 1 | 0 | SHA-256, n = 32, h = 5, w = 8 | the key of the level below | accepted | 1,484,513 |
| RFC 8554, Test Case 1 | 1 | SHA-256, n = 32, h = 5, w = 8 | the message, 162 bytes | accepted | 1,401,952 |
| RFC 8554, Test Case 2 | 0 | SHA-256, n = 32, h = 10, w = 4 | the key of the level below | accepted | 322,504 |
| RFC 8554, Test Case 2 | 1 | SHA-256, n = 32, h = 5, w = 8 | the message, 131 bytes | accepted | 1,484,568 |
| RFC 9858, A.1 | 0 | SHA-256/192, n = 24, h = 5, w = 8 | the message, 28 bytes | accepted | 1,055,893 |
| RFC 9858, A.2 | 0 | SHAKE256/192, n = 24, h = 5, w = 8 | the message | unsupported, refused (`lms type`) | - |
| RFC 9858, A.3 | 0 | SHAKE256/256, n = 32, h = 5, w = 8 | the message | unsupported, refused (`lms type`) | - |
| RFC 9858, A.4 | 0 | SHA-256/192, n = 24, h = 20, w = 4 | the message, 31 bytes | accepted | 272,857 |

The six accepted signatures are of four parameter sets. Both libraries accept every signature of a parameter set they
implement; hsslms implements no SHAKE256 type, and pyhsslms accepts both SHAKE256 cases, which the function refuses as
unsupported. The refusal is the honest answer of a verifier that does not implement the type: it is not a rejection of
a valid signature. RFC 9858 A.3 is titled "Test Vector for SHA-256/256"; its figures and its type codes are those of
SHAKE256/256.

The gas column is the cost of one LMS verification in the probe's build of the published function (the authors'
compiler), which stateful hash feasibility 01 measured at 15 gas per hash-chain step below the published contract; it
is not the cost of the whole HSS case. A Winternitz parameter of 8 makes a level several times dearer than one of 4, as
that study also measured.

### 4.2 No published entry point can verify a published known answer (Measured)

Every known answer's message is longer or shorter than 32 bytes (162, 131, 28, 30, 29 and 31). Given as published,
each case is refused by all three entry points: `LMSVerifier` takes LMS keys only and reads the levels field as an LMS
type; the two HSS contracts take the last 32 bytes as the message, the rest as the signature, and refuse a signature of
the wrong length (`len`), a SHAKE256 type (`lms type`), or, in `LMSVerifier2`, a key of 24-byte digests it reads as one
of 32 (`hss`). These reasons describe the bytes as the entry point reads them: `len` here means that message bytes were
read as signature bytes. With SHA-256 of the message in the message's place, what is verified is not what was signed:
the SHA-256 and SHA-256/192 cases are rejected (`sig`) by every contract that implements their form and parameter sets.
For both RFC 8554 cases, two levels each, that rejection comes after the top level's signature on the lower key was
checked inside the published HSS code and passed; a failure there would have stated `hss top`. In either form, the
entry points accept no known answer: 0 of 36 readings per build.

So the published code verifies a published HSS case only in parts: each level's LMS signature through the function,
and the top level's certificate through the entry point. Whole-message HSS verification was not executed: the published
code has no interface for it. An application that used the entry point would sign a 32-byte value in place of the
message, which guardrail SM-C2 documents as category 2 for chosen content whatever the key's category.

### 4.3 Standardized and derived negative cases: none accepted (Measured)

Neither RFC appendix publishes a negative case. The standardized negative cases available are NIST's ACVP sample
vectors: of its sixteen LMS verification cases (SHA-256/192 with w = 1 and 2 only), the function agrees with NIST on
all sixteen, accepting the four valid ones, rejecting eight with a changed signature or message and refusing four with
a changed header. The libraries were not asked about NIST's cases.

Of the 78 cases derived from the known answers by one change, none is accepted by the function or by either library.
The 42 changes of a value (a bit of what the level signs, of the randomizer, of y[0] and of the last path node; the
leaf number plus one; a bit of the root and of the identifier) are rejected by the signature check. The 36 changes that
make the input unreadable for its form are refused: the leaf number one past the last leaf and a changed type in the
signature (`hdr`), a SHAKE256 type in the key (`lms type`), and a signature one byte shorter or longer (`len`).
pyhsslms raises an exception on those 36; hsslms finds 30 of them invalid and does not implement the other 6; neither
accepts.

### 4.4 Rejection, refusal and no verdict are kept apart, and one contract does not keep them apart (Measured, Normative)

- **The levels field.** RFC 8554: "The number of levels is denoted as L and is between one and eight, inclusive." It
  also requires that "all implementations MUST support HSS". `LMSVerifier` takes LMS keys only and so does not support
  HSS; `LMSVerifier2` and `LMSVerifier3` take one or two of the eight levels. The published key with its levels field
  set to 0 or 3 (and SHA-256 of its message in the message's place) is refused by both HSS contracts (`hss`). With 5 or
  9, the entry points read the field as an LMS type code, since they tell a key's form from its first word, and refuse
  what follows for another reason (`len`, `ots type`). A synthetic three-level signature is refused as unsupported by
  both HSS contracts.
- **A misreported reason.** `LMSVerifier2` implements 32-byte digests only and reads every key as 56 bytes. Given a
  valid two-level signature whose lower level uses SHA-256/192, it reads the lower key with eight bytes of the next
  signature and states a failed top-level check (`hss top`): a rejection, where the true cause is a parameter set it
  does not implement. It accepts nothing invalid by this. It is an interface-level rejection of an input the primitive
  never verified, which guardrail CR-C5 keeps apart from primitive-level execution: it is placed as unsupported,
  reported as rejected, the one such input in this study. Several refusals also state a reason other than the true
  cause (section 4.2 and the levels field above); a refusal is still not a rejection.
- **No verdict.** The gas ladder ran on the function only. With three quarters, half or a quarter of the gas its
  accepted reading used, a published signature ends without return data: no verdict, never a rejection. The same
  signature with one message bit changed is rejected with enough gas; for RFC 9858 A.1 it needs more than the valid
  signature it came from, and with exactly that much it ends without a verdict (results, section 7). With ample gas,
  none of the 168 pairs of a case and a target ended without a verdict. No input too short to hold a key and a 32-byte
  message was sent to an entry point here; stateful hash feasibility 01 measured that an empty input and inputs of 31
  and 32 bytes end without a stated reason on `LMSVerifier` and `LMSVerifier2`.

### 4.5 Mixed parameter sets in HSS: accepted, and no per-level policy (Measured, Specification, Normative, Guidance, Derived)

RFC 8554: "We specifically allow different LMS levels to use different parameter sets." RFC 9858 adds its hash
functions to HSS with no rule across levels, while stating that it is intended to be compatible with SP 800-208. SP
800-208, for the generation of an HSS key: "Different LMS and LM-OTS parameter sets may be used at different levels,
as long as all chosen parameter sets use the same hash function." and "For each level, the same LMS and LM-OTS
parameter sets shall be used for every LMS tree at that level." Its section on signature verification asks for no
check of either. NIST IR 8547 places a parameter set at category 5 with a 32-byte digest and at category 3 with a
24-byte one.

Measured: RFC 8554 Test Case 2 (heights 10 and 5, Winternitz parameters 4 and 8, one hash function) is accepted at each
level, and a synthetic two-level signature with one hash function and Winternitz parameters 4 and 8, with a 32-byte
message, is accepted by both HSS contracts. `LMSVerifier3` also accepts both mixtures of SHA-256 and SHA-256/192: a
category 5 level over a category 3 level (2,740,603 gas) and the reverse (2,485,280 gas). Both libraries accept both
mixtures as well: no implementation in this study enforces SP 800-208's rule. Neither RFC forbids such a signature;
neither is one HSS key as SP 800-208 allows one to be generated. `LMSVerifier2` reports a failed check for the first
mixture (`hss top`, section 4.4) and refuses the second (`hss`).

The verifier enforces no per-level policy: no list of allowed types, no one-hash-function rule, no category floor. Per
level it checks only that each type is implemented, that the lengths fit, and that the signature's types are its key's.

Derived: what a profile with one target category would have to enforce, and where it can be enforced.

| Requirement | Where it can be checked | The verifier measured |
| --- | --- | --- |
| Every level's LMS and LM-OTS type in the profile's list | at verification: the types of the lower levels travel in the signature, not the key | checks only that it implements each type |
| One hash function across the levels (SP 800-208) | at verification, from the same types | not checked |
| The credential's category is the lowest of its levels' | at verification | not computed |
| One parameter set per level across the key's trees (SP 800-208) | only across signatures: one signature shows one tree per level | not checked |
| The number of levels | at admission (the key's first word) and at verification | one or two; three or more refused |
| The top level's parameter set | at admission (it is in the key) | read at each call |

A key admitted at category 5 can therefore be used with a category 3 lower level that its holder chooses at signing
time, and nothing at admission can prevent it. The same holds for an authorization or recovery credential built on
this verifier; stateful hash feasibility 01 found it with its own signatures.

### 4.6 The published signers reproduce the published signatures (Measured)

| Known answer | hsslms 0.1.3 | pyhsslms 2.0.1 |
| --- | --- | --- |
| RFC 8554, Test Case 1 | unexecuted: no private key published | unexecuted: no private key published |
| RFC 8554, Test Case 2 | key and signature reproduced | key and signature reproduced |
| RFC 9858, A.1 | key and signature reproduced | key and signature reproduced |
| RFC 9858, A.2 and A.3 | unexecuted: no SHAKE256 | key and signature reproduced |
| RFC 9858, A.4 | unexecuted: a height-20 tree is not rebuilt here | unexecuted: the same |

hsslms signed every synthetic input of stateful hash feasibility 01. It now has a published known answer behind three
parameter sets: n = 32 with h = 10 and w = 4, n = 32 with h = 5 and w = 8, and n = 24 with h = 5 and w = 8. That
narrows the part of guardrail CR-C2 that stateful hash feasibility 01 left open; the other parameter sets it signed
still have no known answer behind them.

### 4.7 On-chain replay prevention is not off-chain state, and the verifier provides neither (Measured, Derived, Normative, Guidance)

Measured: one valid input sent as two transactions to `LMSVerifier3` is accepted both times, at the same gas
(1,530,056). That input has one level. The verifier keeps no state, so it has no replay prevention at all.

Derived: a contract around it could keep, per key, what it has accepted. At the lowest level it would refuse a leaf
(I, q) used before. At an upper level it would refuse a leaf that certifies a different lower key than before: an upper
level's leaf rightly reappears in every signature made under the lower tree it certified, since SP 800-208 requires
that compliant implementations "must sign the root of each tree only once". That keeps the same leaf from being
accepted twice by that contract, and refusing only repeated lowest-level leaves would miss one top leaf certifying two
lower trees, which stateful hash feasibility 01 measured the verifier accepts.

It does not prevent the reuse that matters for a one-time key, which happens when the signer signs twice under one
leaf, off chain. RFC 10033: "On the verifier side, no state management is required. However, the verifier needs to
trust the signer to not have reused the state." It adds that a verifier can check for past reuse "if the verifier has
access to all signatures issued by the signer", as a public log would give it. A contract has the signatures submitted
to it, not all that were issued: a second signature that never reached it, or that reached another chain or another
contract, is not seen. Known answers change nothing here: they are public signatures, and anyone can submit them as
often as an application lets them.

### 4.8 Conformance of the primitive is not suitability for an authorization profile (Derived)

| Property | What this increment establishes | What an authorization profile would still need |
| --- | --- | --- |
| LMS verification | the published answer on every known answer of an implemented parameter set (six signatures, four parameter sets) and on NIST's sixteen cases; no changed or negative case accepted (90 cases) | a second implementation; an audit (outside this study) |
| The message | the function verifies a whole message; the entry points take 32 bytes | a whole-message interface, or a profile documented as category 2 for chosen content (SM-C2) |
| HSS | each level verified on its own; the published framing only with a 32-byte stand-in | whole-message HSS verification by the deployed code; a bound on the levels |
| Parameter sets per level | no per-level policy; mixtures accepted | the per-level checks of section 4.5 |
| Reasons | rejection, refusal and no verdict told apart; one interface-level rejection of an input not implemented | an interface-level rejection kept apart from primitive-level execution (CR-C5) |
| Gas | an underfunded valid signature ends without a verdict | a gas limit set for the most steps a digest can need |
| Replay | the same input accepted on every call | a per-level record of accepted leaves (section 4.7) or a nonce |
| One-time keys | reuse not visible to a verifier that sees only the signatures submitted to it | a record of every issued signature (RFC 10033), or the signer's state kept as SP 800-208 requires (R-27, deferred) |
| Key admission | the key is read at each call | admission rules for the top level's parameter set and the number of levels; every lower level's category checked at verification (section 4.5) |

None of the right-hand column is built or selected here.

## 5. What this adds up to

- **The primitive gives the published answers where they were tried.** The function gives the published answer on
  every known answer it implements (six signatures, four parameter sets) and on NIST's sixteen cases, refuses the two
  SHAKE256 ones as unsupported, and accepts none of the 78 changed cases. That is agreement on these inputs, not a
  correctness claim: nothing here covers n = 32 with w = 1 or 2, or heights 15 to 25 with n = 32.
- **The published interface does not take them.** No entry point can take a published case, because the entry points
  read a 32-byte value as the message; HSS on a whole message is not verified by any published function.
- **No per-level policy is enforced,** so a key's category does not bound its signatures' category.
- **The signers are checked against published signatures** for three parameter sets, which narrows what stateful hash
  feasibility 01 left open under CR-C2.
- **Replay prevention and signing state are different problems,** and the verifier addresses neither.
- **Nothing is selected or integrated.** The target category is not lowered, format 1 is unchanged, ML-DSA remains the
  convergence baseline, and R-27, a second verifier and hardware stay deferred.

## 6. Guardrails applied

| Id | How it was applied here |
| --- | --- |
| SM-C1 | no profile is defined; section 4.5 names the component that sets a credential's floor: the weakest of its levels |
| SM-C2 | the 32-byte entry point is marked as such; whole-message verification is through the function only (section 4.2) |
| SM-C3 | not exercised: no key identity or commitment is defined |
| SM-C4, SM-C5 | no profile, fallback or dual-signature design is proposed |
| SM-C6 | no category is written as a cost |
| CR-C1 | NIST's twelve negative ACVP sample cases and 78 derived ones on the function; derived cases are labelled and never presented as published ones; none accepted |
| CR-C2 | both signers reproduced the published keys and signatures byte for byte where a case publishes its seeds, the signer implements its parameter sets and its trees could be built; what could not run is listed |
| CR-C3 | not applicable to ML-DSA here; no secret key of anyone's is used |
| CR-C4 | twenty-two single-change controls on the new code, each caught by its intended test |
| CR-C5 | unsupported, refused, rejected, no verdict and unexecuted are kept apart and never equated with an acceptance; the interface-level rejection of an input not implemented is kept apart from primitive-level execution (section 4.4) |
| CR-C6 | the verifier, NIST's vectors, the RFC copies and the two libraries are pinned by commit, version or SHA-512; a change of any of them voids the findings |

## 7. Unresolved

- U-1. HSS verification of a whole message by the published code: it has no interface for it.
- U-2. The whole-message function of `LMSVerifier2`: internal, like `LMSVerifier3`'s, and not probed; `LMSVerifier`
  has none.
- U-3. The signers on RFC 8554 Test Case 1 (no private key published) and RFC 9858 A.4 (a height-20 tree).
- U-4. Changes to the SHAKE256 known answers: the verifier does not implement SHAKE256, and the EVM has no SHAKE256.
- U-5. A second verifier and an XMSS verifier: deferred by the owner.
- U-6. Whether an application could be misled by `LMSVerifier2` stating a failed check for an input it cannot read.
- U-7. The verifier remains one unaudited implementation; agreement on these inputs is not a correctness claim.

## 8. Reproduction

```text
# EXT and the tool environment are those of stateful hash feasibility 01 (record, section 8); RFC_DIR holds the two
# RFC copies whose SHA-512 experiments/shc01/case-plan.json names
TOOLS/bin/python -I tools/shc_vectors.py build experiments/shc01/case-plan.json experiments/shc01/known-answers.json RFC_DIR OUT/vectors.json
cd evm    # after the install path of evm/README.md
node src/shc.mjs --ext EXT --solc-dir SOLC_DIR --pins lms-upstream.lock.json --plan ../experiments/shc01/case-plan.json \
     --vectors OUT/vectors.json --out OUT/evm
cd ..
python -m walletwall_quantum.shc analyze --evm OUT/evm --vectors OUT/vectors.json --plan experiments/shc01/case-plan.json --out OUT
python -I tools/shc_report.py PACKAGE research/stateful-hash-conformance-01-results.md --check
```

The tool refuses an RFC copy that differs from its pin and committed known answers that differ from the extraction.

## 9. Evidence

Package `evidence/stateful-hash-conformance-01` (subject `ql-stateful-hash-conformance-01`), manifest identity

`820d679e4bb451e13b184b820afcdeb6445460767500c19b8c538da5ae8ac89cb85daba9f6968c6e4f7677c0173f1b0ad23b17e31d0a48fbe160058524aa60c7`

produced from commit `d60c4b267eceaa4ff5451d44b6355d7e702b7b1c` on Linux (WSL2, x86_64). It holds the seven records of the measurement, the
analysis record, the cases and the plan and known answers they were made from, the environment, the pin lock, the
compiler verification record, the list of the tool files with their SHA-512, the source list with the SHA-512 of each
copy read, and three verification records: both runs are identical, the cases included; every deliberate change to the
new code made its intended test fail; the test suites passed at the producing commit. The package verifies with
`wwql evidence check`, its Python twin, GNU `sha512sum -c` and the public WWIP 0.1 verifier. Identity and integrity
only: the package is not signed. No other evidence package is changed.

## 10. Limitations and non-claims

- This record adds no verifier and defines no scheme, parameter set, combiner, state-management method or profile. It
  does not say that a stateful credential should or should not be used.
- Gas is gas on a local simulated EVM: not fees.
- The verifier is third-party research code at one commit, which its authors call unaudited. Agreement on these inputs
  is not a correctness claim.
- The known answers are few: eight signatures in six cases, six of them of four parameter sets the verifier implements.
  Derived cases are changes made here, not published ones, and the libraries judged only the cases made here.
- The scope against which every answer is read is the one each contract states, with the two readings of section 1; a
  profile's would be narrower.
- Nothing here examines signing hardware, signing software or backup procedures.
- Nothing here concerns a real key, a wallet, a network or a production system.
