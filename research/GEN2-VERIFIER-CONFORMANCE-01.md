# Gen-2 verifier conformance 01 (R-39)

| | |
|---|---|
| Status | Published research record, for independent review. Nothing here is a production security claim, a selection or an admission. |
| Question | Is the ML-DSA-65 verifier that the experimental Generation-2 closures of the public Vault repository call the build the lab has already tested, does it give the answers FIPS 204 requires on the standard batteries, and do independent implementations and that verifier agree on signatures over the closures' own spend and rotation messages, valid and invalid? |
| Done | The verifier built from the sources the Vault vendors and compared with the Vault's build record and with the upstream build. The NIST ACVP and Wycheproof ML-DSA-65 verification cases of EVM ML-DSA conformance 01 (225) replayed on it and compared with that study's sealed records. The two closures compiled as the Vault compiles them and their view functions called, to read the four contexts and twelve messages they compute. Keys and 24 valid signatures made by six implementations; 195 invalid cases, each one stated change from a valid one; every case put to the six implementations, to noble and to the verifier. Gas of every verification. |
| Not done | No spend and no rotation executed, and nothing concluded about the closures' own logic or trust model. No key data that is not the expansion of a key from KeyGen; no malformed key handle. No message of a closure after a rotation. No ML-DSA-44 or ML-DSA-87. No fuzzing, formal analysis or review of the verifier's source. No public network and no transaction on any chain. Nothing in the Vault, in a frozen specification, in an admission record or in an earlier evidence package is changed. |
| Evidence | `evidence/gen2-verifier-conformance-01`, identity `34feefe6a5571b7cd3a03503211ff29dc78221226a92eea8c512b02e976669756f609d4ad6518f6ea63be627bce63f2585ea6ab74cc670577d96c4fc2bdb22e5`, produced from commit `076f7a9aa5f5dbed412d1a5ace5546c2b0e20db2`. Tables: `research/gen2-verifier-conformance-01-results.md` (generated). Handoff for Vault engineering: `research/gen2-verifier-conformance-01-handoff.md`. |

Labels used throughout: **Measured** (read on the harness in this study), **Read** (stated by a cited source),
**Derived** (arithmetic or inference on measured or read facts, stated with its inputs). Sources are cited by the ids
of the package's `inputs/sources.json` (S-01 to S-08), listed with their status in `research/SOURCES.md`.

## 1. The gap, and why this one

EVM ML-DSA conformance 01 ran the standard batteries through the published on-chain ML-DSA verifiers, and verifier
regression 01 made that re-runnable. Since then the public Vault repository has gained two experimental prototypes,
called closures, that verify an ML-DSA-65 signature on chain before an asset moves or a credential changes (S-04,
S-05). Their READMEs state, as an assumption nothing there establishes, that the pinned third-party verifier is a
correct ML-DSA-65 verifier (Read, S-04). Three things were open and could be answered locally with published code and
vectors:

1. whether the bytes the closures call are bytes the lab has tested;
2. whether the standard batteries give the same answers on those bytes;
3. whether signatures over the messages the closures actually compute, made by implementations other than the one
   the Vault's own tests sign with, are accepted, and whether invalid ones are refused alike by all.

This record answers those three and nothing wider. It does not assess the closures.

## 2. What was read

- **FIPS 204 (S-01).** ML-DSA.Sign and ML-DSA.Verify (Algorithms 2 and 3) format the message as a zero byte, the
  context's length, the context and the message; HashML-DSA (Algorithms 4 and 5) starts with a one byte and adds an
  object identifier and a digest; the internal interface takes the formatted message as given. A signature is
  encoded as the challenge, the response and the hint (Algorithm 26), 3,309 bytes for ML-DSA-65 (Table 2). Section
  3.6.2: an implementation that can accept a public key or a signature of another length "shall return false
  whenever the lengths of either of these inputs differ from their lengths specified in this standard".
- **The Vault's spend closure (S-04, a public draft).** One function moves the asset, and only if an ECDSA signature
  and an ML-DSA-65 signature both cover one fixed-width message of 436 bytes and 17 fields; the verifier is called
  with a 40-byte key handle, the message itself, the signature and a context string, and anything but a successful
  call returning 32 bytes that hold 1 refuses. The verifier is the one its verifier spike vendors, with source pins
  and a build record.
- **The Vault's rotation closure (S-05, not public when read; published since, section 10).** The spend closure with the credential in storage and
  a second function that replaces it: the outgoing credential signs a rotation message and the incoming one signs a
  possession message, each under its own context. Its source states message lengths of 424 and 476 bytes.
- **EVM ML-DSA conformance 01 (S-08).** Its sealed records of the entry `zknox-65-code`, the build of the same
  upstream commit from the upstream sources, are the baseline here.

## 3. Method

**The verifier.** The harness compiles the verifier twice with the vendor's compiler and profile: from the nine
source files the Vault vendors, and from the lab's pinned upstream checkout (S-03). It stops unless the first build
has the creation and runtime digests the Vault's build record states, the two builds have the same runtime code once
the compiler's metadata tail is set aside, the code it deploys is that runtime with the helper's address in the
immutable, and every verifier file is the same bytes in both Vault commits. It tests the first build: the Vault's
bytes.

**The messages.** The two closures are compiled as the Vault compiles them and deployed beside the verifier with a
synthetic credential. Only view functions are called: the context, the message type, the role and, for three acts
(ordinary values, every numeric field zero, every numeric field at its greatest value), the message. Each message
must equal the concatenation of its fields in the order and at the widths the plan states
(`experiments/g2v01/plan.json`), with each field obtained without the closure's encoder; the one exception is the
credential generation, which is read from the closure and must be zero.

**Keys and signatures.** Three keys from labelled seeds. Each of the six implementations the lab has validated
(RustCrypto ml-dsa, fips204, two builds of libcrux, the OpenSSL command line, dilithium-py) derives every key and
signs every message, once with a randomizer of 32 zero bytes and once with a labelled one; a key or signature is used
only if all answers are the same bytes, and the public keys must be the ones noble derived for the verifier. noble
signs the same inputs in the harness. The two libcrux builds are one code base, and noble is the library the
verifier's key expansion is built on; the other four are separate code.

**Invalid cases.** For each of the four message profiles, edits of the valid case of the first act, each one stated
change: one bit in each field; the message shorter, longer or empty; the context empty, changed, shorter, longer or
another profile's; another profile's, another act's or another key's valid signature; another key as the key
argument; the signer's signature over a digest of the message, through HashML-DSA, or through the internal
interface; and eleven edits of the signature's bytes. The expectation of each is a refusal. None has a published
expected answer: the expectation rests on FIPS 204 as read above and stands only where no party accepts.

**Reading an answer.** A party's answer is accepted, rejected (the verification said no) or refused (the input never
reached the verification, or the tool around it declined it). On chain, accepted is exactly the closures' rule; a
revert is a refusal, and a call that ran out of gas, or returned anything else, is no answer and is never read as a
rejection. A valid case needs every party to accept; an invalid one needs no party to accept and every party to
reject or refuse. A run must hold exactly the cases the plan calls for.

**The battery.** The ML-DSA-65 cases of EVM ML-DSA conformance 01 are built again from the pinned files (the case
file's digest must be the baseline's) and replayed on this deployment through the same forwarding probe; each must
have the baseline's outcome, detail and gas.

**Runs.** Everything was produced twice in separate processes from a clean checkout of the producing commit, under
Linux (WSL2), and the two runs are identical byte for byte. 36 deliberate defects, one at a time, each made the test
written for that rule fail.

## 4. Results (Measured)

### 4.1 Which verifier the closures call

The build from the Vault's vendored sources reproduces the Vault's build record, digest for digest, and the code
tested here is that build (results section 1). It is not byte-identical to the build from the upstream sources that
the lab's earlier studies ran: the Vault's copies of the nine source files end 5,518 lines with CR LF where the
upstream files end none, so the two sets of files differ in every file while being the same text once line endings
are set aside. The compiler's metadata tail commits to the sources, so the two runtimes differ in that tail and
nowhere else: the same length (24,272 bytes), the same code without the tail, different SHA-256, and therefore
different code hashes on chain. The three key-expansion modules differ in the same way and no other.

### 4.2 The battery on those bytes

All 225 cases have the baseline's outcome, detail and gas (results section 2). 221 were put to the verifier; the
other 4 use keys of the wrong length that the vendor's key preparation refuses before any call, as in the baseline.
No wrong answer: 82 valid cases accepted; of the 143 invalid ones, 131 answered false, 8 reverted and 4 never reached
the verifier.

### 4.3 The closures' messages

The spend closure's message is 436 bytes in 17 fields, as its source states. The rotation closure's messages are 444
bytes (spend) and 496 bytes (rotation and possession), not the 424 and 476 its source comments state; the layout in
the plan matches the encoder field by field, and the comments are 20 bytes short (results section 3). The contexts,
message types and roles the closures return equal the strings the plan holds.

### 4.4 Valid signatures

All six implementations derived the same three keys as noble. All 24 valid signatures are the same bytes from all
six and from noble, and every party accepts every one (results section 4).

### 4.5 Invalid cases

None of the 195 invalid cases is accepted by any party. 179 are rejected by every party. On the other 16 the parties
differ in level only (results sections 5 and 6):

- **A signature of the wrong length** (empty, one byte short, one byte long; 12 cases). The verifier reverts and the
  four Rust builds refuse at their fixed-size interface; OpenSSL, dilithium-py and noble answer false. FIPS 204
  section 3.6.2 asks for false from an implementation that can take such a length. The closures treat a revert as a
  refusal, so the outcome there is the same.
- **The empty message** (4 cases). The OpenSSL command line refuses an empty message, a limit of that tool the
  earlier studies recorded; everyone else answers false.

Within the battery the same kind of difference appears on the inputs EVM ML-DSA conformance 01 described: a context
over 255 bytes and a signature of the wrong length revert on chain.

### 4.6 Cost

One accepted verification of a closure message used 1,704,758 to 1,716,295 gas through the forwarding probe, and
1,784,068 to 1,796,085 as a direct transaction to the verifier, of which 82,140 to 84,432 is calldata (results
section 7). Depositing one expanded key (40,320 bytes) cost 8,710,033 to 8,710,285. A refused wrong-length signature
cost 3,788 to 3,789; a rejected invalid case 49,045 to 1,716,389, since most invalid inputs are rejected only after
the whole computation. Beside these, the Vault's own records (Read, S-04 and S-05) give 1,828,391 to 1,855,413 for a
whole spend and 3,669,934 for a rotation with its two verifications: whole calls of a closure, a different quantity
from a verification, shown for scale and not subtracted.

## 5. What this does and does not show

It shows that on these inputs the verifier the closures call answers as six implementations and noble do, that it is
the upstream code the lab had already run the batteries on, and that signatures over the closures' real messages
interoperate at the byte level across implementations.

It does not show that the verifier is correct on inputs outside these cases, that the closures are, or that any
Vault requirement is met. Agreement among implementations of one scheme says nothing about the scheme; that is a
question of foundations, which diverse authorization 01 studied.

## 6. Limitations

- The cases are finite, and the invalid ones have no published expectation (section 3).
- Only the verifier is tested. The closures' functions that change state, their ECDSA leg, their nonces and their
  identity checks are not executed.
- Every key is the vendor's expansion of a key from KeyGen. Key data of another origin, and key handles of another
  form, are outside this increment; EVM ML-DSA conformance 01 records what binds key data to a key.
- The rotation closure's commit was not public when the evidence was sealed (S-05). It has been published since and
  its pinned files found unchanged (section 10). The later commits of that Vault branch were not tested.
- The closures were compiled here. Their runtime sizes equal the sizes the Vault records (4,609 and 7,254 bytes);
  their code hashes, which enter the messages, are this build's and were not compared with a Vault build.
- Every message is of a closure that was never rotated (generation zero).
- noble is not independent of the verifier's key expansion; the two libcrux builds are one code base.
- A simulated EVM (Hardhat EDR) is not a mainnet client. Gas is execution gas, not a fee.
- The verifier's authors state that it is unaudited research code.

## 7. Open questions and proposals

| Id | Question | Status |
|---|---|---|
| G2V-U1 | Should the Vault's vendored sources carry the upstream line endings, so that its build is byte-identical to a build from upstream? | For Vault engineering; either choice is consistent with these results |
| G2V-U2 | Should a caller of this verifier rely on a revert for a wrong-length signature, given FIPS 204 section 3.6.2? | The closures already refuse on a revert; for Vault engineering |
| G2V-U3 | Does the verifier answer correctly beyond these cases? | Unresolved, as EMC-U1 |

Proposed (not started): R-40, the closures end to end (a spend and a rotation with signatures from independent
implementations, key handles of other forms, a message after a rotation); R-41,
this study again whenever the Vault changes its verifier pin, its vendored sources or a closure's message.

## 8. Independent review and dispositions

One independent review by an AI reviewer (not an audit) read the harness, the plan, the tests and a development
run's records before anything was sealed. It reported no wrong figure and twelve findings; each was checked against
the code and the dispositions are below.

| # | Level | Finding | Disposition |
|---|---|---|---|
| 1 | MEDIUM | A forwarded call that ran out of gas was asked again directly and its answer read without a length check | Applied: there is no second ask; such a call stays no verdict, and an answer obtained another way is refused by the analysis |
| 2 | MEDIUM | A disagreement between implementations on the HashML-DSA or internal signature would have silently dropped the case | Applied: both constructions are required; at least two implementations must offer each and all must give the same bytes |
| 3 | MEDIUM | Nothing required the expected cases to be present | Applied: the plan determines the exact set of cases, and the builder and the analysis both refuse any other set |
| 4 | MEDIUM | "225 replayed" overstated: 4 cases never reach the verifier | Applied: the tables say how many were put to the verifier and how many were not (section 4.2) |
| 5 | MEDIUM | The differences of level inside the battery were not listed | Applied: results section 6 lists how the verifier and noble each answered the battery's invalid cases |
| 6 | MEDIUM | The plan and the records name an unpublished Vault commit and describe its messages | Stated wherever it matters (sections 2 and 6, the pin lock, the handoff). The owner decided to publish; the commit became public before this record did (section 10) |
| 7 | LOW | The verifier's files were pinned under the published commit only | Applied: pinned under both commits and required to be the same bytes |
| 8 | LOW | "The same code" was measured on the runtime only, and on compiler output, not on deployed code | Applied: worded as runtime code; the deployed code is compared with the build, and the tail's length and the immutable's positions with the Vault's record |
| 9 | LOW | The lengths the Vault's source states are typed into the plan | Kept, and said: the plan is an input of the package, and the results header names it |
| 10 | LOW | The baseline's records were read without checking them against the baseline's own digest list | Applied |
| 11 | LOW | The credential generation is read only from the closure | Applied: it must be zero; a message after a rotation is listed as not done |
| 12 | LOW | Wording (six "independent" implementations; "as the Vault compiles them") | Applied: the two libcrux builds are called one code base; the closures' build is compared by size only, and section 6 says so |

The review also named cases it would add: key handles of other forms, malformed key data, the closures end to end, a
message after a rotation, and further non-canonical encodings on closure messages. The first two touch what binds key
data to a key, which this increment leaves to the earlier study; the others are R-40.

## 9. Evidence and reproduction

`evidence/gen2-verifier-conformance-01` (identity `34feefe6a5571b7cd3a03503211ff29dc78221226a92eea8c512b02e976669756f609d4ad6518f6ea63be627bce63f2585ea6ab74cc670577d96c4fc2bdb22e5`, produced from commit `076f7a9aa5f5dbed412d1a5ace5546c2b0e20db2`) holds
the plan, both pin locks, the three compiler records, the cited sources, the execution environment, the world record
(the build comparison, the keys, the contexts and the twelve messages), the case index (every case without its byte
strings, which are kept as SHA-512; the case file is rebuilt by `python -m walletwall_quantum.g2v cases`), each
implementation's keys, signatures and opinions, the three records of the measurement, the analysis, the reproduction
record (two identical runs), the negative controls and the test runs. Commands are in `docs/WORKFLOW.md` and
`evm/README.md`.

## 10. Publication status of the second Vault commit (added after sealing)

When the evidence was sealed, commit `29d88794658906430fcc6ada92dd0da71976b982` of the Vault repository was not
public, and the plan and the pin lock inside the package say so in the words of that time. They are part of the
sealed inputs and are unchanged. Afterwards the Vault repository published that commit as the first commit of its
draft pull request 260. On 2026-12-19 (UTC) the lab fetched it by its hash from the public repository into an empty
checkout:

- the commit and its tree are the ones the evidence was made from;
- each of the 20 files pinned under that commit in `evm/g2v-vault.lock.json` has the pinned SHA-512;
- the head of that pull request at the time, two commits later, changes none of those files.

So the tested revision is now retrievable by anyone, and the part of the run that reads it can be reproduced. Nothing
was run again and no record of the package was touched. The two later commits of that Vault branch were not tested;
they change other files.
