# Gen-2 guardian conformance 01 (R-42)

| | |
|---|---|
| Status | Published research record, for independent review. Nothing here is a production security claim, a selection or an admission. |
| Question | On the messages that the experimental Generation-2 guardian closure and delayed recovery closure of the public Vault repository compute, for every role that signs them, do independent ML-DSA-65 implementations and the verifier those closures call agree, on valid signatures and on invalid ones? |
| Done | Both closures fetched by commit hash from the public Vault repository and pinned. The harness of Gen-2 verifier conformance 01 generalised to read closures, parties and message functions from a plan, and shown to reproduce that study's sealed records byte for byte. 25 message profiles (eleven of the guardian closure, fourteen of the delayed recovery closure) across four roles; each message required to equal its fields obtained without the closure's encoder. One recovery request made at a pinned block time, so that the messages naming it can be read. Keys and 146 valid signatures from six implementations; 2,136 invalid cases, each one stated change from a valid one; every case put to the six implementations, to noble and to the verifier. The ML-DSA-65 battery replayed again. Gas of every verification. |
| Not done | No recovery executed, no roster replaced, no spend and no cancellation; one request initiated, as setup only. Nothing concluded about the closures' own logic, their thresholds, their delay and expiry accounting, their classical cancellation or their trust model. No message of a closure after a recovery or a roster replacement (every generation is zero). No key data that is not the expansion of a key from KeyGen; no malformed key handle. No fuzzing, formal analysis or review of the verifier's source. No public network. Nothing in the Vault, in a frozen specification, in an admission record or in an earlier evidence package is changed. |
| Evidence | `evidence/gen2-guardian-conformance-01`, identity `c2cac32c1104457618fb0d68f1eb9065bda0f8fb38782cdfede6ac4a865f7d285d61aeb239d2d0940a1facc58586f60a46e5ce2287ac6714c4a135b8a0a1ad36`, produced from commit `d826da520788f3ea16045e894a3858a2de0912bf`. Tables: `research/gen2-guardian-conformance-01-results.md` (generated). Handoff for Vault engineering: `research/gen2-guardian-conformance-01-handoff.md`. |

Labels used throughout: **Measured** (read on the harness in this study), **Read** (stated by a cited source),
**Derived** (arithmetic or inference on measured or read facts, stated with its inputs). Sources are cited by the ids
of the package's `inputs/sources.json` (S-01 to S-08), listed with their status in `research/SOURCES.md`.

## 1. The gap, and why this one

Gen-2 verifier conformance 01 tested the verifier the first two experimental closures call, on a spend and a
credential rotation. The Vault repository has since published two more: a guardian closure, in which a quorum of
guardians replaces the credential or the whole roster (S-03), and a delayed recovery closure, in which a recovery is
initiated, waits, and is executed by the incoming credential or cancelled (S-04). They add what the first study did
not have: four roles signing under their own contexts, one act signed from several seats, messages that carry a whole
roster, and one message that names block times. Whether independent signers interoperate on those messages, and
whether a signature made in one role, seat, act or closure is refused in another, was open.

This record answers that for the verifier and the implementations. It does not assess the closures.

## 2. What was read

- **FIPS 204 (S-01)**, as in the first study: the domain separation of pure ML-DSA, HashML-DSA and the internal
  interface, the signature's length and layout, and section 3.6.2 on inputs of another length.
- **The guardian closure (S-03).** Three functions change state: a spend, a recovery and a roster replacement. Five
  messages are signed with ML-DSA-65, each under its own context: the credential's spend, a guardian's approval of a
  recovery, the incoming credential's proof of possession, a guardian's approval of a new roster, and an incoming
  guardian's proof of possession. Every message starts with a head that its source states as 340 bytes and names
  both the credential generation and the guardian generation.
- **The delayed recovery closure (S-04).** A recovery is initiated by a quorum, becomes executable after a delay and
  expires after a further window. Six messages are signed with ML-DSA-65: the five kinds above, with the approval
  naming the delay and the expiry, and a guardian's cancellation of a recorded request. The possession message and
  the cancellation name the recorded request; the possession message carries the two block times of its window, and
  the roster generation that approved the request. A seventh message, the credential's own cancellation, is signed
  with ECDSA alone and never reaches the verifier; it is outside this study.
- **Gen-2 verifier conformance 01 (S-08)** and **EVM ML-DSA conformance 01 (S-07)**: the sealed packages this study
  compares itself with.

## 3. Method

**The harness.** The runner, the case builder and the analysis are those of the first study. That study wrote its two
closures into the runner; here the plan (`experiments/g2g01/plan.json`) states each closure's files, constructor
arguments, parties and message functions, and the runner reads them. To show that the generalisation changed
nothing, the first study was run again with this code from its own plan and pins, and each of its seven records was
compared with the sealed one.

**The verifier.** Built from the sources the Vault vendors, at the guardian commit, and held to the same twelve
checks as in the first study; every verifier file must be the same bytes in both commits.

**Parties.** Nine keys from labelled seeds: a credential, an incoming credential, three guardians, three incoming
guardians, and one key that holds no role. The same eight parties are used in both closures, so that a signature
made for one closure can be offered to the other. Each party, as the harness builds it, must be the party the
closure itself derives from the same signer and key handle.

**Messages.** For each profile and each of three acts the closure's message function is called and its result must
equal the concatenation of the fields in the plan's layout, each obtained without the closure's encoder. Two
limits of that check are stated in the tables: every generation is zero in this run, so which generation sits in
which slot is read from the source, not measured; and the head length the sources state is compared with the layout.

**The request and its block time.** Two messages of the delayed recovery closure name a recorded request, and one of
them carries block times. The runner therefore makes one state-changing call, once: it initiates a recovery, at a
block time the plan pins (2,100,000,000), signed by two guardians with secp256k1 keys derived from public labels
and with noble. The window is then computed from the pinned time and the closure's delay and expiry, which the plan
states and the closure must report, and the possession message must carry exactly those values. The analysis
computes the window again. This call is setup: nothing is concluded from its being accepted, and its gas is not a
figure of this study. The possession message exists once, not once per act.

**Signatures and cases.** As in the first study: each of six implementations derives every key and signs every
message, with a zero and with a labelled randomizer, and a key or signature is used only when all give the same
bytes; noble signs the same inputs. The invalid cases are one stated change from a valid case: one bit in each
field; the message's length; the context; another act's, another key's and every other profile's valid signature;
another key as the key argument; a signature over a digest, through HashML-DSA and through the internal interface;
and eleven edits of the signature's bytes. Profiles that are the same act signed from different seats share a
context, so the shared context is not offered as a wrong one: the seats are told apart by their signer and message.
None of the invalid cases has a published expected answer; each rests on FIPS 204 as read and stands only where no
party accepts.

**Runs.** Everything was produced twice in separate processes from a clean checkout of the producing commit, under
Linux (WSL2), and the two runs are identical byte for byte, the request and its block time included. 47 deliberate
defects, one at a time, each made the test written for that rule fail.

## 4. Results (Measured)

### 4.1 The generalised harness reproduces the first study

All seven records of Gen-2 verifier conformance 01, produced again by this commit's code, are identical byte for
byte to the sealed ones (`verification/replay-of-the-first-study.json`).

### 4.2 The verifier and the closures

The verifier's twelve checks hold, and its files are the same bytes in the two commits read here as in the first
study's (results section 1). The battery's 225 cases again have the sealed baseline's outcome, detail and gas, 221 of
them reaching the verifier (results section 2). Both closures have the runtime size the Vault records, 11,752 and
16,037 bytes.

### 4.3 Message encoding

All 73 messages equal their layouts (results section 3). The head is 340 bytes in every one, as both sources state.
The guardian closure's messages are 452, 629, 504 and 753 bytes; the delayed recovery closure's are 452, 645, 512,
413 and 753. The request was mined at the pinned time, and the possession message carries the window computed from
it: executable at 2,100,604,800, expiring at 2,101,814,400.

### 4.4 Signature interoperability

All six implementations derived the same nine keys as noble. All 146 valid signatures are the same bytes from all
six and from noble, and every party accepts every one (results section 4).

### 4.5 Roles and rejection

None of the 2,136 invalid cases is accepted by any party (results section 5). That includes the 600 cases in which a
valid signature of one profile is offered for another: another role, another seat of the same act, another act, or
the same role and key in the other closure; and the 250 in which a signature is checked under another profile's
context. 2,036 are rejected by every party. On the other 100 the parties differ in level only, in the two ways the
first study found: a signature of the wrong length reverts on chain and is refused by the four Rust builds where
OpenSSL, dilithium-py and noble answer false (75 cases), and the OpenSSL command line refuses an empty message (25).

### 4.6 Cost

One accepted verification used 1,702,598 to 1,798,296 gas through the forwarding probe, rising with the message's
length (results section 7): about 1.71 million for the 413- to 512-byte messages, about 1.75 million for the
approvals of a recovery and about 1.79 million for the 753-byte roster messages. Depositing one key cost 8,709,901 to
8,710,321. The Vault's own records (Read) give whole calls of a closure, which make from one to five verifications;
they are shown beside these for scale and are a different quantity.

## 5. What this does and does not show

It shows that, on these inputs, six implementations, noble and the verifier agree on the guardian and recovery
messages; that the messages are encoded as their layouts say; and that a signature is bound to its role, seat, act,
closure and, for the possession message, the request's window, in the sense that changing any of them makes every
party refuse.

It is verifier conformance. It is not end-to-end authorization assurance: the closures' functions that count a
quorum, enforce the delay and the expiry, advance a generation or bound a cancellation were not exercised, apart
from one initiation made as setup. It is not a review of the verifier or of the closures, and it does not bear on
any Vault requirement or admission.

## 6. Limitations

- The cases are finite, and the invalid ones have no published expectation.
- Every generation is zero. A message after a recovery or a roster replacement was not read, and the layout check
  cannot tell the generation slots apart.
- One request, at one pinned time, with one delay and one expiry (the values the Vault's measurement record states
  for its own deployment; experimental, admitted nowhere). The boundaries of the window were not exercised.
- The pinned block time must lie after the simulated chain's clock; the value chosen does until July 2036.
- The closures were compiled here; their runtime sizes equal the Vault's records, and their code hashes are this
  build's.
- Every key is the vendor's expansion of a key from KeyGen, and every key handle is the one `setKey` returns.
- noble is not independent of the verifier's key expansion; the two libcrux builds are one code base.
- A simulated EVM is not a mainnet client. Gas is execution gas, not a fee.
- The verifier's authors state that it is unaudited research code.
- The two Vault commits were the heads of draft pull requests when read. A later change to a closure's messages, to
  the verifier pin or to the vendored sources makes this evidence describe something else.

## 7. Open questions and proposals

| Id | Question | Status |
|---|---|---|
| G2G-U1 | Do the generation slots hold after a recovery and after a roster replacement? | Not measured here: needs executed acts (R-40) |
| G2G-U2 | Does the verifier answer correctly beyond these cases? | Unresolved, as G2V-U3 |

R-40 (the closures end to end) now covers four closures, and R-41 (run again when the Vault changes) applies to this
package as to the first. Both stay proposed.

## 8. Independent review and dispositions

One independent review by an AI reviewer (not an audit) read the generalised harness, the plan, the tests and a
development run's records before anything was sealed. It reported no wrong figure in the run, confirmed all 25
profiles against the two sources, and raised ten findings.

| # | Level | Finding | Disposition |
|---|---|---|---|
| 1 | HIGH | Three tests still expected the guardian-only plan and would fail; the one-act profile had no test | Applied: the tests derive their expectations from the plan; the one-act profile and the omitted case are tested |
| 2 | MEDIUM | Every generation is zero, so the layout check cannot tell the generation slots apart | Stated in the plan, the tables and this record (sections 3, 6, 7); not measured |
| 3 | MEDIUM | The parties passed to a message function were only echoed back by the encoder | Applied: each party must equal the one the closure derives from the same signer and handle |
| 4 | MEDIUM | The window was computed from parameters read from the closure only | Applied: the plan states the delay and the expiry, the closure must report them, and the analysis computes the window again |
| 5 | MEDIUM | Comments said only view functions are called; the tables said nothing about the request | Applied: the comments are corrected; the tables state the one call, that it is setup, and that its gas is not a figure |
| 6 | MEDIUM | Several plan rules were missing (shared contexts across more than two profiles, phases, the request's fields, argument and constructor tokens) | Applied, each with a test |
| 7 | LOW | Twelve plan rules had no failing test | Applied |
| 8 | LOW | "Another act" was chosen once for all profiles | Applied: per profile |
| 9 | LOW | A missing stated length in the first plan would now pass | Applied: the first plan must state one for every message; the second states its head length, which is compared |
| 10 | LOW | A count of zero verifications was dropped from a table row | Applied |

## 9. Evidence and reproduction

`evidence/gen2-guardian-conformance-01` (identity `c2cac32c1104457618fb0d68f1eb9065bda0f8fb38782cdfede6ac4a865f7d285d61aeb239d2d0940a1facc58586f60a46e5ce2287ac6714c4a135b8a0a1ad36`, produced from commit `d826da520788f3ea16045e894a3858a2de0912bf`)
holds the plan, both pin locks, the three compiler records, the cited sources, the execution environment, the world
record (the build comparison, the keys, the parties, the request, the contexts and the 73 messages), the case index,
each implementation's keys, signatures and opinions, the three records of the measurement, the analysis, the
reproduction record (two identical runs), the replay of the first study, the negative controls and the test runs.
Commands are in `docs/WORKFLOW.md` and `evm/README.md`.
