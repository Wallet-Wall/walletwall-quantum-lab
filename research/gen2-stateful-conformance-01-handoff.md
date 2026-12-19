# Gen-2 stateful conformance 01: handoff to Vault engineering

| | |
|---|---|
| From | WalletWall Quantum Lab (research). The lab owns these findings and nothing in the Vault. |
| To | The Vault engineering work on the experimental Generation-2 guardian and delayed recovery closures. |
| Status | Information only. Nothing here decides, selects, admits or requires anything, and nothing in the Vault repository was changed or deployed. |
| Evidence | `evidence/gen2-stateful-conformance-01`; record `research/GEN2-STATEFUL-CONFORMANCE-01.md`; tables `research/gen2-stateful-conformance-01-results.md`. Every figure below is in those tables. |
| Vault revisions read | `9891c747abc13256dccdf51e50857ef5b2dce7e0` (guardian closure) and `829f7fa1f4d1edae1fda118df8664499571d9be1` (delayed recovery closure), the revisions Gen-2 guardian conformance 01 pinned, every file read held to the same SHA-512 in `evm/g2g-vault.lock.json`. |

## What was tested, in one paragraph

The two closures were deployed in an isolated local EVM and taken through scripted state changes at pinned block
times: recoveries executed, rosters replaced, a request recorded, carried across roster replacements and executed.
After named steps the messages each closure computes were read and compared with independently built fields, signed
by six implementations, and put to all of them, to noble and to the verifier. Findings come in two kinds, kept
apart: **verifier conformance** (V) and **authorization behaviour observed** on the scripted inputs (B).

## Findings

| Id | Kind | Finding | Label | Where |
|---|---|---|---|---|
| S-V1 | V | All 83 messages of the 29 profiles equal the field layouts in the lab's plan, at five states. Every message function of both closures was read where every generation it carries is nonzero and no two are equal: each generation is in the slot the sources state. This closes the gap the previous handoff named (its H-2). | Measured | results 3 |
| S-V2 | V | The possession message of the delayed recovery closure carries the generation its request was approved under (2), read where the credential generation was 1 and the current guardian generation 3. | Measured | results 3 |
| S-V3 | V | Six implementations and noble derive the same 17 keys and produce the same bytes for all 166 valid signatures; all are accepted by every party. | Measured | results 4 |
| S-V4 | V | None of 2,600 invalid cases is accepted by anyone. For the 19 profiles whose role or seat changed hands, a valid signature by the superseded key over the current message, and the current signature checked against the superseded key, are rejected by every party. | Measured | results 5 |
| S-V5 | V | A signature of the wrong length still reverts on chain where three parties answer false (87 cases), as in both earlier studies. | Measured | results 6 |
| S-B1 | B | All 46 scripted calls did what the lab's plan expected: 10 state changes accepted, 13 control trials accepted, 23 trials refused with the named error expected. | Measured | results 9 |
| S-B2 | B | Calls signed by a superseded credential, or approved by guardians of a superseded roster, were refused in every trial made, including when only the ML-DSA-65 leg was the superseded party's; the same calls by the current parties were accepted. | Measured | results 9 |
| S-B3 | B | Window boundaries, with a request executable at 2,200,604,810 and expiring at 2,201,814,410: execution refused at 2,200,604,809, accepted at 2,200,604,810 and at 2,201,814,409, refused at 2,201,814,410. An initiation was accepted in the second of its deadline and refused one second after. A cancellation by quorum was accepted one second before a request expired and refused in the second it expired. | Measured | results 9 |
| S-B4 | B | A request approved by one roster was executed after that roster was replaced, as the recovery closure's README states. | Measured | results 9 |

## What Vault engineering may want to do with them (its decisions)

- **S-B3.** Neither README states whether a deadline is inclusive; the lab read it from the comparison in the code
  and observed it on the initiation only. If the intended rule is the one observed, stating it where the window is
  documented would let a reader check it without the source.
- **S-V2, S-B4.** The possession message binds the incoming credential to the approving generation while the roster
  may since have changed more than once. The lab observed that this is what the code does and what the README says;
  whether it is the intended trust model is the Vault's question.
- **S-V1 to S-V4.** These are evidence toward, and not a discharge of, the open assumption the closures state about
  the verifier's correctness.
- A vector or gas figure for any of these calls depends on the block times of the calls before it. The lab pins the
  first block and every call; a vector that does not record them cannot be reproduced.

## What must not be said on the strength of this

- Not that the verifier is correct, sound or audited. Its authors state that it is unaudited research code.
- Not that guardian recovery, roster replacement or delayed recovery is correct or safe, or that any Generation-2
  requirement is met. The V findings are verifier conformance; the B findings are observations on 46 calls. Neither
  is end-to-end authorization assurance.
- Not that superseded keys are refused in general: they were refused in the trials listed, and the closures' other
  paths were not tried.
- Not that the threshold, the order of seats, the classical cancellation or its bound was tested. They were not.
- Not that the gas figures are costs on any network.
- Not that seven independent implementations agree: two of the six are builds of one code base, and noble is the
  library the verifier's key expansion is built on.

## What was not covered

The classical cancellation (signed with ECDSA alone) and its bound; repeated or decreasing seats and the threshold
beyond two valid approvals; deadlines of functions other than the initiation and every deadline of the guardian
closure; an incoming party that shares a key with a seated one; an execution or an initiation after a cancellation
by quorum; a wrong nonce other than one replayed recovery; other orders of the same acts; key handles of
another form; anything on a public network. Proposed as R-40.

## Reproducing

Commands are in `evm/README.md`. Both commits are public. If a later commit changes a closure's messages or
functions, the verifier pin or the vendored sources, this evidence no longer describes it and the study should be
run again (R-41).
