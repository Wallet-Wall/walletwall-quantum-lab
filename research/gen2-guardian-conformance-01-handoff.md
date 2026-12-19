# Gen-2 guardian conformance 01: handoff to Vault engineering

| | |
|---|---|
| From | WalletWall Quantum Lab (research). The lab owns these findings and nothing in the Vault. |
| To | The Vault engineering work on the experimental Generation-2 guardian and delayed recovery closures. |
| Status | Information only. Nothing here decides, selects, admits or requires anything, and nothing in the Vault repository was changed. |
| Evidence | `evidence/gen2-guardian-conformance-01`; record `research/GEN2-GUARDIAN-CONFORMANCE-01.md`; tables `research/gen2-guardian-conformance-01-results.md`. Every figure below is in those tables. |
| Vault revisions read | `9891c747abc13256dccdf51e50857ef5b2dce7e0` (guardian closure) and `829f7fa1f4d1edae1fda118df8664499571d9be1` (delayed recovery closure), each fetched by hash from the public repository, every file read pinned by SHA-512 in `evm/g2g-vault.lock.json`. |

## What was tested, in one paragraph

The ML-DSA-65 verifier the two closures call, on the messages those closures compute for each role, against six
implementations and noble. Not the closures: no recovery was executed, no roster replaced, nothing spent or
cancelled. One recovery was initiated, once, at a pinned block time, only so that the two messages naming a recorded
request could be read.

## Findings

| Id | Finding | Kind | Where |
|---|---|---|---|
| H-1 | The verifier is the same bytes in both commits as in the two commits the first study read, and is the build the Vault records. | Measured | results 1 |
| H-2 | All 73 messages of the 25 profiles equal the field layouts in the lab's plan; the head is 340 bytes in every one, as both sources state. | Measured | results 3 |
| H-3 | Six implementations and noble derive the same nine keys and produce the same bytes for all 146 valid signatures, for every role: credential, guardian in each seat, incoming credential, incoming guardian in each seat. Every one is accepted by all of them and by the verifier. | Measured | results 3, 4 |
| H-4 | None of 2,136 invalid cases is accepted by anyone. A valid signature is refused when offered for another role, another seat of the same act, another act, or the same role and key in the other closure (600 cases), and under another profile's context (250 cases). | Measured | results 5 |
| H-5 | The possession message of the delayed recovery closure carries the window computed from the block time of the initiation. With the initiation mined at 2,100,000,000 the message, its signature and the verification are reproduced exactly in two separate runs; a bit changed in either time field makes every party refuse. | Measured | results 3, 5 |
| H-6 | A signature of the wrong length reverts on chain, as in the first study (75 cases); the Rust builds refuse it at their interface and three parties answer false. | Measured | results 6 |
| H-7 | One accepted verification costs 1,702,598 to 1,798,296 gas through a forwarding call, more for the longer roster messages. | Measured | results 7 |

## What Vault engineering may want to do with them (its decisions)

- **H-5.** Any vector or gas figure for the execution of a delayed recovery depends on the block time of the
  initiation. A vector that does not record that time cannot be reproduced.
- **H-2.** The generation slots could not be told apart here, because every generation is zero until a recovery or a
  roster replacement is executed. A check on a closure after such an act would measure them; the lab did not.
- **H-3, H-4.** These are evidence toward, and not a discharge of, the open assumption the closures state about the
  verifier's correctness.

## What must not be said on the strength of this

- Not that the verifier is correct, sound or audited. Its authors state that it is unaudited research code.
- Not that guardian recovery, roster replacement or delayed recovery is correct or safe, or that any Generation-2
  requirement is met. This is verifier conformance, not end-to-end authorization assurance.
- Not that the quorum threshold, the delay, the expiry, the cancellation bound or any generation counter was tested.
- Not that the gas figures are costs on any network, or the cost of a recovery.
- Not that seven independent implementations agree: two of the six are builds of one code base, and noble is the
  library the verifier's key expansion is built on.

## What was not covered

The closures' own logic and state changes beyond one initiation made as setup; the ECDSA leg; the classical
cancellation, which is signed with ECDSA alone; any message after a recovery or a roster replacement; the boundaries
of the recovery window; key handles of another form; key data that is not the vendor's expansion of a key from
KeyGen; anything on a public network. Proposed as R-40.

## Reproducing

Commands are in `evm/README.md`. Both commits are public. If a later commit changes a closure's message, the verifier
pin or the vendored sources, this evidence no longer describes it and the study should be run again (R-41).
