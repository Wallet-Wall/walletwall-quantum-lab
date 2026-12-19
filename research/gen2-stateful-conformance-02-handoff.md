# Gen-2 stateful conformance 02: handoff to Vault engineering

| | |
|---|---|
| From | WalletWall Quantum Lab (research). The lab owns these findings and nothing in the Vault. |
| To | The Vault engineering work on the experimental Generation-2 guardian and delayed recovery closures. |
| Status | Information only. Nothing here decides, selects, admits or requires anything. No contract was changed, nothing was deployed, and no change is proposed. |
| Evidence | `evidence/gen2-stateful-conformance-02`; record `research/GEN2-STATEFUL-CONFORMANCE-02.md`; tables `research/gen2-stateful-conformance-02-results.md`. Every figure below is in those tables. |
| Vault revisions read | `9891c747abc13256dccdf51e50857ef5b2dce7e0` (guardian closure) and `829f7fa1f4d1edae1fda118df8664499571d9be1` (delayed recovery closure), the revisions the earlier studies pinned, every file read held to the same SHA-512 in `evm/g2g-vault.lock.json`. |

## What was tested, in one paragraph

The authorization behaviour the first stateful study listed as not exercised. Both closures were taken through 162
scripted calls at pinned block times in an isolated local EVM: 28 that changed state and 134 trials on snapshots, of
which 103 were refused. After every call the closure's state was read and compared with a state derived from the
lab's plan alone. This is behaviour observed on those calls. It is not verifier conformance (re-measured unchanged
by the same harness, and not the subject here) and it is not end-to-end authorization assurance.

Two kinds of row follow. **M**: measured behaviour that agrees with what the pinned README or source comments state
as intended. **A**: an ambiguity, where the sources are silent or can be read two ways. "Intended" always means what
the prototype's own sources say; the lab sets and assesses no requirement.

## Findings

| Id | Kind | Finding | Where |
|---|---|---|---|
| T-M1 | M | All 162 calls did what the lab's plan expected, and after each the closure reported the state derived for it. Every one of the 103 refusals was a revert with the expected named error. | results 9 |
| T-M2 | M | Classical cancellation: accepted on the credential's ECDSA signature alone; refused when signed by the superseded credential, a guardian or the incoming credential; accepted up to one second before its request expired and refused in the second of expiry. | results 9 |
| T-M3 | M | The count: with a limit of 2, a third cancellation was refused. It was still refused after a quorum's cancellation, a roster replacement, a request left to expire and new initiations. After an execution the closure reported 0, and the new credential's cancellation was counted 1. | results 9 |
| T-M4 | M | The seconds: the closure reported 1,000 and then 1,815,399 for the two cancellations of one epoch, as derived, against the bound of 3,628,800 it reports itself. | results 9 |
| T-M5 | M | A cancellation made for one request was refused against the next: for its nonce when that was spent, and for its signature when the nonce was still current. A proof of possession made for one request was refused against the next request to the same credential. | results 9 |
| T-M6 | M | Seats: one seat twice, seats in decreasing order, seat 3 and seat 255 were refused in each of the four functions that take seats, 13 trials. One valid approval beside one that was not was refused, naming the second seat. | results 9 |
| T-M7 | M | Deadlines: each of the eight functions that takes one was accepted in the second of its deadline and refused one second later. | results 9 |
| T-M8 | M | After a classical cancellation and after a quorum's cancellation: execution refused, further cancellation refused, a new initiation accepted. | results 9 |
| T-A1 | A | The cancellation nonce is not returned to zero at execution, although the count and the seconds are: the new credential's first cancellation used nonce 2. The README is silent. | record 6, A-1 |
| T-A2 | A | The seconds accounted for a cancellation include time inside the request's executable window (604,800 at the first executable second, 1,814,399 in the last). The sources call them seconds of pending recovery discarded. | record 6, A-2 |
| T-A3 | A | The reported bound of 3,628,800 cannot be reached, since each cancellation accounts at most 1,814,399. Whether the bound is meant as an upper bound or as the attainable figure is not stated. | record 6, A-3 |
| T-A4 | A | With the count spent, a classical cancellation is refused as exhausted before its nonce or signature is read, so the spent count can be learned with no key. No order of checks is stated. | record 6, A-4 |
| T-A5 | A | Error arguments mean different things: a guardian refusal carries the roster seat number; the incoming credential's refusal at execution carries a constant 0. | record 6, A-6 |
| T-A6 | A | One expired request answers three ways: `RecoveryExpired` to an execution, `NoRecovery` to either cancellation. A cancelled request keeps its fields; an executed one is deleted. Consistent with the README, and possibly surprising to an integrator. | record 6, A-7 |
| T-A7 | A | A roster replacement that seats the incoming credential of a recorded request is accepted, and the request then cannot be executed. The sources say a quorum cannot veto its own request by rotating, and also that the incoming credential must be nobody's seat. The replacement needs that credential's own signatures. | record 6, A-8 |
| T-A8 | A | A superseded credential can be recorded as the incoming credential of a new request, and a superseded roster can be seated again. The sources say superseded parties lose authority and that a quorum may choose any credential not already in the vault. | record 6, A-9 |
| T-A9 | A | Deadlines are inclusive in all eight functions; neither README says so. | record 6, A-10 |

## What Vault engineering may want to do with them (its decisions)

- The **A** rows are questions. For each, the answer may be "intended as observed", in which case a sentence in the
  README would close it, or "not intended", which is the Vault's to assess. The lab does not say which.
- The **M** rows are evidence that the closures did, on these calls, what their sources say. They discharge nothing.

## What must not be said on the strength of this

- Not that the closures are correct, safe or audited, or that any Generation-2 requirement is met. This is
  behaviour observed on 162 calls and is not end-to-end authorization assurance; it is kept apart from verifier
  conformance throughout.
- Not that the classical cancellation is bounded as a requirement needs: one limit, one delay and one expiry were
  tried, and the admitted bound is the owner's decision.
- Not that a refused call leaving the state unchanged is a finding: a reverted transaction cannot change state.
- Not that the order of checks is established beyond the ten pairs of the record's section 4.8.
- Not that anything untried is refused. The record's section 8 lists what was not exercised.

## What was not covered

A spend to the zero address; an asset that misreports a transfer; a key blob or a verifier whose code changes; a
wrong proof of possession of an incoming guardian; a party sharing one key with a seated one; a classical
cancellation in the second of its request's initiation; malformed cancellation signatures by the right key; other
parameters, a limit of zero included; other orders of the same acts; anything on a public network.

## Reproducing

Commands are in `evm/README.md`. Both commits are public. If a later commit changes a closure's functions or
messages, the verifier pin or the vendored sources, this evidence no longer describes it and the study should be run
again (R-41).
