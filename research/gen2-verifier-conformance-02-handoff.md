# Gen-2 verifier conformance 02: handoff to Vault engineering

| | |
|---|---|
| From | WalletWall Quantum Lab (research). The lab owns these findings and nothing in the Vault. |
| To | The Vault engineering work on the experimental Generation-2 verifier replacement closure and verifier-independent recovery closure. |
| Status | Information only. Nothing here decides, selects, admits or requires anything. No contract was changed, nothing was deployed, and no change to a contract is proposed. |
| Evidence | `evidence/gen2-verifier-conformance-02`; record `research/GEN2-VERIFIER-CONFORMANCE-02.md`; tables `research/gen2-verifier-conformance-02-results.md`. Every figure below is in those tables. |
| Vault revision read | `24ec370dcb5476d4b91914c40389cc17166a779a`, the head of draft pull request 267 when read, for both closures, the two fixtures, the trust-boundaries document and the verifier's vendored sources; verified against the public repository, fetched by hash, every file read pinned by SHA-512 in `evm/g2v02-vault.lock.json`. The verifier replacement closure is the same tree at the heads of pull requests 264, 266 and 267; the recovery closure's contract is the same file at 266 and 267. Each of the three was moved once more after the pin, by a merge of your main; the directory that holds every file read is the same tree at each later head. |
| Supersedes | Nothing. The handoffs of the five earlier Gen-2 studies stand for the closures and revisions they pinned. |

## What was tested, in one paragraph

Twenty vaults of the two closures were born over six verifiers in an isolated local EVM and taken through 227
scripted calls at pinned block times: 65 on the replacement closure and 162 on the recovery closure. Each answer was
also derived a second time from the plan alone, by the order of checks read from your sources, and the two agree on
every call. The messages of 28 profiles were rebuilt field by field, signed by six implementations and noble, and
every case was put to four deployments of the verifier under the same key handles. This is behaviour observed on
those calls, and interoperability measured on those cases. It is not end-to-end authorization assurance, and
measured interoperability is not assurance of the implementation.

Three kinds of row follow. **A**: a sentence of a document to look at. **C**: a statement of your sources, with what
was measured of it. **N**: a note for your attention, neither a defect nor a request. "You say" quotes or summarises
your sources; "measured" is what the lab observed. The lab does not assess intent.

## To look at

| Id | Kind | You say | Measured | Suggested action |
|---|---|---|---|---|
| V-A1 | A | The recovery closure's README, in the row "The verifier answers again while a replacing request is pending", lists in one sentence that the credential spends again, that the guardians can withdraw the request, and that a second replacing initiation is refused as `VerifierAvailable`. The next row says that while a request is live no second request of either kind is accepted | The sentence can be read two ways. Read as a sequence it is what was measured: after the guardians' withdrawal, a replacing initiation was refused as `VerifierAvailable`. Read as a statement about the request while it is pending, it is not: a second replacing initiation was then refused as `RecoveryLive`, with the verifier answering or not | Say in the row that the second initiation follows the withdrawal, or name both answers. Lab finding L-1 |
| V-A2 | A | The trust-boundaries document, section 1, on the known answer: if it is not a valid signature, the verifier in place always fails it and the replacing path is open from birth; if the key's blobs were malformed, no verifier passes and the path never opens | In a vault born committing to a signature that is not valid for the known answer's text, the verifier in place answered a spend, and one fully approved replacing recovery to one working eligible verifier was refused as `VerifierFailsKnownAnswers`. By your source the incoming verifier is put the same answer, so the first sentence holds of the availability check alone | Say of an invalid known answer what the second sentence says of malformed blobs: an incoming verifier that verifies correctly does not pass. Lab finding L-2 |

## Your statements, with what was measured

| Id | Kind | You say | Measured |
|---|---|---|---|
| V-C1 | C | A replacement needs the credential's two factors under the verifier in place and its continuity signature under the incoming one | Each of the three signatures was needed; each was refused with the error of the party you name. The authorization offered as continuity, the continuity message under the other context, and a continuity signature made for another deployment of the same code were refused by the incoming verifier |
| V-C2 | C | Admissibility, the unchanged key and no return are read from the chain before any signature | Accept-everything code, a change of key and a return to a replaced verifier were each refused with no signature at all |
| V-C3 | C | A replaced verifier is never admissible again at that address; the admissible set is of code | Refused at once and two replacements later; another deployment of the same code at an address never used was accepted |
| V-C4 | C | Every message names the verifier, its code hash and the verifier generation, so a replacement kills what was signed before | In the replacement closure, a spend kept before a replacement was accepted when sent again before it and refused after it: whole, for the ECDSA signature, and with a fresh ECDSA signature, by the verifier. A replacement signed before was refused the same two ways. In a vault that moved to accept-everything code, the earlier ML-DSA-65 signature beside a fresh ECDSA signature was accepted: the second refusal is the verifier's. In the recovery closure the verifier changes only with the credential; approvals by guardians who kept their seats, made before an installation, were refused the same two ways after it |
| V-C5 | C | A vault whose verifier is dead cannot spend or replace it by the replacement closure | Both refused, for a verifier that reverts and for one that answers false |
| V-C6 | C | The replacing recovery opens only when the verifier in place fails its known answer, and the probe cannot be starved | Refused while the verifier answered, with and without signatures, under four gas limits that fund the probe; refused as `ProbeUnderfunded` under two that do not; accepted when the same verifier stopped answering. The band of gas limits just above the allowance, where your comparison decides, was not tried: that the probe cannot be starved at any limit is not shown here |
| V-C7 | C | Eligibility is read from the incoming verifier's code; eligible code must still pass both known answers | A build that was not named, accept-everything code and code that reverts were refused as not eligible, and an address with no code as having none; accept-everything code was refused so with no guardian signature at all. Eligible code that did not answer failed the known answers, with the guardians' signatures and with none. Accept-everything code that a vault's birth had named as eligible was refused as failing them too; by what that code is, it is the damaged answer it accepts (derived, not observed apart) |
| V-C8 | C | The credential and the verifier are installed atomically; a failed execution installs neither | Ten executions accepted, eight of them of replacing requests: credential, verifier, both generations and the retired set changed in the one call. 15 refused: the credential, the verifier and the request as before, the storage slots read unchanged. In one vault the replacement a request names stopped answering before maturity: the execution was refused, and accepted once it answered again |
| V-C9 | C | The guardians cannot withdraw a request while the verifier in place is dead; the credential's cancellation needs no verifier and is counted | The withdrawal was refused while the verifier did not answer and accepted, with the same parties and nonce, when it answered again. The cancellation was accepted in both states while the count allowed; a third in one epoch was refused before its nonce was read. A cancellation signed for an earlier request was refused against a later one |
| V-C10 | C | An expired request blocks nothing; deadlines are inclusive and expiries exclusive | Another initiation was refused in the last live second and accepted in the second of expiry; an execution was accepted in the last second of the window and refused in the second it closes |
| V-C11 | C | No key is republished: a handle names blobs that any deployment of the pinned verifier's code reads | The handles of the credential, the guardians and the known-answer key, published once at the first deployment, were accepted by every other deployment of the build they were put to, in replacements and after an installation. On 2,432 cases the three other deployments answered as the first did: 152 valid cases accepted at each, no invalid case at any. All of them are one build; that every eligible verifier must read the same blobs is your statement, and was not varied |
| V-C12 | C | The source states the lengths its encoder produces | A head of 332 bytes in one closure and 340 in the other; a replacement, a replacing initiation and an execution carried 7,204, 10,852 and 3,556 bytes of calldata, as your measurement records state |
| V-C13 | C | Availability is tested at initiation and not again; whether to test it again is an owner decision; by then the credential and the guardians each have a refusal that works | With the verifier answering again and nobody having cancelled, the request executed at maturity and replaced it. The guardians' withdrawal was accepted in that state. The credential's cancellation was accepted there while its count allowed; with the count spent it was refused as `ChallengeExhausted`, and the request executed. Lab finding L-3 |
| V-C14 | C | A probe allowance that is too low makes a working verifier look unavailable, and nothing on chain checks it | As stated: in a vault born with an allowance of 100,000 gas a replacing initiation was accepted while the verifier answered a spend in the same state. Lab finding L-4 |
| V-C15 | C | Admissible is not sound; an eligible verifier that passes both known answers and is wrong elsewhere validates its own installation | In a vault whose birth named your weak fixture, a replacing initiation was accepted with the guardians' ECDSA signatures and no ML-DSA-65 signature of theirs (the known answer it carried was the committed signature, which anyone can send), and separately the execution of a fully signed request on the incoming credential's ECDSA signature alone. One recovery carried from initiation to execution on ECDSA alone was not run. The same fixture was not reachable while the verifier in place answered. In the replacement closure, a vault whose birth named accept-everything code moved to it and then spent on ECDSA alone |

## Notes

| Id | Kind | Note |
|---|---|---|
| V-N1 | N | Your README says the message the credential signs under the verifier in place names the incoming verifier, its code hash and the handle the key has there, so the handle may differ there. What was measured beside that: no publication at the incoming verifier was needed. The first replacement kept the handle the key was published under at the first deployment. Where the lab published the same key a second time, at a build over another helper, a replacement naming the second handle was accepted, the vault then reported it, and a later one returned to the first. |
| V-N2 | N | The two closures name the incoming verifier's refusal differently (`VerifierNotAdmissible` in one, `VerifierNotEligible` in the other) for the same rule. This is not a defect; a reader of both may ask. |
| V-N3 | N | In the recovery closure, what a replacing initiation checks before any guardian signature was observed in this order, each link of it by a call carrying two faults: the deadline, a live request, the nonce, the seats, the parties, the incoming verifier's address and code, the known answer, the probe's funding, the availability of the verifier in place, the incoming verifier's two answers. The order among the four checks of the incoming verifier's address and code was not separated. The README does not state the whole order. |
| V-N4 | N | The lab did not find the boundary of the probe allowance. It used 3,000,000, your suite's value, and 100,000. One verification used about 1.7 million gas here, on a simulated EVM, which is no figure for any network. No change is asked. |
| V-N5 | N | The two closures treat accept-everything code named at birth differently, as their sources give: the replacement closure moved to it on the credential's word, with or without a continuity signature, since that code answers true to an empty one; the recovery closure refused it as failing the known answers. A vault of the replacement closure whose birth named code that reverts, or code that answers false, could not be moved to it. |
| V-N6 | N | Five errors each contract declares were met by no scripted call: `ZeroAddress`, `BadHandle`, `BadParameter`, `IdentityChanged` and `TransferFailed`. `IdentityChanged` needs code that changes after it was pinned, which the lab did not simulate. |
| V-N7 | N | Your statements about a limit of zero, about the least gas under which an initiation and an execution complete, and about a verifier that answers its known answer and refuses everything else, and that counted cancellations delay a recovery under a weak eligible verifier and do not stop it, were not measured. The lab did not run your suites. |
| V-N8 | N | The four deployments compared are one build. That they agree says nothing of a second implementation, and your rule for the same key (the same blob code) would not reach a verifier that stores keys another way, as your README says. |

## What must not be said on the strength of this

- Not that either closure is correct, safe or audited, or that any Generation-2 requirement is met. This is
  behaviour observed on 227 calls; it is kept apart from verifier conformance and is not end-to-end authorization
  assurance.
- Not that the verifier is sound, or that any eligible verifier is. Four deployments of one build answering alike
  is measured interoperability, not assurance of the implementation.
- Not that anything untried is refused. Every refusal named here is of one call in one state.
- Not that the two documentation items are defects of a contract. The contracts did what their code says; two
  sentences can be read to say something else, and a third (V-C13) holds of the credential only while its count
  is not spent.
- Not that the lab recommends a parameter, a verifier or a governance model. It measured what was named at birth.

## What was not covered

A verifier of another key format; a verifier that answers its known answer and refuses everything else; a key blob
or a verifier whose code changes; a limit of zero; other delays, windows and limits; the least gas of any call; a
gas limit just above the probe's allowance; one recovery carried from initiation to execution on ECDSA alone; a
withdrawal by the guardians kept and sent against a later request; a spend to the zero address; an asset that misreports a transfer; roster replacement and credential rotation, which
are other closures; the kernels; any network.
