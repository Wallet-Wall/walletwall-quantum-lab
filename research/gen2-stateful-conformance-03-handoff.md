# Gen-2 stateful conformance 03: handoff to Vault engineering

| | |
|---|---|
| From | WalletWall Quantum Lab (research). The lab owns these findings and nothing in the Vault. |
| To | The Vault engineering work on the experimental Generation-2 guardian and delayed recovery closures. |
| Status | Information only. Nothing here decides, selects, admits or requires anything. No contract was changed, nothing was deployed, and no change is proposed. |
| Evidence | `evidence/gen2-stateful-conformance-03`; record `research/GEN2-STATEFUL-CONFORMANCE-03.md`; tables `research/gen2-stateful-conformance-03-results.md`. Every figure below is in those tables. |
| Vault revision read | `0d4f53364e200eafa970dacf07418bf1f9ab1d23`, for both closures, the verifier's vendored sources and the response itself; verified against the public repository, fetched by hash, every file read pinned by SHA-512 in `evm/g2s03-vault.lock.json`. |
| Supersedes | Nothing. The handoff of Gen-2 stateful conformance 02 stands for the revisions it pinned; this one is about the later revision. |

## What was tested, in one paragraph

The revised closures were taken through 199 scripted calls at pinned block times in an isolated local EVM, with the
keys and parties of the earlier study. 160 of those calls are the earlier study's, unchanged, and every one was
compared with that study's sealed record. This is behaviour observed on those calls. It is not verifier conformance
(re-measured unchanged, and not the subject) and it is not end-to-end authorization assurance.

Three kinds of row follow. **R**: a regression result. **D**: the class this study gives one answer of your
disposition. **N**: a note for your attention, neither a defect nor a request. "You say" quotes or summarises your
response; "measured" is what the lab observed. The lab does not assess intent.

## Regression results

| Id | Kind | Finding | Where |
|---|---|---|---|
| U-R1 | R | Of the 160 calls repeated from the earlier study, 159 gave the same outcome. The one that did not is the roster replacement your response changed. Two calls that depended on it are no longer made. | results 10 |
| U-R2 | R | All 27 calls that moved a closure on in both studies left the same reported state: generations, nonces, balance, classical count and seconds, recorded request. All 132 trials with the same outcome in both left and restored the same states. | results 10 |
| U-R3 | R | The guardian closure's deployed code is the same bytes; its 49 earlier calls gave the same outcomes, the 14 accepted ones the same gas, and its 36 messages are the same bytes. | results 10 |
| U-R4 | R | The recovery closure's 47 messages differ from the earlier revision's in the closure's code hash and in no other field. Any signature made for the earlier revision's messages is over other bytes. | results 10 |
| U-R5 | R | Three crossed controls: the earlier script on the revised sources, and this script on the earlier sources, each stopped at the changed step with the other revision's outcome; and this script ran all 199 steps on the earlier sources once nine expectations were replaced by what those sources answer. | record 5.9 |
| U-R6 | R | The 2,766 conformance cases gave every party's earlier class, case by case. | results 10 |

## Your disposition, row by row

| Id | Kind | Your answer | Measured | Class |
|---|---|---|---|---|
| U-D1 | D | T-A1: the cancellation nonce is continuous by intent | Unchanged; nonce 2 and then 3 used by successive credentials; nonce 0 by a new credential refused | Documentation clarification confirmed |
| U-D2 | D | T-A2: the seconds run from initiation to cancellation by intent | Unchanged | Documentation clarification confirmed |
| U-D3 | D | T-A3: the bound is an upper bound by intent | Unchanged; the closure reports 3,628,800 and the most one cancellation accounted is 1,814,399 | Documentation clarification confirmed |
| U-D4 | D | T-A4: nothing is disclosed, because the count and the limit are public | The premise holds: the order of checks is unchanged, and both values were read through public getters with no key. That nothing is disclosed is your inference, not a measurement | Independently confirmed |
| U-D5 | D | T-A5: error arguments stated for both closures and left as they are | Both errors of an incoming seat were refused naming that seat, in both closures: a proof signed by another party, and one carrying another party's ML-DSA-65 signature. Neither had been measured before. See U-N6 for where they are stated | Independently confirmed |
| U-D6 | D | T-A6: one expired request answers by what is asked, by intent | Unchanged | Documentation clarification confirmed |
| U-D7 | D | T-A7: not intended; changed | The roster replacement is refused while the request is live, in each seat, and when a seat shares only an ECDSA signer or only ML-DSA-65 keys with the incoming credential; refused at 2,207,261,299 and accepted at 2,207,261,300, the second of expiry; accepted after a quorum's withdrawal and after a classical cancellation; after a permitted replacement the request executed | Behavior changed and verified |
| U-D8 | D | T-A8: superseded parties hold no authority and may be reappointed only by the current quorum on fresh proof | Unchanged where measured before. This script also installs the first credential again as the credential in place, at generation 4, by a roster that was itself superseded and seated again; it then spends. A superseded roster's initiation was refused. See U-N5 | Documentation clarification confirmed |
| U-D9 | D | T-A9: deadlines are inclusive, now stated | Unchanged in all eight functions; stated in both READMEs read | Documentation clarification confirmed |

## Notes

| Id | Kind | Note |
|---|---|---|
| U-N1 | N | The new refusal is checked after the deadline, the nonce and the seats, and before any signature. Each was observed with a call carrying two faults. The README does not state this order. |
| U-N2 | N | "The roster check at execution is unreachable" is a statement about every input. The lab closed the one path it had found and tried no other; it neither confirms nor doubts the statement. |
| U-N3 | N | The revised check compares three kinds of key. The lab told two apart (the ECDSA signer; the key handles together with the key hashes). A party sharing only key hashes at other handles was not built. |
| U-N4 | N | Your response covers a same-block cancellation and a limit of zero in the Vault's suite. The lab did not measure either and did not run the suite. |
| U-N5 | N | Your documents list whether a superseded party may be appointed again as an owner decision. The lab records that part of T-A8 as unresolved and takes no position. |
| U-N6 | N | Your response says the error arguments are stated for the delayed-recovery and guardian closures. The lab found them in the guardian closure's README. The delayed recovery closure's README names none of the four errors. The lab records that part of T-A5 as unresolved; the behaviour itself is as you describe in both closures. |
| U-N7 | N | After the lab pinned, the pull request's head moved to a merge commit. The lab fetched it and found every file under the directory it reads identical. The pin is on the commit named above. |

## What must not be said on the strength of this

- Not that the revised closure is correct, safe or audited, or that any Generation-2 requirement is met. This is
  behaviour observed on 199 calls; it is kept apart from verifier conformance and is not end-to-end authorization
  assurance.
- Not that the change is the right one. The lab verified that it does what the response says on the calls made.
- Not that a class is a verdict on intent. "Documentation clarification confirmed" means the sources now say it and
  nothing measured before changed.
- Not that anything untried is refused, or that the removed check is unreachable.

## What was not covered

The verifier-independent recovery closure and any other closure; the Vault's own test suite; a same-block
cancellation; other parameters, a limit of zero included; a party sharing only key hashes; a party sharing one kind of
key with the credential in place or a seated guardian; a wrong ML-DSA-65 proof of possession of the guardian
closure's incoming credential; malformed cancellation signatures by the right key; a spend to the zero address; an
asset that misreports a transfer; a key blob or a verifier whose code changes; other orders of the same acts; anything
on a public network.

## Reproducing

Commands are in `evm/README.md`. The commit is public. If a later commit changes a closure's functions or messages,
the verifier pin or the vendored sources, this evidence no longer describes it and the study should be run again
(R-41).
