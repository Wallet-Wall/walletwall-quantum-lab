# Gen-2 verifier conformance 01: handoff to Vault engineering

| | |
|---|---|
| From | WalletWall Quantum Lab (research). The lab owns these findings and nothing in the Vault. |
| To | The Vault engineering work on the experimental Generation-2 closures. |
| Status | Information only. Nothing here decides, selects, admits or requires anything, and nothing in the Vault repository was changed. |
| Evidence | `evidence/gen2-verifier-conformance-01`; record `research/GEN2-VERIFIER-CONFORMANCE-01.md`; tables `research/gen2-verifier-conformance-01-results.md`. Every figure below is in those tables. |

## What was tested, in one paragraph

The ML-DSA-65 verifier the two closures call, as bytes: built from the sources the Vault vendors, on a local simulated
EVM. Not the closures: no spend and no rotation was executed, and their view functions were called only to read the
messages and contexts they compute.

## Findings

| Id | Finding | Kind | Where |
|---|---|---|---|
| H-1 | The lab reproduced the verifier build the Vault records, digest for digest, from the Vault's vendored sources. | Measured | results 1 |
| H-2 | That build is not byte-identical to a build from the upstream sources. The vendored copies end 5,518 lines with CR LF and the upstream files none; they are the same text otherwise. The runtime differs only in the compiler's metadata tail, so its SHA-256 and its code hash on chain differ from an upstream build's. | Measured | results 1; record 4.1 |
| H-3 | On the 225 NIST ACVP and Wycheproof ML-DSA-65 cases the Vault's build gives the same outcome, detail and gas as the upstream build did in the lab's sealed earlier study, with no wrong answer. 221 reach the verifier; 4 use keys the vendor's key preparation refuses first. | Measured | results 2 |
| H-4 | Six implementations and noble derive the same keys and produce the same bytes for all 24 valid signatures over the closures' own messages (spend, rotation, possession; with a zero and with a non-zero randomizer). Every one is accepted by all of them and by the verifier. | Measured | results 3, 4 |
| H-5 | None of 195 invalid cases is accepted by anyone: one bit in each message field, a wrong context, another profile's, act's or key's signature, a signature over a digest, a HashML-DSA or internal-interface signature, and edits of the signature's bytes. | Measured | results 5 |
| H-6 | A signature of the wrong length makes the verifier revert, where FIPS 204 section 3.6.2 asks for false from an implementation that can take such a length. Both closures refuse on a revert, so their outcome is the same. A caller that expects false would need to handle the revert. | Measured; Read | results 6; record 4.5 |
| H-7 | The rotation closure's source comments state a 312-byte head and messages of 424 and 476 bytes. Its encoder produces a 332-byte head and messages of 444 and 496 bytes; the comments are 20 bytes short. The spend closure's 436 bytes are as stated. | Measured | results 3; record 4.3 |
| H-8 | One accepted verification of a closure message costs 1,704,758 to 1,716,295 gas through a forwarding call and 1,784,068 to 1,796,085 as a direct transaction; depositing one key costs 8,710,033 to 8,710,285. | Measured | results 7 |

## What Vault engineering may want to do with them (its decisions)

- **H-2.** Decide whether the vendored sources should carry the upstream line endings. If they stay as they are, a
  third party who builds from upstream gets other bytes and another code hash, and the Vault's source pins are the way
  to explain the difference. If they change, the build record, the source pins and any code hash a message binds
  change with them, and this study should be run again (R-41). Either way the executable code is the same.
- **H-6.** Keep treating anything but a returned true as a refusal, as both closures do.
- **H-7.** Correct the three comments in the rotation closure.
- **H-3, H-4, H-5.** These are evidence toward, and not a discharge of, the open assumption the closures state about
  the verifier's correctness. They are conformance on finite inputs, by an AI-assisted research lab, without a review
  of the verifier's source.

## What must not be said on the strength of this

- Not that the verifier is correct, sound or audited. Its authors state that it is unaudited research code.
- Not that either closure is correct or safe, or that any Generation-2 requirement is met.
- Not that the gas figures are costs on any network, or the cost of a spend or a rotation.
- Not that seven independent implementations agree: two of the six are builds of one code base, and noble is the
  library the verifier's key expansion is built on.

## What was not covered

The closures' own logic and state changes; the ECDSA leg; key handles of another form; key data that is not the
vendor's expansion of a key from KeyGen; any message after a rotation; ML-DSA-44 and ML-DSA-87; anything on a public
network. Proposed as R-40.

## Reproducing, and the status of the second commit

Commands are in `evm/README.md`. The spend closure and the verifier come from Vault commit
`477da34101af4e5b7ffe570359df9966053a1ba7`. The rotation closure comes from commit
`29d88794658906430fcc6ada92dd0da71976b982`, which was not public when the evidence was sealed. It has since been
published as the first commit of the Vault's draft pull request 260, and the lab found every file pinned under it in
`evm/g2v-vault.lock.json` unchanged there (section 10 of the record). The later commits of that branch were not
tested; they change none of the pinned files. If a later change touches a closure's message, the verifier pin or the
vendored sources, this evidence no longer describes it and the study should be run again (R-41).
