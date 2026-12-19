# Signature margins 01: handoff for presentation and for evidence admission

This note says which findings of signature margins 01 could be shown or admitted elsewhere, where each figure lives in
the sealed package, and what must travel with it. It decides nothing for the receivers.

**Boundaries.** The Quantum Lab owns the findings and this package. Quantum Frontier owns any interactive
presentation of them. The production site consumes only evidence it has admitted through its own process. Nothing
here is admitted, published or scheduled by this note, and the laboratory does not write to either receiver.

**What to pin.** Read the package at a commit of this repository's main branch that contains it, and check it against
its manifest identity (`evidence/signature-margins-01/MANIFEST.wwip.identity.txt`; the identity is quoted in
`research/SIGNATURE-MARGINS-01.md`, section 9). Every figure below is a string in
`ql04/ql04-signature-margins-01.json` or `ql04/ql04-few-time-validation-01.json`; none should be retyped. The
tables in `research/signature-margins-01-results.md` are generated from the same files.

## 1. Findings that are ready to be shown

Each row names the finding, the path of its figures inside the model artifact's `results`, its kind, and the sentence
that has to stay attached to it.

| Id | Finding | Where | Kind | Must travel with it |
| --- | --- | --- | --- | --- |
| H-1 | The few-time exponent of each parameter set against the number of signatures issued, 30 counts from 1 to 2^80 | `parameterSets[i].bySignatureCount[j].fewTimeExponentBits` | Derived | "A count of hash evaluations in a model of the message digest, for one component of the scheme. Not the security of SLH-DSA and not a cost." |
| H-2 | The same exponent minus 8n, and whether it is below 8n | `...exponentMinusHashBits`, `...fewTimeComponentBelowHashBits` | Derived | "8n is the length of the scheme's hash values, shown as the scale the set was designed to. It is not an attack cost." |
| H-3 | The largest signature count at which the exponent still holds a level, and its distance from the stated limit | `parameterSets[i].thresholds[j]` | Derived | "The stated limit is the standard's; the level is a number of bits in the model, not a NIST category. A level equal to 8n is not the claimed category, and a distance below zero is a property of the formula at that count." |
| H-4 | The classical generic collision counts behind message-bound signatures, set by set | `parameterSets[i].messageBinding` | Derived | "Applies to one adversary only: the holder of the key. FIPS 205 section 11 compares such a count with the claimed category; the comparison with 8n is this study's, and for the draft sets it is not a statement of the draft." |
| H-5 | The standard's own list is reproduced, with 8n as a stand-in threshold | `standardsAgreement` | Normative | "A check on six cells that constrains little." |
| H-6 | 132 of 132 published figures reproduced (111 distinct points) | `publishedAgreement` | Published estimate | "Agreement between implementations of one formula, not independent evidence for the formula." |
| H-7 | The formula equals exhaustive listing at tiny sizes; sampling agrees | formula-check artifact, `results.enumeration`, `results.exact`, `results.sampling` | Measured, Derived | "Toy sizes. Nothing may be extrapolated to cryptographic sizes." |
| H-8 | Ideal Grover iteration counts | `...idealGroverIterationsLog2` | Conditional model output | "An ideal query count. No circuit, qubit count, depth limit, error correction or run time is estimated, and no machine that exists is described." |

Rows whose `status` is `NOT_COMPUTED` carry no figure: 35 of the 270 points, all of them draft sets at 2^48 signatures
or more. A presentation must show them as not computed, never as zero and never interpolated. The same holds for a
Grover figure whose `groverStatus` is `NOT_APPLICABLE`.

## 2. Candidate exhibits

Suggestions for Quantum Frontier, which decides whether and how.

1. **The signature budget.** One curve per parameter set: exponent (H-1) against log2 of signatures issued, with the
   line 8n and the stated limit marked. A control that moves the signature count shows the flat region, the meeting
   point at the limit, and the fall beyond it. The FIPS 205 sets and the draft sets belong on separate panels with
   separate axes: their limits differ by a factor of 2^40, and putting them on one axis invites the reading that one
   family is weaker, which the figures do not say.
2. **What a limit means in practice.** For a chosen signing rate and number of key copies, the time until a stated
   limit is reached. The arithmetic is the visitor's; the two worked figures in the record (ten billion signatures
   per second for over 58 years is FIPS 205's own footnote; one per second for 194 days reaches 2^24) can anchor it.
   The exhibit should say that it models a holder's discipline, not an attacker.
3. **Who is the adversary.** A two-state view: against a forger without the key, H-1 and H-2 apply; against the key
   holder, H-4 applies. One sentence each. This is the least numerical exhibit and probably the most useful one.
4. **How the figure was checked.** A small panel with H-5, H-6 and H-7 as counts (6 of 6, 132 of 132, 8 of 8), each
   linked to its table, and the statement that the papers at the formula's origin were not read.

Quantum rows (H-8) should appear, if at all, as a separate, clearly labelled layer that is off by default, beside a
link to the laboratory's account of how far a query count is from a resource estimate (security margins 01).

## 3. Candidate evidence records

For whoever admits evidence to the production site, who decides admission. Each would be one record that points at the
sealed package and quotes nothing it does not contain.

| Candidate | Statement the record could carry | Support in the package |
| --- | --- | --- |
| E-1 | For the six SHA2 parameter sets of FIPS 205, the few-time exponent of the cited formula at 2^64 signatures lies between 0.086 below and 5.7493 above 8n, the length of the hash values. 8n is not the claimed security category, and the difference is a property of the formula at that count. | H-1, H-2 at `signaturesLog2` 64 |
| E-2 | For the three SHA2 parameter sets of the SP 800-230 initial public draft, the same exponent at 2^24 signatures is 0.6297 to 1.6902 above 8n, and it is 32.0834 to 64.1833 below 8n at 2^30. | H-1, H-2 at 24 and 30 |
| E-3 | The classical generic collision count on the digest bits signing uses is below 8n for every set examined except SLH-DSA-SHA2-128f. FIPS 205 section 11 names the same exception for its own sets, comparing by digest length against the claimed category; for the draft sets the comparison is this study's, and for the draft's category 1 set the count is 83. | H-4, H-5 |
| E-4 | The laboratory's implementation reproduces 132 of 132 figures (111 distinct points) published for the same formula by the tool the draft cites, and a second implementation by a different method recomputed every exponent row and confirmed every threshold with no difference. | H-6; `verification/recount.json` |

Each candidate needs the package identity, the producing commit, the kind of every figure, and the limitations of
section 10 of the record beside it. E-2 additionally needs the words "initial public draft".

## 4. What must not be said

- Not that any parameter set is secure, insecure, safe or unsafe to use, and not that one family is better.
- Not that 8n, or a NIST category, is an attack cost; not "bits of security" without the words "in this model, for
  this component".
- Not a date, a timeline or a machine for any quantum figure.
- Not that WalletWall uses, will use, selects or recommends any parameter set, limit or signing mechanism: the study
  selects nothing, and no Vault design was evaluated.
- Not that the result is audited or independently verified: it is one laboratory's arithmetic with its own checks.
- Not that the draft is a standard.

## 5. What would void this handoff

A final publication of SP 800-230 that changes a parameter set or the limit; a correction to the cited tool's figures;
a correction to this study recorded in `research/CORRECTIONS.md`. A receiver that pins the package should re-read the
record at each of these.
