# Signature margins 01: what the number of signatures does to an SLH-DSA key

**Status: research record for independent review; not an audit.** This study is the second increment of QL-04
(cryptographic security margins). It is arithmetic on one published formula, checked against figures published for
that formula, against exhaustive listing at tiny sizes and against a second implementation that uses a different
method. It establishes **how the few-time component of SLH-DSA, in the model that published parameter-search tools
use, depends on the number of signatures one key has issued, and nothing else**. It attacks nothing, predicts no date, and does not show that any implementation is correct.
No production code changed, nothing is adopted, and no parameter set, signature limit or profile is selected or
recommended.

## Scope and limitations in brief

| | |
| --- | --- |
| Completed | For the six SHA2 parameter sets of FIPS 205 and the three SHA2 sets of the initial public draft of NIST SP 800-230 (the SHAKE sets share their numbers): the few-time forgery exponent at thirty signature counts from 1 to 2^80; the signature count at which it crosses two stated levels; what it is when a stated limit is exceeded by 2^2 to 2^16; the same as ideal Grover iteration counts, kept apart; the classical generic collision counts behind the message-bound property of FIPS 205 section 11. Agreement with 132 published figures (111 distinct points). The formula itself checked by listing every case at eight tiny sizes, by exact rational arithmetic at ten sizes and by sampling at eight toy sizes. An independent recount in Node.js by a different method. Two identical runs, thirty-two deliberate defects each caught by its intended test, one sealed evidence package. |
| Not done | No attack on a hash function, on the one-time signatures, on the hypertree or on an implementation is modelled. No multi-key or multi-target setting. No circuit, logical or physical resource estimate: the quantum rows are ideal query counts. No signature scheme was run and no signature, key or forgery was made. The two papers the draft cites and the SPHINCS+ submission could not be retrieved and were not read; the formula is taken from the parameter-search tool the draft cites as its reference 5, a third party's tool and not one of the scheme's designers. Nothing was measured on any verifier. No Vault design was evaluated. |
| Boundary | Published standards, one published open-source tool, synthetic bit strings. No custom cryptography, no parameter set of this laboratory's making, no key, signature or digest of any real system. |
| Consequence | The results say how much of a parameter set's design scale rests on the holder of the key respecting a signature limit, and what a signature is and is not bound to when the signer is the adversary. They are inputs to the design of a hash-based authorization or recovery credential, not a security result for any system. |

Every figure carries one of the kinds of security margins 01, in the artifacts and in this record: **Normative**,
**Published estimate**, **Derived**, **Conditional model output**, **Measured**, **Unresolved**.

## 1. Questions

Earlier records state the signature limits and stop there: FIPS 205 specifies its sets for at most 2^64 signatures per
key, and the SP 800-230 draft specifies six smaller sets for at most 2^24, with the limit left to the holder to enforce
(hash-based feasibility 01, sections 4.1 and 4.2). Diverse authorization 01 notes that an authorization key signs far fewer
messages than either limit. Three questions were left open by those records:

1. What does a key that signs few messages gain from signing few, and where does the gain stop mattering?
2. What does exceeding a limit cost, and how fast? A limit that is enforced by the holder can fail, through a copied
   key, a restored backup or a counter that was never kept.
3. FIPS 205 says that the key owner can make one signature valid for two messages at a cost below the claimed category
   for all but two sets. What are those costs, set by set, and what are they for the draft sets?

## 2. Sources

Retrieved or reused on 2026-12-19 (UTC); the SHA-512 of each copy read is in the package
(`inputs/sources.json`). The full table is in `research/SOURCES.md`.

| Source | Kind | Used for | Status |
| --- | --- | --- | --- |
| NIST FIPS 205 (2024) | normative | Table 2; section 8 (a few-time key "degrades gradually as the number of signatures increases"); section 9 (the bits of the digest signing uses); section 11 (the 2^64 bound; the digest length formula; message-bound signatures and the two sets named as exceptions) | read-in-part, in the copy read by earlier studies |
| NIST SP 800-230, initial public draft (April 2026) | draft standard | Table 1; the limit of 2^24 signatures as a strict requirement on the holder; its references 3 and 5 | read, in the copy read by hash-based feasibility 01 |
| chrisfenner/slh-dsa-rls at commit 375c69e6 of 2026-06-24 (Apache-2.0), a parameter-search tool; the draft's reference 5, accessed by the draft on 2026-03-16, so not shown to be the revision the draft cited | implementation and published figures | the formula as its `pkg/slhdsa/param.go` computes it; 120 figures of its README and 12 expectations of its test. Its README says it is based on, and tested against, Fluhrer's parameter search and Fluhrer and Dang's paper | read; three files pinned by SHA-512 and git blob; not carried, not run |
| Boyer, Brassard, Hoyer, Tapp (1998) | published result | the iteration count of Grover's search | as in security margins 01 |
| Fluhrer and Dang, Smaller SPHINCS+ (IACR ePrint 2024/018); Kolbl and Philipoom, A note on SPHINCS+ parameter sets (2022/1725); the SPHINCS+ round 3.1 submission; sfluhrer/sphincs-param-set-search | papers and code | would have given the formula at its origin | **not read**: retrieval failed on 2026-12-19 (HTTP 403 twice, one malformed response) |

No final SP 800-230 was found on 2026-12-19; R-25 stays open.

## 3. Method

### 3.1 The model

An SLH-DSA signature uses the message digest to choose one of 2^h few-time keys and to choose one value of 2^a in each
of that key's k sets; it reveals those k values (FIPS 205 sections 8 and 9). A digest whose key and whose k values have
all been revealed by earlier signatures can be signed by anyone who saw those signatures. If the digest behaves like a
random function, the probability that one fresh digest is of that kind after q signatures is

    epsilon(q) = sum over g of P(G = g) (1 - (1 - 2^-a)^g)^k,    G = Binomial(q, 2^-h)

where G counts the earlier signatures that used the same few-time key. This is the quantity the tool cited by the draft
computes, with G taken as Poisson. The **few-time exponent** is minus log2 of epsilon, the chance that one fresh digest
is covered, averaged over the signatures issued. Its inverse is the scale of the number of digests a classical forger
evaluates before one is covered. It is a count of hash evaluations in a model.

The exponent is shown beside 8n, the length of the scheme's hash values in bits (128, 192, 256). That number is the
scale the parameter set was designed to. It is not an attack cost and it is not the claimed security category, which is
defined by a reference attack; a NIST category is never written as a cost (SM-C6).
Where the exponent is above 8n the few-time component is not the smaller of the two, and the row says nothing about how
strong anything else is.

### 3.2 Arithmetic

`python/walletwall_quantum/margins/signatures.py`. Sums use the `decimal` module in one explicit context of 60
digits, so every host computes the same digits and no platform floating point is involved. Weights are relative to the
largest one and normalized by their own sum, so no factorial, exponential or logarithm of a large number is formed. A
sum runs outward from its largest weight and stops when a geometric bound on what is left is below 10^-40 of the terms
summed so far.
Counts whose mean number of signatures per few-time key exceeds 2^26 are not computed: the row says so and carries no
figure (CR-C5).

The binomial form is used at whole signature counts. The Poisson form, defined at a fractional log2 of the count, is
used for the thresholds and for the comparison with published figures; the two agree to 10^-4 bits at the sizes of the
parameter sets (tested).

### 3.3 Checks

- **Published figures.** `tools/sigm_known_answers.py` extracts 132 figures from two files of the cited tool, refused
  unless their SHA-512 equals the pin; the extraction is committed in the parameter file. Each is the log2 of the
  signature count at which that tool's level falls to a stated number of bits, to two decimals. The model's value is
  rounded as the tool rounds (to the nearest hundredth) and must equal it. The 132 rows are 111 distinct points: rows
  that differ only in a parameter the formula does not use repeat a point. Six rows carry the parameters of the three
  SHA2 sets of the draft. The tool works in binary floating point, caps its level at the target and prints 0 where a
  level fails at one signature; none of the three matters at these points.
- **The standard's statement.** With 8n as a stand-in threshold, both readings of the collision exponent (digest
  length; bits used) must reproduce the list of sets FIPS 205 section 11 names, and every stated digest length must
  follow the standard's formula. Six cells constrain little: any threshold between 120 and 132 gives the same list at
  n = 16.
- **The formula.** A separate artifact lists every sequence of q digests at eight tiny sizes and requires the formula to
  equal the listing as a rational number; compares the decimal sums with exact rational arithmetic at ten sizes,
  full-size parameter sets at small counts among them; and samples synthetic digests from a labelled SHAKE256 stream at
  eight toy sizes, comparing the mean with the formula in units of its standard error.
- **A second implementation by a different method.** `tools/sigm_recount.mjs` shares no code with the model and does
  not sum over G at all: it evaluates the probability in closed form by inclusion and exclusion, in BigInt fixed point
  (2,048 fractional bits, its own power, exponential and logarithm). It recomputes every exponent row, confirms every
  threshold and every published-figure row by evaluating the two points that bracket it, and recounts the
  message-binding rows, the standards cells and the tallies. Sixteen positive controls show that it reports a changed
  value of each kind. A test evaluates the same closed form at 700 decimal digits at full-size signature counts.
- **Deliberate defects.** `tools/sigm_negative_controls.py` applies thirty-two single changes to a scratch copy
  (model, glue, recount, extractor); each must make the test written for it fail (CR-C4).
- **Two runs** in separate processes must give identical results commitments.

## 4. Findings

Figures are those of the sealed package; the full tables are in `research/signature-margins-01-results.md`.

### 4.1 At low volume the few-time component is not the smaller one (Derived)

After one signature the exponent is exactly h + a k: 231 to 383 for the FIPS 205 sets, 166 to 321 for the draft sets.
After 2^20 signatures, about a million:

| Set | 8n | Exponent at 2^20 | Minus 8n |
| --- | --- | --- | --- |
| 128s / 128f | 128 | 211 / 243.9999 | 83 / 115.9999 |
| 192s / 192f | 192 | 281 / 309.9999 | 89 / 117.9999 |
| 256s / 256f | 256 | 352 / 362.9999 | 96 / 106.9999 |
| 128-24 (draft) | 128 | 142.0505 | 14.0505 |
| 192-24 (draft) | 192 | 214.7829 | 22.7829 |
| 256-24 (draft) | 256 | 283.1406 | 27.1406 |

For a key that signs thousands or millions of messages, signing fewer changes nothing that this model can see: the
exponent is already far above 8n, so whatever bounds the scheme is something else (the hash functions at n bytes, the
implementation, the key's custody). Low volume is not a source of extra strength at the scale of the parameter set. It
is a source of distance from the fall of section 4.3.

### 4.2 The stated limits sit where the exponent meets 8n (Derived)

| Set | Stated limit | Exponent at the limit | Minus 8n | Largest log2 count with exponent at least 8n |
| --- | --- | --- | --- | --- |
| 128s | 2^64 | 133.7493 | 5.7493 | 64.74 |
| 128f | 2^64 | 131.3649 | 3.3649 | 64.38 |
| 192s | 2^64 | 193.9051 | 1.9051 | 64.22 |
| 192f | 2^64 | 195.1647 | 3.1647 | 64.34 |
| 256s | 2^64 | 256.0075 | 0.0075 | 64 |
| 256f | 2^64 | 255.914 | -0.086 | 63.98 |
| 128-24 (draft) | 2^24 | 128.6297 | 0.6297 | 24.14 |
| 192-24 (draft) | 2^24 | 193.6902 | 1.6902 | 24.24 |
| 256-24 (draft) | 2^24 | 256.839 | 0.839 | 24.09 |

Every limit is the point at which the few-time exponent comes down to the scale of the set, to within a few bits: the
sets were sized to their limits, with less than one doubling of slack beyond them (the last column). The two 256 sets
are at 8n to within a tenth of a bit at exactly 2^64 signatures: 256s is 0.0075 above and 256f is 0.086 below. That is
a property of the formula at that point, reported as computed. It is not a finding about the security category of
either set: FIPS 205 claims a category, which is defined by a reference attack and not by the number 256, and the cited
tool's own convention caps its level at 8n.

The last column is the last hundredth at which the level holds. The cited tool rounds to the nearest hundredth, so its
published figure for a set can be one hundredth higher (27.25 against 27.24 for the draft's category 1 set at 112 bits).

### 4.3 Beyond a limit the exponent falls by several bits for every doubling (Derived)

| Set | At the limit | Limit x 2^2 | x 2^4 | x 2^6 | x 2^8 | x 2^16 |
| --- | --- | --- | --- | --- | --- | --- |
| 128s | 133.7493 | 116.7152 | 94.7784 | 69.3807 | 43.0269 | 0 |
| 192s | 193.9051 | 174.0967 | 148.2468 | 117.6852 | 85.0182 | 0.0082 |
| 256s | 256.0075 | 235.3368 | 207.3292 | 171.7149 | 131.0299 | 0.5867 |
| 128-24 (draft) | 128.6297 | 118.8534 | 107.6774 | 95.9166 | 83.9792 | 36.0675 |
| 192-24 (draft) | 193.6902 | 178.5865 | 161.6096 | 143.8997 | 125.9751 | 54.1012 |
| 256-24 (draft) | 256.839 | 237.52 | 215.2943 | 191.8167 | 167.9542 | 72.1349 |

The levels the cited tool reports as "overuse" levels are reached quickly:

| Set | Level | Largest log2 count holding it | Above the stated limit by a factor of |
| --- | --- | --- | --- |
| 128s / 128f | 112 | 66.46 / 65.98 | 2^2.46 / 2^1.98 |
| 192s / 192f | 128 | 69.34 / 69.1 | 2^5.34 / 2^5.1 |
| 256s / 256f | 192 | 68.9 / 69.8 | 2^4.9 / 2^5.8 |
| 128-24 (draft) | 112 | 27.24 | 2^3.24 |
| 192-24 (draft) | 128 | 31.77 | 2^7.77 |
| 256-24 (draft) | 192 | 29.98 | 2^5.98 |

The two families behave alike in bits per doubling and differ entirely in what the limit means in practice. FIPS 205
notes that a key signing ten billion messages per second would need over 58 years to reach 2^64; no holder reaches that
limit by accident. 2^24 is 16,777,216 signatures: one per second for 194 days. For the draft's category 1 set, four times the limit leaves 118.8534, sixteen times leaves 107.6774 and sixty-four
times leaves 95.9166. The draft states the limit as a strict requirement on the holder and names no mechanism; the tool it
cites was built to search for sets that keep a stated level under such overuse.

### 4.4 The same counts as ideal quantum queries (Conditional model output)

Half the exponent plus log2(pi/4): the iteration count of an ideal Grover search over digests of which the covered
fraction is marked. At the stated limits this is 65.3339 (128f) to 127.6553 (256s) for the FIPS 205 sets and 63.9664,
96.4966 and 128.071 for the draft sets; at 2^20 signatures it is 70.6767 (128-24) to 181.1515 (256f). These are query counts in a
model that assumes the search applies as stated and has no depth limit. No figure is given where the exponent is
below 2, where the formula does not describe a search. Nothing here turns them into a circuit, a number of logical or
physical qubits, an error-correction overhead or a run time, and none describes a machine that exists. Security
margins 01 (section 4.2) shows how far a query count is from a resource estimate, and what a depth limit does to it; that distance applies here in full.

### 4.5 Message-bound signatures: the collision counts FIPS 205 refers to, set by set (Derived; Normative)

FIPS 205 section 11 says that the key owner could create two messages with the same signature by finding a collision
on the message digest, and that this would be expected to need fewer resources than the claimed category in all cases
except the two 128f sets. FIPS 205 makes that comparison against the claimed category, by the length of the digest. The
table gives the classical generic collision counts, as half the digest length and as half the number of digest bits
signing actually uses (k a + h), and compares them with 8n as this study's stand-in threshold:

| Set | 8n | Collision exponent, digest length | Collision exponent, bits used | Below 8n |
| --- | --- | --- | --- | --- |
| 128s | 128 | 120 | 115.5 | yes |
| 128f | 128 | 136 | 132 | no |
| 192s | 192 | 156 | 150.5 | yes |
| 192f | 192 | 168 | 165 | yes |
| 256s | 256 | 188 | 186 | yes |
| 256f | 256 | 196 | 191.5 | yes |
| 128-24 (draft) | 128 | 84 | 83 | yes |
| 192-24 (draft) | 192 | 128 | 123 | yes |
| 256-24 (draft) | 256 | 164 | 160.5 | yes |

With that threshold both readings reproduce the standard's list for its six sets, and every stated digest length
follows the standard's formula. For the draft sets the last column is this study's comparison, not a statement of the
draft, which does not discuss the property. The draft sets sign fewer digest bits, so their counts are lower: 83 for
the category 1 set. This is a classical generic collision count for one adversary only, the holder of the key, and it
is the kind of count FIPS 205 tells applications that need message-bound signatures to take into account. It has nothing to do with forgery by anyone
else. Diverse authorization 01 (section 4.6) derives that a pair accepted only when an ML-DSA signature and an SLH-DSA
signature verify over the same message is message-bound to the extent ML-DSA is.

### 4.6 The model computes what the published tool computes (Published estimate; Measured)

All 132 published figures (111 distinct points) are reproduced to the two decimals published: the 120 rows of the cited
tool's README (sets for 2^24 and 2^30 signatures at three levels) and the 12 expectations of its test. The standard's
list is reproduced in all 6 cells. The formula equals the exhaustive listing at all 8 tiny sizes; the decimal sums match
exact rational arithmetic at all 10 sizes; all 8 sampling rows are within 4 standard errors (the largest z squared is
5.247). The Node.js recount, by its different method, recomputes 696 figures over 235 computed rows, confirms all 18
thresholds and all 132 published-figure rows, and confirms the 35 rows that were not computed and the 9 Grover figures
that were withheld; of 3,031 values compared in all, echoed fields included, none differs. Two runs gave identical
results.

This is agreement between implementations of one formula and of the counting model behind it. It is not independent
evidence that a real hash function behaves like the model at cryptographic sizes, and the papers that state the
formula at its origin were not read.

## 5. Implications for a hash-based authorization or recovery credential

No design is proposed. These are consequences of the figures for anyone who writes one.

1. **A signature limit is a custody requirement, not a parameter.** For the draft sets the design scale holds only
   while every copy of the key, together, has signed fewer than 2^24 messages, and it is gone within a few doublings.
   A design that uses such a set needs a stated mechanism by which the limit holds, and a stated consequence when it
   cannot be shown to have held. The on-chain nonce of an authorization message counts accepted messages, not
   signatures made: it does not bound off-chain signing (the same point stateful hash feasibility 01 makes for
   one-time keys).
2. **A low-volume key is far from the cliff, and gains nothing else.** An authorization key that signs 2^20 messages
   or fewer is 14 to 27 bits above 8n on the draft sets and 83 to 118 bits above it on the FIPS 205 sets, in this
   component. The distance is margin against miscounting; it is not additional strength of the scheme.
3. **Exceeding a limit is not a break, and is not harmless.** The exponent falls gradually (FIPS 205 section 8 says
   as much); a verifier cannot see it fall, and a signature made after the limit verifies exactly like one made
   before it. Nothing on chain can detect overuse.
4. **Who the adversary is decides which number applies.** Against a forger without the key, the few-time exponent and
   the hash functions apply. Against the key holder, where an authorization must bind its signer to one operation,
   the collision exponents of section 4.5 apply, and for the draft's category 1 set that is 83. SM-C1 (state the
   binding component of every goal) already asks a profile to say which.
5. **What a smaller set is paid with.** Hash-based feasibility 01 found that verification of the draft sets costs less
   than that of the FIPS 205 sets at the same category. Part of what that saving is paid with is stated here. Whether
   it is worth paying is not examined.

## 6. Guardrails applied

| Guardrail | Applied here |
| --- | --- |
| SM-C1 | section 5 item 4 states which component bounds which goal; no profile is defined |
| SM-C2, SM-C3 | not exercised: nothing is signed and no commitment is defined |
| SM-C4, SM-C5 | no profile, fallback or dual-signature design is proposed |
| SM-C6 | 8n is shown as the scale of a set and never as a cost; no category is written as a cost; query counts are labelled as counts |
| CR-C1 | not exercised: no verifier is run |
| CR-C2 | by analogy (the guardrail is about signers): every published figure is a known answer the model must reproduce exactly as published; the formula is checked against exhaustive listing |
| CR-C3 | no key exists in this study |
| CR-C4 | thirty-two single-change controls, each caught by its intended test; sixteen positive controls on the recount |
| CR-C5 | a row outside the computed range carries no figure and is counted apart by both implementations |
| CR-C6 | the tool is pinned by commit and file hash; the draft is labelled as a draft; a final SP 800-230 voids the draft rows |

## 7. Unresolved

- U-1. Whether the random-function model is the right model at cryptographic sizes for the instantiations of FIPS 205
  section 11 was not examined; the papers that argue it were not read.
- U-2. The formula covers one key. Many keys attacked together, and the interplay with the hypertree and the one-time
  signatures, are outside it.
- U-3. The final text of SP 800-230 (R-25): its sets, limit and conditions of use may differ from the draft's.
- U-4. How a limit of 2^24 could be enforced or evidenced for a key a person holds: what a signing device can assure
  (R-27) was deferred and stays deferred.
- U-5. What the ideal query counts of section 4.4 would be as logical or physical resources (R-17): not attempted.
- U-6. Whether an authorization design needs message-bound signatures from its hash-based component, or obtains the
  property from a lattice component, is a design question and is not examined here.

## 8. Reproduction

```text
python -m walletwall_quantum.margins signatures --params experiments/ql04/signature-margins-01.params.json --out OUT/ql04/ql04-signature-margins-01.json --run-id RUN-ID
python -m walletwall_quantum.margins few-time --params experiments/ql04/few-time-validation.params.json --out OUT/ql04/ql04-few-time-validation-01.json --run-id RUN-ID
python -m walletwall_quantum.margins check OUT/ql04/ql04-signature-margins-01.json OUT/ql04/ql04-few-time-validation-01.json
node tools/sigm_recount.mjs OUT/ql04/ql04-signature-margins-01.json
python -I tools/sigm_report.py evidence/signature-margins-01 research/signature-margins-01-results.md --check
python -I tools/sigm_known_answers.py UPSTREAM_DIR --check experiments/ql04/signature-margins-01.params.json
python tools/sigm_negative_controls.py SCRATCH_DIR OUT/negative-controls.json
```

The model takes seconds and the formula check about a minute. Everything runs offline with the Python standard library
and Node.js built-ins; `UPSTREAM_DIR` holds the two pinned files of the cited tool and is needed only to re-extract the
published figures.

## 9. Evidence

Package `evidence/signature-margins-01` (subject `ql-signature-margins-01`), manifest identity

`c53d3f83c13f00ce3644911a802e0743a2a18e89ca2023c1606b5e9ed817631952ba0aaf1a4556c2b1b0dce8f3c3f9ccddecfe4073756b35518a5b0c87523818`

produced from commit `534f7b1215fa476b0a96f72d7b45bf21ee3971b8` on Linux (WSL2, x86_64). It holds the two QL-04 artifacts, the
environment, the source list with the SHA-512 of each copy read, and four verification records: both runs are
identical; the independent recount found no difference; every deliberate defect made its intended test fail; the test
suite passed at the producing commit. The package verifies with `wwql evidence check`, its Python twin, GNU
`sha512sum -c` and the public WWIP 0.1 verifier. An earlier package, sealed before the independent review, is superseded
and was never published; no computed exponent differs between the two. Identity and integrity only: the package is not signed. No other evidence package is read or changed.

## 10. Limitations and non-claims

- **One formula, one model.** Every figure follows from the coverage formula under a random-function model of the
  digest. It is the few-time component only.
- **Not the security of SLH-DSA.** An exponent above 8n says the few-time component is not the smaller one; an
  exponent below 8n bounds that set from above in this model. Neither is a statement that a set is or is not secure.
- **Query counts, not resources.** The quantum rows are ideal iteration counts. No physical estimate is made and no
  observed capability is described.
- **A draft.** The 2^24 sets are those of an initial public draft.
- **Agreement, not proof.** Reproducing 132 published figures shows the same formula is computed. The formula's
  origin was not read, and the commit of the tool that was read is later than the draft's date of access to it.
- **No implementation was tested**, and nothing here bears on any verifier, signer or library.
- **Nothing is selected or recommended**: no parameter set, limit, mechanism or profile. Authorization message
  format 1, the convergence baseline and every other evidence package are unchanged.
- No prediction of when, or whether, any cryptographic system will be broken.
