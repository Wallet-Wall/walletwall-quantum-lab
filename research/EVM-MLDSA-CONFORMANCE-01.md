# EVM ML-DSA conformance 01 (R-29)

| | |
|---|---|
| Status | Published research record, for independent review. Nothing here is a production security claim. |
| Question | Do the published on-chain ML-DSA verifiers give the answers FIPS 204 requires on the standard known-answer and negative batteries, does the key data each one reads equal what FIPS 204 computes from the public key, and what binds that key data to the key? |
| Done | The lab's pinned NIST ACVP and Wycheproof ML-DSA-65 and ML-DSA-87 verification cases (481 executed, 150 recorded as not executed with the reason) through two independently written verifiers on a local simulated EVM: the three pinned ZKNOX ETHDILITHIUM builds of verifier economics 01, and skalenetwork/mldsa-solidity in four entries. Off-chain opinions from noble and dilithium-py, and the six implementations' sealed outcomes from crypto resilience 01. The key data of both verifiers compared with an independent expansion. Derived inputs on synthetic keys for the binding of key data to the public key. |
| Not done | No ML-DSA-44 case and no internal-interface case (published verifiers expose both: outside this increment's scope); no external-mu or HashML-DSA case (neither verifier has an entry point for them); no public network and no transaction on any chain; no review of the verifiers' code beyond what the results required; no side-channel or formal analysis; nothing in the Vault, the authorization message format or the convergence baseline is changed. |
| Evidence | `evidence/evm-mldsa-conformance-01`, identity `61d72f09b2ba5d57aded92057f817fb0808dcd01318f4eda678d98690782c20d542270d7ac8d89729895a676bdc7fc910f6e9734a2ff22c790b357ad0a8c3901`, produced from commit `52d7684ac59acf396c38e85dd02deb36a5caea24`. Tables: `research/evm-mldsa-conformance-01-results.md` (generated). |

Labels used throughout: **Measured** (read on the harness in this study), **Read** (stated by a cited source),
**Derived** (arithmetic on measured or read figures, stated with its inputs), **Conditional** (holds only under the
stated condition). Sources are cited by the ids of the package's `inputs/sources.json` (S-01 to S-16), listed with
their status, without ids, in `research/SOURCES.md`.

## 1. The gap, and why this one

The lab's earlier lanes validated six native ML-DSA implementations against NIST ACVP (crypto validation 01) and
against the Wycheproof vectors and the Crucible battery (crypto resilience 01), and measured what the ZKNOX on-chain
verifiers cost (verifier economics 01). They never asked whether those on-chain verifiers give the right answers:
verifier economics 01 left it open as VE-U1 ("The measured verifiers are correct and sound for every input. Not
assessed here"). The ZKNOX verifier is the one the convergence research measures, and the defects published in 2026
are verifier defects that interoperate: a norm check that can never fail and a missing hint bound in one library (S-07),
repeated hint indices accepted in another (S-06), and an argument that such defects are exploitable (S-08). Of the open
questions in the lab's records this was the one whose answer could change a design decision most directly, and it
could be answered locally with published code and published vectors.

A search for other published on-chain ML-DSA verifiers found two: skalenetwork/mldsa-solidity (MIT, ML-DSA-44, 65 and
87, stated as unaudited, S-13), which takes the FIPS 204 public key and caches its key-dependent computation in data
contracts that only its factory can write; and a Fireblocks verifier for ML-DSA-44 only (S-15), outside the parameter
sets measured here. The SKALE verifier gives a second, independently written implementation of the same function, so
the study is differential as well as conformance testing.

## 2. What was read

- **FIPS 204 (S-01).** ML-DSA.Verify_internal (Algorithm 8) computes from the public key itself: pkDecode (line 1),
  A_hat by ExpandA (line 5), tr = H(pk, 64) (line 6), and then mu from tr. ML-DSA.Verify (Algorithm 3) returns an
  error indication for a context longer than 255 bytes.
- **NIST's potential updates sheet for FIPS 204 (S-02, last updated 31 July 2026).** Its entries are editorial or
  corrective and state that they introduce no new technical requirements. Several touch the text around verification;
  the only one that would change a verifier's output has Algorithm 3 return false, instead of an error, for a context
  over 255 bytes. Both behaviours appear among the verifiers below.
- **Published verifier defects (S-06, S-07, S-08).** Hint encodings and the norm bound on z are where published
  verifiers have failed; the Wycheproof files carry those classes (flags InvalidHintsEncoding,
  InfinityNormViolation, BoundaryCondition, MissingReduction).
- **Ethereum proposals (S-09, S-10).** EIP-8051 (Draft) specifies ML-DSA-44 only; it takes as its public key the
  matrix A_hat in expanded form, t1 in the NTT domain and tr stored "in order to save one hash" (32 bytes in its
  text, where FIPS 204's tr has 64), and computes mu from the stored tr. EIP-8355 (Draft) takes the compressed FIPS 204
  key and the empty context only. Both are drafts.
- **IETF (S-16).** RFC 9881 carries an ML-DSA public key as the raw FIPS 204 encoding; nothing in the IETF documents
  read defines an expanded key format.
- **NSA (S-05).** Not read: scripted retrieval of the CNSA 2.0 documents was refused in every earlier lane and was not
  retried. Nothing in this record depends on them.

## 3. Method

**Cases.** The ACVP `ML-DSA-sigVer-FIPS204` file and the Wycheproof `mldsa_65_verify_test.json` and
`mldsa_87_verify_test.json` files, each at the pin an earlier lane verified (crypto validation 01, crypto resilience
01). Of ACVP, the external pure groups of ML-DSA-65 and ML-DSA-87 were executed. The others are recorded with the reason,
never as passed (CR-C5): every ML-DSA-44 group and the internal (M' given) groups are outside this increment's scope,
although SKALE's library exposes an internal entry and both vendors publish ML-DSA-44 verifiers; the external-mu and
HashML-DSA groups have no entry point in either verifier. Every Wycheproof verify case is expressible. Expectations are
the batteries' own.

**Verifiers.** ZKNOX: the three builds of verifier economics 01, unchanged (ML-DSA-65 with the expanded key deposited
as code, ML-DSA-65 and ML-DSA-87 with the expanded key in calldata); the key argument is made by the vendor's own
JavaScript expansion. SKALE, pinned at commit 088fee22 with its two submodule commits and compiled with the vendor's
profile (its foundry.toml names no EVM version; the lab compiles for cancun, as diverse authorization 01 did for the
same vendor): its verifier contract without a factory (full computation), the same contract with the key's precomputation
registered in the factory (fast path), the factory's own context entry, and the library's full computation with a
context, called from a harness contract because the vendor's verifier contract takes the empty context only. Every call to a
vendor contract goes through one forwarding probe that records success, return data, gas and the gas it had; the two
library entries are direct calls to the harness contract, which measures the gas around the library call.

**What each verifier exposes, and what this study ran.** Interface availability is read from the pinned sources and
the vendors' READMEs; conformance is only what the last column shows as run here. A vendor's statement that its
vectors pass is a claim, not a result of this study.

| Capability | ZKNOX (pinned builds) | SKALE (088fee22) | Run here |
|---|---|---|---|
| ML-DSA-44 | published by the vendor (its README lists ML-DSA-44 builds, also at d46aa700); not pinned here | deployed verifier and library (ParamSet 0) | no: outside this increment's scope |
| ML-DSA-65, ML-DSA-87, external pure, with a context | `verify(pk, m, sig, ctx)` | factory `verifyWithContext` (registered keys); library `verifyWithContext` | yes, every executed case |
| The same, empty context only | the same entry | verifier contract `verify(set, pk, m, sig)`, with or without a factory | yes, every executed case with an empty context |
| Internal interface (M' given) | `verifyInternal` is a Solidity `internal` function: no external entry (a contract inheriting the verifier could reach it, as a linking contract reaches SKALE's) | library `verifyInternal`, a Solidity `internal` library function that a linking contract can call ("exposed" for the ACVP internal vectors, its comment says); not on the deployed verifier | no: outside this increment's scope |
| External mu | none | none | not executable |
| HashML-DSA | none | none | not executable |
| 32-byte digest entry | `verify(pk, bytes32, sig)` | none apart from a 32-byte message | not measured here |
| Key argument | expanded key (calldata, or deposited as code) | FIPS 204 public key; precomputation cached by the factory | both, per entry |
| Vendor's own conformance statement (Read) | NIST KAT and ACVP sigVer vectors pass, for its packed branch (S-14) | ACVP sigVer, external and internal, and a dilithium-py differential pass (S-13) | not relied on |

**Off-chain opinions.** noble (the harness's JavaScript library, also the ZKNOX vendor's signer) and dilithium-py (the
lab's pinned Python oracle) on every case; and, for the Wycheproof cases, the outcomes of the six implementations
sealed by crypto resilience 01, read from its package and not run again.

**Key data.** For every public key of the right length, dilithium-py computes tr, A_hat and t1_hat; the ZKNOX key
argument and the SKALE factory's stored data are decoded by their vendors' documented layouts and compared coefficient
by coefficient. The SKALE factory's data is also compared with the library's own precompute run on the same key.

**Derived inputs (synthetic keys A and B from public labels).** On each verifier's key data for A: one coefficient
changed by one, one bit of tr flipped, one coefficient written as c + q (the same residue, outside [0, q)); and B's
A_hat and t1_hat with A's tr, with a signature made by B's key over A's tr (B's secret key with its tr field replaced,
signed by noble). The same substituted signature is put to SKALE's published path with A's key registered and
unregistered. Each input is an edit of published output by a stated change; no primitive or construction is defined.

**Classes.** Accepted-valid; rejected-invalid (the verification answered false); refused-invalid (a revert, or the
vendor's key preparation refusing the key: the input never reached the primitive as a verification); false-accept;
false-reject; no-verdict (out of gas under the EIP-7825 cap: no answer at all, re-run without the cap only to learn the
answer, which is labelled as not a transaction Ethereum accepts); not-expressible. A forwarded call counts as out of
gas only if it used all of the 63/64 of its gas that the probe could pass on (EIP-150); it is then asked again as a
direct call carrying the whole cap, as a transaction to the verifier would be, and only if that also runs out of gas
is it no verdict.

**Runs.** Everything was produced twice in separate processes from a clean checkout of the producing commit, under
Linux (WSL2), and the two runs are identical byte for byte. Gas is execution gas, not a transaction's (results, header).

## 4. Results (Measured)

### 4.1 No wrong answer on any executed case

Every verifier entry, both off-chain libraries and the six sealed implementations gave the answer the batteries expect
on every case they answered: no false acceptance and no false rejection anywhere (results section 2). All 481 executable
cases got the same answer from every verifier that answered them, and none split. The ZKNOX code-key and calldata-key
ML-DSA-65 builds answered alike on 225 of 225 cases, and SKALE's registered and full paths on 439 of 439 cases both
answered. This covers the classes of the published defects named in section 2 as far as the batteries test them; it
is not a proof of correctness for every input.

### 4.2 Interface-level differences

The two verifiers place the same invalid inputs at different levels. ZKNOX reverts on a context over 255 bytes (5
cases per build) and on a signature of the wrong length (3 per build), and its key preparation refuses the 4 keys of
the wrong length per parameter set; SKALE answers false to all of these. noble and dilithium-py raise on the long
contexts and the wrong-length keys (18 cases) and answer false to the wrong-length signatures. FIPS 204 as published calls for an error indication on the long context; NIST's update sheet would make it
false (section 2). Both are refusals, not acceptances; a caller that treats a revert as a rejection and a false as a
rejection gets the same outcome from both, and a caller that does not must handle both.

### 4.3 No verdict under the per-transaction cap

SKALE's full computation for ML-DSA-87 through the library entry ran out of gas under the EIP-7825 cap of 16,777,216 on
the long ACVP messages: 7 cases of 3,637 to 8,171 bytes. Without the cap the same calls answer as expected; the gas
measured inside the harness was 16,595,092 to 19,626,414 and eth_estimateGas, which adds what a transaction pays
before execution, gives 16,791,899 to 19,895,840 (Prague rules; not transactions Ethereum accepts). The vendor states a
limit of this kind for long ML-DSA-87 messages itself. The vendor's own verifier contract answered the shortest of
these, 3,637 bytes, only as a direct call (eth_estimateGas 16,760,484, inside the cap by 16,732 gas); through the
forwarding probe it ran out of gas, so that reading is the probe's and is not counted as no verdict. Its registered
path, and every ZKNOX build, answered every case under the cap.

### 4.4 The key data equals an independent expansion

For all 65 keys of the right length, the ZKNOX expanded key (made off chain by the vendor's JavaScript) and the SKALE
factory's data (computed on chain) each equal dilithium-py's tr, A_hat and t1_hat, coefficient by coefficient, with no
coefficient outside [0, q); the SKALE factory's data equals the library's own precompute for every key. The 8 keys of
the wrong length were refused by every preparation (results section 3). The ZKNOX code-key build's deposit was not
decoded; its verdicts equal the calldata build's on every case (section 4.1).

### 4.5 What binds the key data to the public key

Both libraries verify against whatever key data they are given (results section 4):

- A changed coefficient of A_hat or t1_hat, or a flipped bit of tr, makes a valid signature fail, in both.
- A coefficient written as c + q is accepted by both: the key data is not canonical. Two different byte strings, with
  different hashes, verified the same signature for the same public key (measured on one signature per parameter set;
  that they verify every signature alike is Derived from the arithmetic being modulo q).
- B's A_hat and t1_hat with A's tr verify a signature made by B's key over A's tr, in both. noble rejects that
  signature under A's public key and under B's. The key data carries an identity (tr) that is not bound to the
  material that verifies.
- SKALE's published path does not expose this: its factory serves only data it computed itself from a key whose
  keccak256 names the address, so the substituted signature is rejected with A's key registered and with it
  unregistered. ZKNOX's verifier holds no state and reads the key from the caller (S-14); verifier economics 01
  measured the caller-side check this implies, a keccak256 commitment to the expanded key compared before use.

This is a property of the interfaces, not a forgery: producing the substituted signature needs control of the key
data and of B's key. It matters where something other than the verifier decides which key the key data stands for.

### 4.6 Cost (Measured; sums are Derived)

At the battery's messages (results section 5): ZKNOX accepts in 1,210,254 (ML-DSA-65, calldata key) and 1,722,643
(ML-DSA-87) gas on average (forwarded execution gas); SKALE in 3,672,047 and 5,388,648 with a registered key, and 9,143,203 and 14,089,243
without. Setting up a key costs SKALE 10,555,717 to 10,592,893 plus 3,355,411 to 3,378,427 gas for ML-DSA-65 (two
transactions) and two A parts plus one T part for ML-DSA-87; ZKNOX's code-key build 8,655,073 to 8,710,453. The
ZKNOX calldata builds carry 38,112 or 67,680 bytes of key in every verification (428,652 to 484,044 and 785,604 to
859,260 gas at the EIP-2028 price, Derived), against the FIPS 204 key's 1,952 or 2,592 bytes for SKALE. Each further
136 bytes of message and context cost ZKNOX 37,123 to 40,942 gas and SKALE 83,378 to 89,512 (Derived from the
shortest and longest accepted ACVP case of each entry; the ML-DSA-87 spans are short).

## 5. Implementation diversity is not cryptographic diversity

The two verifiers are independent implementations in the sense that matters for implementation defects: different
authors, separate source, their own Keccak permutation in EVM code (ZKNOX calls a helper contract whose bytes come
from another project; SKALE writes its own in Yul), their own NTT and decoding. Their testing is not independent of
this study's oracles: the ZKNOX vendor's key expansion and signer are built on noble (the pinned JavaScript module the
harness runs), and the SKALE vendor generated its differential vectors with dilithium-py 1.4.0 (S-13), the two
off-chain libraries used here. S-13 records that dilithium-py 1.4.0 accepted repeated hint indices; the pinned 1.5.1
rejected the Wycheproof cases of that class here. They agreed on every case, so on this evidence a
requirement that both accept would have caught nothing a single verifier missed, at the cost of both verifications.

They share everything cryptographic: the same scheme, parameter sets, hash function (SHAKE256) and hardness
assumptions (Module-LWE and Module-SIS). A cryptanalytic advance against ML-DSA or SHAKE256 affects both identically.
Diversity of foundations needs a second scheme on a different assumption, which is what diverse authorization 01
studied (ML-DSA with SLH-DSA); implementation diversity of one scheme does not provide it.

## 6. Verifier architectures that reduce EVM cost (Derived and Conditional)

The cost of ML-DSA verification on the EVM is mostly the key-dependent part of Algorithm 8 (ExpandA, the NTT of t1,
tr) and the hashing. The architectures measured here move the key-dependent part out of the verification:

1. **Expanded key supplied by the caller (ZKNOX calldata; EIP-8051's key format has the same shape, for ML-DSA-44).** Cheapest execution, the largest
   calldata, and no binding in the verifier: the authorization guarantee then rests entirely on whatever binds the
   key data to an admitted public key (section 4.5). Conditional: it preserves FIPS 204's guarantee only if the
   key data is the faithful output of Algorithm 8 lines 1, 5 and 6 for one public key, which this study verified for
   the vendor's expansion on 65 keys but which an interface cannot check.
2. **Expanded key deposited once (ZKNOX code-key).** The same binding question, moved to the deposit.
3. **Key-dependent part computed on chain from the public key and cached (SKALE factory).** The binding is
   structural: the cache address is a function of keccak256 of the FIPS 204 key and only the factory can fill it. The
   price is a registration of about 14 million gas per ML-DSA-65 key (Derived from section 4.6) and about three times
   ZKNOX's execution gas per verification, or a little over twice once ZKNOX's key calldata is counted (Derived).
4. **No cache (SKALE without a factory).** No binding question, the highest cost, and no verdict for ML-DSA-87 on long
   messages under the cap (section 4.3).

Signing a short digest instead of the message (both verifiers offer a 32-byte entry) shortens the hashing but signs a
different message; it was not measured here and verifier economics 01 records its effect. None of these is selected or
recommended.

## 7. SHA-512 commitments and authorization message format 1 (Derived and Conditional)

- Authorization 01 identifies keys by FIPS 204's tr, 64 bytes, and uses 64-byte tagged SHA-512 commitments for
  WalletWall-controlled values. Section 4.5 shows that tr read from a verifier's key data identifies nothing by itself:
  key data with A's tr can verify B's signatures. Conditional: tr keeps its meaning only if it is computed from the
  FIPS 204 public key (Algorithm 8 line 6) at the point where the key is admitted, and the key data a verifier reads is
  bound to that same key, by recomputation (SKALE) or by a commitment made from an expansion the admitting party
  trusts.
- A commitment over expanded key data is not unique per key (section 4.5: c + q accepted). A commitment over the
  FIPS 204 encoding is: every byte string of the right length decodes to exactly one key under Algorithm 23 and
  encodes back to itself under Algorithm 22 (Derived from the two algorithms as FIPS 204 states them). A key identity or commitment intended to be unique per
  key should therefore be taken over the FIPS 204 encoding or tr, not over a verifier's key data.
- SKALE names keys by keccak256 of the encoding, 32 bytes; the lab's records prefer 64-byte identities (authorization
  01, R-5). Nothing here measures the cost of a SHA-512 commitment in the EVM, which hash-based feasibility 01 measured
  per compression.
- Authorization message format 1 uses non-empty contexts. The SKALE verifier contract and EIP-8355 take the empty
  context only; SKALE's factory entry and library take a context, and so does ZKNOX.

Nothing in format 1 or in the convergence baseline is changed by this record.

## 8. Limitations

- The batteries are finite. No wrong answer on 481 cases bounds nothing beyond them; in particular no fuzzing, no
  formal analysis and no review of the verifiers' source beyond the interfaces were done.
- ML-DSA-44 and the internal-interface groups are outside this increment's scope although published verifiers expose
  them; the external-mu and HashML-DSA groups have no entry point. 150 cases, listed with their reasons.
- ZKNOX publishes newer builds (a packed branch named in S-14) that were not measured; the builds measured are those of
  verifier economics 01.
- The SKALE library entries are a harness contract compiled with the vendor's profile; its code differs from the
  vendor's deployed contracts, and its gas is the harness's. The uncapped re-runs use Prague rules and are not
  transactions Ethereum accepts.
- The derived inputs change one coefficient of one polynomial and one bit of tr; they show the properties exist, not
  every way they can appear. The substituted signature was made with a published signer on an edited secret key.
- The ZKNOX code-key build's deposit was not decoded (section 4.4). SKALE's coefficient byte order was read off its
  data (every coefficient below q in one order only) and then confirmed by the 65 equalities.
- A simulated EVM (Hardhat EDR) is not a mainnet client; nothing was run on any network. Gas is execution gas, not a transaction's: a forwarded call's for the
  vendor contracts, and the gas measured inside the harness contract for the two library entries.
- Both verifiers are stated by their authors to be unaudited research code (S-13, S-14).

## 9. Open questions and proposals

| Id | Question | Status |
|---|---|---|
| EMC-U1 | Do the verifiers answer correctly beyond the batteries (inputs no battery holds)? | Unresolved: needs fuzzing against a reference or formal methods |
| EMC-U2 | Should a key identity in WalletWall's authorization research be bound to the FIPS 204 encoding or tr, never to a verifier's key data? | For the owner of profile design (section 7) |
| EMC-U3 | Would EIP-8051's key format, if adopted, carry the binding property of section 4.5 into a precompile? | Read from the draft; unresolved while the draft is a draft |
| EMC-U4 | A revert or a false for an over-long context: which should a WalletWall verifier interface require? | FIPS 204 as published says error; NIST's update sheet says false |

Proposed (not started): R-30, ML-DSA-44 and the internal-interface groups through the published entries that expose
them; R-31, re-run on every verifier or battery release, as R-22 does for the native implementations.

## 10. Independent review and dispositions

An independent review of the code, the method and this record (in session, before sealing) reported 19 findings: 2
HIGH, 6 MEDIUM, 11 LOW. Every one was checked against the code, the records or the sources and applied; the code
corrections are in the second code commit. A third records the public keccak256 digests of the public keys as plain
hex, because the lab's secret scan reads a 0x-prefixed 64-digit value as the shape of a private key; the evidence was
produced from that third commit. The two earlier sealing runs (from the first and second code commits) are kept in the
lane, unchanged, as superseded history and are not published; their verdicts, derived results and tables equal this
package's.

| # | Level | Finding | Disposition and evidence |
|---|---|---|---|
| 1 | HIGH | "Neither verifier exposes" the internal groups or ML-DSA-44 is false: SKALE's library has `verifyInternal` and both vendors publish ML-DSA-44 | Applied. Reasons in `python/walletwall_quantum/emc/cases.py` now say "outside this increment's scope" for ML-DSA-44 and the internal groups and "no entry point" only for external mu and HashML-DSA (results 1); capability matrix in section 3; R-30 reworded |
| 2 | HIGH | The verifier contract's one no-verdict (A87-5-72) was an artifact of the forwarder's 63/64 rule | Confirmed and corrected. A starved forwarded call is asked again as a direct call with the whole cap; A87-5-72 answers so (eth_estimateGas 16,760,484, inside the cap). It is listed apart (results 2), is not a no-verdict, and its starved gas is kept out of the cost statistics. Section 4.3 rewritten; the library entry's 7 no-verdicts state their gas basis and estimates |
| 3 | MEDIUM | A fixed 15M out-of-gas floor could turn an out-of-gas into a refusal | Applied: `EmcForward` reports the gas it had; out of gas means using all of its 63/64 less a 20,000 margin (`evm/src/emc.mjs`) |
| 4 | MEDIUM | Native false answers were not counted; the native join was unchecked | Applied: they enter the failures and counters; the join requires all six outcomes, the same expectation and the same file digest (`analysis.py`); tests and negative controls NC-13, NC-14 |
| 5 | MEDIUM | "Verify exactly the same signatures" was measured on one signature per set | Applied: section 4.5 says so and labels the generalisation Derived |
| 6 | MEDIUM | The keccak256 commitment was cited to S-14, which does not say it | Applied: attributed to verifier economics 01's measured caller check; S-14 cited only for the stateless verifier |
| 7 | MEDIUM | ROADMAP R-29 overclaimed | Applied: no-verdicts named, the off-chain opinions stated per battery, no design preference |
| 8 | MEDIUM | "Every call goes through one forwarding probe" was false for the library entries | Applied: section 3, the results header, `evm/README.md` and `docs/ARCHITECTURE.md` state each gas basis |
| 9 | LOW | noble and dilithium-py answer false, not raise, on the wrong-length signatures | Applied (section 4.2) |
| 10 | LOW | Slopes given as single figures where the tables hold ranges | Applied (section 4.6) |
| 11 | LOW | The encoding bijection was labelled Read; S-01's status omitted Algorithm 22 | Applied: Derived; S-01 status lists Algorithm 22 |
| 12 | LOW | S-02 and the EIPs paraphrased loosely | Applied: "the only one that would change a verifier's output"; "both are drafts" |
| 13 | LOW | EIP-8051 is ML-DSA-44 only, with a 32-byte tr | Applied (sections 2 and 6) |
| 14 | LOW | cancun is the lab's choice, not the vendor's | Applied (section 3) |
| 15 | LOW | The ZKNOX vendor's use of noble was not shown by a cited copy; dilithium-py 1.4.0 versus 1.5.1 | Applied: stated from the pinned vendor module the harness runs; 1.5.1 rejects both repeated-hint cases (section 5) |
| 16 | LOW | A missing derived identifier was not noticed | Applied: every expected identifier must be present per set and entry; test and NC-15 |
| 17 | LOW | "About three times" counted execution gas only | Applied: "a little over twice once ZKNOX's key calldata is counted" (Derived) |
| 18 | LOW | ZKNOX's newer packed branch was not measured | Applied (section 8) |
| 19 | LOW | The sources list in `research/SOURCES.md` has no ids and missed three sources | Applied: the record points to the package's `inputs/sources.json` for ids; the three rows added |

A focused re-review of the HIGH and MEDIUM corrections against the sealed package found seven resolved and one partial
(finding 8: two sentences still gave one gas basis for every row; corrected in this record and in `evm/README.md`),
and no new HIGH or MEDIUM issue. Three LOW observations are recorded and not changed, since changing the code would
need the evidence produced again: the direct re-call does not check the length of its return data as the forwarded
reading does; the derived-control check takes the two ZKNOX ML-DSA-65 builds together, although only the calldata build
runs the derived inputs; and an out-of-gas inside a nested call of a verifier would read as a revert with that call's
error (none occurs in the records).

## 11. Evidence and reproduction

`evidence/evm-mldsa-conformance-01` (identity `61d72f09b2ba5d57aded92057f817fb0808dcd01318f4eda678d98690782c20d542270d7ac8d89729895a676bdc7fc910f6e9734a2ff22c790b357ad0a8c3901`, produced from commit `52d7684ac59acf396c38e85dd02deb36a5caea24`) holds the
four EVM records, the analysis record, the case index (every case without its byte strings, which are kept as
SHA-512; the full case file is rebuilt from the pinned batteries by `python -m walletwall_quantum.emc build`), both pin
locks, the compiler records, the cited sources with their SHA-512, the execution environment, the reproduction record
(two identical runs), the negative controls and the test runs. Commands are in `docs/WORKFLOW.md`.
