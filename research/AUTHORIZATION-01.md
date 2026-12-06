# Authorization 01: a canonical authorization message for the future Vault, in three languages

**Status: research record for independent review; not an audit.** This study proposes a canonical encoding for the
messages that would authorize operations on a future WalletWall Vault (`research/AUTHORIZATION-MESSAGE-1.md`),
implements it three times (Rust, Python, TypeScript) and checks the three against one set of golden vectors and
against six ML-DSA-65 implementations. It establishes **message-format correctness and interface compatibility
only**. It does not establish that any verifier, vault, key or deployment is secure, and key-admission assurance
remains unresolved. It is the lab's own engineering evidence: agreement between implementations is not a proof of
correctness or security.

## Scope and limitations in brief

| | |
| --- | --- |
| Completed | A proposed specification (lab research profile). Reference serializers in Rust (`crates/lab-authorization`), Python (`python/walletwall_quantum/authorization.py`) and TypeScript (`typescript/`). Golden vectors: valid messages (curated and pseudo-random), single-defect invalid byte strings and text forms, commitments, synthetic keys, deterministic signatures. The ML-DSA-65 interface experiment on six implementations. Negative controls. One sealed evidence package, produced under Linux, with the interface experiment run twice. |
| Not done | No verifier or contract was implemented, compiled or executed; no EVM or gas measurement; no classical (ECDSA/EIP-712) leg; no key admission or key installation message; no deployment profile; no wallet display; no professional review. |
| Boundary | Synthetic data only: the keys come from public seeds, every address, code hash and chain id is artificial, and the profile's tags keep every vector and signature out of any deployment's domain. |
| Consequence | Conformance to the format is necessary for an interoperable Vault client and verifier, not sufficient for authorization assurance (section 6). |

Every statement below carries one of four labels: **Documented** (a cited source states it), **Observed** (the
evidence package shows it, for the implementations, versions and inputs named, and nothing else), **Inferred** (it
follows by the argument given; unreviewed), **Unresolved** (an assumption relied on, or an open decision).

The generated tables are in `research/authorization-01-results.md`, written by `tools/authz_report.py` from the
evidence records; no figure there is typed by hand.

## 1. Question and scope

A future Vault that accepts ML-DSA signatures needs one unambiguous byte string per authorization: the same bytes
must come out of a wallet written in TypeScript, tooling written in Python or Rust, and the verifier, and every
field that the signer approves must be inside them. This record answers four questions:

1. What do the existing Vault authorization formats already fix? (section 2)
2. What should a canonical message bind, and how should migration and recovery be kept apart from ordinary
   operations? (section 3 and the specification)
3. Do three independent serializers and six ML-DSA implementations agree on that format, byte for byte, refusals
   included, through every standard signing interface? (sections 4 and 5)
4. What does format correctness leave open? (sections 6 to 9)

## 2. Existing Vault authorization formats

**The public Vault (Wallet-Wall/walletwall-vault at 342d94e1, read on 2026-12-06; Documented).**

- `contracts/WalletWallVault.sol` authorizes withdrawals with the EIP-712 type
  `Withdrawal(address vaultOwner,address recipient,uint256 amount,uint256 nonce,uint256 deadline,uint8 vaultMode)`
  and credential rotation with `RotateCredentials(address vaultOwner,address newEcdsaSigner,bytes newPQPublicKey,
  uint256 nonce,uint256 deadline)`. The EIP-712 domain binds the contract address, the chain id, the name and the
  version (`docs/THREAT_MODEL.md`, Replay and Domain Separation).
- Replay protection is a strictly increasing per-owner nonce plus a deadline; a call with
  `block.timestamp > deadline` reverts, so the deadline is inclusive.
- The post-quantum check receives the 32-byte EIP-712 digest (`pqVerifier.verify(digest, ...)`), and the merged
  attestation verifier relies on an attestor that checks ML-DSA off chain and signs over that digest
  (`docs/Security_Assumptions.md`).

**What follows (Inferred).** The post-quantum path signs or attests a 32-byte Keccak-256 digest rather than the
message, so its binding to the message's fields rests on Keccak-256 (generic collision level about 2^128) however
strong the signature scheme is; signing the whole canonical message removes that dependence. One nonce per owner
serves every message type. There is no explicit asset field in the native-value vault's type.

**Unpublished Vault research drafts.** They were compared with this proposal for compatibility before it was
written. They are not reproduced, summarized or cited here; the field-level comparison went to Vault assurance
research privately. Where this proposal agrees with them, it does so on the grounds given in section 3.

**Published WalletWall specifications reused.** The WalletWall Integrity Profile 0.1 construction
`SHA-512(tag || 0x00 || bytes)` for the two commitments (Documented: WWIP 0.1 section 8; the lab's tags are its own).

## 3. Design decisions and their grounds

| Decision | Grounds | Label |
| --- | --- | --- |
| One fixed length (371 bytes), fixed-width big-endian fields, zero padding, no optional or variable-length field | A byte string has at most one decoding and a tuple exactly one encoding; verification cost does not depend on the operation | Inferred; Observed in AZ-F2 |
| Pure ML-DSA-65 over the whole message; no HashML-DSA, no digest | FIPS 204 section 5.4 prefers the pure version; the message is short; no hash below the signature caps its binding | Documented; Inferred |
| A context string per message class, plus a 32-byte in-message domain tag | the signature binds both the class byte (part of the message) and the class's context (FIPS 204 binds it into mu), so classes stay apart under the signature even where two share a layout; the tag makes a message self-identifying | Documented; Observed in AZ-F5 |
| Classes AUTHORIZATION, MIGRATION, RECOVERY, each with CANCEL | Migration and recovery move everything, so they must never be confused with ordinary operations or with each other | Inferred |
| A nonce domain per class (verifier obligation) | A role must not be able to consume another role's nonces; otherwise whoever controls one key can veto the other role's pending messages | Inferred; Unresolved (UD-2) |
| Explicit asset kind (NATIVE or TOKEN); no zero-address sentinel | One value, one meaning | Inferred |
| `schemaVersion` (layout) apart from `authorizationVersion` (meaning); exact match, no negotiation | A verifier can never be led to read a message under other rules | Inferred |
| Full 64-byte commitments: SHA-512 with a tag for the policy and for the message identifier; FIPS 204 `tr` for keys | SHA-512 by default for WalletWall-controlled commitments; `tr` is the identity ML-DSA itself uses | Documented (`docs/EVIDENCE.md`: SHA-512 by default; FIPS 204 Algorithm 6 line 9) |
| Chain-native identifiers keep their native width (20-byte addresses, the 32-byte keccak256 code hash) | the chain can compare them; their lower collision levels are disclosed (A-4, A-5) | Inferred |
| A canonical text form that is a strict subset of JSON and its own JCS form, read by a hand-written grammar | general JSON parsers differ (duplicates, escapes, numbers, byte-order marks); a closed grammar gives the same verdict in every language | Observed in AZ-F1 |
| Stable refusal codes in one fixed check order, shared by the three languages | a refusal is part of the contract between client and verifier; single-defect vectors pin it | Observed in AZ-F1 |
| A lab research profile whose tags begin with `walletwall.quantum-lab/authz/1` | research vectors and signatures can never be valid in a deployment's domain | Inferred |
| TypeScript with Node.js built-ins and type stripping only | no new dependency; the same code a wallet would run | Observed (the suite runs unmodified under Node.js 24) |

## 4. Method

**Implementations.** The three reference serializers share no code. The ML-DSA-65 implementations are the six of
crypto validation 01 at the same versions (RustCrypto `ml-dsa`, IntegrityChain `fips204`, Cryspen
`libcrux-ml-dsa` portable and AVX2, the OpenSSL 3.5.6 command line and `dilithium-py`), driven through the
`wwcv-batch/0.1` operation format; a function an implementation does not expose is reported as unsupported and is
never emulated.

**Vectors** (`python -m walletwall_quantum.authz_vectors`). The Python reference computes every expected value; the
other two serializers must reproduce them. Valid messages: curated cases for every class and operation, the minimum
and maximum of every integer, and a pseudo-random corpus from a SHAKE-256 stream. Invalid byte strings and invalid
text forms each carry exactly one defect and the expected refusal code; the generator refuses to write a negative
vector that the reference does not refuse with that code. Three synthetic ML-DSA-65 key pairs come from public seeds
(SHAKE-256 of a label); `dilithium-py` derived their public keys and the deterministic signatures (rnd = 32 zero bytes)
over the curated messages before any other implementation was run, so those signatures are pre-registered
expectations for the experiment.

**Suites.** Each language's suite reproduces every valid vector (encode, decode, text form, authorization identifier,
context, M' and mu), refuses every invalid vector with its code, checks that every field is bound to its own byte
range and text member, and checks that every accepted mutation of a valid message re-encodes to itself.

**Interface experiment** (`python -m walletwall_quantum.cv authorization`). Key generation from the seeds;
deterministic signing through the external interface (with the class context), the internal interface (over M') and
external mu; hedged signing with a published rnd; verification through the same interfaces; and four kinds of
rejection controls: the two other class contexts, the empty context, the same message with another class byte, and
one bit flip at the first and last byte of every byte range of every signed message.

**Negative controls.** In a scratch copy, one source mutation at a time breaks one rule in one language; that
language's suite must fail with at least one failing test (a compile error is not a kill), and the file is restored.

**Execution.** Natively under Linux (WSL2) from a clean, detached checkout of the source commit; the interface
experiment ran twice; the package was built with `wwql` and checked four ways (section 10). The vectors were
generated on Windows and regenerated byte for byte on Linux. A TypeScript type check (`tsc --noEmit`, strict, with
`noUncheckedIndexedAccess` and `erasableSyntaxOnly`) passed locally with TypeScript 6.0.3 and `@types/node` 24.19.2
already installed on the machine; it is not part of CI or of the sealed evidence.

## 5. Findings

Figures come from the evidence records; the full tables are in `research/authorization-01-results.md`.

- **AZ-F1. The three serializers agree on every vector (Observed).** Rust, Python and TypeScript reproduce all 59
  valid vectors byte for byte (encoding, decoding, canonical text, authorization identifier, context, M' and mu),
  refuse all 49 invalid byte strings and all 57 invalid text forms with the same codes, and compute the 4 policy
  commitments and 3 key identities. Their suites pass: 11 Rust tests, 236 Python tests and 10 TypeScript tests.
- **AZ-F2. Determinism and round trips (Observed).** The vectors regenerated on Linux equal the committed files byte
  for byte. In every language, every mutation of a valid message that the decoder accepts re-encodes to exactly the
  mutated bytes, so no two byte strings decode to the same tuple; random tuples round-trip through the binary and the
  text forms.
- **AZ-F3. Field binding (Observed).** Changing any field changes only that field's byte range and that text member,
  and changes the authorization identifier. Under the signature, one bit flip in any byte range of any of the 11
  signed messages is rejected by all six implementations: 1,704 of 1,704 cases.
- **AZ-F4. The standard ML-DSA interfaces agree (Observed).** All six implementations generate the three public keys
  from the seeds (18 of 18) and reproduce the pre-registered deterministic signatures through the external interface
  with the class context (66 of 66) and the internal interface over the reference serializer's M' (66 of 66); the four
  that expose external mu reproduce them from the reference serializer's mu (44 of 44; libcrux exposes no mu entry
  point). Hedged signing with a published rnd gives one signature on every implementation. Every implementation
  accepts every signature through every interface it exposes. So the M' and mu that the reference serializers compute
  are the ones FIPS 204 implementations compute (Inferred from the equalities), and a signer may use a module that
  takes M with a context, M', or mu (Documented: FIPS 204 Algorithm 7 line 6).
- **AZ-F5. Class separation (Observed; Inferred).** Every signature binds both the class byte, which is part of the
  signed message, and the class-specific context, which ML-DSA binds into mu (Documented: FIPS 204 Algorithms 2 and
  7). Each binding was tested on its own and both together: a signature for one class is rejected, with the message
  unchanged, under each other class's context (132 of 132) and under the empty context (66 of 66), under its own
  context after a bit flip in the class byte (part of AZ-F3), and on the same message with another class byte under
  that class's context (48 of 48). Structurally, a TRANSFER relabelled as MIGRATE, a MIGRATE relabelled as TRANSFER
  and a CANCEL relabelled as TRANSFER are refused by the decoder; a MIGRATE relabelled as RECOVER, and a CANCEL of one
  class relabelled as another, decode as valid messages, so the decoder alone cannot tell them apart and their
  separation rests on the signature, through both bindings (Inferred). The context keeps classes apart even where
  their layouts are identical.
- **AZ-F6. The suites have teeth (Observed).** 12 of 12 negative controls (four per language) were killed, each by at
  least one failing test; the unmutated baselines passed, and the Python run provably imported the mutated copy.
- **AZ-F7. Reproduction (Observed).** The two runs of the interface experiment are identical apart from their timing
  fields.

## 6. Format correctness is not authorization assurance

| Property | Shown here | Needed for authorization assurance, and not shown |
| --- | --- | --- |
| one canonical encoding; strict, identical refusals in three languages | yes (AZ-F1, AZ-F2) | |
| every approved field is inside the signed bytes | yes (AZ-F3) | that a client shows the signer exactly these fields |
| the standard ML-DSA interfaces accept the format | yes (AZ-F4) | that the verifier implementation is correct and constant in its behaviour |
| classes cannot be confused under the signature | yes (AZ-F5) | that a vault uses the context of the class it decoded and the key of that class's role |
| replay and expiry | the fields and the rules (specification sections 11 and 12) | that a vault enforces nonce domains, expiry, chain, vault and policy checks |
| key identity | `tr` is computed identically | that the key was legitimately generated and admitted: **unresolved** (`research/KEY-ADMISSION-01.md`, section 7) |

## 7. Security assumptions

- **A-1.** ML-DSA-65 is strongly unforgeable under chosen-message attack, and each key is used with one profile, in
  pure mode only (FIPS 204 section 5.4). The context separates classes only under that exclusive use.
- **A-2.** SHA-512 is collision- and preimage-resistant (the policy commitment, the authorization identifier).
- **A-3.** SHAKE-256 behaves as FIPS 204 assumes (`tr`, mu).
- **A-4.** keccak256 code hashes: a destination's code identity rests on Keccak-256 at its native 32 bytes (generic
  collision level about 2^128), weaker than the 64-byte commitments; disclosed, not removed.
- **A-5.** 160-bit EVM addresses identify vaults, assets, recipients and destinations; address collisions are a
  property of the chain, outside this format.
- **A-6.** The verifier's clock and chain id are the chain's; the format cannot see either.
- **A-7.** Key admission is sound. **Unresolved**: no admission or installation message is defined here, and
  key-admission assurance stays deferred to professional review.
- **A-8.** Signing software shows the signer the decoded fields (what you see is what you sign); out of scope.
- **A-9.** A policy commitment binds bytes, not meaning; whoever writes or reads the descriptor decides its meaning.

## 8. Unresolved design decisions

| Id | Decision | Options and trade-off |
| --- | --- | --- |
| UD-1 | A deployment profile: its domain tag, contexts and commitment tags | must differ from every other profile; decided with the Vault design |
| UD-2 | The nonce model | sequential per class (this draft: simple, ordered, one pending message per class at a time) or unordered nonces (several pending messages, a used-nonce set to keep) |
| UD-3 | Recovery semantics | who holds the recovery role, whether the operational key may veto a recovery, delays, and whether a recovery key may ever also be an operational key (this draft assumes not) |
| UD-4 | The amount of MIGRATE and RECOVER | the whole balance at execution (this draft) or a signed exact or maximum amount |
| UD-5 | One asset per message, or batches | batches change the length and the verifier's cost |
| UD-6 | A validity start (`notBefore` or `issuedAt`) and a maximum validity window | this draft has only an inclusive expiry; a window needs a start |
| UD-7 | The classical leg | an EIP-712 mapping of the same tuple for a hybrid AND rule; needs Keccak-256 in every client language |
| UD-8 | Chains other than EVM | this draft is EIP-155 only; another chain family needs a new schema version |
| UD-9 | Destination code identity | the chain's 32-byte code hash (this draft) or an additional 64-byte commitment the destination reports |
| UD-10 | Key-role binding | which key identity may sign which class; a policy-descriptor matter |
| UD-11 | The policy descriptor's grammar | opaque bytes here |
| UD-12 | The fixed length's on-chain cost | 371 bytes and the class contexts make `tr || M'` 476 to 481 bytes, four SHAKE-256 blocks; no gas was measured |

## 9. Recommendations for Vault assurance research

- **R-1.** Sign the whole canonical message with pure ML-DSA and a non-empty context per class; avoid signing a
  Keccak-256 digest (section 2).
- **R-2.** Keep migration and recovery in their own classes, contexts and nonce domains, and never let one role move
  another role's counter.
- **R-3.** Prefer explicit kinds to sentinel values (the native asset is a kind, not the zero address).
- **R-4.** Make cross-language golden vectors, single-defect negatives and shared refusal codes a gate for every
  client and verifier, with negative controls that show the suites fail when a rule is removed.
- **R-5.** Keep 64-byte identities whole everywhere: SHA-512 commitments with tags for WalletWall-controlled values and
  FIPS 204 `tr` for keys; disclose every chain-native identifier that stays narrower.
- **R-6.** Treat this format as necessary and not sufficient: the verifier, the vault's enforcement of sections 11 and
  12 of the specification, and key admission (unresolved) each need their own assurance and professional review.
- **R-7.** Measure the on-chain cost of the chosen length and contexts before adopting them (UD-12).

## 10. Reproduction

The evidence package `evidence/authorization-01` (subject `ql-authorization-01`) was produced from commit
`cb3e9b74107df5b62318541aa22818f05c13eeee` and holds: `inputs/environment.json` and `inputs/sources.json` (the SHA-512 of
every source and vector file), `records/authorization-interop.json` with its run log, `records/suites.json`,
`records/negative-controls.json`, `verification/reproduction.json` and `verification/vectors.json`. Its WWIP Manifest 0.1
identity is

`0a1b38b5e78c429a31073c46612957fa3c502ccd4e2528e98f271eab825bc76e7cfd49abf4c9b1061c5ff4af6ba3e5d88126fd411a7ddf85875a72ba56b1da96`

and four independent checks agree: `wwql evidence check`, `python -m walletwall_quantum evidence check`, GNU
`sha512sum -c SHA512SUMS`, and the public WWIP 0.1 verifier. The commands are in `docs/WORKFLOW.md`.

After the package was sealed, independent review item AUTH-R01 corrected the text of sections 3.2, 5, 8 and 9 of
the specification (`research/CORRECTIONS.md`, C-013); documentation only. `inputs/sources.json` therefore records the
specification as it was at `cb3e9b74`, with SHA-512
`a6d6a46e04e1399915ec10f03b18f354b7ff8f1182e8a0f6a3955a3e19738f001fdb911821b5df7f255bc7749ecc0493cb30ac9d416eff3eb628a1c7de189fb4`;
every other file it lists is unchanged, and no vector, code, record or result changed.

## 11. Limitations

- Six implementations of one standard agreeing is evidence of interoperability, not of correctness; crypto validation
  01 records which of them share hash or arithmetic code.
- The interface experiment covers ML-DSA-65 only, eleven signed messages and the interfaces the implementations expose.
- No message was verified by a contract or measured on a chain; the verifier obligations are stated, not tested.
- The research profile is not a deployment profile; nothing here may be used to authorize real assets.
