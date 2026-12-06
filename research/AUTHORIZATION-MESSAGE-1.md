# Authorization message format 1 (proposed specification, lab research profile)

**Status: proposed research specification for independent review. Not adopted by any WalletWall system, not
audited, not for production use.** It defines a canonical byte encoding for messages that authorize operations on a
future WalletWall Vault, the commitments and ML-DSA signing inputs derived from it, and the strict rules a decoder
applies. It is written for reproducible, interoperable implementation; reference serializers in Rust, Python and
TypeScript and shared golden vectors accompany it. The research record that motivates it, and the evidence, are in
`research/AUTHORIZATION-01.md`.

**Revision note.** After independent review (item AUTH-R01), sections 3.2, 5, 8 and 9 were corrected; documentation
only. The format, the vectors, the reference serializers and the sealed evidence are unchanged, and the evidence
records this document as it was before the correction (`research/CORRECTIONS.md`, C-013).

**Format correctness is not authorization assurance.** A message that conforms to this specification only has
well-defined, unambiguous meaning. Whether a signature over it should move assets depends on things this document
does not establish: that the verifier is correct, that the vault enforces the obligations of section 12, and that
the signing key was legitimately generated and admitted. Key-admission assurance is unresolved and out of scope.

The key words MUST, MUST NOT, SHOULD and MAY are normative. A byte string written as hexadecimal is lower case, most
significant byte first. Offsets and widths are in bytes.

## 1. Design summary

- **One fixed length.** Every message is exactly 371 bytes: a 170-byte header and a 201-byte body, with zero
  padding. There are no variable-length fields, no length prefixes, no optional fields and no alternative
  representations, so a byte string has at most one decoding and a field tuple exactly one encoding.
- **Full message signing.** ML-DSA-65 signs the whole message with pure ML-DSA (FIPS 204 Algorithm 2), never a
  digest of it. HashML-DSA is not used: at 371 bytes the message needs no pre-hash, and FIPS 204 section 5.4 states
  that the pure version is preferred.
- **Three message classes**, AUTHORIZATION, MIGRATION and RECOVERY, each with its own ML-DSA context string. A
  signature made for one class cannot verify as another class even when the same key signs both (section 9).
- **Explicit identifiers.** Chain (EIP-155 chain id, 256 bits), vault, asset (an explicit kind: no zero-address
  sentinel), recipient or destination, amount, policy commitment, nonce and expiry are all inside the signed bytes.
- **Full 64-byte commitments.** WalletWall-controlled commitments (the policy commitment and the authorization
  identifier) are complete SHA-512 values with domain separation; key identities are FIPS 204's 64-byte `tr`. No
  value is truncated.
- **Profiles.** The constants of section 3 form a *profile*. This document defines only the lab research profile,
  whose names begin with `walletwall.quantum-lab/`, so research vectors can never be valid in a deployment's domain.
  A deployment MUST define its own profile (section 3.2).

## 2. Primitive encodings

| Type | Width | Encoding | Text form (section 8) |
| --- | --- | --- | --- |
| uint16, uint64, uint256 | 2, 8, 32 | unsigned, big-endian | decimal: `0` or a non-zero digit followed by digits; no sign, separator, exponent or leading zero |
| enum | 1 | a code from the tables of section 4 | the name, exactly as listed |
| address | 20 | the 20 address bytes (EVM) | `0x` and 40 lower-case hexadecimal digits |
| bytes32 | 32 | raw | `0x` and 64 lower-case hexadecimal digits |
| bytes64 | 64 | raw | `0x` and 128 lower-case hexadecimal digits |

A value outside its type's range MUST be refused, never truncated or reduced.

## 3. The lab research profile

### 3.1 Constants

| Name | Value |
| --- | --- |
| `DOMAIN_TAG` | the 30 ASCII bytes `walletwall.quantum-lab/authz/1`, then two zero bytes: `77616c6c657477616c6c2e7175616e74756d2d6c61622f617574687a2f310000` |
| `SCHEMA_VERSION` | 1 |
| `AUTHORIZATION_VERSION` | 1 |
| `CONTEXT[AUTHORIZATION]` | ASCII `walletwall.quantum-lab/authz/1/authorization` (44 bytes) |
| `CONTEXT[MIGRATION]` | ASCII `walletwall.quantum-lab/authz/1/migration` (40 bytes) |
| `CONTEXT[RECOVERY]` | ASCII `walletwall.quantum-lab/authz/1/recovery` (39 bytes) |
| `POLICY_TAG` | ASCII `walletwall.quantum-lab/authz/1/policy` |
| `MESSAGE_TAG` | ASCII `walletwall.quantum-lab/authz/1/message` |
| `EMPTY_CODE_HASH` | `c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470` (keccak256 of the empty string: the code hash of an account without code, EIP-1052) |
| signature algorithm | ML-DSA-65 (FIPS 204), pure, with the class context |
| `TEXT_MAX_LENGTH` | 2048 bytes |

### 3.2 Rules for any profile

- `DOMAIN_TAG` is 32 bytes: 1 to 32 printable ASCII bytes (0x21 to 0x7E) followed by zero bytes. Every context
  string is 1 to 255 printable ASCII bytes, and a profile's three context strings differ from each other.
  `POLICY_TAG` and `MESSAGE_TAG` are printable ASCII without 0x00, and neither is a prefix of the other.
- The profile-specific tags MUST be distinct across profiles: a profile's `DOMAIN_TAG`, `POLICY_TAG` and
  `MESSAGE_TAG` MUST each differ from the corresponding tag of every other profile, and each of its context strings
  MUST differ from every context string of every other profile, this research profile included. A message of one
  profile then fails another profile's domain-tag check, a signature made under one profile's context fails under any
  other profile's context, and the same bytes commit to different values under different profiles.
- Other protocol constants are not profile identifiers and need not differ between profiles: for example
  `SCHEMA_VERSION`, `AUTHORIZATION_VERSION`, `EMPTY_CODE_HASH` and `TEXT_MAX_LENGTH`, the layout and the class and
  operation codes.
- A profile fixes one signature algorithm and parameter set. Changing either requires a new profile. A key pair
  MUST be used with one profile only, and for pure ML-DSA only (FIPS 204 section 5.4 recommends one version per key).

## 4. Message layout

### 4.1 Header (bytes 0 to 169, every message)

| Offset | Width | Field | Type | Rule (code on failure) |
| --- | --- | --- | --- | --- |
| 0 | 32 | `domainTag` | bytes | equals `DOMAIN_TAG` (`DOMAIN_TAG`) |
| 32 | 2 | `schemaVersion` | uint16 | equals `SCHEMA_VERSION` (`SCHEMA_VERSION`) |
| 34 | 2 | `authorizationVersion` | uint16 | equals `AUTHORIZATION_VERSION` (`AUTHORIZATION_VERSION`) |
| 36 | 1 | `messageClass` | enum | 1 AUTHORIZATION, 2 MIGRATION, 3 RECOVERY (`MESSAGE_CLASS`) |
| 37 | 1 | `operation` | enum | a code of the class, table 4.2 (`OPERATION`) |
| 38 | 32 | `chainId` | uint256 | at least 1 (`CHAIN_ID`) |
| 70 | 20 | `vault` | address | not zero (`VAULT`) |
| 90 | 64 | `policyCommitment` | bytes64 | not all zero (`POLICY_COMMITMENT`) |
| 154 | 8 | `nonce` | uint64 | at most 2^64 - 2 (`NONCE`) |
| 162 | 8 | `expiresAt` | uint64 | at least 1 (`EXPIRES_AT`) |

### 4.2 Operations

| Class | Code | Operation | Body |
| --- | --- | --- | --- |
| AUTHORIZATION | 1 | TRANSFER | table 4.3 |
| AUTHORIZATION | 2 | CANCEL | none: bytes 170 to 370 are zero |
| MIGRATION | 1 | MIGRATE | table 4.4 |
| MIGRATION | 2 | CANCEL | none |
| RECOVERY | 1 | RECOVER | table 4.4 |
| RECOVERY | 2 | CANCEL | none |

No other pair exists. The operation byte is read together with the class byte.

### 4.3 TRANSFER body

| Offset | Width | Field | Type | Rule (code on failure) |
| --- | --- | --- | --- | --- |
| 170 | 1 | `assetKind` | enum | 1 NATIVE, 2 TOKEN (`ASSET_KIND`) |
| 171 | 20 | `assetAddress` | address | NATIVE: zero; TOKEN: not zero (`ASSET_ADDRESS`) |
| 191 | 20 | `recipient` | address | not zero, not `vault` (`RECIPIENT`) |
| 211 | 32 | `amount` | uint256 | at least 1 (`AMOUNT`) |
| 243 | 128 | padding | | zero (`PADDING`) |

### 4.4 MIGRATE and RECOVER body

| Offset | Width | Field | Type | Rule (code on failure) |
| --- | --- | --- | --- | --- |
| 170 | 1 | `assetKind` | enum | as in 4.3 (`ASSET_KIND`) |
| 171 | 20 | `assetAddress` | address | as in 4.3 (`ASSET_ADDRESS`) |
| 191 | 20 | `destinationVault` | address | not zero, not `vault` (`DESTINATION_VAULT`) |
| 211 | 32 | `destinationCodeHash` | bytes32 | not zero, not `EMPTY_CODE_HASH` (`DESTINATION_CODE_HASH`) |
| 243 | 64 | `destinationKeyId` | bytes64 | not all zero (`DESTINATION_KEY_ID`) |
| 307 | 64 | `destinationPolicyCommitment` | bytes64 | not all zero (`DESTINATION_POLICY_COMMITMENT`) |

The two operations have the same layout on purpose: they differ in class, context, nonce domain and signer role
(section 9), not in structure.

### 4.5 What the fields mean

- `chainId` is the EIP-155 chain id of the chain whose state the message changes. `vault` is the vault contract the
  message is addressed to. `policyCommitment` is the commitment (section 6.1) to the authorization policy the
  signer approved for that vault.
- `nonce` orders messages within one nonce domain (section 11). `expiresAt` is the last second, in seconds since
  1970-01-01T00:00:00Z, at which the message may take effect (inclusive).
- `assetKind` NATIVE is the chain's native value; TOKEN is a fungible token contract at `assetAddress`.
- TRANSFER moves `amount` base units of the asset to `recipient`.
- MIGRATE and RECOVER move the vault's whole balance of the asset, at execution, to `destinationVault`, whose
  runtime code hash, key identity (`tr`, section 6.3) and policy commitment the signer commits to. The code hash is
  the chain's own 32-byte keccak256 code identity (EXTCODEHASH), kept at its native width so the chain can compare it.
- CANCEL has no effect except consuming the nonce of its class's nonce domain.

## 5. Decoding, encoding and their check orders

Binary decoding and typed-field validation apply the same field rules in different orders. Each reports the code of
its first failing check, so the order decides the code only when an input has more than one defect; every negative
vector has exactly one.

### 5.1 Binary decoding

A decoder MUST apply these checks in this order and refuse with the code of the first failure:

1. the input is exactly 371 bytes (`LENGTH`);
2. every header field in offset order, with the rules of table 4.1: `domainTag`, `schemaVersion`,
   `authorizationVersion`, `messageClass`, `operation`, `chainId`, `vault`, `policyCommitment`, `nonce`, `expiresAt`;
3. every body field in offset order, with the rules of tables 4.3 or 4.4;
4. every padding byte is zero (`PADDING`).

A decoder MUST NOT skip, normalize, default or repair anything. An accepted message decodes to exactly one field
tuple, and encoding that tuple gives back the same 371 bytes.

### 5.2 Typed-field validation (encoding, and the last step of reading a text form)

An encoder MUST validate a field tuple before it writes any byte, in this order, and refuse with the code of the first
failure:

1. `messageClass` is one of the three classes (`MESSAGE_CLASS`);
2. `operation` is an operation of that class (`OPERATION`);
3. the fields present are exactly the body fields of that operation (`MEMBERS`);
4. `schemaVersion`, `authorizationVersion`, `chainId`, `vault`, `policyCommitment`, `nonce`, `expiresAt`, then the body
   fields in offset order, each with its rule from section 4.

Unlike binary decoding, typed-field validation checks the class and the operation before the two versions, because
they decide which fields exist. A field's type and range are checked together with its rule and report the field's
code: a value outside its type's range is refused like a value that breaks the rule. The encoder writes the domain
tag and the zero padding itself, so `LENGTH`, `DOMAIN_TAG` and `PADDING` never arise when encoding. Where a typed model
cannot represent an unknown class or a field set that does not match the operation, and its integer types cannot hold
an out-of-range value (the Rust serializer's enumerations and fixed-width types), those failures cannot occur and the
remaining checks keep this order.

## 6. Commitments and identifiers

### 6.1 Policy commitment

`policyCommitment = SHA-512( POLICY_TAG || 0x00 || descriptor )`, 64 bytes, over the exact bytes of the policy
descriptor. This document does not define the descriptor's grammar: the commitment binds bytes, not meaning, and
the descriptor format is a decision for the Vault's policy design. The construction is the domain-separated SHA-512
commitment of the WalletWall Integrity Profile 0.1 (section 8 there), applied to raw bytes; it claims no WWIP
registry membership.

### 6.2 Authorization identifier

`authorizationId = SHA-512( MESSAGE_TAG || 0x00 || message )`, 64 bytes, over a valid 371-byte message. It names a
message in evidence, logs and receipts. It is never signed and never replaces the message as signing input.

### 6.3 Key identity

A key is named by `tr = SHAKE256(pk, 64 bytes)`, the public-key hash FIPS 204 defines (Algorithm 6 line 9) and
uses inside every ML-DSA signature. For ML-DSA-65, `pk` is the 1,952-byte encoding. The identity is carried in full
(`destinationKeyId`); it MUST NOT be truncated or replaced by a shorter digest.

## 7. Signing input

For a valid message `M` of class `c`, with `ctx = CONTEXT[c]`:

- **External interface (normative):** `ML-DSA.Sign(sk, M, ctx)` and `ML-DSA.Verify(pk, M, sigma, ctx)`, FIPS 204
  Algorithms 2 and 3, pure ML-DSA-65.
- **Formatted message:** `M' = 0x00 || byte(len(ctx)) || ctx || M` (Algorithm 2 line 10), 2 + 44 + 371 = 417
  bytes for AUTHORIZATION.
- **Message representative:** `mu = SHAKE256( tr || M', 64 bytes )` (Algorithm 7 line 6). FIPS 204 allows `mu` to
  be computed in a different cryptographic module; a signer or hardware module that takes `mu` produces the same
  signature as one that takes `M` and `ctx`.

The context is a function of the message's class byte. An implementation MUST derive it from the decoded message
and MUST NOT accept a context, a class or a digest from its caller in place of the message. Signers MAY use the
hedged variant (FIPS 204's default, fresh `rnd`) or the deterministic variant (`rnd` = 32 zero bytes); verification
is the same. The vectors use the deterministic variant so that signatures are reproducible.

## 8. Canonical text form

The text form is the interchange and display form of a field tuple. It is never signed.

```
text   = "{" member *( "," member ) "}"
member = DQUOTE name DQUOTE ":" DQUOTE value DQUOTE
name   = 1*( %x41-5A / %x61-7A )                      ; letters
value  = 1*( %x30-39 / %x41-5A / %x5F / %x61-7A )     ; digits, letters, underscore
```

- No whitespace, escape, sign, other byte or trailing byte is allowed. Members appear in strictly increasing byte
  order of their names; a repeated name is out of order.
- The members are exactly: `schemaVersion`, `authorizationVersion`, `messageClass`, `operation`, `chainId`,
  `vault`, `policyCommitment`, `nonce`, `expiresAt`, and the body fields of the operation, named as in section 4.
- Values use the text forms of section 2.
- The text form is valid JSON (RFC 8259) and is its own JCS (RFC 8785) canonical form.

A reader MUST apply these checks in this order: length at most `TEXT_MAX_LENGTH` (`TEXT_LENGTH`); the grammar
(`TEXT_SYNTAX`); member order (`TEXT_ORDER`); `messageClass` present (`MEMBERS`) and a known class name
(`MESSAGE_CLASS`); `operation` present (`MEMBERS`) and an operation of that class (`OPERATION`); exactly the
operation's members (`MEMBERS`); the syntax of every decimal value (`TEXT_DECIMAL`) and hexadecimal value
(`TEXT_HEX`), field by field in the order of section 5.2 step 4; then the field rules, as section 5.2 step 4 (a
value's range is checked there, with its rule).

## 9. Separation of migration and recovery

Every signature binds two class values, and a verifier MUST take both from the same decoded class:

- the class byte at offset 36, which is part of the signed message `M`; and
- the class-specific context, which ML-DSA binds into `mu` together with `M` (FIPS 204 Algorithm 2 line 10 and
  Algorithm 7 line 6).

Assuming ML-DSA-65 is unforgeable, changing either one makes a signature fail. The evidence tests each separately and
both together: a signature is rejected under another class's context with the message unchanged, under its own
context after a bit flip in the class byte, and on the same message with another class byte under that class's
context.

| Layer | AUTHORIZATION | MIGRATION | RECOVERY | Enforced by |
| --- | --- | --- | --- | --- |
| ML-DSA context | its own | its own | its own | the signature (mu binds ctx); tested |
| class byte (offset 36) | 1 | 2 | 3 | the signed bytes; tested |
| nonce domain | its own | its own | its own | the verifier (section 11); not tested here |
| signer role | operational key | operational key | recovery key | the verifier and policy; not tested here |

Structural consequences, all covered by the vectors:

- A TRANSFER whose class byte is changed to MIGRATION is refused (`DESTINATION_KEY_ID`: its zero padding would be
  the destination key); a MIGRATE changed to AUTHORIZATION is refused (`PADDING`); a CANCEL changed to TRANSFER is
  refused (`ASSET_KIND`).
- A MIGRATE whose class byte is changed to RECOVERY decodes as a valid RECOVER with the same body, and the three
  CANCELs decode as one another in the same way. The decoder cannot tell these pairs apart by structure; the
  signature does, because it binds the class byte that was changed and the verifier then uses the other class's
  context. The two bindings are independent: the class byte is checked as part of the signed bytes, and the context
  separates the classes even where their layouts are identical.

## 10. Versioning

`schemaVersion` names the byte layout and the decoding rules. `authorizationVersion` names the meaning: the
operations, the nonce domains, the expiry rule and the signature profile. A verifier accepts exactly one pair
(this document: 1 and 1). There is no negotiation, no range and no fallback: a message of any other version is
refused. A change to the layout increments `schemaVersion`; a change of meaning with the same layout increments
`authorizationVersion`; a change of algorithm or parameter set requires a new profile.

## 11. Nonce and expiry semantics (verifier obligations)

These rules govern a conforming verifier. This specification and its vectors do not show that any verifier
enforces them.

- **Nonce domains.** A vault keeps one counter per message class. A message is acceptable only when its `nonce`
  equals the counter of its class; the counter becomes `nonce + 1` exactly when the message takes effect. A refused
  or failed message consumes nothing. The value 2^64 - 1 is never a valid nonce, so a counter that reaches it
  authorizes nothing further in that class. Separate domains keep one role from moving another role's counter: a
  holder of the operational key cannot invalidate a pending recovery by consuming its nonce, and the recovery key
  cannot consume operational nonces.
- **Expiry.** A message takes effect only at a trusted time `t` with `t <= expiresAt` (inclusive), where `t` is the
  chain's block timestamp. There is no "never expires" value. A verifier SHOULD also bound the remaining validity
  window by policy.
- **Context of the message.** The verifier compares `chainId` with the chain's id, `vault` with its own address and
  `policyCommitment` with its own policy commitment, and refuses on any difference. It builds or decodes the message
  itself; it never accepts a caller's claim about any of these values.

## 12. Further verifier obligations (not tested here)

- Verify with pure ML-DSA-65, the context of the decoded class, and the key registered for that class's role.
- TRANSFER: the asset is one the policy admits; settlement is exact.
- MIGRATE and RECOVER: the destination's runtime code hash equals `destinationCodeHash`, the destination reports
  `destinationKeyId` and `destinationPolicyCommitment` as its own key identity and policy commitment, and the whole
  balance of the asset moves with exact settlement.
- A signed code hash records the signer's commitment to one code identity. It does not show that the code is secure.

## 13. Error codes

`LENGTH`, `DOMAIN_TAG`, `SCHEMA_VERSION`, `AUTHORIZATION_VERSION`, `MESSAGE_CLASS`, `OPERATION`, `MEMBERS`,
`CHAIN_ID`, `VAULT`, `POLICY_COMMITMENT`, `NONCE`, `EXPIRES_AT`, `ASSET_KIND`, `ASSET_ADDRESS`, `RECIPIENT`,
`AMOUNT`, `DESTINATION_VAULT`, `DESTINATION_CODE_HASH`, `DESTINATION_KEY_ID`, `DESTINATION_POLICY_COMMITMENT`,
`PADDING`, `TEXT_LENGTH`, `TEXT_SYNTAX`, `TEXT_ORDER`, `TEXT_DECIMAL`, `TEXT_HEX`; and for the helper functions,
`KEY_LENGTH` (a public key that is not 1,952 bytes) and `KEY_IDENTITY` (a key identity that is not 64 bytes).

## 14. Conformance

An implementation conforms to this research profile when, for every file in `tests/vectors/authorization/`:

- `valid.json`: it reads each text form, encodes it to exactly `message`, decodes `message` back to exactly the
  text form, and computes `authorizationId`, `context`, `messagePrime` and `mu` (for `signerKeyIdentity`);
- `invalid-messages.json` and `invalid-texts.json`: it refuses each input with exactly `error`;
- `commitments.json`: it computes each policy commitment and each key identity;
- `signatures.json`: ML-DSA-65 verification under the class context accepts each signature.

Conformance shows format correctness only (see the status note at the top).

## Appendix A. Worked example (vector A-TRANSFER-NATIVE)

```
domainTag             0  32  77616c6c657477616c6c2e7175616e74756d2d6c61622f617574687a2f310000
schemaVersion        32   2  0001
authorizationVersion 34   2  0001
messageClass         36   1  01
operation            37   1  01
chainId              38  32  0000000000000000000000000000000000000000000000000000000000007a69
vault                70  20  1111111111111111111111111111111111111111
policyCommitment     90  64  c6cf31351f5a3aac00837699cb6f13567a87904bd8a9cab1eff13d51d782edfe505dc4d14e3c68b07f1dea1723b2569c9fff7b9224e913ba57033a1cad968895
nonce               154   8  0000000000000000
expiresAt           162   8  000000006955b900
assetKind           170   1  01
assetAddress        171  20  0000000000000000000000000000000000000000
recipient           191  20  2222222222222222222222222222222222222222
amount              211  32  0000000000000000000000000000000000000000000000000de0b6b3a7640000
padding             243 128  (128 zero bytes)
```

Chain id 31337 (a local development chain), expiry 1767225600 (2026-01-01T00:00:00Z), amount 10^18 base units of
the native asset, and `policyCommitment` = SHA-512 of `POLICY_TAG`, 0x00 and the 28 ASCII bytes
`synthetic research policy 1` followed by a line feed. Every value is synthetic.
