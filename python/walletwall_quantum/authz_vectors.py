"""Golden vectors for authorization message format 1 (lab research profile).

usage: python -m walletwall_quantum.authz_vectors --write DIR [--signatures]
       python -m walletwall_quantum.authz_vectors --check DIR [--signatures]

Writes (or compares byte for byte) ``valid.json``, ``invalid-messages.json``, ``invalid-texts.json`` and
``commitments.json``; with ``--signatures`` also ``signatures.json``. Every expected value is computed by the
Python reference serializer (``authorization.py``); the Rust and TypeScript serializers must reproduce them.
Each negative vector has exactly one defect, and the generator refuses to write a negative vector that the
Python reference does not refuse with the stated code.

Every key and every value is synthetic. The three ML-DSA-65 key pairs come from public seeds
(SHAKE256 of a label); anyone can derive their private keys. dilithium-py derives the public keys and the
deterministic signatures; the crypto-validation implementations then reproduce them (see AUTHORIZATION-01).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from collections.abc import Callable
from typing import Any

from . import authorization as A

NOTICE = (
    "PUBLIC SYNTHETIC TEST DATA for the lab research profile walletwall.quantum-lab/authz/1. Anyone can derive "
    "these keys from their published seeds. They are insecure for any real use and must never hold or authorize "
    "real assets. These vectors are research vectors, not deployment vectors."
)
KEY_LABEL = "walletwall.quantum-lab/authz/1/synthetic-key/"
CORPUS_LABEL = b"walletwall.quantum-lab/authz/1/corpus"
CORPUS_SIZE = 48
EXPIRY = 1767225600  # 2026-01-01T00:00:00Z
POLICY_DESCRIPTORS = {
    "P-EMPTY": b"",
    "P-1": b"synthetic research policy 1\n",
    "P-2": b"synthetic research policy 2\n",
    "P-BINARY": bytes(range(256)),
}
FILES = ("valid.json", "invalid-messages.json", "invalid-texts.json", "commitments.json")


def key_seed(i: int) -> bytes:
    return hashlib.shake_256((KEY_LABEL + str(i)).encode("ascii")).digest(32)


def _mldsa65() -> Any:
    from dilithium_py.ml_dsa import ML_DSA_65

    return ML_DSA_65


def key_pair(i: int) -> tuple[bytes, bytes]:
    """(pk, sk) of synthetic key i, from its public seed (FIPS 204 ML-DSA.KeyGen_internal)."""
    pk, sk = _mldsa65().key_derive(key_seed(i))
    return bytes(pk), bytes(sk)


def _addr(byte: int, last: int | None = None) -> bytes:
    a = bytearray([byte]) * 20
    if last is not None:
        a[19] = last
    return bytes(a)


def curated(tr2: bytes, tr3: bytes) -> list[tuple[str, str, A.Message]]:
    p1, p2 = A.policy_commitment(POLICY_DESCRIPTORS["P-1"]), A.policy_commitment(POLICY_DESCRIPTORS["P-2"])
    pb = A.policy_commitment(POLICY_DESCRIPTORS["P-BINARY"])
    vault, token = _addr(0x11), _addr(0x33)
    base: dict[str, Any] = {"chain_id": 31337, "vault": vault, "policy_commitment": p1, "expires_at": EXPIRY}
    native: dict[str, Any] = {"asset_kind": "NATIVE", "asset_address": bytes(20)}
    tok: dict[str, Any] = {"asset_kind": "TOKEN", "asset_address": token}
    dest2: dict[str, Any] = {
        "destination_vault": _addr(0x44),
        "destination_code_hash": bytes([0xAB]) * 32,
        "destination_key_id": tr2,
        "destination_policy_commitment": p2,
    }
    dest3: dict[str, Any] = {
        **dest2,
        "destination_vault": _addr(0x55),
        "destination_code_hash": bytes([0xCD]) * 32,
        "destination_key_id": tr3,
    }
    M = A.Message
    return [
        (
            "A-TRANSFER-NATIVE",
            "transfer of native value",
            M("AUTHORIZATION", "TRANSFER", nonce=0, **base, **native, recipient=_addr(0x22), amount=10**18),
        ),
        (
            "A-TRANSFER-TOKEN",
            "transfer of a token",
            M("AUTHORIZATION", "TRANSFER", nonce=1, **base, **tok, recipient=_addr(0x22), amount=1_000_000),
        ),
        (
            "A-TRANSFER-MAX",
            "every integer at its maximum, all-ones addresses",
            M(
                "AUTHORIZATION",
                "TRANSFER",
                chain_id=2**256 - 1,
                vault=_addr(0xFF),
                policy_commitment=pb,
                nonce=A.NONCE_MAX,
                expires_at=A.U64_MAX,
                asset_kind="TOKEN",
                asset_address=_addr(0xFF, 0xFD),
                recipient=_addr(0xFF, 0xFE),
                amount=2**256 - 1,
            ),
        ),
        (
            "A-TRANSFER-MIN",
            "every integer at its minimum",
            M(
                "AUTHORIZATION",
                "TRANSFER",
                chain_id=1,
                vault=_addr(0x00, 0x01),
                policy_commitment=p1,
                nonce=0,
                expires_at=1,
                **native,
                recipient=_addr(0x00, 0x02),
                amount=1,
            ),
        ),
        (
            "A-CANCEL",
            "cancel in the authorization class (identical to M-CANCEL and R-CANCEL except byte 36)",
            M("AUTHORIZATION", "CANCEL", nonce=7, **base),
        ),
        (
            "M-MIGRATE-NATIVE",
            "migration of native value (identical to R-RECOVER-NATIVE except byte 36)",
            M("MIGRATION", "MIGRATE", nonce=0, **base, **native, **dest2),
        ),
        ("M-MIGRATE-TOKEN", "migration of a token", M("MIGRATION", "MIGRATE", nonce=1, **base, **tok, **dest2)),
        ("M-CANCEL", "cancel in the migration class", M("MIGRATION", "CANCEL", nonce=7, **base)),
        (
            "R-RECOVER-NATIVE",
            "recovery of native value (identical to M-MIGRATE-NATIVE except byte 36)",
            M("RECOVERY", "RECOVER", nonce=0, **base, **native, **dest2),
        ),
        ("R-RECOVER-TOKEN", "recovery of a token to another destination", M("RECOVERY", "RECOVER", nonce=1, **base, **tok, **dest3)),
        ("R-CANCEL", "cancel in the recovery class", M("RECOVERY", "CANCEL", nonce=7, **base)),
    ]


class _Stream:
    """A deterministic byte stream: SHAKE256 of a label, read in order."""

    def __init__(self, label: bytes) -> None:
        self.data = hashlib.shake_256(label).digest(1 << 16)
        self.pos = 0

    def take(self, n: int) -> bytes:
        out = self.data[self.pos : self.pos + n]
        if len(out) != n:
            raise RuntimeError("corpus stream exhausted")
        self.pos += n
        return out

    def byte(self) -> int:
        return self.take(1)[0]

    def uint(self, max_bytes: int) -> int:
        return int.from_bytes(self.take(self.byte() % (max_bytes + 1)), "big")


def _nonzero(b: bytes, avoid: tuple[bytes, ...] = ()) -> bytes:
    if any(b) and b not in avoid:
        return b
    return b[:-1] + bytes([(b[-1] ^ 0x5A) or 1])


def corpus() -> list[tuple[str, str, A.Message]]:
    s = _Stream(CORPUS_LABEL)
    out = []
    for i in range(1, CORPUS_SIZE + 1):
        cls = ("AUTHORIZATION", "MIGRATION", "RECOVERY")[s.byte() % 3]
        main = next(o for o in A.OPERATION_CODES[cls] if o != "CANCEL")
        op = "CANCEL" if s.byte() % 4 == 0 else main
        vault = _nonzero(s.take(20))
        fields: dict[str, Any] = {
            "chain_id": max(1, s.uint(32)),
            "vault": vault,
            "policy_commitment": _nonzero(s.take(64)),
            "nonce": min(A.NONCE_MAX, s.uint(8)),
            "expires_at": max(1, s.uint(8)),
        }
        if op != "CANCEL":
            kind = "NATIVE" if s.byte() % 2 else "TOKEN"
            fields["asset_kind"] = kind
            fields["asset_address"] = bytes(20) if kind == "NATIVE" else _nonzero(s.take(20))
        if op == "TRANSFER":
            fields["recipient"] = _nonzero(s.take(20), (vault,))
            fields["amount"] = max(1, s.uint(32))
        elif op != "CANCEL":
            fields["destination_vault"] = _nonzero(s.take(20), (vault,))
            fields["destination_code_hash"] = _nonzero(s.take(32), (A.EMPTY_CODE_HASH,))
            fields["destination_key_id"] = _nonzero(s.take(64))
            fields["destination_policy_commitment"] = _nonzero(s.take(64))
        out.append((f"P-{i:02d}", "pseudo-random corpus (SHAKE256 stream)", A.Message(cls, op, **fields)))
    return out


def _with(msg: bytes, offset: int, new: bytes) -> bytes:
    return msg[:offset] + new + msg[offset + len(new) :]


def _u64(v: int) -> bytes:
    return v.to_bytes(8, "big")


def invalid_messages(valid: dict[str, bytes]) -> list[tuple[str, str, bytes, str]]:
    t, c = valid["A-TRANSFER-NATIVE"], valid["A-CANCEL"]
    tt, mg, mc, rr = valid["A-TRANSFER-TOKEN"], valid["M-MIGRATE-NATIVE"], valid["M-CANCEL"], valid["R-RECOVER-NATIVE"]
    vault = t[70:90]
    u64 = _u64
    return [
        ("LENGTH-SHORT", "one byte missing", t[:-1], "LENGTH"),
        ("LENGTH-LONG", "one trailing zero byte", t + b"\x00", "LENGTH"),
        ("LENGTH-EMPTY", "no bytes", b"", "LENGTH"),
        ("LENGTH-TWICE", "two messages concatenated", t + t, "LENGTH"),
        ("TAG-CASE", "first tag byte upper case", _with(t, 0, b"W"), "DOMAIN_TAG"),
        ("TAG-PADDING", "a non-zero byte in the tag's zero padding", _with(t, 31, b"\x20"), "DOMAIN_TAG"),
        ("TAG-OTHER-PROFILE", "another profile's tag", _with(t, 0, b"walletwall.quantum-lab/authz/2"), "DOMAIN_TAG"),
        ("TAG-ZERO", "an all-zero tag", _with(t, 0, bytes(32)), "DOMAIN_TAG"),
        ("SCHEMA-0", "schema version 0", _with(t, 32, b"\x00\x00"), "SCHEMA_VERSION"),
        ("SCHEMA-2", "schema version 2", _with(t, 32, b"\x00\x02"), "SCHEMA_VERSION"),
        ("SCHEMA-MAX", "schema version 65535", _with(t, 32, b"\xff\xff"), "SCHEMA_VERSION"),
        ("AUTHZ-0", "authorization version 0", _with(t, 34, b"\x00\x00"), "AUTHORIZATION_VERSION"),
        ("AUTHZ-2", "authorization version 2", _with(t, 34, b"\x00\x02"), "AUTHORIZATION_VERSION"),
        ("CLASS-0", "class code 0", _with(t, 36, b"\x00"), "MESSAGE_CLASS"),
        ("CLASS-4", "class code 4", _with(t, 36, b"\x04"), "MESSAGE_CLASS"),
        ("CLASS-255", "class code 255", _with(t, 36, b"\xff"), "MESSAGE_CLASS"),
        ("OPERATION-0", "operation code 0", _with(t, 37, b"\x00"), "OPERATION"),
        ("OPERATION-3", "operation code 3 in the authorization class", _with(t, 37, b"\x03"), "OPERATION"),
        ("OPERATION-3-MIGRATION", "operation code 3 in the migration class", _with(mg, 37, b"\x03"), "OPERATION"),
        ("OPERATION-255-RECOVERY", "operation code 255 in the recovery class", _with(rr, 37, b"\xff"), "OPERATION"),
        ("CHAIN-0", "chain id 0", _with(t, 38, bytes(32)), "CHAIN_ID"),
        ("VAULT-0", "zero vault address", _with(t, 70, bytes(20)), "VAULT"),
        ("POLICY-0", "all-zero policy commitment", _with(t, 90, bytes(64)), "POLICY_COMMITMENT"),
        ("NONCE-SENTINEL", "nonce 2^64-1, which authorizes nothing", _with(t, 154, u64(A.U64_MAX)), "NONCE"),
        ("EXPIRES-0", "expiry 0", _with(t, 162, u64(0)), "EXPIRES_AT"),
        ("ASSET-KIND-0", "asset kind 0", _with(t, 170, b"\x00"), "ASSET_KIND"),
        ("ASSET-KIND-3", "asset kind 3", _with(t, 170, b"\x03"), "ASSET_KIND"),
        ("ASSET-KIND-255", "asset kind 255", _with(mg, 170, b"\xff"), "ASSET_KIND"),
        ("ASSET-NATIVE-ADDRESS", "native asset with a non-zero address", _with(t, 171, _addr(0x00, 0x01)), "ASSET_ADDRESS"),
        ("ASSET-TOKEN-ZERO", "token asset with the zero address", _with(tt, 171, bytes(20)), "ASSET_ADDRESS"),
        ("RECIPIENT-0", "zero recipient", _with(t, 191, bytes(20)), "RECIPIENT"),
        ("RECIPIENT-VAULT", "recipient equals the vault", _with(t, 191, vault), "RECIPIENT"),
        ("AMOUNT-0", "amount 0", _with(t, 211, bytes(32)), "AMOUNT"),
        ("DESTINATION-VAULT-0", "zero destination", _with(mg, 191, bytes(20)), "DESTINATION_VAULT"),
        ("DESTINATION-VAULT-SELF", "destination equals the vault", _with(mg, 191, vault), "DESTINATION_VAULT"),
        ("DESTINATION-CODE-0", "zero destination code hash", _with(mg, 211, bytes(32)), "DESTINATION_CODE_HASH"),
        (
            "DESTINATION-CODE-EMPTY",
            "destination code hash of an account without code",
            _with(mg, 211, A.EMPTY_CODE_HASH),
            "DESTINATION_CODE_HASH",
        ),
        ("DESTINATION-KEY-0", "all-zero destination key identity", _with(mg, 243, bytes(64)), "DESTINATION_KEY_ID"),
        ("DESTINATION-POLICY-0", "all-zero destination policy commitment", _with(mg, 307, bytes(64)), "DESTINATION_POLICY_COMMITMENT"),
        ("RECOVERY-KEY-0", "recovery with an all-zero destination key identity", _with(rr, 243, bytes(64)), "DESTINATION_KEY_ID"),
        ("PADDING-TRANSFER-FIRST", "first padding byte of a transfer", _with(t, 243, b"\x01"), "PADDING"),
        ("PADDING-TRANSFER-LAST", "last padding byte of a transfer", _with(t, 370, b"\x80"), "PADDING"),
        ("PADDING-CANCEL-FIRST", "first body byte of a cancel", _with(c, 170, b"\x01"), "PADDING"),
        ("PADDING-CANCEL-LAST", "last byte of a cancel", _with(c, 370, b"\x01"), "PADDING"),
        ("PADDING-CANCEL-MIGRATION", "a body byte of a migration cancel", _with(mc, 300, b"\x10"), "PADDING"),
        (
            "RELABEL-TRANSFER-AS-MIGRATE",
            "a transfer with its class byte set to migration: the zero padding is read as the destination key",
            _with(t, 36, b"\x02"),
            "DESTINATION_KEY_ID",
        ),
        (
            "RELABEL-MIGRATE-AS-TRANSFER",
            "a migration with its class byte set to authorization: its key and policy fields are read as padding",
            _with(mg, 36, b"\x01"),
            "PADDING",
        ),
        (
            "RELABEL-CANCEL-AS-TRANSFER",
            "a cancel with its operation byte set to transfer: asset kind 0",
            _with(c, 37, b"\x01"),
            "ASSET_KIND",
        ),
        (
            "RELABEL-TRANSFER-AS-CANCEL",
            "a transfer with its operation byte set to cancel: its body is read as padding",
            _with(t, 37, b"\x02"),
            "PADDING",
        ),
    ]


def text_of(pairs: list[tuple[str, str]]) -> bytes:
    """Serialize members exactly in the given order (for building malformed texts)."""
    return ("{" + ",".join(f'"{k}":"{v}"' for k, v in pairs) + "}").encode("ascii")


def _pairs(text: str) -> list[tuple[str, str]]:
    return [(k, str(v)) for k, v in json.loads(text).items()]


def _set(pairs: list[tuple[str, str]], key: str, value: str) -> list[tuple[str, str]]:
    out = [(k, value if k == key else v) for k, v in pairs]
    if key not in dict(pairs):
        out = sorted([*pairs, (key, value)])
    return out


def _drop(pairs: list[tuple[str, str]], key: str) -> list[tuple[str, str]]:
    return [(k, v) for k, v in pairs if k != key]


def invalid_texts(texts: dict[str, str]) -> list[tuple[str, str, bytes, str]]:
    t, tm, tc = (texts[k] for k in ("A-TRANSFER-NATIVE", "M-MIGRATE-NATIVE", "A-CANCEL"))
    p, pm, pc = _pairs(t), _pairs(tm), _pairs(tc)
    raw = t.encode("ascii")
    over = b'{"a":"' + b"x" * (A.TEXT_MAX_LENGTH - 7) + b'"}'
    at_limit = b'{"a":"' + b"x" * (A.TEXT_MAX_LENGTH - 8) + b'"}'
    zero64 = "0x" + "00" * 64
    S = text_of
    return [
        ("TEXT-LENGTH", "one byte over the 2048-byte limit", over, "TEXT_LENGTH"),
        ("TEXT-AT-LIMIT", "exactly 2048 bytes, grammatical, without messageClass", at_limit, "MEMBERS"),
        ("SYNTAX-EMPTY", "no bytes", b"", "TEXT_SYNTAX"),
        ("SYNTAX-EMPTY-OBJECT", "an object without members", b"{}", "TEXT_SYNTAX"),
        ("SYNTAX-LEADING-SPACE", "a space before the object", b" " + raw, "TEXT_SYNTAX"),
        ("SYNTAX-TRAILING-NEWLINE", "a line feed after the object", raw + b"\n", "TEXT_SYNTAX"),
        ("SYNTAX-SPACE-AFTER-COLON", "a space after a colon", raw.replace(b'":"', b'": "', 1), "TEXT_SYNTAX"),
        ("SYNTAX-SINGLE-QUOTES", "single quotes", raw.replace(b'"', b"'"), "TEXT_SYNTAX"),
        ("SYNTAX-ESCAPE", "a JSON escape inside a value", raw.replace(b'"31337"', b'"\\u00331337"'), "TEXT_SYNTAX"),
        ("SYNTAX-NUMBER", "an unquoted number", raw.replace(b'"nonce":"0"', b'"nonce":0'), "TEXT_SYNTAX"),
        ("SYNTAX-NESTED", "a nested object", raw.replace(b'"nonce":"0"', b'"nonce":{"a":"b"}'), "TEXT_SYNTAX"),
        ("SYNTAX-NON-ASCII", "a non-ASCII letter", raw.replace(b'"NATIVE"', b'"NATIV' + bytes([0xC3, 0x89]) + b'"'), "TEXT_SYNTAX"),
        ("SYNTAX-BOM", "a UTF-8 byte-order mark", b"\xef\xbb\xbf" + raw, "TEXT_SYNTAX"),
        ("SYNTAX-TRAILING-COMMA", "a comma before the closing brace", raw[:-1] + b",}", "TEXT_SYNTAX"),
        ("SYNTAX-UNTERMINATED", "no closing brace", raw[:-1], "TEXT_SYNTAX"),
        ("SYNTAX-EMPTY-VALUE", "an empty value", raw.replace(b'"nonce":"0"', b'"nonce":""'), "TEXT_SYNTAX"),
        ("SYNTAX-SIGN", "a minus sign", raw.replace(b'"nonce":"0"', b'"nonce":"-1"'), "TEXT_SYNTAX"),
        ("SYNTAX-NUL", "a NUL byte inside a value", raw.replace(b'"31337"', b'"31337\x00"'), "TEXT_SYNTAX"),
        ("ORDER-SWAP", "the first two members swapped", S([p[1], p[0], *p[2:]]), "TEXT_ORDER"),
        ("ORDER-DUPLICATE", "a member repeated with the same value", S([*p[:7], p[7], *p[7:]]), "TEXT_ORDER"),
        ("MEMBERS-MISSING", "a transfer without amount", S(_drop(p, "amount")), "MEMBERS"),
        ("MEMBERS-EXTRA", "an unknown member", S(_set(p, "memo", "x")), "MEMBERS"),
        ("MEMBERS-CANCEL-AMOUNT", "a cancel with an amount", S(_set(pc, "amount", "1")), "MEMBERS"),
        ("MEMBERS-NO-CLASS", "no messageClass", S(_drop(p, "messageClass")), "MEMBERS"),
        ("MEMBERS-NO-OPERATION", "no operation", S(_drop(p, "operation")), "MEMBERS"),
        ("MEMBERS-TRANSFER-DESTINATION", "a transfer with a destination", S(_set(p, "destinationVault", "0x" + "44" * 20)), "MEMBERS"),
        ("CLASS-LOWER-CASE", "class name in lower case", S(_set(p, "messageClass", "authorization")), "MESSAGE_CLASS"),
        ("CLASS-UNKNOWN", "an unknown class", S(_set(p, "messageClass", "ADMIN")), "MESSAGE_CLASS"),
        (
            "OPERATION-OTHER-CLASS",
            "a migration operation in the authorization class",
            S(_set(pm, "messageClass", "AUTHORIZATION")),
            "OPERATION",
        ),
        ("OPERATION-LOWER-CASE", "operation name in lower case", S(_set(p, "operation", "transfer")), "OPERATION"),
        ("DECIMAL-LEADING-ZERO", "a leading zero", S(_set(p, "chainId", "031337")), "TEXT_DECIMAL"),
        ("DECIMAL-HEX", "hexadecimal in a decimal field", S(_set(p, "nonce", "0x0")), "TEXT_DECIMAL"),
        ("DECIMAL-SEPARATOR", "a digit separator", S(_set(p, "amount", "1_000")), "TEXT_DECIMAL"),
        ("DECIMAL-SCHEMA", "schema version with a leading zero", S(_set(p, "schemaVersion", "01")), "TEXT_DECIMAL"),
        ("RANGE-NONCE-SENTINEL", "nonce 2^64-1", S(_set(p, "nonce", str(A.U64_MAX))), "NONCE"),
        ("RANGE-NONCE-OVERFLOW", "nonce 2^64", S(_set(p, "nonce", str(2**64))), "NONCE"),
        ("RANGE-EXPIRES-0", "expiry 0", S(_set(p, "expiresAt", "0")), "EXPIRES_AT"),
        ("RANGE-EXPIRES-OVERFLOW", "expiry 2^64", S(_set(p, "expiresAt", str(2**64))), "EXPIRES_AT"),
        ("RANGE-CHAIN-0", "chain id 0", S(_set(p, "chainId", "0")), "CHAIN_ID"),
        ("RANGE-CHAIN-OVERFLOW", "chain id 2^256", S(_set(p, "chainId", str(2**256))), "CHAIN_ID"),
        ("RANGE-CHAIN-LONG", "an 81-digit chain id", S(_set(p, "chainId", "1" + "0" * 80)), "CHAIN_ID"),
        ("RANGE-AMOUNT-0", "amount 0", S(_set(p, "amount", "0")), "AMOUNT"),
        ("RANGE-AMOUNT-OVERFLOW", "amount 2^256", S(_set(p, "amount", str(2**256))), "AMOUNT"),
        ("RANGE-SCHEMA-2", "schema version 2", S(_set(p, "schemaVersion", "2")), "SCHEMA_VERSION"),
        ("RANGE-AUTHZ-0", "authorization version 0", S(_set(p, "authorizationVersion", "0")), "AUTHORIZATION_VERSION"),
        ("HEX-UPPER-CASE", "upper-case hexadecimal", S(_set(p, "vault", "0x" + "AA" * 20)), "TEXT_HEX"),
        ("HEX-NO-PREFIX", "no 0x prefix", S(_set(p, "vault", "11" * 20)), "TEXT_HEX"),
        ("HEX-SHORT", "19 bytes for an address", S(_set(p, "vault", "0x" + "11" * 19)), "TEXT_HEX"),
        ("HEX-PREFIX-UPPER-CASE", "an upper-case 0X prefix", S(_set(p, "vault", "0X" + "11" * 20)), "TEXT_HEX"),
        ("HEX-LONG", "65 bytes for a commitment", S(_set(p, "policyCommitment", "0x" + "aa" * 65)), "TEXT_HEX"),
        ("RULE-VAULT-0", "zero vault", S(_set(p, "vault", "0x" + "00" * 20)), "VAULT"),
        ("RULE-POLICY-0", "all-zero policy commitment", S(_set(p, "policyCommitment", zero64)), "POLICY_COMMITMENT"),
        ("RULE-RECIPIENT-VAULT", "recipient equals the vault", S(_set(p, "recipient", dict(p)["vault"])), "RECIPIENT"),
        ("RULE-ASSET-KIND", "an unknown asset kind", S(_set(p, "assetKind", "ERC20")), "ASSET_KIND"),
        (
            "RULE-NATIVE-ADDRESS",
            "native asset with a non-zero address",
            S(_set(p, "assetAddress", "0x" + "00" * 19 + "01")),
            "ASSET_ADDRESS",
        ),
        (
            "RULE-DESTINATION-CODE-EMPTY",
            "destination code hash of an account without code",
            S(_set(pm, "destinationCodeHash", "0x" + A.EMPTY_CODE_HASH.hex())),
            "DESTINATION_CODE_HASH",
        ),
        ("RULE-DESTINATION-KEY-0", "all-zero destination key identity", S(_set(pm, "destinationKeyId", zero64)), "DESTINATION_KEY_ID"),
    ]


def _refused(fn: Callable[[bytes], object], data: bytes) -> str | None:
    try:
        fn(data)
    except A.AuthorizationError as exc:
        return exc.code
    return None


def build(keys: list[tuple[bytes, bytes]]) -> dict[str, Any]:
    """All vector documents except the signatures, keyed by file name."""
    trs = [A.key_identity(pk) for pk, _ in keys]
    messages = curated(trs[1], trs[2]) + corpus()
    valid, texts, rows = {}, {}, []
    for vid, note, m in messages:
        b = A.encode(m)
        if A.decode(b) != m or A.from_text(A.to_text(m)) != m:
            raise RuntimeError(f"{vid}: round trip failed")
        valid[vid], texts[vid] = b, A.to_text(m)
        rows.append(
            {
                "id": vid,
                "note": note,
                "text": texts[vid],
                "message": b.hex(),
                "authorizationId": A.authorization_id(b).hex(),
                "context": A.context(m.message_class).decode("ascii"),
                "messagePrime": A.message_prime(b).hex(),
                "mu": A.mu(trs[0], b).hex(),
            }
        )
    bad_messages, bad_texts = [], []
    for vid, note, data, code in invalid_messages(valid):
        got = _refused(A.decode, data)
        if got != code:
            raise RuntimeError(f"{vid}: expected {code}, the reference gives {got}")
        bad_messages.append({"id": vid, "note": note, "message": data.hex(), "error": code})
    for vid, note, data, code in invalid_texts(texts):
        got = _refused(A.from_text, data)
        if got != code:
            raise RuntimeError(f"{vid}: expected {code}, the reference gives {got}")
        bad_texts.append({"id": vid, "note": note, "textHex": data.hex(), "error": code})
    header = {
        "profile": A.PROFILE,
        "notice": NOTICE,
        "specification": "research/AUTHORIZATION-MESSAGE-1.md",
        "producer": "python -m walletwall_quantum.authz_vectors",
    }
    return {
        "valid.json": {
            **header,
            "domainTag": A.DOMAIN_TAG.hex(),
            "contexts": {k: v.decode("ascii") for k, v in A.CONTEXTS.items()},
            "signerKeyIdentity": trs[0].hex(),
            "vectors": rows,
        },
        "invalid-messages.json": {**header, "vectors": bad_messages},
        "invalid-texts.json": {**header, "vectors": bad_texts},
        "commitments.json": {
            **header,
            "policyTag": A.POLICY_TAG.decode("ascii"),
            "messageTag": A.MESSAGE_TAG.decode("ascii"),
            "policy": [
                {"id": pid, "descriptorHex": d.hex(), "commitment": A.policy_commitment(d).hex()} for pid, d in POLICY_DESCRIPTORS.items()
            ],
            "keys": [
                {
                    "id": f"K-{i}",
                    "label": KEY_LABEL + str(i),
                    "seed": key_seed(i).hex(),
                    "publicKey": pk.hex(),
                    "keyIdentity": trs[i - 1].hex(),
                }
                for i, (pk, _) in enumerate(keys, start=1)
            ],
        },
    }


SIGNED = (
    "A-TRANSFER-NATIVE",
    "A-TRANSFER-TOKEN",
    "A-TRANSFER-MAX",
    "A-TRANSFER-MIN",
    "A-CANCEL",
    "M-MIGRATE-NATIVE",
    "M-MIGRATE-TOKEN",
    "M-CANCEL",
    "R-RECOVER-NATIVE",
    "R-RECOVER-TOKEN",
    "R-CANCEL",
)


def signatures(valid_doc: dict[str, Any], key: tuple[bytes, bytes]) -> dict[str, Any]:
    """Deterministic ML-DSA-65 signatures (rnd = 32 zero bytes) by synthetic key 1 over the curated messages."""
    pk, sk = key
    by_id = {v["id"]: v for v in valid_doc["vectors"]}
    rows = []
    for vid in SIGNED:
        msg = bytes.fromhex(by_id[vid]["message"])
        ctx = A.context(A.decode(msg).message_class)
        sig = bytes(_mldsa65().sign(sk, msg, ctx, deterministic=True))
        rows.append({"id": vid, "signature": sig.hex()})
    return {
        "profile": A.PROFILE,
        "notice": NOTICE,
        "parameterSet": "ML-DSA-65",
        "interface": "ML-DSA.Sign (FIPS 204 Algorithm 2), pure, deterministic variant: rnd = 32 zero bytes, context = the class context",
        "signer": "K-1",
        "publicKey": pk.hex(),
        "producer": "dilithium-py ML_DSA_65.sign(sk, message, ctx, deterministic=True) via python -m walletwall_quantum.authz_vectors --signatures",
        "vectors": rows,
    }


def render(doc: Any) -> bytes:
    return (json.dumps(doc, indent=1, sort_keys=True, ensure_ascii=True) + "\n").encode("ascii")


def documents(with_signatures: bool) -> dict[str, bytes]:
    keys = [key_pair(i) for i in (1, 2, 3)]
    docs = build(keys)
    if with_signatures:
        docs["signatures.json"] = signatures(docs["valid.json"], keys[0])
    return {name: render(doc) for name, doc in docs.items()}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="walletwall_quantum.authz_vectors")
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", metavar="DIR")
    mode.add_argument("--check", metavar="DIR")
    ap.add_argument("--signatures", action="store_true", help="also produce signatures.json (slow: pure-Python signing)")
    a = ap.parse_args(argv)
    docs = documents(a.signatures)
    if a.write:
        os.makedirs(a.write, exist_ok=True)
        for name, data in docs.items():
            with open(os.path.join(a.write, name), "wb") as fh:
                fh.write(data)
        print(f"wrote {len(docs)} files to {a.write}")
        return 0
    stale = []
    for name, data in docs.items():
        try:
            with open(os.path.join(a.check, name), "rb") as fh:
                if fh.read() != data:
                    stale.append(name)
        except OSError:
            stale.append(name)
    for name in stale:
        print(f"differs: {name}", file=sys.stderr)
    print(f"checked {len(docs)} files, {len(stale)} differ")
    return 1 if stale else 0


if __name__ == "__main__":
    raise SystemExit(main())
