"""Authorization message format 1, lab research profile: the Python reference serializer.

The normative text is ``research/AUTHORIZATION-MESSAGE-1.md``. This module encodes and strictly decodes the
371-byte binary message, reads and writes its canonical text form, and computes the SHA-512 commitments and
the ML-DSA signing inputs (M' and mu). It signs nothing, verifies no signature and makes no authorization
decision: format correctness is not authorization assurance.

Every refusal raises :class:`AuthorizationError` whose ``code`` is one of :data:`ERROR_CODES`. The Rust
(``crates/lab-authorization``) and TypeScript (``typescript/``) serializers report the same codes in the
same order, and all three are tested against ``tests/vectors/authorization/``.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, fields
from typing import Final

LENGTH: Final = 371
BODY_OFFSET: Final = 170
TEXT_MAX_LENGTH: Final = 2048

PROFILE: Final = "walletwall.quantum-lab/authz/1"
DOMAIN_TAG: Final = PROFILE.encode("ascii").ljust(32, b"\x00")
SCHEMA_VERSION: Final = 1
AUTHORIZATION_VERSION: Final = 1
CONTEXTS: Final[dict[str, bytes]] = {
    "AUTHORIZATION": b"walletwall.quantum-lab/authz/1/authorization",
    "MIGRATION": b"walletwall.quantum-lab/authz/1/migration",
    "RECOVERY": b"walletwall.quantum-lab/authz/1/recovery",
}
POLICY_TAG: Final = b"walletwall.quantum-lab/authz/1/policy"
MESSAGE_TAG: Final = b"walletwall.quantum-lab/authz/1/message"
# keccak256 of the empty byte string: the code hash of an account without code (EIP-1052).
EMPTY_CODE_HASH: Final = bytes.fromhex("c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")
ML_DSA_65_PUBLIC_KEY_LENGTH: Final = 1952

CLASS_CODES: Final[dict[str, int]] = {"AUTHORIZATION": 1, "MIGRATION": 2, "RECOVERY": 3}
OPERATION_CODES: Final[dict[str, dict[str, int]]] = {
    "AUTHORIZATION": {"TRANSFER": 1, "CANCEL": 2},
    "MIGRATION": {"MIGRATE": 1, "CANCEL": 2},
    "RECOVERY": {"RECOVER": 1, "CANCEL": 2},
}
ASSET_KIND_CODES: Final[dict[str, int]] = {"NATIVE": 1, "TOKEN": 2}

U64_MAX: Final = 2**64 - 1
NONCE_MAX: Final = U64_MAX - 1

# (field, offset, width): the header after the 32-byte domain tag, then each operation's body.
HEADER_LAYOUT: Final = (
    ("schema_version", 32, 2),
    ("authorization_version", 34, 2),
    ("message_class", 36, 1),
    ("operation", 37, 1),
    ("chain_id", 38, 32),
    ("vault", 70, 20),
    ("policy_commitment", 90, 64),
    ("nonce", 154, 8),
    ("expires_at", 162, 8),
)
_DESTINATION_LAYOUT = (
    ("asset_kind", 170, 1),
    ("asset_address", 171, 20),
    ("destination_vault", 191, 20),
    ("destination_code_hash", 211, 32),
    ("destination_key_id", 243, 64),
    ("destination_policy_commitment", 307, 64),
)
BODY_LAYOUT: Final[dict[str, tuple[tuple[str, int, int], ...]]] = {
    "TRANSFER": (("asset_kind", 170, 1), ("asset_address", 171, 20), ("recipient", 191, 20), ("amount", 211, 32)),
    "CANCEL": (),
    "MIGRATE": _DESTINATION_LAYOUT,
    "RECOVER": _DESTINATION_LAYOUT,
}

UINT_BITS: Final[dict[str, int]] = {
    "schema_version": 16,
    "authorization_version": 16,
    "chain_id": 256,
    "nonce": 64,
    "expires_at": 64,
    "amount": 256,
}
BYTES_WIDTH: Final[dict[str, int]] = {
    "vault": 20,
    "policy_commitment": 64,
    "asset_address": 20,
    "recipient": 20,
    "destination_vault": 20,
    "destination_code_hash": 32,
    "destination_key_id": 64,
    "destination_policy_commitment": 64,
}
TEXT_NAMES: Final[dict[str, str]] = {
    "schema_version": "schemaVersion",
    "authorization_version": "authorizationVersion",
    "message_class": "messageClass",
    "operation": "operation",
    "chain_id": "chainId",
    "vault": "vault",
    "policy_commitment": "policyCommitment",
    "nonce": "nonce",
    "expires_at": "expiresAt",
    "asset_kind": "assetKind",
    "asset_address": "assetAddress",
    "recipient": "recipient",
    "amount": "amount",
    "destination_vault": "destinationVault",
    "destination_code_hash": "destinationCodeHash",
    "destination_key_id": "destinationKeyId",
    "destination_policy_commitment": "destinationPolicyCommitment",
}
# Fields every message has, in the order their rules are checked (class and operation come first).
COMMON_FIELDS: Final = ("schema_version", "authorization_version", "chain_id", "vault", "policy_commitment", "nonce", "expires_at")
BODY_FIELDS: Final[dict[str, tuple[str, ...]]] = {op: tuple(name for name, _, _ in lay) for op, lay in BODY_LAYOUT.items()}
OPTIONAL_FIELDS: Final = (
    "asset_kind",
    "asset_address",
    "recipient",
    "amount",
    "destination_vault",
    "destination_code_hash",
    "destination_key_id",
    "destination_policy_commitment",
)

ERROR_CODES: Final = (
    "LENGTH",
    "DOMAIN_TAG",
    "SCHEMA_VERSION",
    "AUTHORIZATION_VERSION",
    "MESSAGE_CLASS",
    "OPERATION",
    "MEMBERS",
    "CHAIN_ID",
    "VAULT",
    "POLICY_COMMITMENT",
    "NONCE",
    "EXPIRES_AT",
    "ASSET_KIND",
    "ASSET_ADDRESS",
    "RECIPIENT",
    "AMOUNT",
    "DESTINATION_VAULT",
    "DESTINATION_CODE_HASH",
    "DESTINATION_KEY_ID",
    "DESTINATION_POLICY_COMMITMENT",
    "PADDING",
    "TEXT_LENGTH",
    "TEXT_SYNTAX",
    "TEXT_ORDER",
    "TEXT_DECIMAL",
    "TEXT_HEX",
    "KEY_LENGTH",
    "KEY_IDENTITY",
)

_ZERO20 = bytes(20)
_ZERO32 = bytes(32)
_ZERO64 = bytes(64)
_DECIMAL = re.compile(r"0|[1-9][0-9]*")
_KEY_BYTES = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz")
_VALUE_BYTES = _KEY_BYTES | frozenset(b"0123456789_")


class AuthorizationError(ValueError):
    """A refusal, with a stable ``code`` shared by the three reference serializers."""

    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.detail = detail


@dataclass(frozen=True)
class Message:
    """The field tuple of one message. Body fields that the operation does not have are ``None``."""

    message_class: str
    operation: str
    chain_id: int
    vault: bytes
    policy_commitment: bytes
    nonce: int
    expires_at: int
    schema_version: int = SCHEMA_VERSION
    authorization_version: int = AUTHORIZATION_VERSION
    asset_kind: str | None = None
    asset_address: bytes | None = None
    recipient: bytes | None = None
    amount: int | None = None
    destination_vault: bytes | None = None
    destination_code_hash: bytes | None = None
    destination_key_id: bytes | None = None
    destination_policy_commitment: bytes | None = None


def _uint(value: object, bits: int) -> bool:
    return type(value) is int and 0 <= value < (1 << bits)


def _width(value: object, width: int) -> bool:
    return type(value) is bytes and len(value) == width


def _check_field(m: Message, name: str) -> None:
    """Apply one field's rule; raise the field's code if it fails."""
    v = getattr(m, name)
    if name in UINT_BITS:
        ok = _uint(v, UINT_BITS[name])
        if ok and name == "schema_version":
            ok = v == SCHEMA_VERSION
        elif ok and name == "authorization_version":
            ok = v == AUTHORIZATION_VERSION
        elif ok and name in ("chain_id", "expires_at", "amount"):
            ok = v >= 1
        elif ok and name == "nonce":
            ok = v <= NONCE_MAX
    elif name == "asset_kind":
        ok = isinstance(v, str) and v in ASSET_KIND_CODES
    else:
        ok = _width(v, BYTES_WIDTH[name])
        if ok and name == "asset_address":
            ok = (v == _ZERO20) if m.asset_kind == "NATIVE" else (v != _ZERO20)
        elif ok and name in ("recipient", "destination_vault"):
            ok = v not in (_ZERO20, m.vault)
        elif ok and name == "destination_code_hash":
            ok = v not in (_ZERO32, EMPTY_CODE_HASH)
        elif ok:
            ok = v not in (_ZERO20, _ZERO64)
    if not ok:
        raise AuthorizationError(name.upper())


def validate(m: Message) -> None:
    """Check a field tuple: class, operation, the set of present fields, then every field rule in order."""
    if not isinstance(m.message_class, str) or m.message_class not in CLASS_CODES:
        raise AuthorizationError("MESSAGE_CLASS")
    if not isinstance(m.operation, str) or m.operation not in OPERATION_CODES[m.message_class]:
        raise AuthorizationError("OPERATION")
    present = {name for name in OPTIONAL_FIELDS if getattr(m, name) is not None}
    if present != set(BODY_FIELDS[m.operation]):
        raise AuthorizationError("MEMBERS", f"{m.operation} has exactly {', '.join(BODY_FIELDS[m.operation]) or 'no body fields'}")
    for name in (*COMMON_FIELDS, *BODY_FIELDS[m.operation]):
        _check_field(m, name)


def _field_bytes(m: Message, name: str, width: int) -> bytes:
    v = getattr(m, name)
    if name == "message_class":
        return bytes([CLASS_CODES[v]])
    if name == "operation":
        return bytes([OPERATION_CODES[m.message_class][v]])
    if name == "asset_kind":
        return bytes([ASSET_KIND_CODES[v]])
    if name in UINT_BITS:
        return int(v).to_bytes(width, "big")
    return bytes(v)


def encode(m: Message) -> bytes:
    """The 371-byte message of a valid field tuple."""
    validate(m)
    out = bytearray(LENGTH)
    out[0:32] = DOMAIN_TAG
    for name, offset, width in (*HEADER_LAYOUT, *BODY_LAYOUT[m.operation]):
        out[offset : offset + width] = _field_bytes(m, name, width)
    return bytes(out)


def decode(data: bytes) -> Message:
    """Strictly decode a message: length, every constant, every field rule, then every padding byte."""
    b = bytes(data)
    if len(b) != LENGTH:
        raise AuthorizationError("LENGTH", f"{len(b)} bytes")
    if b[0:32] != DOMAIN_TAG:
        raise AuthorizationError("DOMAIN_TAG")
    if int.from_bytes(b[32:34], "big") != SCHEMA_VERSION:
        raise AuthorizationError("SCHEMA_VERSION")
    if int.from_bytes(b[34:36], "big") != AUTHORIZATION_VERSION:
        raise AuthorizationError("AUTHORIZATION_VERSION")
    cls = next((c for c, code in CLASS_CODES.items() if code == b[36]), None)
    if cls is None:
        raise AuthorizationError("MESSAGE_CLASS")
    op = next((o for o, code in OPERATION_CODES[cls].items() if code == b[37]), None)
    if op is None:
        raise AuthorizationError("OPERATION")
    values: dict[str, object] = {"message_class": cls, "operation": op}
    for name, offset, width in (*HEADER_LAYOUT[:2], *HEADER_LAYOUT[4:], *BODY_LAYOUT[op]):
        raw = b[offset : offset + width]
        if name in UINT_BITS:
            values[name] = int.from_bytes(raw, "big")
        elif name == "asset_kind":
            values[name] = next((k for k, code in ASSET_KIND_CODES.items() if code == raw[0]), raw[0])
        else:
            values[name] = raw
    m = Message(**values)  # type: ignore[arg-type]
    for name in (*COMMON_FIELDS, *BODY_FIELDS[op]):
        _check_field(m, name)
    body_end = BODY_OFFSET + sum(width for _, _, width in BODY_LAYOUT[op])
    if any(b[body_end:]):
        raise AuthorizationError("PADDING")
    return m


def _text_value(v: object) -> str:
    if isinstance(v, bytes):
        return "0x" + v.hex()
    return str(v)


def to_text(m: Message) -> str:
    """The canonical text form: members sorted by name, every value a string, no whitespace."""
    validate(m)
    names = ("schema_version", "authorization_version", "message_class", "operation", *COMMON_FIELDS[2:], *BODY_FIELDS[m.operation])
    members = {TEXT_NAMES[n]: _text_value(getattr(m, n)) for n in names}
    return "{" + ",".join(f'"{k}":"{members[k]}"' for k in sorted(members)) + "}"


def _quoted(raw: bytes, i: int, allowed: frozenset[int]) -> tuple[str, int]:
    if i >= len(raw) or raw[i] != 0x22:
        raise AuthorizationError("TEXT_SYNTAX", f"expected a quote at byte {i}")
    j = i + 1
    while j < len(raw) and raw[j] in allowed:
        j += 1
    if j == i + 1 or j >= len(raw) or raw[j] != 0x22:
        raise AuthorizationError("TEXT_SYNTAX", f"bad string at byte {i}")
    return raw[i + 1 : j].decode("ascii"), j + 1


def _members(raw: bytes) -> list[tuple[str, str]]:
    """Parse the text-form grammar: '{' member *(',' member) '}', member = key ':' value, both quoted."""
    if not raw or raw[0] != 0x7B:
        raise AuthorizationError("TEXT_SYNTAX", "expected '{'")
    pairs: list[tuple[str, str]] = []
    i = 1
    while True:
        key, i = _quoted(raw, i, _KEY_BYTES)
        if i >= len(raw) or raw[i] != 0x3A:
            raise AuthorizationError("TEXT_SYNTAX", f"expected ':' at byte {i}")
        value, i = _quoted(raw, i + 1, _VALUE_BYTES)
        pairs.append((key, value))
        if i < len(raw) and raw[i] == 0x2C:
            i += 1
            continue
        if i < len(raw) and raw[i] == 0x7D:
            i += 1
            break
        raise AuthorizationError("TEXT_SYNTAX", f"expected ',' or '}}' at byte {i}")
    if i != len(raw):
        raise AuthorizationError("TEXT_SYNTAX", "bytes after '}'")
    return pairs


def from_text(data: bytes | str) -> Message:
    """Read the canonical text form. Order: length, grammar, member order, class, operation, member set,
    the syntax of every value, then the field rules (as :func:`validate`)."""
    raw = data.encode("utf-8") if isinstance(data, str) else bytes(data)
    if len(raw) > TEXT_MAX_LENGTH:
        raise AuthorizationError("TEXT_LENGTH", f"{len(raw)} bytes")
    pairs = _members(raw)
    keys = [k for k, _ in pairs]
    if any(a >= b for a, b in zip(keys, keys[1:], strict=False)):
        raise AuthorizationError("TEXT_ORDER")
    d = dict(pairs)
    cls = d.get("messageClass")
    if cls is None:
        raise AuthorizationError("MEMBERS", "no messageClass")
    if cls not in CLASS_CODES:
        raise AuthorizationError("MESSAGE_CLASS")
    op = d.get("operation")
    if op is None:
        raise AuthorizationError("MEMBERS", "no operation")
    if op not in OPERATION_CODES[cls]:
        raise AuthorizationError("OPERATION")
    names = (*COMMON_FIELDS, *BODY_FIELDS[op])
    if set(d) != {"messageClass", "operation", *(TEXT_NAMES[n] for n in names)}:
        raise AuthorizationError("MEMBERS")
    values: dict[str, object] = {"message_class": cls, "operation": op}
    for name in names:
        s = d[TEXT_NAMES[name]]
        if name in UINT_BITS:
            if not _DECIMAL.fullmatch(s):
                raise AuthorizationError("TEXT_DECIMAL", TEXT_NAMES[name])
            values[name] = int(s)
        elif name in BYTES_WIDTH:
            if not re.fullmatch(f"0x[0-9a-f]{{{2 * BYTES_WIDTH[name]}}}", s):
                raise AuthorizationError("TEXT_HEX", TEXT_NAMES[name])
            values[name] = bytes.fromhex(s[2:])
        else:
            values[name] = s
    m = Message(**values)  # type: ignore[arg-type]
    validate(m)
    return m


def policy_commitment(descriptor: bytes) -> bytes:
    """SHA-512( POLICY_TAG || 0x00 || descriptor ): the 64-byte commitment to a policy descriptor's exact bytes."""
    return hashlib.sha512(POLICY_TAG + b"\x00" + bytes(descriptor)).digest()


def authorization_id(message: bytes) -> bytes:
    """SHA-512( MESSAGE_TAG || 0x00 || message ): the 64-byte identifier of a valid message, for evidence and logs."""
    decode(message)
    return hashlib.sha512(MESSAGE_TAG + b"\x00" + bytes(message)).digest()


def context(message_class: str) -> bytes:
    """The ML-DSA context string of a message class."""
    if message_class not in CONTEXTS:
        raise AuthorizationError("MESSAGE_CLASS")
    return CONTEXTS[message_class]


def message_prime(message: bytes) -> bytes:
    """FIPS 204 Algorithm 2 line 10: M' = 0x00 || len(ctx) || ctx || message, with the context of the message's class."""
    ctx = context(decode(message).message_class)
    return bytes([0, len(ctx)]) + ctx + bytes(message)


def key_identity(public_key: bytes) -> bytes:
    """tr = SHAKE256(pk, 64 bytes) of an ML-DSA-65 public key (FIPS 204 Algorithm 6 line 9)."""
    if len(public_key) != ML_DSA_65_PUBLIC_KEY_LENGTH:
        raise AuthorizationError("KEY_LENGTH", f"{len(public_key)} bytes")
    return hashlib.shake_256(bytes(public_key)).digest(64)


def mu(tr: bytes, message: bytes) -> bytes:
    """FIPS 204 Algorithm 7 line 6: mu = SHAKE256(tr || M', 64 bytes), for the signer's key identity tr."""
    if len(tr) != 64:
        raise AuthorizationError("KEY_IDENTITY", f"{len(tr)} bytes")
    return hashlib.shake_256(bytes(tr) + message_prime(message)).digest(64)


def layout(operation: str) -> list[tuple[str, int, int]]:
    """Every byte range of a message of this operation: the domain tag, the fields, then the padding (if any)."""
    if operation not in BODY_LAYOUT:
        raise AuthorizationError("OPERATION")
    ranges = [("domain_tag", 0, 32), *HEADER_LAYOUT, *BODY_LAYOUT[operation]]
    end = ranges[-1][1] + ranges[-1][2]
    if end < LENGTH:
        ranges.append(("padding", end, LENGTH - end))
    return ranges


def field_names() -> tuple[str, ...]:
    """The attribute names of :class:`Message`, in declaration order."""
    return tuple(f.name for f in fields(Message))
