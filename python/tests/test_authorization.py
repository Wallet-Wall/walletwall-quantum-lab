"""Authorization message format 1: the Python reference serializer against the shared golden vectors."""

from __future__ import annotations

import dataclasses
import hashlib
import json
import random
import re
from typing import Any

import pytest
from conftest import repo_path

from walletwall_quantum import authorization as A
from walletwall_quantum.jcs import canonicalize

VEC = ("tests", "vectors", "authorization")


def load(name: str) -> dict[str, Any]:
    with open(repo_path(*VEC, name), encoding="ascii") as fh:
        doc: dict[str, Any] = json.load(fh)
    return doc


VALID = load("valid.json")["vectors"]
BAD_MESSAGES = load("invalid-messages.json")["vectors"]
BAD_TEXTS = load("invalid-texts.json")["vectors"]
COMMITMENTS = load("commitments.json")
SIGNATURES = load("signatures.json")
TR1 = bytes.fromhex(load("valid.json")["signerKeyIdentity"])
BY_ID = {v["id"]: v for v in VALID}


def code_of(fn: Any, *args: Any) -> str | None:
    try:
        fn(*args)
    except A.AuthorizationError as exc:
        return exc.code
    return None


def test_profile_constants() -> None:
    doc = load("valid.json")
    assert A.DOMAIN_TAG.hex() == doc["domainTag"] and len(A.DOMAIN_TAG) == 32
    assert {k: v.decode("ascii") for k, v in A.CONTEXTS.items()} == doc["contexts"]
    assert all(len(c) <= 255 for c in A.CONTEXTS.values())
    assert len(set(A.CONTEXTS.values())) == 3
    tags = [A.POLICY_TAG, A.MESSAGE_TAG, b"walletwall.quantum-lab/0.1/artifact", b"walletwall.quantum-lab/0.1/inputs"]
    for a in tags:
        assert all(0x21 <= b <= 0x7E for b in a)
        assert not any(b != a and b.startswith(a) for b in tags)
    assert A.EMPTY_CODE_HASH == bytes.fromhex("c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")


@pytest.mark.parametrize("v", VALID, ids=lambda v: v["id"])
def test_valid_vector(v: dict[str, str]) -> None:
    msg = bytes.fromhex(v["message"])
    m = A.from_text(v["text"])
    assert A.encode(m) == msg
    assert A.encode(m) == A.encode(m)
    assert A.decode(msg) == m
    assert A.to_text(A.decode(msg)) == v["text"]
    assert A.authorization_id(msg).hex() == v["authorizationId"]
    assert A.context(m.message_class).decode("ascii") == v["context"]
    assert A.message_prime(msg).hex() == v["messagePrime"]
    assert A.mu(TR1, msg).hex() == v["mu"]
    assert hashlib.shake_256(TR1 + bytes.fromhex(v["messagePrime"])).hexdigest(64) == v["mu"]


def test_vector_sets_cover_every_class_operation_and_refusal() -> None:
    pairs = {(A.decode(bytes.fromhex(v["message"])).message_class, A.decode(bytes.fromhex(v["message"])).operation) for v in VALID}
    assert pairs == {(c, o) for c, ops in A.OPERATION_CODES.items() for o in ops}
    used = {v["error"] for v in BAD_MESSAGES} | {v["error"] for v in BAD_TEXTS}
    assert used <= set(A.ERROR_CODES)
    assert set(A.ERROR_CODES) - used == {"KEY_LENGTH", "KEY_IDENTITY"}
    ids = [v["id"] for v in VALID + BAD_MESSAGES + BAD_TEXTS]
    assert len(ids) == len(set(ids))


@pytest.mark.parametrize("v", BAD_MESSAGES, ids=lambda v: v["id"])
def test_invalid_message_is_refused_with_its_code(v: dict[str, str]) -> None:
    data = bytes.fromhex(v["message"])
    assert code_of(A.decode, data) == v["error"]
    if len(data) == A.LENGTH:
        assert code_of(A.authorization_id, data) == v["error"]
        assert code_of(A.message_prime, data) == v["error"]


@pytest.mark.parametrize("v", BAD_TEXTS, ids=lambda v: v["id"])
def test_invalid_text_is_refused_with_its_code(v: dict[str, str]) -> None:
    assert code_of(A.from_text, bytes.fromhex(v["textHex"])) == v["error"]


def test_text_form_is_json_and_its_own_canonical_form() -> None:
    for v in VALID:
        obj = json.loads(v["text"])
        assert all(isinstance(x, str) for x in obj.values())
        assert canonicalize(obj) == v["text"]


def test_policy_commitments_and_key_identities() -> None:
    assert COMMITMENTS["policyTag"] == A.POLICY_TAG.decode("ascii")
    assert COMMITMENTS["messageTag"] == A.MESSAGE_TAG.decode("ascii")
    for p in COMMITMENTS["policy"]:
        d = bytes.fromhex(p["descriptorHex"])
        assert A.policy_commitment(d).hex() == p["commitment"]
        assert hashlib.sha512(A.POLICY_TAG + b"\x00" + d).hexdigest() == p["commitment"]
    for k in COMMITMENTS["keys"]:
        assert hashlib.shake_256(k["label"].encode("ascii")).hexdigest(32) == k["seed"]
        assert A.key_identity(bytes.fromhex(k["publicKey"])).hex() == k["keyIdentity"]
    assert COMMITMENTS["keys"][0]["keyIdentity"] == TR1.hex()
    assert code_of(A.key_identity, bytes(1951)) == "KEY_LENGTH"
    assert code_of(A.mu, bytes(63), bytes.fromhex(VALID[0]["message"])) == "KEY_IDENTITY"


def test_layout_partitions_every_message() -> None:
    for op in A.BODY_LAYOUT:
        ranges = A.layout(op)
        pos = 0
        for _name, offset, width in ranges:
            assert offset == pos and width > 0
            pos += width
        assert pos == A.LENGTH
    assert A.layout("TRANSFER")[-1] == ("padding", 243, 128)
    assert A.layout("CANCEL")[-1] == ("padding", 170, 201)
    assert A.layout("MIGRATE")[-1] == ("destination_policy_commitment", 307, 64)
    assert A.layout("RECOVER") == A.layout("MIGRATE")


def _other(name: str, value: Any, m: A.Message) -> Any:
    """Another valid value for one field of m (the rules of every other field still hold)."""
    if name in ("schema_version", "authorization_version", "message_class", "operation", "asset_kind"):
        return None
    if isinstance(value, int):
        lo = 0 if name == "nonce" else 1
        hi = A.NONCE_MAX if name == "nonce" else (1 << A.UINT_BITS[name]) - 1
        return value + 1 if value < hi else value - 1 if value - 1 >= lo else None
    changed = value[:-1] + bytes([value[-1] ^ 0x01])
    if name == "asset_address" and m.asset_kind == "NATIVE":
        return None
    if name == "vault" and changed in (m.recipient, m.destination_vault):
        changed = value[:-1] + bytes([value[-1] ^ 0x02])
    if not any(changed) or changed in (m.vault, A.EMPTY_CODE_HASH) and name != "vault":
        changed = value[:-1] + bytes([value[-1] ^ 0x02])
    return changed


@pytest.mark.parametrize("vid", [v["id"] for v in VALID])
def test_every_field_binds_exactly_its_own_bytes(vid: str) -> None:
    msg = bytes.fromhex(BY_ID[vid]["message"])
    m = A.decode(msg)
    ranges = {name: (offset, width) for name, offset, width in A.layout(m.operation)}
    checked = 0
    for f in dataclasses.fields(A.Message):
        value = getattr(m, f.name)
        if value is None:
            continue
        new = _other(f.name, value, m)
        if new is None:
            continue
        m2 = dataclasses.replace(m, **{f.name: new})
        msg2 = A.encode(m2)
        offset, width = ranges[f.name]
        diff = [i for i in range(A.LENGTH) if msg[i] != msg2[i]]
        assert diff and offset <= min(diff) and max(diff) < offset + width, f.name
        assert A.decode(msg2) == m2
        assert A.authorization_id(msg2) != A.authorization_id(msg)
        checked += 1
    assert checked >= 5


def test_class_separation_is_one_byte_and_one_context() -> None:
    pairs = [("M-MIGRATE-NATIVE", "R-RECOVER-NATIVE"), ("A-CANCEL", "M-CANCEL"), ("M-CANCEL", "R-CANCEL")]
    for a, b in pairs:
        x, y = bytes.fromhex(BY_ID[a]["message"]), bytes.fromhex(BY_ID[b]["message"])
        assert [i for i in range(A.LENGTH) if x[i] != y[i]] == [36]
        assert BY_ID[a]["context"] != BY_ID[b]["context"]
        assert A.message_prime(x) != A.message_prime(y) and A.mu(TR1, x) != A.mu(TR1, y)


def test_every_accepted_byte_string_is_the_unique_encoding_of_its_tuple() -> None:
    rng = random.Random(20261206)
    accepted = 0
    for v in VALID:
        msg = bytearray.fromhex(v["message"])
        for _ in range(40):
            i = rng.randrange(A.LENGTH)
            mutated = bytearray(msg)
            mutated[i] ^= 1 << rng.randrange(8)
            try:
                m = A.decode(bytes(mutated))
            except A.AuthorizationError:
                continue
            accepted += 1
            assert A.encode(m) == bytes(mutated)
            assert A.from_text(A.to_text(m)) == m
    assert accepted > 100


def test_random_tuples_round_trip() -> None:
    rng = random.Random(7)
    for _ in range(300):
        cls = rng.choice(sorted(A.OPERATION_CODES))
        op = rng.choice(sorted(A.OPERATION_CODES[cls]))
        vault = rng.randbytes(19) + b"\x01"
        kw: dict[str, Any] = {
            "chain_id": rng.randrange(1, 2**256),
            "vault": vault,
            "policy_commitment": rng.randbytes(63) + b"\x01",
            "nonce": rng.randrange(0, A.NONCE_MAX + 1),
            "expires_at": rng.randrange(1, 2**64),
        }
        if op != "CANCEL":
            kind = rng.choice(["NATIVE", "TOKEN"])
            kw["asset_kind"], kw["asset_address"] = kind, (bytes(20) if kind == "NATIVE" else rng.randbytes(19) + b"\x02")
        if op == "TRANSFER":
            kw["recipient"], kw["amount"] = rng.randbytes(19) + b"\x03", rng.randrange(1, 2**256)
        elif op != "CANCEL":
            kw["destination_vault"] = rng.randbytes(19) + b"\x04"
            kw["destination_code_hash"] = rng.randbytes(31) + b"\x05"
            kw["destination_key_id"] = rng.randbytes(63) + b"\x06"
            kw["destination_policy_commitment"] = rng.randbytes(63) + b"\x07"
        m = A.Message(cls, op, **kw)
        b = A.encode(m)
        assert len(b) == A.LENGTH and A.decode(b) == m and A.from_text(A.to_text(m)) == m


def test_typed_encoder_refuses_what_it_would_have_to_alter() -> None:
    m = A.decode(bytes.fromhex(BY_ID["A-TRANSFER-NATIVE"]["message"]))
    cases = [
        ({"chain_id": True}, "CHAIN_ID"),
        ({"chain_id": 2**256}, "CHAIN_ID"),
        ({"chain_id": -1}, "CHAIN_ID"),
        ({"nonce": 1.0}, "NONCE"),
        ({"vault": bytearray(m.vault)}, "VAULT"),
        ({"vault": m.vault + b"\x00"}, "VAULT"),
        ({"policy_commitment": "0x" + "11" * 64}, "POLICY_COMMITMENT"),
        ({"amount": None}, "MEMBERS"),
        ({"destination_vault": b"\x44" * 20}, "MEMBERS"),
        ({"message_class": "Authorization"}, "MESSAGE_CLASS"),
        ({"operation": "MIGRATE"}, "OPERATION"),
        ({"schema_version": 2}, "SCHEMA_VERSION"),
        ({"authorization_version": 0}, "AUTHORIZATION_VERSION"),
        ({"asset_kind": "ERC20"}, "ASSET_KIND"),
        ({"expires_at": 0}, "EXPIRES_AT"),
    ]
    for change, code in cases:
        assert code_of(A.encode, dataclasses.replace(m, **change)) == code, change
        assert code_of(A.to_text, dataclasses.replace(m, **change)) == code, change
    assert code_of(A.context, "ADMIN") == "MESSAGE_CLASS"
    assert code_of(A.layout, "ROTATE") == "OPERATION"


def test_golden_signatures_verify_only_under_their_own_class_context() -> None:
    ml = pytest.importorskip("dilithium_py.ml_dsa").ML_DSA_65
    pk = bytes.fromhex(SIGNATURES["publicKey"])
    assert pk.hex() == COMMITMENTS["keys"][0]["publicKey"]
    assert {r["id"] for r in SIGNATURES["vectors"]} <= set(BY_ID)
    for r in SIGNATURES["vectors"]:
        msg, sig = bytes.fromhex(BY_ID[r["id"]]["message"]), bytes.fromhex(r["signature"])
        own = A.context(A.decode(msg).message_class)
        assert ml.verify(pk, msg, sig, own)
        for other in [*(c for c in A.CONTEXTS.values() if c != own), b""]:
            assert not ml.verify(pk, msg, sig, other)
        flipped = bytes([msg[0] ^ 0x01]) + msg[1:]
        assert not ml.verify(pk, flipped, sig, own)
    _, sk = ml.key_derive(bytes.fromhex(COMMITMENTS["keys"][0]["seed"]))
    first = SIGNATURES["vectors"][0]
    msg = bytes.fromhex(BY_ID[first["id"]]["message"])
    assert ml.sign(sk, msg, A.context(A.decode(msg).message_class), deterministic=True).hex() == first["signature"]


def test_specification_text_matches_the_implementation() -> None:
    """The constants, layout tables, worked example and error codes typed in the specification are the code's."""
    with open(repo_path("research", "AUTHORIZATION-MESSAGE-1.md"), encoding="ascii") as fh:
        spec = fh.read()
    for needle in (
        A.DOMAIN_TAG.hex(),
        A.POLICY_TAG.decode(),
        A.MESSAGE_TAG.decode(),
        A.EMPTY_CODE_HASH.hex(),
        *(c.decode() for c in A.CONTEXTS.values()),
    ):
        assert needle in spec, needle
    camel = {**A.TEXT_NAMES, "domain_tag": "domainTag"}
    rows = {(int(o), int(w), f) for o, w, f in re.findall(r"^\| (\d+) \| (\d+) \| `(\w+)` \|", spec, re.MULTILINE)}
    expected = {(o, w, camel[n]) for op in A.BODY_LAYOUT for n, o, w in A.layout(op) if n != "padding"}
    assert rows == expected
    example = spec.split("## Appendix A", 1)[1].split("```")[1]
    msg = bytes.fromhex(BY_ID["A-TRANSFER-NATIVE"]["message"])
    lines = [ln.split() for ln in example.strip().splitlines()]
    assert [(ln[0], int(ln[1]), int(ln[2])) for ln in lines] == [(camel.get(n, n), o, w) for n, o, w in A.layout("TRANSFER")]
    for ln in lines[:-1]:
        offset, width = int(ln[1]), int(ln[2])
        assert ln[3] == msg[offset : offset + width].hex(), ln[0]
    assert lines[-1][3:] == ["(128", "zero", "bytes)"] and not any(msg[243:])
    section = spec.split("## 13. Error codes", 1)[1].split("## 14.", 1)[0]
    assert re.findall(r"`([A-Z_]+)`", section) == list(A.ERROR_CODES)


def test_committed_vectors_are_reproduced_by_the_generator() -> None:
    pytest.importorskip("dilithium_py.ml_dsa")
    from walletwall_quantum import authz_vectors

    for name, data in authz_vectors.documents(with_signatures=False).items():
        with open(repo_path(*VEC, name), "rb") as fh:
            assert fh.read() == data, name
