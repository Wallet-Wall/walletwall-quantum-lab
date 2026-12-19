"""Build the case file from the messages the closures compute.

Every implementation the lab has validated (four Rust builds, the OpenSSL command line, dilithium-py) generates each
key from its labelled seed, signs each message and gives its opinion on every case. Keys and signatures are accepted
only when at least two implementations answered and all answers are the same bytes, the known-answer check between
implementations that diverse authorization 01 used. Negative cases are edits of a valid case by a stated change; the
expectation of each is REJECT, and it stands only if the implementations bear it out (``analysis``).
"""

from __future__ import annotations

import hashlib
import json
import tomllib
from collections.abc import Mapping, Sequence
from importlib import metadata
from pathlib import Path
from typing import Any

from ..cv import oracles as orc
from ..cv import outcomes as oc
from ..cv.diverse import run_ops, unanimous
from ..emc.analysis import record_text
from . import PARAMETER_SET

CASES_SCHEMA = "walletwall.quantum-lab/gen2-verifier-conformance-01/cases.v1"
NATIVE_SCHEMA = "walletwall.quantum-lab/gen2-verifier-conformance-01/native.v1"
INDEX_SCHEMA = "walletwall.quantum-lab/gen2-verifier-conformance-01/cases-index.v1"
SIG_BYTES = 3309
CTILDE_BYTES = 48
Z_BYTES = 3200
OMEGA = 55
CRATES = {"rustcrypto": "ml-dsa", "integritychain": "fips204", "libcrux-portable": "libcrux-ml-dsa", "libcrux-avx2": "libcrux-ml-dsa"}

Case = dict[str, Any]


class G2vError(RuntimeError):
    """A result that must be examined before any record is written."""


def shake(label: str, n: int) -> bytes:
    return hashlib.shake_256(label.encode("ascii")).digest(n)


def sha512(b: bytes) -> str:
    return hashlib.sha512(b).hexdigest()


def flip(data: bytes, index: int, bit: int = 1) -> bytes:
    out = bytearray(data)
    out[index] ^= bit
    return bytes(out)


def offsets(layout: Sequence[Sequence[str]]) -> dict[str, tuple[int, int]]:
    """name -> (offset, width) of a layout of [name, width] pairs."""
    out: dict[str, tuple[int, int]] = {}
    at = 0
    for name, width in layout:
        if name in out:
            raise G2vError(f"duplicate field {name}")
        out[name] = (at, int(width))
        at += int(width)
    return out


def check_messages(plan: Mapping[str, Any], world: Mapping[str, Any]) -> None:
    """The messages of the world record against the plan: one per profile and act, each the concatenation of its
    recorded fields in the layout's order and at the layout's widths, under the profile's context."""
    profiles = {p["id"]: p for p in plan["profiles"]}
    want = {f"{p['id']}/{a}" for p in plan["profiles"] for a in acts_of(plan, p)}
    got = [m["id"] for m in world["messages"]]
    if set(got) != want or len(got) != len(want):
        raise G2vError("the world record does not hold exactly one message per profile and act")
    for m in world["messages"]:
        p = profiles[m["profile"]]
        if [f[0] for f in m["fields"]] != [f[0] for f in p["layout"]]:
            raise G2vError(f"{m['id']}: the fields are not the layout's")
        for (name, value), (_n, width) in zip(m["fields"], p["layout"], strict=True):
            if len(value) != 2 * int(width):
                raise G2vError(f"{m['id']}: field {name} is not {width} bytes")
        if "".join(v for _n, v in m["fields"]) != m["message"] or len(m["message"]) != 2 * int(p["messageBytes"]):
            raise G2vError(f"{m['id']}: the message is not the concatenation of its fields")
        if bytes.fromhex(m["context"]) != p["context"].encode("ascii") or m["key"] != p["signer"]:
            raise G2vError(f"{m['id']}: context or signer is not the profile's")


def native_class(got: Mapping[str, Any]) -> str:
    """One implementation's answer to one verification, whatever was expected: accepted, rejected (the primitive
    said no), refused (the input never reached the primitive, or the tool declined it), unsupported, aborted or
    harness-failure."""
    status, detail = got.get("status"), str(got.get("detail", ""))
    if status == "unsupported":
        return "unsupported"
    if status == "error":
        if detail.startswith(oc.PANIC_PREFIX):
            return "aborted"
        if detail.startswith((oc.MALFORMED_PREFIX, "adapter: ")) and not oc.interface_refusal(detail):
            return "harness-failure"
        return "refused"
    valid = got.get("valid")
    if status != "ok" or not isinstance(valid, bool):
        return "harness-failure"
    if valid:
        return "accepted"
    return "refused" if detail.startswith(oc.REFUSED_PREFIX) or oc.interface_refusal(detail) else "rejected"


def _op(op_id: str, kind: str, **fields: Any) -> orc.Op:
    return {"id": op_id, "alg": "ML-DSA", "param": PARAMETER_SET, "op": kind, **fields}


FIXED_CHANGES = (
    "MESSAGE-SHORT", "MESSAGE-LONG", "MESSAGE-EMPTY", "CONTEXT-EMPTY", "CONTEXT-BIT", "CONTEXT-SHORT", "CONTEXT-LONG",
    "OTHER-ACT", "OTHER-KEY", "KEY-ARGUMENT", "DIGEST-SHA512", "PREHASH-SHA512", "INTERNAL",
    "SIG-EMPTY", "SIG-SHORT", "SIG-LONG", "SIG-CTILDE-BIT", "SIG-Z-BIT", "SIG-Z-NORM", "SIG-HINT-BIT", "SIG-HINT-COUNT",
    "SIG-LAST-BIT", "SIG-ALL-FF", "SIG-ALL-00",
)  # fmt: skip
VARIANTS = ("deterministic", "hedged")


def acts_of(plan: Mapping[str, Any], profile: Mapping[str, Any]) -> list[str]:
    """The acts a profile has a message for: every act, unless the profile names its own (a message that takes no
    argument of an act exists once, not once per act)."""
    return [a["id"] for a in plan["acts"] if "acts" not in profile or a["id"] in profile["acts"]]


def other_contexts(plan: Mapping[str, Any], pid: str) -> list[str]:
    """The profiles whose context a signature of ``pid`` is checked under as an invalid case: one profile for each
    context that is not its own. Profiles that share a context (the same act signed from different seats) are told
    apart by their signer and their message, not by the context, so the shared context is no change at all."""
    own = next(p["context"] for p in plan["profiles"] if p["id"] == pid)
    seen = {own}
    out = []
    for other in plan["profiles"]:
        if other["context"] not in seen:
            seen.add(other["context"])
            out.append(other["id"])
    return out


def expected_case_ids(plan: Mapping[str, Any]) -> set[str]:
    """Every case a run of the plan must hold: two valid cases per profile and act, and per profile one negative
    case for each field, each fixed change and each other profile's context and signature. A run that holds other
    cases, or fewer, concludes nothing."""
    ids: set[str] = set()
    for p in plan["profiles"]:
        pid = p["id"]
        ids.update(f"P/{pid}/{a}/{v}" for a in acts_of(plan, p) for v in VARIANTS)
        ids.update(f"N/{pid}/FIELD-{name}" for name, _w in p["layout"])
        # another act's signature is a case only where the profile has another act
        ids.update(f"N/{pid}/{c}" for c in FIXED_CHANGES if c != "OTHER-ACT" or len(acts_of(plan, p)) > 1)
        ids.update(f"N/{pid}/SIGNATURE-OF-{other['id']}" for other in plan["profiles"] if other["id"] != pid)
        # where the plan names the key this profile's role was held with before a transition: that key in its place
        if "superseded" in p:
            ids.update((f"N/{pid}/SUPERSEDED-KEY-SIGNS", f"N/{pid}/SUPERSEDED-KEY-ARGUMENT"))
        ids.update(f"N/{pid}/CONTEXT-OF-{other}" for other in other_contexts(plan, pid))
    return ids


def negatives(profile: Mapping[str, Any], base: Mapping[str, Any], material: Mapping[str, Any]) -> list[Case]:
    """The negative cases of one profile, each one stated change away from its valid base case.

    ``base``: key, message, context, signature (bytes). ``material``: otherKey (a key id that holds no role),
    otherKeySignature, crossSignatures and crossContexts (by profile id), otherActSignature, digestSignature,
    prehashSignature and internalSignature. ``otherActSignature`` is None for a profile that has one act only.
    """
    pid, key = profile["id"], base["key"]
    msg, ctx, sig = base["message"], base["context"], base["signature"]
    if len(sig) != SIG_BYTES:
        raise G2vError(f"{pid}: the base signature is {len(sig)} bytes")
    out: list[Case] = []

    def case(cid: str, what: str, **changes: Any) -> None:
        c = {
            "id": f"N/{pid}/{cid}",
            "family": "negative",
            "profile": pid,
            "key": key,
            "message": msg,
            "context": ctx,
            "signature": sig,
            "what": what,
        }
        c.update(changes)
        out.append(c)

    for name, (at, width) in offsets(profile["layout"]).items():
        case(f"FIELD-{name}", f"the last bit of field {name} flipped (message byte {at + width - 1})", message=flip(msg, at + width - 1))
    case("MESSAGE-SHORT", "the message one byte short", message=msg[:-1])
    case("MESSAGE-LONG", "the message extended by one zero byte", message=msg + b"\x00")
    case("MESSAGE-EMPTY", "the empty message", message=b"")
    case("CONTEXT-EMPTY", "the empty context", context=b"")
    case("CONTEXT-BIT", "the last bit of the context flipped", context=flip(ctx, len(ctx) - 1))
    case("CONTEXT-SHORT", "the context one byte short", context=ctx[:-1])
    case("CONTEXT-LONG", "the context extended by one zero byte", context=ctx + b"\x00")
    for other, other_ctx in material["crossContexts"].items():
        case(f"CONTEXT-OF-{other}", f"the signature checked under the context of {other}", context=other_ctx)
    for other, other_sig in material["crossSignatures"].items():
        case(
            f"SIGNATURE-OF-{other}",
            f"the valid signature of {other} (its own message, context and signer) offered for this message and context",
            signature=other_sig,
        )
    if material["otherActSignature"] is not None:
        case(
            "OTHER-ACT", "the valid signature of another act of this profile offered for this act", signature=material["otherActSignature"]
        )
    case(
        "OTHER-KEY", "a valid signature by a key that holds no role, over this message and context", signature=material["otherKeySignature"]
    )
    case("KEY-ARGUMENT", "the valid signature checked against a key that holds no role", key=material["otherKey"])
    if material.get("supersededKey") is not None:
        case(
            "SUPERSEDED-KEY-SIGNS",
            "a valid signature over this message and context by the key that held this role before the transition",
            signature=material["supersededSignature"],
        )
        case(
            "SUPERSEDED-KEY-ARGUMENT",
            "the valid signature checked against the key that held this role before the transition",
            key=material["supersededKey"],
        )
    case(
        "DIGEST-SHA512",
        "a valid signature by the signer over the SHA-512 digest of the message, offered for the message",
        signature=material["digestSignature"],
    )
    case(
        "PREHASH-SHA512",
        "a HashML-DSA signature (SHA-512) by the signer over this message and context, offered as pure ML-DSA",
        signature=material["prehashSignature"],
    )
    case(
        "INTERNAL",
        "a signature by the signer through the internal interface over the bare message (no domain separator, no context)",
        signature=material["internalSignature"],
    )
    case("SIG-EMPTY", "the empty signature", signature=b"")
    case("SIG-SHORT", "the signature one byte short", signature=sig[:-1])
    case("SIG-LONG", "the signature extended by one zero byte", signature=sig + b"\x00")
    case("SIG-CTILDE-BIT", "one bit of the challenge c~ flipped (byte 0)", signature=flip(sig, 0))
    case("SIG-Z-BIT", "one bit of the response z flipped (its middle byte)", signature=flip(sig, CTILDE_BYTES + Z_BYTES // 2))
    z_high = bytearray(sig)
    z_high[CTILDE_BYTES] = 0xFF
    z_high[CTILDE_BYTES + 1] = 0xFF
    z_high[CTILDE_BYTES + 2] |= 0x0F
    case("SIG-Z-NORM", "the first coefficient of z set outside the norm bound", signature=bytes(z_high))
    case("SIG-HINT-BIT", "one bit of the hint flipped (its first byte)", signature=flip(sig, CTILDE_BYTES + Z_BYTES))
    hint_over = bytearray(sig)
    hint_over[-1] = OMEGA + 1
    case("SIG-HINT-COUNT", "the last cumulative hint count set to omega + 1", signature=bytes(hint_over))
    case("SIG-LAST-BIT", "the last bit of the signature flipped", signature=flip(sig, SIG_BYTES - 1))
    case("SIG-ALL-FF", "a signature of the right length, every byte 0xff", signature=b"\xff" * SIG_BYTES)
    case("SIG-ALL-00", "a signature of the right length, every byte zero", signature=b"\x00" * SIG_BYTES)
    for c in out:
        c["expect"] = "REJECT"
        c["wellFormed"] = len(c["signature"]) == SIG_BYTES and len(c["context"]) <= 255
    return out


def versions(repo: Path, oracles: Mapping[str, orc.Oracle]) -> dict[str, str]:
    """The version of every implementation: the Rust crates from the lockfile, the others from themselves."""
    lock = tomllib.loads((repo / "Cargo.lock").read_text(encoding="utf-8"))
    crates: dict[str, list[str]] = {}
    for p in lock["package"]:
        crates.setdefault(p["name"], []).append(p["version"])
    out: dict[str, str] = {}
    for name, oracle in oracles.items():
        if name in CRATES:
            found = crates.get(CRATES[name], [])
            if len(found) != 1:
                raise G2vError(f"{CRATES[name]}: {len(found)} versions in the lockfile")
            out[name] = f"{CRATES[name]} {found[0]}"
        elif isinstance(oracle, orc.OpenSSLOracle):
            out[name] = oracle.version()
        else:
            out[name] = f"dilithium-py {metadata.version('dilithium-py')}"
    return out


def build(plan: Mapping[str, Any], world: Mapping[str, Any], oracles: Mapping[str, orc.Oracle]) -> tuple[dict[str, Any], dict[str, Any]]:
    check_messages(plan, world)
    labels = plan["labels"]
    key_ids = [k["id"] for k in plan["keys"]]
    world_keys = {k["id"]: k for k in world["keys"]}

    # keys: every implementation derives each from its labelled seed; all must give the bytes the world record holds
    kg = run_ops(oracles, [_op(f"keygen/{k}", "keygen", seed=shake(labels["seed"] + k, 32).hex()) for k in key_ids])
    keys: dict[str, dict[str, str]] = {}
    keygen: dict[str, dict[str, str]] = {}
    for k in key_ids:
        got, who = unanimous(kg, f"keygen/{k}", ("pk", "sk"))
        if got["pk"] != world_keys[k]["pk"]:
            raise G2vError(f"{k}: the implementations' public key is not the one the world record holds")
        keys[k], keygen[k] = got, who

    def sign_all(ops: Sequence[orc.Op]) -> tuple[dict[str, bytes], dict[str, dict[str, str]]]:
        res = run_ops(oracles, ops)
        sigs: dict[str, bytes] = {}
        whos: dict[str, dict[str, str]] = {}
        for op in ops:
            got, who = unanimous(res, op["id"], ("signature",))
            sigs[op["id"]], whos[op["id"]] = bytes.fromhex(got["signature"]), who
        return sigs, whos

    def sign_op(op_id: str, key: str, message: bytes, context: bytes, **more: Any) -> orc.Op:
        return _op(op_id, "sign", interface="external", sk=keys[key]["sk"], message=message.hex(), context=context.hex(), **more)

    # positives: every message, once with rnd of 32 zero bytes (the deterministic variant) and once with a labelled rnd
    messages = [{**m, "message": bytes.fromhex(m["message"]), "context": bytes.fromhex(m["context"])} for m in world["messages"]]
    ops: list[orc.Op] = []
    rnds: dict[str, bytes] = {}
    for m in messages:
        for variant in VARIANTS:
            cid = f"P/{m['id']}/{variant}"
            rnds[cid] = bytes(32) if variant == "deterministic" else shake(labels["rnd"] + m["id"], 32)
            ops.append(
                sign_op(cid, m["key"], m["message"], m["context"], **({} if variant == "deterministic" else {"rnd": rnds[cid].hex()}))
            )
    signatures, signers = sign_all(ops)
    cases: list[Case] = []
    for m in messages:
        for variant in VARIANTS:
            cid = f"P/{m['id']}/{variant}"
            what = f"the closure's message for act {m['act']}, signed with " + (
                "rnd of 32 zero bytes" if variant == "deterministic" else "a labelled rnd"
            )
            cases.append(
                {
                    "id": cid,
                    "family": "positive",
                    "profile": m["profile"],
                    "key": m["key"],
                    "signedBy": m["key"],
                    "rnd": rnds[cid],
                    "message": m["message"],
                    "context": m["context"],
                    "signature": signatures[cid],
                    "what": what,
                    "expect": "ACCEPT",
                    "wellFormed": True,
                }
            )

    # negatives: one stated change away from the base act's deterministic case of each profile
    base_act = plan["negativeBaseAct"]
    other_key = next(k for k in key_ids if k not in {p["signer"] for p in plan["profiles"]})
    by_id = {m["id"]: m for m in messages}
    bases = {p["id"]: by_id[f"{p['id']}/{base_act}"] for p in plan["profiles"]}
    extra: list[orc.Op] = []
    for pid, b in bases.items():
        extra.append(sign_op(f"X/{pid}/other-key", other_key, b["message"], b["context"]))
        extra.append(sign_op(f"X/{pid}/digest", b["key"], hashlib.sha512(b["message"]).digest(), b["context"]))
    for p in plan["profiles"]:
        if "superseded" in p:
            b = bases[p["id"]]
            extra.append(sign_op(f"X/{p['id']}/superseded", p["superseded"], b["message"], b["context"]))
    material_sigs, material_who = sign_all(extra)
    # two more constructions by the signer, each offered as what it is not: HashML-DSA and the internal interface.
    # Not every implementation offers both; at least two must, and those that do must give the same bytes.
    more: list[orc.Op] = []
    for pid, b in bases.items():
        more.append(sign_op(f"X/{pid}/prehash", b["key"], b["message"], b["context"], prehash="SHA2-512"))
        more.append(_op(f"X/{pid}/internal", "sign", interface="internal", sk=keys[b["key"]]["sk"], message=b["message"].hex()))
    more_sigs, more_who = sign_all(more)
    material_sigs.update(more_sigs)
    material_who.update(more_who)

    def other_act_signature(profile: Mapping[str, Any]) -> bytes | None:
        """The valid signature of the profile's first act that is not the base act, or None where it has no other."""
        others = [a for a in acts_of(plan, profile) if a != base_act]
        return signatures[f"P/{profile['id']}/{others[0]}/deterministic"] if others else None

    for p in plan["profiles"]:
        pid, b = p["id"], bases[p["id"]]
        base = {
            "key": b["key"],
            "message": b["message"],
            "context": b["context"],
            "signature": signatures[f"P/{pid}/{base_act}/deterministic"],
        }
        others = [q["id"] for q in plan["profiles"] if q["id"] != pid]
        material = {
            "otherKey": other_key,
            "supersededKey": p.get("superseded"),
            "supersededSignature": material_sigs.get(f"X/{pid}/superseded"),
            "otherKeySignature": material_sigs[f"X/{pid}/other-key"],
            "digestSignature": material_sigs[f"X/{pid}/digest"],
            "otherActSignature": other_act_signature(p),
            "crossContexts": {o: bases[o]["context"] for o in other_contexts(plan, pid)},
            "crossSignatures": {o: signatures[f"P/{o}/{base_act}/deterministic"] for o in others},
            "prehashSignature": material_sigs[f"X/{pid}/prehash"],
            "internalSignature": material_sigs[f"X/{pid}/internal"],
        }
        cases.extend(negatives(p, base, material))
    ids = [c["id"] for c in cases]
    if len(set(ids)) != len(ids) or set(ids) != expected_case_ids(plan):
        raise G2vError("the cases are not exactly the ones the plan calls for")

    # every implementation's opinion on every case
    verify = [
        _op(
            c["id"],
            "verify",
            interface="external",
            pk=keys[c["key"]]["pk"],
            message=c["message"].hex(),
            signature=c["signature"].hex(),
            context=c["context"].hex(),
        )
        for c in cases
    ]
    res = run_ops(oracles, verify)
    opinions = {c["id"]: {name: native_class(res[name][c["id"]]) for name in sorted(res)} for c in cases}
    details = {
        c["id"]: {
            name: str(res[name][c["id"]].get("detail", ""))[:200]
            for name in sorted(res)
            if opinions[c["id"]][name] not in ("accepted", "rejected")
        }
        for c in cases
    }

    def hexed(c: Case) -> Case:
        return {k: (v.hex() if isinstance(v, bytes) else v) for k, v in c.items()}

    cases_doc = {"schema": CASES_SCHEMA, "parameterSet": PARAMETER_SET, "worldSha512": "", "cases": [hexed(c) for c in cases]}
    native_doc = {
        "schema": NATIVE_SCHEMA,
        "implementations": sorted(oracles),
        "keygen": keygen,
        "signatures": {**signers, **material_who},
        "opinions": opinions,
        "details": {k: v for k, v in details.items() if v},
    }
    return cases_doc, native_doc


def index(cases_doc: Mapping[str, Any], cases_sha512: str) -> dict[str, Any]:
    """Every case without its byte strings (their SHA-512 and length instead): what the analysis needs and no more."""
    rows = []
    for c in cases_doc["cases"]:
        row = {k: v for k, v in c.items() if k not in ("message", "context", "signature", "rnd")}
        for k in ("message", "context", "signature"):
            b = bytes.fromhex(c[k])
            row[f"{k}Bytes"], row[f"{k}Sha512"] = len(b), sha512(b)
        rows.append(row)
    return {
        "schema": INDEX_SCHEMA,
        "note": "Every case without its byte strings (their SHA-512 instead). The full case file is rebuilt from the plan and the world record with: python -m walletwall_quantum.g2v cases",
        "parameterSet": cases_doc["parameterSet"],
        "worldSha512": cases_doc["worldSha512"],
        "fullCasesSha512": cases_sha512,
        "cases": rows,
    }


def run(plan_path: Path, world_path: Path, openssl: str, repo: Path, out: Path) -> int:
    plan = json.loads(plan_path.read_text(encoding="utf-8"))
    world = json.loads(world_path.read_text(encoding="utf-8"))
    oracles = orc.make(orc.ALL_IMPLEMENTATIONS, str(repo), openssl)
    cases_doc, native_doc = build(plan, world, oracles)
    digests = {"planSha512": sha512(plan_path.read_bytes()), "worldSha512": sha512(world_path.read_bytes())}
    cases_doc["worldSha512"] = digests["worldSha512"]
    native_doc["versions"] = versions(repo, oracles)
    out.mkdir(parents=True, exist_ok=True)
    cases_text = record_text(cases_doc)
    (out / "cases.json").write_text(cases_text, encoding="ascii", newline="\n")
    native_doc["inputs"] = {**digests, "casesSha512": sha512(cases_text.encode("ascii"))}
    (out / "cases-index.json").write_text(
        record_text(index(cases_doc, native_doc["inputs"]["casesSha512"])), encoding="ascii", newline="\n"
    )
    (out / "native.json").write_text(record_text(native_doc), encoding="ascii", newline="\n")
    return len(cases_doc["cases"])
