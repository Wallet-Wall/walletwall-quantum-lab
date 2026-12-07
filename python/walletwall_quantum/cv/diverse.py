"""Diverse authorization 01: two signatures on different foundations (ML-DSA and SLH-DSA), on every implementation.

Two steps, both on synthetic keys derived from public labelled seeds:

- ``composition`` executes the two published ways of joining two signatures that need nothing beyond the two schemes'
  own interfaces: concatenation and strong nesting (Bindel, Herath, McKague, Stebila, PQCrypto 2017, section 4), with
  an ML-DSA and an SLH-DSA key. It records where each component signature verifies and where it does not. It measures
  behaviour: it proves no security property, defines no combiner and selects no profile. The context strings it uses
  are test labels of this experiment.
- ``slh-inputs`` builds the inputs of the EVM measurement (``evm/src/slh.mjs``): for each SHA2 parameter set, valid
  signatures, negative vectors made here and the NIST verification vectors, each with the opinion of every validated
  implementation.

An opinion is ``accepted``, ``rejected`` (the implementation processed the input and said no), ``refused`` (the
input never reached the primitive: a length or context the interface does not take) or ``unsupported``. An
unsupported opinion is never counted towards an expectation. A wrong answer is recorded as ``disagreement``: the
composition check it belongs to then does not hold, and no input of the EVM measurement is built on it. A panic or a
harness failure stops the step: nothing is known, so nothing is tabulated.
"""

from __future__ import annotations

import hashlib
import json
import os
from collections import Counter
from collections.abc import Mapping, Sequence
from typing import Any

from . import acvp
from . import outcomes as oc
from .experiments import supports
from .oracles import Op, Oracle, Result

LABEL = "walletwall.quantum-lab/diverse-authorization-01/"
EVM_INPUTS_SCHEMA = LABEL + "evm-inputs.v1"
CONCLUSIVE = ("accepted", "rejected", "refused")
RECORDED = (*CONCLUSIVE, "unsupported", "disagreement")
MESSAGE_BYTES = 371  # the length of an authorization message format 1 message

# FIPS 205 Table 2: n, k, a and the signature length. R is the first n bytes, SIG_FORS the next k * (a + 1) * n.
SLH = {
    "SLH-DSA-SHA2-128s": {"n": 16, "k": 14, "a": 12, "sig": 7856, "category": 1},
    "SLH-DSA-SHA2-128f": {"n": 16, "k": 33, "a": 6, "sig": 17088, "category": 1},
    "SLH-DSA-SHA2-192s": {"n": 24, "k": 17, "a": 14, "sig": 16224, "category": 3},
    "SLH-DSA-SHA2-192f": {"n": 24, "k": 33, "a": 8, "sig": 35664, "category": 3},
    "SLH-DSA-SHA2-256s": {"n": 32, "k": 22, "a": 14, "sig": 29792, "category": 5},
    "SLH-DSA-SHA2-256f": {"n": 32, "k": 35, "a": 9, "sig": 49856, "category": 5},
}
# FIPS 204 Table 2: public key and signature lengths, and the claimed security category.
ML = {
    "ML-DSA-65": {"pk": 1952, "sig": 3309, "category": 3},
    "ML-DSA-87": {"pk": 2592, "sig": 4627, "category": 5},
}
# The pairs the composition step runs: the one whose two on-chain verifications fit one transaction, and the two
# whose components claim the same security category.
PAIRS = (("ML-DSA-65", "SLH-DSA-SHA2-128s"), ("ML-DSA-65", "SLH-DSA-SHA2-192s"), ("ML-DSA-87", "SLH-DSA-SHA2-256s"))

# What the composition step cannot observe. Listed in its record so that no table is read as covering them.
NOT_MEASURED = (
    (
        "unforgeability of either construction",
        "a theorem about adversaries (the 2017 paper proves it in the random oracle model); no experiment here bears on it",
    ),
    (
        "strong non-separability",
        "it quantifies over every adversary and every output message; a finite list of rejected inputs is not evidence of it",
    ),
    (
        "simultaneous verification",
        "whether a verifier can be made to stop after one component is a property of the verifier, not of the signatures",
    ),
    ("key independence", "whether two keys were generated from independent randomness is not visible in the keys or in any signature"),
    (
        "downgrade resistance of a system",
        "which signatures a verifier requires is its policy; these checks only show what a component signature is valid for",
    ),
)


class DiverseError(RuntimeError):
    """A result that must be examined before any record is written."""


def seed(purpose: str, n: int) -> bytes:
    return hashlib.shake_256((LABEL + purpose).encode("ascii")).digest(n)


def sha512(b: bytes) -> str:
    return hashlib.sha512(b).hexdigest()


def alg_of(param: str) -> str:
    return "ML-DSA" if param.startswith("ML-DSA") else "SLH-DSA"


def fors_bytes(param: str) -> int:
    s = SLH[param]
    return s["k"] * (s["a"] + 1) * s["n"]


def flip(data: bytes, index: int, bit: int = 1) -> bytes:
    out = bytearray(data)
    out[index] ^= bit
    return bytes(out)


def opinion(expected_valid: bool, got: Result) -> str:
    """One implementation's answer to one verification, in the vocabulary of this module."""
    outcome, mode, _why = oc.classify_verify(expected_valid, got)
    if outcome == oc.ACCEPTED_VALID:
        return "accepted"
    if outcome == oc.REJECTED_INVALID:
        return "refused" if mode == oc.MODE_INTERFACE or oc.refusal(got) else "rejected"
    if outcome == oc.UNSUPPORTED:
        return "unsupported"
    return outcome


def settled(expected_valid: bool, opinions: Mapping[str, str], at_least: int = 2, refusal_agrees: bool = True) -> bool:
    """True when at least ``at_least`` implementations gave the expected answer and none gave anything else.
    Unsupported opinions count for nothing, in either direction. A refusal agrees with an expected rejection only
    where the input is malformed (``refusal_agrees``): for a well-formed input the primitive itself must have said
    no, and a refusal there is an answer of another kind."""
    want = ("accepted",) if expected_valid else (("rejected", "refused") if refusal_agrees else ("rejected",))
    given = [v for v in opinions.values() if v != "unsupported"]
    return len(given) >= at_least and all(v in want for v in given)


def run_ops(oracles: Mapping[str, Oracle], ops: Sequence[Op]) -> dict[str, dict[str, Result]]:
    """Each operation on every implementation that provides its algorithm: results by implementation, then id.
    A result that does not carry its operation's identifier is a harness failure, not an answer."""
    ids = [op["id"] for op in ops]
    if len(set(ids)) != len(ids):
        raise DiverseError("duplicate operation id")
    out: dict[str, dict[str, Result]] = {}
    for name, oracle in oracles.items():
        mine = [op for op in ops if supports(name, op["alg"])]
        got = oracle.run(mine)
        if len(got) != len(mine) or any(r.get("id") != op["id"] for op, r in zip(mine, got, strict=False)):
            raise DiverseError(f"{name}: the results do not carry the operations' identifiers")
        out[name] = {op["id"]: r for op, r in zip(mine, got, strict=True)}
    return out


def unanimous(results: Mapping[str, Mapping[str, Result]], op_id: str, fields: Sequence[str]) -> tuple[dict[str, str], dict[str, str]]:
    """The values every implementation that ran ``op_id`` returned, and who returned them. At least two must answer
    and all answers must be the same bytes: this is the known-answer check between implementations."""
    seen: dict[str, tuple[str, ...]] = {}
    who: dict[str, str] = {}
    for name, by_id in results.items():
        r = by_id.get(op_id)
        if r is None:
            continue
        if r.get("status") == "unsupported":
            who[name] = "unsupported"
            continue
        if r.get("status") != "ok" or not all(isinstance(r.get(f), str) for f in fields):
            raise DiverseError(f"{name} {op_id}: {r.get('status')}: {str(r.get('detail', ''))[:160]}")
        seen[name] = tuple(str(r[f]) for f in fields)
        who[name] = "identical"
    if len(seen) < 2 or len(set(seen.values())) != 1:
        raise DiverseError(f"{op_id}: {len(seen)} implementations answered with {len(set(seen.values()))} different results")
    return dict(zip(fields, next(iter(seen.values())), strict=True)), who


def keygen_op(op_id: str, param: str, purpose: str) -> Op:
    if alg_of(param) == "ML-DSA":
        return {"id": op_id, "alg": "ML-DSA", "param": param, "op": "keygen", "seed": seed(f"{purpose}/seed", 32).hex()}
    n = SLH[param]["n"]
    parts = {k: seed(f"{purpose}/{k}", n).hex() for k in ("skSeed", "skPrf", "pkSeed")}
    return {"id": op_id, "alg": "SLH-DSA", "param": param, "op": "keygen", **parts}


def sign_op(op_id: str, param: str, sk: str, message: bytes, context: bytes) -> Op:
    """A deterministic signature (ML-DSA: rnd of 32 zero bytes; SLH-DSA: the deterministic variant), so that every
    implementation has to produce the same bytes."""
    return {
        "id": op_id,
        "alg": alg_of(param),
        "param": param,
        "op": "sign",
        "interface": "external",
        "sk": sk,
        "message": message.hex(),
        "context": context.hex(),
    }


def verify_op(op_id: str, param: str, pk: str, message: bytes, context: bytes, signature: bytes, interface: str = "external") -> Op:
    op: Op = {
        "id": op_id,
        "alg": alg_of(param),
        "param": param,
        "op": "verify",
        "interface": interface,
        "pk": pk,
        "message": message.hex(),
        "signature": signature.hex(),
    }
    if interface == "external":
        op["context"] = context.hex()
    return op


# ---------------------------------------------------------------- composition


def _ctx(kind: str, name: str) -> bytes:
    return (LABEL + f"test/{kind}/{name}").encode("ascii")


def composition_pair(oracles: Mapping[str, Oracle], ml: str, slh: str, other_pair: str) -> dict[str, Any]:
    pair = f"{ml}+{slh}"
    params = {"ml": ml, "slh": slh}
    m1, m2 = seed("composition/message/1", MESSAGE_BYTES), seed("composition/message/2", MESSAGE_BYTES)
    dual, other = _ctx("dual", pair), _ctx("dual", other_pair)
    single = {c: _ctx("single", params[c]) for c in params}
    # the two nesting orders: (inner component, outer component)
    orders = {"ml-inside": ("ml", "slh"), "slh-inside": ("slh", "ml")}
    nested = {o: _ctx("nested", f"{params[outer]}-over-{params[inner]}") for o, (inner, outer) in orders.items()}

    kg = run_ops(oracles, [keygen_op(f"{c}/{k}", params[c], f"composition/{pair}/{params[c]}/key-{k}") for c in params for k in ("a", "b")])
    keys: dict[str, dict[str, str]] = {}
    key_rows = []
    for c, param in params.items():
        for k in ("a", "b"):
            got, who = unanimous(kg, f"{c}/{k}", ("pk", "sk"))
            keys[f"{c}/{k}"] = got
            key_rows.append(
                {
                    "key": f"{c}/{k}",
                    "parameterSet": param,
                    "publicKeyBytes": str(len(got["pk"]) // 2),
                    "publicKeySha512": sha512(bytes.fromhex(got["pk"])),
                    "generatedBy": who,
                }
            )

    def sign_all(ops: Sequence[Op]) -> dict[str, bytes]:
        res = run_ops(oracles, ops)
        out = {}
        for op in ops:
            got, who = unanimous(res, op["id"], ("signature",))
            out[op["id"]] = bytes.fromhex(got["signature"])
            sig_rows.append(
                {
                    "signature": op["id"],
                    "parameterSet": op["param"],
                    "bytes": str(len(out[op["id"]])),
                    "sha512": sha512(out[op["id"]]),
                    "messageBytes": str(len(op["message"]) // 2),
                    "signedBy": who,
                }
            )
        return out

    sig_rows: list[dict[str, Any]] = []
    first: list[Op] = []
    for c, param in params.items():
        a, b = keys[f"{c}/a"]["sk"], keys[f"{c}/b"]["sk"]
        first += [
            sign_op(f"cat/{c}", param, a, m1, dual),
            sign_op(f"single/{c}", param, a, m1, single[c]),
            sign_op(f"cat-other-message/{c}", param, a, m2, dual),
            sign_op(f"cat-other-key/{c}", param, b, m1, dual),
        ]
    for o, (inner, _outer) in orders.items():
        first.append(sign_op(f"{o}/inner", params[inner], keys[f"{inner}/a"]["sk"], m1, nested[o]))
    sigs = sign_all(first)
    sigs.update(
        sign_all(
            [
                sign_op(f"{o}/outer", params[outer], keys[f"{outer}/a"]["sk"], m1 + sigs[f"{o}/inner"], nested[o])
                for o, (_inner, outer) in orders.items()
            ]
        )
    )

    # (id, group, component, key, message, context, signature, expected valid, what the check shows)
    plan: list[tuple[str, str, str, str, bytes, bytes, bytes, bool, str]] = []
    for c in params:
        s = sigs[f"cat/{c}"]
        plan += [
            (
                f"CAT-ACCEPT/{c}",
                "concatenation",
                c,
                "a",
                m1,
                dual,
                s,
                True,
                "the component verifies over the common message and context; taken alone it is a complete signature of its scheme over them",
            ),
            (f"CAT-CONTEXT-EMPTY/{c}", "concatenation", c, "a", m1, b"", s, False, "the same component under the empty context"),
            (
                f"CAT-CONTEXT-SINGLE/{c}",
                "concatenation",
                c,
                "a",
                m1,
                single[c],
                s,
                False,
                "the same component under a label that names its scheme alone",
            ),
            (
                f"CAT-CONTEXT-OTHER-PAIR/{c}",
                "concatenation",
                c,
                "a",
                m1,
                other,
                s,
                False,
                "the same component under the label of another pair",
            ),
            (
                f"SINGLE-ACCEPT/{c}",
                "concatenation",
                c,
                "a",
                m1,
                single[c],
                sigs[f"single/{c}"],
                True,
                "control: a signature made under the single-scheme label verifies under it",
            ),
            (
                f"SINGLE-AS-COMPONENT/{c}",
                "concatenation",
                c,
                "a",
                m1,
                dual,
                sigs[f"single/{c}"],
                False,
                "a single-scheme signature offered as a component of the pair",
            ),
            (
                f"OTHER-MESSAGE-ACCEPT/{c}",
                "concatenation",
                c,
                "a",
                m2,
                dual,
                sigs[f"cat-other-message/{c}"],
                True,
                "control: the component over a second message verifies over that message",
            ),
            (
                f"CAT-MESSAGE/{c}",
                "concatenation",
                c,
                "a",
                m1,
                dual,
                sigs[f"cat-other-message/{c}"],
                False,
                "a component over a second message offered for the common message",
            ),
            (
                f"OTHER-KEY-ACCEPT/{c}",
                "concatenation",
                c,
                "b",
                m1,
                dual,
                sigs[f"cat-other-key/{c}"],
                True,
                "control: the component by a second key verifies under that key",
            ),
            (
                f"CAT-KEY/{c}",
                "concatenation",
                c,
                "a",
                m1,
                dual,
                sigs[f"cat-other-key/{c}"],
                False,
                "a component by a second key offered under the first key",
            ),
        ]
    for o, (inner, outer) in orders.items():
        si, so = sigs[f"{o}/inner"], sigs[f"{o}/outer"]
        plan += [
            (
                f"NEST-INNER-ALONE/{o}",
                "strong nesting",
                inner,
                "a",
                m1,
                nested[o],
                si,
                True,
                "the inner signature, taken alone, is a complete signature of its scheme over the message",
            ),
            (
                f"NEST-OUTER/{o}",
                "strong nesting",
                outer,
                "a",
                m1 + si,
                nested[o],
                so,
                True,
                "the outer signature verifies over the message followed by the inner signature",
            ),
            (
                f"NEST-OUTER-AS-PLAIN/{o}",
                "strong nesting",
                outer,
                "a",
                m1,
                nested[o],
                so,
                False,
                "the outer signature offered as a signature over the message alone",
            ),
            (
                f"NEST-OUTER-INNER-BIT/{o}",
                "strong nesting",
                outer,
                "a",
                m1 + flip(si, len(si) // 2),
                nested[o],
                so,
                False,
                "the outer signature with one bit of the inner signature changed",
            ),
            (
                f"NEST-OUTER-MESSAGE/{o}",
                "strong nesting",
                outer,
                "a",
                m2 + si,
                nested[o],
                so,
                False,
                "the outer signature with the message replaced",
            ),
        ]
    ops = [verify_op(i, params[c], keys[f"{c}/{k}"]["pk"], msg, ctx, sig) for i, _g, c, k, msg, ctx, sig, _e, _w in plan]
    res = run_ops(oracles, ops)
    checks = []
    for i, group, c, _k, msg, ctx, sig, expected, what in plan:
        opinions = {name: opinion(expected, by_id[i]) for name, by_id in res.items() if i in by_id}
        broken = {n: v for n, v in opinions.items() if v not in RECORDED}
        if broken:
            raise DiverseError(f"{pair} {i}: {broken}")
        checks.append(
            {
                "id": i,
                "construction": group,
                "parameterSet": params[c],
                "expect": "accepted" if expected else "rejected",
                "what": what,
                "messageBytes": str(len(msg)),
                "contextBytes": str(len(ctx)),
                "signatureBytes": str(len(sig)),
                "opinions": opinions,
                # every input of these checks is well formed, so a refusal is not the rejection a check expects
                "holds": settled(expected, opinions, refusal_agrees=False),
            }
        )
    # sizes as measured, and required to be the sizes the standards' tables give
    measured = {
        "ml/pk": len(keys["ml/a"]["pk"]) // 2,
        "slh/pk": len(keys["slh/a"]["pk"]) // 2,
        "ml/sig": len(sigs["cat/ml"]),
        "slh/sig": len(sigs["cat/slh"]),
    }
    tabled = {"ml/pk": ML[ml]["pk"], "slh/pk": 2 * SLH[slh]["n"], "ml/sig": ML[ml]["sig"], "slh/sig": SLH[slh]["sig"]}
    if measured != tabled:
        raise DiverseError(f"{pair}: measured sizes {measured} are not the standards' sizes {tabled}")
    sizes = {
        "publicKeysBytes": str(measured["ml/pk"] + measured["slh/pk"]),
        "signaturesBytes": str(measured["ml/sig"] + measured["slh/sig"]),
        "outerSignedBytes": {o: str(len(m1) + len(sigs[f"{o}/inner"])) for o in orders},
    }
    return {
        "pair": pair,
        "mlDsa": ml,
        "slhDsa": slh,
        "categories": {"mlDsa": str(ML[ml]["category"]), "slhDsa": str(SLH[slh]["category"])},
        "messageBytes": str(MESSAGE_BYTES),
        "contexts": {
            "dual": dual.decode("ascii"),
            "otherPair": other.decode("ascii"),
            **{f"single/{c}": single[c].decode("ascii") for c in params},
            **{f"nested/{o}": nested[o].decode("ascii") for o in orders},
        },
        "nestingEncoding": "the outer scheme signs the message bytes followed by the inner signature bytes; an inner signature has one length per parameter set, so the split is unambiguous",
        "keys": key_rows,
        "signatures": sig_rows,
        "checks": checks,
        "sizes": sizes,
    }


def composition(oracles: Mapping[str, Oracle]) -> dict[str, Any]:
    names = [f"{ml}+{slh}" for ml, slh in PAIRS]
    pairs = [composition_pair(oracles, ml, slh, names[(i + 1) % len(names)]) for i, (ml, slh) in enumerate(PAIRS)]
    checks = [c for p in pairs for c in p["checks"]]
    tally: Counter[str] = Counter(v for c in checks for v in c["opinions"].values())
    return {
        "sources": {
            "concatenation": "Bindel, Herath, McKague, Stebila, PQCrypto 2017, section 4.1 (combiner C-parallel); two signatures on a common message",
            "strongNesting": "the same paper, section 4.2 (combiner C-str-nest): the second scheme signs the message together with the first signature",
        },
        "implementations": {name: ("ML-DSA and SLH-DSA" if supports(name, "SLH-DSA") else "ML-DSA") for name in oracles},
        "pairs": pairs,
        "notMeasured": [{"property": p, "why": w} for p, w in NOT_MEASURED],
        "summary": {
            "checks": str(len(checks)),
            "held": str(sum(1 for c in checks if c["holds"])),
            "expectAccepted": str(sum(1 for c in checks if c["expect"] == "accepted")),
            "expectRejected": str(sum(1 for c in checks if c["expect"] == "rejected")),
            "opinions": {k: str(tally.get(k, 0)) for k in RECORDED},
            "signatures": str(sum(len(p["signatures"]) for p in pairs)),
        },
        "everyCheckHeld": all(c["holds"] for c in checks),
    }


# ---------------------------------------------------------------- inputs of the EVM measurement


def load_am1(vector_dir: str) -> tuple[list[dict[str, Any]], dict[str, str]]:
    """The first published authorization message of each class: its id, bytes and class context."""
    digests = {}
    data = {}
    for name in ("valid.json", "signatures.json"):
        with open(os.path.join(vector_dir, name), "rb") as fh:
            raw = fh.read()
        digests[f"tests/vectors/authorization/{name}"] = sha512(raw)
        data[name] = json.loads(raw.decode("utf-8"))
    by_id = {v["id"]: v for v in data["valid.json"]["vectors"]}
    out = []
    for cls, prefix in (("AUTHORIZATION", "A-"), ("MIGRATION", "M-"), ("RECOVERY", "R-")):
        vid = next(v["id"] for v in data["signatures.json"]["vectors"] if v["id"].startswith(prefix))
        v = by_id[vid]
        if v["context"] != data["valid.json"]["contexts"][cls]:
            raise DiverseError(f"{vid}: not the {cls} context")
        msg = bytes.fromhex(v["message"])
        if len(msg) != MESSAGE_BYTES:
            raise DiverseError(f"{vid}: {len(msg)} bytes")
        out.append({"id": vid, "cls": cls, "message": msg, "context": v["context"].encode("ascii")})
    return out, digests


def negatives(param: str, base: Mapping[str, Any], other_context: bytes, cross_signature: bytes, cross_pk: str) -> list[dict[str, Any]]:
    """Negative vectors derived from one valid case. ``offchain`` False marks the one input no off-chain
    implementation can be asked about: a set number the library does not define (the batch format names a parameter
    set, never a number). ``verifyAs`` names the parameter set an input is offered under when it is not its own."""
    n, sig, msg, ctx, pk = SLH[param]["n"], base["signature"], base["message"], base["context"], base["pk"]
    other_set = param[:-1] + ("f" if param.endswith("s") else "s")
    m_prime = b"\x00" + bytes([len(ctx)]) + ctx + msg

    def case(cid: str, what: str, **changes: Any) -> dict[str, Any]:
        return {
            "id": cid,
            "family": "negative",
            "interface": "external",
            "pk": pk,
            "context": ctx,
            "message": msg,
            "signature": sig,
            "what": what,
            "expect": "REJECT",
            "offchain": True,
            **changes,
        }

    return [
        case("N-MESSAGE-BIT", "one bit of the signed message flipped (byte 200)", message=flip(msg, 200)),
        case("N-CONTEXT-CLASS", "the signature checked under another class context", context=other_context),
        case("N-CONTEXT-EMPTY", "the signature checked under the empty context", context=b""),
        case("N-OTHER-KEY", "a valid signature by another key over the same message and context", signature=cross_signature),
        case("N-KEY-ARGUMENT", "the signature checked against another public key", pk=cross_pk),
        case("N-SIG-R", "one bit of R flipped (first byte)", signature=flip(sig, 0)),
        case("N-SIG-FORS", "one bit of SIG_FORS flipped (its middle byte)", signature=flip(sig, n + fors_bytes(param) // 2)),
        case("N-SIG-HT", "one bit of SIG_HT flipped (last byte)", signature=flip(sig, len(sig) - 1)),
        case("N-SIG-SHORT", "signature one byte short", signature=sig[:-1]),
        case("N-SIG-LONG", "signature extended by one zero byte", signature=sig + b"\x00"),
        case("N-SIG-EMPTY", "empty signature", signature=b""),
        case("N-KEY-SHORT", "public key one byte short", pk=pk[:-2]),
        case("N-CONTEXT-256", "a context of 256 bytes (FIPS 205 allows at most 255)", context=b"a" * 256),
        case("N-INTERNAL-RAW", "the signature checked through the internal interface over the bare message", interface="internal"),
        case(
            "P-INTERNAL-FORMATTED",
            "control: the same signature through the internal interface over the formatted message M'",
            interface="internal",
            message=m_prime,
            expect="ACCEPT",
            family="control",
        ),
        case("N-OTHER-SET", f"the signature offered as {other_set} (same n, another signature length)", verifyAs=other_set),
        case("N-UNKNOWN-SET", "the signature offered under set number 6, which the library does not define", setId="6", offchain=False),
    ]


def well_formed(param: str, case: Mapping[str, Any]) -> bool:
    """Whether an input has the sizes its parameter set prescribes (FIPS 205: a public key of 2n bytes, the set's
    signature length, a context of at most 255 bytes). A malformed input may be refused before the primitive runs;
    a well-formed one must be answered by the primitive."""
    s = SLH[param]
    return len(case["pk"]) == 4 * s["n"] and len(case["signature"]) == s["sig"] and len(case["context"]) <= 255


def acvp_file(acvp_dir: str, reference_record: str | None) -> dict[str, str]:
    """The SHA-512 of the NIST verification vector file and, when a download record is given, whether it is the
    file that record names. A file that differs from the record is refused."""
    name = acvp.FILES[("SLH-DSA", "sigVer")]
    with open(os.path.join(acvp_dir, name, "internalProjection.json"), "rb") as fh:
        digest = sha512(fh.read())
    out = {"file": f"{name}/internalProjection.json", "sha512": digest, "comparedWith": "nothing"}
    if reference_record is not None:
        with open(reference_record, "rb") as fh:
            raw = fh.read()
        known = {f["directory"]: f["sha512"] for f in json.loads(raw)["files"]}
        if known.get(name) != digest:
            raise DiverseError(f"the vector file {name} is not the one the download record names")
        out["comparedWith"] = f"the download record with SHA-512 {sha512(raw)}: equal"
    return out


def slh_inputs(
    oracles: Mapping[str, Oracle], am1_dir: str, acvp_dir: str, sets: Sequence[str] = tuple(SLH), acvp_reference: str | None = None
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Returns (record, EVM inputs). The record holds digests and opinions; the inputs hold the bytes."""
    slh_oracles = {n: o for n, o in oracles.items() if supports(n, "SLH-DSA")}
    if len(slh_oracles) < 2:
        raise DiverseError("fewer than two SLH-DSA implementations are available")
    am1, am1_digests = load_am1(am1_dir)
    vectors = acvp_file(acvp_dir, acvp_reference)
    acvp_data = acvp.load(acvp_dir, "SLH-DSA", "sigVer")
    acvp_cases = acvp.cases("SLH-DSA", "sigVer", acvp_data)
    record_sets, input_sets = [], []
    for param in sets:
        kg = run_ops(slh_oracles, [keygen_op(k, param, f"evm/{param}/key-{k}") for k in ("main", "cross")])
        keys = {}
        key_rows = {}
        for k in ("main", "cross"):
            got, who = unanimous(kg, k, ("pk", "sk"))
            op = keygen_op(k, param, f"evm/{param}/key-{k}")
            keys[k] = {**got, "label": LABEL + f"evm/{param}/key-{k}", "skSeed": op["skSeed"], "skPrf": op["skPrf"], "pkSeed": op["pkSeed"]}
            key_rows[k] = {"label": keys[k]["label"], "publicKeySha512": sha512(bytes.fromhex(got["pk"])), "generatedBy": who}
        short = seed(f"evm/{param}/short-message", 32)
        todo = [
            (
                f"AM1/{v['id']}",
                "am1",
                v["message"],
                v["context"],
                f"authorization message {v['id']} ({v['cls']} context), signed here with {param}",
            )
            for v in am1
        ]
        todo.append(
            ("SHORT-32", "short", short, b"", "a 32-byte message under the empty context (the setting of the vendor's own figures)")
        )
        sign_ops = [sign_op(i, param, keys["main"]["sk"], msg, ctx) for i, _f, msg, ctx, _w in todo]
        sign_ops.append(sign_op("cross", param, keys["cross"]["sk"], am1[0]["message"], am1[0]["context"]))
        signed = run_ops(slh_oracles, sign_ops)
        cases: list[dict[str, Any]] = []
        signer_rows = []
        for i, family, msg, ctx, what in todo:
            got, who = unanimous(signed, i, ("signature",))
            cases.append(
                {
                    "id": i,
                    "family": family,
                    "interface": "external",
                    "key": "main",
                    "pk": keys["main"]["pk"],
                    "context": ctx,
                    "message": msg,
                    "signature": bytes.fromhex(got["signature"]),
                    "what": what,
                    "expect": "ACCEPT",
                    "offchain": True,
                }
            )
            signer_rows.append({"id": i, "signatureSha512": sha512(bytes.fromhex(got["signature"])), "signedBy": who})
        cross_sig, _who = unanimous(signed, "cross", ("signature",))
        cases += negatives(param, cases[0], am1[1]["context"], bytes.fromhex(cross_sig["signature"]), keys["cross"]["pk"])
        excluded = 0
        for meta, op, expected in acvp_cases:
            if meta["param"] != param:
                continue
            if op.get("prehash"):
                excluded += 1
                continue
            cases.append(
                {
                    "id": f"ACVP/{meta['tgId']}/{meta['tcId']}",
                    "family": "acvp",
                    "interface": op["interface"],
                    "pk": op["pk"],
                    "context": bytes.fromhex(op.get("context", "")),
                    "message": bytes.fromhex(op["message"]),
                    "signature": bytes.fromhex(op["signature"]),
                    "what": f"NIST sigVer {meta['setting']}: {meta.get('reason', '')}",
                    "expect": "ACCEPT" if expected["valid"] else "REJECT",
                    "offchain": True,
                }
            )
        if sum(1 for c in cases if c["family"] == "acvp") == 0:
            raise DiverseError(f"{param}: the vector file holds no applicable NIST vector")
        # an input offered under another parameter set is put to the implementations under that set
        ops = [
            verify_op(c["id"], c.get("verifyAs", param), c["pk"], c["message"], c["context"], c["signature"], c["interface"])
            for c in cases
            if c["offchain"]
        ]
        res = run_ops(slh_oracles, ops)
        rows, out_cases = [], []
        for c in cases:
            expected = c["expect"] == "ACCEPT"
            formed = "setId" not in c and well_formed(c.get("verifyAs", param), c)
            opinions = {name: opinion(expected, by_id[c["id"]]) for name, by_id in res.items() if c["id"] in by_id}
            # every case needs two implementations giving the expected answer; for a well-formed input a refusal is
            # not that answer. The one input that cannot be put to an off-chain implementation rests on the
            # construction alone, and says so
            if c["offchain"] and not settled(expected, opinions, refusal_agrees=not formed):
                raise DiverseError(f"{param} {c['id']}: expected {c['expect']}, opinions {opinions}")
            basis = "NIST vector" if c["family"] == "acvp" else ("made here" if c["offchain"] else "made here; not expressible off-chain")
            rows.append(
                {
                    "id": c["id"],
                    "family": c["family"],
                    "interface": c["interface"],
                    "expect": c["expect"],
                    "basis": basis,
                    "wellFormed": formed,
                    "what": c["what"],
                    "opinions": opinions,
                }
            )
            out: dict[str, Any] = {k: c[k] for k in ("id", "family", "interface", "expect", "what", "pk")}
            out.update(context=c["context"].hex(), message=c["message"].hex(), signature=c["signature"].hex(), offchain=opinions)
            out["wellFormed"] = formed
            if not c["offchain"]:
                out["notExpressibleOffChain"] = True
            for k in ("key", "verifyAs", "setId"):
                if k in c:
                    out[k] = c[k]
            out_cases.append(out)
        tally: Counter[str] = Counter(v for r in rows for v in r["opinions"].values())
        record_sets.append(
            {
                "parameterSet": param,
                "keys": key_rows,
                "signers": signer_rows,
                "cases": rows,
                "counts": {
                    "cases": str(len(rows)),
                    "expectAccept": str(sum(1 for r in rows if r["expect"] == "ACCEPT")),
                    "expectReject": str(sum(1 for r in rows if r["expect"] == "REJECT")),
                    "nistVectors": str(sum(1 for r in rows if r["family"] == "acvp")),
                    "nistPreHashVectorsNotRun": str(excluded),
                    "notExpressibleOffChain": str(sum(1 for c in cases if not c["offchain"])),
                    "wellFormed": str(sum(1 for r in rows if r["wellFormed"])),
                    "malformed": str(sum(1 for r in rows if not r["wellFormed"])),
                    "opinions": {k: str(tally.get(k, 0)) for k in (*CONCLUSIVE, "unsupported")},
                },
            }
        )
        input_sets.append(
            {
                "parameterSet": param,
                "keys": {k: {f: v[f] for f in ("label", "pk", "skSeed", "skPrf", "pkSeed")} for k, v in keys.items()},
                "cases": out_cases,
            }
        )
    source = {"am1Files": am1_digests, "acvp": vectors, "acvpVsId": str(acvp_data.get("vsId", ""))}
    record = {
        "source": source,
        "implementations": sorted(slh_oracles),
        "preHashNote": "the on-chain library implements pure SLH-DSA only; the NIST pre-hash vectors are not run against it and are counted as not run, not as passed",
        "sets": record_sets,
    }
    return record, {"schema": EVM_INPUTS_SCHEMA, "source": source, "implementations": sorted(slh_oracles), "sets": input_sets}
