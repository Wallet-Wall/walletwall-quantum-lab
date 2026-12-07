"""C2SP Wycheproof ML-DSA test vectors, run on every implementation through the batch interface.

Three files per parameter set (``testvectors_v1/mldsa_{44,65,87}_{sign_seed,sign_noseed,verify}_test.json``):

- ``verify``: one verification per test, from the group's public key.
- ``sign_seed``: the group's seed goes to key generation; the public key is compared with the group's (a key
  generation check per group with a 32-byte seed), then each test signs with the private key that implementation
  derived. A valid test passes only on a byte-identical signature.
- ``sign_noseed``: each test signs with the group's expanded private key.

A signing test that carries ``msg`` is run in the external form (message and context); one that carries ``mu`` is
also run in the external-mu form. A test that carries only ``mu`` (flag ``Internal``) runs in that form alone. A
``rnd`` value is passed as the signing randomness; without one, signing is deterministic.

The expectations are the vectors' own ``result`` values; nothing is adjusted to what an implementation does. A test
in a group whose key generation produced no private key is unassessed (or, when the seed has the wrong length and the
test is marked invalid, takes the outcome of that refusal). Records hold no private key and no signature: failing
cases are described by identifiers, flags and the upstream comment.
"""

from __future__ import annotations

import json
import os
from collections import Counter
from collections.abc import Mapping, Sequence
from typing import Any

from . import outcomes as oc
from . import pins
from .oracles import Op, Oracle, Result

PARAMS = {"44": "ML-DSA-44", "65": "ML-DSA-65", "87": "ML-DSA-87"}
KINDS = ("sign_seed", "sign_noseed", "verify")
SEED_HEX = 64

# One character per case in a record's outcome strings.
CODES = {
    (oc.ACCEPTED_VALID, ""): "A",
    (oc.REJECTED_INVALID, oc.MODE_IMPLEMENTATION): "R",
    (oc.REJECTED_INVALID, oc.MODE_INTERFACE): "r",
    (oc.COMPOSITE_PASS, ""): "C",
    (oc.UNSUPPORTED, ""): "U",
    (oc.UNAVAILABLE, ""): "V",
    (oc.HARNESS_FAILURE, ""): "H",
    (oc.ABORTED, ""): "X",
    (oc.DISAGREEMENT, ""): "D",
    (oc.DISAGREEMENT, oc.MODE_REFUSED): "d",
    (oc.UNASSESSED, ""): "N",
}
OUTCOME_OF = {code: outcome for (outcome, _), code in CODES.items()}

Verdict = tuple[str, str, str]


class VectorError(ValueError):
    """A vector file does not have the form this adapter was written for."""


def path_of(param_number: str, kind: str) -> str:
    return f"testvectors_v1/mldsa_{param_number}_{kind}_test.json"


def all_paths() -> list[str]:
    return [path_of(n, k) for n in PARAMS for k in KINDS]


def code(verdict: Verdict) -> str:
    return CODES[(verdict[0], verdict[1])]


def decode(codes: str) -> list[str]:
    return [OUTCOME_OF[c] for c in codes]


def _hex(value: Any, what: str) -> str:
    if not isinstance(value, str):
        raise VectorError(f"{what} is not a string")
    text = value.lower()
    if len(text) % 2 or any(c not in "0123456789abcdef" for c in text):
        raise VectorError(f"{what} is not hexadecimal")
    return text


def _expected(test: Mapping[str, Any]) -> bool:
    result = test.get("result")
    if result not in ("valid", "invalid"):
        raise VectorError(f"tcId {test.get('tcId')}: result {result!r} (only valid and invalid are handled)")
    return bool(result == "valid")


def _meta(test: Mapping[str, Any], group: int, form: str) -> dict[str, Any]:
    return {
        "tcId": str(test["tcId"]),
        "group": str(group),
        "form": form,
        "flags": sorted(str(f) for f in test.get("flags", [])),
        "comment": str(test.get("comment", ""))[:160],
        "expected": "valid" if _expected(test) else "invalid",
    }


def load(root: str, rel: str) -> dict[str, Any]:
    with open(os.path.join(root, *rel.split("/")), encoding="utf-8") as fh:
        data: dict[str, Any] = json.load(fh)
    declared = data.get("numberOfTests")
    counted = sum(len(g["tests"]) for g in data["testGroups"])
    if declared != counted:
        raise VectorError(f"{rel}: numberOfTests is {declared}, the groups hold {counted}")
    return data


def verify_plan(param: str, data: Mapping[str, Any]) -> list[tuple[dict[str, Any], Op]]:
    plan: list[tuple[dict[str, Any], Op]] = []
    for gi, g in enumerate(data["testGroups"]):
        pk = _hex(g["publicKey"], "publicKey")
        for t in g["tests"]:
            op: Op = {
                "id": f"{gi}/{t['tcId']}",
                "alg": "ML-DSA",
                "param": param,
                "op": "verify",
                "pk": pk,
                "message": _hex(t["msg"], "msg"),
                "signature": _hex(t["sig"], "sig"),
            }
            if "ctx" in t:
                op["context"] = _hex(t["ctx"], "ctx")
            plan.append((_meta(t, gi, "external"), op))
    return plan


def sign_plan(param: str, kind: str, data: Mapping[str, Any]) -> tuple[list[dict[str, Any]], list[tuple[dict[str, Any], Op]]]:
    """Groups (seed or expanded key, expected public key) and signing operations without their private key."""
    groups: list[dict[str, Any]] = []
    plan: list[tuple[dict[str, Any], Op]] = []
    for gi, g in enumerate(data["testGroups"]):
        pk = g.get("publicKey")
        entry: dict[str, Any] = {"group": str(gi), "publicKey": None if pk is None else _hex(pk, "publicKey")}
        if kind == "sign_seed":
            entry["seed"] = _hex(g["privateSeed"], "privateSeed")
        else:
            sk = g.get("privateKey")
            entry["sk"] = None if sk is None else _hex(sk, "privateKey")
        groups.append(entry)
        for t in g["tests"]:
            forms: list[tuple[str, str]] = []
            if "msg" in t:
                forms.append(("external", _hex(t["msg"], "msg")))
            if "mu" in t:
                forms.append(("mu", _hex(t["mu"], "mu")))
            if not forms:
                raise VectorError(f"tcId {t['tcId']}: neither msg nor mu")
            for form, message in forms:
                op: Op = {"id": f"{gi}/{t['tcId']}/{form}", "alg": "ML-DSA", "param": param, "op": "sign", "message": message}
                if form == "mu":
                    op["interface"] = "mu"
                elif "ctx" in t:
                    op["context"] = _hex(t["ctx"], "ctx")
                if "rnd" in t:
                    op["rnd"] = _hex(t["rnd"], "rnd")
                meta = _meta(t, gi, form)
                meta["signature"] = _hex(t.get("sig", ""), "sig") if _expected(t) else None
                plan.append((meta, op))
    return groups, plan


def _run(oracle: Oracle, ops: Sequence[Op]) -> tuple[list[Result] | None, str]:
    """Run a batch; ``None`` and the reason when the adapter itself failed."""
    if not ops:
        return [], ""
    try:
        results = oracle.run(ops)
    except Exception as exc:  # noqa: BLE001 - any adapter fault is a harness failure, never an implementation result
        return None, f"{type(exc).__name__}: {str(exc)[:160]}"
    if len(results) != len(ops):
        return None, f"{len(results)} results for {len(ops)} operations"
    if any(got.get("id") != op["id"] for op, got in zip(ops, results, strict=True)):
        return None, "the results do not carry the operations' identifiers in order"
    return list(results), ""


def _unsupported_here(op: Op, got: Result, limits: Mapping[str, str]) -> Verdict | None:
    reason = oc.limited(str(op["op"]), str(op["message"]), got, limits)
    return None if reason is None else (oc.UNSUPPORTED, "", reason)


def run_verify(oracle: Oracle, plan: Sequence[tuple[dict[str, Any], Op]], limits: Mapping[str, str] | None = None) -> list[Verdict]:
    results, why = _run(oracle, [op for _, op in plan])
    if results is None:
        return [(oc.HARNESS_FAILURE, "", why)] * len(plan)
    return [
        _unsupported_here(op, got, limits or {}) or oc.classify_verify(meta["expected"] == "valid", got)
        for (meta, op), got in zip(plan, results, strict=True)
    ]


def _private_keys(oracle: Oracle, param: str, kind: str, groups: Sequence[dict[str, Any]]) -> tuple[list[str | None], list[Verdict | None]]:
    """Per group: the private key to sign with, and the verdict of the step that should have produced it."""
    if kind == "sign_noseed":
        return [g["sk"] for g in groups], [None] * len(groups)
    ops: list[Op] = [{"id": f"g{g['group']}", "alg": "ML-DSA", "param": param, "op": "keygen", "seed": g["seed"]} for g in groups]
    results, why = _run(oracle, ops)
    keys: list[str | None] = []
    verdicts: list[Verdict | None] = []
    for i, g in enumerate(groups):
        seed_ok = len(g["seed"]) == SEED_HEX
        if results is None:
            keys.append(None)
            verdicts.append((oc.HARNESS_FAILURE, "", why))
            continue
        got = results[i]
        verdicts.append(oc.classify_keygen(seed_ok, g["publicKey"], got))
        sk = got.get("sk")
        keys.append(sk if got.get("status") == "ok" and isinstance(sk, str) else None)
    return keys, verdicts


def _without_key(meta: Mapping[str, Any], seed_ok: bool, key_verdict: Verdict | None) -> Verdict:
    """The outcome of a signing case whose group has no private key to sign with."""
    if key_verdict is None:
        return oc.UNASSESSED, "", "the group carries no private key"
    outcome, mode, why = key_verdict
    if not seed_ok:
        if meta["expected"] == "invalid":
            return outcome, mode, f"at key generation: {why}"
        return oc.UNASSESSED, "", "the vectors mark a test valid in a group whose seed has the wrong length"
    if outcome in (oc.UNSUPPORTED, oc.HARNESS_FAILURE):
        return outcome, "", f"at key generation: {why}"
    return oc.UNASSESSED, "", f"key generation produced no private key ({outcome})"


def run_sign(
    oracle: Oracle,
    param: str,
    kind: str,
    groups: Sequence[dict[str, Any]],
    plan: Sequence[tuple[dict[str, Any], Op]],
    limits: Mapping[str, str] | None = None,
) -> tuple[list[Verdict], list[Verdict | None]]:
    keys, key_verdicts = _private_keys(oracle, param, kind, groups)
    ops: list[Op] = []
    slots: list[int] = []
    verdicts: list[Verdict | None] = [None] * len(plan)
    for i, (meta, op) in enumerate(plan):
        gi = int(meta["group"])
        sk = keys[gi]
        if sk is None:
            seed_ok = kind == "sign_noseed" or len(groups[gi]["seed"]) == SEED_HEX
            verdicts[i] = _without_key(meta, seed_ok, key_verdicts[gi])
        else:
            ops.append({**op, "sk": sk})
            slots.append(i)
    results, why = _run(oracle, ops)
    for n, i in enumerate(slots):
        meta = plan[i][0]
        if results is None:
            verdicts[i] = (oc.HARNESS_FAILURE, "", why)
        else:
            verdicts[i] = _unsupported_here(ops[n], results[n], limits or {}) or oc.classify_sign(
                meta["expected"] == "valid", meta["signature"], results[n]
            )
    done = [v for v in verdicts if v is not None]
    if len(done) != len(plan):
        raise RuntimeError("a signing case was left without a verdict")
    return done, key_verdicts


def _public(meta: Mapping[str, Any]) -> dict[str, Any]:
    return {k: meta[k] for k in ("tcId", "group", "form", "flags", "comment", "expected")}


def run(
    oracles: Mapping[str, Oracle],
    unavailable: Mapping[str, str],
    root: str,
    pin: Mapping[str, Any],
    limits: Mapping[str, Mapping[str, str]] | None = None,
) -> dict[str, Any]:
    """Every pinned ML-DSA file on every implementation. ``unavailable`` maps an implementation that could not be
    started to the reason; all its cases are recorded as unavailable. ``limits`` maps an implementation to the
    operations for which it was measured to refuse a valid empty message (``resilience.empty_message_limits``)."""
    limits = limits or {}
    checked = pins.verify(root, pin)
    by_path = {c["path"]: c for c in checked}
    missing = [p for p in all_paths() if p not in by_path]
    if missing:
        raise pins.PinError(f"the pin does not cover {missing}")
    names = [*oracles, *unavailable]
    files: list[dict[str, Any]] = []
    case_codes: dict[str, dict[str, str]] = {n: {} for n in names}
    keygen_codes: dict[str, dict[str, str]] = {n: {} for n in names}
    not_passing: list[dict[str, Any]] = []
    grouped: Counter[tuple[str, str, str]] = Counter()
    for number, param in PARAMS.items():
        for kind in KINDS:
            rel = path_of(number, kind)
            data = load(root, rel)
            if data.get("algorithm") != param:
                raise VectorError(f"{rel}: algorithm is {data.get('algorithm')!r}")
            if kind == "verify":
                groups: list[dict[str, Any]] = []
                plan = verify_plan(param, data)
            else:
                groups, plan = sign_plan(param, kind, data)
            checked_groups = [
                g["group"] for g in groups if kind == "sign_seed" and len(g["seed"]) == SEED_HEX and g["publicKey"] is not None
            ]
            files.append(
                {
                    "path": rel,
                    "param": param,
                    "kind": kind,
                    "sha512": by_path[rel]["sha512"],
                    "tests": str(data["numberOfTests"]),
                    "cases": [_public(meta) for meta, _ in plan],
                    "keyGenerationChecks": checked_groups,
                }
            )
            for name in names:
                if name in unavailable:
                    verdicts: list[Verdict] = [(oc.UNAVAILABLE, "", unavailable[name])] * len(plan)
                    key_verdicts: list[Verdict | None] = [(oc.UNAVAILABLE, "", unavailable[name])] * len(groups)
                elif kind == "verify":
                    verdicts, key_verdicts = run_verify(oracles[name], plan, limits.get(name)), []
                else:
                    verdicts, key_verdicts = run_sign(oracles[name], param, kind, groups, plan, limits.get(name))
                case_codes[name][rel] = "".join(code(v) for v in verdicts)
                picked = [key_verdicts[int(g)] for g in checked_groups]
                keygen_codes[name][rel] = "".join(code(v) for v in picked if v is not None)
                for (meta, _), (outcome, mode, why) in zip(plan, verdicts, strict=True):
                    if outcome in (oc.DISAGREEMENT, oc.ABORTED, oc.HARNESS_FAILURE):
                        not_passing.append(
                            {"implementation": name, "path": rel, **_public(meta), "outcome": outcome, "mode": mode, "why": why}
                        )
                    elif outcome in (oc.UNSUPPORTED, oc.UNASSESSED, oc.UNAVAILABLE):
                        grouped[(name, outcome, why)] += 1
                for g, v in zip(checked_groups, picked, strict=True):
                    if v is not None and v[0] in (oc.DISAGREEMENT, oc.ABORTED, oc.HARNESS_FAILURE):
                        not_passing.append(
                            {"implementation": name, "path": rel, "group": g, "form": "key-generation", "outcome": v[0], "why": v[2]}
                        )
    return {
        "battery": pins.summary("C2SP Wycheproof, ML-DSA test vectors", pin, checked),
        "units": "one case is one test in one form (external, or external-mu); key generation checks are counted apart",
        "codes": {c: (o if not m else f"{o} ({m})") for (o, m), c in CODES.items()},
        "files": files,
        "outcomes": case_codes,
        "keyGenerationOutcomes": keygen_codes,
        "totals": {n: oc.tally(o for codes in case_codes[n].values() for o in decode(codes)) for n in names},
        "keyGenerationTotals": {n: oc.tally(o for codes in keygen_codes[n].values() for o in decode(codes)) for n in names},
        "notPassing": not_passing,
        "notExecuted": [{"implementation": n, "outcome": o, "why": w, "cases": str(c)} for (n, o, w), c in sorted(grouped.items())],
    }
