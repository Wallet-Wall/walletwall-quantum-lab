"""NIST ACVP conformance vectors for ML-DSA (FIPS 204) and SLH-DSA (FIPS 205), run on every implementation.

Input: the ``internalProjection.json`` files of usnistgov/ACVP-Server (they hold the test inputs and
the expected outputs). Each test becomes one batch operation; the outcome per implementation is
``pass``, ``fail``, ``unsupported`` or ``error``. Results never contain private keys: a failing case
records SHA-512 digests of the expected and observed values.
"""

from __future__ import annotations

import hashlib
import json
import os
from collections import Counter
from collections.abc import Mapping, Sequence
from typing import Any

from .oracles import Op, Oracle, Result

FILES = {
    ("ML-DSA", "keyGen"): "ML-DSA-keyGen-FIPS204",
    ("ML-DSA", "sigGen"): "ML-DSA-sigGen-FIPS204",
    ("ML-DSA", "sigVer"): "ML-DSA-sigVer-FIPS204",
    ("SLH-DSA", "keyGen"): "SLH-DSA-keyGen-FIPS205",
    ("SLH-DSA", "sigGen"): "SLH-DSA-sigGen-FIPS205",
    ("SLH-DSA", "sigVer"): "SLH-DSA-sigVer-FIPS205",
}

Case = tuple[dict[str, Any], Op, dict[str, Any]]


def digest(hex_value: str) -> str:
    return hashlib.sha512(bytes.fromhex(hex_value)).hexdigest()


def load(vec_dir: str, alg: str, test_type: str) -> dict[str, Any]:
    with open(os.path.join(vec_dir, FILES[(alg, test_type)], "internalProjection.json"), encoding="utf-8") as fh:
        data: dict[str, Any] = json.load(fh)
    return data


def cases(alg: str, test_type: str, data: Mapping[str, Any]) -> list[Case]:  # noqa: PLR0912 - one branch per ACVP form
    out: list[Case] = []
    for g in data["testGroups"]:
        param = g["parameterSet"]
        iface = "mu" if g.get("externalMu") else g.get("signatureInterface", "external")
        prehashed = g.get("preHash") == "preHash"
        det = g.get("deterministic")
        setting = f"{iface}/{g.get('preHash', 'none')}" + ("" if det is None else ("/deterministic" if det else "/hedged"))
        for t in g["tests"]:
            meta = {"tgId": str(g["tgId"]), "tcId": str(t["tcId"]), "param": param, "setting": setting, "hashAlg": t.get("hashAlg", "none")}
            op: Op = {"id": f"{alg}/{test_type}/{g['tgId']}/{t['tcId']}", "alg": alg, "param": param}
            expected: dict[str, Any] = {}
            if test_type == "keyGen":
                op["op"] = "keygen"
                if alg == "ML-DSA":
                    op["seed"] = t["seed"].lower()
                else:
                    op.update(skSeed=t["skSeed"].lower(), skPrf=t["skPrf"].lower(), pkSeed=t["pkSeed"].lower())
                expected = {"pk": t["pk"].lower(), "sk": t["sk"].lower()}
            else:
                op["interface"] = iface
                op["message"] = (t["mu"] if iface == "mu" else t["message"]).lower()
                if "context" in t:
                    op["context"] = t["context"].lower()
                if prehashed:
                    op["prehash"] = t["hashAlg"]
                if test_type == "sigGen":
                    op["op"] = "sign"
                    op["sk"] = t["sk"].lower()
                    if det is False and alg == "ML-DSA":
                        op["rnd"] = t["rnd"].lower()
                    if det is False and alg == "SLH-DSA":
                        op["addrnd"] = t["additionalRandomness"].lower()
                    expected = {"signature": t["signature"].lower()}
                else:
                    op["op"] = "verify"
                    op["pk"] = t["pk"].lower()
                    op["signature"] = t["signature"].lower()
                    expected = {"valid": bool(t["testPassed"])}
                    meta["reason"] = t.get("reason", "")
            out.append((meta, op, expected))
    return out


def outcome(expected: Mapping[str, Any], got: Result) -> tuple[str, dict[str, str]]:
    status = got.get("status")
    if status in ("unsupported", "error"):
        return str(status), {"detail": str(got.get("detail", ""))[:200]}
    if "valid" in expected:
        ok = got.get("valid") is expected["valid"]
        return ("pass" if ok else "fail"), (
            {}
            if ok
            else {
                "expectedValid": str(expected["valid"]),
                "observedValid": str(got.get("valid")),
                "detail": str(got.get("detail", ""))[:200],
            }
        )
    diffs: dict[str, str] = {}
    for k, v in expected.items():
        if got.get(k) != v:
            diffs[f"{k}ExpectedSha512"] = digest(v)
            diffs[f"{k}ObservedSha512"] = digest(str(got.get(k) or ""))
    return ("pass" if not diffs else "fail"), diffs


def run(oracles: Mapping[str, Oracle], vec_dir: str, kinds: Sequence[tuple[str, str]] = tuple(FILES)) -> dict[str, Any]:
    tallies: Counter[tuple[str, str, str, str, str, str]] = Counter()
    failures: list[dict[str, str]] = []
    counts: dict[str, str] = {}
    for alg, test_type in kinds:
        data = load(vec_dir, alg, test_type)
        cs = cases(alg, test_type, data)
        counts[f"{alg}/{test_type}"] = str(len(cs))
        ops = [op for _, op, _ in cs]
        for name, oracle in oracles.items():
            results = oracle.run(ops)
            for (meta, _, expected), got in zip(cs, results, strict=True):
                o, why = outcome(expected, got)
                tallies[(name, alg, test_type, meta["param"], meta["setting"], o)] += 1
                if o in ("fail", "error"):
                    failures.append({"implementation": name, "alg": alg, "testType": test_type, **meta, "outcome": o, **why})
    rows: dict[tuple[str, str, str, str, str], Counter[str]] = {}
    for (name, alg, tt, param, setting, o), n in tallies.items():
        rows.setdefault((name, alg, tt, param, setting), Counter())[o] += n
    table = [
        {
            "implementation": k[0],
            "alg": k[1],
            "testType": k[2],
            "param": k[3],
            "setting": k[4],
            **{o: str(rows[k].get(o, 0)) for o in ("pass", "fail", "unsupported", "error")},
        }
        for k in sorted(rows)
    ]
    totals: dict[str, dict[str, str]] = {}
    for name in oracles:
        c: Counter[str] = Counter()
        for (who, *_rest, what), cnt in tallies.items():
            if who == name:
                c[what] += cnt
        totals[name] = {o: str(c.get(o, 0)) for o in ("pass", "fail", "unsupported", "error")}
    return {"testsPerFile": counts, "totals": totals, "table": table, "failures": failures}
