"""Build the case file: every ML-DSA-65 and ML-DSA-87 verification case of the pinned batteries, with its expectation,
what an on-chain verifier can express of it, and dilithium-py's verdict.

ACVP (usnistgov/ACVP-Server, the lab's pin): only the external, pure groups can be put to a verifier whose entry is
ML-DSA.Verify(pk, M, sigma, ctx); the internal groups (M' or mu given) and the pre-hash groups are recorded as not
expressible, never as passed. Wycheproof (C2SP, the lab's pin): every verify case is expressible; a key of the wrong
length is the verifier's (or its key preparation's) to refuse.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from dilithium_py.ml_dsa import ML_DSA_65, ML_DSA_87

SCHEMA = "walletwall.quantum-lab/evm-mldsa-conformance-01/cases.v1"
SETS = {"ML-DSA-65": ML_DSA_65, "ML-DSA-87": ML_DSA_87}
WYCHEPROOF_FILES = {
    "ML-DSA-65": "testvectors_v1/mldsa_65_verify_test.json",
    "ML-DSA-87": "testvectors_v1/mldsa_87_verify_test.json",
}
ACVP_FILE = "ML-DSA-sigVer-FIPS204/internalProjection.json"


def sha512_file(path: Path) -> str:
    return hashlib.sha512(path.read_bytes()).hexdigest()


def dilithium_py_verdict(parameter_set: str, pk: bytes, msg: bytes, sig: bytes, ctx: bytes) -> str:
    """ACCEPT, REJECT, or THROW (the library raised: a wrong key length, a context over 255 bytes)."""
    try:
        return "ACCEPT" if SETS[parameter_set].verify(pk, msg, sig, ctx=ctx) else "REJECT"
    except (ValueError, IndexError, AssertionError):
        return "THROW"


def _case(**kw: Any) -> dict[str, Any]:
    pk, msg, sig, ctx = (bytes.fromhex(kw[k]) for k in ("pk", "msg", "sig", "ctx"))
    kw["dilithiumPy"] = dilithium_py_verdict(kw["parameterSet"], pk, msg, sig, ctx)
    kw["pkBytes"], kw["msgBytes"], kw["sigBytes"], kw["ctxBytes"] = len(pk), len(msg), len(sig), len(ctx)
    return kw


def acvp_cases(acvp_root: Path) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, str]]:
    path = acvp_root / ACVP_FILE
    doc = json.loads(path.read_text(encoding="utf-8"))
    cases: list[dict[str, Any]] = []
    not_expressible: dict[tuple[str, str], int] = {}
    for g in doc["testGroups"]:
        ps, iface, pre, ext_mu = g["parameterSet"], g["signatureInterface"], g["preHash"], g.get("externalMu", False)
        form = f"{iface}/{pre}" + ("/externalMu" if ext_mu else "")
        if ps not in SETS:
            why = "outside this increment's scope: ML-DSA-44 (SKALE and ZKNOX publish verifiers of it; not measured here)"
        elif iface == "external" and pre == "pure":
            why = ""
        elif iface == "internal" and ext_mu:
            why = "an external mu: neither verifier has an entry point that takes mu"
        elif iface == "internal":
            why = "outside this increment's scope: the internal interface (M' given; the SKALE library exposes it, not measured here)"
        else:
            why = "HashML-DSA (pre-hash) is implemented by neither verifier"
        for t in g["tests"]:
            if why:
                key = (f"{ps} {form}", why)
                not_expressible[key] = not_expressible.get(key, 0) + 1
                continue
            cases.append(
                _case(
                    id=f"A{ps[-2:]}-{g['tgId']}-{t['tcId']}",
                    source="acvp",
                    parameterSet=ps,
                    group=str(g["tgId"]),
                    tcId=str(t["tcId"]),
                    expected="valid" if t["testPassed"] else "invalid",
                    label=t.get("reason", ""),
                    pk=t["pk"].lower(),
                    msg=t["message"].lower(),
                    sig=t["signature"].lower(),
                    ctx=t["context"].lower(),
                )
            )
    ne = [{"what": k[0], "why": k[1], "cases": n} for k, n in sorted(not_expressible.items())]
    return cases, ne, {ACVP_FILE: sha512_file(path)}


def wycheproof_cases(root: Path) -> tuple[list[dict[str, Any]], dict[str, str]]:
    cases: list[dict[str, Any]] = []
    digests: dict[str, str] = {}
    for ps, rel in WYCHEPROOF_FILES.items():
        path = root / rel
        digests[rel] = sha512_file(path)
        doc = json.loads(path.read_text(encoding="utf-8"))
        for gi, g in enumerate(doc["testGroups"]):
            for t in g["tests"]:
                cases.append(
                    _case(
                        id=f"W{ps[-2:]}-{t['tcId']}",
                        source="wycheproof",
                        parameterSet=ps,
                        file=rel,
                        group=str(gi),
                        tcId=str(t["tcId"]),
                        expected=t["result"],
                        label=t.get("comment", ""),
                        flags=sorted(t.get("flags", [])),
                        pk=g["publicKey"].lower(),
                        msg=t["msg"].lower(),
                        sig=t["sig"].lower(),
                        ctx=t.get("ctx", "").lower(),
                    )
                )
    for c in cases:
        if c["expected"] not in ("valid", "invalid"):
            raise ValueError(f"{c['id']}: result {c['expected']} is neither valid nor invalid")
    return cases, digests


def build(acvp_root: Path, wycheproof_root: Path) -> dict[str, Any]:
    a, not_expressible, a_digests = acvp_cases(acvp_root)
    w, w_digests = wycheproof_cases(wycheproof_root)
    cases = a + w
    ids = [c["id"] for c in cases]
    if len(set(ids)) != len(ids):
        raise ValueError("duplicate case ids")
    return {
        "schema": SCHEMA,
        "sources": {"acvp": a_digests, "wycheproof": w_digests},
        "cases": cases,
        "notExpressible": not_expressible,
    }
