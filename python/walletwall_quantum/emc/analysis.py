"""Join the EVM records with the batteries' expectations, the off-chain opinions and the independent key expansion.

Outcome classes (crypto resilience 01's CR-C5 kept: an unsupported, unexecuted or aborted case is never a pass, and a
refusal at the interface is kept apart from a rejection by the primitive):

    accepted-valid       a valid case accepted
    rejected-invalid     an invalid case answered false by the verification
    refused-invalid      an invalid case refused before or around the verification (a revert, or the vendor's key
                         preparation refusing the key): the input never reached the primitive as a verification
    false-accept         an invalid case accepted                                   (a conformance failure)
    false-reject         a valid case answered false, reverted or refused           (a conformance failure)
    no-verdict           out of gas under the EIP-7825 cap: no answer at all
    not-expressible      the entry has no way to take this case (a context through an empty-context entry)
"""

from __future__ import annotations

import hashlib
import json
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from . import expand

SCHEMA = "walletwall.quantum-lab/evm-mldsa-conformance-01/analysis.v1"
NATIVE = ("dilithium-py", "integritychain", "libcrux-avx2", "libcrux-portable", "openssl", "rustcrypto")
ZKNOX_CALLDATA = {"ML-DSA-65": "zknox-65-calldata", "ML-DSA-87": "zknox-87-calldata"}
CLASSES = (
    "accepted-valid",
    "rejected-invalid",
    "refused-invalid",
    "false-accept",
    "false-reject",
    "no-verdict",
    "not-expressible",
)


def classify(expected: str, outcome: str) -> str:
    """One verifier's outcome on one case, against the battery's expectation."""
    if outcome == "NOT_EXPRESSIBLE":
        return "not-expressible"
    if outcome == "NO_VERDICT":
        return "no-verdict"
    if outcome == "ACCEPT":
        return "accepted-valid" if expected == "valid" else "false-accept"
    if expected == "valid":
        return "false-reject"
    if outcome == "REJECT":
        return "rejected-invalid"
    if outcome in ("REVERT", "KEY_REFUSED", "THROW"):
        return "refused-invalid"
    raise ValueError(f"unknown outcome {outcome}")


def _native_outcomes(native_path: Path) -> dict[str, Any]:
    """case id -> {implementation: outcome code}, and per case the expectation and the file digest, from the sealed
    crypto resilience 01 record (Wycheproof only)."""
    rec = json.loads(native_path.read_text(encoding="utf-8"))["result"]
    out: dict[str, Any] = defaultdict(dict)
    for f in rec["files"]:
        path = f["path"]
        if not path.endswith(("mldsa_65_verify_test.json", "mldsa_87_verify_test.json")):
            continue
        ps = "65" if "_65_" in path else "87"
        for impl in NATIVE:
            codes = rec["outcomes"][impl][path]
            if len(codes) != len(f["cases"]):
                raise ValueError(f"{impl} {path}: {len(codes)} outcomes for {len(f['cases'])} cases")
            for case, code in zip(f["cases"], codes, strict=True):
                if case["form"] != "external":
                    raise ValueError(f"{path} {case['tcId']}: form {case['form']}")
                out[f"W{ps}-{case['tcId']}"][impl] = code
            for case in f["cases"]:
                out[f"W{ps}-{case['tcId']}"]["_expected"] = case["expected"]
                out[f"W{ps}-{case['tcId']}"]["_fileSha512"] = f["sha512"]
    return dict(out)


def _native_class(expected: str, code: str) -> str:
    return {
        "A": "accepted-valid" if expected == "valid" else "false-accept",
        "R": "rejected-invalid" if expected == "invalid" else "false-reject",
        "r": "refused-invalid" if expected == "invalid" else "false-reject",
        "U": "not-expressible",
    }.get(code, f"other:{code}")


def _stats(xs: list[int]) -> dict[str, int]:
    if not xs:
        return {"n": 0}
    s = sum(xs)
    return {"n": len(xs), "min": min(xs), "max": max(xs), "mean": (2 * s + len(xs)) // (2 * len(xs))}


def _key_comparison(cases_doc: dict[str, Any], keys: list[dict[str, Any]], blobs: Path, byteorder: str) -> dict[str, Any]:
    pk_of = {}
    for c in cases_doc["cases"]:
        pk = bytes.fromhex(c["pk"])
        pk_of[(c["parameterSet"], hashlib.sha512(pk).hexdigest())] = pk
    rows = []
    for k in keys:
        ps, digest = k["parameterSet"], k["pkSha512"]
        pk = pk_of[(ps, digest)]
        row: dict[str, Any] = {"key": k["key"], "parameterSet": ps, "pkBytes": len(pk)}
        try:
            ref = expand.independent(ps, pk)
        except ValueError:
            row["independent"] = "refused (wrong length)"
            row["zknox"] = {i: z.get("prepared") for i, z in sorted(k["zknox"].items())}
            row["skaleRegistered"] = k["skale"]["registered"]
            rows.append(row)
            continue
        row["independent"] = "computed"
        zid = ZKNOX_CALLDATA[ps]
        zblob = (blobs / f"zknox-{zid}-{digest[:32]}.bin").read_bytes()
        if hashlib.sha512(zblob).hexdigest() != k["zknox"][zid]["blobSha512"]:
            raise ValueError(f"{k['key']}: ZKNOX blob on disk differs from the record")
        zdec = expand.decode_zknox(ps, zblob)
        sblob = (blobs / f"skale-{digest[:32]}.bin").read_bytes()
        if hashlib.sha512(sblob).hexdigest() != k["skale"]["blobSha512"]:
            raise ValueError(f"{k['key']}: SKALE blob on disk differs from the record")
        sdec = expand.decode_skale(ps, sblob, byteorder)
        row["zknoxVsIndependent"] = expand.compare(zdec, ref)
        row["skaleVsIndependent"] = expand.compare(sdec, ref)
        row["zknoxOutOfRange"] = zdec.out_of_range()
        row["skaleOutOfRange"] = sdec.out_of_range()
        row["skaleLibraryPrecomputeEqual"] = k["skale"]["libraryPrecomputeEqual"]
        rows.append(row)
    computed = [r for r in rows if r["independent"] == "computed"]
    return {
        "keys": rows,
        "summary": {
            "keys": len(rows),
            "computed": len(computed),
            "refusedWrongLength": len(rows) - len(computed),
            "zknoxEqual": sum(1 for r in computed if r["zknoxVsIndependent"]["equal"]),
            "skaleEqual": sum(1 for r in computed if r["skaleVsIndependent"]["equal"]),
            "outOfRangeCoefficients": sum(r["zknoxOutOfRange"] + r["skaleOutOfRange"] for r in computed),
            "skaleFactoryEqualsLibrary": sum(1 for r in computed if r["skaleLibraryPrecomputeEqual"]),
            "wrongLengthRefusedByAll": sum(
                1 for r in rows if r["independent"] != "computed" and not r["skaleRegistered"] and not any(r["zknox"].values())
            ),
        },
    }


def analyze(cases_doc: dict[str, Any], evm: dict[str, Any], blobs: Path, native: dict[str, dict[str, str]]) -> dict[str, Any]:
    cases = {c["id"]: c for c in cases_doc["cases"]}
    verdicts = evm["verdicts"]["verdicts"]
    if sorted(v["id"] for v in verdicts) != sorted(cases):
        raise ValueError("the EVM verdicts do not cover exactly the cases")
    entries = [e["id"] for e in evm["environment"]["entries"]]
    table: dict[str, Counter[str]] = {e: Counter() for e in [*entries, "noble", "dilithium-py (this run)", *NATIVE]}
    by_source: dict[tuple[str, str, str], Counter[str]] = defaultdict(Counter)
    failures = []
    no_verdict = []
    forwarded: list[dict[str, Any]] = []
    cross: Counter[str] = Counter()
    gas: dict[tuple[str, str, str], list[int]] = defaultdict(list)
    for v in verdicts:
        c = cases[v["id"]]
        exp = c["expected"]
        classes = {}
        for e, o in v["entries"].items():
            cl = classify(exp, o["outcome"])
            classes[e] = cl
            table[e][cl] += 1
            by_source[(e, c["parameterSet"], c["source"])][cl] += 1
            if cl in ("false-accept", "false-reject"):
                failures.append({"case": v["id"], "entry": e, "expected": exp, "outcome": o["outcome"], "detail": o["detail"]})
            if o.get("forwardedNoVerdict"):
                forwarded.append(
                    {
                        "case": v["id"],
                        "entry": e,
                        "expected": exp,
                        "messageBytes": c["msgBytes"],
                        "outcome": o["outcome"],
                        "txGasEstimate": o.get("txGasEstimate"),
                    }
                )
            if cl == "no-verdict":
                no_verdict.append(
                    {"case": v["id"], "entry": e, "expected": exp, "messageBytes": c["msgBytes"], "uncapped": o.get("uncapped")}
                )
            # a call answered only directly carries the starved forwarded call's gas: not a verification's cost
            if o["outcome"] in ("ACCEPT", "REJECT") and int(o["gas"]) and not o.get("forwardedNoVerdict"):
                gas[(e, c["parameterSet"], o["outcome"])].append(int(o["gas"]))
        for name, verdict in (("noble", v["noble"]), ("dilithium-py (this run)", c["dilithiumPy"])):
            cl = classify(exp, verdict)
            classes[name] = cl
            table[name][cl] += 1
            if cl in ("false-accept", "false-reject"):
                failures.append({"case": v["id"], "entry": name, "expected": exp, "outcome": verdict, "detail": ""})
        if c["source"] == "wycheproof":
            n = native.get(v["id"])
            if n is None or sorted(k for k in n if not k.startswith("_")) != sorted(NATIVE):
                raise ValueError(f"{v['id']}: the sealed record does not give all six implementations' outcomes")
            if n["_expected"] != exp or n["_fileSha512"] != cases_doc["sources"]["wycheproof"][c["file"]]:
                raise ValueError(f"{v['id']}: the sealed record was made from another case or file")
            for impl in NATIVE:
                cl = _native_class(exp, n[impl])
                classes[impl] = cl
                table[impl][cl] += 1
                if cl in ("false-accept", "false-reject"):
                    failures.append({"case": v["id"], "entry": impl, "expected": exp, "outcome": n[impl], "detail": "sealed"})
        # cross-verifier agreement on the answer (accept or not), over every verifier that answered
        answered = {e: cl for e, cl in classes.items() if cl not in ("no-verdict", "not-expressible")}
        accepts = {e for e, cl in answered.items() if cl in ("accepted-valid", "false-accept")}
        cross["unanimous" if len(accepts) in (0, len(answered)) else "split"] += 1
    # the published fast path and the full computation: the same function?
    paths_equal = sum(
        1
        for v in verdicts
        if v["entries"]["skale-verifier-full"]["outcome"] in ("ACCEPT", "REJECT")
        and v["entries"]["skale-verifier-full"]["outcome"] == v["entries"]["skale-verifier-registered"]["outcome"]
    )
    paths_compared = sum(1 for v in verdicts if v["entries"]["skale-verifier-full"]["outcome"] in ("ACCEPT", "REJECT"))
    zknox_builds_equal = sum(
        1
        for v in verdicts
        if v["parameterSet"] == "ML-DSA-65" and v["entries"]["zknox-65-code"]["outcome"] == v["entries"]["zknox-65-calldata"]["outcome"]
    )
    rejection_kinds: dict[str, Counter[str]] = defaultdict(Counter)
    for v in verdicts:
        for e, o in v["entries"].items():
            if o["outcome"] in ("REVERT", "KEY_REFUSED"):
                rejection_kinds[e][f"{o['outcome']} {o['detail']}"] += 1
    keycmp = _key_comparison(
        cases_doc, evm["keys"]["keys"], blobs, {"be": "big", "le": "little"}[evm["environment"]["skaleCoefficientByteOrder"]]
    )
    derived = evm["derived"]["derived"]
    derived_wrong = _derived_controls(derived)
    unexpected = sum(n for t in table.values() for k, n in t.items() if k not in CLASSES)
    consistency = {
        "falseAccepts": sum(t["false-accept"] for t in table.values()),
        "falseRejects": sum(t["false-reject"] for t in table.values()),
        "splitCases": cross.get("split", 0),
        "keyDataMismatches": keycmp["summary"]["computed"] - min(keycmp["summary"]["zknoxEqual"], keycmp["summary"]["skaleEqual"]),
        "outOfRangeCoefficients": keycmp["summary"]["outOfRangeCoefficients"],
        "skaleFactoryDiffersFromLibrary": keycmp["summary"]["computed"] - keycmp["summary"]["skaleFactoryEqualsLibrary"],
        "skalePathsDiffer": paths_compared - paths_equal,
        "zknoxBuildsDiffer": sum(1 for v in verdicts if v["parameterSet"] == "ML-DSA-65") - zknox_builds_equal,
        "unexpectedOutcomes": unexpected,
        "derivedControlsWrong": derived_wrong,
        "noVerdictUncappedWrong": sum(
            1
            for x in no_verdict
            if x["uncapped"] and classify(x["expected"], x["uncapped"]["outcome"]) not in ("accepted-valid", "rejected-invalid")
        ),
    }
    return {
        "consistency": consistency,
        "keyArgument": _key_argument(evm["keys"]["keys"], blobs),
        "messageSlope": _message_slope(cases, verdicts),
        "schema": SCHEMA,
        "cases": {
            "executable": len(cases),
            "bySource": dict(Counter(f"{c['parameterSet']} {c['source']} {c['expected']}" for c in cases.values())),
            "notExpressible": cases_doc["notExpressible"],
        },
        "classes": list(CLASSES),
        "table": {
            e: {cl: table[e][cl] for cl in CLASSES if table[e][cl]} | {k: n for k, n in table[e].items() if k not in CLASSES} for e in table
        },
        "bySource": {f"{e} | {ps} | {src}": dict(sorted(cnt.items())) for (e, ps, src), cnt in sorted(by_source.items())},
        "failures": failures,
        "noVerdict": no_verdict,
        "forwardedNoVerdictAnswered": forwarded,
        "crossAgreement": dict(cross),
        "skalePathsEqual": {"compared": paths_compared, "equal": paths_equal},
        "zknox65BuildsEqual": {"compared": sum(1 for v in verdicts if v["parameterSet"] == "ML-DSA-65"), "equal": zknox_builds_equal},
        "refusalKinds": {e: dict(sorted(c.items())) for e, c in sorted(rejection_kinds.items())},
        "gas": {f"{e} | {ps} | {o}": _stats(xs) for (e, ps, o), xs in sorted(gas.items())},
        "keyData": keycmp,
        "derived": derived,
        "registration": _registration(evm["keys"]["keys"]),
    }


# what each derived case must answer for the run to be sound; the others (ACCEPT on BX-A-PLUS-Q, BX-T1-PLUS-Q and
# BX-TR-SUBST) are recorded properties of the interfaces, not expectations
DERIVED_CONTROLS = {
    "BX-VALID": "ACCEPT",
    "BX-A-PLUS-1": "REJECT",
    "BX-T1-PLUS-1": "REJECT",
    "BX-TR-BIT": "REJECT",
    "BX-TR-SUBST-B": "REJECT",
    "BX-PUBLISHED-A-UNREGISTERED": "REJECT",
    "BX-PUBLISHED-A-SUBST": "REJECT",
    "BX-PUBLISHED-A-VALID": "ACCEPT",
}


DERIVED_IDS = {
    "zknox": ("BX-VALID", "BX-A-PLUS-1", "BX-T1-PLUS-1", "BX-TR-BIT", "BX-A-PLUS-Q", "BX-T1-PLUS-Q", "BX-TR-SUBST", "BX-TR-SUBST-B"),
    "skale-library-precomputed": (
        "BX-VALID",
        "BX-A-PLUS-1",
        "BX-T1-PLUS-1",
        "BX-TR-BIT",
        "BX-A-PLUS-Q",
        "BX-T1-PLUS-Q",
        "BX-TR-SUBST",
        "BX-TR-SUBST-B",
    ),
    "skale-factory-ctx": ("BX-PUBLISHED-A-UNREGISTERED", "BX-PUBLISHED-A-SUBST", "BX-PUBLISHED-A-VALID"),
    "noble": ("NOBLE",),
}


def _derived_controls(derived: list[dict[str, Any]]) -> int:
    """How many derived controls gave the wrong answer, or are missing (each missing one counts once)."""
    wrong = 0
    for ps in sorted({d["parameterSet"] for d in derived}):
        for entry, ids in DERIVED_IDS.items():
            have = {
                d["id"]
                for d in derived
                if d["parameterSet"] == ps and (d["entry"] == entry or (entry == "zknox" and d["entry"].startswith("zknox")))
            }
            wrong += sum(1 for i in ids if i not in have)
    for d in derived:
        if d["id"] == "NOBLE":
            want = {"sigA_underA": "ACCEPT", "sigBx_underA": "REJECT", "sigBx_underB": "REJECT"}
            wrong += sum(1 for k, v in want.items() if d[k] != v)
        elif d["id"] in DERIVED_CONTROLS and d["outcome"] != DERIVED_CONTROLS[d["id"]]:
            wrong += 1
    return wrong


def _key_argument(keys: list[dict[str, Any]], blobs: Path) -> dict[str, Any]:
    """Bytes of each verifier's key argument and their EIP-2028 calldata price (4 per zero byte, 16 per other byte),
    for every key with a computed expansion: Derived arithmetic on measured bytes, not a measured transaction."""
    out: dict[str, Any] = {}
    for ps in ("ML-DSA-65", "ML-DSA-87"):
        zid = ZKNOX_CALLDATA[ps]
        zgas = []
        zbytes = set()
        for k in keys:
            if k["parameterSet"] != ps or not k["zknox"][zid].get("prepared"):
                continue
            blob = (blobs / f"zknox-{zid}-{k['pkSha512'][:32]}.bin").read_bytes()
            zero = blob.count(0)
            zbytes.add(len(blob))
            zgas.append(4 * zero + 16 * (len(blob) - zero))
        pk_bytes = {"ML-DSA-65": 1952, "ML-DSA-87": 2592}[ps]
        out[ps] = {
            "zknoxKeyBytes": sorted(zbytes),
            "zknoxKeyCalldataGas": _stats(zgas),
            "rawPublicKeyBytes": pk_bytes,
            "rawPublicKeyCalldataGasAtMost": 16 * pk_bytes,
        }
    return out


def _message_slope(cases: dict[str, dict[str, Any]], verdicts: list[dict[str, Any]]) -> dict[str, Any]:
    """Gas per 136 more message bytes (one SHAKE256 block), between the shortest and the longest accepted ACVP case of
    each entry and set: Derived from two measured readings, rounded half up."""
    out = {}
    for e in sorted({e for v in verdicts for e in v["entries"]}):
        for ps in ("ML-DSA-65", "ML-DSA-87"):
            pts = sorted(
                (int(cases[v["id"]]["msgBytes"]) + int(cases[v["id"]]["ctxBytes"]), int(v["entries"][e]["gas"]))
                for v in verdicts
                if v["parameterSet"] == ps
                and cases[v["id"]]["source"] == "acvp"
                and e in v["entries"]
                and v["entries"][e]["outcome"] == "ACCEPT"
            )
            if len(pts) < 2 or pts[-1][0] == pts[0][0]:
                continue
            (b0, g0), (b1, g1) = pts[0], pts[-1]
            out[f"{e} | {ps}"] = {
                "shortestBytes": b0,
                "shortestGas": g0,
                "longestBytes": b1,
                "longestGas": g1,
                "gasPer136Bytes": (2 * (g1 - g0) * 136 + (b1 - b0)) // (2 * (b1 - b0)),
            }
    return out


def _registration(keys: list[dict[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for ps in ("ML-DSA-65", "ML-DSA-87"):
        ok = [k for k in keys if k["parameterSet"] == ps and k["skale"]["registered"]]
        steps: dict[str, list[int]] = defaultdict(list)
        for k in ok:
            for r in k["skale"]["registration"]:
                steps[r["step"]].append(int(r["gasUsed"]))
        code = [int(z["setKeyGas"]) for k in keys if k["parameterSet"] == ps for z in k["zknox"].values() if z.get("setKeyGas")]
        out[ps] = {"skaleRegistered": len(ok), "skaleSteps": {s: _stats(x) for s, x in sorted(steps.items())}, "zknoxSetKey": _stats(code)}
    return out


def number_free(value: Any) -> Any:
    """The laboratory's record convention: every whole number as its decimal string; anything else unchanged."""
    if isinstance(value, bool) or value is None:
        return value
    if isinstance(value, int):
        return str(value)
    if isinstance(value, list | tuple):
        return [number_free(v) for v in value]
    if isinstance(value, dict):
        return {str(k): number_free(v) for k, v in value.items()}
    if isinstance(value, float):
        raise ValueError("no floating-point number may enter a record")
    return value


def record_text(obj: Any) -> str:
    """Number-free, keys sorted, compact, ASCII only, LF-terminated (the convention of evm/src/lib.mjs writeRecord)."""
    return json.dumps(number_free(obj), sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n"


def _sha512(path: Path) -> str:
    return hashlib.sha512(path.read_bytes()).hexdigest()


def _load(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def run(cases: Path, evm: Path, blobs: Path, native: Path, out: Path) -> int:
    names = ("environment", "keys", "verdicts", "derived")
    evm_doc = {n: _load(evm / f"{n}.json") for n in names}
    if evm_doc["environment"]["casesSha512"] != _sha512(cases):
        raise ValueError("the EVM records were made from other cases")
    result = analyze(_load(cases), evm_doc, blobs, _native_outcomes(native))
    result["inputs"] = {
        "casesSha512": _sha512(cases),
        "nativeRecordSha512": _sha512(native),
        **{f"{n}Sha512": _sha512(evm / f"{n}.json") for n in names},
    }
    out.mkdir(parents=True, exist_ok=True)
    (out / "analysis.json").write_text(record_text(result), encoding="ascii", newline="\n")
    return 0
