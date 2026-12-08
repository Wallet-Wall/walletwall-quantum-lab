"""Split the sealed SLH-DSA verification measurements by hash function, and derive costs under stated assumptions.

Inputs: the sealed package of diverse authorization 01 (whole verifications, measured), the records of
``evm/src/hbf.mjs`` (single hash calls and whole-message SHA-512, measured) and a parameter file (published tables).
Everything computed here is arithmetic on those: a `measured` field repeats a record, every other figure is derived.

Three things are kept apart.

1. One SHA-512 compression costs more inside the verifier's own build than in a separate probe contract. The cost in
   context is fitted from the verifier's own H and T readings (gas = fixed + per block * blocks); the difference to
   the probe's figure is the context penalty, and a compression that was only measured in a probe is priced as a
   range from its probe figure to that figure plus the penalty.
2. A parameter set that was measured is never modelled: a what-if for it starts from its measured transaction and
   exchanges the cost of its SHA-512 compressions only.
3. A parameter set that was not measured is priced from its counts. What a verification costs beyond its hash calls
   is unknown for it: the low end takes the smallest remainder per expected F call seen on the measured sets, the
   high end takes the whole remainder of the measured set with the same n and the smallest signature, which has more
   tree layers, more chains and more signature bytes. That upper end is an assumption, stated as one.
"""

from __future__ import annotations

import hashlib
import json
import os
from fractions import Fraction
from typing import Any

from . import ANALYSIS_SCHEMA, TX_GAS_CAP
from .counts import ParameterSet, load, sha512_blocks, verification_counts

VECTOR = "AM1/A-TRANSFER-NATIVE"
VENDOR = ("skale", "ir")
"""The SHA-512 of the measured verifier under the profile the verifier was measured with."""
RESUMABLE = frozenset({"skale"})
"""Implementations whose published interface lets a caller save the state after a block and resume from it, as read
in their sources: the measured verifier's own, and no other."""
TX_BASE = 21_000
SCENARIOS = ("verifier-as-measured", "cheapest-measured-resumed", "cheapest-measured-from-scratch", "sha256-price")


class AnalysisError(RuntimeError):
    """The inputs cannot be analysed truthfully."""


def _load(*parts: str) -> Any:
    with open(os.path.join(*parts), encoding="ascii") as fh:
        return json.load(fh)


def _sha512(path: str) -> str:
    with open(path, "rb") as fh:
        return hashlib.sha512(fh.read()).hexdigest()


def rnd(x: Fraction | int) -> int:
    """Round half up to an integer."""
    f = Fraction(x)
    return (2 * f.numerator + f.denominator) // (2 * f.denominator)


def tenths(x: Fraction) -> str:
    """A non-negative ratio as a decimal string with one fraction digit, round half up."""
    t = rnd(x * 10)
    return f"{t // 10}.{t % 10}"


def implementations(digests: Any, deployments: Any) -> list[dict[str, Any]]:
    """One row per SHA-512 probe and compiler profile: correctness, size, and gas per 128-byte block."""
    dep = {(r["probe"], r["profile"]): r for r in deployments["rows"]}
    out = []
    for row in digests["rows"]:
        key = (row["implementation"], row["profile"])
        d = dep[key]
        entry: dict[str, Any] = {"implementation": key[0], "profile": key[1], "compiled": d["compiled"], "resumable": key[0] in RESUMABLE}
        if not d["compiled"]:
            entry.update({"measured": False, "compileError": d["compileError"]})
            out.append(entry)
            continue
        entry.update(
            {
                "runtimeBytes": int(d["runtimeBytes"]),
                "eip170Headroom": int(d["eip170Headroom"]),
                "deployable": int(d["eip170Headroom"]) >= 0 and int(d["eip3860Headroom"]) >= 0,
            }
        )
        if not row["measured"]:
            raise AnalysisError(f"{key}: compiled and not measured")
        if bool(row["deployable"]) != entry["deployable"]:
            raise AnalysisError(f"{key}: the digests and the deployments disagree on deployability")
        readings = row["readings"]
        correct = [r for r in readings if r["outcome"] == "CORRECT"]
        if any(("gas" in r) != (r["outcome"] == "CORRECT") for r in readings):
            raise AnalysisError(f"{key}: a reading carries gas without a correct digest, or the reverse")
        entry.update({"measured": True, "readings": len(readings), "correct": len(correct), "allCorrect": len(correct) == len(readings)})
        ladder = sorted((int(r["blocks"]), int(r["gas"])) for r in correct if r["ladder"])
        if len(ladder) < 2 or not entry["allCorrect"]:
            entry["perBlock"] = None  # no cost without a full set of correct digests
            out.append(entry)
            continue
        slopes = [Fraction(g2 - g1, b2 - b1) for (b1, g1), (b2, g2) in zip(ladder, ladder[1:], strict=False)]
        entry.update(
            {
                "oneBlockGas": ladder[0][1],
                "maxBlocks": ladder[-1][0],
                "perBlock": {"first": rnd(slopes[0]), "min": rnd(min(slopes)), "max": rnd(max(slopes))},
                "_block": max(slopes),  # the largest reading on the ladder: what every derived figure uses
            }
        )
        out.append(entry)
    return out


def least_squares(points: list[tuple[int, int]]) -> tuple[Fraction, Fraction]:
    """Intercept and slope of the least-squares line through integer points, exactly."""
    count = len(points)
    if count < 2 or len({x for x, _ in points}) < 2:
        raise AnalysisError("too few points for a line")
    sx, sy = sum(x for x, _ in points), sum(y for _, y in points)
    sxx, sxy = sum(x * x for x, _ in points), sum(x * y for x, y in points)
    slope = Fraction(count * sxy - sx * sy, count * sxx - sx * sx)
    return (Fraction(sy) - slope * sx) / count, slope


def message_slope(n: int, cases: list[dict[str, Any]], context_bytes: dict[str, int]) -> tuple[int, Fraction]:
    """Least-squares gas per SHA-512 block of the message hash, over the well-formed cases of one sealed set."""
    pts = []
    for c in cases:
        if c["wellFormed"] is not True or c["uncapped"]["outcome"] not in ("ACCEPT", "REJECT"):
            continue
        m_prime = int(c["messageBytes"]) + (2 + context_bytes[c["id"]] if c["interface"] == "external" else 0)
        pts.append((sha512_blocks(3 * n + m_prime), int(c["uncapped"]["gas"])))
    if len(pts) < 3:
        raise AnalysisError("too few well-formed cases for a slope")
    return len(pts), least_squares(pts)[1]


def _prim(row: Any, name: str) -> int:
    p = row[name]
    if p.get("linear") is not True or p.get("knownAnswer") is not True:
        raise AnalysisError(f"{row['parameterSet']} {name}: not an exact per-call figure with a checked output")
    return int(p["gas"])


def call_fit(wide_rows: list[Any]) -> tuple[Fraction, Fraction, Fraction]:
    """Gas of one H or T call of a SHA-512 set as fixed + per block * blocks, fitted to the verifier's own readings.

    Returns the fixed part, the per-block part and the largest distance of a reading from the line.
    """
    points = sorted({(int(r[t]["sha512Blocks"]), _prim(r, t)) for r in wide_rows for t in ("H", "Tk", "Tlen")})
    fixed, per_block = least_squares(points)
    worst = max(abs(g - (fixed + per_block * b)) for b, g in points)
    if fixed < 0 or per_block <= 0:
        raise AnalysisError("the per-call readings do not fit a line with a positive fixed part")
    return fixed, per_block, worst


def narrow_t(points: tuple[tuple[int, int], tuple[int, int]], value_bytes: int) -> Fraction:
    """T by the SHA-256 precompile: the line through the two measured sizes furthest apart."""
    (b1, g1), (b2, g2) = points
    return Fraction(g1) + Fraction(g2 - g1, b2 - b1) * (value_bytes - b1)


def verdict(low: Fraction | int, high: Fraction | int) -> str:
    if high <= TX_GAS_CAP:
        return "below the cap"
    if low > TX_GAS_CAP:
        return "above the cap"
    return "not settled by the model"


def analyze(package: str, evm: str, params_path: str) -> dict[str, Any]:
    sources, sets = load(params_path)
    by_name = {p.name: p for p in sets}
    verification = _load(package, "records", "evm", "verification.json")
    sealed_inputs = _load(package, "records", "evm", "inputs.json")
    with open(os.path.join(package, "MANIFEST.wwip.identity.txt"), encoding="ascii") as fh:
        identity = fh.read().split()[0]
    digests, deployments, primitives = (_load(evm, f"{n}.json") for n in ("digests", "deployments", "primitives"))
    environment = _load(evm, "environment.json")
    if int(environment["limits"]["eip7825TxGasCap"]) != TX_GAS_CAP or int(verification["txGasCap"]) != TX_GAS_CAP:
        raise AnalysisError("the records were made under another gas cap")

    impls = implementations(digests, deployments)
    vendor = next((i for i in impls if (i["implementation"], i["profile"]) == VENDOR), None)
    if vendor is None or not vendor.get("perBlock"):
        raise AnalysisError("no cost for the verifier's own SHA-512")
    costed = [i for i in impls if i.get("perBlock") and i["deployable"]]
    cheapest = min(costed, key=lambda i: (i["_block"], i["implementation"], i["profile"]))

    prim = {r["parameterSet"]: r for r in primitives["rows"]}
    narrow_rows = [r for r in prim.values() if not r["wide"]]
    wide_rows = [r for r in prim.values() if r["wide"]]
    f_gases = {_prim(r, "F") for r in prim.values()}
    narrow_h = {_prim(r, "H") for r in narrow_rows}
    wide_h = {_prim(r, "H") for r in wide_rows}
    if len(f_gases) != 1 or len(narrow_h) != 1 or len(wide_h) != 1:
        raise AnalysisError("F or H does not cost the same in every set of one hash function")
    f_gas, h_narrow, h_wide = f_gases.pop(), narrow_h.pop(), wide_h.pop()
    t_all = sorted({(int(r[t]["valueBytes"]), _prim(r, t)) for r in narrow_rows for t in ("Tk", "Tlen")})
    t_line = (t_all[0], t_all[-1])
    fixed, in_context, worst = call_fit(wide_rows)
    isolated: Fraction = vendor["_block"]
    penalty = max(Fraction(0), in_context - isolated)
    # a compression measured only in a probe: from its probe figure to that figure plus the context penalty
    other_block = (cheapest["_block"], cheapest["_block"] + penalty)

    def narrow_hash(p: ParameterSet, c: dict[str, Any]) -> Fraction:
        """H and T of one verification at the gas measured for the SHA-256 path."""
        return (
            Fraction(int(c["h"]) * h_narrow)
            + narrow_t(t_line, c["t"]["tkBytes"])
            + int(c["t"]["tlenCalls"]) * narrow_t(t_line, c["t"]["tlenBytes"])
        )

    # ------------------------------------------------------------ the measured sets, split by hash function
    decomposition: list[dict[str, Any]] = []
    for s_row in verification["sets"]:
        name = s_row["parameterSet"]
        p = by_name[name]
        if p.source != "fips205" or int(s_row["category"]) != p.category:
            raise AnalysisError(f"{name}: the sealed record and the parameter file disagree")
        pos = [x for x in s_row["positives"] if x["id"] == VECTOR]
        if len(pos) != 1:
            raise AnalysisError(f"{name}: no single {VECTOR}")
        m_prime = 2 + int(pos[0]["contextBytes"]) + int(pos[0]["messageBytes"])
        payload = p.sig_bytes + p.pk_bytes + int(pos[0]["contextBytes"]) + int(pos[0]["messageBytes"])
        call, tx = int(pos[0]["forwardedCallGas"]), int(pos[0]["uncappedTx"]["gasUsed"])
        c = verification_counts(p, m_prime)
        r = prim[name]
        g_h, g_tk, g_tlen = _prim(r, "H"), _prim(r, "Tk"), _prim(r, "Tlen")
        if (int(r["k"]), int(r["len"]), int(r["n"])) != (p.k, p.len, p.n):
            raise AnalysisError(f"{name}: the primitives were measured for other values")
        f_part = c["f"]["expected"] * f_gas
        ht_part = c["h"] * g_h + g_tk + p.d * g_tlen
        if p.wide:
            for t_name, t_bytes in (("Tk", c["t"]["tkBytes"]), ("Tlen", c["t"]["tlenBytes"])):
                if int(r[t_name]["sha512Blocks"]) != sha512_blocks(22 + t_bytes):
                    raise AnalysisError(f"{name} {t_name}: block count")
            sha512_total = ht_part + (1 + c["sha512"]["messageBlocks"]) * in_context
            compressions = c["sha512"]["resumed"] * in_context
        else:
            sha512_total = compressions = Fraction(0)
        other = call - f_part - (sha512_total if p.wide else ht_part)
        if other <= 0:
            raise AnalysisError(f"{name}: the hash calls alone exceed the measured verification")
        row: dict[str, Any] = {
            "parameterSet": name,
            "category": p.category,
            "wide": p.wide,
            "mPrimeBytes": m_prime,
            "payloadBytes": payload,
            "measured": {"forwardedCallGas": call, "transactionGas": tx, "fitsCap": tx <= TX_GAS_CAP},
            "counts": c,
            "perCall": {"F": f_gas, "H": g_h, "Tk": g_tk, "Tlen": g_tlen},
            "parts": {
                "sha256F": rnd(f_part),
                "sha512Compressions": rnd(compressions),
                "sha512AroundCompressions": rnd(sha512_total - compressions),
                "sha256HT": 0 if p.wide else ht_part,
                "other": rnd(other),
            },
            "sha512SharePercent": tenths(compressions * 100 / call),
            "remainderPerExpectedF": tenths(other / c["f"]["expected"]),
            "_other": other,
            "_step": other / c["f"]["expected"],
            "_perByte": Fraction(tx - call - TX_BASE, payload),
            "_sha512Total": sha512_total,
            "_htPart": ht_part,
        }
        if p.wide:
            ctx = {x["id"]: int(x["contextBytes"]) for x in sealed_inputs["rows"] if x["parameterSet"] == name}
            n_cases, slope = message_slope(p.n, s_row["cases"], ctx)
            row["messageSlope"] = {"cases": n_cases, "gasPerBlock": rnd(slope)}
        decomposition.append(row)
    measured = {r["parameterSet"]: r for r in decomposition}
    if sorted(measured) != sorted(prim):
        raise AnalysisError("the sealed package and the primitives cover different sets")
    m_prime = decomposition[0]["mPrimeBytes"]
    if any(r["mPrimeBytes"] != m_prime for r in decomposition):
        raise AnalysisError("the sets were measured on messages of different sizes")
    step_all = (min(r["_step"] for r in decomposition), max(r["_step"] for r in decomposition))
    byte_all = (min(r["_perByte"] for r in decomposition), max(r["_perByte"] for r in decomposition))

    # ------------------------------------------------------------ a check of the counting model, out of sample
    # Each measured transaction is predicted from its hash calls and from remainders taken over the OTHER five sets.
    # This tests the counting on sets of the FIPS 205 shape only; it says nothing about a set with another shape.
    check = []
    for row in decomposition:
        others = [r for r in decomposition if r is not row]
        hashes = row["_sha512Total"] if row["wide"] else row["_htPart"]
        base = hashes + row["counts"]["f"]["expected"] * f_gas + TX_BASE
        low = (
            base
            + row["counts"]["f"]["expected"] * min(r["_step"] for r in others)
            + row["payloadBytes"] * min(r["_perByte"] for r in others)
        )
        high = (
            base
            + row["counts"]["f"]["expected"] * max(r["_step"] for r in others)
            + row["payloadBytes"] * max(r["_perByte"] for r in others)
        )
        tx = row["measured"]["transactionGas"]
        miss = max(Fraction(0), low - tx, tx - high)
        check.append(
            {
                "parameterSet": row["parameterSet"],
                "predictedLow": rnd(low),
                "predictedHigh": rnd(high),
                "measured": tx,
                "inside": miss == 0,
                "missPercent": tenths(miss * 100 / tx),
            }
        )

    # ------------------------------------------------------------ what-ifs and projections, every one derived
    def scenario_row(sid: str, low: Fraction | int, high: Fraction | int, *, is_measurement: bool = False) -> dict[str, Any]:
        return {
            "id": sid,
            "isMeasurement": is_measurement,
            "transactionGasLow": rnd(low),
            "transactionGasHigh": rnd(high),
            "verdict": verdict(low, high),
            "percentOfCapLow": tenths(Fraction(low) * 100 / TX_GAS_CAP),
            "percentOfCapHigh": tenths(Fraction(high) * 100 / TX_GAS_CAP),
        }

    projections = []
    for p in sets:
        c = verification_counts(p, m_prime)
        s = c["sha512"]
        out_row: dict[str, Any] = {
            "parameterSet": p.name,
            "source": p.source,
            "category": p.category,
            "wide": p.wide,
            "signatureBytes": p.sig_bytes,
            "measuredHere": p.name in measured,
            "counts": c,
            "scenarios": [],
            "breakEvenGasPerCompression": None,
        }
        if p.name in measured:
            # measured: start from the measured transaction and exchange the cost of the SHA-512 compressions only
            row = measured[p.name]
            tx = row["measured"]["transactionGas"]
            out_row["scenarios"].append(scenario_row("verifier-as-measured", tx, tx, is_measurement=True))
            if p.wide:
                without = tx - s["resumed"] * in_context
                out_row["scenarios"].append(
                    scenario_row(
                        "cheapest-measured-resumed", without + s["resumed"] * other_block[0], without + s["resumed"] * other_block[1]
                    )
                )
                out_row["scenarios"].append(
                    scenario_row(
                        "cheapest-measured-from-scratch",
                        without + s["fromScratch"] * other_block[0],
                        without + s["fromScratch"] * other_block[1],
                    )
                )
                at_sha256 = tx - row["_sha512Total"] + narrow_hash(p, c)
                out_row["scenarios"].append(scenario_row("sha256-price", at_sha256, at_sha256))
                even = in_context - Fraction(tx - TX_GAS_CAP, s["resumed"])
                if tx > TX_GAS_CAP and even >= 0:
                    out_row["breakEvenGasPerCompression"] = {"low": int(even // 1), "high": int(even // 1)}
        else:
            # not measured: priced from its counts; the remainder beyond the hash calls is bounded, not known
            siblings = [r for r in decomposition if by_name[r["parameterSet"]].n == p.n]
            if not siblings:
                raise AnalysisError(f"{p.name}: no measured set with the same n")
            sibling = min(siblings, key=lambda r: by_name[r["parameterSet"]].sig_bytes)
            f_exp: Fraction = c["f"]["expected"]
            payload = p.sig_bytes + p.pk_bytes + m_prime - 2
            common = f_exp * f_gas + TX_BASE
            rest_low = f_exp * step_all[0] + payload * byte_all[0]
            rest_high = max(sibling["_other"], f_exp * step_all[1]) + payload * byte_all[1]
            out_row["remainderBoundedBy"] = sibling["parameterSet"]
            if p.wide:
                # every H and T call has a fixed part; the compressions are priced per block
                calls = c["h"] + 1 + c["t"]["tlenCalls"]
                zero_low, zero_high = common + rest_low + calls * fixed, common + rest_high + calls * fixed
                for sid, blocks, per_block in (
                    ("verifier-as-measured", s["resumed"], (in_context, in_context)),
                    ("cheapest-measured-resumed", s["resumed"], other_block),
                    ("cheapest-measured-from-scratch", s["fromScratch"], other_block),
                ):
                    out_row["scenarios"].append(scenario_row(sid, zero_low + blocks * per_block[0], zero_high + blocks * per_block[1]))
                at_sha256 = narrow_hash(p, c)
                out_row["scenarios"].append(scenario_row("sha256-price", common + rest_low + at_sha256, common + rest_high + at_sha256))
                pessimistic, optimistic = (TX_GAS_CAP - zero_high) // s["resumed"], (TX_GAS_CAP - zero_low) // s["resumed"]
                if pessimistic >= 0:
                    out_row["breakEvenGasPerCompression"] = {"low": int(pessimistic), "high": int(optimistic)}
            else:
                at_sha256 = narrow_hash(p, c)
                out_row["scenarios"].append(
                    scenario_row("verifier-as-measured", common + rest_low + at_sha256, common + rest_high + at_sha256)
                )
        projections.append(out_row)

    def clean(v: Any) -> Any:
        """Drop the exact intermediate values (keys starting with an underscore) and render every number as text."""
        if isinstance(v, dict):
            return {k: clean(x) for k, x in v.items() if not k.startswith("_")}
        if isinstance(v, list | tuple):
            return [clean(x) for x in v]
        if isinstance(v, bool) or v is None or isinstance(v, str):
            return v
        if isinstance(v, int):
            return str(v)
        if isinstance(v, Fraction):
            return str(rnd(v)) if v.denominator == 1 else tenths(v)
        raise AnalysisError(f"unexpected value {v!r}")

    result: dict[str, Any] = clean(
        {
            "schema": ANALYSIS_SCHEMA,
            "inputs": {
                "sealedPackage": {"subject": "evidence/diverse-authorization-01", "manifestIdentity": identity, "vector": VECTOR},
                "evmRecords": {n: _sha512(os.path.join(evm, f"{n}.json")) for n in ("environment", "deployments", "digests", "primitives")},
                "parameterSets": {"sha512": _sha512(params_path), "sources": sources},
            },
            "txGasCap": TX_GAS_CAP,
            "scenarios": list(SCENARIOS),
            "implementations": impls,
            "cheapest": {
                "implementation": cheapest["implementation"],
                "profile": cheapest["profile"],
                "perBlock": rnd(cheapest["_block"]),
                "resumable": cheapest["resumable"],
                "perBlockInContextHigh": rnd(other_block[1]),
            },
            "model": {
                "gasOfF": f_gas,
                "gasOfHNarrow": h_narrow,
                "gasOfHWide": h_wide,
                "hWideOverNarrow": tenths(Fraction(h_wide, h_narrow)),
                "callFit": {"fixed": rnd(fixed), "perBlockInContext": rnd(in_context), "largestDistance": rnd(worst)},
                "perBlockIsolated": rnd(isolated),
                "contextPenalty": rnd(penalty),
                "remainderPerExpectedF": {"min": tenths(step_all[0]), "max": tenths(step_all[1])},
                "transactionGasPerPayloadByte": {"min": tenths(byte_all[0]), "max": tenths(byte_all[1])},
                "messageBytes": m_prime - 2,
            },
            "decomposition": decomposition,
            "outOfSample": check,
            "projections": projections,
        }
    )
    return result
