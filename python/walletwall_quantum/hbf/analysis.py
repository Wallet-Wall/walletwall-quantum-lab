"""Split the sealed SLH-DSA verification measurements by hash function, and derive costs under stated assumptions.

Inputs: the sealed package of diverse authorization 01 (whole verifications, measured), the records of
``evm/src/hbf.mjs`` (single hash calls and whole-message SHA-512, measured) and a parameter file (published tables).
Everything computed here is arithmetic on those: a `measured` field repeats a record, every other figure is derived.

The model of one verification's execution gas:

    F calls * (gas of F + bookkeeping per chain step) + H calls * gas of H + gas of the T calls
    + gas of the message hash (+ one compression of the seed block when the state is resumed)

`bookkeeping per chain step` is what the measured verifications cost beyond their hash calls, divided by their
expected number of F calls; it is taken as a range over the measured sets. A projection is therefore a range, and it
is checked out of sample: each measured set is predicted from the other five.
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
TX_BASE = 21_000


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
        entry: dict[str, Any] = {"implementation": key[0], "profile": key[1], "compiled": d["compiled"]}
        if not d["compiled"]:
            entry.update({"measured": False, "compileError": d["compileError"]})
            out.append(entry)
            continue
        entry.update(
            {
                "runtimeBytes": int(d["runtimeBytes"]),
                "eip170Headroom": int(d["eip170Headroom"]),
                "deployable": int(d["eip170Headroom"]) >= 0,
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
                "_slope": slopes[0],
            }
        )
        out.append(entry)
    return out


def message_slope(n: int, cases: list[dict[str, Any]], context_bytes: dict[str, int]) -> tuple[int, Fraction]:
    """Least-squares gas per SHA-512 block of the message hash, over the well-formed cases of one sealed set."""
    pts = []
    for c in cases:
        if c["wellFormed"] is not True or c["uncapped"]["outcome"] not in ("ACCEPT", "REJECT"):
            continue
        m_prime = int(c["messageBytes"]) + (2 + context_bytes[c["id"]] if c["interface"] == "external" else 0)
        pts.append((sha512_blocks(3 * n + m_prime), int(c["uncapped"]["gas"])))
    if len(pts) < 3 or len({x for x, _ in pts}) < 2:
        raise AnalysisError("too few well-formed cases for a slope")
    count = len(pts)
    sx, sy = sum(x for x, _ in pts), sum(y for _, y in pts)
    sxx, sxy = sum(x * x for x, _ in pts), sum(x * y for x, y in pts)
    return count, Fraction(count * sxy - sx * sy, count * sxx - sx * sx)


def _prim(row: Any, name: str) -> int:
    p = row[name]
    if p.get("linear") is not True or p.get("knownAnswer") is not True:
        raise AnalysisError(f"{row['parameterSet']} {name}: not an exact per-call figure with a checked output")
    return int(p["gas"])


class Model:
    """Per-call costs from the measurement, and the ranges taken from the measured verifications."""

    def __init__(self, f_gas: int, narrow: dict[str, Any], h_overhead: int, vendor_block: Fraction) -> None:
        self.f_gas = f_gas
        self.narrow = narrow
        self.h_overhead = h_overhead
        self.vendor_block = vendor_block
        self.step: tuple[Fraction, Fraction] = (Fraction(0), Fraction(0))
        self.t_overhead: tuple[Fraction, Fraction] = (Fraction(0), Fraction(0))
        self.per_byte: tuple[Fraction, Fraction] = (Fraction(0), Fraction(0))

    def with_ranges(self, rows: list[dict[str, Any]]) -> Model:
        """A copy whose three ranges are taken over `rows` (decomposition rows of measured sets)."""
        m = Model(self.f_gas, self.narrow, self.h_overhead, self.vendor_block)
        steps = [r["_step"] for r in rows]
        bytes_ = [r["_perByte"] for r in rows]
        t_ov = [t for r in rows for t in r["_tOverhead"]]
        if not steps or not t_ov:
            raise AnalysisError("no measured set to take the ranges from")
        m.step = (min(steps), max(steps))
        m.per_byte = (min(bytes_), max(bytes_))
        m.t_overhead = (min(t_ov), max(t_ov))
        return m

    def narrow_t(self, value_bytes: int) -> Fraction:
        """T by the SHA-256 precompile: the line through the two measured sizes furthest apart."""
        (b1, g1), (b2, g2) = self.narrow["t"]
        return Fraction(int(g1)) + Fraction(int(g2) - int(g1), int(b2) - int(b1)) * (value_bytes - int(b1))

    def execution(self, p: ParameterSet, counts: dict[str, Any], scenario: dict[str, Any]) -> tuple[Fraction, Fraction]:
        """Low and high execution gas of one verification under `scenario`."""
        f_exp: Fraction = counts["f"]["expected"]
        base = f_exp * self.f_gas
        low, high = base + f_exp * self.step[0], base + f_exp * self.step[1]
        t = counts["t"]
        if not p.wide or scenario["kind"] == "sha256-price":
            fixed = counts["h"] * self.narrow["h"] + self.narrow_t(t["tkBytes"]) + t["tlenCalls"] * self.narrow_t(t["tlenBytes"])
            return low + fixed, high + fixed
        x: Fraction = scenario["perBlock"]
        s = counts["sha512"]
        if scenario["resumed"]:
            h_blocks, t_blocks, seed = s["hBlocksResumed"], s["tBlocksResumed"], 1
        else:
            h_blocks = counts["h"] * sha512_blocks(150 + 2 * p.n)
            t_blocks = sha512_blocks(150 + t["tkBytes"]) + t["tlenCalls"] * sha512_blocks(150 + t["tlenBytes"])
            seed = 0
        fixed = h_blocks * x + counts["h"] * self.h_overhead + (seed + s["messageBlocks"]) * x
        return low + fixed + t_blocks * (x + self.t_overhead[0]), high + fixed + t_blocks * (x + self.t_overhead[1])

    def transaction(
        self, p: ParameterSet, counts: dict[str, Any], scenario: dict[str, Any], payload_bytes: int
    ) -> tuple[Fraction, Fraction]:
        low, high = self.execution(p, counts, scenario)
        return low + TX_BASE + payload_bytes * self.per_byte[0], high + TX_BASE + payload_bytes * self.per_byte[1]

    def break_even(self, p: ParameterSet, counts: dict[str, Any], payload_bytes: int) -> tuple[int, int] | None:
        """The gas per SHA-512 block at which a resumed-state verification meets the cap: (pessimistic, optimistic)."""
        if not p.wide:
            return None
        zero = {"kind": "sha512", "perBlock": Fraction(0), "resumed": True}
        low0, high0 = self.transaction(p, counts, zero, payload_bytes)
        blocks = counts["sha512"]["resumed"]
        return (max(0, int((TX_GAS_CAP - high0) // blocks)), max(0, int((TX_GAS_CAP - low0) // blocks)))


def verdict(low: Fraction, high: Fraction) -> str:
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
    vendor_block: Fraction = vendor["_slope"]
    costed = [i for i in impls if i.get("perBlock") and i["deployable"]]
    cheapest = min(costed, key=lambda i: (i["perBlock"]["max"], i["implementation"], i["profile"]))

    prim = {r["parameterSet"]: r for r in primitives["rows"]}
    f_gases = {_prim(r, "F") for r in prim.values()}
    if len(f_gases) != 1:
        raise AnalysisError(f"F does not cost the same in every set: {sorted(f_gases)}")
    narrow_rows = [r for r in prim.values() if not r["wide"]]
    wide_rows = [r for r in prim.values() if r["wide"]]
    narrow_h = {_prim(r, "H") for r in narrow_rows}
    wide_h = {_prim(r, "H") for r in wide_rows}
    if len(narrow_h) != 1 or len(wide_h) != 1:
        raise AnalysisError("H does not cost the same in every set of one hash function")
    t_points = sorted({(int(r[t]["valueBytes"]), _prim(r, t)) for r in narrow_rows for t in ("Tk", "Tlen")})
    h_wide = wide_h.pop()
    model = Model(f_gases.pop(), {"h": narrow_h.pop(), "t": (t_points[0], t_points[-1])}, h_wide - rnd(vendor_block), vendor_block)
    if model.h_overhead < 0:
        raise AnalysisError("H costs less than one compression")

    # ------------------------------------------------------------ the measured sets, split by hash function
    decomposition: list[dict[str, Any]] = []
    for s_row in verification["sets"]:
        name = s_row["parameterSet"]
        p = by_name[name]
        if sources[p.source] is not sources["fips205"] or int(s_row["category"]) != p.category:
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
        f_part = c["f"]["expected"] * model.f_gas
        ht_part = c["h"] * g_h + g_tk + p.d * g_tlen
        msg_part = (1 + c["sha512"]["messageBlocks"]) * vendor_block if p.wide else Fraction(0)
        other = call - f_part - ht_part - msg_part
        if other <= 0:
            raise AnalysisError(f"{name}: the hash calls alone exceed the measured verification")
        sha512_part = ht_part + msg_part if p.wide else Fraction(0)
        t_over = []
        if p.wide:
            for t_name, t_bytes in (("Tk", c["t"]["tkBytes"]), ("Tlen", c["t"]["tlenBytes"])):
                blocks = sha512_blocks(22 + t_bytes)
                if int(r[t_name]["sha512Blocks"]) != blocks:
                    raise AnalysisError(f"{name} {t_name}: block count")
                t_over.append(Fraction(_prim(r, t_name), blocks) - vendor_block)
        row: dict[str, Any] = {
            "parameterSet": name,
            "category": p.category,
            "wide": p.wide,
            "mPrimeBytes": m_prime,
            "payloadBytes": payload,
            "measured": {"forwardedCallGas": call, "transactionGas": tx, "fitsCap": tx <= TX_GAS_CAP},
            "counts": c,
            "perCall": {"F": model.f_gas, "H": g_h, "Tk": g_tk, "Tlen": g_tlen},
            "parts": {"sha256F": rnd(f_part), "sha512": rnd(sha512_part), "sha256HT": 0 if p.wide else ht_part, "other": rnd(other)},
            "sha512SharePercent": tenths(sha512_part * 100 / call),
            "otherPerChainStep": tenths(other / c["f"]["expected"]),
            "_step": other / c["f"]["expected"],
            "_perByte": Fraction(tx - call - TX_BASE, payload),
            "_tOverhead": t_over,
        }
        if p.wide:
            ctx = {x["id"]: int(x["contextBytes"]) for x in sealed_inputs["rows"] if x["parameterSet"] == name}
            n_cases, slope = message_slope(p.n, s_row["cases"], ctx)
            row["messageSlope"] = {"cases": n_cases, "gasPerBlock": rnd(slope)}
        decomposition.append(row)
    measured_names = [r["parameterSet"] for r in decomposition]
    if sorted(measured_names) != sorted(prim):
        raise AnalysisError("the sealed package and the primitives cover different sets")
    full = model.with_ranges([r for r in decomposition if r["wide"]] or decomposition)
    full.step = (min(r["_step"] for r in decomposition), max(r["_step"] for r in decomposition))
    full.per_byte = (min(r["_perByte"] for r in decomposition), max(r["_perByte"] for r in decomposition))

    # ------------------------------------------------------------ out-of-sample check of the model
    as_measured = {"kind": "sha512", "perBlock": vendor_block, "resumed": True}
    check = []
    for row in decomposition:
        others = [r for r in decomposition if r is not row]
        m = model.with_ranges([r for r in others if r["wide"]])
        m.step = (min(r["_step"] for r in others), max(r["_step"] for r in others))
        m.per_byte = (min(r["_perByte"] for r in others), max(r["_perByte"] for r in others))
        low, high = m.transaction(by_name[row["parameterSet"]], row["counts"], as_measured, row["payloadBytes"])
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

    # ------------------------------------------------------------ projections, every one derived
    scenarios: list[dict[str, Any]] = [
        {"id": "verifier-as-measured", "kind": "sha512", "perBlock": vendor_block, "resumed": True, "published": True},
        {"id": "cheapest-measured-resumed", "kind": "sha512", "perBlock": cheapest["_slope"], "resumed": True, "published": False},
        {"id": "cheapest-measured-from-scratch", "kind": "sha512", "perBlock": cheapest["_slope"], "resumed": False, "published": False},
        {"id": "sha256-price", "kind": "sha256-price", "published": False},
    ]
    ref = decomposition[0]
    msg_bytes, ctx_bytes = ref["mPrimeBytes"] - 2, 0
    for row in decomposition:  # every measured set used the same vector: one message and context size
        if row["mPrimeBytes"] != ref["mPrimeBytes"]:
            raise AnalysisError("the sets were measured on messages of different sizes")
    projections = []
    for p in sets:
        counts = verification_counts(p, ref["mPrimeBytes"])
        payload = p.sig_bytes + p.pk_bytes + msg_bytes + ctx_bytes
        out_row: dict[str, Any] = {
            "parameterSet": p.name,
            "source": p.source,
            "category": p.category,
            "wide": p.wide,
            "signatureBytes": p.sig_bytes,
            "measuredHere": p.name in measured_names,
            "counts": counts,
            "scenarios": [],
        }
        be = full.break_even(p, counts, payload)
        if be is not None:
            out_row["breakEvenGasPerBlock"] = {"pessimistic": be[0], "optimistic": be[1]}
        for sc in scenarios:
            if not p.wide and sc["id"] != "verifier-as-measured":
                continue
            low, high = full.transaction(p, counts, sc, payload)
            out_row["scenarios"].append(
                {
                    "id": sc["id"],
                    "transactionGasLow": rnd(low),
                    "transactionGasHigh": rnd(high),
                    "verdict": verdict(low, high),
                    "percentOfCapLow": tenths(low * 100 / TX_GAS_CAP),
                    "percentOfCapHigh": tenths(high * 100 / TX_GAS_CAP),
                }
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
            "implementations": impls,
            "cheapest": {
                "implementation": cheapest["implementation"],
                "profile": cheapest["profile"],
                "perBlock": cheapest["perBlock"]["max"],
            },
            "model": {
                "gasOfF": model.f_gas,
                "gasOfHNarrow": model.narrow["h"],
                "gasOfHWide": h_wide,
                "hOverhead": model.h_overhead,
                "vendorPerBlock": rnd(vendor_block),
                "hWideOverNarrow": tenths(Fraction(h_wide, model.narrow["h"])),
                "bookkeepingPerChainStep": {"min": tenths(full.step[0]), "max": tenths(full.step[1])},
                "tOverheadPerBlock": {"min": tenths(full.t_overhead[0]), "max": tenths(full.t_overhead[1])},
                "transactionGasPerPayloadByte": {"min": tenths(full.per_byte[0]), "max": tenths(full.per_byte[1])},
                "messageBytes": msg_bytes + ctx_bytes,
            },
            "decomposition": decomposition,
            "outOfSample": check,
            "projections": projections,
        }
    )
    return result
