"""Read the measured LMS and HSS verification records and derive what follows from them.

Inputs: the records of ``evm/src/shf.mjs`` (a published verifier measured on a simulated EVM), the synthetic vectors
those records were measured on, a parameter file (published tables) and a file of figures the verifier's authors
published. Everything computed here is arithmetic on those: a `measured` field repeats a record, a `published` field
repeats a claim that was read, every other figure is derived by the rule stated next to it.

Four things are kept apart.

1. A relation is fitted only where a reading is left over to test it on, and it is called exact only if every reading
   it was fitted on lies on it to the gas unit. The gas of one verification is then a fixed part for the tree height,
   a part per hash-chain step and a part per level of the authentication path that puts the sibling on the left.
   A figure the relation gives at a number of steps is derived from the measurement; it is not a reading.
2. A height that was measured is never extrapolated. A height that was not is derived from the measured heights of
   the same contract and digest length, and labelled as derived.
3. A published figure is compared with the relation, never fitted to. Where the authors published single readings,
   the relation is solved for whole numbers of steps: a reading that is one of theirs has such a solution.
4. What two signatures under one leaf reveal is counted, not used: the count is of message digests whose signature
   could be assembled from the two, and nothing is assembled.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
from fractions import Fraction
from typing import Any

from . import ANALYSIS_SCHEMA, SCHEMA, TX_BASE, TX_GAS_CAP, VECTORS_SCHEMA, WARM_DISCOUNT
from .counts import (
    LMS_TYPES,
    XmssSet,
    digits_of,
    forward_fraction,
    hss_signature_bytes,
    lms_digest,
    lms_levels,
    lms_public_key_bytes,
    lms_verification_calls,
    load,
    ots_shape,
    step_stats,
    steps_of,
    xmss_verification_calls,
)

CLAIMS_SCHEMA = SCHEMA + "published-claims.v1"
RECORDS = ("environment", "deployments", "inputs", "entry", "probe", "transactions", "interface", "gaslimits")
REFERENCE_PROFILE = "published"
"""The build the verifier's authors state: every table is given for it, and the other builds are compared with it."""
SHA256_CALL = 100
"""EIP-2929: one call of a precompile, which is always warm."""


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


def decimal(x: Fraction | int, digits: int) -> str:
    """A ratio as a decimal string with `digits` fraction digits, round half away from zero."""
    f = Fraction(x)
    sign = "-" if f < 0 else ""
    scaled = rnd(abs(f) * 10**digits)
    whole, frac = divmod(scaled, 10**digits)
    return f"{sign}{whole}.{frac:0{digits}d}" if digits else f"{sign}{whole}"


def percent(part: Fraction | int, whole: Fraction | int, digits: int = 1) -> str:
    return decimal(Fraction(part) * 100 / Fraction(whole), digits)


def number_free(value: Any) -> Any:
    """The laboratory's record convention: every whole number as its decimal string; anything else unchanged."""
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return str(value)
    if isinstance(value, list | tuple):
        return [number_free(v) for v in value]
    if isinstance(value, dict):
        return {k: number_free(v) for k, v in value.items()}
    if isinstance(value, float | Fraction):
        raise AnalysisError("a record holds whole numbers and strings only")
    return value


def sha256_gas(length: int) -> int:
    """The price of the SHA-256 precompile for `length` bytes: 60 plus 12 per 32-byte word."""
    return 60 + 12 * (-(-length // 32))


def solve_least_squares(rows: list[tuple[list[int], int]]) -> list[Fraction] | None:
    """The coefficients b that minimise the squared residuals of y = x . b, exactly; None if the readings leave them open."""
    k = len(rows[0][0])
    a = [[Fraction(0)] * (k + 1) for _ in range(k)]
    for x, y in rows:
        for i in range(k):
            for j in range(k):
                a[i][j] += x[i] * x[j]
            a[i][k] += x[i] * y
    for col in range(k):
        pivot = next((r for r in range(col, k) if a[r][col] != 0), None)
        if pivot is None:
            return None
        a[col], a[pivot] = a[pivot], a[col]
        inverse = 1 / a[col][col]
        a[col] = [v * inverse for v in a[col]]
        for r in range(k):
            if r != col and a[r][col] != 0:
                factor = a[r][col]
                a[r] = [v - factor * w for v, w in zip(a[r], a[col], strict=True)]
    return [a[i][k] for i in range(k)]


class Relation:
    """gas = sum of named coefficients times named quantities, fitted on readings with at least one to spare."""

    def __init__(self, names: list[str], rows: list[tuple[list[int], int]]) -> None:
        self.names = names
        self.readings = len(rows)
        self.beta: list[Fraction] | None = solve_least_squares(rows) if len(rows) > len(names) else None
        self.max_residual = Fraction(0)
        if self.beta is not None:
            residuals = [abs(Fraction(y) - sum((c * v for c, v in zip(self.beta, x, strict=True)), Fraction(0))) for x, y in rows]
            self.max_residual = max(residuals)

    @property
    def fitted(self) -> bool:
        return self.beta is not None

    @property
    def exact(self) -> bool:
        return self.beta is not None and self.max_residual == 0

    def coefficient(self, name: str) -> Fraction:
        if self.beta is None:
            raise AnalysisError("the relation was not fitted")
        return self.beta[self.names.index(name)]

    def describe(self) -> dict[str, Any]:
        out: dict[str, Any] = {"readings": self.readings, "unknowns": len(self.names), "fitted": self.fitted}
        if self.beta is not None:
            whole = all(b.denominator == 1 for b in self.beta)
            out.update(
                {
                    "exact": self.exact,
                    "maxResidual": decimal(self.max_residual, 0 if self.max_residual.denominator == 1 else 1),
                    "coefficients": {n: (int(b) if whole else decimal(b, 3)) for n, b in zip(self.names, self.beta, strict=True)},
                }
            )
        return out


def lms_relation(readings: list[dict[str, int]]) -> Relation:
    """One height-specific fixed part, a part per chain step and a part per right turn, over readings of one (n, w)."""
    heights = sorted({r["h"] for r in readings})
    names = [f"fixedH{h}" for h in heights] + ["perStep", "perRightTurn"]
    rows = [([1 if r["h"] == h else 0 for h in heights] + [r["steps"], r["rightTurns"]], r["gas"]) for r in readings]
    return Relation(names, rows)


def whole_solutions(relation: Relation, h: int, target: int, achievable: frozenset[int]) -> list[dict[str, int]]:
    """Every (steps, right turns) at which an exact relation gives `target`, with the steps a count some digest
    produces and the right turns a count a path of height h can have."""
    fixed, per_step, per_turn = relation.coefficient(f"fixedH{h}"), relation.coefficient("perStep"), relation.coefficient("perRightTurn")
    out = []
    for turns in range(h + 1):
        rest = target - fixed - per_turn * turns
        steps = rest / per_step
        if steps.denominator == 1 and int(steps) in achievable:
            out.append({"steps": int(steps), "rightTurns": turns})
    return out


def possible_readings(relation: Relation, h: int, achievable: frozenset[int]) -> set[int]:
    """Every gas figure the relation gives as a cold or a warm reading, at every achievable step count and right turn."""
    fixed, per_step, per_turn = relation.coefficient(f"fixedH{h}"), relation.coefficient("perStep"), relation.coefficient("perRightTurn")
    if any(c.denominator != 1 for c in (fixed, per_step, per_turn)):
        raise AnalysisError("the relation's parts are not whole numbers of gas")
    return {int(fixed + per_step * s + per_turn * t) - shift for s in achievable for t in range(h + 1) for shift in (0, WARM_DISCOUNT)}


def step_gaps(achievable: frozenset[int]) -> tuple[int, list[int]]:
    """The spacing every achievable step count keeps from the least one, and the counts on that spacing, between the
    least and the most, that no digest produces (for w = 4: multiples of 15, and three or two of them missing)."""
    least = min(achievable)
    spacing = math.gcd(*(s - least for s in achievable)) or 1
    return spacing, [s for s in range(least, max(achievable) + 1, spacing) if s not in achievable]


def chance_of_a_whole_solution(relation: Relation, h: int, achievable: frozenset[int]) -> Fraction:
    """For a whole number drawn at random between the least and the most possible reading, cold or warm: the chance
    that it is one of the possible readings."""
    values = possible_readings(relation, h, achievable)
    return Fraction(len(values), max(values) - min(values) + 1)


SAMPLE_PAIRS = 65
SAMPLE_LABEL = "walletwall.quantum-lab/stateful-hash-feasibility-01/digest-pair/"


def exposure_bits(digit_lists: list[list[int]], shape: Any) -> Fraction:
    """x, to one decimal (half up), such that the digests the signatures reveal are one in 2^x of all digests."""
    share = forward_fraction(digit_lists, shape)
    if share.numerator == 0:
        raise AnalysisError("signatures reveal at least their own digests")
    return Fraction(rnd(Fraction(math.log2(share.denominator) - math.log2(share.numerator)) * 10), 10)


def exposure_sample(n: int, w: int, pairs: int = SAMPLE_PAIRS) -> dict[str, Any]:
    """The same count for `pairs` pairs of digests derived from a public label: how much it varies from pair to pair.
    A sample, not a bound: the digests are pseudo-random bytes, as a signer's randomized digests are."""
    if pairs % 2 == 0:
        raise AnalysisError("an odd number of pairs has a middle value")
    shape = ots_shape(n, w)
    values = []
    for i in range(pairs):
        a, b = (hashlib.sha512(f"{SAMPLE_LABEL}{n}/{w}/{i}/{side}".encode("ascii")).digest()[:n] for side in ("a", "b"))
        values.append(exposure_bits([digits_of(a, shape), digits_of(b, shape)], shape))
    values.sort()
    return {
        "n": n,
        "w": w,
        "pairs": pairs,
        "least": decimal(values[0], 1),
        "median": decimal(values[pairs // 2], 1),
        "most": decimal(values[-1], 1),
    }


def memory_word_fit(points: list[tuple[int, int]]) -> dict[str, Any]:
    """Whether a difference that varies by a unit of gas with the input length is the quadratic part of the EVM's
    memory cost for one more word: difference = constant + floor((a + 1)^2 / 512) - floor(a^2 / 512), with a the
    input's 32-byte words plus a fixed number of words already in use. `points` are (input bytes, difference)."""
    fits = []
    for offset in range(0, 33):
        constants = {
            d - (((-(-length // 32) + offset + 1) ** 2) // 512 - ((-(-length // 32) + offset) ** 2) // 512) for length, d in points
        }
        if len(constants) == 1:
            fits.append({"wordsInUseBeforeTheInput": offset, "constant": constants.pop()})
    distinct = sorted({d for _, d in points})
    out: dict[str, Any] = {
        "inputLengths": len({length for length, _ in points}),
        "distinct": distinct,
        "explainedByOneWordOfMemory": len(fits) == 1 and len(distinct) > 1,
    }
    if out["explainedByOneWordOfMemory"]:
        out.update(fits[0])
    return out


def analyze(evm: str, vectors_path: str, params_path: str, claims_path: str) -> dict[str, Any]:
    R = {name: _load(evm, f"{name}.json") for name in RECORDS}
    for name in RECORDS:
        if R[name].get("schema") != f"{SCHEMA}{name}.v1":
            raise AnalysisError(f"{name}.json: schema {R[name].get('schema')!r}")
    vectors = _load(vectors_path)
    if vectors.get("schema") != VECTORS_SCHEMA:
        raise AnalysisError(f"{vectors_path}: schema {vectors.get('schema')!r}")
    if _sha512(vectors_path) != R["environment"]["vectors"]["sha512"]:
        raise AnalysisError("the vectors are not the ones the records were measured on")
    claims = _load(claims_path)
    if claims.get("schema") != CLAIMS_SCHEMA:
        raise AnalysisError(f"{claims_path}: schema {claims.get('schema')!r}")
    params_doc, lms_sets, xmss_sets = load(params_path)
    del params_doc
    inputs: dict[str, dict[str, Any]] = {r["id"]: r for r in R["inputs"]["rows"]}
    keys: dict[str, dict[str, Any]] = {k["id"]: k for k in R["inputs"]["keys"]}
    profiles = [p["id"] for p in R["environment"]["profiles"]]
    contracts = {c["id"]: c for c in R["environment"]["contracts"]}
    entry_contracts = [c for c in contracts if contracts[c]["entry"]]
    if REFERENCE_PROFILE not in profiles:
        raise AnalysisError("the records lack the build the authors state")

    # ------------------------------------------------------------------ every level, read a second time from the bytes
    recount = 0
    for v in vectors["vectors"]:
        if v["role"] == "negative":
            continue
        levels = lms_levels(v["kind"], bytes.fromhex(v["publicKey"]), bytes.fromhex(v["signature"]), bytes.fromhex(v["message"]))
        recorded = inputs[v["id"]]["levels"]
        if len(levels) != len(recorded):
            raise AnalysisError(f"{v['id']}: the levels counted here differ from the record's")
        for (pk, sig, message), level in zip(levels, recorded, strict=True):
            digest, shape = lms_digest(pk, sig, message)
            leaf = int.from_bytes(sig[0:4], "big")
            _, height = LMS_TYPES[int.from_bytes(sig[8 + shape.n + shape.p * shape.n : 12 + shape.n + shape.p * shape.n], "big")]
            here = {
                "n": shape.n,
                "w": shape.w,
                "p": shape.p,
                "h": height,
                "q": leaf,
                "steps": steps_of(digest, shape),
                "rightTurns": bin(leaf & ((1 << height) - 1)).count("1"),
            }
            if level["digest"] != digest.hex() or any(int(level[k]) != value for k, value in here.items()):
                raise AnalysisError(f"{v['id']}: the steps counted here differ from the record's")
        recount += 1

    # ------------------------------------------------------------------ builds
    builds = []
    code = {(d["contract"], d["profile"]): d.get("runtimeSansCborSha256") for d in R["deployments"]["rows"]}
    for d in R["deployments"]["rows"]:
        row: dict[str, Any] = {
            "contract": d["contract"],
            "name": d["name"],
            "origin": d["origin"],
            "profile": d["profile"],
            "compiler": d["compiler"],
            "compiled": d["compiled"],
        }
        if d["compiled"]:
            row.update(
                {
                    "runtimeBytes": int(d["runtimeBytes"]),
                    "eip170Headroom": int(d["eip170Headroom"]),
                    "creationBytes": int(d["creationBytes"]),
                    "deployGas": int(d["networks"]["capped"]["deployGas"]),
                    "sameCodeAsReferenceBuild": code[(d["contract"], d["profile"])] == code.get((d["contract"], REFERENCE_PROFILE)),
                }
            )
        else:
            row["compileError"] = d["compileError"]
        builds.append(row)
    compiled_profiles = sorted({d["profile"] for d in R["deployments"]["rows"] if d["compiled"] and d["contract"] in entry_contracts})

    # ------------------------------------------------------------------ readings of the published entry point
    def facts(vector_id: str) -> dict[str, Any]:
        return inputs[vector_id]

    entry: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for r in R["entry"]["rows"]:
        entry.setdefault((r["contract"], r["profile"]), []).append(r)
    relations: dict[tuple[str, str, int, int], Relation] = {}
    relation_rows = []
    warm_checked = 0
    for (contract, profile), rows in sorted(entry.items()):
        groups: dict[tuple[int, int], list[dict[str, int]]] = {}
        for r in rows:
            if ("gas" in r) != (r["outcome"] == "ACCEPT") or ("warmGas" in r) != ("gas" in r):
                raise AnalysisError(f"{r['vector']} on {contract}/{profile}: a gas figure without an accepted signature, or the reverse")
            if "gas" not in r:
                continue
            # every accepted signature, of any kind: the warm reading is exactly the EIP-2929 difference below the cold one
            if int(r["gas"]) - int(r["warmGas"]) != WARM_DISCOUNT:
                raise AnalysisError(
                    f"{r['vector']} on {contract}/{profile}: the warm reading is not {WARM_DISCOUNT} gas below the cold one"
                )
            warm_checked += 1
            f = facts(r["vector"])
            if f["kind"] != "lms" or f["role"] not in ("valid", "reuse"):
                continue
            level = f["levels"][0]
            groups.setdefault((int(level["n"]), int(level["w"])), []).append(
                {"h": int(level["h"]), "steps": int(level["steps"]), "rightTurns": int(level["rightTurns"]), "gas": int(r["gas"])}
            )
        for (n, w), readings in sorted(groups.items()):
            rel = lms_relation(readings)
            relations[(contract, profile, n, w)] = rel
            heights = sorted({x["h"] for x in readings})
            turns = {
                str(h): [min(x["rightTurns"] for x in readings if x["h"] == h), max(x["rightTurns"] for x in readings if x["h"] == h)]
                for h in heights
            }
            relation_rows.append(
                {
                    "contract": contract,
                    "profile": profile,
                    "n": n,
                    "w": w,
                    "heights": heights,
                    "rightTurnsMeasured": turns,
                    **rel.describe(),
                }
            )

    def fixed_for(contract: str, profile: str, n: int, w: int, h: int) -> tuple[Fraction, str] | None:
        """The fixed part for a height: measured, or derived from the measured heights of w = 4 and labelled so.

        The rule for an unmeasured height: the increments of the fixed part per five levels, as measured for w = 4 at
        heights 5, 10 and 15, are continued with their change kept constant (it is 0 or 1 gas). For another w the rule
        is used only if its own measured increment from height 5 to 10 is exactly that of w = 4.
        """
        rel = relations.get((contract, profile, n, w))
        if rel is None or not rel.exact:
            return None
        if f"fixedH{h}" in rel.names:
            return rel.coefficient(f"fixedH{h}"), "measured"
        base = relations.get((contract, profile, n, 4))
        if base is None or not base.exact or not all(f"fixedH{x}" in base.names for x in (5, 10, 15)):
            return None
        if not all(f"fixedH{x}" in rel.names for x in (5, 10)):
            return None
        first = base.coefficient("fixedH10") - base.coefficient("fixedH5")
        second = base.coefficient("fixedH15") - base.coefficient("fixedH10")
        if rel.coefficient("fixedH10") - rel.coefficient("fixedH5") != first:
            return None  # five more levels do not cost this w what they cost w = 4: nothing to extrapolate with
        bend = second - first
        steps_up = {15: second, 20: 2 * second + bend, 25: 3 * second + 3 * bend}
        return rel.coefficient("fixedH10") + steps_up[h], "derived"

    transactions = {(t["contract"], t["profile"], t["vector"]): t for t in R["transactions"]["rows"]}
    if any(t["floorBinds"] is not False for t in transactions.values()):
        raise AnalysisError("a transaction sits on the calldata floor: its execution gas cannot be read off the receipt")
    # what the authors' Meter reads beyond the execution gas of a transaction sent straight to the verifier
    overhead: dict[tuple[str, str], list[tuple[int, int]]] = {}
    for (contract, profile, vector_id), tx in transactions.items():
        reading = next(int(r["gas"]) for r in entry[(contract, profile)] if r["vector"] == vector_id)
        overhead.setdefault((contract, profile), []).append((int(tx["calldata"]["bytes"]), reading - int(tx["executionGas"])))
    call_overhead = [{"contract": c, "profile": p, "transactions": len(v), **memory_word_fit(v)} for (c, p), v in sorted(overhead.items())]

    stats = {(n, w): step_stats(n, w) for n in (24, 32) for w in (1, 2, 4, 8)}
    set_rows = []
    for p in lms_sets:
        st = stats[(p.n, p.w)]
        for contract in entry_contracts:
            for profile in profiles:
                known = relations.get((contract, profile, p.n, p.w))
                found = fixed_for(contract, profile, p.n, p.w, p.h)
                if known is None or found is None:
                    continue
                rel = known
                fixed, label = found
                per_step, per_turn = rel.coefficient("perStep"), rel.coefficient("perRightTurn")
                turn_low, turn_high = (p.h, 0) if per_turn < 0 else (0, p.h)
                row = {
                    "set": p.name, "category": p.category, "n": p.n, "w": p.w, "h": p.h, "contract": contract, "profile": profile, "height": label,
                    "signatures": p.signatures, "publicKeyBytes": p.pk_bytes, "signatureBytes": p.sig_bytes,
                    "steps": {"min": st.minimum, "mean": decimal(st.mean, 1), "tail32": st.upper_tail["2^-32"], "max": st.maximum},
                    "relationGas": {
                        "min": rnd(fixed + per_step * st.minimum + per_turn * turn_low),
                        "mean": rnd(fixed + per_step * st.mean + per_turn * Fraction(p.h, 2)),
                        "tail32": rnd(fixed + per_step * st.upper_tail["2^-32"] + per_turn * turn_high),
                        "max": rnd(fixed + per_step * st.maximum + per_turn * turn_high),
                    },
                }  # fmt: skip
                if label == "measured":
                    own = [
                        (int(facts(r["vector"])["levels"][0]["steps"]), int(r["gas"]))
                        for r in entry[(contract, profile)]
                        if "gas" in r and facts(r["vector"])["key"] == f"n{p.n}-w{p.w}-h{p.h}" and facts(r["vector"])["kind"] == "lms"
                    ]
                    row["measured"] = {
                        "readings": len(own),
                        "gasMin": min(g for _, g in own),
                        "gasMax": max(g for _, g in own),
                        "stepsMin": min(s for s, _ in own),
                        "stepsMax": max(s for s, _ in own),
                    }
                    key_tx = [
                        t
                        for (c, pr, vid), t in transactions.items()
                        if (c, pr) == (contract, profile) and facts(vid)["key"] == f"n{p.n}-w{p.w}-h{p.h}" and facts(vid)["kind"] == "lms"
                    ]
                    tx = min(key_tx, key=lambda t: t["vector"])
                    level = facts(tx["vector"])["levels"][0]
                    standard = int(tx["calldata"]["standard"])
                    at_max = int(tx["gasUsed"]) + rnd(
                        per_step * (st.maximum - int(level["steps"])) + per_turn * (turn_high - int(level["rightTurns"]))
                    )
                    row["transaction"] = {
                        "vector": tx["vector"], "transactions": len(key_tx), "steps": int(level["steps"]), "inputBytes": int(tx["calldata"]["bytes"]), "gasUsed": int(tx["gasUsed"]),
                        "executionGas": int(tx["executionGas"]), "calldataGas": standard - TX_BASE,
                        "atMaxSteps": at_max, "atMaxStepsShareOfCap": percent(at_max, TX_GAS_CAP),
                    }  # fmt: skip
                set_rows.append(row)

    # ------------------------------------------------------------------ what the authors published, against the relation
    by_name = {p.name: p for p in lms_sets}
    reproduction: dict[str, Any] = {"regressions": [], "readings": [], "hss": []}
    for claim in claims["regressions"]:
        p = by_name[claim["set"]]
        known = relations.get((claim["contract"], REFERENCE_PROFILE, p.n, p.w))
        if known is None or not known.exact:
            raise AnalysisError(f"no exact relation to compare {claim['id']} with")
        rel = known
        fixed, per_step, per_turn = rel.coefficient(f"fixedH{p.h}"), rel.coefficient("perStep"), rel.coefficient("perRightTurn")
        slope, intercept = Fraction(claim["perStep"]), Fraction(claim["intercept"])
        points = []
        for steps in (int(claim["stepsMin"]), int(claim["stepsMax"]), int(claim["worstSteps"])):
            published = intercept + slope * steps
            low, high = sorted((fixed + per_step * steps + per_turn * p.h, fixed + per_step * steps))
            points.append(
                {
                    "steps": steps, "published": rnd(published), "relationColdLow": rnd(low), "relationColdHigh": rnd(high),
                    "relationWarmLow": rnd(low) - WARM_DISCOUNT, "relationWarmHigh": rnd(high) - WARM_DISCOUNT,
                    "publishedOverColdHighPercent": percent(published - high, high, 2),
                    "publishedOverWarmHighPercent": percent(published - (high - WARM_DISCOUNT), high - WARM_DISCOUNT, 2),
                }
            )  # fmt: skip
        reproduction["regressions"].append(
            {
                "id": claim["id"], "source": claim["source"], "contract": claim["contract"], "set": claim["set"],
                "published": {k: claim[k] for k in ("samples", "stepsMin", "stepsMax", "perStep", "intercept", "worstSteps", "worstGas", "meanGas", "maxAbsResidual") if k in claim}
                | ({"rSquared": claim["rSquared"]} if "rSquared" in claim else {}),
                "measured": {"fixedCold": int(fixed), "fixedWarm": int(fixed) - WARM_DISCOUNT, "perStep": int(per_step), "perRightTurn": int(per_turn), "exact": rel.exact, "readings": rel.readings},
                "points": points,
            }
        )  # fmt: skip
    for claim in claims["readings"]:
        p = by_name[claim["set"]]
        known = relations.get((claim["contract"], REFERENCE_PROFILE, p.n, p.w))
        if known is None or not known.exact or f"fixedH{p.h}" not in known.names:
            raise AnalysisError(f"no exact relation to compare {claim['id']} with")
        rel = known
        st = stats[(p.n, p.w)]
        within = (int(claim["stepsWithin"][0]), int(claim["stepsWithin"][1])) if "stepsWithin" in claim else None
        # every whole solution at a step count some digest produces; the authors' own step range, where they give
        # one, only marks which of them lie inside it and never removes one
        solutions = []
        for access, shift in (("cold", 0), ("warm", WARM_DISCOUNT)):
            for s in whole_solutions(rel, p.h, int(claim["gas"]) + shift, st.achievable):
                item: dict[str, Any] = {"access": access, **s}
                if within is not None:
                    item["insidePublishedSteps"] = within[0] <= s["steps"] <= within[1]
                solutions.append(item)
        chance = chance_of_a_whole_solution(rel, p.h, st.achievable)
        reproduction["readings"].append(
            {
                "id": claim["id"], "source": claim["source"], "contract": claim["contract"], "set": claim["set"], "statistic": claim["statistic"],
                "gas": int(claim["gas"]),
                "achievableSteps": {"count": len(st.achievable), "min": st.minimum, "max": st.maximum, "spacing": step_gaps(st.achievable)[0], "missing": step_gaps(st.achievable)[1]},
                **({"publishedSteps": list(within)} if within else {}), "solutions": solutions,
                "chanceForAnArbitraryFigure": f"{chance.numerator}/{chance.denominator}", "chanceAboutOneIn": rnd(1 / chance),
            }
        )  # fmt: skip

    later = claims.get("laterRegression")
    if later is not None:
        p = by_name[later["set"]]
        # the change log names no contract: every exact relation of the same n and w is given, so that the reader sees
        # which of them the published part per step equals
        later_per_step: dict[str, int] = {}
        for contract, profile, n, w in sorted(relations):
            rel = relations[(contract, profile, n, w)]
            if profile == REFERENCE_PROFILE and (n, w) == (p.n, p.w) and rel.exact:
                later_per_step[contract] = int(rel.coefficient("perStep"))
        if not later_per_step:
            raise AnalysisError("no exact relation to compare the later regression with")
        reproduction["later"] = {
            "id": later["id"], "source": later["source"], "set": later["set"], "setAsStated": later["setAsStated"],
            "published": {"perStep": later["perStep"], "residualMin": int(later["residualMin"]), "residualMax": int(later["residualMax"]), "meanSteps": later["meanSteps"]},
            "measuredPerStep": later_per_step, "exactMeanSteps": decimal(stats[(p.n, p.w)].mean, 1),
        }  # fmt: skip
    if "laterVectors" in claims:
        reproduction["laterVectors"] = {"source": claims["laterVectors"]["source"], "statement": claims["laterVectors"]["statement"]}

    # ------------------------------------------------------------------ the verification function on whole messages
    probe: dict[str, list[dict[str, Any]]] = {}
    for r in R["probe"]["rows"]:
        if ("gas" in r) != (r["outcome"] == "ACCEPT"):
            raise AnalysisError(f"{r['vector']} on the probe: a gas figure without an accepted signature, or the reverse")
        probe.setdefault(r["profile"], []).append(r)
    whole_message = []
    lengths = []
    for profile, rows in sorted(probe.items()):
        groups32: dict[tuple[int, int], list[dict[str, int]]] = {}
        for r in rows:
            f = facts(r["vector"])
            if "gas" not in r or f["role"] not in ("valid", "reuse") or int(r["messageBytes"]) != 32:
                continue
            level = f["levels"][0]
            groups32.setdefault((int(level["n"]), int(level["w"])), []).append(
                {"h": int(level["h"]), "steps": int(level["steps"]), "rightTurns": int(level["rightTurns"]), "gas": int(r["gas"])}
            )
        probe_relations = {key: lms_relation(readings) for key, readings in groups32.items()}
        for (n, w), rel in sorted(probe_relations.items()):
            row = {"profile": profile, "n": n, "w": w, **rel.describe()}
            via = relations.get(("v3", profile, n, w))
            if rel.exact and via is not None and via.exact:
                # the same source compiled into two contracts: the differences are the compiler's, and are reported
                row["entryPointOverProbe"] = {
                    "fixed": {
                        name[6:]: int(via.coefficient(name) - rel.coefficient(name))
                        for name in rel.names
                        if name.startswith("fixedH") and name in via.names
                    },
                    "perStep": int(via.coefficient("perStep") - rel.coefficient("perStep")),
                    "perRightTurn": int(via.coefficient("perRightTurn") - rel.coefficient("perRightTurn")),
                }
            whole_message.append(row)
        for r in rows:
            f = facts(r["vector"])
            if "gas" not in r or f["group"] != "length":
                continue
            level = f["levels"][0]
            rel = probe_relations[(int(level["n"]), int(level["w"]))]
            if not rel.exact:
                raise AnalysisError("the whole-message readings have no exact relation to subtract")
            base = (
                rel.coefficient(f"fixedH{level['h']}")
                + rel.coefficient("perStep") * int(level["steps"])
                + rel.coefficient("perRightTurn") * int(level["rightTurns"])
            )
            hashed = 22 + int(level["n"]) + int(r["messageBytes"])
            lengths.append(
                {
                    "profile": profile, "key": f["key"], "n": int(level["n"]), "messageBytes": int(r["messageBytes"]), "hashedBytes": hashed,
                    "hashedWords": -(-hashed // 32), "gas": int(r["gas"]), "overA32ByteMessage": int(int(r["gas"]) - base),
                }
            )  # fmt: skip
    lengths.sort(key=lambda x: (x["profile"], x["key"], x["messageBytes"]))

    # ------------------------------------------------------------------ HSS
    hss_rows = []
    for (contract, profile), rows in sorted(entry.items()):
        shapes: dict[tuple[int, tuple[int, ...]], list[dict[str, Any]]] = {}
        for r in rows:
            f = facts(r["vector"])
            if "gas" not in r or f["kind"] != "hss" or f["role"] != "valid":
                continue
            levels = f["levels"]
            if len({int(lv["n"]) for lv in levels}) != 1 or len({int(lv["w"]) for lv in levels}) != 1:
                continue
            shapes.setdefault((int(levels[0]["n"]), tuple(int(lv["h"]) for lv in levels)), []).append(
                {"levels": levels, "gas": int(r["gas"]), "bytes": int(f["signatureBytes"])}
            )
        for (n, level_heights), samples in sorted(shapes.items()):
            w = int(samples[0]["levels"][0]["w"])
            shape = ots_shape(n, w)
            st = stats[(n, w)]
            row = {
                "contract": contract, "profile": profile, "n": n, "w": w, "heights": list(level_heights), "levels": len(level_heights), "readings": len(samples),
                "publicKeyBytes": 4 + lms_public_key_bytes(n), "signatureBytes": hss_signature_bytes(n, shape.p, list(level_heights)),
                "measured": {"gasMin": min(x["gas"] for x in samples), "gasMax": max(x["gas"] for x in samples), "stepsMin": min(sum(int(lv["steps"]) for lv in x["levels"]) for x in samples), "stepsMax": max(sum(int(lv["steps"]) for lv in x["levels"]) for x in samples)},
            }  # fmt: skip
            if any(x["bytes"] != row["signatureBytes"] for x in samples):
                raise AnalysisError("an HSS signature does not have the length RFC 8554 gives")
            if len(level_heights) == 2:
                names = ["fixed", "perTopStep", "perBottomStep", "perTopRightTurn", "perBottomRightTurn"]
                rel = Relation(
                    names,
                    [
                        (
                            [
                                1,
                                int(x["levels"][0]["steps"]),
                                int(x["levels"][1]["steps"]),
                                int(x["levels"][0]["rightTurns"]),
                                int(x["levels"][1]["rightTurns"]),
                            ],
                            x["gas"],
                        )
                        for x in samples
                    ],
                )
                row["relation"] = rel.describe()
                if rel.exact:
                    turn_parts = [rel.coefficient("perTopRightTurn"), rel.coefficient("perBottomRightTurn")]
                    step_parts = rel.coefficient("perTopStep") + rel.coefficient("perBottomStep")
                    low_turns = sum(t * h for t, h in zip(turn_parts, level_heights, strict=True) if t < 0)
                    high_turns = sum(t * h for t, h in zip(turn_parts, level_heights, strict=True) if t > 0)
                    mean_turns = sum(t * Fraction(h, 2) for t, h in zip(turn_parts, level_heights, strict=True))
                    row["relationGas"] = {
                        "min": rnd(rel.coefficient("fixed") + step_parts * st.minimum + low_turns),
                        "mean": rnd(rel.coefficient("fixed") + step_parts * st.mean + mean_turns),
                        "max": rnd(rel.coefficient("fixed") + step_parts * st.maximum + high_turns),
                    }
            hss_rows.append(row)
    for claim in claims["hss"]:
        match = next(
            (
                x
                for x in hss_rows
                if x["contract"] == claim["contract"] and x["profile"] == REFERENCE_PROFILE and x["n"] == 32 and x["heights"] == [10, 10]
            ),
            None,
        )
        claimed = {k: int(claim[k]) for k in ("min", "median", "max")}
        hss_item: dict[str, Any] = {"id": claim["id"], "source": claim["source"], "contract": claim["contract"], "published": claimed}
        if match is not None:
            warm_low, warm_high = match["measured"]["gasMin"] - WARM_DISCOUNT, match["measured"]["gasMax"] - WARM_DISCOUNT
            hss_item["measuredReadings"] = {
                "readings": match["readings"],
                "coldMin": match["measured"]["gasMin"],
                "coldMax": match["measured"]["gasMax"],
                "warmMin": warm_low,
                "warmMax": warm_high,
            }
            hss_item["publishedInsideMeasuredWarmReadings"] = {k: warm_low <= v <= warm_high for k, v in claimed.items()}
            if "relationGas" in match:
                hss_item["relationCold"] = match["relationGas"]
        reproduction["hss"].append(hss_item)

    # ------------------------------------------------------------------ negative cases, NIST's vectors, forms, gas limits
    def takes(contract: str, f: dict[str, Any]) -> bool:
        """Whether a published contract states that it reads inputs of this key's kind and digest length."""
        c = contracts[contract]
        key = keys[f["key"]]
        return str(key["n"]) in [str(x) for x in c["n"]] and (f["kind"] != "hss" or c["hss"] is True)

    def outcome_table(f: dict[str, Any]) -> dict[str, dict[str, str]]:
        """Per build, what each contract and the function said of one input; a contract that does not take the
        input's kind is marked as not run, and a missing reading for one that does is an error."""
        table: dict[str, dict[str, str]] = {}
        for profile in compiled_profiles:
            per: dict[str, str] = {}
            for contract in entry_contracts:
                hit = [r for r in entry.get((contract, profile), []) if r["vector"] == f["id"]]
                if int(f["messageBytes"]) != 32 or not takes(contract, f):
                    if hit:
                        raise AnalysisError(f"{f['id']}: a reading on a contract that does not take it")
                    per[contract] = "not run"
                elif len(hit) == 1:
                    per[contract] = f"{hit[0]['outcome']} ({hit[0]['detail']})"
                elif f["role"] == "composed":
                    per[contract] = "not run"  # a level uses a digest length the contract does not take
                else:
                    raise AnalysisError(f"{f['id']}: no reading on {contract}/{profile}")
            hit = [r for r in probe.get(profile, []) if r["vector"] == f["id"]]
            if f["kind"] == "hss":
                per["function"] = "not run"
            elif len(hit) == 1:
                per["function"] = f"{hit[0]['outcome']} ({hit[0]['detail']})"
            else:
                raise AnalysisError(f"{f['id']}: no reading of the function under {profile}")
            table[profile] = per
        return table

    def ran(per: dict[str, str]) -> list[str]:
        return [o for o in per.values() if o != "not run"]

    negatives = []
    accepted_negative = 0
    negative_no_verdict = 0
    for f in R["inputs"]["rows"]:
        if f["role"] != "negative":
            continue
        table = outcome_table(f)
        if not ran(table[REFERENCE_PROFILE]):
            raise AnalysisError(f"{f['id']}: a negative case that nothing ran")
        accepted_negative += sum(1 for per in table.values() for o in ran(per) if o.startswith("ACCEPT"))
        accepted_negative += sum(1 for o in f["opinions"].values() if o == "ACCEPT")
        negative_no_verdict += sum(1 for o in ran(table[REFERENCE_PROFILE]) if o.startswith("NO_VERDICT"))
        negatives.append(
            {"vector": f["id"], "kind": f["kind"], "base": f["base"], "mutation": f["mutation"], "readable": f["readable"], "offChain": f["opinions"], "onChain": table[REFERENCE_PROFILE], "sameInEveryBuild": all(per == table[REFERENCE_PROFILE] for per in table.values())}
        )  # fmt: skip
    nist = []
    for f in R["inputs"]["rows"]:
        if f["role"] != "nist":
            continue
        got = {
            profile: next(f"{r['outcome']} ({r['detail']})" for r in probe[profile] if r["vector"] == f["id"]) for profile in sorted(probe)
        }
        answer = got[REFERENCE_PROFILE]
        if answer.startswith("NO_VERDICT"):
            agrees = "no verdict"
        elif answer.startswith("ACCEPT") == (f["expected"] == "ACCEPT"):
            agrees = "yes"
        else:
            agrees = "no"
        nist.append(
            {
                "vector": f["id"], "set": f["key"], "messageBytes": int(f["messageBytes"]), "change": f["mutation"], "expected": f["expected"], "function": answer,
                "agrees": agrees, "sameInEveryBuild": all(o == answer for o in got.values()),
            }
        )  # fmt: skip

    def reference_rows(name: str, columns: tuple[str, ...]) -> tuple[list[dict[str, Any]], bool]:
        """The rows of the reference build, and whether every other build that produced rows gave the same ones."""
        rows = R[name]["rows"]
        ref = [r for r in rows if r["profile"] == REFERENCE_PROFILE]

        def strip(r: dict[str, Any]) -> tuple[Any, ...]:
            return tuple(r[k] for k in columns)

        same = all(sorted(strip(r) for r in rows if r["profile"] == p) == sorted(strip(r) for r in ref) for p in compiled_profiles)
        return ref, same

    forms, forms_same = reference_rows("interface", ("form", "contract", "outcome", "detail", "meterOk"))
    limits, limits_same = reference_rows("gaslimits", ("input", "contract", "share", "outcome", "detail", "callOk"))
    for r in forms:
        if r["meterOk"] is not (r["outcome"] == "ACCEPT"):
            raise AnalysisError("the Meter's flag and the classified outcome disagree on a form")
    ladder = {c: sorted((r["input"], r["share"], r["outcome"], r["detail"]) for r in limits if r["contract"] == c) for c in entry_contracts}
    limits_same_contracts = all(v == ladder[entry_contracts[0]] for v in ladder.values())
    consistency = {
        "entryReadings": len(R["entry"]["rows"]), "entryInconsistent": sum(1 for r in R["entry"]["rows"] if r["consistent"] is not True),
        "functionReadings": len(R["probe"]["rows"]), "functionInconsistent": sum(1 for r in R["probe"]["rows"] if r["consistent"] is not True),
        "acceptedReadingsWithAWarmReading": warm_checked,
        "negativeCases": len(negatives), "negativeAcceptedAnywhere": accepted_negative, "negativeWithoutAVerdict": negative_no_verdict,
        "nistCases": len(nist), "nistDisagreements": sum(1 for x in nist if x["agrees"] == "no"), "nistWithoutAVerdict": sum(1 for x in nist if x["agrees"] == "no verdict"),
        "formReadings": len(R["interface"]["rows"]), "formsInconsistent": sum(1 for r in R["interface"]["rows"] if r["consistent"] is not True),
        "gasLimitReadings": len(R["gaslimits"]["rows"]), "gasLimitInconsistent": sum(1 for r in R["gaslimits"]["rows"] if r["consistent"] is not True),
        "levelsRecounted": recount,
        "hssComposedFromLmsSignatures": sum(1 for f in R["inputs"]["rows"] if f["kind"] == "hss" and "child" in f),
        "buildsCompared": compiled_profiles,
    }  # fmt: skip

    # ------------------------------------------------------------------ one leaf used twice: what is revealed, counted
    def digits_for(vector_id: str, level: int) -> tuple[list[int], Any]:
        lv = facts(vector_id)["levels"][level]
        shape = ots_shape(int(lv["n"]), int(lv["w"]))
        return digits_of(bytes.fromhex(lv["digest"]), shape), shape

    def exposure(pairs: list[tuple[str, int]]) -> dict[str, Any]:
        digit_lists = []
        shape = None
        for vector_id, level in pairs:
            d, shape = digits_for(vector_id, level)
            digit_lists.append(d)
        if shape is None:
            raise AnalysisError("no signatures to count")
        total_bits = 8 * shape.n
        for d in digit_lists:
            if forward_fraction([d], shape) != Fraction(1, 1 << total_bits):
                raise AnalysisError("one signature alone must reveal exactly its own digest: the count is wrong")
        bits = exposure_bits(digit_lists, shape)
        return {
            "digestBits": total_bits, "oneSignatureAloneDigests": 1,
            "twoSignaturesDigestsLog2": decimal(Fraction(total_bits) - bits, 1),
            "shareOfAllDigestsIsOneIn2ToThe": decimal(bits, 1),
        }  # fmt: skip

    reuse = []
    groups_seen: dict[str, list[dict[str, Any]]] = {}
    for f in R["inputs"]["rows"]:
        if f["role"] in ("reuse", "composed"):
            groups_seen.setdefault(f["group"], []).append(f)
    for group, members in sorted(groups_seen.items()):
        item = {
            "group": group, "role": members[0]["role"], "kind": members[0]["kind"], "key": members[0]["key"],
            "vectors": [{"vector": m["id"], "leaves": [int(lv["q"]) for lv in m["levels"]], "digestLengths": [int(lv["n"]) for lv in m["levels"]], "offChain": m["opinions"], "onChain": outcome_table(m)[REFERENCE_PROFILE]} for m in members],
        }  # fmt: skip
        if len(members) == 2 and members[0]["levels"][0]["q"] == members[1]["levels"][0]["q"]:
            if members[0]["levels"][0]["digest"] == members[1]["levels"][0]["digest"]:
                raise AnalysisError(f"{group}: the two signatures are over one digest")
            item["sameLeafAtLevel"] = 0
            item["revealed"] = exposure([(members[0]["id"], 0), (members[1]["id"], 0)])
        reuse.append(item)

    # ------------------------------------------------------------------ XMSS and XMSS^MT: counts only
    def xmss_inputs(p: XmssSet) -> dict[str, int]:
        pad = 32 if p.n == 32 else 4  # RFC 8391 section 5.1; SP 800-208 section 5.2
        # F(KEY, M): n + n bytes; PRF(KEY, ADRS): n + 32; H(KEY, M): n + 2n; H_msg(KEY, M): 3n and a 32-byte message here
        return {"f": pad + 2 * p.n, "prf": pad + p.n + 32, "h": pad + 3 * p.n, "hMsg": pad + 3 * p.n + 32}

    xmss_rows = []
    for x in xmss_sets:
        st = stats[(x.n, 4)]  # w = 16: the digits and the checksum of LM-OTS with w = 4
        length = xmss_inputs(x)
        row = {
            "set": x.name,
            "category": x.category,
            "n": x.n,
            "h": x.h,
            "d": x.d,
            "len": x.length,
            "publicKeyBytes": x.pk_bytes,
            "signatureBytes": x.sig_bytes,
            "signatures": 1 << x.h,
            "inputBytes": length,
        }
        cases: list[tuple[str, Fraction]] = [
            ("min", Fraction(x.d * st.minimum)),
            ("mean", x.d * st.mean),
            ("max", Fraction(x.d * st.maximum)),
        ]
        for label, whole in cases:
            nodes = x.d * (x.length - 1) + x.h
            calls = 1 + 3 * whole + 4 * nodes
            floor = (
                (SHA256_CALL + sha256_gas(length["hMsg"]))
                + whole * ((SHA256_CALL + sha256_gas(length["f"])) + 2 * (SHA256_CALL + sha256_gas(length["prf"])))
                + nodes * ((SHA256_CALL + sha256_gas(length["h"])) + 3 * (SHA256_CALL + sha256_gas(length["prf"])))
            )
            row[label] = {
                "steps": decimal(whole, 0 if whole.denominator == 1 else 1),
                "sha256Calls": rnd(calls),
                "precompileGasFloor": rnd(floor),
            }
        if xmss_verification_calls(x, x.d * st.maximum)["total"] != row["max"]["sha256Calls"]:
            raise AnalysisError("the two counts of XMSS hash calls differ")
        xmss_rows.append(row)
    lms_floor = []
    for p in lms_sets:
        if p.w != 4 or p.h not in (10, 20):
            continue
        st = stats[(p.n, p.w)]
        shape = p.shape
        # RFC 8554 Algorithms 4b and 6a, each call at its own input length: the message digest (a 32-byte message), one
        # call per chain step, the one-time public key over all p chain ends, the leaf, and one call per level
        floor = (
            (SHA256_CALL + sha256_gas(22 + p.n + 32))
            + st.mean * (SHA256_CALL + sha256_gas(23 + p.n))
            + (SHA256_CALL + sha256_gas(22 + shape.p * p.n))
            + (SHA256_CALL + sha256_gas(22 + p.n))
            + p.h * (SHA256_CALL + sha256_gas(22 + 2 * p.n))
        )
        calls = Fraction(lms_verification_calls(p, 0)) + st.mean
        entry_row: dict[str, Any] = {
            "set": p.name,
            "n": p.n,
            "h": p.h,
            "meanSha256Calls": rnd(calls),
            "precompileGasFloorAtMean": rnd(floor),
        }
        measured = next((s for s in set_rows if s["set"] == p.name and s["contract"] == "v3" and s["profile"] == REFERENCE_PROFILE), None)
        if measured is not None:
            entry_row["relationGasAtMean"] = measured["relationGas"]["mean"]
            entry_row["relationOverFloor"] = decimal(
                Fraction(int(measured["relationGas"]["mean"]), int(entry_row["precompileGasFloorAtMean"])), 2
            )
            entry_row["height"] = measured["height"]
        lms_floor.append(entry_row)

    result = {
        "schema": ANALYSIS_SCHEMA,
        "note": "measured figures repeat the records; published figures repeat claims that were read; everything else is derived by the rule named in the research record",
        "inputs": {
            **{f"{name}Sha512": _sha512(os.path.join(evm, f"{name}.json")) for name in RECORDS},
            "vectorsSha512": _sha512(vectors_path),
            "parametersSha512": _sha512(params_path),
            "publishedClaimsSha512": _sha512(claims_path),
        },  # fmt: skip
        "referenceBuild": REFERENCE_PROFILE,
        "limits": {"txGasCap": TX_GAS_CAP, "warmDiscount": WARM_DISCOUNT},
        "consistency": consistency,
        "builds": builds,
        "relations": relation_rows,
        "sets": set_rows,
        "callOverhead": call_overhead,
        "reproduction": reproduction,
        "wholeMessage": {"relations": whole_message, "lengths": lengths},
        "hss": hss_rows,
        "negatives": negatives,
        "nist": nist,
        "forms": {
            "rows": [{k: r[k] for k in ("form", "contract", "inputBytes", "outcome", "detail", "meterOk")} for r in forms],
            "sameInEveryBuild": forms_same,
        },
        "gasLimits": {
            "rows": [
                {
                    k: r[k]
                    for k in (
                        "input",
                        "vector",
                        "reference",
                        "contract",
                        "referenceGas",
                        "share",
                        "gasLimit",
                        "callOk",
                        "outcome",
                        "detail",
                    )
                }
                for r in limits
            ],
            "sameInEveryBuild": limits_same,
            "sameForEveryContract": limits_same_contracts,
        },
        "reuse": reuse,
        "reuseSample": [exposure_sample(n, 4) for n in (32, 24)],
        "xmss": {"sets": xmss_rows, "lmsForComparison": lms_floor},
    }
    out: dict[str, Any] = number_free(result)
    return out
