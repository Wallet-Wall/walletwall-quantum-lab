"""Exact rational check of QL-02 code-distance selections.

The Rust model computes in f64. This module re-evaluates the model's error-budget condition

    a (p / p*)^((d + 1) / 2)  <=  eps / (3 Q_alg C)

exactly, with fractions.Fraction over the decimal strings that the artifact's inputs commit to
(the modeled parameters), and reports for every row whether the selected distance meets the
budget exactly and whether it is the smallest odd distance that does.
"""

from __future__ import annotations

from fractions import Fraction
from typing import Any


def check_artifact(artifact: dict[str, Any]) -> list[dict[str, Any]]:
    inputs = artifact["inputs"]
    rows = artifact["results"]["rows"]
    threshold = Fraction(inputs["threshold"])
    combos = [(q, a, eps) for q in inputs["physicalQubits"] for a in inputs["crossingPrefactors"] for eps in inputs["totalErrorBudgets"]]
    if len(combos) != len(rows):
        raise ValueError("rows do not match the input grid")
    out = []
    for (q, a, eps), row in zip(combos, rows, strict=True):
        entry: dict[str, Any] = {
            "physicalQubit": q["name"],
            "cliffordErrorRate": q["cliffordErrorRate"],
            "crossingPrefactor": a,
            "totalErrorBudget": eps,
            "status": row["status"],
        }
        if row["status"] != "OK":
            entry["checked"] = False
            out.append(entry)
            continue
        big_a, p, e = Fraction(a), Fraction(q["cliffordErrorRate"]), Fraction(eps)
        q_alg, cycles, d = int(row["layoutLogicalQubits"]), int(row["logicalCycles"]), int(row["codeDistance"])
        required = e / (3 * q_alg * cycles)

        def rate(dist: int, big_a: Fraction = big_a, p: Fraction = p) -> Fraction:
            return big_a * (p / threshold) ** ((dist + 1) // 2)

        entry.update(
            checked=True,
            codeDistance=row["codeDistance"],
            meetsBudgetExactly=rate(d) <= required,
            smallestOddDistanceExactly=d < 3 or rate(d - 2) > required,
        )
        out.append(entry)
    return out


def summary(rows: list[dict[str, Any]]) -> dict[str, Any]:
    checked = [r for r in rows if r.get("checked")]
    return {
        "rows": str(len(rows)),
        "checked": str(len(checked)),
        "allMeetBudgetExactly": all(r["meetsBudgetExactly"] for r in checked),
        "notSmallestOddDistance": str(sum(1 for r in checked if not r["smallestOddDistanceExactly"])),
    }


def fraction_to_decimal(x: Fraction) -> str:
    """Exact decimal text of a fraction whose denominator divides a power of ten."""
    num, den = x.numerator, x.denominator
    twos = fives = 0
    while den % 2 == 0:
        den //= 2
        twos += 1
    while den % 5 == 0:
        den //= 5
        fives += 1
    if den != 1:
        raise ValueError("not a finite decimal")
    digits = max(twos, fives)
    scaled = num * 10**digits // x.denominator
    if digits == 0:
        return str(scaled)
    sign = "-" if scaled < 0 else ""
    text = str(abs(scaled)).rjust(digits + 1, "0")
    return f"{sign}{text[:-digits]}.{text[-digits:]}".rstrip("0").rstrip(".")
