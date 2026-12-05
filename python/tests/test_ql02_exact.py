"""QL-02: exact rational checks of the selected code distances against the modeled budget.

The checks cover exactly the inputs listed below. They are empirical coverage of tested inputs,
not a proof that the guarded rule is safe for every input (research/CORRECTIONS.md, C-010).

- the sealed model 0.1 artifact (all rows);
- model 0.2 on the published grid (identical distances, budget met exactly);
- model 0.2 on constructed EXACT boundaries (required rate equal to a (p/p*)^k) and on budgets
  one part in 10^12 above and below them: for each tested budget, the guarded rule must not
  select a distance whose exact error rate exceeds the budget.
"""

from __future__ import annotations

import json
import os
import subprocess
from fractions import Fraction

import pytest
from conftest import repo_path

from walletwall_quantum.jsonstrict import admit_file
from walletwall_quantum.ql02_exact import check_artifact, fraction_to_decimal, summary

SEALED = repo_path("evidence", "ql-foundation-01", "ql02", "ql02-surface-code-ecdlp-256.json")
V02_PARAMS = repo_path("experiments", "ql02", "ecdlp-256-surface-code-v0.2.params.json")


def test_fraction_to_decimal() -> None:
    assert fraction_to_decimal(Fraction(1, 8)) == "0.125"
    assert fraction_to_decimal(Fraction(3, 100)) == "0.03"
    assert fraction_to_decimal(Fraction(7)) == "7"
    with pytest.raises(ValueError):
        fraction_to_decimal(Fraction(1, 3))


def test_sealed_model_0_1_rows_meet_the_budget_exactly() -> None:
    rows = check_artifact(admit_file(SEALED))
    s = summary(rows)
    assert s["checked"] == "18" and s["allMeetBudgetExactly"] is True
    assert s["notSmallestOddDistance"] == "0", "every sealed distance is also the exact minimum"


def test_the_exact_check_catches_an_undersized_distance() -> None:
    # Negative control: one odd step below a sealed (exactly minimal) distance must fail.
    art = admit_file(SEALED)
    row = art["results"]["rows"][0]
    row["codeDistance"] = str(int(row["codeDistance"]) - 2)
    checked = check_artifact(art)[0]
    assert checked["meetsBudgetExactly"] is False


def run_model(wwql: str, params: dict, tmp: str) -> dict:
    pfile, out = os.path.join(tmp, "params.json"), os.path.join(tmp, "out.json")
    with open(pfile, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(params, fh)
    r = subprocess.run(
        [wwql, "model", "surface-code", "--params", pfile, "--out", out, "--run-id", "run-exact-check"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        cwd=repo_path(),
        timeout=300,
        check=False,
    )
    assert r.returncode == 0, r.stderr
    return admit_file(out)  # type: ignore[no-any-return]


def test_model_0_2_published_grid(wwql: str, tmp_path: object) -> None:
    with open(V02_PARAMS, encoding="utf-8") as fh:
        params = json.load(fh)
    art = run_model(wwql, params, str(tmp_path))
    rows = check_artifact(art)
    assert summary(rows)["allMeetBudgetExactly"] is True
    sealed = [r["codeDistance"] for r in check_artifact(admit_file(SEALED))]
    assert [r["codeDistance"] for r in rows] == sealed, "0.2 must reproduce the sealed distances on this grid"
    assert all(r["budgetMetWithGuardMargin"] for r in art["results"]["rows"])


@pytest.mark.parametrize(
    ("p_text", "ratio", "ks"),
    [
        ("1e-3", Fraction(1, 10), [15, 16, 17, 18, 19]),
        ("1e-4", Fraction(1, 100), [8, 9, 10, 11, 12]),
        ("5e-4", Fraction(1, 20), [11, 12, 13]),
    ],
)
def test_model_0_2_never_violates_the_budget_at_or_near_exact_boundaries(
    wwql: str, tmp_path: object, p_text: str, ratio: Fraction, ks: list[int]
) -> None:
    with open(V02_PARAMS, encoding="utf-8") as fh:
        params = json.load(fh)
    a = Fraction(3, 100)
    qc = 4798 * 386245066752  # layout qubits x logical cycles for the Roetteler n = 256 counts
    budgets, kinds = [], []
    for k in ks:
        boundary = 3 * qc * a * ratio**k  # makes the required rate equal a (p/p*)^k exactly
        for kind, eps in (
            ("exact", boundary),
            ("above", boundary * (1 + Fraction(1, 10**12))),
            ("below", boundary * (1 - Fraction(1, 10**12))),
        ):
            assert 0 < eps < 1
            budgets.append(fraction_to_decimal(eps))
            kinds.append((k, kind))
    params.update(
        physicalQubits=[{"name": "boundary", "cliffordErrorRate": p_text, "twoQubitGateNs": "50", "measurementNs": "100"}],
        crossingPrefactors=["0.03"],
        totalErrorBudgets=budgets,
    )
    art = run_model(wwql, params, str(tmp_path))
    rows = check_artifact(art)
    assert len(rows) == len(kinds)
    for (k, kind), row in zip(kinds, rows, strict=True):
        assert row["meetsBudgetExactly"] is True, f"k={k} {kind}: selected distance violates the budget"
        d = int(row["codeDistance"])
        # The boundary distance 2k-1 meets an "exact" or "above" budget with equality or slack
        # smaller than the 1e-9 guard: the guarded rule then chooses 2k+1 (one conservative step).
        assert d == 2 * k + 1, f"k={k} {kind}: d={d}"
        assert row["smallestOddDistanceExactly"] is (kind == "below")
