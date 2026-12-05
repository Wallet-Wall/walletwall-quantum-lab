"""QL-01: known answers (exact statevector values), statistics, budgets and determinism."""

from __future__ import annotations

import copy
import json
import math

import pytest
from conftest import repo_path

from walletwall_quantum import ql01
from walletwall_quantum.decimal_text import parse


def params(**overrides: object) -> dict:
    with open(repo_path("experiments", "ql01", "entanglement-grover.params.json"), encoding="utf-8") as fh:
        p = json.load(fh)
    p.update(overrides)
    return p  # type: ignore[no-any-return]


def test_grover_iterations_and_theory() -> None:
    assert [ql01.grover_iterations(n) for n in (2, 3, 4)] == [1, 2, 3]
    assert ql01.grover_theory(2, 1) == pytest.approx(1.0, abs=1e-15)
    assert ql01.grover_theory(3, 2) == pytest.approx(121 / 128, abs=1e-15)


@pytest.mark.parametrize(("n", "marked"), [(2, "11"), (2, "00"), (3, "101"), (3, "010"), (4, "0110"), (5, "10011")])
def test_grover_circuit_matches_theory_exactly(n: int, marked: str) -> None:
    k = ql01.grover_iterations(n)
    probs = ql01.exact_probabilities(ql01.grover_circuit(n, marked, k, measure=False))
    assert probs.get(marked, 0.0) == pytest.approx(ql01.grover_theory(n, k), abs=1e-10)
    # The marked item is the most likely outcome, so the oracle marks the intended bitstring.
    assert max(probs, key=probs.get) == marked  # type: ignore[arg-type]


def test_bell_and_chsh_exact_values() -> None:
    bell = ql01.exact_probabilities(ql01.bell_circuit(measure=False))
    assert bell.get("00", 0) + bell.get("11", 0) == pytest.approx(1.0, abs=1e-12)
    es = [ql01.correlator(ql01.exact_probabilities(ql01.chsh_circuit(n, a, b, measure=False))) for n, a, b in ql01.CHSH_SETTINGS]
    for (_, a, b), e in zip(ql01.CHSH_SETTINGS, es, strict=True):
        assert e == pytest.approx(math.cos(a - b), abs=1e-12)
    assert es[0] + es[1] + es[2] - es[3] == pytest.approx(2 * math.sqrt(2), abs=1e-12)


def test_clopper_pearson_known_values() -> None:
    lo, hi = ql01.clopper_pearson(0, 10)
    assert lo == 0.0 and hi == pytest.approx(1 - 0.025 ** (1 / 10), rel=1e-9)
    lo, hi = ql01.clopper_pearson(10, 10)
    assert hi == 1.0 and lo == pytest.approx(0.025 ** (1 / 10), rel=1e-9)
    lo, hi = ql01.clopper_pearson(50, 100)
    assert lo < 0.5 < hi and hi - lo < 0.21


def test_chsh_statistic_of_perfect_correlations() -> None:
    perfect = [{"00": 50, "11": 50}] * 3 + [{"01": 50, "10": 50}]
    s = ql01.chsh_statistic(perfect)
    assert s["S"] == 4.0 and s["standardError"] == 0.0


@pytest.mark.parametrize(
    ("overrides", "error"),
    [
        ({"grover": [{"qubits": "9", "marked": "000000001"}]}, ql01.BudgetError),
        ({"grover": [{"qubits": "13", "marked": "0" * 13}]}, ql01.ParamError),
        ({"shots": "100001"}, ql01.ParamError),
        ({"shots": "08"}, ql01.ParamError),
        ({"grover": [{"qubits": "3", "marked": "10"}]}, ql01.ParamError),
        ({"basisGates": ["cx", "u3"]}, ql01.ParamError),
        ({"experiment": "other"}, ql01.ParamError),
        ({"grover": [{"qubits": "2", "marked": "11"}] * 28}, ql01.BudgetError),
    ],
)
def test_resource_limits_are_enforced(overrides: dict, error: type) -> None:
    with pytest.raises(error):
        ql01.parse_params(params(**overrides))


def test_large_instances_need_explicit_opt_in() -> None:
    p = params(grover=[{"qubits": "9", "marked": "000000001"}])
    assert ql01.parse_params(p, allow_large=True)["maxQubits"] == ql01.HARD_MAX_QUBITS


def test_run_is_deterministic_and_consistent() -> None:
    p = ql01.parse_params(params(shots="2048"))
    a = ql01.run(p)
    b = ql01.run(copy.deepcopy(p))
    assert a == b, "seeded runs must reproduce exactly on one platform"
    assert parse(a["bell"]["ideal"]["estimate"]) == 1.0
    assert parse(a["chsh"]["exactS"]) == pytest.approx(2 * math.sqrt(2), abs=1e-12)
    # One seeded run is one sample: a 95% interval misses the true value 5% of the time (the first
    # version of this test asserted coverage and failed for this seed). Test a 4-sigma tolerance.
    ideal_s = a["chsh"]["ideal"]
    s_hat, se = parse(ideal_s["S"]), parse(ideal_s["standardError"])
    assert abs(s_hat - 2 * math.sqrt(2)) <= 4 * se
    assert s_hat - 4 * se > 2.0, "the simulated violation of the classical bound must be significant"
    for g in a["grover"]:
        theory = parse(g["theoreticalSuccess"])
        assert parse(g["exactStatevectorSuccess"]) == pytest.approx(theory, abs=1e-10)
        n = int(g["ideal"]["trials"])
        sigma = math.sqrt(theory * (1 - theory) / n)
        assert abs(parse(g["ideal"]["estimate"]) - theory) <= 4 * sigma + 1e-12
    n4 = a["grover"][-1]
    assert parse(n4["noisy"]["estimate"]) < parse(n4["ideal"]["estimate"]), "noise must lower the 4-qubit success rate"
