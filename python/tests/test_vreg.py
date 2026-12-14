"""Verifier regression framework: vocabulary, comparison rules, the append-only register, the release-change detector
and the suite's inputs. Everything here runs without an EVM; test_vreg_sealed.py checks the sealed package."""

from __future__ import annotations

import copy
import dataclasses
import hashlib
import json
import os
import re
import shutil
import subprocess
from collections.abc import Callable
from fractions import Fraction
from pathlib import Path
from typing import Any

import pytest

from walletwall_quantum.vreg import __main__ as vreg_cli
from walletwall_quantum.vreg import baseline, compare, detect, register, taxonomy
from walletwall_quantum.vreg.records import record_text

REPO = Path(__file__).resolve().parents[2]
SUITE_PATH = REPO / "experiments" / "vr01" / "suite.json"
REGISTER_PATH = REPO / "experiments" / "vr01" / "fixtures-v1.json"


def suite() -> dict:
    return json.loads(SUITE_PATH.read_text(encoding="ascii"))


# ------------------------------------------------------------------------------------------------ taxonomy


@pytest.mark.parametrize(
    ("expected", "outcome", "cls"),
    [
        ("valid", "ACCEPT", "accepted-valid"),
        ("invalid", "REJECT", "rejected-invalid"),
        ("invalid", "REVERT", "refused-invalid"),
        ("invalid", "KEY_REFUSED", "refused-invalid"),
        ("invalid", "ACCEPT", "false-accept"),
        ("valid", "REJECT", "false-reject"),
        ("valid", "REVERT", "refused-valid"),
        ("valid", "KEY_REFUSED", "refused-valid"),
        ("valid", "NOT_EXPRESSIBLE", "unsupported"),
        ("invalid", "NO_VERDICT", "no-verdict"),
        ("valid", "UNEXPECTED", "harness-failure"),
        ("invalid", "HARNESS_ERROR", "harness-failure"),
        ("valid", "NOT_EXECUTED", "not-executed"),
    ],
)
def test_every_outcome_has_one_class(expected: str, outcome: str, cls: str) -> None:
    assert taxonomy.classify(expected, outcome) == cls


def test_only_three_classes_pass_and_unsupported_or_unexecuted_never_do() -> None:
    passing = {c for c in taxonomy.OBSERVATION_CLASSES if taxonomy.is_pass(c)}
    assert passing == {"accepted-valid", "rejected-invalid", "refused-invalid"}
    for c in ("unsupported", "not-executed", "no-verdict", "harness-failure", "refused-valid"):
        assert not taxonomy.is_pass(c)


def test_unknown_codes_are_refused() -> None:
    with pytest.raises(ValueError):
        taxonomy.classify("valid", "MAYBE")
    with pytest.raises(ValueError):
        taxonomy.classify("probably", "ACCEPT")
    with pytest.raises(ValueError):
        taxonomy.is_pass("passed")


# ------------------------------------------------------------------------------------------------ record-level controls


def obs(outcome: str, gas: int = 1_000_000) -> dict:
    return {"outcome": outcome, "gas": str(gas)}


TOL = Fraction(1, 100)


@pytest.mark.parametrize(
    ("expected", "ref", "cand", "classes"),
    [
        ("invalid", obs("REJECT"), obs("ACCEPT"), {"FALSE_ACCEPTANCE"}),
        ("valid", obs("ACCEPT"), obs("REJECT"), {"FALSE_REJECTION"}),
        ("valid", obs("ACCEPT"), obs("REVERT"), {"INTERFACE_REFUSAL"}),
        ("invalid", obs("REJECT"), obs("REVERT"), {"INTERFACE_REFUSAL"}),
        ("valid", obs("ACCEPT"), obs("NOT_EXPRESSIBLE", 0), {"UNSUPPORTED_INPUT"}),
        ("valid", obs("ACCEPT"), obs("NO_VERDICT", 16_000_000), {"NO_VERDICT"}),
        ("valid", obs("ACCEPT"), obs("HARNESS_ERROR", 0), {"HARNESS_INDUCED_FAILURE"}),
        ("valid", obs("ACCEPT"), obs("UNEXPECTED"), {"HARNESS_INDUCED_FAILURE"}),
        ("valid", obs("ACCEPT"), obs("NOT_EXECUTED", 0), {"HARNESS_INDUCED_FAILURE"}),
        ("valid", obs("ACCEPT", 1_000_000), obs("ACCEPT", 1_010_001), {"RESOURCE_COST_REGRESSION"}),
        ("invalid", obs("REJECT", 50_000), obs("REJECT", 700_000), {"RESOURCE_COST_REGRESSION"}),
    ],
)
def test_each_regression_class_is_detected_from_records(expected: str, ref: dict, cand: dict, classes: set[str]) -> None:
    assert set(compare.case_regressions(expected, ref, cand, TOL)) == classes


def test_no_change_and_cheaper_or_within_tolerance_are_not_regressions() -> None:
    assert compare.case_regressions("valid", obs("ACCEPT", 1_000_000), obs("ACCEPT", 750_000), TOL) == []
    assert compare.case_regressions("valid", obs("ACCEPT", 1_000_000), obs("ACCEPT", 1_010_000), TOL) == []  # exactly +1%
    assert compare.case_regressions("invalid", obs("REVERT"), obs("REJECT"), TOL) == []  # a refusal became an answer
    assert compare.case_regressions("invalid", obs("KEY_REFUSED", 0), obs("KEY_REFUSED", 0), TOL) == []


def test_a_key_refused_off_chain_never_enters_cost() -> None:
    assert compare.case_regressions("invalid", obs("KEY_REFUSED", 0), obs("REVERT", 90_000), TOL) == []
    cases = {"K-1": {"parameterSet": "ML-DSA-65", "expected": "invalid"}, "K-2": {"parameterSet": "ML-DSA-65", "expected": "invalid"}}
    ref = {"K-1": obs("KEY_REFUSED", 0), "K-2": obs("REJECT", 50_000)}
    cand = {"K-1": obs("KEY_REFUSED", 0), "K-2": obs("REJECT", 40_000)}
    cost = compare.compare_cases(cases, "ML-DSA-65", ref, cand, TOL, reference_ok=True)["cost"]["invalid"]
    assert cost["candidateGas"] == {"n": "1", "min": "40000", "max": "40000", "mean": "40000", "median": "40000.0"}
    assert cost["ratio"]["n"] == "1" and cost["increased"] == "0" and cost["unchanged"] == "0" and cost["largestIncrease"] == "0"


def test_cost_is_compared_only_where_the_outcome_is_the_same() -> None:
    # a false acceptance that is dearer is a false acceptance, not also a cost regression
    assert compare.case_regressions("invalid", obs("REJECT", 50_000), obs("ACCEPT", 900_000), TOL) == ["FALSE_ACCEPTANCE"]
    assert compare.case_regressions("invalid", obs("REJECT", 50_000), obs("REVERT", 900_000), TOL) == ["INTERFACE_REFUSAL"]
    assert compare.case_regressions("invalid", obs("REVERT", 50_000), obs("REVERT", 900_000), TOL) == ["RESOURCE_COST_REGRESSION"]


def test_a_persisting_failure_is_still_reported() -> None:
    assert compare.case_regressions("invalid", obs("ACCEPT"), obs("ACCEPT"), TOL) == ["FALSE_ACCEPTANCE"]
    assert compare.case_regressions("valid", obs("NO_VERDICT"), obs("NO_VERDICT"), TOL) == ["NO_VERDICT"]


def test_an_unreproduced_reference_turns_every_case_into_a_harness_failure() -> None:
    cases = {"X-1": {"parameterSet": "ML-DSA-65", "expected": "valid"}, "X-2": {"parameterSet": "ML-DSA-65", "expected": "invalid"}}
    ref = {"X-1": obs("ACCEPT"), "X-2": obs("REJECT")}
    res = compare.compare_cases(cases, "ML-DSA-65", ref, dict(ref), TOL, reference_ok=False)
    assert res["regressions"]["HARNESS_INDUCED_FAILURE"] == ["X-1", "X-2"]
    ok = compare.compare_cases(cases, "ML-DSA-65", ref, dict(ref), TOL, reference_ok=True)
    assert all(not v for v in ok["regressions"].values())


def test_a_missing_candidate_observation_is_not_executed_never_passed() -> None:
    cases = {"X-1": {"parameterSet": "ML-DSA-65", "expected": "valid"}}
    res = compare.compare_cases(cases, "ML-DSA-65", {"X-1": obs("ACCEPT")}, {}, TOL, reference_ok=True)
    assert res["classes"] == {"not-executed": "1"}
    assert res["regressions"]["HARNESS_INDUCED_FAILURE"] == ["X-1"]


def _binding(ref_rows: dict, cand: dict, expectations: dict | None = None) -> dict:  # type: ignore[type-arg]
    return compare.compare_binding(
        lambda iid: ("replay", ref_rows.get(iid)), set(ref_rows), cand, expectations or {}, TOL, reference_ok=True
    )


ROW = {"outcome": "REVERT", "gas": "5000", "keySha512": "k", "signatureSha512": "s"}


def test_a_binding_input_the_candidate_did_not_run_is_a_harness_failure() -> None:
    replay = {"BX-NEW": dict(ROW), "NOBLE": {"outcome": "RECORD"}}
    res = _binding(replay, {})
    assert res["regressions"]["HARNESS_INDUCED_FAILURE"] == ["BX-NEW"] and res["rows"][0]["candidate"] == "NOT_EXECUTED"
    same = _binding(replay, {"BX-NEW": dict(ROW)})
    assert not any(same["regressions"].values())
    looser = _binding(replay, {"BX-NEW": {**ROW, "outcome": "ACCEPT"}})
    assert looser["changes"] == ["BX-NEW"] and looser["rows"][0]["direction"] == "looser"


def test_binding_inputs_follow_the_rules_of_the_battery_cases() -> None:
    valid_row = {**ROW, "outcome": "ACCEPT"}
    # no verdict is no verdict, not a harness failure
    assert _binding({"BX-X": dict(ROW)}, {"BX-X": {**ROW, "outcome": "NO_VERDICT"}})["regressions"]["NO_VERDICT"] == ["BX-X"]
    # the honest key and signature refused: an interface refusal, and a stricter key-binding change
    refused = _binding({"BX-VALID": valid_row}, {"BX-VALID": {**valid_row, "outcome": "REVERT"}}, {"BX-VALID": "valid"})
    assert refused["regressions"]["INTERFACE_REFUSAL"] == ["BX-VALID"] and refused["regressions"]["KEY_BINDING_CHANGE"] == ["BX-VALID"]
    assert refused["rows"][0]["direction"] == "stricter"
    # rejected where it should be: no class; accepted where it should not: a false acceptance
    bad = _binding({"BX-A": dict(ROW)}, {"BX-A": {**ROW, "outcome": "ACCEPT"}}, {"BX-A": "invalid"})
    assert bad["regressions"]["FALSE_ACCEPTANCE"] == ["BX-A"]
    # an input the reference could not take either is not reported again as unsupported
    ne = {**ROW, "outcome": "NOT_EXPRESSIBLE"}
    assert not any(_binding({"BX-N": ne}, {"BX-N": dict(ne)})["regressions"].values())
    assert _binding({"BX-N": dict(ROW)}, {"BX-N": dict(ne)})["regressions"]["UNSUPPORTED_INPUT"] == ["BX-N"]


def test_an_unknown_outcome_code_is_refused_at_every_layer() -> None:
    with pytest.raises(ValueError, match="unknown outcome code"):
        compare.case_regressions("invalid", obs("MAYBE"), obs("REJECT"), TOL)
    with pytest.raises(ValueError, match="unknown outcome code"):
        compare.input_regressions(None, obs("REVERT"), obs("MAYBE"), TOL)
    # a binding row that never reaches the classification (other input bytes) is checked as well
    with pytest.raises(ValueError, match="unknown outcome code"):
        _binding({"BX-X": dict(ROW)}, {"BX-X": {**ROW, "outcome": "MAYBE", "signatureSha512": "other"}})


def test_a_replay_that_differs_on_a_binding_input_the_baseline_holds_is_not_exact() -> None:
    st = suite()
    base = baseline.load(REPO, st)
    run = _sealed_run(base, st)
    replay = next(s for s in st["subjects"] if s["role"] == "baseline-replay")
    row = next(r for r in run["binding"]["rows"] if r["subject"] == replay["id"] and r["id"] == "BX-TR-BIT")
    row["gas"] = str(int(row["gas"]) + 1)
    out = _compare(base, st, run)
    assert out["replay"][replay["id"]]["bindingMismatches"] == ["BX-TR-BIT"] and out["replay"][replay["id"]]["exact"] is False
    for c in out["candidates"].values():
        if c["lineage"] == replay["lineage"]:
            assert c["referenceReproduced"] is False and c["verdict"] == "REGRESSION_DETECTED"


def test_a_changed_key_argument_is_a_key_binding_change_and_other_bytes_a_harness_failure() -> None:
    key_only = _binding({"BX-X": dict(ROW)}, {"BX-X": {**ROW, "keySha512": "other"}})
    assert key_only["regressions"]["KEY_BINDING_CHANGE"] == ["BX-X"] and key_only["rows"][0]["direction"] == "key-argument"
    sig_too = _binding({"BX-X": dict(ROW)}, {"BX-X": {**ROW, "keySha512": "other", "signatureSha512": "other"}})
    assert sig_too["regressions"]["HARNESS_INDUCED_FAILURE"] == ["BX-X"] and not sig_too["regressions"]["KEY_BINDING_CHANGE"]
    keys = [
        {"commit": "a", "js": "j", "pkSha512": "p1" * 8, "prepared": True, "blobSha512": "x"},
        {"commit": "b", "js": "j", "pkSha512": "p1" * 8, "prepared": True, "blobSha512": "y"},
        {"commit": "a", "js": "j", "pkSha512": "p2" * 8, "prepared": False},
        {"commit": "b", "js": "j", "pkSha512": "p2" * 8, "prepared": False},
    ]
    assert compare.key_argument_changes(keys, {"commit": "b", "js": "j"}, {"commit": "a", "js": "j"}) == ["key-argument:" + ("p1" * 8)[:16]]
    assert compare.key_argument_changes(keys, {"commit": "a", "js": "j"}, {"commit": "a", "js": "j"}) == []


def test_decimal_rounds_half_up_and_tolerance_is_bounded() -> None:
    assert compare.decimal(Fraction(2, 3)) == "0.6667"
    assert compare.decimal(Fraction(1, 20000)) == "0.0001"
    assert compare.decimal(Fraction(3, 1)) == "3.0000"
    with pytest.raises(ValueError):
        compare.tolerance("1")
    with pytest.raises(ValueError):
        compare.tolerance("-0.1")


def _sweep(sid: str, expected: str, full: str, probes: list[tuple[int, str]]) -> dict:  # type: ignore[type-arg]
    return {
        "subject": "s",
        "id": sid,
        "expected": expected,
        "full": {"outcome": full, "gas": "100"},
        "answer": {"stipend": "90", "outcome": full, "gas": "88"},
        "response": {"stipend": "85", "outcome": "REVERT", "gas": "84"},
        "probes": [{"stipend": str(st), "outcome": o, "gas": str(st)} for st, o in probes],
    }


def test_boundary_wrong_verdicts_and_unreadable_results_are_told_apart() -> None:
    sweeps = [
        _sweep("C-1", "invalid", "REJECT", [(70, "NO_VERDICT"), (80, "ACCEPT"), (85, "REVERT"), (90, "REJECT")]),
        _sweep("C-2", "valid", "ACCEPT", [(80, "UNEXPECTED"), (85, "REVERT"), (90, "ACCEPT")]),
    ]
    b = compare.boundary_summary(sweeps, "s")
    assert b["wrong"] == ["C-1"]
    assert b["unreadable"] == ["C-2"]


def test_boundary_outcomes_out_of_the_expected_order_are_reported() -> None:
    ordered = compare.boundary_summary(
        [_sweep("C-1", "valid", "ACCEPT", [(10, "NO_VERDICT"), (50, "REVERT"), (90, "ACCEPT"), (95, "ACCEPT")])], "s"
    )
    assert ordered["nonMonotone"] == [] and ordered["cases"][0]["orderBreaks"] == "0" and ordered["cases"][0]["stipends"] == "4"
    broken = compare.boundary_summary(
        [_sweep("C-1", "valid", "ACCEPT", [(10, "NO_VERDICT"), (50, "ACCEPT"), (60, "REVERT"), (90, "ACCEPT")])], "s"
    )
    assert broken["nonMonotone"] == ["C-1"] and broken["wrong"] == []


# ------------------------------------------------------------------------------------------------ a whole run


def _sealed_run(base: baseline.Baseline, st: dict) -> dict:  # type: ignore[type-arg]
    """A run of the suite in which every build gives exactly the sealed baseline's answers (records only, no EVM)."""
    obs: dict[str, list] = {}  # type: ignore[type-arg]
    binding: list = []  # type: ignore[type-arg]
    keys: list = []  # type: ignore[type-arg]
    # the forwarding probe every observation is read through: the sealed one
    deployments: list = [dict(next(d for d in base.environment["deployments"] if d["id"] == "harness-forward"))]  # type: ignore[type-arg]
    sweeps: list = []  # type: ignore[type-arg]
    done: set[tuple[str, str]] = set()
    for s in st["subjects"]:
        lineage, ps = s["lineage"], s["parameterSet"]
        obs[s["id"]] = [
            {"id": c, **o} for c in sorted(base.cases) if base.cases[c]["parameterSet"] == ps and (o := base.outcome(c, lineage))
        ]
        binding += [{**base.derived_row(i, ps, lineage), "subject": s["id"]} for i in compare.BINDING_IDS_SEALED]  # type: ignore[dict-item]
        # the two key-length inputs the baseline does not hold: the same refusal on every build of a parameter set
        binding += [
            {"id": i, "subject": s["id"], "outcome": "REVERT", "gas": "5000", "keySha512": f"{i}-{ps}", "signatureSha512": f"sig-{ps}"}
            for i in ("BX-KEY-SHORT", "BX-KEY-TRAILING")
        ]
        if (s["commit"], s["js"]) not in done:
            done.add((s["commit"], s["js"]))
            for k in base.keys:
                z = k.get("zknox", {}).get(lineage)
                if z is not None:
                    keys.append(
                        {"commit": s["commit"], "js": s["js"], "pkSha512": k["pkSha512"], "prepared": z["prepared"]}
                        | ({"blobSha512": z["blobSha512"]} if z["prepared"] else {})
                    )
        sealed_dep = next(d for d in base.environment["deployments"] if d["id"] == lineage)
        deployments.append({"compiler": "", "runtimeBytes": "0", "deployGas": "0", **sealed_dep, "id": s["id"], "commit": s["commit"]})
        probe = [{"stipend": "8", "outcome": "REVERT", "gas": "8"}, {"stipend": "9", "outcome": "ACCEPT", "gas": "9"}]
        for sid in st["boundary"]["cases"][ps]:
            sweeps.append(
                {
                    "subject": s["id"],
                    "id": sid,
                    "expected": "valid",
                    "full": {"outcome": "ACCEPT", "gas": "10"},
                    "answer": probe[1],
                    "response": probe[0],
                    "probes": list(probe),
                }
            )
    env = {
        "casesSha512": base.cases_sha512,
        "suiteSha512": "S",
        "controlsSha512": "C",
        "deployments": deployments,
        "phases": ["boundary", "controls", "main"],
    }
    return {
        "environment": env,
        "observations": {"subjects": obs},
        "binding": {"rows": binding},
        "keys": {"keys": keys},
        "boundary": {"sweeps": sweeps},
        "controls": {"controls": []},
    }


def _compare(base: baseline.Baseline, st: dict, run: dict, digests: dict | None = None) -> dict:  # type: ignore[type-arg]
    reg = register.load(REGISTER_PATH)
    return compare.compare_run(st, base, run, reg, "R", digests or {"suite": "S", "casesSha512": base.cases_sha512})


def _set(run: dict, sid: str, cid: str, **change: str) -> None:  # type: ignore[type-arg]
    rows = run["observations"]["subjects"][sid]
    i = next(i for i, r in enumerate(rows) if r["id"] == cid)
    rows[i] = {**rows[i], **change}


def test_a_run_that_repeats_the_sealed_answers_flags_nothing() -> None:
    st = suite()
    base = baseline.load(REPO, st)
    out = _compare(base, st, _sealed_run(base, st))
    assert out["summary"]["replayExact"] is True and out["missingPhases"] == []
    for sid, c in out["candidates"].items():
        assert c["verdict"] == "NO_REGRESSION_DETECTED", (sid, c["detected"])
        assert c["cost"]["valid"]["ratio"]["median"] == "1.0000"
        assert {f["status"] for f in c["fixtures"].values()} == {"held"}, sid


def test_an_input_a_fixture_names_that_no_build_ran_is_a_harness_failure() -> None:
    st = suite()
    base = baseline.load(REPO, st)
    run = _sealed_run(base, st)
    run["binding"]["rows"] = [r for r in run["binding"]["rows"] if r["id"] != "BX-KEY-TRAILING"]
    out = _compare(base, st, run)
    for sid, c in out["candidates"].items():
        harness = c["regressions"]["HARNESS_INDUCED_FAILURE"]
        assert "BX-KEY-TRAILING" in harness and "fixture:VRF-0009" in harness, sid
        assert c["fixtures"]["VRF-0009"]["status"] == "not-executed" and c["verdict"] == "REGRESSION_DETECTED", sid


def test_a_missing_empty_or_unreadable_gas_sweep_is_a_harness_failure() -> None:
    st = suite()
    base = baseline.load(REPO, st)
    cand = next(s for s in st["subjects"] if s["role"] == "candidate")
    first, second, third = st["boundary"]["cases"][cand["parameterSet"]][:3]
    run = _sealed_run(base, st)
    sweeps = run["boundary"]["sweeps"]
    run["boundary"]["sweeps"] = [w for w in sweeps if not (w["subject"] == cand["id"] and w["id"] == first)]
    for w in run["boundary"]["sweeps"]:
        if w["subject"] == cand["id"] and w["id"] == second:
            w["probes"] = []
        if w["subject"] == cand["id"] and w["id"] == third:
            w["probes"] = [*w["probes"], {"stipend": "7", "outcome": "HARNESS_ERROR", "gas": "0"}]
    out = _compare(base, st, run)
    harness = out["candidates"][cand["id"]]["regressions"]["HARNESS_INDUCED_FAILURE"]
    assert f"boundary:{first}:not-executed" in harness and f"boundary:{second}:not-executed" in harness
    assert f"boundary:{third}" in harness and out["candidates"][cand["id"]]["boundary"]["unreadable"] == [third]
    twice = _sealed_run(base, st)
    twice["boundary"]["sweeps"].append(dict(next(w for w in twice["boundary"]["sweeps"] if w["subject"] == cand["id"])))
    with pytest.raises(compare.RunError, match="swept twice"):
        _compare(base, st, twice)


def test_a_previous_candidate_that_did_not_run_is_a_harness_failure() -> None:
    st = suite()
    base = baseline.load(REPO, st)
    newer = next(s for s in st["subjects"] if s.get("previous"))
    run = _sealed_run(base, st)
    run["observations"]["subjects"][newer["previous"]] = []
    out = _compare(base, st, run)
    prev = out["candidates"][newer["id"]]["againstPrevious"]
    assert "HARNESS_INDUCED_FAILURE" in prev["detected"] and out["candidates"][newer["id"]]["verdict"] == "REGRESSION_DETECTED"


def test_unknown_outcome_codes_duplicate_rows_another_lock_or_compiler_are_refused() -> None:
    st = suite()
    base = baseline.load(REPO, st)
    run = _sealed_run(base, st)
    row = next(r for r in run["binding"]["rows"] if r["id"] == "BX-VALID" and r["subject"].startswith("zknox-dot"))
    row["outcome"] = "MAYBE"
    with pytest.raises(ValueError, match="unknown outcome code"):
        _compare(base, st, run)
    run = _sealed_run(base, st)
    run["binding"]["rows"].append(dict(run["binding"]["rows"][0]))
    with pytest.raises(compare.RunError, match="two binding rows"):
        _compare(base, st, run)
    run = _sealed_run(base, st)
    run["environment"]["pins"] = {"lockSha512": "a" * 128}
    with pytest.raises(compare.RunError, match="another pin lock"):
        _compare(base, st, run, {"suite": "S", "casesSha512": base.cases_sha512, "lock": "b" * 128})
    run = _sealed_run(base, st)
    run["environment"]["deployments"][3]["compiler"] = "0.8.29+commit.ab55807c"
    with pytest.raises(compare.RunError, match="not of solc"):
        _compare(base, st, run)


def test_a_run_of_another_suite_controls_or_build_is_refused_and_missing_phases_are_reported() -> None:
    st = suite()
    base = baseline.load(REPO, st)
    with pytest.raises(compare.RunError, match="another suite"):
        _compare(base, st, _sealed_run(base, st), {"suite": "other", "casesSha512": base.cases_sha512})
    with pytest.raises(compare.RunError, match="another controls"):
        _compare(base, st, _sealed_run(base, st), {"suite": "S", "controls": "C2", "casesSha512": base.cases_sha512})
    run = _sealed_run(base, st)
    run["environment"]["deployments"][2]["commit"] = "0" * 40
    with pytest.raises(compare.RunError, match="not of commit"):
        _compare(base, st, run)
    run = _sealed_run(base, st)
    run["environment"]["casesSha512"] = "0" * 128
    with pytest.raises(compare.RunError, match="case file"):
        _compare(base, st, run)
    run = _sealed_run(base, st)
    run["environment"]["phases"] = ["main"]
    out = _compare(base, st, run)
    assert out["missingPhases"] == ["boundary", "controls"]
    for c in out["candidates"].values():
        assert c["verdict"] == "REGRESSION_DETECTED" and "boundary:not-executed" in c["regressions"]["HARNESS_INDUCED_FAILURE"]


def test_a_candidate_is_also_compared_with_its_previous_candidate() -> None:
    st = suite()
    base = baseline.load(REPO, st)
    newer = next(s for s in st["subjects"] if s.get("previous"))
    older, cid = newer["previous"], "W65-1" if newer["parameterSet"] == "ML-DSA-65" else "W87-1"
    run = _sealed_run(base, st)
    sealed_gas = int(base.outcome(cid, newer["lineage"])["gas"])  # type: ignore[index]
    _set(run, older, cid, gas=str(sealed_gas // 2))  # the older candidate was cheaper on this case
    out = _compare(base, st, run)
    c = out["candidates"][newer["id"]]
    assert c["detected"] == []  # against the sealed baseline nothing changed
    assert c["againstPrevious"]["previous"] == older
    assert c["againstPrevious"]["regressions"]["RESOURCE_COST_REGRESSION"] == [cid]
    assert c["verdict"] == "REGRESSION_DETECTED"
    assert out["candidates"][older]["verdict"] == "NO_REGRESSION_DETECTED"


def test_a_control_is_credited_only_with_what_its_defect_changed() -> None:
    st = suite()
    base = baseline.load(REPO, st)
    cand = next(s for s in st["subjects"] if s["role"] == "candidate" and s["parameterSet"] == "ML-DSA-65")
    run = _sealed_run(base, st)
    invalid = [
        c
        for c in sorted(base.cases)
        if base.cases[c]["parameterSet"] == "ML-DSA-65" and base.cases[c]["expected"] == "invalid" and base.outcome(c, cand["lineage"])
    ]
    x, y = invalid[0], invalid[1]
    _set(run, cand["id"], x, outcome="ACCEPT")  # the base build itself accepts x
    rows = {r["id"]: dict(r) for r in run["observations"]["subjects"][cand["id"]]}
    brows = [dict(r, subject="DC") for r in run["binding"]["rows"] if r["subject"] == cand["id"]]

    def control(cid: str, changes: dict[str, str], dearer: frozenset[str] = frozenset()) -> dict:  # type: ignore[type-arg]
        obs = [
            dict(
                r,
                **({"outcome": changes[r["id"]]} if r["id"] in changes else {}),
                **({"gas": str(int(r["gas"]) + 1)} if r["id"] in dearer else {}),
            )
            for r in rows.values()
        ]
        run["environment"]["deployments"].append({"id": cid, "commit": cand["commit"]})
        return {
            "id": cid,
            "base": cand["id"],
            "targets": "FALSE_ACCEPTANCE",
            "expect": ["FALSE_ACCEPTANCE"],
            "interface": cand["interface"],
            "observations": obs,
            "binding": brows,
            "functionPresent": True,
            "build": {"patches": []},
        }

    # DC-GAS changes only the gas of x, which its base build already accepts: the observation changed, but the false
    # acceptance is the base build's, not the defect's
    run["controls"]["controls"] = [control("DC-SAME", {}), control("DC-NEW", {y: "ACCEPT"}), control("DC-GAS", {}, frozenset({x}))]
    out = _compare(base, st, run)
    same, new, gas = out["controls"]["DC-SAME"], out["controls"]["DC-NEW"], out["controls"]["DC-GAS"]
    assert gas["changedInputs"] == "1" and gas["detected"] == [] and gas["ok"] is False
    assert same["changedInputs"] == "0" and same["detected"] == [] and same["ok"] is False
    assert "FALSE_ACCEPTANCE" in same["detectedAgainstBaseline"]  # as a candidate it shows its base's defect
    assert (
        new["changedInputs"] == "1"
        and new["detected"] == ["FALSE_ACCEPTANCE"]
        and new["counts"] == {"FALSE_ACCEPTANCE": "1"}
        and new["ok"] is True
    )
    assert out["summary"]["controlsDetected"] == "1 of 3"


# ------------------------------------------------------------------------------------------------ the replay gates

H128 = "0" * 128


def _replays(st: dict) -> dict[str, dict]:  # type: ignore[type-arg]
    return {s["parameterSet"]: s for s in st["subjects"] if s["role"] == "baseline-replay"}


def _deployment(run: dict, sid: str) -> dict:  # type: ignore[type-arg]
    return next(d for d in run["environment"]["deployments"] if d["id"] == sid)  # type: ignore[no-any-return]


def _own_keys(run: dict, subject: dict) -> list[dict]:  # type: ignore[type-arg]
    return [k for k in run["keys"]["keys"] if k["commit"] == subject["commit"] and k["js"] == subject["js"]]


def _all_cases_are_harness_failures(base: baseline.Baseline, cand: dict, result: dict) -> bool:  # type: ignore[type-arg]
    cases = {c for c in base.cases if base.cases[c]["parameterSet"] == cand["parameterSet"]}
    return cases <= set(result["regressions"]["HARNESS_INDUCED_FAILURE"])


def test_a_digest_equals_another_only_if_both_are_present_well_formed_and_equal() -> None:
    h = "a" * 128
    assert compare.same_digest(h, h) is True
    assert compare.same_digest(h, "b" * 128) is False
    for missing in (None, "", "abc", h.upper(), 7):
        assert compare.same_digest(missing, missing) is False, missing
        assert compare.same_digest(h, missing) is False and compare.same_digest(missing, h) is False, missing


# what is changed in the run's records, and the parameter sets whose replay can then no longer be exact
def _alter_runtime(run: dict, st: dict) -> None:  # type: ignore[type-arg]
    _deployment(run, _replays(st)["ML-DSA-65"]["id"])["runtimeSha512"] = H128


def _drop_runtime(run: dict, st: dict) -> None:  # type: ignore[type-arg]
    _deployment(run, _replays(st)["ML-DSA-65"]["id"]).pop("runtimeSha512")


def _alter_forwarder(run: dict, st: dict) -> None:  # type: ignore[type-arg]
    _deployment(run, "harness-forward")["runtimeSha512"] = H128


def _drop_forwarder(run: dict, st: dict) -> None:  # type: ignore[type-arg]
    run["environment"]["deployments"] = [d for d in run["environment"]["deployments"] if d["id"] != "harness-forward"]


def _key_missing(run: dict, st: dict) -> None:  # type: ignore[type-arg]
    run["keys"]["keys"].remove(_own_keys(run, _replays(st)["ML-DSA-65"])[0])


def _only_one_key(run: dict, st: dict) -> None:  # type: ignore[type-arg]
    for k in _own_keys(run, _replays(st)["ML-DSA-65"])[1:]:
        run["keys"]["keys"].remove(k)


def _key_unexpected(run: dict, st: dict) -> None:  # type: ignore[type-arg]
    rep = _replays(st)["ML-DSA-65"]
    run["keys"]["keys"].append({"commit": rep["commit"], "js": rep["js"], "pkSha512": "f" * 128, "prepared": False})


def _key_repeated(run: dict, st: dict) -> None:  # type: ignore[type-arg]
    run["keys"]["keys"].append(dict(_own_keys(run, _replays(st)["ML-DSA-65"])[0]))


def _key_repeated_conflicting_first(run: dict, st: dict) -> None:  # type: ignore[type-arg]
    k = next(k for k in _own_keys(run, _replays(st)["ML-DSA-65"]) if k["prepared"])
    run["keys"]["keys"].insert(0, {**k, "blobSha512": H128})


def _key_status(run: dict, st: dict) -> None:  # type: ignore[type-arg]
    k = next(k for k in _own_keys(run, _replays(st)["ML-DSA-65"]) if k["prepared"])
    k["prepared"] = False
    k.pop("blobSha512")


def _key_argument(run: dict, st: dict) -> None:  # type: ignore[type-arg]
    next(k for k in _own_keys(run, _replays(st)["ML-DSA-65"]) if k["prepared"])["blobSha512"] = H128


def _key_no_digest(run: dict, st: dict) -> None:  # type: ignore[type-arg]
    next(k for k in _own_keys(run, _replays(st)["ML-DSA-65"]) if k["prepared"]).pop("blobSha512")


ONE, BOTH = frozenset({"ML-DSA-65"}), frozenset({"ML-DSA-65", "ML-DSA-87"})
ALTERATIONS: list[tuple[str, Callable[[dict, dict], None], frozenset[str], str]] = [  # type: ignore[type-arg]
    ("the runtime bytes of a replayed build are not the sealed ones", _alter_runtime, ONE, "runtimeEqual"),
    ("the runtime digest of a replayed build is absent", _drop_runtime, ONE, "runtimeEqual"),
    ("the forwarding probe is not the sealed one", _alter_forwarder, BOTH, "forwarderEqual"),
    ("the forwarding probe has no record", _drop_forwarder, BOTH, "forwarderEqual"),
    ("a key of the baseline is missing", _key_missing, ONE, "keysMissing"),
    ("all but one key of the baseline are missing", _only_one_key, ONE, "keysMissing"),
    ("a key the baseline does not hold is recorded", _key_unexpected, ONE, "keysUnexpected"),
    ("a key is recorded twice", _key_repeated, ONE, "keysDuplicate"),
    ("a key is recorded twice, the conflicting record first", _key_repeated_conflicting_first, ONE, "keysDuplicate"),
    ("a key has another preparation status", _key_status, ONE, "keyMismatches"),
    ("a key has another key-argument digest", _key_argument, ONE, "keyMismatches"),
    ("a prepared key has no key-argument digest", _key_no_digest, ONE, "keyMismatches"),
]


@pytest.mark.parametrize(("what", "alter", "affected", "field"), ALTERATIONS, ids=[a[0] for a in ALTERATIONS])
def test_a_replay_that_fails_a_gate_is_not_exact_and_no_candidate_of_its_lineage_passes(
    what: str,
    alter: Callable[[dict, dict], None],
    affected: frozenset[str],
    field: str,  # type: ignore[type-arg]
) -> None:
    st = suite()
    base = baseline.load(REPO, st)
    run = _sealed_run(base, st)
    alter(run, st)
    out = _compare(base, st, run)
    for ps, rep in _replays(st).items():
        r = out["replay"][rep["id"]]
        assert r["exact"] is (ps not in affected), (what, ps)
        if ps in affected:
            assert r[field] is False or len(r[field]) > 0, (what, field, r[field])
    assert out["summary"]["replayExact"] is False
    for s in st["subjects"]:
        if s["role"] != "candidate":
            continue
        c = out["candidates"][s["id"]]
        if s["parameterSet"] in affected:
            assert c["referenceReproduced"] is False and c["verdict"] == "REGRESSION_DETECTED", (what, s["id"])
            assert _all_cases_are_harness_failures(base, s, c), (what, s["id"])
        else:
            assert c["referenceReproduced"] is True and c["verdict"] == "NO_REGRESSION_DETECTED", (what, s["id"], c["detected"])


def test_a_runtime_digest_missing_on_both_sides_is_not_equality() -> None:
    st = suite()
    base = baseline.load(REPO, st)
    rep = _replays(st)["ML-DSA-65"]
    run = _sealed_run(base, st)
    _deployment(run, rep["id"]).pop("runtimeSha512")
    env = copy.deepcopy(base.environment)
    next(d for d in env["deployments"] if d["id"] == rep["lineage"]).pop("runtimeSha512")
    out = _compare(dataclasses.replace(base, environment=env), st, run)
    assert out["replay"][rep["id"]]["runtimeEqual"] is False and out["replay"][rep["id"]]["exact"] is False
    # and the same for the forwarding probe
    run = _sealed_run(base, st)
    _deployment(run, "harness-forward").pop("runtimeSha512")
    env = copy.deepcopy(base.environment)
    next(d for d in env["deployments"] if d["id"] == "harness-forward").pop("runtimeSha512")
    out = _compare(dataclasses.replace(base, environment=env), st, run)
    assert out["harness"]["forwarderRuntimeEqual"] is False and out["summary"]["replayExact"] is False
    assert all(r["forwarderEqual"] is False and r["exact"] is False for r in out["replay"].values())


def test_the_complete_inventory_is_the_baselines_and_an_empty_or_repeated_one_is_refused() -> None:
    st = suite()
    base = baseline.load(REPO, st)
    out = _compare(base, st, _sealed_run(base, st))
    for ps, rep in _replays(st).items():
        r = out["replay"][rep["id"]]
        expected = base.key_inventory(rep["lineage"])
        assert r["exact"] is True and r["keysExpected"] == r["keys"] == str(len(expected)) and len(expected) > 0, ps
        assert r["keysMissing"] == r["keysUnexpected"] == r["keysDuplicate"] == r["keyMismatches"] == [], ps
        assert r["runtimeEqual"] is True and r["forwarderEqual"] is True, ps
        assert any(prepared is False for prepared, _ in expected.values()), "the inventory holds the refused keys too"
    # a baseline that holds no key for the lineage establishes no inventory: never exact
    empty = dataclasses.replace(base, keys=[])
    run = _sealed_run(base, st)
    run["keys"]["keys"] = []
    assert all(r["exact"] is False and r["keysExpected"] == "0" for r in _compare(empty, st, run)["replay"].values())
    # a prepared key without a well-formed digest differs, also when the digest is missing on both sides
    assert compare.key_inventory_check({"p": (True, None)}, {"p": (True, None)}, [])["differing"] == ["p"]
    assert compare.key_inventory_check({"p": (False, None)}, {"p": (False, None)}, []) == {
        "missing": [],
        "unexpected": [],
        "duplicate": [],
        "differing": [],
    }
    # a baseline that holds a key twice is refused
    twice = dataclasses.replace(base, keys=[*base.keys, dict(base.keys[0])])
    with pytest.raises(baseline.BaselineError, match="two key records"):
        twice.key_inventory(next(iter(base.keys[0]["zknox"])))


def test_a_key_a_candidate_records_twice_is_a_harness_failure() -> None:
    st = suite()
    base = baseline.load(REPO, st)
    cand = next(s for s in st["subjects"] if s["role"] == "candidate")
    run = _sealed_run(base, st)
    k = _own_keys(run, cand)[0]
    run["keys"]["keys"].append(dict(k))
    c = _compare(base, st, run)["candidates"][cand["id"]]
    assert f"key-record:{k['pkSha512'][:16]}:duplicate" in c["regressions"]["HARNESS_INDUCED_FAILURE"]
    assert c["verdict"] == "REGRESSION_DETECTED"


# ----- the same altered records through both implementations: the Python comparison and the Node.js recount


@pytest.fixture(scope="module")
def node() -> str:
    exe = os.environ.get("WWQL_NODE") or shutil.which("node")
    if exe is None:
        if os.environ.get("WWQL_REQUIRED") == "1":
            pytest.fail("Node.js not found (set WWQL_NODE): the independent recount cannot run")
        pytest.skip("Node.js not found (set WWQL_NODE): the independent recount needs it")
    return exe


def _sha512(path: Path) -> str:
    return hashlib.sha512(path.read_bytes()).hexdigest()


def _package(root: Path, run: dict, st: dict) -> Path:  # type: ignore[type-arg]
    """Write a run's records as an unsealed package and compute its comparison with the command CI and the pipeline use."""
    pkg = root / "pkg"
    (pkg / "records" / "evm").mkdir(parents=True)
    (pkg / "inputs").mkdir()
    for name in ("suite.json", "controls.json", "fixtures-v1.json"):
        shutil.copyfile(SUITE_PATH.parent / name, pkg / "inputs" / name)
    shutil.copyfile(REPO / "evm" / "vreg-upstream.lock.json", pkg / "inputs" / "vreg-upstream.lock.json")
    for name, record in run.items():
        (pkg / "records" / "evm" / f"{name}.json").write_text(record_text(record), encoding="ascii", newline="\n")
    assert (
        vreg_cli.main(
            [
                "compare",
                "--suite",
                str(SUITE_PATH),
                "--run",
                str(pkg / "records" / "evm"),
                "--out",
                str(pkg / "records" / "comparison.json"),
            ]
        )
        == 0
    )
    return pkg


def _recount(node_exe: str, pkg: Path) -> tuple[int, dict[str, Any], str, str]:
    """Run the independent recount: its exit status, what it concluded itself, its last line and its mismatches."""
    p = subprocess.run(
        [node_exe, str(REPO / "evm" / "tools" / "vreg_verify.mjs"), str(pkg), str(REPO / "evidence" / "evm-mldsa-conformance-01")],
        capture_output=True,
        text=True,
        timeout=600,
        check=False,
    )
    lines = p.stdout.strip().splitlines()
    own = next((json.loads(line.removeprefix("recount ")) for line in lines if line.startswith("recount ")), {})
    return p.returncode, own, (lines[-1] if lines else ""), p.stderr


def _real_run(base: baseline.Baseline, st: dict) -> dict:  # type: ignore[type-arg]
    """The synthetic run with the digests a real run records, so that both implementations accept it as a run of the suite."""
    run = _sealed_run(base, st)
    run["environment"]["suiteSha512"] = _sha512(SUITE_PATH)
    run["environment"]["controlsSha512"] = _sha512(SUITE_PATH.parent / "controls.json")
    run["environment"]["pins"] = {"lockSha512": _sha512(REPO / "evm" / "vreg-upstream.lock.json")}
    return run


def test_both_implementations_find_the_unaltered_records_exact(node: str, tmp_path: Path) -> None:
    st = suite()
    base = baseline.load(REPO, st)
    pkg = _package(tmp_path, _real_run(base, st), st)
    cmp = json.loads((pkg / "records" / "comparison.json").read_text(encoding="ascii"))
    assert cmp["summary"]["replayExact"] is True and set(cmp["summary"]["candidates"].values()) == {"NO_REGRESSION_DETECTED"}
    status, own, last, err = _recount(node, pkg)
    assert status == 0 and last.endswith(" checks, 0 mismatches"), (last, err[:2000])
    assert set(own["replayExact"].values()) == {True} and own["verdicts"] == cmp["summary"]["candidates"]


def test_both_implementations_report_a_key_a_candidate_records_twice(node: str, tmp_path: Path) -> None:
    st = suite()
    base = baseline.load(REPO, st)
    cand = next(s for s in st["subjects"] if s["role"] == "candidate")
    run = _real_run(base, st)
    k = _own_keys(run, cand)[0]
    run["keys"]["keys"].append(dict(k))
    pkg = _package(tmp_path, run, st)
    cmp = json.loads((pkg / "records" / "comparison.json").read_text(encoding="ascii"))
    status, own, last, err = _recount(node, pkg)
    assert status == 0 and last.endswith(" checks, 0 mismatches"), (last, err[:2000])
    assert f"key-record:{k['pkSha512'][:16]}:duplicate" in cmp["candidates"][cand["id"]]["regressions"]["HARNESS_INDUCED_FAILURE"]
    assert cmp["candidates"][cand["id"]]["verdict"] == own["verdicts"][cand["id"]] == "REGRESSION_DETECTED"
    assert set(own["replayExact"].values()) == {True}


@pytest.mark.parametrize(("what", "alter", "affected", "field"), ALTERATIONS, ids=[a[0] for a in ALTERATIONS])
def test_both_implementations_refuse_an_exact_replay_on_the_same_altered_records(
    node: str,
    tmp_path: Path,
    what: str,
    alter: Callable[[dict, dict], None],
    affected: frozenset[str],
    field: str,  # type: ignore[type-arg]
) -> None:
    """The run's records are altered, not the comparison: the Python comparison and the Node.js recount each read the
    same altered records and each conclude, on their own, that the replay is not exact and that no candidate of the
    lineage passes; they agree on every field; and a comparison record that still claims an exact replay is rejected."""
    st = suite()
    base = baseline.load(REPO, st)
    honest = _package(tmp_path / "honest", _real_run(base, st), st)
    run = _real_run(base, st)
    alter(run, st)
    pkg = _package(tmp_path / "altered", run, st)
    cmp = json.loads((pkg / "records" / "comparison.json").read_text(encoding="ascii"))
    status, own, last, err = _recount(node, pkg)
    # the two implementations agree on every field of the comparison of the altered records
    assert status == 0 and last.endswith(" checks, 0 mismatches"), (what, last, err[:2000])
    for ps, rep in _replays(st).items():
        exact = ps not in affected
        assert cmp["replay"][rep["id"]]["exact"] is exact, (what, "python", ps)
        assert own["replayExact"][rep["id"]] is exact, (what, "node", ps)
    for s in st["subjects"]:
        if s["role"] == "candidate":
            verdict = "REGRESSION_DETECTED" if s["parameterSet"] in affected else "NO_REGRESSION_DETECTED"
            assert cmp["candidates"][s["id"]]["verdict"] == verdict, (what, "python", s["id"])
            assert own["verdicts"][s["id"]] == verdict, (what, "node", s["id"])
    # the altered records under the honest run's comparison record, which claims an exact replay: rejected at the gate
    shutil.copyfile(honest / "records" / "comparison.json", pkg / "records" / "comparison.json")
    status, own, last, err = _recount(node, pkg)
    assert status == 1 and not last.endswith(" 0 mismatches"), (what, last)
    for ps, rep in _replays(st).items():
        assert (f"MISMATCH {rep['id']} exact:" in err) is (ps in affected), (what, ps, err[:1500])
        assert own["replayExact"][rep["id"]] is (ps not in affected), (what, ps)


# ------------------------------------------------------------------------------------------------ the register


def test_the_committed_register_is_a_valid_version_1() -> None:
    doc = register.load(REGISTER_PATH)
    assert doc["version"] == "1" and doc["previous"] is None
    digests = register.verify_chain([REGISTER_PATH])
    assert digests == [hashlib.sha512(REGISTER_PATH.read_bytes()).hexdigest()]


def test_every_committed_register_version_extends_the_one_before() -> None:
    versions = sorted(REGISTER_PATH.parent.glob("fixtures-v*.json"))
    assert REGISTER_PATH in versions
    assert len(register.verify_chain(versions)) == len(versions)


def _v2(tmp: Path, v1: Path, mutate=None, previous_sha=None, added_in="2") -> Path:  # type: ignore[no-untyped-def]
    doc = json.loads(v1.read_text(encoding="ascii"))
    doc["version"] = "2"
    doc["previous"] = {"file": "experiments/vr01/fixtures-v1.json", "sha512": previous_sha or hashlib.sha512(v1.read_bytes()).hexdigest()}
    doc["fixtures"].append(
        {
            "id": "VRF-0014",
            "addedIn": added_in,
            "family": "ML-DSA",
            "class": "a newly found defect (test fixture)",
            "basis": "test",
            "source": {"kind": "lab", "ref": "test", "url": "https://example.invalid/"},
            "select": {"battery": "wycheproof", "labelIn": ["signature with hints in reverse order"]},
            "expect": "not-accepted",
        }
    )
    if mutate:
        mutate(doc)
    p = tmp / "fixtures-v2.json"
    p.write_text(json.dumps(doc, indent=1) + "\n", encoding="ascii")
    return p


def test_a_new_version_that_extends_version_1_is_accepted(tmp_path: Path) -> None:
    v1 = tmp_path / "fixtures-v1.json"
    shutil.copy(REGISTER_PATH, v1)
    v2 = _v2(tmp_path, v1)
    assert len(register.verify_chain([v1, v2])) == 2


@pytest.mark.parametrize(
    "how",
    ["changed-old-fixture", "dropped-old-fixture", "wrong-previous", "wrong-addedIn"],
)
def test_a_version_that_rewrites_history_is_refused(tmp_path: Path, how: str) -> None:
    v1 = tmp_path / "fixtures-v1.json"
    shutil.copy(REGISTER_PATH, v1)

    def change(doc: dict) -> None:
        doc["fixtures"][0]["expect"] = "accepted"

    def drop(doc: dict) -> None:
        del doc["fixtures"][0]

    kwargs: dict = {
        "changed-old-fixture": {"mutate": change},
        "dropped-old-fixture": {"mutate": drop},
        "wrong-previous": {"previous_sha": "0" * 128},
        "wrong-addedIn": {"added_in": "1"},
    }[how]
    v2 = _v2(tmp_path, v1, **kwargs)
    with pytest.raises(register.RegisterError):
        register.verify_chain([v1, v2])


def test_fixture_statuses_never_count_an_unexecuted_input_as_held() -> None:
    f = {"id": "VRF-9999", "expect": "not-accepted"}
    exp = {"a": "invalid", "b": "invalid"}
    assert register.evaluate(f, {"a": "REJECT", "b": "REVERT"}, exp)["status"] == "held"
    assert register.evaluate(f, {"a": "REJECT"}, exp)["status"] == "not-executed"
    assert register.evaluate(f, {"a": "REJECT", "b": "NOT_EXPRESSIBLE"}, exp)["status"] == "unsupported"
    assert register.evaluate(f, {"a": "REJECT", "b": "NO_VERDICT"}, exp)["status"] == "no-verdict"
    worst = register.evaluate(f, {"a": "UNEXPECTED", "b": "NO_VERDICT"}, exp)
    assert worst["status"] == "harness-failure" and worst["harnessFailure"] == ["a"] and worst["noVerdict"] == ["b"]
    assert register.evaluate(f, {"a": "ACCEPT", "b": "NO_VERDICT"}, exp)["status"] == "violated"
    assert register.evaluate(f, {}, {})["status"] == "not-applicable"
    assert register.evaluate(f, {"a": "REJECT", "b": "REVERT"}, exp)["inputs"] == 2
    g = {"id": "VRF-9998", "expect": "as-reference"}
    assert register.evaluate(g, {"a": "ACCEPT"}, {"a": "invalid"}, {"a": "ACCEPT"})["status"] == "held"
    assert register.evaluate(g, {"a": "REVERT"}, {"a": "invalid"}, {"a": "ACCEPT"})["status"] == "violated"
    assert register.evaluate(g, {"a": "ACCEPT"}, {"a": "invalid"}, {})["status"] == "not-executed"
    with pytest.raises(register.RegisterError):
        register.evaluate(f, {"a": "REJECT"}, {"a": "valid"})


def test_every_battery_selector_names_cases_of_the_sealed_baseline_with_the_right_expectation() -> None:
    base = baseline.load(REPO, suite())
    doc = register.load(REGISTER_PATH)
    for f in doc["fixtures"]:
        if "battery" in f["select"]:
            ids = register.select_cases(f, base.cases)
            assert ids, f["id"]
            register.battery_class_check(f, ids, base.cases)


# ------------------------------------------------------------------------------------------------ the release-change detector


def test_ls_remote_parsing_and_detection() -> None:
    text = (
        "549030856caec615f56011a20d379b2e74842b44\trefs/heads/perf/dot-kernels\n"
        + "d46aa70004de4ef9cd39c37a14154189d258495a refs/heads/mldsa87\n"
    )
    refs = detect.parse_ls_remote(text)
    assert refs["refs/heads/perf/dot-kernels"].startswith("54903085")  # as ls-remote prints it (TAB)
    assert refs["refs/heads/mldsa87"].startswith("d46aa700")
    with pytest.raises(ValueError):
        detect.parse_ls_remote("not a line\n")
    watch = [
        {
            "repository": "https://github.com/ZKNoxHQ/ETHDILITHIUM",
            "ref": "refs/heads/perf/dot-kernels",
            "pinned": "549030856caec615f56011a20d379b2e74842b44",
        },
        {"repository": "https://github.com/ZKNoxHQ/ETHDILITHIUM", "ref": "refs/heads/mldsa87", "pinned": "0" * 40},
        {"repository": "https://github.com/ZKNoxHQ/ETHDILITHIUM", "ref": "refs/heads/gone", "pinned": "1" * 40},
        {"repository": "https://github.com/C2SP/wycheproof", "ref": "refs/heads/main", "pinned": "2" * 40},
    ]
    rep = detect.detect(watch, {"https://github.com/ZKNoxHQ/ETHDILITHIUM": refs})
    assert [r["status"] for r in rep["refs"]] == ["unchanged", "changed", "absent", "not-observed"]
    assert rep["result"] == "CHANGED"
    assert detect.detect(watch[:1], {"https://github.com/ZKNoxHQ/ETHDILITHIUM": refs})["result"] == "UNCHANGED"
    assert detect.slug("https://github.com/C2SP/wycheproof") == "github.com_C2SP_wycheproof.ls-remote.txt"
    with pytest.raises(ValueError):
        detect.slug("file:///etc/passwd")


# ------------------------------------------------------------------------------------------------ the suite's inputs


def test_the_suite_is_consistent_with_its_pins_controls_and_classifications() -> None:
    s = suite()
    lock = json.loads((REPO / "evm" / "vreg-upstream.lock.json").read_text(encoding="ascii"))
    assert {k: v["commit"] for k, v in lock["subjects"].items()} == {x["id"]: x["commit"] for x in s["subjects"]}
    for x in s["subjects"]:
        assert any(f.startswith(x["commit"] + "/" + x["entry"]) for f in lock["files"]), x["id"]
        assert any(r["ref"] == "refs/heads/" + x["branch"] for r in s["watch"]["refs"]), x["id"]
    for lineage in s["baseline"]["lineages"]:
        assert [x for x in s["subjects"] if x["lineage"] == lineage and x["role"] == "baseline-replay"]
    controls = json.loads((REPO / s["controls"]).read_text(encoding="ascii"))["controls"]
    candidates = {x["id"] for x in s["subjects"] if x["role"] == "candidate"}
    assert {c["targets"] for c in controls} == set(taxonomy.REGRESSION_CLASSES)
    for c in controls:
        assert c["base"] in candidates and c["expect"] == [c["targets"]]
    div = json.loads((REPO / s["diversity"]).read_text(encoding="ascii"))
    assert {x["id"] for x in div["subjects"]} == {x["id"] for x in s["subjects"]}
    assert div["cryptographic"]["classification"] == "none"


def test_the_suite_inputs_carry_no_value_shaped_like_a_private_key() -> None:
    # the lab's secret scan (tools/secret_scan.py) reads 0x followed by 64 hex digits as a private key's shape; the
    # suite's public constants (the patch targets of the controls) are written without the prefix
    shape = re.compile(r"(?<![0-9a-fA-F])0x[0-9a-fA-F]{64}(?![0-9a-fA-F])")
    for p in sorted((REPO / "experiments" / "vr01").glob("*.json")):
        assert not shape.search(p.read_text(encoding="ascii")), p.name


def test_the_sealed_baseline_is_refused_when_it_is_not_the_one_named(tmp_path: Path) -> None:
    s = suite()
    s["baseline"]["identity"] = "0" * 128
    with pytest.raises(baseline.BaselineError):
        baseline.load(REPO, s)
    copy = tmp_path / "evidence" / "evm-mldsa-conformance-01"
    shutil.copytree(REPO / suite()["baseline"]["package"], copy)
    rec = copy / "records" / "evm" / "verdicts.json"
    rec.write_bytes(rec.read_bytes().replace(b'"ACCEPT"', b'"REJECT"', 1))
    with pytest.raises(baseline.BaselineError):
        baseline.load(tmp_path, suite())
