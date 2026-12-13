"""Verifier regression framework: vocabulary, comparison rules, the append-only register, the release-change detector
and the suite's inputs. Everything here runs without an EVM; test_vreg_sealed.py checks the sealed package."""

from __future__ import annotations

import hashlib
import json
import re
import shutil
from fractions import Fraction
from pathlib import Path

import pytest

from walletwall_quantum.vreg import baseline, compare, detect, register, taxonomy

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
    assert cost["candidateGas"] == {"n": "1", "min": "40000", "max": "40000", "mean": "40000"}
    assert cost["ratio"]["n"] == "1" and cost["increased"] == "0" and cost["largestIncrease"] == "0"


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


def test_a_binding_input_the_candidate_did_not_run_is_a_harness_failure() -> None:
    base = baseline.load(REPO, suite())
    row = {"outcome": "REVERT", "gas": "5000", "keySha512": "k", "signatureSha512": "s"}
    replay = {"BX-NEW": dict(row), "NOBLE": {"outcome": "RECORD"}}
    res = compare.compare_binding(base, "ML-DSA-65", "zknox-65-calldata", replay, {}, reference_ok=True)
    assert res["harness"] == ["BX-NEW"] and res["rows"][0]["candidate"] == "NOT_EXECUTED"
    same = compare.compare_binding(base, "ML-DSA-65", "zknox-65-calldata", replay, {"BX-NEW": dict(row)}, reference_ok=True)
    assert same["harness"] == [] and same["changes"] == []
    looser = compare.compare_binding(
        base, "ML-DSA-65", "zknox-65-calldata", replay, {"BX-NEW": {**row, "outcome": "ACCEPT"}}, reference_ok=True
    )
    assert looser["changes"] == ["BX-NEW"] and looser["rows"][0]["direction"] == "looser"


def test_decimal_rounds_half_up_and_tolerance_is_bounded() -> None:
    assert compare.decimal(Fraction(2, 3)) == "0.6667"
    assert compare.decimal(Fraction(1, 20000)) == "0.0001"
    assert compare.decimal(Fraction(3, 1)) == "3.0000"
    with pytest.raises(ValueError):
        compare.tolerance("1")
    with pytest.raises(ValueError):
        compare.tolerance("-0.1")


def test_boundary_wrong_verdicts_and_unreadable_results_are_told_apart() -> None:
    sweeps = [
        {
            "subject": "s",
            "id": "C-1",
            "expected": "invalid",
            "full": {"outcome": "REJECT", "gas": "100"},
            "least": {"stipend": "90", "outcome": "REJECT", "gas": "88"},
            "response": {"stipend": "85", "outcome": "REVERT", "gas": "84"},
            "samples": [{"stipend": "80", "outcome": "ACCEPT", "gas": "80"}, {"stipend": "70", "outcome": "NO_VERDICT", "gas": "70"}],
        },
        {
            "subject": "s",
            "id": "C-2",
            "expected": "valid",
            "full": {"outcome": "ACCEPT", "gas": "100"},
            "least": {"stipend": "90", "outcome": "ACCEPT", "gas": "88"},
            "response": {"stipend": "90", "outcome": "ACCEPT", "gas": "88"},
            "samples": [{"stipend": "80", "outcome": "UNEXPECTED", "gas": "80"}],
        },
    ]
    b = compare.boundary_summary(sweeps, "s")
    assert b["wrong"] == ["C-1"]
    assert b["unreadable"] == ["C-2"]


# ------------------------------------------------------------------------------------------------ the register


def test_the_committed_register_is_a_valid_version_1() -> None:
    doc = register.load(REGISTER_PATH)
    assert doc["version"] == "1" and doc["previous"] is None
    digests = register.verify_chain([REGISTER_PATH])
    assert digests == [hashlib.sha512(REGISTER_PATH.read_bytes()).hexdigest()]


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
    assert register.evaluate(f, {"a": "REJECT", "b": "NOT_EXPRESSIBLE"}, exp)["status"] == "not-executed"
    assert register.evaluate(f, {"a": "ACCEPT", "b": "NO_VERDICT"}, exp)["status"] == "violated"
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
