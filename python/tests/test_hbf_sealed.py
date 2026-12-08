"""Hash-based feasibility 01: the sealed evidence package.

These tests read the committed package (evidence/hash-based-feasibility-01). No gas figure may stand without a
correct output, the analysis must be the one its inputs give when it is computed again, a draft parameter set must
never be presented as measured, the generated tables must be the rendering of the package, and the research record
must quote the package's identity, its producing commit and its headline figures. Kept apart from test_hbf.py
because the mutation controls copy the repository without this package.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
from pathlib import Path
from types import ModuleType
from typing import Any

from walletwall_quantum.hbf import TX_GAS_CAP, analysis
from walletwall_quantum.jcs import canonicalize

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), os.pardir, os.pardir))
SEALED = Path(REPO, "evidence", "hash-based-feasibility-01")
INPUT_PACKAGE = Path(REPO, "evidence", "diverse-authorization-01")
RESULTS = Path(REPO, "research", "hash-based-feasibility-01-results.md")
RECORD = Path(REPO, "research", "HASH-BASED-FEASIBILITY-01.md")
PARAMS = Path(REPO, "experiments", "hbf01", "parameter-sets.json")
EVM_RECORDS = ("environment", "deployments", "digests", "primitives")
DRAFT_SETS = {"SLH-DSA-SHA2-128-24", "SLH-DSA-SHA2-192-24", "SLH-DSA-SHA2-256-24"}


def load(*parts: str) -> Any:
    return json.loads(Path(SEALED, *parts).read_text(encoding="ascii"))


def sha512(path: Path) -> str:
    return hashlib.sha512(path.read_bytes()).hexdigest()


def report_tool() -> ModuleType:
    spec = importlib.util.spec_from_file_location("hbf_report", os.path.join(REPO, "tools", "hbf_report.py"))
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_no_gas_figure_stands_without_a_correct_output() -> None:
    digests = load("records", "evm", "digests.json")
    measured = [r for r in digests["rows"] if r["measured"]]
    assert len(measured) >= 5
    for row in digests["rows"]:
        assert row["measured"] or row["readings"] == []
        for r in row["readings"]:
            assert ("gas" in r) == (r["outcome"] == "CORRECT")
            assert r["outcome"] in ("CORRECT", "WRONG_DIGEST", "FAILED")
            if not row["deployable"]:
                assert r["cappedOutcome"] == "NOT_DEPLOYABLE"
    for row in load("records", "evm", "primitives.json")["rows"]:
        for name in ("F", "H", "Tk", "Tlen"):
            assert row[name]["linear"] is True and row[name]["knownAnswer"] is True and int(row[name]["gas"]) > 0
        # F is SHA-256 in every set; H and T are SHA-512 exactly in the sets with n = 24 and n = 32
        assert row["wide"] == (int(row["n"]) > 16) == row["H"]["hash"].startswith("SHA-512")
        assert (int(row["H"]["sha512Blocks"]) == 1) == row["wide"]


def test_a_build_that_did_not_compile_or_cannot_deploy_is_reported_as_such() -> None:
    deployments = {(r["probe"], r["profile"]): r for r in load("records", "evm", "deployments.json")["rows"]}
    digests = {(r["implementation"], r["profile"]): r for r in load("records", "evm", "digests.json")["rows"]}
    for key, d in deployments.items():
        if key[0] == "primitives":
            continue
        if not d["compiled"]:
            assert digests[key]["measured"] is False and "compileError" in d
            continue
        fits = int(d["eip170Headroom"]) >= 0
        assert digests[key]["deployable"] is fits
        assert d["networks"]["capped"]["deployed"] is fits and d["networks"]["uncapped"]["deployed"] is fits
        assert ("unlimited" in d["networks"]) is (not fits)
    assert any(not d["compiled"] for d in deployments.values())
    assert any(d["compiled"] and int(d["eip170Headroom"]) < 0 for d in deployments.values())


def test_the_analysis_is_what_its_inputs_give_when_computed_again() -> None:
    sealed = load("records", "analysis.json")
    for name in EVM_RECORDS:
        assert sealed["inputs"]["evmRecords"][name] == sha512(SEALED / "records" / "evm" / f"{name}.json")
    assert sealed["inputs"]["parameterSets"]["sha512"] == sha512(SEALED / "inputs" / "parameter-sets.json") == sha512(PARAMS)
    identity = (INPUT_PACKAGE / "MANIFEST.wwip.identity.txt").read_text(encoding="ascii").split()[0]
    assert sealed["inputs"]["sealedPackage"]["manifestIdentity"] == identity
    again = analysis.analyze(str(INPUT_PACKAGE), str(SEALED / "records" / "evm"), str(PARAMS))
    assert (canonicalize(again) + "\n").encode("ascii") == (SEALED / "records" / "analysis.json").read_bytes()


def test_the_pins_and_the_environment_in_the_package_are_the_committed_ones() -> None:
    env = load("records", "evm", "environment.json")
    for lock, recorded in (
        ("slh-upstream.lock.json", env["upstream"]["verifier"]["pinLockSha512"]),
        ("sha512-upstream.lock.json", env["upstream"]["sha512PinLockSha512"]),
    ):
        assert sha512(SEALED / "inputs" / lock) == sha512(Path(REPO, "evm", lock)) == recorded
    assert int(env["limits"]["eip7825TxGasCap"]) == TX_GAS_CAP
    assert env["evm"]["capped"]["hardfork"] == "osaka" and env["evm"]["capped"]["contractSizeLimits"] is True
    assert env["evm"]["unlimited"]["contractSizeLimits"] is False
    for u in env["upstream"]["sha512"].values():
        assert u["license"] == "MIT" and len(u["commit"]) == 40


def test_a_draft_parameter_set_is_never_presented_as_measured() -> None:
    a = load("records", "analysis.json")
    assert {r["parameterSet"] for r in a["decomposition"]}.isdisjoint(DRAFT_SETS)
    assert {r["parameterSet"] for r in a["outOfSample"]}.isdisjoint(DRAFT_SETS)
    by_name = {r["parameterSet"]: r for r in a["projections"]}
    assert DRAFT_SETS <= set(by_name)
    for name, row in by_name.items():
        draft = name in DRAFT_SETS
        assert row["measuredHere"] is (not draft)
        assert (row["source"] == "sp800-230-ipd") is draft
        # a measurement is the sealed transaction of a measured set, one figure and not a range; nothing else is one
        marked = [s for s in row["scenarios"] if s["isMeasurement"]]
        assert len(marked) == (0 if draft else 1)
        assert ("remainderBoundedBy" in row) is draft
        if draft:
            assert all(int(s["transactionGasLow"]) < int(s["transactionGasHigh"]) for s in row["scenarios"])
    assert "draft" in a["inputs"]["parameterSets"]["sources"]["sp800-230-ipd"]["status"]
    results = RESULTS.read_text(encoding="ascii")
    assert results.count("| derived for a draft set |") == 9 and "Only the rows marked `measured` are measurements." in results
    assert results.count("| measured | as measured (sealed) |") == 6


def test_verdicts_follow_from_their_ranges_and_measurements_are_the_sealed_transactions() -> None:
    a = load("records", "analysis.json")
    sealed = {r["parameterSet"]: r["measured"] for r in a["decomposition"]}
    for row in a["projections"]:
        for s in row["scenarios"]:
            low, high = int(s["transactionGasLow"]), int(s["transactionGasHigh"])
            assert low <= high
            expected = "below the cap" if high <= TX_GAS_CAP else ("above the cap" if low > TX_GAS_CAP else "not settled by the model")
            assert s["verdict"] == expected
            if s["isMeasurement"]:
                tx = int(sealed[row["parameterSet"]]["transactionGas"])
                assert low == high == tx and s["id"] == "verifier-as-measured"
                assert (s["verdict"] == "below the cap") is sealed[row["parameterSet"]]["fitsCap"]
        even = row["breakEvenGasPerCompression"]
        assert even is None or (row["wide"] and 0 <= int(even["low"]) <= int(even["high"]))
        assert row["wide"] or even is None
    # what the earlier study measured: only the category 1 sets fit a transaction
    for name, m in sealed.items():
        assert m["fitsCap"] is name.endswith(("128s", "128f"))


def test_the_out_of_sample_check_is_reported_as_it_came_out() -> None:
    a = load("records", "analysis.json")
    assert len(a["outOfSample"]) == 6
    for r in a["outOfSample"]:
        low, high, measured = int(r["predictedLow"]), int(r["predictedHigh"]), int(r["measured"])
        assert r["inside"] is (low <= measured <= high)
        assert (r["missPercent"] == "0.0") or not r["inside"]
        assert float(r["missPercent"]) < 1.0


def test_the_generated_tables_are_the_rendering_of_the_package() -> None:
    assert report_tool().render(str(SEALED)) == RESULTS.read_text(encoding="ascii")


def test_the_two_runs_were_identical_and_every_control_was_caught() -> None:
    rep = load("verification", "reproduction.json")
    assert rep["allIdentical"] is True and len(rep["records"]) == 5 and all(r["identical"] for r in rep["records"])
    nc = load("verification", "negative-controls.json")
    assert nc["mutants"] == nc["killedByIntendedTest"] == str(len(nc["results"])) and int(nc["mutants"]) >= 16
    assert all(r["verdict"] == "KILLED" for r in nc["results"])
    assert nc["commit"] == rep["commit"] == load("verification", "test-runs.json")["commit"]


def test_the_record_quotes_the_package_and_its_headline_figures() -> None:
    record = RECORD.read_text(encoding="ascii")
    identity = (SEALED / "MANIFEST.wwip.identity.txt").read_text(encoding="ascii").split()[0]
    assert f"`{identity}`" in record
    assert f"`{load('verification', 'reproduction.json')['commit']}`" in record
    assert "MANIFEST_IDENTITY" not in record and "PRODUCING_COMMIT" not in record
    a = load("records", "analysis.json")
    for row in a["decomposition"]:
        if row["wide"]:
            assert f"| {row['sha512SharePercent']} |" in record
            assert f"{int(row['measured']['forwardedCallGas']):,}" in record
    m = a["model"]
    for figure in (
        m["gasOfF"],
        f"{int(m['gasOfHWide']):,}",
        m["gasOfHNarrow"],
        m["hWideOverNarrow"],
        f"{int(m['callFit']['perBlockInContext']):,}",
        f"{int(m['perBlockIsolated']):,}",
    ):
        assert figure in record
    for row in a["projections"]:
        even = row["breakEvenGasPerCompression"]
        if even is not None and row["parameterSet"].endswith(("192s", "256s", "-24")):
            low, high = int(even["low"]), int(even["high"])
            assert (f"{low:,}" if low == high else f"{low:,} to {high:,}") in record


def test_the_sealed_input_package_is_unchanged() -> None:
    # the study reads the package of diverse authorization 01; its manifest must still describe its files
    manifest = json.loads((INPUT_PACKAGE / "MANIFEST.wwip.json").read_text(encoding="ascii"))
    listed = (INPUT_PACKAGE / "SHA512SUMS").read_text(encoding="ascii").splitlines()
    assert len(listed) >= 15 and manifest
    for line in listed:
        digest, name = line.split(maxsplit=1)
        assert sha512(INPUT_PACKAGE / name.lstrip("*")) == digest
