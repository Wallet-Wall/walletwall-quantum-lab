"""Signature margins 01: the sealed evidence package.

These tests read the committed package (evidence/signature-margins-01). Its artifacts must verify, must have been
produced from the committed parameter files, and must still be what the current code computes. The generated tables
must be the rendering of the package; the research record must quote the package's identity and producing commit, and
every decimal figure it states must be a figure of the package. Kept apart from test_signature_margins.py because the
mutation controls copy the repository without this package.
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import shutil
import subprocess
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from walletwall_quantum import artifact, evidence
from walletwall_quantum.digest import TAG_LAB_RESULTS, l1_digest
from walletwall_quantum.jsonstrict import admit
from walletwall_quantum.margins import sigmodel

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), os.pardir, os.pardir))
SEALED = Path(REPO, "evidence", "signature-margins-01")
RESULTS = Path(REPO, "research", "signature-margins-01-results.md")
RECORD = Path(REPO, "research", "SIGNATURE-MARGINS-01.md")
HANDOFF = Path(REPO, "research", "signature-margins-01-handoff.md")
MODEL = SEALED / "ql04" / "ql04-signature-margins-01.json"
FORMULA = SEALED / "ql04" / "ql04-few-time-validation-01.json"


def _admit(path: Path) -> Any:
    return admit(path.read_bytes())


def _json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="ascii"))


def _report_tool() -> ModuleType:
    spec = importlib.util.spec_from_file_location("sigm_report", os.path.join(REPO, "tools", "sigm_report.py"))
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _identity() -> str:
    return (SEALED / "MANIFEST.wwip.identity.txt").read_text(encoding="ascii").split()[0]


def test_the_package_checks_and_holds_what_the_record_says() -> None:
    assert evidence.passed(evidence.check(str(SEALED)))
    files = sorted(str(p.relative_to(SEALED)).replace(os.sep, "/") for p in SEALED.rglob("*") if p.is_file())
    assert files == [
        "MANIFEST.wwip.identity.txt",
        "MANIFEST.wwip.json",
        "SHA512SUMS",
        "inputs/environment.json",
        "inputs/sources.json",
        "ql04/ql04-few-time-validation-01.json",
        "ql04/ql04-signature-margins-01.json",
        "verification/negative-controls.json",
        "verification/recount.json",
        "verification/reproduction.json",
        "verification/test-runs.json",
    ]
    record = RECORD.read_text(encoding="ascii")
    producer = _json(SEALED / "verification" / "reproduction.json")["producedFrom"]
    assert len(_identity()) == 128 and _identity() in record
    assert len(producer) == 40 and producer in record
    assert "PACKAGE_IDENTITY" not in record and "PRODUCING_COMMIT" not in record
    assert _json(SEALED / "inputs" / "environment.json")["gitHead"] == producer
    assert _json(SEALED / "inputs" / "environment.json")["gitStatus"] == ""


def test_the_sealed_package_still_renders_as_published(tmp_path: Path) -> None:
    tool = _report_tool()
    out = tmp_path / "results.md"
    assert tool.main([str(SEALED), str(out)]) == 0
    assert out.read_bytes() == RESULTS.read_bytes()
    assert tool.main([str(SEALED), str(RESULTS), "--check"]) == 0
    assert b"\r" not in RESULTS.read_bytes() and RESULTS.read_bytes().isascii()
    # An edited table is seen.
    out.write_bytes(RESULTS.read_bytes().replace(b"128.6297", b"128.6298"))
    assert tool.main([str(SEALED), str(out), "--check"]) == 1


def test_the_sealed_model_artifact_is_what_the_code_computes() -> None:
    sealed = _admit(MODEL)
    report = artifact.verify(sealed)
    assert artifact.schema_valid(sealed)
    assert sealed["inputs"] == _admit(Path(REPO, "experiments", "ql04", "signature-margins-01.params.json"))
    assert sealed["provenance"]["sourceRevision"]["dirty"] is False
    assert l1_digest(TAG_LAB_RESULTS, sigmodel.run_signature_model(sealed["inputs"])) == report["resultsCommitment"]
    results = sealed["results"]
    assert sigmodel.signature_model_ok(results)
    assert results["publishedAgreement"]["rowsCompared"] == results["publishedAgreement"]["rowsAgreeing"] == "132"
    assert len(results["standardsAgreement"]["cells"]) == 6
    # Hand-typed expectations: the rendering must carry these lines.
    rendered = RESULTS.read_text(encoding="ascii")
    for line in (
        "| 128s | 128 | 231 | 221 | 211 | 83 | 2^64 | 133.7493 | 5.7493 |",
        "| 256f | 256 | 383 | 373 | 362.9999 | 106.9999 | 2^64 | 255.914 | -0.086 |",
        "| 128-24 | 128 | 166 | 155.9891 | 142.0505 | 14.0505 | 2^24 | 128.6297 | 0.6297 |",
        "| 128-24 | 112 | 27.24 | 3.24 | yes |",
        "| 192-24 | 128 | 31.77 | 7.77 | yes |",
        "| 256-24 | 192 | 29.98 | 5.98 | yes |",
        "| 128-24 | 128 | 128.6297 | 118.8534 | 107.6774 | 95.9166 | 83.9792 | 36.0675 |",
        "| 128f | 34 | 34 | 264 | 136 | 132 | 128 | no | no |",
        "| 128-24 | 21 | 21 | 166 | 84 | 83 | 128 | yes | yes |",
        "| rls128cs1 | README.md | 112 | 27.25 | 27.25 | yes |",
        "| W-1-reduced | pkg/slhdsa/param_test.go | 128 | 55.34 | 55.34 | yes |",
        "Rows compared: 132. Rows agreeing: 132. All agree: yes.",
    ):
        assert line in rendered, line


def test_the_sealed_formula_check_is_what_the_code_computes() -> None:
    sealed = _admit(FORMULA)
    report = artifact.verify(sealed)
    assert artifact.schema_valid(sealed)
    assert sealed["inputs"] == _admit(Path(REPO, "experiments", "ql04", "few-time-validation.params.json"))
    assert sealed["provenance"]["sourceRevision"]["dirty"] is False
    assert l1_digest(TAG_LAB_RESULTS, sigmodel.run_few_time_validation(sealed["inputs"])) == report["resultsCommitment"]
    summary = sealed["results"]["summary"]
    assert sigmodel.few_time_ok(sealed["results"])
    assert (summary["enumerationRows"], summary["exactRows"], summary["samplingRows"]) == ("8", "10", "8")


def test_the_verification_records_are_consistent() -> None:
    reproduction = _json(SEALED / "verification" / "reproduction.json")
    for name, path in (("ql04-signature-margins-01.json", MODEL), ("ql04-few-time-validation-01.json", FORMULA)):
        entry = reproduction["artifacts"][name]
        assert entry["resultsIdentical"] is True and entry["inputsIdentical"] is True
        assert entry["resultsCommitmentRun1"] == entry["resultsCommitmentRun2"] == _admit(path)["commitments"]["results"]
        assert entry["sourceCommit"] == reproduction["producedFrom"] and entry["sourceDirty"] is False
    assert len(reproduction["recomputeCheck"]) == 4 and all("IDENTICAL" in line for line in reproduction["recomputeCheck"])
    controls = _json(SEALED / "verification" / "negative-controls.json")
    assert controls["mutants"] == controls["killedByIntendedTest"] == "32"
    assert [c["verdict"] for c in controls["results"]] == ["KILLED"] * 32
    assert all(c["intendedTest"] in c["failedTests"] for c in controls["results"])
    assert "passed" in controls["baselineBefore"] and "failed" not in controls["baselineBefore"] + controls["baselineAfter"]
    recount = _json(SEALED / "verification" / "recount.json")
    assert recount["differences"] == "0"
    assert int(recount["rowsRecounted"]) + int(recount["rowsNotComputed"]) == 9 * 30
    assert recount["publishedRows"] == recount["publishedAgreeing"] == recount["publishedConfirmed"] == "132"
    assert recount["thresholdsConfirmed"] == "18"
    tests = _json(SEALED / "verification" / "test-runs.json")
    assert tests["commit"] == reproduction["producedFrom"]
    assert re.fullmatch(r"\d+ passed.*", tests["summary"]) and "failed" not in tests["summary"]
    sources = _json(SEALED / "inputs" / "sources.json")["sources"]
    assert sum(1 for s in sources if "copySha512" in s) == 5
    pins = {f["path"]: f["sha512"] for f in _admit(MODEL)["inputs"]["publishedThresholds"]["files"]}
    assert sorted(pins.values()) == sorted(s["copySha512"] for s in sources if "slh-dsa-rls" in s["title"])
    assert all(s["status"].startswith("not read") or "not retrieved again" in s["status"] for s in sources if "copySha512" not in s)


def test_every_decimal_figure_in_the_record_and_the_handoff_is_a_figure_of_the_package() -> None:
    def strings(node: Any) -> set[str]:
        if isinstance(node, str):
            return {node}
        if isinstance(node, dict):
            return set().union(*(strings(v) for v in node.values())) if node else set()
        if isinstance(node, list):
            return set().union(*(strings(v) for v in node)) if node else set()
        return set()

    known = strings(_admit(MODEL)["results"]) | strings(_admit(FORMULA)["results"])
    # Version numbers that are not figures: WWIP 0.1 and the submission's round 3.1.
    allowed = {"0.1", "3.1"}
    for path in (RECORD, HANDOFF):
        text = "\n".join(line for line in path.read_text(encoding="ascii").splitlines() if not line.startswith("#"))
        # Section numbers are not figures.
        text = re.sub(r"sections? \d+(\.\d+)?((,| and| to) \d+(\.\d+)?)*", "", text)
        figures = set(re.findall(r"(?<![\w.`/-])-?\d+\.\d+(?![\w.])", text))
        missing = sorted(f for f in figures if not {f, f.lstrip("-"), "-" + f} & known and f not in allowed)
        assert not missing, f"{path.name}: {missing}"
        assert len(figures) > (20 if path == RECORD else 4)


def test_the_independent_recount_accepts_the_sealed_artifact() -> None:
    node = os.environ.get("WWQL_NODE") or shutil.which("node")
    if not node:
        if os.environ.get("WWQL_REQUIRED") == "1":
            pytest.fail("Node.js not found (set WWQL_NODE): the independent recount cannot run")
        pytest.skip("Node.js not found (set WWQL_NODE): the independent recount needs it")
    p = subprocess.run(
        [node, os.path.join(REPO, "tools", "sigm_recount.mjs"), str(MODEL)], capture_output=True, text=True, timeout=600, check=False
    )
    assert p.returncode == 0, p.stdout + p.stderr
    tally = json.loads(p.stdout.strip().splitlines()[-1][len("recount ") :])
    sealed = _json(SEALED / "verification" / "recount.json")
    assert {k: str(v) for k, v in tally.items()} == {k: v for k, v in sealed.items() if k != "statement"}
