"""Security margins 01: the sealed evidence package.

These tests read the committed package (evidence/security-margins-01). Its artifacts must verify, must have been
produced from the committed parameter files, and must still be what the current code computes: a change to the model
that alters a result is caught here even if every unit test was updated with it. The generated tables must be the
rendering of the package, and the research record must quote the package's identity. Kept apart from test_margins.py
because the mutation controls copy the repository without this package.
"""

from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
from types import ModuleType
from typing import Any

from walletwall_quantum import artifact
from walletwall_quantum.digest import TAG_LAB_RESULTS, l1_digest
from walletwall_quantum.jsonstrict import admit
from walletwall_quantum.margins import model

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), os.pardir, os.pardir))
SEALED = Path(REPO, "evidence", "security-margins-01")
RESULTS = Path(REPO, "research", "security-margins-01-results.md")
RECORD = Path(REPO, "research", "SECURITY-MARGINS-01.md")


def _admit(path: Path) -> Any:
    return admit(path.read_bytes())


def _report_tool() -> ModuleType:
    spec = importlib.util.spec_from_file_location("margins_report", os.path.join(REPO, "tools", "margins_report.py"))
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_sealed_package_still_renders_as_published(tmp_path: Path) -> None:
    tool = _report_tool()
    out = tmp_path / "results.md"
    assert tool.main(["margins_report.py", str(SEALED), str(out)]) == 0
    assert out.read_bytes() == RESULTS.read_bytes()
    assert tool.main(["margins_report.py", str(SEALED), str(RESULTS), "--check"]) == 0
    assert b"\r" not in RESULTS.read_bytes() and RESULTS.read_bytes().isascii()


def test_the_sealed_model_artifact_is_what_the_code_computes() -> None:
    sealed = _admit(SEALED / "ql04" / "ql04-security-margins-01.json")
    report = artifact.verify(sealed)
    assert artifact.schema_valid(sealed)
    assert sealed["inputs"] == _admit(Path(REPO, "experiments", "ql04", "security-margins-01.params.json"))
    assert sealed["provenance"]["sourceRevision"]["dirty"] is False
    assert l1_digest(TAG_LAB_RESULTS, model.run_model(sealed["inputs"])) == report["resultsCommitment"]
    results = sealed["results"]
    assert results["standardsAgreement"]["allAgree"] is True
    assert results["standardsAgreement"]["cellsChecked"] == results["standardsAgreement"]["cellsAgreeing"] == "96"
    assert results["standardsAgreement"]["cellsReproduced"] == "94"
    assert [row["identical"] for row in results["latticeParameterIdentity"]] == [True, True, True]
    # Hand-typed expectations of the published tables: the rendering must carry these lines.
    rendered = RESULTS.read_text(encoding="ascii")
    for line in (
        "| ML-DSA-44 | 2 | collision search on a 256-bit hash function (SHA3-256) | 146 | 158.6 | 12.6 | yes |",
        "| ML-DSA-65 | 3 | key search on a block cipher with a 192-bit key (AES-192) | 207 | 216.7 | 9.7 | - |",
        "| ML-DSA-87 | 5 | key search on a block cipher with a 256-bit key (AES-256) | 272 | 285.4 | 13.4 | - |",
        "| ML-DSA-65 | no | no | no | yes | yes | yes |",
        "| ML-DSA-87 | no | no | no | no | yes | yes |",
        "| 256 | 96 | no | 96 | 63.303 | 159.303 | 158 | 256 |",
        "| authorization-integrity | chosen-content | 128 / 2 | signing-digest | signing-digest | signing-digest -> 192 / 3 | dual-signature: no shared assumption family |",
        "| migration-window | hypothetical: two profile versions accepted at the same time | 5 | 192 / 3 | authorization-integrity | authorization-integrity | 2 | 192 / 3 | 2 |",
    ):
        assert line in rendered, line


def test_the_sealed_validation_artifact_is_reproduced_where_it_is_cheap() -> None:
    sealed = _admit(SEALED / "ql04" / "ql04-generic-attack-validation-01.json")
    artifact.verify(sealed)
    assert artifact.schema_valid(sealed)
    assert sealed["inputs"] == _admit(Path(REPO, "experiments", "ql04", "generic-attack-validation.params.json"))
    results = sealed["results"]
    summary = results["summary"]
    assert summary["statisticalRows"] == summary["statisticalRowsWithinTolerance"] == "13"
    # 24 closed-form rows and 4 depth-limit rows, each checked against the amplitude simulation.
    assert summary["groverRows"] == summary["groverRowsMatching"] == "28"
    # Recompute, through the same code path that built the artifact, every row of at most 20 bits and every
    # Grover row, and compare whole rows: evaluation counts, means, z values and probabilities as recorded.
    # (The larger rows take about a minute and are recomputed by `python -m walletwall_quantum.margins check`,
    # as the reproduction record shows.)
    small = json.loads(json.dumps(sealed["inputs"]))
    for key in ("collisions", "preimages"):
        for item in small[key]:
            item["bits"] = [b for b in item["bits"] if int(b) <= 20]
    fresh = model.run_validation(small)
    recomputed = 0
    for key in ("collisions", "preimages"):
        sealed_rows = {(r["function"], r["truncatedBits"]): r for r in results[key]}
        for row in fresh[key]:
            assert row == sealed_rows[(row["function"], row["truncatedBits"])], (key, row["function"], row["truncatedBits"])
            recomputed += 1
    assert recomputed == 8
    assert fresh["grover"] == results["grover"] and fresh["groverPartitions"] == results["groverPartitions"]


def test_the_verification_records_say_what_the_record_claims() -> None:
    reproduction = json.loads((SEALED / "verification" / "reproduction.json").read_text(encoding="ascii"))
    for name, entry in reproduction["artifacts"].items():
        assert entry["resultsIdentical"] is True and entry["resultsCommitmentRun1"] == entry["resultsCommitmentRun2"], name
    assert reproduction["recomputedByCheck"] == "2"
    controls = json.loads((SEALED / "verification" / "negative-controls.json").read_text(encoding="ascii"))
    assert controls["mutants"] == controls["killedByIntendedTest"] and int(controls["mutants"]) >= 26
    assert all(r["verdict"] == "KILLED" and r["intendedTest"] in r["failedTests"] for r in controls["results"])
    model_artifact = _admit(SEALED / "ql04" / "ql04-security-margins-01.json")
    commit = model_artifact["provenance"]["sourceRevision"]["commit"]
    assert reproduction["commit"] == controls["commit"] == commit
    sources = json.loads((SEALED / "inputs" / "sources.json").read_text(encoding="ascii"))["sources"]
    assert len(sources) >= 25 and all(s["sha512"] is None or len(s["sha512"]) == 128 for s in sources)


def test_the_record_quotes_the_package_identity_and_commit() -> None:
    identity = (SEALED / "MANIFEST.wwip.identity.txt").read_text(encoding="ascii").split()[0]
    record = RECORD.read_text(encoding="ascii")
    assert len(identity) == 128 and identity in record
    commit = _admit(SEALED / "ql04" / "ql04-security-margins-01.json")["provenance"]["sourceRevision"]["commit"]
    assert commit in record
    assert identity in RESULTS.read_text(encoding="ascii")
