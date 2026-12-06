"""Key admission 01: the sealed conformance-only evidence package.

These tests read the committed package (evidence/key-admission-01-conformance): its generated tables must be
the rendering of its records, its records must hold the expected outcomes, and the derivation record's claims must
hold. They are kept apart from the step tests because tools/negative_controls.py copies the repository without
evidence/, so a test that reads a package cannot be a mutation's test target.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
from pathlib import Path
from types import ModuleType
from typing import Any

from walletwall_quantum.cv import __main__ as cv_main
from walletwall_quantum.cv import oracles

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), os.pardir, os.pardir))
SEALED = Path(REPO, "evidence", "key-admission-01-conformance")


def _report_tool() -> ModuleType:
    spec = importlib.util.spec_from_file_location("ka_report", os.path.join(REPO, "tools", "ka_report.py"))
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def sealed(step: str) -> Any:
    return json.loads((SEALED / "records" / f"{step}.json").read_text(encoding="ascii"))["result"]


def test_the_sealed_package_still_renders_as_published(tmp_path: Path) -> None:
    out = tmp_path / "ka01.md"
    assert _report_tool().main(["ka_report.py", str(SEALED), str(out)]) == 0
    assert out.read_bytes() == Path(REPO, "research", "key-admission-01-results.md").read_bytes()


def test_the_sealed_records_hold_the_expected_outcomes() -> None:
    impls = set(oracles.ALL_IMPLEMENTATIONS)
    vec = sealed("ka-vectors")
    assert all(f["matchesReferenceRecord"] is True for f in vec["files"])
    assert sorted(vec["keyPairs"].values()) == ["25", "25", "25", "60", "60", "60"]
    binding = sealed("ka-binding")
    assert binding["summary"] == {"positiveControlsAccepted": True, "allWrongLengthsRefused": True}
    assert all(set(c["implementations"]) == impls for c in binding["cases"]) and len(binding["cases"]) == 12
    for c in sealed("ka-encoding")["cases"]:
        assert c["official"] == {"encodings": "85", "roundTripIdentical": "85"}
        assert c["synthetic"]["roundTripIdentical"] == c["synthetic"]["encodings"] == "256"
    keygen = sealed("ka-keygen")
    assert all(k["identicalAcrossImplementations"] is True and set(k["implementations"]) == impls for k in keygen["keys"])
    assert all(v["trMatchesPublicKey"] is True for k in keygen["keys"] for v in k["implementations"].values())
    assert all(o["trMatchesPublicKey"] == o["keys"] for o in keygen["official"]) and len(keygen["official"]) == 6
    for c in sealed("ka-possession")["cases"]:
        assert c["distinctSignatures"] == "1" and set(c["accepted"].values()) == {"1"} and set(c["accepted"]) == impls
        assert all(v is False for per in c["negativeControls"].values() for v in per.values())
    repro = json.loads((SEALED / "verification" / "reproduction.json").read_text(encoding="ascii"))
    assert repro["allIdentical"] is True and [s["step"] for s in repro["steps"]] == list(cv_main.KA_STEPS)
    assert sorted(p.name for p in (SEALED / "records").iterdir()) == sorted([f"{s}.json" for s in cv_main.KA_STEPS] + ["run-log.json"])


def _derivation_tool() -> ModuleType:
    spec = importlib.util.spec_from_file_location("ka_derivation", os.path.join(REPO, "tools", "ka_derivation.py"))
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def derivation() -> Any:
    return json.loads((SEALED / "verification" / "derivation.json").read_text(encoding="ascii"))


def test_the_retained_steps_are_unchanged_from_the_code_that_produced_the_records() -> None:
    d = derivation()
    eq = d["sourceEquivalence"]
    assert _derivation_tool().compare(eq) == []
    covered = {n for e in eq["definitions"] for n in e["digests"]}
    steps = {"parameter_binding", "encoding_round_trip", "key_generation", "proof_of_possession", "official_vectors"}
    assert steps | {"load_official", "tr_matches", "assurance_message", "public_key", "t1_rows", "PARAMS"} <= covered
    assert eq["producingCommit"] == d["sourcePackage"]["recordsProducedByCommit"]
    # The comparison can fail: a changed definition changes its digest.
    tool = _derivation_tool()
    src = Path(REPO, "python", "walletwall_quantum", "cv", "keyadmission.py").read_text(encoding="ascii")
    changed = src.replace("rho must be 32 bytes", "rho must be 33 bytes")
    assert changed != src
    assert tool.definition_digests(changed, ["public_key"]) != tool.definition_digests(src, ["public_key"])


def test_the_derivation_record_accounts_for_every_file_of_the_package() -> None:
    d = derivation()
    for entry in d["retained"] + d["recomputed"]:
        assert hashlib.sha512((SEALED / entry["path"]).read_bytes()).hexdigest() == entry["sha512"], entry["path"]
    assert all(e["identicalToSource"] is True and e["sha512"] == e["sourceSha512"] for e in d["retained"])
    assert all(e["identicalToSource"] is False and e["sha512"] != e["sourceSha512"] for e in d["recomputed"])
    listed = {e["path"] for e in d["retained"] + d["recomputed"]} | {"verification/derivation.json"}
    manifest = json.loads((SEALED / "MANIFEST.wwip.json").read_text(encoding="ascii"))
    assert listed == {f["path"] for f in manifest["files"]}
    assert manifest["subject"]["id"] == d["package"]["subjectId"] == "ql-key-admission-01-conformance"
    assert d["sourcePackage"]["subjectId"] == "ql-key-admission-01" and d["rerun"].startswith("no experiment was rerun")
