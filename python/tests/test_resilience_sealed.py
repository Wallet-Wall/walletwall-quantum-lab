"""Crypto resilience 01: the sealed evidence package.

These tests read the committed package (evidence/crypto-resilience-01). Its totals must follow from its per-case
outcome codes, its defect statuses must be what the current rules derive from its own battery records, its copies of
the two input files must be the committed ones, the generated tables must be the rendering of the package, and the
research record must quote the package's identity and producing commit. Kept apart from test_resilience.py because
the mutation controls copy the repository without this package.
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
from pathlib import Path
from types import ModuleType
from typing import Any

from walletwall_quantum.cv import controls, defects, pins, wycheproof
from walletwall_quantum.cv import outcomes as oc

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), os.pardir, os.pardir))
SEALED = Path(REPO, "evidence", "crypto-resilience-01")
RESULTS = Path(REPO, "research", "crypto-resilience-01-results.md")
RECORD = Path(REPO, "research", "CRYPTO-RESILIENCE-01.md")
IMPLEMENTATIONS = {"rustcrypto", "integritychain", "libcrux-portable", "libcrux-avx2", "openssl", "dilithium-py"}


def record(name: str) -> Any:
    return json.loads(Path(SEALED, "records", f"{name}.json").read_text(encoding="ascii"))


def report_tool() -> ModuleType:
    spec = importlib.util.spec_from_file_location("cr_report", os.path.join(REPO, "tools", "cr_report.py"))
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def strings(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [s for v in value.values() for s in strings(v)]
    if isinstance(value, list):
        return [s for v in value for s in strings(v)]
    return []


def test_every_record_comes_from_one_clean_commit_and_names_all_six_implementations() -> None:
    commits = set()
    for name in ("wycheproof", "crucible", "controls", "defects"):
        rec = record(name)
        rev = rec["provenance"]["sourceRevision"]
        assert rev["dirty"] is False
        commits.add(rev["commit"])
        assert set(rec["implementations"]) == IMPLEMENTATIONS and rec["unavailable"] == {}
        assert rec["versions"]["wwcvBuiltFromThisLock"] is True and rec["versions"]["machine"] == "x86_64"
        limits = rec["emptyMessageLimits"]
        assert set(limits) == IMPLEMENTATIONS and {n for n, v in limits.items() if v} == {"openssl"}
    assert len(commits) == 1
    assert commits.pop() in RECORD.read_text(encoding="ascii")


def test_wycheproof_totals_follow_from_the_per_case_codes() -> None:
    w = record("wycheproof")["result"]
    assert [f["path"] for f in w["files"]] == wycheproof.all_paths()
    pinned = pins.load()["wycheproof"]
    assert w["battery"]["revision"] == pinned["revision"] and w["battery"]["everyPinnedFileMatched"] is True
    cases = sum(len(f["cases"]) for f in w["files"])
    assert sum(int(f["tests"]) for f in w["files"]) == 1138 and cases == 1555
    for f in w["files"]:
        assert f["sha512"] == pinned["files"][f["path"]]["sha512"]
    for name in IMPLEMENTATIONS:
        codes = "".join(w["outcomes"][name][f["path"]] for f in w["files"])
        assert len(codes) == cases
        assert w["totals"][name] == oc.tally(wycheproof.decode(codes))
        keys = "".join(w["keyGenerationOutcomes"][name][f["path"]] for f in w["files"])
        assert w["keyGenerationTotals"][name] == oc.tally(wycheproof.decode(keys))
        assert len(keys) == sum(len(f["keyGenerationChecks"]) for f in w["files"]) == 103
        listed = sum(1 for r in w["notPassing"] if r["implementation"] == name and r["form"] != "key-generation")
        assert listed == sum(codes.count(c) for c in "DdXH")
        grouped = sum(int(r["cases"]) for r in w["notExecuted"] if r["implementation"] == name)
        assert grouped == sum(codes.count(c) for c in "UVN")


def test_no_verification_vector_got_a_wrong_answer_and_nothing_unsupported_is_a_pass() -> None:
    w = record("wycheproof")["result"]
    for name in IMPLEMENTATIONS:
        for f in w["files"]:
            codes = w["outcomes"][name][f["path"]]
            if f["kind"] == "verify":
                assert "D" not in codes and "X" not in codes and "H" not in codes, (name, f["path"])
        counts = w["totals"][name]
        assert oc.passes(counts) == int(counts[oc.ACCEPTED_VALID]) + int(counts[oc.REJECTED_INVALID])
        assert oc.passes(counts) + sum(int(counts[o]) for o in oc.ORDER if o not in oc.PASSING) == 1555
    assert oc.all_passed(w["totals"]["integritychain"])
    # The measured limit: every OpenSSL case that was not executed is one with an empty message, by operation.
    skipped = {(r["outcome"], r["cases"]): r["why"] for r in w["notExecuted"] if r["implementation"] == "openssl"}
    assert set(skipped) == {(oc.UNSUPPORTED, "12"), (oc.UNSUPPORTED, "30")}
    assert "sign any empty message" in skipped[(oc.UNSUPPORTED, "12")] and "verify any empty message" in skipped[(oc.UNSUPPORTED, "30")]
    assert w["totals"]["openssl"][oc.UNSUPPORTED] == "42" and "d" not in "".join(w["outcomes"]["openssl"].values())
    assert not oc.all_passed(w["totals"]["libcrux-portable"]) and w["totals"]["libcrux-portable"][oc.UNSUPPORTED] == "486"


def test_crucible_totals_follow_from_the_codes() -> None:
    c = record("crucible")["result"]
    assert c["battery"]["revision"] == pins.load()["crucible"]["revision"]
    assert len(c["tests"]) == 60 and len({t["id"] for t in c["tests"]}) == 60
    for name in IMPLEMENTATIONS:
        assert len(c["outcomes"][name]) == 60
        assert c["totals"][name] == oc.tally(wycheproof.OUTCOME_OF[x] for x in c["outcomes"][name])
        assert int(c["crucibleSummaries"][name]["total"]) == 60
    assert c["notRun"] == {}


def test_controls_are_valid_and_cover_every_control() -> None:
    k = record("controls")["result"]
    assert k["valid"] is True and k["baseline"]["clean"] is True and k["everyControlRunConclusive"] is True
    assert all(r["conclusive"] for r in k["controls"])
    assert [r["control"] for r in k["controls"]] == list(controls.CONTROLS)
    for r in k["controls"]:
        hit = int(r["wycheproof"]["casesNoLongerPassing"]) + int(r["wycheproof"]["keyGenerationChecksNoLongerPassing"])
        assert ("wycheproof" in r["detectedBy"]) is (hit > 0)
        assert ("crucible" in r["detectedBy"]) is (int(r["crucible"]["testsNoLongerPassing"]) > 0)
    assert k["lostSecret"]["everySignatureDiffers"] is True and k["lostSecret"]["everySignatureStillVerifies"] is True


def test_defect_statuses_are_what_the_current_rules_derive_from_the_sealed_records() -> None:
    sealed = record("defects")
    again = defects.evaluate(defects.load(), sealed["versions"], record("wycheproof")["result"], record("crucible")["result"])
    assert again == sealed["result"]
    assert {r["id"] for r in sealed["result"]["rows"]} == {d["id"] for d in defects.load()["defects"]}
    for row in sealed["result"]["rows"]:
        for name, cell in row["implementations"].items():
            assert cell["status"] in defects.STATUSES, (row["id"], name)


def test_the_package_holds_the_committed_inputs_and_no_key_material() -> None:
    for name in ("external-batteries.json", "published-defects.json"):
        assert Path(SEALED, "inputs", name).read_bytes() == Path(REPO, "experiments", "cr01", name).read_bytes()
    long_hex = re.compile(r"^[0-9a-f]{129,}$")
    for name in ("wycheproof", "crucible", "controls", "defects"):
        assert not [s[:20] for s in strings(record(name)) if long_hex.match(s)], name


def test_verification_records_and_the_rendering() -> None:
    rep = json.loads(Path(SEALED, "verification", "reproduction.json").read_text(encoding="ascii"))
    assert rep["allIdentical"] is True and len(rep["records"]) == 4
    nc = json.loads(Path(SEALED, "verification", "negative-controls.json").read_text(encoding="ascii"))
    assert nc["killedByIntendedTest"] == nc["mutants"] and all(r["verdict"] == "KILLED" for r in nc["results"])
    assert RESULTS.read_text(encoding="ascii") == report_tool().render(str(SEALED))
    identity = Path(SEALED, "MANIFEST.wwip.identity.txt").read_text(encoding="ascii").split()[0]
    text = RECORD.read_text(encoding="ascii")
    assert len(identity) == 128 and identity in text
    assert "MANIFEST_IDENTITY" not in text and "PRODUCING_COMMIT" not in text
