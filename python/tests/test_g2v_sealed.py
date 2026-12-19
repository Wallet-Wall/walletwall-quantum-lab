"""Gen-2 verifier conformance 01: the sealed evidence package.

These tests read the committed package (evidence/gen2-verifier-conformance-01). The analysis must be what the current
code computes from the package's own records and the sealed baseline; it must hold in every respect; the package's
inputs must be the committed plan and pin locks; the generated tables must be the rendering of the package, and must be
refused for a package that does not hold or was altered; the record must quote the package's identity and producing
commit; and every figure in the record and the handoff must be a figure of the tables. Kept apart from test_g2v.py
because the mutation controls copy the repository without this package.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import re
import shutil
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from walletwall_quantum.g2v import analysis as an
from walletwall_quantum.g2v import cases as cs

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), os.pardir, os.pardir))
SEALED = Path(REPO, "evidence", "gen2-verifier-conformance-01")
BASELINE = Path(REPO, "evidence", "evm-mldsa-conformance-01")
RESULTS = Path(REPO, "research", "gen2-verifier-conformance-01-results.md")
RECORD = Path(REPO, "research", "GEN2-VERIFIER-CONFORMANCE-01.md")
HANDOFF = Path(REPO, "research", "gen2-verifier-conformance-01-handoff.md")


def load(*parts: str) -> Any:
    return json.loads(Path(SEALED, *parts).read_text(encoding="ascii"))


def sha512(path: Path) -> str:
    return hashlib.sha512(path.read_bytes()).hexdigest()


def report_tool() -> ModuleType:
    spec = importlib.util.spec_from_file_location("g2v_report", os.path.join(REPO, "tools", "g2v_report.py"))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def recomputed() -> dict[str, Any]:
    """The analysis, computed again by the current code from the package's records and the sealed baseline. The case
    index stands for the case file (the analysis reads no byte string), and the baseline's index for the battery's."""
    evm = {n: load("records", "evm", f"{n}.json") for n in ("environment", "verdicts", "battery")}
    base = {
        "verdicts": json.loads(Path(BASELINE, "records", "evm", "verdicts.json").read_text(encoding="ascii"))["verdicts"],
        "environment": json.loads(Path(BASELINE, "records", "evm", "environment.json").read_text(encoding="ascii")),
    }
    emc_cases = json.loads(Path(BASELINE, "inputs", "cases-index.json").read_text(encoding="ascii"))
    return an.analyze(
        load("inputs", "plan.json"),
        load("records", "world.json"),
        load("records", "cases-index.json"),
        load("records", "native.json"),
        evm,
        emc_cases,
        base,
    )


def test_the_sealed_analysis_is_what_the_code_computes_and_it_holds() -> None:
    sealed = load("records", "analysis.json")
    again = json.loads(an.record_text(recomputed()))
    assert {k: v for k, v in sealed.items() if k != "inputs"} == again
    assert sealed["ok"]["all"] is True and all(v is True for v in sealed["ok"].values()) and len(sealed["ok"]) == 11
    s = sealed["conformance"]["summary"]
    assert (s["cases"], s["positives"], s["negatives"]) == ("219", "24", "195")
    assert (s["falseAccepts"], s["falseRejects"], s["anomalies"]) == ("0", "0", "0")
    assert s["positivesAcceptedByEveryParty"] == "24" and s["negativesAcceptedByNoParty"] == "195"
    assert sealed["conformance"]["verdictDisagreements"] == [] and sealed["conformance"]["anomalies"] == []
    b = sealed["battery"]
    assert (b["cases"], b["sameOutcome"], b["sameDetail"], b["sameGas"], b["differences"]) == ("225", "225", "225", "225", [])
    assert (b["putToTheVerifier"], b["keyRefusedCases"], b["falseAccepts"], b["falseRejects"], b["noVerdicts"]) == (
        "221",
        "4",
        "0",
        "0",
        "0",
    )


def test_the_cases_are_exactly_the_ones_the_plan_calls_for_and_every_party_answered_each() -> None:
    plan = load("inputs", "plan.json")
    index = load("records", "cases-index.json")
    ids = [c["id"] for c in index["cases"]]
    assert set(ids) == cs.expected_case_ids(plan) and len(ids) == len(set(ids))
    table = {t["id"]: t for t in load("records", "analysis.json")["conformance"]["table"]}
    assert set(table) == set(ids)
    for t in table.values():
        assert set(t["classes"]) == set(an.PARTIES)
        if t["family"] == "positive":
            assert set(t["classes"].values()) == {"accepted"}
        else:
            assert set(t["classes"].values()) <= {"rejected", "refused"}
    # no byte string is in the index, and the index is of the case file both runs produced
    for c in index["cases"]:
        assert not {"message", "context", "signature", "rnd"} & set(c)
    rep = {r["record"]: r for r in load("verification", "reproduction.json")["records"]}
    assert rep["the case file (rebuilt, not kept; see records/cases-index.json)"]["fileSha512Run1"] == index["fullCasesSha512"]


def test_every_difference_of_level_is_one_the_record_names() -> None:
    level = load("records", "analysis.json")["conformance"]["levelDifferences"]
    assert [(d["change"], len(d["profiles"])) for d in level] == [("MESSAGE-EMPTY", 4), ("SIG-EMPTY", 4), ("SIG-LONG", 4), ("SIG-SHORT", 4)]
    refuse = {d["change"]: sorted(p for p, c in d["classes"].items() if c == "refused") for d in level}
    assert refuse["MESSAGE-EMPTY"] == ["openssl"]
    for change in ("SIG-EMPTY", "SIG-LONG", "SIG-SHORT"):
        assert refuse[change] == ["evm", "integritychain", "libcrux-avx2", "libcrux-portable", "rustcrypto"]


def test_the_verifier_is_the_vaults_build_and_differs_from_upstream_only_as_the_record_says() -> None:
    identity = load("records", "world.json")["identity"]
    assert identity["allHold"] is True and len(identity["checks"]) == 12 and all(identity["checks"].values())
    assert not any(identity["observations"].values())
    v, u, r = identity["vaultBuild"], identity["upstreamBuild"], identity["vaultRecord"]
    assert v["runtimeSha256"] == r["runtimeSha256"] != u["runtimeSha256"]
    assert v["runtimeSansCborSha256"] == u["runtimeSansCborSha256"] == r["runtimeSansCborSha256"]
    assert v["runtimeBytes"] == u["runtimeBytes"] and v["cborTailBytes"] == u["cborTailBytes"]
    assert all(
        int(x["vaultCrLfLines"]) > 0 and x["upstreamCrLfLines"] == "0" and x["equalOnceLineEndingsAreSetAside"]
        for x in identity["sourceUnits"]
    )
    a = load("records", "analysis.json")["identity"]
    assert a["crLfLinesInVendoredSources"] == "5518" and a["deployedRuntimeEqualsBaseline"] is False


def test_the_inputs_are_the_committed_plan_and_locks_and_the_records_belong_together() -> None:
    assert sha512(SEALED / "inputs" / "plan.json") == sha512(Path(REPO, "experiments", "g2v01", "plan.json"))
    for name in ("g2v-vault.lock.json", "upstream.lock.json"):
        assert sha512(SEALED / "inputs" / name) == sha512(Path(REPO, "evm", name))
    env = load("records", "evm", "environment.json")
    a = load("records", "analysis.json")
    assert env["planSha512"] == a["inputs"]["planSha512"] == sha512(SEALED / "inputs" / "plan.json")
    assert env["vaultPins"]["lockSha512"] == sha512(SEALED / "inputs" / "g2v-vault.lock.json")
    assert env["worldSha512"] == a["inputs"]["worldSha512"] == sha512(SEALED / "records" / "world.json")
    assert env["casesSha512"] == a["inputs"]["casesSha512"] == load("records", "cases-index.json")["fullCasesSha512"]
    assert load("records", "native.json")["inputs"]["casesSha512"] == env["casesSha512"]
    for name, rel in (
        ("native", "native.json"),
        ("environment", "evm/environment.json"),
        ("verdicts", "evm/verdicts.json"),
        ("battery", "evm/battery.json"),
    ):
        assert a["inputs"][f"{name}Sha512"] == sha512(SEALED / "records" / rel)
    # the baseline is the sealed package the plan names, and the battery's case file is the one it indexed
    identity = Path(BASELINE, "MANIFEST.wwip.identity.txt").read_text(encoding="ascii").split()[0]
    assert a["inputs"]["baselineIdentity"] == identity == load("inputs", "plan.json")["battery"]["baselineIdentity"]
    assert env["batterySha512"] == json.loads(Path(BASELINE, "inputs", "cases-index.json").read_text(encoding="ascii"))["fullCasesSha512"]


def test_the_verification_records_are_consistent() -> None:
    rep = load("verification", "reproduction.json")
    assert rep["allIdentical"] is True and len(rep["records"]) == 10
    assert all(r["identical"] and r["fileSha512Run1"] == r["fileSha512Run2"] for r in rep["records"])
    nc = load("verification", "negative-controls.json")
    assert nc["mutants"] == nc["killedByIntendedTest"] == "36" == str(len(nc["results"]))
    assert all(r["verdict"] == "KILLED" and r["intendedTest"] in r["failedTests"] for r in nc["results"])
    assert nc["baselineBefore"] == nc["baselineAfter"] == "pass"
    tests = load("verification", "test-runs.json")
    assert rep["commit"] == nc["commit"] == tests["commit"] and re.fullmatch(r"[0-9a-f]{40}", rep["commit"])
    assert int(tests["passed"]) > 1000 and "failed" not in tests["summary"]


def test_the_tables_are_the_rendering_of_the_package() -> None:
    assert report_tool().render(str(SEALED)) == RESULTS.read_text(encoding="ascii")


def test_the_tables_are_refused_for_a_package_that_does_not_hold_or_was_altered(tmp_path: Path) -> None:
    tool = report_tool()

    def copy(name: str) -> Path:
        dst = tmp_path / name
        shutil.copytree(SEALED, dst)
        return dst

    def edit(path: Path, change: Any) -> None:
        doc = json.loads(path.read_text(encoding="ascii"))
        change(doc)
        path.write_text(an.record_text(doc), encoding="ascii", newline="\n")

    # an analysis that does not hold
    p = copy("not-ok")
    edit(p / "records" / "analysis.json", lambda d: d["ok"].__setitem__("noNegativeAccepted", False))
    with pytest.raises(SystemExit, match="does not hold"):
        tool.render(str(p))
    p = copy("not-all")
    edit(p / "records" / "analysis.json", lambda d: d["ok"].__setitem__("all", False))
    with pytest.raises(SystemExit, match="does not hold"):
        tool.render(str(p))
    # a record changed after its analysis
    for rel in ("world.json", "native.json", "evm/verdicts.json", "evm/battery.json", "evm/environment.json"):
        p = copy("altered-" + rel.replace("/", "-"))
        edit(p / "records" / rel, lambda d: d.__setitem__("schema", "altered"))
        with pytest.raises(SystemExit, match="not the record the analysis read"):
            tool.render(str(p))
    # an identity check the report has no words for
    p = copy("new-check")
    edit(p / "records" / "analysis.json", lambda d: d["identity"]["checks"].__setitem__("somethingElse", True))
    with pytest.raises(SystemExit, match="not the ones this report words"):
        tool.render(str(p))


def test_the_record_quotes_the_identity_and_the_producing_commit() -> None:
    record = RECORD.read_text(encoding="ascii")
    identity = (SEALED / "MANIFEST.wwip.identity.txt").read_text(encoding="ascii").split()[0]
    commit = load("verification", "reproduction.json")["commit"]
    assert record.count(identity) == 2 and record.count(commit) == 2
    assert "MANIFEST_IDENTITY" not in record and "PRODUCING_COMMIT" not in record


TOKEN = re.compile(r"(?<![A-Za-z0-9_.,-])(?:\d{1,3}(?:,\d{3})+|\d{3,})(?![0-9A-Za-z])")
ALLOWED = {
    "204": "FIPS 204",
    "255": "the FIPS 204 context limit",
    "312": "the head length the rotation closure's source states (read, S-05)",
    "332": "the head's fields in the plan's layout, added up",
    "424": "a message length the rotation closure's source states (in the tables as 'bytes the source states')",
    "476": "the same",
    "2026": "year",
    "260": "the Vault's pull request in which the second commit was published (record, section 10)",
    "143": "the battery's invalid cases: 131 rejected and 12 refused, added up (tables, section 2)",
    "3,309": "the length of an ML-DSA-65 signature (FIPS 204, Table 2)",
}


def test_every_figure_in_the_record_and_the_handoff_is_a_figure_of_the_tables() -> None:
    tables = set(TOKEN.findall(RESULTS.read_text(encoding="ascii")))
    assert len(tables) > 60  # the parser sees the tables' figures
    for path, least in ((RECORD, 30), (HANDOFF, 12)):
        text = path.read_text(encoding="ascii")
        # hexadecimal identities and commits are not figures
        text = re.sub(r"\b[0-9a-f]{40,128}\b", "", text)
        found = TOKEN.findall(text)
        assert len(found) >= least, path.name
        unbacked = sorted({t for t in found if t not in tables and t not in ALLOWED})
        assert unbacked == [], f"{path.name}: {unbacked}"


def test_the_handoff_names_the_unpublished_commit_and_decides_nothing() -> None:
    handoff = HANDOFF.read_text(encoding="ascii")
    plan = load("inputs", "plan.json")
    assert plan["vault"]["unpublished"]["commit"] in handoff and "not public" in handoff
    assert "Information only" in handoff and "What must not be said" in handoff
    for word in ("recommend", "must adopt", "is secure", "is safe to"):
        assert word not in handoff.lower()
