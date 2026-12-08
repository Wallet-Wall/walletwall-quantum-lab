"""Stateful hash feasibility 01: the sealed evidence package.

These tests read the committed package (evidence/stateful-hash-feasibility-01). No gas figure may stand without an
accepted signature, no negative case may have been accepted anywhere, a call that ended without a stated reason must
never appear as a rejection, the analysis must be the one its inputs give when it is computed again, a height that
was not measured must never be presented as measured, the generated tables must be the rendering of the package, and
the research record must quote the package's identity, its producing commit and its headline figures. Kept apart
from test_shf.py because the mutation controls copy the repository without this package.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
from pathlib import Path
from types import ModuleType
from typing import Any

from walletwall_quantum.jcs import canonicalize
from walletwall_quantum.shf import WARM_DISCOUNT, analysis, counts

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), os.pardir, os.pardir))
SEALED = Path(REPO, "evidence", "stateful-hash-feasibility-01")
RESULTS = Path(REPO, "research", "stateful-hash-feasibility-01-results.md")
RECORD = Path(REPO, "research", "STATEFUL-HASH-FEASIBILITY-01.md")
EXPERIMENT = Path(REPO, "experiments", "shf01")
EVM_RECORDS = ("environment", "deployments", "inputs", "entry", "probe", "transactions", "interface", "gaslimits")
OUTCOMES = {"ACCEPT", "REJECT", "REFUSE", "NO_VERDICT"}


def load(*parts: str) -> Any:
    return json.loads(Path(SEALED, *parts).read_text(encoding="ascii"))


def sha512(path: Path) -> str:
    return hashlib.sha512(path.read_bytes()).hexdigest()


def report_tool() -> ModuleType:
    spec = importlib.util.spec_from_file_location("shf_report", os.path.join(REPO, "tools", "shf_report.py"))
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_no_gas_figure_stands_without_an_accepted_signature() -> None:
    inputs = {r["id"]: r for r in load("records", "evm", "inputs.json")["rows"]}
    entry, probe = load("records", "evm", "entry.json")["rows"], load("records", "evm", "probe.json")["rows"]
    assert len(entry) > 500 and len(probe) > 200
    for row in entry:
        assert row["outcome"] in OUTCOMES and row["consistent"] is True
        assert ("gas" in row) == ("warmGas" in row) == (row["outcome"] == "ACCEPT") and "meterGas" not in row
        if "gas" in row:
            assert int(row["gas"]) - int(row["warmGas"]) == WARM_DISCOUNT
    for row in probe:
        assert row["outcome"] in OUTCOMES and row["consistent"] is True
        assert ("gas" in row) == ("callGas" in row) == (row["outcome"] == "ACCEPT")
    # every reading belongs to a recorded input, and an accepted reading to an input that is expected to be accepted
    for row in (*entry, *probe):
        expected = inputs[row["vector"]]["expected"]
        assert (row["outcome"] == "ACCEPT") == (expected == "ACCEPT") or expected == "RECORDED"


def test_no_negative_case_was_accepted_and_nist_is_agreed_with() -> None:
    a = load("records", "analysis.json")
    c = a["consistency"]
    assert (c["negativeAcceptedAnywhere"], c["entryInconsistent"], c["functionInconsistent"], c["nistDisagreements"]) == (
        "0",
        "0",
        "0",
        "0",
    )
    assert int(c["negativeCases"]) == len(a["negatives"]) == 66 and int(c["nistCases"]) == len(a["nist"]) == 16
    for n in a["negatives"]:
        assert n["sameInEveryBuild"] is True and n["onChain"]
        assert all(not o.startswith("ACCEPT") for o in n["onChain"].values())
        assert "ACCEPT" not in n["offChain"].values()
        # a contract that does not take the key's digest length or kind is marked as not run; every case ran somewhere
        ran = [o for o in n["onChain"].values() if o != "not run"]
        assert ran and all(o.startswith(("REJECT", "REFUSE")) for o in ran)
    assert sum(1 for n in a["nist"] if n["expected"] == "ACCEPT") == 4
    assert all(n["agrees"] == "yes" and n["sameInEveryBuild"] for n in a["nist"])
    assert (c["nistWithoutAVerdict"], c["negativeWithoutAVerdict"], c["formsInconsistent"], c["gasLimitInconsistent"]) == (
        "0",
        "0",
        "0",
        "0",
    )
    # the SHAKE256 type codes are approved by SP 800-208 and not implemented by this verifier: refused, never rejected
    shake = [n for n in a["negatives"] if n["mutation"] in ("pk-lms-type-shake", "pk-ots-type-shake")]
    assert len(shake) == 4 and all(o.startswith("REFUSE") for n in shake for o in n["onChain"].values() if o != "not run")


def test_a_call_that_ended_without_a_stated_reason_is_never_a_rejection() -> None:
    limits = load("records", "evm", "gaslimits.json")["rows"]
    starved = [r for r in limits if r["share"] in ("3/4", "1/2", "1/4")]
    assert len(starved) >= 36
    for r in starved:
        assert (r["outcome"], r["detail"], r["callOk"]) == ("NO_VERDICT", "no return data", False)
    for r in limits:
        assert r["consistent"] is True
        # with ample gas each input gets its verdict; the reference is always the reading of an accepted signature
        if r["share"] in ("2/1", "4/1"):
            assert r["outcome"] == ("ACCEPT" if r["input"] == "valid" else "REJECT")
        assert r["reference"] == (r["vector"] if r["input"] == "valid" else r["vector"].split("!")[0])
    forms = load("records", "evm", "interface.json")["rows"]
    empties = [r for r in forms if r["form"] in ("empty", "31-bytes")]
    assert empties and all(r["outcome"] == "NO_VERDICT" and r["meterOk"] is False for r in empties)
    assert all(r["meterOk"] is (r["outcome"] == "ACCEPT") for r in forms)
    assert {r["outcome"] for r in forms if r["form"] == "valid"} == {"ACCEPT"}


def test_the_analysis_is_what_its_inputs_give_when_computed_again() -> None:
    again = analysis.analyze(
        str(SEALED / "records" / "evm"),
        str(SEALED / "inputs" / "vectors.json"),
        str(SEALED / "inputs" / "parameter-sets.json"),
        str(SEALED / "inputs" / "published-claims.json"),
    )
    assert (canonicalize(again) + "\n").encode("ascii") == (SEALED / "records" / "analysis.json").read_bytes()


def test_the_inputs_in_the_package_are_the_committed_ones() -> None:
    for name in ("parameter-sets.json", "published-claims.json", "vector-plan.json"):
        assert (SEALED / "inputs" / name).read_bytes() == (EXPERIMENT / name).read_bytes()
    assert (SEALED / "inputs" / "lms-upstream.lock.json").read_bytes() == Path(REPO, "evm", "lms-upstream.lock.json").read_bytes()
    env = load("records", "evm", "environment.json")
    vectors = load("inputs", "vectors.json")
    assert env["vectors"]["sha512"] == sha512(SEALED / "inputs" / "vectors.json")
    assert env["vectors"]["planSha512"] == vectors["planSha512"] == sha512(EXPERIMENT / "vector-plan.json")
    assert env["pinLockSha512"] == sha512(Path(REPO, "evm", "lms-upstream.lock.json"))
    assert vectors["tools"]["hsslms"] == "0.1.3" and vectors["tools"]["pyhsslms"] == "2.0.1"
    tools = load("inputs", "tools-record.json")
    assert tools["packages"]["hsslms"] == "0.1.3" and tools["packages"]["pyhsslms"] == "2.0.1"
    assert all(len(f["sha512"]) == 128 for f in tools["files"]) and len(tools["files"]) >= 2
    assert load("inputs", "environment.json")["gitStatus"] == ""


def test_every_key_is_synthetic_and_every_valid_input_has_two_opinions() -> None:
    vectors = load("inputs", "vectors.json")
    assert vectors["label"] == "walletwall.quantum-lab/stateful-hash-feasibility-01/"
    roles = {v["role"] for v in vectors["vectors"]}
    assert roles == {"valid", "negative", "reuse", "composed"}
    for v in vectors["vectors"]:
        if v["role"] in ("valid", "reuse"):
            assert v["opinions"] == {"hsslms": "ACCEPT", "pyhsslms": "ACCEPT"}
        if v["role"] == "negative":
            assert "ACCEPT" not in v["opinions"].values() and "signature" not in v
    small = [k for k in vectors["keys"] if k["kind"] == "lms" and k["h"] == ["5"]]
    assert len(small) >= 8 and all(k["publicKeyRecomputedBy"] == "pyhsslms" for k in small)
    # the two signatures of each reuse pair share a leaf and differ in their message
    pairs: dict[str, list[Any]] = {}
    for v in vectors["vectors"]:
        if v["role"] == "reuse":
            pairs.setdefault(v["group"], []).append(v)
    assert len(pairs) == 2
    for a, b in pairs.values():
        assert a["signature"][:8] == b["signature"][:8] and a["message"] != b["message"] and a["publicKey"] == b["publicKey"]


def test_a_relation_is_exact_and_an_unmeasured_height_is_never_presented_as_measured() -> None:
    a = load("records", "analysis.json")
    assert a["referenceBuild"] == "published"
    assert len(a["relations"]) == 32 and all(r["exact"] is True and r["maxResidual"] == "0" for r in a["relations"])
    measured_heights = {(r["contract"], r["profile"], r["n"], r["w"]): set(r["heights"]) for r in a["relations"]}
    assert a["sets"]
    for s in a["sets"]:
        was_measured = s["h"] in measured_heights[(s["contract"], s["profile"], s["n"], s["w"])]
        assert (s["height"] == "measured") == was_measured
        assert ("transaction" in s) == ("measured" in s) == was_measured
        g = s["relationGas"]
        assert int(g["min"]) < int(g["mean"]) < int(g["tail32"]) <= int(g["max"])
        if was_measured:
            m = s["measured"]
            assert int(g["min"]) <= int(m["gasMin"]) <= int(m["gasMax"]) <= int(g["max"])
        stats = counts.step_stats(int(s["n"]), int(s["w"]))
        assert (int(s["steps"]["min"]), int(s["steps"]["max"])) == (stats.minimum, stats.maximum)
    # the two builds that compile give the same relations: the compiler release does not change the code
    by_profile: dict[str, dict[tuple[str, str, str], Any]] = {}
    for r in a["relations"]:
        by_profile.setdefault(r["profile"], {})[(r["contract"], r["n"], r["w"])] = r["coefficients"]
    assert set(by_profile) == {"published", "lab"} and by_profile["published"] == by_profile["lab"]


def test_published_figures_are_compared_and_never_adopted() -> None:
    a = load("records", "analysis.json")
    claims = load("inputs", "published-claims.json")
    rep = a["reproduction"]
    assert [r["id"] for r in rep["readings"]] == [c["id"] for c in claims["readings"]]
    # nine of the ten are possible warm readings; the largest of the forty behind the paper's line is no possible reading
    assert [r["id"] for r in rep["readings"] if not r["solutions"]] == ["results4-max"]
    assert all(s["access"] == "warm" for r in rep["readings"] for s in r["solutions"])
    later = rep["later"]
    # the change log names no contract; 315 is the part per step of LMSVerifier and LMSVerifier2, not of LMSVerifier3
    assert later["measuredPerStep"] == {"v1": "315", "v2": "315", "v3": "339"} and later["published"]["perStep"] == "315"
    assert later["exactMeanSteps"] == later["published"]["meanSteps"] == "505.9"
    for r in rep["regressions"]:
        m = r["measured"]
        assert m["exact"] is True and (m["perStep"], m["perRightTurn"]) == ("315", "-10")
        assert int(m["fixedCold"]) - int(m["fixedWarm"]) == WARM_DISCOUNT
        # the measured relation is not the published line: the published slope is not a whole number of gas
        assert r["published"]["perStep"] not in (m["perStep"], m["perStep"] + ".000")
    # nothing measured carries a published number: the fixed parts are the record's, not the paper's
    assert "111315" not in json.dumps(a["relations"]) and "429900" not in json.dumps(a["sets"])


def test_two_signatures_under_one_leaf_were_accepted_and_one_alone_reveals_one_digest() -> None:
    a = load("records", "analysis.json")
    groups = {r["group"]: r for r in a["reuse"]}
    assert set(groups) == {"reuse-n32", "reuse-n24", "hss-top-reuse-n32", "hss-mixed-hash"}
    for name in ("reuse-n32", "reuse-n24", "hss-top-reuse-n32"):
        g = groups[name]
        assert len(g["vectors"]) == 2 and g["sameLeafAtLevel"] == "0"
        assert g["vectors"][0]["leaves"][0] == g["vectors"][1]["leaves"][0]
        assert g["revealed"]["oneSignatureAloneDigests"] == "1"
        assert 20 < float(g["revealed"]["shareOfAllDigestsIsOneIn2ToThe"]) < int(g["revealed"]["digestBits"])
        for v in g["vectors"]:
            ran = [o for o in v["onChain"].values() if o != "not run"]
            assert ran and all(o.startswith("ACCEPT") for o in ran)
            assert set(v["offChain"].values()) == {"ACCEPT"}
    mixed = groups["hss-mixed-hash"]
    assert "revealed" not in mixed and mixed["vectors"][0]["digestLengths"] == ["32", "24"]
    assert mixed["vectors"][0]["onChain"] == {"v1": "not run", "v2": "not run", "v3": "ACCEPT (returned 1)", "function": "not run"}
    assert [(s["n"], s["w"], s["pairs"]) for s in a["reuseSample"]] == [("32", "4", "65"), ("24", "4", "65")]


def test_the_generated_tables_are_the_rendering_of_the_package() -> None:
    assert report_tool().render(str(SEALED)) == RESULTS.read_text(encoding="ascii")


def test_the_two_runs_were_identical_and_every_control_was_caught() -> None:
    rep = load("verification", "reproduction.json")
    assert rep["allIdentical"] is True
    assert sorted(r["record"] for r in rep["records"]) == sorted(
        ["inputs/vectors.json", "records/analysis.json", *(f"records/evm/{n}.json" for n in EVM_RECORDS)]
    )
    assert all(r["identical"] and r["fileSha512Run1"] == r["fileSha512Run2"] for r in rep["records"])
    for r in rep["records"]:
        assert r["fileSha512Run1"] == sha512(SEALED / r["record"])
    nc = load("verification", "negative-controls.json")
    assert nc["killedByIntendedTest"] == nc["mutants"] == "40" and all(r["verdict"] == "KILLED" for r in nc["results"])
    assert nc["baselineBefore"] == nc["baselineAfter"] == "pass"


def test_the_record_quotes_the_package_and_its_headline_figures() -> None:
    record = RECORD.read_text(encoding="ascii")
    identity = (SEALED / "MANIFEST.wwip.identity.txt").read_text(encoding="ascii").split()[0]
    assert identity in record and load("verification", "reproduction.json")["commit"] in record
    assert "MANIFEST_IDENTITY" not in record and "PRODUCING_COMMIT" not in record
    a = load("records", "analysis.json")
    sets = {(s["set"], s["contract"]): s for s in a["sets"] if s["profile"] == "published"}
    five = sets[("LMS_SHA256_M32_H10/LMOTS_SHA256_N32_W4", "v3")]
    three = sets[("LMS_SHA256_M24_H10/LMOTS_SHA256_N24_W4", "v3")]
    for s in (five, three):
        for figure in (
            s["relationGas"]["min"],
            s["relationGas"]["mean"],
            s["relationGas"]["max"],
            s["transaction"]["gasUsed"],
            s["transaction"]["atMaxSteps"],
        ):
            assert f"{int(figure):,}" in record
        assert f"{s['transaction']['atMaxStepsShareOfCap']} percent of the cap" in record
    fit = a["reproduction"]["regressions"][0]
    assert f"{int(fit['measured']['fixedCold']):,} gas, plus {fit['measured']['perStep']} per hash-chain step" in record
    worst = fit["points"][-1]
    assert f"{int(worst['relationColdLow']):,} to {int(worst['relationColdHigh']):,} gas cold" in record
    assert f"{worst['publishedOverColdHighPercent']} percent" in record
    for g in a["reuse"]:
        if "revealed" in g:
            assert f"2^{g['revealed']['shareOfAllDigestsIsOneIn2ToThe']}" in record
    for b in a["builds"]:
        if b["profile"] == "published" and b["contract"] in ("v1", "v2", "v3"):
            assert f"{int(b['runtimeBytes']):,}" in record


def test_no_other_evidence_package_and_no_frozen_format_file_is_part_of_this_one() -> None:
    files = sorted(str(p.relative_to(SEALED)).replace(os.sep, "/") for p in SEALED.rglob("*") if p.is_file())
    assert files == sorted(
        [
            "MANIFEST.wwip.identity.txt", "MANIFEST.wwip.json", "SHA512SUMS",
            *(f"inputs/{n}" for n in ("environment.json", "lms-upstream.lock.json", "parameter-sets.json", "published-claims.json", "solc-record.json", "sources.json", "tools-record.json", "vector-plan.json", "vectors.json")),
            "records/analysis.json", *(f"records/evm/{n}.json" for n in EVM_RECORDS),
            *(f"verification/{n}.json" for n in ("negative-controls", "reproduction", "test-runs")),
        ]
    )  # fmt: skip
    sources = load("inputs", "sources.json")["sources"]
    assert len(sources) >= 30
    unread = [s for s in sources if s["sha512"] is None]
    assert len(unread) == 1 and unread[0]["status"].startswith("not-read")
