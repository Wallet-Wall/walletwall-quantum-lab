"""Stateful hash conformance 01: the reading of each answer against the stated scope, and the analysis of a synthetic
world whose answers are known.

The sealed package is tested in test_shc_sealed.py. Nothing here runs an EVM or a signature scheme: the records below
are written by hand in the shape evm/src/shc.mjs writes them.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from walletwall_quantum.jcs import canonicalize
from walletwall_quantum.shc import ANALYSIS_SCHEMA, PLAN_SCHEMA, SCHEMA, VECTORS_SCHEMA, analysis

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), os.pardir, os.pardir))

N32 = ["LMS_SHA256_M32_H5", "LMOTS_SHA256_N32_W8"]
N24 = ["LMS_SHA256_M24_H5", "LMOTS_SHA256_N24_W8"]
SHAKE = ["LMS_SHAKE_M32_H5", "LMOTS_SHAKE_N32_W8"]


def case(parameter_sets: list[list[str]], message_bytes: int, expected: str = "ACCEPT") -> dict[str, Any]:
    return {"parameterSets": parameter_sets, "messageBytes": str(message_bytes), "expected": expected}


# ---------------------------------------------------------------------------------------------- the stated scope


def test_a_parameter_set_is_read_from_its_two_type_names() -> None:
    assert analysis.parameter_set(*N32) == {"hash": "SHA256", "n": 32, "h": 5, "w": 8}
    assert analysis.parameter_set("LMS_SHAKE_M24_H20", "LMOTS_SHAKE_N24_W4") == {"hash": "SHAKE", "n": 24, "h": 20, "w": 4}
    for bad in (
        ["LMS_SHA256_M32_H5", "LMOTS_SHA256_N24_W8"],
        ["LMS_SHA256_M32_H5", "LMOTS_SHAKE_N32_W8"],
        ["LMS_X", "LMOTS_SHA256_N32_W8"],
    ):
        with pytest.raises(analysis.AnalysisError):
            analysis.parameter_set(*bad)


def test_each_target_is_held_to_what_it_states_it_implements() -> None:
    scope = analysis.in_stated_scope
    # the function: one LMS signature of either SHA-256 length, a message of any length; no SHAKE256
    assert scope(case([N32], 162), "function") == (True, "")
    assert scope(case([N24], 1), "function") == (True, "")
    assert scope(case([SHAKE], 29), "function")[0] is False and "SHAKE256" in scope(case([SHAKE], 29), "function")[1]
    # an entry point reads the last 32 bytes of its input as the message: a longer published message is outside it
    assert scope(case([N32, N32], 32), "v3") == (True, "")
    ok, why = scope(case([N32, N32], 162), "v3")
    assert ok is False and "162 bytes" in why
    # LMSVerifier takes LMS keys only; LMSVerifier2 implements n = 32 only; neither of the HSS contracts takes 3 levels
    assert scope(case([N32], 32), "v1")[0] is False and "HSS" in scope(case([N32], 32), "v1")[1]
    assert scope(case([N32, N24], 32), "v2")[0] is False and "24 bytes" in scope(case([N32, N24], 32), "v2")[1]
    assert scope(case([N32, N24], 32), "v3") == (True, "")
    assert scope(case([N32] * 3, 32), "v3")[0] is False and "3 levels" in scope(case([N32] * 3, 32), "v3")[1]
    # heights and Winternitz parameters outside what all three implement
    assert scope(case([["LMS_SHA256_M32_H30", "LMOTS_SHA256_N32_W8"]], 32), "function")[0] is False


def test_every_answer_has_one_category_by_what_the_case_is_and_where_it_falls() -> None:
    c = analysis.category
    assert [c("ACCEPT", True, o) for o in analysis.OUTCOMES] == ["accepted", "wrongly rejected", "wrongly refused", "no verdict"]
    assert [c("ACCEPT", False, o) for o in analysis.OUTCOMES] == [
        "accepted beyond its stated scope",
        "unsupported, reported as rejected",
        "unsupported, refused",
        "no verdict",
    ]
    assert [c("NOT_ACCEPT", s, o) for s in (False, True) for o in analysis.OUTCOMES] == [
        "wrongly accepted",
        "rejected",
        "refused",
        "no verdict",
    ] * 2
    for bad in (("MAYBE", True, "ACCEPT"), ("ACCEPT", True, "TIMEOUT")):
        with pytest.raises(analysis.AnalysisError):
            c(*bad)


def test_each_level_carries_the_category_of_its_hash_function() -> None:
    assert analysis.levels_facts([N32, N24]) == {"levelCategories": [5, 3], "categoryFloor": 3, "oneHashFunction": False}
    assert analysis.levels_facts([N24, N32]) == {"levelCategories": [3, 5], "categoryFloor": 3, "oneHashFunction": False}
    # different parameter sets of one hash function are one hash function, as SP 800-208 allows
    assert analysis.levels_facts([["LMS_SHA256_M32_H10", "LMOTS_SHA256_N32_W4"], N32])["oneHashFunction"] is True
    assert analysis.levels_facts([SHAKE]) == {"levelCategories": [5], "categoryFloor": 5, "oneHashFunction": True}


# ---------------------------------------------------------------------------------------------- a synthetic world

PROFILES = ("published", "lab")
# what each target answers to each case: (outcome, detail); a gas figure goes with an acceptance only
TRUTH: dict[tuple[str, str], tuple[str, str]] = {
    ("ka/one/level-0", "function"): ("ACCEPT", "returned true"),
    ("ka/shake/level-0", "function"): ("REFUSE", "lms type"),
    ("ka/one/level-0!message-bit", "function"): ("REJECT", "returned false"),
    ("ka/one/level-0!sig-truncated", "function"): ("REFUSE", "len"),
    ("nist/x/1", "function"): ("ACCEPT", "returned true"),
    ("nist/x/2", "function"): ("REJECT", "returned false"),
}
for form in ("standard", "stand-in"):
    for kid in ("one", "shake"):
        for target in ("v1", "v2", "v3"):
            TRUTH[(f"ka/{kid}/{form}", target)] = ("REFUSE", "len") if form == "standard" or kid == "shake" else ("REJECT", "sig")
for target in ("v1", "v2", "v3"):
    TRUTH[("ka/one/stand-in/levels-3", target)] = ("REFUSE", "hss")
    TRUTH[("synthetic/mixed/standard", target)] = {
        "v1": ("REFUSE", "lms type"),
        "v2": ("REJECT", "hss top"),
        "v3": ("ACCEPT", "returned 1"),
    }[target]
GAS = 1000


def sha512(path: Path) -> str:
    return hashlib.sha512(path.read_bytes()).hexdigest()


def write(path: Path, doc: Any) -> None:
    path.write_bytes((canonicalize(doc) + "\n").encode("ascii"))


def world(tmp: Path, *, change: dict[tuple[str, str, str], tuple[str, str]] | None = None, drop: tuple[str, str, str] | None = None,
          gas_beside: tuple[str, str, str] | None = None) -> tuple[str, str, str]:  # fmt: skip
    """Records, vectors and a plan of a world whose answers are TRUTH; `change` alters one build's answer, `drop`
    leaves one reading out, `gas_beside` puts a gas figure beside an answer other than an acceptance."""
    evm = tmp / "evm"
    evm.mkdir(parents=True, exist_ok=True)
    plan = {
        "schema": PLAN_SCHEMA, "label": "test/",
        "entryForms": [{"id": "standard", "change": "as published"}, {"id": "stand-in", "change": "SHA-256 of the message"}],
        "derivedNegatives": [{"id": "message-bit", "change": "one bit"}, {"id": "sig-truncated", "change": "one byte less"}],
        "gasLadder": {"items": ["ka/one/level-0"], "shares": ["1/1", "1/2"], "negative": "message-bit"},
    }  # fmt: skip
    write(tmp / "plan.json", plan)
    levels = {"one": [{"level": "0", "lms": N32[0], "ots": N32[1], "h": "5", "n": "32", "w": "8", "q": "5", "signsWhat": "the message"}],
              "shake": [{"level": "0", "lms": SHAKE[0], "ots": SHAKE[1], "h": "5", "n": "32", "w": "8", "q": "7", "signsWhat": "the message"}]}  # fmt: skip
    answers = [
        {
            "id": f"ka/{k}", "source": "rfc", "where": f"Appendix A.{i}", "title": f"Case {k}", "levels": levels[k],
            "messageBytes": "40", "publicKeyBytes": "60", "signatureBytes": "1296",
            "opinions": {"hsslms": "ACCEPT" if k == "one" else "UNSUPPORTED", "pyhsslms": "ACCEPT"},
            "signers": {"hsslms": {"result": "MATCH"}, "pyhsslms": {"result": "UNEXECUTED", "reason": "a reason"}},
        }
        for i, k in enumerate(("one", "shake"))
    ]  # fmt: skip
    rows: list[dict[str, Any]] = []
    for k, sets_ in (("one", [N32]), ("shake", [SHAKE])):
        rows.append({"id": f"ka/{k}/level-0", "family": "known-answer", "target": "function", "vector": f"ka/{k}", "level": "0", "signsWhat": "the message",
                     "expected": "ACCEPT", "parameterSets": sets_, "messageBytes": "40", "opinions": answers[0 if k == "one" else 1]["opinions"]})  # fmt: skip
        for form in ("standard", "stand-in"):
            rows.append({"id": f"ka/{k}/{form}", "family": "entry-form", "target": "entry", "vector": f"ka/{k}", "form": form, "parameterSets": sets_,
                         "expected": "ACCEPT" if form == "standard" else "NOT_ACCEPT", "messageBytes": "40" if form == "standard" else "32",
                         # with SHA-256 of the message in the message's place, no library accepts: it is not what was signed
                         "opinions": {"hsslms": "ACCEPT" if form == "standard" else "INVALID", "pyhsslms": "ACCEPT" if form == "standard" else "INVALID"}})  # fmt: skip
    for ch in ("message-bit", "sig-truncated"):
        rows.append({"id": f"ka/one/level-0!{ch}", "family": "derived-negative", "target": "function", "vector": "ka/one", "level": "0", "change": ch,
                     "base": "ka/one/level-0", "expected": "NOT_ACCEPT", "parameterSets": [N32], "messageBytes": "40",
                     "opinions": {"hsslms": "INVALID", "pyhsslms": "EXCEPTION:ValueError" if ch == "sig-truncated" else "INVALID"}})  # fmt: skip
    rows.append({"id": "ka/one/stand-in/levels-3", "family": "entry-form", "target": "entry", "vector": "ka/one", "form": "stand-in, levels field 3",
                 "parameterSets": [N32], "expected": "NOT_ACCEPT", "messageBytes": "32", "opinions": {"hsslms": "INVALID", "pyhsslms": "INVALID"}})  # fmt: skip
    rows.append({"id": "synthetic/mixed/standard", "family": "synthetic", "target": "entry", "vector": "synthetic/mixed", "form": "standard", "note": "mixed",
                 "parameterSets": [N32, N24], "expected": "ACCEPT", "messageBytes": "32", "opinions": {"hsslms": "ACCEPT", "pyhsslms": "ACCEPT"}})  # fmt: skip
    nist = [{"id": f"nist/x/{i}", "family": "nist", "target": "function", "vector": "nist/x", "parameterSets": [N24], "expected": e,
             "change": "no modification" if e == "ACCEPT" else "modify message", "messageBytes": "128", "opinions": {}}
            for i, e in ((1, "ACCEPT"), (2, "NOT_ACCEPT"))]  # fmt: skip
    made = [r for r in rows]
    counts: dict[str, int] = {}
    for r in made:
        counts[r["family"]] = counts.get(r["family"], 0) + 1
    vectors = {"schema": VECTORS_SCHEMA, "label": "test/", "planSha512": sha512(tmp / "plan.json"), "knownAnswersSha512": "0" * 128,
               "knownAnswers": answers, "cases": [{"id": r["id"]} for r in made], "counts": {k: str(v) for k, v in counts.items()}}  # fmt: skip
    write(tmp / "vectors.json", vectors)
    write(evm / "cases.json", {"schema": SCHEMA + "cases.v1", "knownAnswers": answers, "rows": [*made, *nist]})
    entry, function = [], []
    for p in PROFILES:
        for r in [*made, *nist]:
            targets = ("v1", "v2", "v3") if r["target"] == "entry" else ("function",)
            for t in targets:
                if drop == (r["id"], t, p):
                    continue
                outcome, detail = (change or {}).get((r["id"], t, p), TRUTH[(r["id"], t)])
                row = {"case": r["id"], "profile": p, "outcome": outcome, "detail": detail, "consistent": True}
                if outcome == "ACCEPT" or gas_beside == (r["id"], t, p):
                    row["gas"] = str(GAS)
                if t == "function":
                    function.append({**row, "messageBytes": r["messageBytes"]})
                else:
                    entry.append({**row, "contract": t, "inputBytes": "100"})
    write(evm / "entry.json", {"schema": SCHEMA + "entry.v1", "rows": entry})
    write(evm / "function.json", {"schema": SCHEMA + "function.v1", "rows": function})
    ladder = [{"item": "ka/one/level-0", "input": i, "case": c, "profile": p, "share": s, "referenceGas": str(GAS), "gasLimit": str(GAS // (1 if s == "1/1" else 2)),
               "outcome": o, "detail": d, "consistent": True}
              for p in PROFILES for i, c in (("valid", "ka/one/level-0"), ("negative", "ka/one/level-0!message-bit"))
              for s, (o, d) in (("1/1", ("ACCEPT", "returned true") if i == "valid" else ("REJECT", "returned false")), ("1/2", ("NO_VERDICT", "no return data")))]  # fmt: skip
    write(evm / "gaslimits.json", {"schema": SCHEMA + "gaslimits.v1", "rows": ladder})
    write(evm / "replay.json", {"schema": SCHEMA + "replay.v1", "rows": [{"case": "synthetic/mixed/standard", "contract": "v3", "profile": "published", "transaction": str(t),
                                                                          "status": "0x1", "accepted": True, "gasUsed": "2000"} for t in (1, 2)]})  # fmt: skip
    write(evm / "deployments.json", {"schema": SCHEMA + "deployments.v1", "rows": [{"contract": c, "profile": p, "compiled": True, "runtimeBytes": "100", "compiler": "0.8.28"}
                                                                                    for p in PROFILES for c in ("v1", "v2", "v3", "probe", "meter")]})  # fmt: skip
    write(evm / "environment.json", {"schema": SCHEMA + "environment.v1", "vectors": {"sha512": sha512(tmp / "vectors.json"), "nist": "2"},
                                     "plan": {"sha512": sha512(tmp / "plan.json")}, "profilesRun": list(PROFILES)})  # fmt: skip
    return str(evm), str(tmp / "vectors.json"), str(tmp / "plan.json")


def test_the_analysis_places_every_answer_of_a_known_world(tmp_path: Path) -> None:
    out = analysis.analyze(*world(tmp_path))
    assert out["schema"] == ANALYSIS_SCHEMA
    one, shake = out["knownAnswers"]
    # the published signature of an implemented parameter set is accepted, a SHAKE256 one refused as unsupported
    assert one["levels"][0]["function"] == {"outcome": "ACCEPT", "detail": "returned true", "category": "accepted", "gas": str(GAS)}
    assert shake["levels"][0]["function"]["category"] == "unsupported, refused"
    assert (
        one["everyImplementedLevelAccepted"] is True
        and shake["everyImplementedLevelAccepted"] is False
        and shake["unsupportedLevels"] == "1"
    )
    # the whole published case at the entry points: as published it is outside the 32-byte form, with a digest it is rejected
    assert one["entry"]["standard"]["v3"]["category"] == "unsupported, refused"
    assert one["entry"]["stand-in"]["v3"]["category"] == "rejected"
    assert one["wholeMessageHss"] == {"result": "UNEXECUTED", "reason": analysis.UNEXECUTED_WHOLE_HSS}
    assert one["functionOfOtherContracts"]["result"] == "UNEXECUTED"
    # the synthetic mixed case: refused by the LMS-only contract, misreported by the n = 32 one, accepted by the third
    mixed = out["synthetic"][0]
    assert {t: c["category"] for t, c in mixed["contracts"].items()} == {
        "v1": "unsupported, refused",
        "v2": "unsupported, reported as rejected",
        "v3": "accepted",
    }
    assert mixed["contracts"]["v2"]["inScope"] is False and "24 bytes" in mixed["contracts"]["v2"]["outsideScopeBecause"]
    assert (mixed["levelCategories"], mixed["oneHashFunction"]) == (["5", "3"], False)
    changes = {c["change"]: c for c in out["changes"]}
    assert changes["message-bit"]["details"] == {"returned false": "1"} and changes["sig-truncated"]["details"] == {"len": "1"}
    assert changes["sig-truncated"]["libraries"]["pyhsslms"] == {"EXCEPTION": "1"}
    assert [r["agrees"] for r in out["nist"]] == [True, True]
    c = out["consistency"]
    # counted once per case and target, although every case was read under two builds
    assert c["unsupportedReportedAsRejected"] == "1" and c["caseTargetPairs"] == str(len(TRUTH)) and c["readings"] == str(2 * len(TRUTH))
    assert (c["wronglyAccepted"], c["wronglyRejected"], c["wronglyRefused"], c["buildsDisagree"]) == ("0", "0", "0", "0")
    assert c["knownAnswerLevels"] == "2" and c["knownAnswerLevelsAccepted"] == "1" and c["knownAnswerLevelsUnsupported"] == "1"
    # a library that implements SHAKE256 and accepts it is not a disagreement about a signature the function implements
    assert c["librariesDisagreeWithTheFunction"] == "0" and c["acceptedByALibraryThatImplementsWhatTheFunctionDoesNot"] == [
        "ka/shake/level-0"
    ]
    assert c["signers"] == {"hsslms": {"MATCH": "2"}, "pyhsslms": {"UNEXECUTED": "2"}}
    assert c["replayAcceptedEveryTime"] is True and c["gasLadderInconsistent"] == "0"


def test_a_wrong_answer_is_named_as_wrong(tmp_path: Path) -> None:
    # a changed signature accepted, a published one rejected within the scope, and one build answering otherwise
    bad = {
        ("ka/one/level-0!message-bit", "function", "published"): ("ACCEPT", "returned true"),
        ("ka/one/level-0!message-bit", "function", "lab"): ("ACCEPT", "returned true"),
        ("ka/one/level-0", "function", "published"): ("REJECT", "returned false"),
        ("ka/one/level-0", "function", "lab"): ("REJECT", "returned false"),
        ("synthetic/mixed/standard", "v1", "lab"): ("REFUSE", "len"),
    }
    out = analysis.analyze(*world(tmp_path, change=bad))
    c = out["consistency"]
    assert (c["wronglyAccepted"], c["wronglyRejected"], c["buildsDisagree"]) == ("1", "1", "1")
    assert out["knownAnswers"][0]["everyImplementedLevelAccepted"] is False
    # a library that says the opposite of the function on a signature it implements is counted
    assert c["librariesDisagreeWithTheFunction"] == "2"


def test_the_builds_are_compared_under_less_gas_too_and_no_verdict_is_not_an_acceptance(tmp_path: Path) -> None:
    evm, vectors, plan = world(tmp_path, change={("ka/one/level-0", "function", p): ("NO_VERDICT", "no return data") for p in PROFILES})
    ladder = Path(evm, "gaslimits.json")
    doc = json.loads(ladder.read_text(encoding="ascii"))
    lab = next(r for r in doc["rows"] if r["profile"] == "lab" and r["input"] == "valid" and r["share"] == "1/2")
    lab.update({"outcome": "ACCEPT", "detail": "returned true"})
    write(ladder, doc)
    out = analysis.analyze(evm, vectors, plan)
    assert out["consistency"]["buildsDisagree"] == "1"
    # a level the function implements and leaves without a verdict is not an accepted one
    one = out["knownAnswers"][0]
    assert one["levels"][0]["function"]["category"] == "no verdict" and one["everyImplementedLevelAccepted"] is False


def test_an_analysis_is_refused_when_its_records_do_not_hold_together(tmp_path: Path) -> None:
    with pytest.raises(analysis.AnalysisError, match="gas figure"):
        analysis.analyze(*world(tmp_path / "a", gas_beside=("ka/one/level-0!message-bit", "function", "lab")))
    with pytest.raises(analysis.AnalysisError, match="every target"):
        analysis.analyze(*world(tmp_path / "b", drop=("synthetic/mixed/standard", "v2", "published")))
    evm, vectors, plan = world(tmp_path / "c")
    Path(vectors).write_bytes(Path(vectors).read_bytes().replace(b'"label":"test/"', b'"label":"else/"'))
    with pytest.raises(analysis.AnalysisError, match="not run on these vectors"):
        analysis.analyze(evm, vectors, plan)


# ---------------------------------------------------------------------------------------------- the tables


def report_tool() -> ModuleType:
    spec = importlib.util.spec_from_file_location("shc_report", os.path.join(REPO, "tools", "shc_report.py"))
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def package(tmp: Path, **kw: Any) -> Path:
    evm, vectors, plan = world(tmp / "w", **kw)
    pkg = tmp / "pkg"
    (pkg / "records" / "evm").mkdir(parents=True)
    (pkg / "inputs").mkdir()
    (pkg / "verification").mkdir()
    for name in analysis.EVM_RECORDS:
        (pkg / "records" / "evm" / f"{name}.json").write_bytes(Path(evm, f"{name}.json").read_bytes())
    env = json.loads(Path(evm, "environment.json").read_text(encoding="ascii"))
    env.update({"upstream": {"verifier": {"repository": "r", "commit": "c", "release": "v", "license": "MIT"}}, "probes": {"probe/LmsProbe.sol": "a" * 128},
                "evm": {"capped": {"hardfork": "osaka"}, "uncapped": {"hardfork": "prague"}}})  # fmt: skip
    write(pkg / "records" / "evm" / "environment.json", env)
    (pkg / "inputs" / "vectors.json").write_bytes(Path(vectors).read_bytes())
    (pkg / "inputs" / "case-plan.json").write_bytes(Path(plan).read_bytes())
    write(pkg / "inputs" / "known-answers.json", {"sources": [{"sha512": "b" * 128}]})
    vec = json.loads(Path(vectors).read_text(encoding="ascii"))
    vec["knownAnswersSha512"] = sha512(pkg / "inputs" / "known-answers.json")
    write(pkg / "inputs" / "vectors.json", vec)
    env["vectors"]["sha512"] = sha512(pkg / "inputs" / "vectors.json")
    write(pkg / "records" / "evm" / "environment.json", env)
    write(pkg / "inputs" / "tools-record.json", {"packages": {"hsslms": "0.1.3", "pyhsslms": "2.0.1"}})
    write(pkg / "verification" / "reproduction.json", {"allIdentical": True, "commit": "C", "statement": "s"})
    write(
        pkg / "verification" / "negative-controls.json",
        {"killedByIntendedTest": "1", "mutants": "1", "results": [{"id": "X", "change": "c", "file": "f", "verdict": "KILLED"}]},
    )
    write(pkg / "verification" / "test-runs.json", {"summary": "s", "nodeSummary": "n"})
    write(
        pkg / "records" / "analysis.json",
        analysis.analyze(str(pkg / "records" / "evm"), str(pkg / "inputs" / "vectors.json"), str(pkg / "inputs" / "case-plan.json")),
    )
    return pkg


def test_the_tables_are_rendered_from_the_records_and_refuse_a_wrong_acceptance(tmp_path: Path) -> None:
    tool = report_tool()
    text = tool.render(str(package(tmp_path / "good")))
    assert "| `ka/one` | Appendix A.0: Case one | SHA256_M32_H5 / N32_W8 |" in text
    # the published form is listed before the stand-in
    assert text.index("| `ka/one` | as published |") < text.index("| `ka/one` | SHA-256 of the message in its place |")
    assert "REJECT (hss top): unsupported, reported as rejected" in text
    assert "Unsupported inputs reported as rejected: 1." in text
    with pytest.raises(tool.ReportError, match="changed signature was accepted"):
        tool.render(
            str(
                package(
                    tmp_path / "bad", change={("ka/one/level-0!message-bit", "function", p): ("ACCEPT", "returned true") for p in PROFILES}
                )
            )
        )
    # an analysis that was not computed from the records beside it
    pkg = package(tmp_path / "moved")
    rec = pkg / "records" / "evm" / "replay.json"
    rec.write_bytes(rec.read_bytes().replace(b'"gasUsed":"2000"', b'"gasUsed":"2001"'))
    with pytest.raises(tool.ReportError, match="replay record"):
        tool.render(str(pkg))
