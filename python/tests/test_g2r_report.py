"""Gen-2 recovery conformance 04: the results tables, rendered from a package.

The package here is made from the fixtures' records, in which every expectation holds, and from small stand-ins for the
verification records. What is tested is that each table says what the records say, and what it says when one differs.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import shutil
from pathlib import Path
from typing import Any

import pytest
from g2r_fixtures import EXPECTATIONS, PLANS, REPO, STUDY, expected_records

from walletwall_quantum.g2r import analysis

spec = importlib.util.spec_from_file_location("g2r_report", REPO / "tools" / "g2r_report.py")
assert spec is not None and spec.loader is not None
REPORT = importlib.util.module_from_spec(spec)
spec.loader.exec_module(REPORT)

CODE = {"runtimeBytes": "16840", "vaultRecordedRuntimeBytes": "16840"}
AGAIN = {"calls": "199", "callsThatDiffer": [], "blocksThatDiffer": ["statements"], "sameCallsAndStates": True}
AGAIN |= {"sentencesNoLongerFound": ["R-4", "R-5"], "sentencesNowFound": ["S-1"]}
STOPPED = {
    "plan": "experiments/g2r04/plan-verifier.json",
    "declared": "stops at vz/p1: expected ACCEPT, observed Expired",
    "exitStatus": "1",
    "stoppedAt": "vz/p1",
    "stoppedWith": "expected ACCEPT, observed Expired",
    "wroteARecord": False,
    "asDeclared": True,
}
RAN = {**STOPPED, "plan": "experiments/g2s03/plan.json", "declared": "completes", "exitStatus": "0", "wroteARecord": True}
RAN |= {"stoppedAt": None, "stoppedWith": None}
VERIFICATION: dict[str, Any] = {
    "controls": {
        "vaultCommit": "b" * 40,
        "allAsDeclared": True,
        "controls": [
            {"id": "S-1", "what": "a fragment altered", "runs": [STOPPED, RAN]},
            {
                "id": "R-1",
                "what": "a sealed script again",
                "runs": [{**RAN, "sameAs": "gen2-stateful-conformance-03", "comparison": AGAIN}],
            },
        ],
    },
    "reproduction": {"allIdentical": True, "records": [{"record": "records/verifier/world.json", "identical": True}]},
    "replay-of-the-earlier-studies": {
        "allIdentical": True,
        "studies": {"gen2-stateful-conformance-03": {"records": [{"record": "records/world.json", "identical": True}]}},
    },
    "negative-controls": {"mutants": "41", "killedByIntendedTest": "41", "baselineBefore": "pass", "baselineAfter": "pass"},
    "test-runs": {"summary": "1500 passed", "nodeSummary": "83 of 83 passed"},
}


def package(where: Path, records: dict[str, Any], **verification: Any) -> Path:
    pkg = where / "gen2-recovery-conformance-04"
    for name, world in records.items():
        (pkg / "records" / name).mkdir(parents=True)
        # a record of plan version 3 names a closure by its contract, one of version 4 by its id
        closures = {c["id"] if "kind" in c else c["contract"]: CODE for c in PLANS[name]["closures"]}
        (pkg / "records" / name / "world.json").write_text(json.dumps({**world, "closures": closures}), encoding="ascii")
    shutil.copytree(STUDY, pkg / "inputs")
    analysis.run(pkg / "inputs", pkg / "records", pkg / "records")
    environment = {"gitHead": "a" * 40, "vault": {"commit": "b" * 40, "tree": "c" * 40, "kernelTree": "d" * 40}}
    (pkg / "inputs" / "environment.json").write_text(json.dumps(environment), encoding="ascii")
    (pkg / "verification").mkdir()
    for name, doc in {**VERIFICATION, **verification}.items():
        (pkg / "verification" / f"{name}.json").write_text(json.dumps(doc), encoding="ascii")
    return pkg


def section(text: str, title: str) -> list[str]:
    """The table rows of one section, without the heads and the rules under them."""
    body = next(p for p in text.split("\n## ")[1:] if title in p.split("\n", 1)[0])
    lines = body.split("\n")
    return [x for i, x in enumerate(lines) if x.startswith("| ") and not lines[i + 1].startswith("|---")]


@pytest.fixture(scope="module")
def text(tmp_path_factory) -> str:
    return str(REPORT.render(package(tmp_path_factory.mktemp("holds"), expected_records())))


def test_the_run_and_the_questions(text):
    run = section(text, "What was run")
    assert "| dz | the delayed recovery closure | 0 | 0 | 7 | 50 | 16,840, as the Vault records |" in run
    assert "| ve | the verifier-independent recovery closure | 2 | 3,628,800 | 17 | 33 | 16,840, as the Vault records |" in run
    assert "299 calls and 11 switches of the verifier in place" in text
    questions = section(text, "The four questions")
    assert [r.split(" | ")[0].strip("| ") for r in questions[:4]] == ["Q1", "Q2", "Q3", "Q4"]
    assert all(r.endswith("| yes |") for r in questions)


def test_code_of_another_size_than_the_vault_records_is_shown(tmp_path):
    pkg = package(tmp_path, expected_records())
    world = json.loads((pkg / "records" / "verifier" / "world.json").read_text(encoding="ascii"))
    world["closures"]["vc"] = {**CODE, "runtimeBytes": "16841"}
    (pkg / "records" / "verifier" / "world.json").write_text(json.dumps(world), encoding="ascii")
    analysis.run(pkg / "inputs", pkg / "records", pkg / "records")
    run = section(str(REPORT.render(pkg)), "What was run")
    assert [r.rsplit(" | ", 1)[1] for r in run if r.startswith("| vc |")] == ["16,841, where the Vault records 16,840 |"]


def test_a_limit_of_zero_is_shown_beside_a_limit_of_two(text):
    rows = section(text, "A limit of zero")
    apart = [r for r in rows if r.endswith("| `ChallengeExhausted` | accepted |")]
    assert len(apart) == 15  # the 12 of claims Z-1 and Z-2, and the 3 made after an executed recovery
    assert "| dz, dc | `a1-cancellation-at-maturity` | `ChallengeExhausted` | accepted |" in apart
    assert sum(1 for r in rows if r.startswith("| Z-")) == 11


def test_the_endings_and_what_a_new_request_is_answered(text):
    rows = section(text, "After a withdrawal")
    endings = [r for r in rows if not r.startswith("| A-")]
    assert len(endings) == 5 and sum(1 for r in rows if r.startswith("| A-")) == 7
    assert endings[0] == "| the guardians' withdrawal | before it | `VerifierAvailable` | accepted | accepted | accepted |"


def test_the_boundaries_are_grouped_by_function_and_none_is_left_out(text):
    rows = section(text, "The boundaries")
    assert sum(int(r.split(" | ")[-2]) for r in rows) == len(EXPECTATIONS["boundaries"]) == 51
    assert "| its deadline | `cancelRecovery` | dz, vz | `ChallengeExhausted` | `Expired` | 2 | yes |" in rows
    assert "| maturity | `executeRecovery` | dz, dc, vz, vc | `TooEarly` | accepted | 6 | yes |" in rows


def test_every_quoted_sentence_is_accounted_for(text):
    rows = section(text, "The documents, sentence by sentence")
    quoted = [q for p in PLANS.values() for q in p.get("statements", [])]
    assert len(rows) == len(quoted) == 87
    assert all(any(r.startswith(f"| {q['id']} |") for r in rows) for q in quoted)
    assert not any("| `initiateRecovery` |" in r for r in rows)  # a quoted table cell does not split the row


def test_every_step_of_the_main_lines_is_shown_with_the_state_after_it(text):
    rows = section(text, "State transitions")
    assert len(rows) == 48
    assert "| `a1` | two guardian seats record a request to a second credential | 0 | c0 | c1, to 1,814,400 | 0 / 1 / 0 | 0 (0 s) |" in rows
    e10 = next(r for r in rows if r.startswith("| `e10` |"))
    assert e10.endswith("| c0, se | none | 0 / 4 / 2 | 2 (30 s) |")
    e15, e16 = (next(r for r in rows if r.startswith(f"| `{i}` |")).split(" | ")[4] for i in ("e15", "e16"))
    assert (e15, e16) == ("c1, to 1,814,520", "c1, expired")  # recorded still, and shown for what it is


def test_nothing_is_reported_where_nothing_differs(text):
    assert "None: no call was answered otherwise than its plan declares" in text


def test_the_controls_and_the_sealed_scripts(text):
    controls = section(text, "The controls")
    assert "| S-1 | a fragment altered | g2r04, verifier | `vz/p1`: expected ACCEPT, observed Expired | yes |" in controls
    assert "| S-1 | a fragment altered | g2s03 | it ran to the end | yes |" in controls
    again = section(text, "The sealed studies")
    assert "| Gen-2 stateful conformance 03 | 199 | none | `statements` | `R-4`, `R-5` | `S-1` | yes |" in again
    assert "| Gen-2 stateful conformance 03 | `records/world.json` | yes |" in again
    assert "41 of 41" in text and "1500 passed" in text


def test_the_text_can_be_committed(text):
    assert text.isascii() and "\r" not in text and text.endswith("\n") and not text.endswith("\n\n")
    assert not any(x != x.rstrip() for x in text.split("\n"))


def test_a_call_answered_otherwise_is_a_result_and_is_shown(tmp_path):
    records = copy.deepcopy(expected_records())
    row = next(r for r in records["verifier"]["transitions"] if (r["closure"], r["id"]) == ("ve", "e7-replacing-initiation"))
    row.update(outcome="ACCEPT", storageUnchanged=False)
    text = str(REPORT.render(package(tmp_path, records)))
    found = section(text, "Discrepancies")
    assert found == ["| `ve/e7-replacing-initiation` | `VerifierAvailable` | `VerifierAvailable` | `VerifierAvailable` | accepted |"]
    questions = section(text, "The four questions")
    held = {r.split(" | ")[0].strip("| "): r.endswith("| yes |") for r in questions}
    assert (held["Q1"], held["Q2"], held["Q3"]) == (True, False, False)
    ending = next(r for r in section(text, "After a withdrawal") if "| the credential's cancellation | before it |" in r)
    assert ending == "| the credential's cancellation | before it | accepted | accepted | accepted | accepted |"


def test_a_package_whose_records_are_not_the_ones_analyzed_is_refused(tmp_path):
    pkg = package(tmp_path, expected_records())
    world = pkg / "records" / "verifier" / "world.json"
    world.write_text(world.read_text(encoding="ascii") + "\n", encoding="ascii")
    with pytest.raises(SystemExit, match="not the record the analysis read"):
        REPORT.render(pkg)


def test_a_file_is_written_and_then_checked(tmp_path):
    pkg, out = package(tmp_path, expected_records()), tmp_path / "results.md"
    assert REPORT.main([str(pkg), str(out)]) == 0
    assert REPORT.main([str(pkg), str(out), "--check"]) == 0
    out.write_text(out.read_text(encoding="ascii").replace("accepted", "refused", 1), encoding="ascii", newline="\n")
    assert REPORT.main([str(pkg), str(out), "--check"]) == 1
