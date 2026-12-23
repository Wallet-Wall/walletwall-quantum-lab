"""Gen-2 recovery conformance 04: the controls, and the tool that makes them.

The runner is stood in for here by a small script that reads the plan and one line of the "contract", in a throwaway
Git repository: what is tested is that each alteration is made, once, in a copy, and that a stop is read and judged.
"""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

REPO = Path(__file__).resolve().parents[2]
CONTROLS = json.loads((REPO / "experiments" / "g2r04" / "controls.json").read_text(encoding="ascii"))


def tool() -> ModuleType:
    spec = importlib.util.spec_from_file_location("g2r_controls", REPO / "tools" / "g2r_controls.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


TOOL = tool()


# --------------------------------------------------------------------------------------------- the committed controls


def test_each_control_must_stop_where_its_plan_expects_another_answer():
    for c in CONTROLS["controls"]:
        for r in c["runs"]:
            plan = json.loads((REPO / r["plan"]).read_text(encoding="ascii"))
            if r.get("completes"):
                assert set(r) <= {"plan", "completes", "sameAs"}, c["id"]
                continue
            vault, _, step = r["stopsAt"].partition("/")
            script = {s["id"]: s for x in plan["closures"] if x["id"] == vault for s in x["script"]}
            if not step:
                assert script and r["with"] == "the closure's state is not the model's", c["id"]
                continue
            expected, observed = r["with"].removeprefix("expected ").split(", observed ")
            assert expected != observed, c["id"]
            if "expectation" in c:
                assert (c["expectation"]["call"], c["expectation"]["expects"]) == (r["stopsAt"], expected), c["id"]
                assert script[step]["expect"] == observed, c["id"]
            else:
                assert script[step]["expect"] == expected, c["id"]


def test_the_controls_name_each_finding_the_sealed_scripts_could_not_see():
    """The defects behind N-3 and N-2, put into the source: this study's script stops, the sealed one runs through."""
    pairs = {c["id"]: [("completes" in r, r["plan"].split("/")[1]) for r in c["runs"]] for c in CONTROLS["controls"] if len(c["runs"]) > 1}
    assert pairs == {"S-1": [(False, "g2r04"), (True, "g2s03")], **{i: [(False, "g2r04"), (True, "g2v02")] for i in ("S-2", "S-3", "S-4")}}


def test_every_control_has_an_id_of_its_own():
    ids = [c["id"] for c in CONTROLS["controls"]]
    assert len(ids) == len(set(ids)) == 19


# ------------------------------------------------------------------------------------------------------- the pieces


def test_a_stop_is_read_from_what_the_runner_prints():
    assert TOOL.stop_of("x\nError: dz/a1-b: expected ACCEPT, observed TooEarly\n    at file") == (
        "dz/a1-b",
        "expected ACCEPT, observed TooEarly",
    )
    assert TOOL.stop_of("Error: vz/p1: expected GuardianPqRejected(0), observed ACCEPT") == (
        "vz/p1",
        "expected GuardianPqRejected(0), observed ACCEPT",
    )
    assert TOOL.stop_of("Error: dc: the closure's state is not the model's: {\"a\":1}") == ("dc", "the closure's state is not the model's")
    assert TOOL.stop_of("Error: the compiler is not there") is None


def test_a_fragment_is_replaced_only_if_it_is_there_once():
    assert TOOL.altered("a < b;", "<", "<=") == "a <= b;"
    for text, find, replace in (("a > b;", "<", "<="), ("a < b < c;", "<", "<="), ("a < b;", "<", "<")):
        with pytest.raises(TOOL.ControlError):
            TOOL.altered(text, find, replace)


def test_an_expectation_is_replaced_in_a_copy_and_must_be_another_one():
    plan = {"closures": [{"id": "x", "script": [{"id": "s1", "expect": "ACCEPT"}, {"id": "s2", "expect": "Expired"}]}]}
    out = TOOL.expecting(plan, "x/s2", "ACCEPT")
    assert [s["expect"] for s in out["closures"][0]["script"]] == ["ACCEPT", "ACCEPT"]
    assert plan["closures"][0]["script"][1]["expect"] == "Expired"
    for call, expects in (("x/s2", "Expired"), ("x/s3", "ACCEPT"), ("y/s2", "ACCEPT")):
        with pytest.raises(TOOL.ControlError):
            TOOL.expecting(plan, call, expects)


# ------------------------------------------------------------------------------------------- the whole, on a stand-in

FILE = "contracts/Lock.sol"
#: writes the lock; or answers every call "Closed" while the contract says so, and stops at the first that differs
RUNNER = """
import hashlib, json, pathlib, subprocess, sys
a = sys.argv[1:]
o = dict(zip(a, a[1:]))
plan = json.loads(pathlib.Path(o["--plan"]).read_text())
vaults = dict(a[i + 1].split("=", 1) for i, x in enumerate(a) if x == "--vault")
for name, v in plan["vault"]["commits"].items():
    head = subprocess.run(["git", "-C", vaults[name], "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
    if head != v["commit"]:
        sys.exit("Error: the checkout is not at the plan's commit")
text = (pathlib.Path(next(iter(vaults.values()))) / "contracts/Lock.sol").read_bytes()
digest = hashlib.sha512(text).hexdigest()
if "--write-pins" in a:
    pathlib.Path(o["--pins"]).write_text(digest)
    sys.exit(0)
if pathlib.Path(o["--pins"]).read_text() != digest or o["--fixed"] != "7":
    sys.exit("Error: the lock is not this checkout's")
rows = []
for c in plan["closures"]:
    for s in c["script"]:
        observed = "ACCEPT" if b"open" in text else "Closed"
        if observed != s["expect"]:
            sys.exit(f"Error: {c['id']}/{s['id']}: expected {s['expect']}, observed {observed}")
        rows.append({"closure": c["id"], "id": s["id"], "outcome": observed})
out = pathlib.Path(o["--out"])
out.mkdir(parents=True)
(out / "world.json").write_text(json.dumps({"transitions": rows, "statements": [{"id": "Q", "found": False}]}))
"""


def git(cwd: Path, *args: str) -> str:
    who = {f"GIT_{x}_{y}": z for x in ("AUTHOR", "COMMITTER") for y, z in (("NAME", "t"), ("EMAIL", "t@example.invalid"))}
    r = subprocess.run(["git", "-C", str(cwd), *args], capture_output=True, text=True, check=True, env={**os.environ, **who})
    return r.stdout.strip()


@pytest.fixture
def bench(tmp_path):
    vault = tmp_path / "vault"
    (vault / "contracts").mkdir(parents=True)
    (vault / FILE).write_text("state: closed\n", encoding="ascii", newline="\n")
    git(tmp_path, "init", "-q", str(vault))
    git(vault, "-c", "core.autocrlf=false", "add", ".")
    git(vault, "commit", "-q", "-m", "one")
    script = [{"id": "s1", "expect": "Closed"}, {"id": "s2", "expect": "Closed"}]
    plan = {"vault": {"commits": {"old": {"commit": "0" * 40}}}, "closures": [{"id": "x", "script": script}]}
    (tmp_path / "plan.json").write_text(json.dumps(plan), encoding="ascii")
    (tmp_path / "runner.py").write_text(RUNNER, encoding="ascii")
    sealed = {"transitions": [{"closure": "x", "id": s["id"], "outcome": "Closed"} for s in script]}
    sealed["statements"] = [{"id": "Q", "found": True}]
    (tmp_path / "sealed" / "study" / "records").mkdir(parents=True)
    (tmp_path / "sealed" / "study" / "records" / "world.json").write_text(json.dumps(sealed), encoding="ascii")
    return tmp_path


def run(bench: Path, *controls: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    doc = {"id": "t", "evidenceId": "test", "controls": list(controls)}
    (bench / "controls.json").write_text(json.dumps(doc), encoding="ascii")
    args = ["--controls", "controls.json", "--root", ".", "--evidence", "sealed", "--vault", "vault", "--work", "work", "--out", "out.json"]
    paths = [str(bench / a) if not a.startswith("--") else a for a in args]
    code = TOOL.main([*paths, "--", sys.executable, "-I", str(bench / "runner.py"), "--fixed", "7"])
    return code, json.loads((bench / "out.json").read_text(encoding="ascii"))


STOP = {"plan": "plan.json", "stopsAt": "x/s1", "with": "expected Closed, observed ACCEPT"}
OPENED = {"id": "S", "what": "", "source": {"file": FILE, "find": "closed", "replace": "open"}, "runs": [STOP]}
EXPECTS = {
    "id": "E",
    "what": "",
    "expectation": {"call": "x/s2", "expects": "ACCEPT"},
    "runs": [{"plan": "plan.json", "stopsAt": "x/s2", "with": "expected ACCEPT, observed Closed"}],
}
AGAIN = {"id": "R", "what": "", "runs": [{"plan": "plan.json", "completes": True, "sameAs": "study"}]}


def test_controls_that_do_what_they_declare(bench):
    head = git(bench / "vault", "rev-parse", "HEAD")
    code, out = run(bench, OPENED, EXPECTS, AGAIN)
    assert (code, out["allAsDeclared"], len(out["controls"])) == (0, True, 3)
    source, expectation, again = (c["runs"][0] for c in out["controls"])
    assert (source["stoppedAt"], source["stoppedWith"], source["wroteARecord"]) == ("x/s1", "expected Closed, observed ACCEPT", False)
    assert (expectation["stoppedAt"], expectation["asDeclared"]) == ("x/s2", True)
    assert again["wroteARecord"] is True and again["comparison"] == {
        "calls": "2",
        "callsThatDiffer": [],
        "blocksThatDiffer": ["statements"],
        "sentencesNoLongerFound": ["Q"],
        "sentencesNowFound": [],
        "sameCallsAndStates": True,
    }
    # the pinned checkout is left as it was
    assert git(bench / "vault", "rev-parse", "HEAD") == head and git(bench / "vault", "status", "--porcelain") == ""
    assert (bench / "vault" / FILE).read_text(encoding="ascii") == "state: closed\n"


@pytest.mark.parametrize(
    "control",
    [
        {**OPENED, "runs": [{**STOP, "stopsAt": "x/s2"}]},
        {**OPENED, "runs": [{**STOP, "with": "expected Closed, observed Other"}]},
        {**OPENED, "runs": [{"plan": "plan.json", "completes": True}]},
        {**AGAIN, "runs": [STOP]},
    ],
    ids=["another call", "another answer", "a stop that was not declared", "a run that did not stop"],
)
def test_a_control_that_does_something_else_is_reported(bench, control):
    code, out = run(bench, control)
    assert (code, out["allAsDeclared"], out["controls"][0]["runs"][0]["asDeclared"]) == (1, False, False)


def test_a_script_that_answers_otherwise_than_the_sealed_one_is_reported(bench):
    sealed = bench / "sealed" / "study" / "records" / "world.json"
    world = json.loads(sealed.read_text(encoding="ascii"))
    world["transitions"][1]["outcome"] = "Other"
    sealed.write_text(json.dumps(world), encoding="ascii")
    code, out = run(bench, AGAIN)
    assert (code, out["controls"][0]["runs"][0]["asDeclared"]) == (1, False)


def test_an_altered_checkout_is_never_the_pinned_one(bench):
    git(bench / "vault", "checkout", "-q", "--detach")
    (bench / "vault" / FILE).write_text("state: dirty closed\n", encoding="ascii", newline="\n")
    with pytest.raises(TOOL.ControlError, match="clean"):
        run(bench, OPENED)
