"""Gen-2 evidence continuity 01: the sealed evidence package.

These tests read the committed package (evidence/gen2-evidence-continuity-01) and need no Vault source and no
network. The reports and the matrix must be what the current code computes from the package's own sealed inputs: its
inventory, its integrity results and its observations. They are recomputed from those and not from the laboratory's
present inventory, so that the laboratory can add a study or change a harness file after this package was sealed.
What is asked of the laboratory as it is now is only what a later change cannot honestly alter: the six earlier
packages still have the identities the sealed inventory names, and still verify. Every study at every revision must
be what the cases file declared; the sealed reports must rest on the sealed reproductions alone, and the run record
of the six studies, handed in, must change the reproduction status and nothing else; the mutation run must leave no
survivor without a recorded reason; the generated tables must be the rendering of the package; and the record and
the handoff must say what the package shows. Kept apart from test_gec.py and test_gec_repo.py because the mutation
runner and the producing commit do not have this package.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
from pathlib import Path
from types import ModuleType
from typing import Any

from walletwall_quantum import evidence
from walletwall_quantum.gec import cases as cs
from walletwall_quantum.gec import evaluate as ev
from walletwall_quantum.gec import inventory as inv

REPO = Path(os.path.abspath(os.path.join(os.path.dirname(__file__), os.pardir, os.pardir)))
SEALED = REPO / "evidence" / "gen2-evidence-continuity-01"
RECORD = REPO / "research" / "GEN2-EVIDENCE-CONTINUITY-01.md"
HANDOFF = REPO / "research" / "gen2-evidence-continuity-01-handoff.md"
RESULTS = REPO / "research" / "gen2-evidence-continuity-01-results.md"
OTHERS = (
    "gen2-verifier-conformance-01",
    "gen2-guardian-conformance-01",
    "gen2-stateful-conformance-01",
    "gen2-stateful-conformance-02",
    "gen2-stateful-conformance-03",
    "gen2-verifier-conformance-02",
)
REVISIONS = 11


def load(*parts: str) -> Any:
    return json.loads(SEALED.joinpath(*parts).read_text(encoding="ascii"))


def sha512(path: Path) -> str:
    return hashlib.sha512(path.read_bytes()).hexdigest()


def report_tool() -> ModuleType:
    spec = importlib.util.spec_from_file_location("gec_report", REPO / "tools" / "gec_report.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def recomputed(execution: Any) -> dict[str, Any]:
    """The reports and the matrix, from the package's own inventory, integrity results and observations."""
    cases = load("inputs", "cases.json")
    observations = {r["id"]: load("records", "observations", f"{r['id']}.json") for r in cases["revisions"]}
    return cs.run(load("inputs", "inventory.json"), load("records", "integrity.json"), cases, observations, execution)


def test_the_package_is_consistent_and_the_record_names_it() -> None:
    assert evidence.passed(evidence.check(str(SEALED)))
    identity = (SEALED / evidence.IDENTITY_FILE).read_text(encoding="ascii").split()[0]
    record = RECORD.read_text(encoding="ascii")
    env = load("inputs", "environment.json")
    assert identity in record and env["gitHead"] in record and env["gitStatus"] == ""
    for text in (record, HANDOFF.read_text(encoding="ascii")):
        assert not any(mark in text for mark in ("MANIFEST_IDENTITY", "PRODUCING_COMMIT", "REVIEW_SECTION", "TODO", "TBD"))


def test_the_sealed_inventory_is_built_from_the_sealed_definitions_and_names_the_packages_that_exist() -> None:
    inventory, definitions = load("inputs", "inventory.json"), load("inputs", "definitions.json")
    assert [s["id"] for s in inventory["studies"]] == [d["id"] for d in definitions["studies"]] == list(OTHERS)
    assert inventory["pathRules"] == definitions["pathRules"] and inventory["changeRules"] == definitions["changeRules"]
    # the earlier packages are immutable: they still have the identities the sealed inventory names
    for s in inventory["studies"]:
        package = REPO / "evidence" / s["id"]
        assert (package / evidence.IDENTITY_FILE).read_text(encoding="ascii").split()[0] == s["package"]["identity"]
        assert sha512(package / evidence.SUMS_FILE) == s["package"]["sumsSha512"]
    # the cases are this study's plan and are kept as sealed
    assert (SEALED / "inputs" / "cases.json").read_bytes() == (REPO / "experiments" / "gec01" / "cases.json").read_bytes()


def test_the_six_packages_verified_at_sealing_and_verify_now() -> None:
    sealed = load("records", "integrity.json")
    assert {sid: (r["status"], r["harness"]["status"]) for sid, r in sealed.items()} == dict.fromkeys(OTHERS, ("VERIFIED", "SAME"))
    assert all(r["checks"] and all(c["holds"] is True for c in r["checks"]) for r in sealed.values())
    # now: from the sealed inventory and the packages as they are (the harness may have moved on; the evidence may not)
    now = inv.integrity(inv.Repo(REPO), load("inputs", "inventory.json"))
    assert {sid: r["status"] for sid, r in now.items()} == dict.fromkeys(OTHERS, "VERIFIED")


def test_the_reports_and_the_matrix_are_what_the_code_computes_from_the_sealed_inputs() -> None:
    out = recomputed(None)
    assert len(out["reports"]) == REVISIONS
    assert ev.report_text(out["matrix"]) == (SEALED / "records" / "matrix.json").read_text(encoding="ascii")
    inventory, integrity = load("inputs", "inventory.json"), load("records", "integrity.json")
    for rid, report in out["reports"].items():
        assert ev.report_text(report) == (SEALED / "records" / "reports" / f"{rid}.json").read_text(encoding="ascii"), rid
        assert ev.verify_report(report, inventory, integrity) == [], rid
        assert report["execution"] is None and all("harness" not in r for r in report["integrity"].values())


def test_every_study_at_every_revision_is_as_declared() -> None:
    matrix, cases = load("records", "matrix.json"), load("inputs", "cases.json")
    assert matrix["expectations"] == {"columns": cases["expectColumns"], "unmet": [], "sameContentAsDeclared": True, "allMet": True}
    assert [r["id"] for r in matrix["revisions"]] == [r["id"] for r in cases["revisions"]] and len(matrix["revisions"]) == REVISIONS
    assert all(sorted(row) == sorted(OTHERS) for row in matrix["cells"].values())
    for rid, row in matrix["cells"].items():
        for sid, cell in row.items():
            got = [cell["dimensions"][ev.B], cell["dimensions"][ev.C], cell["dimensions"][ev.E], cell["standing"]]
            assert got == cases["expect"][rid][sid], (rid, sid)
    assert all(group in matrix["sameContent"] for group in cases["sameContent"])
    assert sorted(x for group in matrix["sameContent"] for x in group) == sorted(r["id"] for r in cases["revisions"])
    assert cases["notEvaluated"] == [] and len({r["commit"] for r in cases["revisions"]}) == REVISIONS
    assert matrix["inventory"]["sha512"] == sha512(SEALED / "inputs" / "inventory.json")


def test_the_sealed_reports_rest_on_sealed_reproductions_and_the_run_record_changes_only_that() -> None:
    execution, inventory = load("records", "execution.json"), load("inputs", "inventory.json")
    assert sorted(execution["studies"]) == sorted(OTHERS) and execution["labCommit"] == load("inputs", "environment.json")["gitHead"]
    assert execution["harnessSetSha512"] == inventory["harness"]["setSha512"]
    for sid, run in execution["studies"].items():
        assert [r["record"] for r in run["records"]] == inventory["runRecords"] and all(r["identical"] is True for r in run["records"])
        for r in run["records"]:
            assert r["sha512"] == sha512(REPO / "evidence" / sid / r["record"]), (sid, r["record"])
    matrix = load("records", "matrix.json")
    assert {c["dimensions"][ev.D] for row in matrix["cells"].values() for c in row.values()} == {"PREVIOUSLY_REPRODUCED"}
    with_run, without = recomputed(execution), recomputed(None)
    assert {c["dimensions"][ev.D] for row in with_run["matrix"]["cells"].values() for c in row.values()} == {"REPRODUCED"}
    assert with_run["matrix"]["expectations"]["allMet"] is True and with_run["matrix"]["sameContent"] == matrix["sameContent"]
    for rid, report in with_run["reports"].items():
        for a, b in zip(report["studies"], without["reports"][rid]["studies"], strict=True):
            rest_a = {k: v for k, v in a.items() if k != "dimensions"} | {k: v for k, v in a["dimensions"].items() if k != ev.D}
            rest_b = {k: v for k, v in b.items() if k != "dimensions"} | {k: v for k, v in b["dimensions"].items() if k != ev.D}
            assert rest_a == rest_b, (rid, a["id"])


def test_the_two_runs_and_the_offline_evaluation_gave_the_sealed_bytes() -> None:
    rep = load("verification", "reproduction.json")
    assert rep["allIdentical"] is True and rep["commit"] == load("inputs", "environment.json")["gitHead"]
    assert len(rep["records"]) == 2 + 2 * REVISIONS and rep["withTheRun"].startswith("REPRODUCED for every study")
    for r in rep["records"]:
        assert r["identical"] is True and r["sha512Run1"] == r["sha512Run2"] == r["sha512Offline"] == sha512(SEALED / r["record"]), r[
            "record"
        ]
    acq = load("verification", "acquisition.json")
    last = load("inputs", "cases.json")["revisions"][-1]
    assert acq["observationIdentical"] is True and acq["revision"] == last["commit"]
    assert acq["observationSha512"] == sha512(SEALED / "records" / "observations" / f"{last['id']}.json")


def test_the_mutation_run_leaves_no_unexplained_survivor() -> None:
    m = load("verification", "mutation.json")
    assert m["survivorsNotJustified"] == "0" and m["void"] == [] and int(m["killed"]) + int(m["survived"]) == int(m["mutants"])
    assert m["commit"] == load("inputs", "environment.json")["gitHead"] and int(m["mutants"]) > 800 and len(m["operators"]) == 10
    assert sum(int(t["mutants"]) for t in m["targets"]) == int(m["mutants"])
    assert sum(int(n) for t in m["targets"] for n in t["outcomes"].values()) == int(m["mutants"])
    listed = load("inputs", "mutation-justifications.json")["survivors"]
    keys = ("file", "function", "operator", "context", "before", "after")
    assert sorted(tuple(s[k] for k in keys) for s in m["survivors"]) == sorted(tuple(j[k] for k in keys) for j in listed)
    assert all(s["justification"] for s in m["survivors"]) and all(len(j["reason"]) > 40 for j in listed)


def test_the_producing_commits_are_where_the_package_says() -> None:
    p = load("verification", "provenance.json")
    studies = {s["id"]: s for s in load("inputs", "inventory.json")["studies"]}
    assert [row["study"] for row in p["producingCommits"]] == list(OTHERS)
    for row in p["producingCommits"]:
        assert row["producingCommit"] == studies[row["study"]]["research"]["producingCommit"]
        assert row["producingTreeIsTheOneRecorded"] and row["ancestorOfThePullRequestHead"] and row["mergeCommitIsAnAncestorOfMain"]
        assert row["ancestorOfMain"] is False  # each study was merged as one squashed commit


def test_the_tables_are_the_rendering_of_the_package() -> None:
    assert RESULTS.read_text(encoding="ascii") == report_tool().render(str(SEALED))


def test_the_handoff_says_what_the_package_shows_at_main() -> None:
    cases = load("inputs", "cases.json")
    last = cases["revisions"][-1]
    main = load("records", "reports", f"{last['id']}.json")
    handoff, record = HANDOFF.read_text(encoding="ascii"), RECORD.read_text(encoding="ascii")
    assert last["id"] == "main" and last["commit"] in handoff and last["commit"][:8] in record
    inventory = load("inputs", "inventory.json")
    titles = {s["id"]: s["title"] for s in inventory["studies"]}
    for s in main["studies"]:
        d = s["dimensions"]
        row = next(ln for ln in handoff.splitlines() if ln.startswith(f"| {titles[s['id']]} ("))
        cells = [c.strip() for c in row.strip("|").split("|")]
        assert cells[1] == d[ev.B]["value"] and cells[2] == d[ev.C]["value"] and cells[3].startswith(d[ev.E]["value"]), s["id"]
    # the quotations, and the count of pinned entries the two latest studies still find unchanged
    latest = [ev.study(main, sid) for sid in OTHERS[4:]]
    gone = {s["id"]: [q["id"] for q in s["statements"] if not q["asRecorded"]] for s in latest}
    assert [len(s["statements"]) for s in latest] == [22, 30] and [len(v) for v in gone.values()] == [1, 6]
    assert all(f"`{qid}`" in handoff for ids in gone.values() for qid in ids)
    entries = [e for sid in OTHERS[4:] for e in next(x for x in inventory["studies"] if x["id"] == sid)["upstream"]["entries"]]
    changed = [c for s in latest for c in s["changes"]]
    assert (len(entries), len(entries) - len(changed), len(changed), len({c["path"] for c in changed})) == (55, 49, 6, 5)
    assert all(c["category"] == "documentary" for c in changed) and all(s["dimensions"][ev.B]["value"] == "IDENTICAL" for s in latest)
    assert "49 identical entries and 6" in handoff and "5 distinct documents" in handoff
    # where a revalidation is the disposition, the documents of the study's other units that differ are named too
    for sid, name in (
        (OTHERS[0], "spend-closure/README.md"),
        (OTHERS[1], "guardian-closure/README.md"),
        (OTHERS[2], "guardian-closure/README.md"),
    ):
        assert any(p.endswith(name) for p in ev.study(main, sid)["documentsOpen"]), sid
