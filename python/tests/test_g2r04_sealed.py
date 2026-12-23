"""Gen-2 recovery conformance 04: the sealed evidence package.

These tests read the committed package (evidence/gen2-recovery-conformance-04). The analysis must be what the current
code computes from the package, and must hold. What the record says of a limit of zero, of a request that has ended and
of each second at a boundary is read here a second time, from the runner's records alone and without the analysis. The
declarations must be the bytes committed before the first execution, by their Git objects; the controls must have done
what they declare; the two sealed scripts made again at this pin must give the same calls and states, and the six
sealed packages must be as they were; and the tables must be the rendering of the package. The record must quote the
identity and the producing commit, and count its sentences and refusals as the package does; a figure of three digits
or more in the record or the handoff must be one of the tables or be read again here. Kept apart from test_g2r.py
because the mutation controls copy the repository without this package.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import re
import shutil
from collections import Counter
from datetime import datetime
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from walletwall_quantum.emc.analysis import record_text
from walletwall_quantum.g2r import analysis as an

REPO = Path(__file__).resolve().parents[2]
SEALED = REPO / "evidence" / "gen2-recovery-conformance-04"
STUDY = REPO / "experiments" / "g2r04"
RESULTS = REPO / "research" / "gen2-recovery-conformance-04-results.md"
RECORD = REPO / "research" / "GEN2-RECOVERY-CONFORMANCE-04.md"
HANDOFF = REPO / "research" / "gen2-recovery-conformance-04-handoff.md"
PLANS = ("delayed-zero", "delayed-counted", "verifier")
LOCKS = ("g2r04-delayed-vault.lock.json", "g2r04-verifier-vault.lock.json")
PINNED = "bd930014c24757731b08d77d62d16adc765432b6"
DECLARED = "f1febc8dc9ca0fba5d354d2ea1c6954834ccac6e"
EARLIER = (
    "gen2-verifier-conformance-01",
    "gen2-guardian-conformance-01",
    "gen2-stateful-conformance-01",
    "gen2-stateful-conformance-02",
    "gen2-stateful-conformance-03",
    "gen2-verifier-conformance-02",
)
DELAY, WINDOW = 604_800, 1_209_600


def load(*parts: str) -> Any:
    return json.loads(Path(SEALED, *parts).read_text(encoding="ascii"))


def sha512(path: Path) -> str:
    return hashlib.sha512(path.read_bytes()).hexdigest()


def worlds() -> dict[str, Any]:
    return {name: load("records", name, "world.json") for name in PLANS}


def made() -> dict[str, dict[str, Any]]:
    """Every call of the three records by vault and name, with the step of the plan it was made from and the function it
    calls: that of the earlier call where the same bytes are sent again."""
    script = {f"{c['id']}/{s['id']}": s for name in PLANS for c in load("inputs", f"plan-{name}.json")["closures"] for s in c["script"]}
    rows = {f"{r['closure']}/{r['id']}": r for w in worlds().values() for r in w["transitions"]}
    assert list(rows) == list(script)
    calls = {k: s["act"] if s["act"] != "replay" else script[f"{rows[k]['closure']}/{s['of']}"]["act"] for k, s in script.items()}
    return {k: {**r, "script": script[k], "function": calls[k]} for k, r in rows.items()}


def reports(r: dict[str, Any]) -> list[dict[str, Any]]:
    """Every state a vault reported around one call."""
    after = r.get("after", {})
    return [after.get("closureReports", after)] if after else [r[k] for k in ("afterRefusal", "afterTrial", "restored") if k in r]


def git_object(kind: str, body: bytes) -> str:
    return hashlib.sha1(f"{kind} {len(body)}\0".encode() + body, usedforsecurity=False).hexdigest()


def git_id(path: Path) -> str:
    """The Git object of a file, or of a directory that holds only files."""
    if path.is_file():
        return git_object("blob", path.read_bytes())
    entries = sorted(path.iterdir(), key=lambda p: p.name)
    return git_object("tree", b"".join(b"100644 " + p.name.encode() + b"\0" + bytes.fromhex(git_id(p)) for p in entries))


def report_tool() -> ModuleType:
    spec = importlib.util.spec_from_file_location("g2r_report", REPO / "tools" / "g2r_report.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_the_sealed_analysis_is_what_the_code_computes_and_it_holds() -> None:
    sealed = load("records", "analysis.json")
    plans = {name: load("inputs", f"plan-{name}.json") for name in PLANS}
    again = json.loads(record_text(an.analyze(load("inputs", "expectations.json"), plans, worlds())))
    assert {k: v for k, v in sealed.items() if k != "inputs"} == again
    assert len(sealed["ok"]) == 11 and all(v is True for v in sealed["ok"].values())
    assert sealed["discrepancies"] == [] and [q["held"] for q in sealed["questions"]] == [True] * 4
    s = sealed["summary"]
    assert (s["calls"], s["mainLine"], s["trials"], s["switches"]) == ("310", "48", "262", "11")
    assert len(sealed["claims"]) == 18 and len(sealed["boundaries"]) == 51 and len(sealed["statements"]) == 87


def test_every_call_was_made_at_its_second_with_the_answer_its_plan_declares() -> None:
    calls = made()
    assert len(calls) == 310
    for name, r in calls.items():
        s = r["script"]
        assert (r["act"], r["minedAt"], r["outcome"]) == (s["act"], s["at"], s["expect"]), name
        assert r["outcome"] == "ACCEPT" or r["storageUnchanged"] is True, name


def test_a_limit_of_zero_lets_no_classical_cancellation_through_and_every_other_refusal_stand() -> None:
    by_limit: dict[str, list[tuple[str, dict[str, Any]]]] = {"0": [], "2": []}
    limits = {
        c["id"]: c["parameters"]["challengeLimit"]["value"] for name in PLANS for c in load("inputs", f"plan-{name}.json")["closures"]
    }
    assert limits == {"dz": "0", "dc": "2", "vz": "0", "vc": "2", "ve": "2"}
    for name, r in made().items():
        by_limit[limits[r["closure"]]].append((name, r))
    zero, two = ([r["outcome"] for _, r in by_limit[k] if r["act"] == "cancelRecovery"] for k in ("0", "2"))
    assert Counter(zero) == {"ChallengeExhausted": 22, "NoRecovery": 8, "Expired": 4}
    assert Counter(two)["ACCEPT"] == 20
    # nothing was ever counted, and the bound the vault reports is zero
    for name, r in by_limit["0"]:
        assert reports(r), name
        for state in reports(r):
            assert state["challengesUsed"] == state["classicalCancellationSecondsBound"] == "0", name
    # the guardians' withdrawal, and an execution inside the window, are accepted all the same, in both contracts
    for act in ("cancelRecoveryByQuorum", "executeRecovery"):
        assert {r["closure"] for _, r in by_limit["0"] if r["act"] == act and r["outcome"] == "ACCEPT"} == {"dz", "vz"}
    # with the verifier dead as well, neither refusal is accepted, and the request is executed at its maturity
    calls = made()
    dead = {k: r["outcome"] for k, r in calls.items() if k.startswith("vz/p1-") and "verifier-dead" in k}
    assert dead["vz/p1-cancellation-with-the-verifier-dead"] == "ChallengeExhausted"
    assert dead["vz/p1-withdrawal-with-the-verifier-dead"] == "GuardianPqRejected(0)"
    assert dead["vz/p1-execution-with-the-verifier-dead"] == "ACCEPT"


def test_after_a_request_has_ended_the_verifier_in_place_decides_which_path_is_open() -> None:
    calls, endings = made(), load("records", "analysis.json")["endings"]
    assert [(e["ending"], e["verifierAnswersAgain"]) for e in endings] == [
        ("the guardians' withdrawal", "before it"),
        ("the credential's cancellation", "before it"),
        ("the credential's cancellation", "after it"),
        ("the expiry", "before it"),
        ("the expiry", "after it"),
    ]
    for e in endings:
        replacing, ordinary, spend, dead = (
            calls[f"{e['vault']}/{e[k]}"] for k in ("replacing", "ordinary", "spend", "sameBytesUnderADeadVerifier")
        )
        assert replacing["function"] == dead["function"] == "initiateVerifierRecovery" and ordinary["function"] == "initiateRecovery"
        # the two replacing initiations are the same signed bytes: one call sent again, or both of them a third
        assert len({x["script"].get("of", x["id"]) for x in (replacing, dead)}) == 1
        assert [x["outcome"] for x in (replacing, ordinary, spend, dead)] == ["VerifierAvailable", "ACCEPT", "ACCEPT", "ACCEPT"]
        place = replacing["restored"]["verifier"]
        assert [x["answering"][place] for x in (replacing, ordinary, spend, dead)] == ["on", "on", "on", "off"]
        # no request is live at any of the four calls
        for x in (replacing, ordinary, spend, dead):
            request = x["restored"]["request"]
            assert request is None or int(x["minedAt"]) >= int(request["expiresAt"])


def test_at_every_boundary_the_answer_changes_between_two_seconds_and_at_the_documented_one() -> None:
    calls, pairs = made(), load("inputs", "expectations.json")["boundaries"]
    edges = {"deadline": 0, "maturity": 0, "expiry": 0}
    for b in pairs:
        first, second = (calls[f"{b['vault']}/{b[k]}"] for k in ("before", "after"))
        edges[b["edge"]] += 1
        assert first["function"] == second["function"] == b["function"] and first["outcome"] != second["outcome"]
        assert int(second["minedAt"]) - int(first["minedAt"]) == 1
        if b["edge"] == "deadline":
            assert first["script"]["deadline"] == first["minedAt"] and second["outcome"] == "Expired"
            continue
        request = first["restored"]["request"]
        assert int(request["executableAt"]) - int(request["initiatedAt"]) == DELAY
        assert int(request["expiresAt"]) - int(request["executableAt"]) == WINDOW
        assert second["minedAt"] == request["executableAt" if b["edge"] == "maturity" else "expiresAt"]
    assert edges == {"deadline": 20, "maturity": 6, "expiry": 25}


def test_the_vaults_ask_the_verifier_of_the_sealed_studies() -> None:
    def code(world: Any) -> dict[str, str]:
        return {d["id"]: d["runtimeSha512"] for d in world["deployments"] if d["id"] in ("keccak-helper", "verifier")}

    sealed = [json.loads((REPO / "evidence" / s / "records" / "world.json").read_text(encoding="ascii")) for s in EARLIER[4:]]
    assert len(code(sealed[0])) == 2 and all(code(w) == code(sealed[0]) for w in (*sealed, *worlds().values()))


def test_the_controls_did_what_they_declare_and_the_sealed_scripts_give_the_same_at_this_pin() -> None:
    declared, ran = load("inputs", "controls.json")["controls"], load("verification", "controls.json")
    assert [c["id"] for c in ran["controls"]] == [c["id"] for c in declared] and len(declared) == 19
    runs = {(c["id"], i): r for c in ran["controls"] for i, r in enumerate(c["runs"])}
    assert len(runs) == 23 and all(r["asDeclared"] is True for r in runs.values()) and ran["vaultCommit"] == PINNED
    # four defects that the sealed scripts run past and this study's scripts stop at
    for control in ("S-1", "S-2", "S-3", "S-4"):
        assert runs[control, 0]["stoppedAt"] and runs[control, 1]["exitStatus"] == "0"
    compared = {k: runs[k, 0]["comparison"] for k in ("R-1", "R-2")}
    assert [c["calls"] for c in compared.values()] == ["199", "227"]
    for c in compared.values():
        assert c["sameCallsAndStates"] is True and c["callsThatDiffer"] == [] and c["blocksThatDiffer"] == ["statements"]
    assert (compared["R-1"]["sentencesNoLongerFound"], compared["R-1"]["sentencesNowFound"]) == ([], ["S-A5-recovery"])
    assert compared["R-2"]["sentencesNoLongerFound"] == ["R-10", "R-4", "R-5", "T-2", "T-6", "T-8"]
    assert compared["R-2"]["sentencesNowFound"] == []


def test_the_declarations_are_the_bytes_committed_before_the_first_execution() -> None:
    before = load("verification", "declared-before-execution.json")
    assert before["declaredAtCommit"] == DECLARED and before["sealedFromCommit"] == load("verification", "reproduction.json")["commit"]
    assert set(before["objects"]) == {"experiments/g2r04", *(f"evm/{n}" for n in LOCKS)}
    for path, object_id in before["objects"].items():
        assert git_id(REPO / path) == object_id, path
    committed, executed = (datetime.fromisoformat(before[k]) for k in ("committedAt", "firstExecutionAt"))
    assert committed < executed
    assert before["firstExecutionSha512"] == {n: sha512(SEALED / "records" / n / "world.json") for n in PLANS}
    # what changed between that commit and the one the package was made from is no declaration
    changed = before["filesChangedBetweenTheTwoCommits"]
    assert changed and not [p for p in changed if p.startswith("experiments/") or p.endswith(".lock.json")]


def test_the_six_sealed_studies_were_reproduced_and_their_packages_are_as_sealed() -> None:
    replay = load("verification", "replay-of-the-earlier-studies.json")
    assert replay["allIdentical"] is True and set(replay["studies"]) == set(EARLIER)
    for name in EARLIER:
        study, package = replay["studies"][name], REPO / "evidence" / name
        assert study["allIdentical"] is True and [r["identical"] for r in study["records"]] == [True]
        assert study["sealedPackageIdentity"] == (package / "MANIFEST.wwip.identity.txt").read_text(encoding="ascii").split()[0]
        listed = dict(reversed(ln.split(maxsplit=1)) for ln in (package / "SHA512SUMS").read_text(encoding="ascii").splitlines() if ln)
        on_disk = {p.relative_to(package).as_posix() for p in package.rglob("*") if p.is_file()}
        assert on_disk - {"SHA512SUMS", "MANIFEST.wwip.identity.txt", "MANIFEST.wwip.json"} <= set(listed), name
        assert [rel for rel, digest in listed.items() if sha512(package / rel) != digest] == [], name


def test_the_inputs_are_the_committed_ones_and_the_records_belong_together() -> None:
    files = {p.name: p for p in (*STUDY.iterdir(), *(REPO / "evm" / n for n in (*LOCKS, "upstream.lock.json")))}
    assert len(files) == 8 and [n for n, p in files.items() if sha512(SEALED / "inputs" / n) != sha512(p)] == []
    read = load("records", "analysis.json")["inputs"]
    assert read["expectationsSha512"] == sha512(SEALED / "inputs" / "expectations.json")
    assert read["plansSha512"] == {n: sha512(SEALED / "inputs" / f"plan-{n}.json") for n in PLANS}
    assert read["worldsSha512"] == {n: sha512(SEALED / "records" / n / "world.json") for n in PLANS}
    for name, count in zip(LOCKS, (20, 24), strict=True):
        lock = load("inputs", name)
        assert set(lock["commits"].values()) == {PINNED} and len(lock["files"]) == count
    vault = load("inputs", "environment.json")["vault"]
    assert vault["commit"] == PINNED and [s["contractsThatDiffer"] for s in vault["sinceTheSealedStudies"].values()] == [[], []]


def test_the_verification_records_are_consistent() -> None:
    twice, mutants, tests = (load("verification", f"{n}.json") for n in ("reproduction", "negative-controls", "test-runs"))
    assert twice["allIdentical"] is True and len(twice["records"]) == 4
    assert all(r["identical"] and r["fileSha512Run1"] == r["fileSha512Run2"] for r in twice["records"])
    for r in twice["records"]:
        assert sha512(SEALED / r["record"]) == r["fileSha512Run1"]
    assert mutants["mutants"] == mutants["killedByIntendedTest"] == str(len(mutants["results"])) == "77"
    assert mutants["baselineBefore"] == mutants["baselineAfter"] == "pass"
    assert all(r["verdict"] == "KILLED" and r["intendedTest"] in r["failedTests"] for r in mutants["results"])
    env, commit = load("inputs", "environment.json"), twice["commit"]
    assert commit == mutants["commit"] == tests["commit"] == env["gitHead"] and env["gitStatus"] == ""
    assert int(tests["passed"]) > 1500 and "failed" not in tests["summary"]


def test_the_tables_are_the_rendering_of_the_package_and_are_refused_when_a_record_is_not_the_one_read(tmp_path: Path) -> None:
    tool = report_tool()
    assert tool.render(SEALED) == RESULTS.read_text(encoding="ascii")
    altered = tmp_path / "altered"
    shutil.copytree(SEALED, altered)
    path = altered / "records" / "verifier" / "world.json"
    doc = json.loads(path.read_text(encoding="ascii"))
    doc["transitions"][0]["minedAt"] = "2200000002"
    path.write_text(record_text(doc), encoding="ascii", newline="\n")
    with pytest.raises(SystemExit, match="not the record the analysis read"):
        tool.render(altered)


def test_the_record_quotes_the_identity_and_the_producing_commit() -> None:
    record = RECORD.read_text(encoding="ascii")
    identity = (SEALED / "MANIFEST.wwip.identity.txt").read_text(encoding="ascii").split()[0]
    commit = load("verification", "reproduction.json")["commit"]
    assert identity in record and commit in record and DECLARED in record and PINNED in record
    for placeholder in ("MANIFEST_IDENTITY", "PRODUCING_COMMIT", "TODO", "TBD"):
        assert placeholder not in record


TOKEN = re.compile(r"(?<![A-Za-z0-9_.,-])(?:\d{1,3}(?:,\d{3})+|\d{3,})(?![0-9A-Za-z])")
ALLOWED = {"2026": "year"}


def recomputed() -> dict[str, str]:
    """The figures of the record that no table prints, each read again from a sealed record."""
    rows = load("records", "analysis.json")["rows"]
    calls = made()
    verifier_02 = json.loads((REPO / "evidence" / EARLIER[5] / "records" / "world.json").read_text(encoding="ascii"))["transitions"]
    refusal, control = (
        int(calls[f"ve/{k}"]["minedAt"]) for k in ("e16-the-same-initiation-sent-again", "e15-the-same-initiation-at-the-expiry")
    )
    return {
        str(sum(r["act"] != "switch" and r["read"] is not None for r in rows)): "calls the earlier reading derives an answer for",
        str(refusal - control): "seconds from the control of the last ending to its refusal",
        str(sum(r["act"] != "switch" for r in verifier_02)): "calls of verifier conformance 02, without its switches",
    }


def over_an_expired_request() -> set[str]:
    """The calls made while the vault still held an earlier request that had expired."""
    found, held = set(), {}
    for name, r in made().items():
        vault, trial = r["closure"], r["script"].get("trial")
        request = r["restored"]["request"] if trial else held.get(vault)
        if request is not None and int(r["minedAt"]) >= int(request["expiresAt"]):
            found.add(name)
        if not trial and r["outcome"] == "ACCEPT" and r["act"] != "switch":
            held[vault] = reports(r)[0]["request"]
    return found


def test_every_figure_in_the_record_and_the_handoff_is_a_figure_of_the_tables() -> None:
    tables = set(TOKEN.findall(RESULTS.read_text(encoding="ascii")))
    assert len(tables) > 40  # the parser sees the tables' figures
    known = tables | set(ALLOWED) | set(recomputed())
    for path, least in ((RECORD, 10), (HANDOFF, 4)):
        text = re.sub(r"\b[0-9a-f]{40,128}\b", "", path.read_text(encoding="ascii"))
        found = TOKEN.findall(text)
        assert len(found) >= least, path.name
        assert sorted({t for t in found if t not in known}) == [], path.name


def test_the_record_counts_its_sentences_and_its_refusals_as_the_package_does() -> None:
    record = " ".join(RECORD.read_text(encoding="ascii").split())
    an_, coverage = load("records", "analysis.json"), {c["sentence"]: c for c in load("inputs", "expectations.json")["coverage"]}
    here = [s for s in an_["statements"] if s["how"] == "measured here"]
    settled = [s for s in here if s["callsItSettles"] != "0"]
    rest = [s for s in here if s["callsItSettles"] == "0"]
    claimed = [s for s in rest if s["claims"]]
    named = [s for s in rest if not s["claims"] and coverage[s["id"]].get("steps")]
    by_state = [s for s in rest if not s["claims"] and coverage[s["id"]]["how"] == "state" and "steps" not in coverage[s["id"]]]
    assert len(settled) + len(claimed) + len(named) + len(by_state) == len(here)
    states = len(by_state)
    assert (
        f"{len(here)} of the {len(an_['statements'])} are covered by calls of this study: {len(settled)} settle at least one call" in record
    )
    assert f"names the calls for {len(claimed)} more, the declaration names the calls for {len(named)}, and {states} are checked" in record
    refused = Counter(r["observed"] for r in an_["rows"] if r["documented"] == "refused")
    assert f"without a name: {sum(refused.values())} calls.**" in record
    for name, count in refused.items():
        assert f"`{name}` ({count})" in record, name
    unsettled = Counter(r["observed"] for r in an_["rows"] if r["documented"] is None and r["act"] != "switch")
    assert set(unsettled) == {"NoRecovery", "BadNonce"} and unsettled["BadNonce"] == 3
    assert f"answer: {sum(unsettled.values())} calls.** {unsettled['NoRecovery']} were made with no request recorded" in record
    credited = {f"{r['vault']}/{r['call']}" for r in an_["rows"] if "D-no-sweeper" in r["sentences"]}
    expired = credited & over_an_expired_request()
    assert f"is credited with {len(credited)} calls, {len(expired)} of them over an expired request" in record


def test_the_record_and_the_handoff_say_what_they_are_not() -> None:
    record, handoff = (p.read_text(encoding="ascii") for p in (RECORD, HANDOFF))
    for text in (record, handoff):
        flat = " ".join(text.split())
        assert "not a production claim" in flat and "admits nothing" in flat and PINNED in text
    assert "Information only" in handoff and "What must not be said" in handoff and "No contract was changed" in handoff
    for label in ("**Measured**", "**Read**", "**Derived**", "**Assumed**"):
        assert label in record
