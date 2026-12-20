"""Gen-2 stateful conformance 02: the sealed evidence package.

These tests read the committed package (evidence/gen2-stateful-conformance-02). The analysis must be what the current
code computes from the package's own records and the sealed baseline, and must hold in every respect, with the
behaviour of the closures judged apart from the conformance of the verifier; every scripted step must have been
mined at its pinned time with the expected outcome; every refused call must have left the closure's state and the
storage read as they were, and every accepted call the derived state; the classical cancellation must be accounted
as derived; the three earlier studies must have been reproduced; the generated tables must be the rendering of the
package; the record must quote the identity and the producing commit; and every figure in the record and the handoff
must be a figure of the tables. Kept apart from test_g2v.py because the mutation controls copy the repository
without this package.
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
SEALED = Path(REPO, "evidence", "gen2-stateful-conformance-02")
EARLIER = ("gen2-verifier-conformance-01", "gen2-guardian-conformance-01", "gen2-stateful-conformance-01")
BASELINE = Path(REPO, "evidence", "evm-mldsa-conformance-01")
RESULTS = Path(REPO, "research", "gen2-stateful-conformance-02-results.md")
RECORD = Path(REPO, "research", "GEN2-STATEFUL-CONFORMANCE-02.md")
HANDOFF = Path(REPO, "research", "gen2-stateful-conformance-02-handoff.md")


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
    assert sealed["id"] == "gen2-stateful-conformance-02"
    assert sealed["ok"]["all"] is True and all(v is True for v in sealed["ok"].values()) and len(sealed["ok"]) == 14
    # the behaviour of the closures has a verdict of its own, and no key of it is in the conformance verdict
    behaviour = sealed["behaviourObserved"]
    assert set(behaviour) == {
        "all",
        "everyStepIsAsThePlanExpects",
        "everyTimingRuleHolds",
        "everyStructuralRuleHolds",
        "everyRefusalLeavesTheStateAsItWas",
        "everyAcceptedCallLeavesTheDerivedState",
        "classicalAccountingWithinItsBound",
    } and all(v is True for v in behaviour.values())
    assert not (set(behaviour) - {"all"}) & set(sealed["ok"])
    s = sealed["conformance"]["summary"]
    assert (s["cases"], s["positives"], s["negatives"]) == ("2766", "166", "2600")
    assert (s["falseAccepts"], s["falseRejects"], s["anomalies"]) == ("0", "0", "0")
    assert s["positivesAcceptedByEveryParty"] == "166" and s["negativesAcceptedByNoParty"] == "2600"
    assert sealed["conformance"]["verdictDisagreements"] == [] and sealed["conformance"]["anomalies"] == []
    b = sealed["battery"]
    assert (b["cases"], b["putToTheVerifier"], b["sameOutcome"], b["sameDetail"], b["sameGas"], b["differences"]) == (
        "225",
        "221",
        "225",
        "225",
        "225",
        [],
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
        assert set(t["classes"].values()) <= ({"accepted"} if t["family"] == "positive" else {"rejected", "refused"})
    for c in index["cases"]:
        assert not {"message", "context", "signature", "rnd"} & set(c)
    # every profile has its valid cases and, as invalid ones, every other profile's signature
    profiles = [p["id"] for p in plan["profiles"]]
    assert len(profiles) == 29
    for pid in profiles:
        assert sum(1 for i in ids if i.startswith(f"N/{pid}/SIGNATURE-OF-")) == 28
        assert any(i.startswith(f"P/{pid}/") for i in ids)
    # the superseded-key cases: two for each profile whose role or seat changed hands, rejected by every party
    named = [p["id"] for p in plan["profiles"] if "superseded" in p]
    assert len(named) == 19
    for pid in named:
        for kind in ("SUPERSEDED-KEY-SIGNS", "SUPERSEDED-KEY-ARGUMENT"):
            assert set(table[f"N/{pid}/{kind}"]["classes"].values()) == {"rejected"}


def test_every_message_is_its_layout_and_no_two_are_the_same_bytes() -> None:
    plan = load("inputs", "plan.json")
    world = load("records", "world.json")
    cs.check_messages(plan, world)
    assert len(world["messages"]) == 83
    # a valid signature of one profile offered for another is a real case only if the messages differ
    assert len({m["message"] for m in world["messages"]}) == 83
    # and no key signs under one context in two profiles of one closure
    triples = [(p["contract"], p["signer"], p["context"]) for p in plan["profiles"]]
    assert len(set(triples)) == len(triples)
    # no secret-shaped value is in the world record: a party is a key id and an address
    assert all(set(v) == {"key", "ecdsaSigner"} for v in world["principals"].values())


def test_every_step_was_mined_at_its_pinned_time_with_the_expected_outcome() -> None:
    plan = load("inputs", "plan.json")
    world = load("records", "world.json")
    steps = [(c["id"], s) for c in plan["closures"] for s in c["script"]]
    made = world["transitions"]
    assert len(made) == len(steps) == 162 and world["firstBlockTime"] == plan["firstBlockTime"]
    assert world["storageSlots"] == plan["storageSlots"] == "64"
    for (closure, s), m in zip(steps, made, strict=True):
        assert (m["closure"], m["id"], m["at"], m["minedAt"], m["outcome"]) == (closure, s["id"], s["at"], s["at"], s["expect"])
        accepted = s["expect"] == "ACCEPT"
        # the storage read changed exactly when the call was accepted
        assert m["storageUnchanged"] is (not accepted)
        if s.get("trial"):
            # what a trial did, or did not do, was read before its snapshot was restored
            assert ("afterTrial" in m, "afterRefusal" in m) == (accepted, not accepted)
        else:
            assert accepted and "after" in m
    t = load("records", "analysis.json")["transitions"]
    assert (t["mainLine"], t["trials"], t["trialsAccepted"], t["trialsRefused"]) == ("28", "134", "31", "103")
    assert t["everyStepAsExpected"] is True and t["everyTimingRuleHolds"] is True and t["generationsHold"] is True
    assert (t["refusedSteps"], t["refusedStepsThatLeftTheStateAndStorageAsTheyWere"]) == ("103", "103")
    assert (t["acceptedSteps"], t["acceptedStepsThatLeftTheDerivedState"]) == ("59", "59")
    assert t["everyStructuralRuleHolds"] is True and set(t["structuralRefusalsRequired"]) == set(an.STRUCTURAL_REFUSALS)


def test_the_scope_of_the_study_is_in_the_script() -> None:
    plan = load("inputs", "plan.json")
    t = load("records", "analysis.json")["transitions"]
    by_id = {(r["closure"], r["id"]): r for r in t["steps"]}
    # every function that takes a deadline, in each closure: accepted in the second of it, refused a second after
    for closure, acts in (
        ("guardian", ("spend", "recover", "rotateGuardians")),
        ("recovery", ("spend", "initiateRecovery", "rotateGuardians", "cancelRecovery", "cancelRecoveryByQuorum")),
    ):
        script = next(c for c in plan["closures"] if c["id"] == closure)["script"]
        for act in acts:
            of = [s for s in script if s["act"] == act and s.get("trial") and "deadline" in s]
            assert any(s["at"] == s["deadline"] and by_id[(closure, s["id"])]["outcome"] == "ACCEPT" for s in of), act
            assert any(int(s["at"]) == int(s["deadline"]) + 1 and by_id[(closure, s["id"])]["outcome"] == "Expired" for s in of), act
    # seats: repeated, out of order and outside the roster are refused in both closures, and for each function
    bad = [r for r in t["steps"] if r["outcome"] == "BadSeats"]
    assert len(bad) == 13 and {r["act"] for r in bad} == {"recover", "rotateGuardians", "initiateRecovery", "cancelRecoveryByQuorum"}
    # the threshold: one valid approval beside one that is not is refused at the second seat given
    second = [
        r
        for r in t["steps"]
        if r["id"].startswith(("g4-", "r5-", "r6-"))
        and r["outcome"] in ("BadGuardianSignature(1)", "BadGuardianSignature(2)", "GuardianPqRejected(1)", "GuardianPqRejected(2)")
    ]
    assert len(second) == 8
    # the classical cancellation: its boundaries, its limit, and the reset
    outcomes = {r["id"]: r["outcome"] for r in t["steps"] if r["closure"] == "recovery"}
    assert outcomes["r6-classical-cancel-in-the-last-second"] == "ACCEPT" and outcomes["r6-classical-cancel-at-expiry"] == "NoRecovery"
    assert (
        outcomes["r10-classical-cancel-beyond-the-limit"] == outcomes["r12-classical-cancel-still-beyond-the-limit"] == "ChallengeExhausted"
    )
    main = [(x["id"], x["countReported"], x["secondsReported"]) for x in t["classicalCancellations"] if not x["trial"]]
    assert main == [("r7", "1", "1000"), ("r9", "2", "1815399"), ("r15", "1", "100")]
    assert all(x["withinBound"] is True and x["asDerived"] is True and x["boundReported"] == "3628800" for x in t["classicalCancellations"])
    # the count stands after a quorum's cancellation, a roster replacement, an expiry and new initiations
    assert outcomes["r12b-classical-cancel-after-an-expiry"] == "ChallengeExhausted"
    # a cancellation and a proof made for one request are refused against the next; an order of checks is observed
    # only where a call carries two faults
    assert outcomes["r14c-cancellation-signed-for-the-withdrawn-request"] == "BadSignature"
    assert outcomes["r8-possession-made-for-the-earlier-request"] == "BadIncomingSignature(0)"
    assert outcomes["r10-count-before-nonce"] == outcomes["r10-count-before-signature"] == "ChallengeExhausted"
    assert outcomes["r18-execution-with-the-incoming-credential-seated"] == "PrincipalReused"
    # execution and initiation after each kind of cancellation
    assert outcomes["r7-execution-after-the-classical-cancel"] == outcomes["r11-execution-after-the-quorum-cancel"] == "NoRecovery"
    assert outcomes["r8"] == outcomes["r12"] == "ACCEPT"


def test_every_message_function_was_read_where_its_generation_slots_are_told_apart() -> None:
    t = load("records", "analysis.json")["transitions"]
    assert t["everyMessageFunctionTellsTheSlotsApart"] is True and len(t["messageFunctions"]) == 11
    assert all(f["profilesThatTellTheSlotsApart"] for f in t["messageFunctions"])
    stages = {st["stage"]: st for st in t["stages"]}
    assert set(stages) == {"guardian:g1", "guardian:g3", "recovery:r2", "recovery:r4b", "recovery:r5"}
    st = stages["recovery:r4b"]
    assert (st["credentialGeneration"], st["boundGuardianGeneration"], st["guardianGeneration"]) == ("1", "2", "3")
    # in the possession message read there, the slot after the credential generation holds the bound generation
    world = load("records", "world.json")
    fields = dict(next(m for m in world["messages"] if m["profile"] == "recovery@r4b/recover-possession")["fields"])
    assert (int(fields["credentialGeneration"], 16), int(fields["boundGuardianGeneration"], 16)) == (1, 2)
    fields = dict(next(m for m in world["messages"] if m["profile"] == "recovery@r4b/quorum-cancel/seat0")["fields"])
    assert (int(fields["credentialGeneration"], 16), int(fields["guardianGeneration"], 16), int(fields["requestNonce"], 16)) == (1, 3, 3)


def test_both_earlier_studies_were_reproduced_by_this_code() -> None:
    replay = load("verification", "replay-of-the-earlier-studies.json")
    assert replay["allIdentical"] is True and set(replay["studies"]) == set(EARLIER)
    for name in EARLIER:
        study = replay["studies"][name]
        assert study["allIdentical"] is True and len(study["records"]) == 7 and all(r["identical"] for r in study["records"])
        assert (
            study["sealedPackageIdentity"]
            == Path(REPO, "evidence", name, "MANIFEST.wwip.identity.txt").read_text(encoding="ascii").split()[0]
        )
    assert replay["commit"] == load("verification", "reproduction.json")["commit"]


def test_the_inputs_are_the_committed_plan_and_locks_and_the_records_belong_together() -> None:
    assert sha512(SEALED / "inputs" / "plan.json") == sha512(Path(REPO, "experiments", "g2s02", "plan.json"))
    for name in ("g2g-vault.lock.json", "upstream.lock.json"):
        assert sha512(SEALED / "inputs" / name) == sha512(Path(REPO, "evm", name))
    env = load("records", "evm", "environment.json")
    a = load("records", "analysis.json")
    assert env["planSha512"] == a["inputs"]["planSha512"] == sha512(SEALED / "inputs" / "plan.json")
    assert env["vaultPins"]["lockSha512"] == sha512(SEALED / "inputs" / "g2g-vault.lock.json")
    assert env["worldSha512"] == a["inputs"]["worldSha512"] == sha512(SEALED / "records" / "world.json")
    assert env["casesSha512"] == a["inputs"]["casesSha512"] == load("records", "cases-index.json")["fullCasesSha512"]
    for name, rel in (
        ("native", "native.json"),
        ("environment", "evm/environment.json"),
        ("verdicts", "evm/verdicts.json"),
        ("battery", "evm/battery.json"),
    ):
        assert a["inputs"][f"{name}Sha512"] == sha512(SEALED / "records" / rel)
    lock = load("inputs", "g2g-vault.lock.json")
    plan = load("inputs", "plan.json")
    assert lock["commits"] == {n: c["commit"] for n, c in plan["vault"]["commits"].items()}
    assert env["vaultPins"]["commits"] == lock["commits"]


def test_the_verification_records_are_consistent() -> None:
    rep = load("verification", "reproduction.json")
    assert rep["allIdentical"] is True and len(rep["records"]) == 10
    assert all(r["identical"] and r["fileSha512Run1"] == r["fileSha512Run2"] for r in rep["records"])
    nc = load("verification", "negative-controls.json")
    assert nc["mutants"] == nc["killedByIntendedTest"] == str(len(nc["results"])) and int(nc["mutants"]) >= 89
    assert all(r["verdict"] == "KILLED" and r["intendedTest"] in r["failedTests"] for r in nc["results"])
    tests = load("verification", "test-runs.json")
    assert rep["commit"] == nc["commit"] == tests["commit"] and re.fullmatch(r"[0-9a-f]{40}", rep["commit"])
    assert int(tests["passed"]) > 1000 and "failed" not in tests["summary"]


def test_the_tables_are_the_rendering_of_the_package_and_are_refused_when_it_does_not_hold(tmp_path: Path) -> None:
    tool = report_tool()
    assert tool.render(str(SEALED)) == RESULTS.read_text(encoding="ascii")
    for name, key in (("slots", "generationSlotsAreToldApart"), ("accepted", "noNegativeAccepted")):
        dst = tmp_path / name
        shutil.copytree(SEALED, dst)
        doc = json.loads((dst / "records" / "analysis.json").read_text(encoding="ascii"))
        doc["ok"][key] = False
        (dst / "records" / "analysis.json").write_text(an.record_text(doc), encoding="ascii", newline="\n")
        with pytest.raises(SystemExit, match="does not hold"):
            tool.render(str(dst))
    # the behaviour verdict is its own, and the tables are refused without it too
    dst = tmp_path / "behaviour"
    shutil.copytree(SEALED, dst)
    doc = json.loads((dst / "records" / "analysis.json").read_text(encoding="ascii"))
    doc["behaviourObserved"]["everyRefusalLeavesTheStateAsItWas"] = False
    (dst / "records" / "analysis.json").write_text(an.record_text(doc), encoding="ascii", newline="\n")
    with pytest.raises(SystemExit, match="does not hold"):
        tool.render(str(dst))
    dst = tmp_path / "altered"
    shutil.copytree(SEALED, dst)
    doc = json.loads((dst / "records" / "world.json").read_text(encoding="ascii"))
    doc["transitions"][0]["minedAt"] = "2100000011"
    (dst / "records" / "world.json").write_text(an.record_text(doc), encoding="ascii", newline="\n")
    with pytest.raises(SystemExit, match="not the record the analysis read"):
        tool.render(str(dst))


def test_the_record_quotes_the_identity_and_the_producing_commit() -> None:
    record = RECORD.read_text(encoding="ascii")
    identity = (SEALED / "MANIFEST.wwip.identity.txt").read_text(encoding="ascii").split()[0]
    commit = load("verification", "reproduction.json")["commit"]
    assert record.count(identity) == 2 and record.count(commit) == 2
    assert "MANIFEST_IDENTITY" not in record and "PRODUCING_COMMIT" not in record


TOKEN = re.compile(r"(?<![A-Za-z0-9_.,-])(?:\d{1,3}(?:,\d{3})+|\d{3,})(?![0-9A-Za-z])")
ALLOWED = {
    "204": "FIPS 204",
    "2026": "year",
    "2033": "the year in which the first pinned block time is reached",
}


def test_every_figure_in_the_record_and_the_handoff_is_a_figure_of_the_tables() -> None:
    tables = set(TOKEN.findall(RESULTS.read_text(encoding="ascii")))
    assert len(tables) > 150  # the parser sees the tables' figures
    for path, least in ((RECORD, 25), (HANDOFF, 8)):
        text = re.sub(r"\b[0-9a-f]{40,128}\b", "", path.read_text(encoding="ascii"))
        found = TOKEN.findall(text)
        assert len(found) >= least, path.name
        unbacked = sorted({t for t in found if t not in tables and t not in ALLOWED})
        assert unbacked == [], f"{path.name}: {unbacked}"


def test_the_handoff_keeps_verifier_conformance_apart_from_authorization_assurance() -> None:
    handoff = HANDOFF.read_text(encoding="ascii")
    plan = load("inputs", "plan.json")
    for c in plan["vault"]["commits"].values():
        assert c["commit"] in handoff
    assert "Information only" in handoff and "What must not be said" in handoff
    assert "end-to-end authorization assurance" in handoff and "verifier conformance" in handoff
    # every finding is of one kind: measured behaviour that agrees with what the sources state (M), or an
    # ambiguity for Vault engineering (A); and the handoff decides nothing
    rows = [ln.split("|") for ln in handoff.splitlines() if ln.startswith("| T-")]
    assert len(rows) >= 10 and all(r[1].strip()[2] == r[2].strip() and r[2].strip() in ("M", "A") for r in rows)
    assert any(r[2].strip() == "A" for r in rows)
    assert "no contract was changed" in handoff.lower()
