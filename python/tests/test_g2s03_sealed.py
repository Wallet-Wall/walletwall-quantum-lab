"""Gen-2 stateful conformance 03: the sealed evidence package.

These tests read the committed package (evidence/gen2-stateful-conformance-03) and the sealed package of the study
it follows. The analysis must be what the current code computes from the two packages and the sealed baseline, and
must hold under its three verdicts: the conformance of the verifier, the behaviour of the closures, and the
comparison with the earlier revision. Every scripted step must have been mined at its pinned time with the expected
outcome; the one step declared as different must be the only one; every quotation must be in the pinned sources;
every class given to a finding must be borne out; the crossed controls must have stopped where declared; the four
earlier studies must have been reproduced; the generated tables must be the rendering of the package; the record
must quote the identity and the producing commit; and every figure in the record and the handoff must be a figure of
the tables. Kept apart from test_g2v.py because the mutation controls copy the repository without this package.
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
SEALED = Path(REPO, "evidence", "gen2-stateful-conformance-03")
PREVIOUS = Path(REPO, "evidence", "gen2-stateful-conformance-02")
EARLIER = ("gen2-verifier-conformance-01", "gen2-guardian-conformance-01", "gen2-stateful-conformance-01", "gen2-stateful-conformance-02")
BASELINE = Path(REPO, "evidence", "evm-mldsa-conformance-01")
RESULTS = Path(REPO, "research", "gen2-stateful-conformance-03-results.md")
RECORD = Path(REPO, "research", "GEN2-STATEFUL-CONFORMANCE-03.md")
HANDOFF = Path(REPO, "research", "gen2-stateful-conformance-03-handoff.md")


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
    plan = load("inputs", "plan.json")
    return an.analyze(
        plan,
        load("records", "world.json"),
        load("records", "cases-index.json"),
        load("records", "native.json"),
        evm,
        emc_cases,
        base,
        an.previous_study(PREVIOUS, plan),
        load("inputs", "g2s03-vault.lock.json"),
    )


def test_the_sealed_analysis_is_what_the_code_computes_and_it_holds() -> None:
    sealed = load("records", "analysis.json")
    again = json.loads(an.record_text(recomputed()))
    assert {k: v for k, v in sealed.items() if k != "inputs"} == again
    assert sealed["id"] == "gen2-stateful-conformance-03"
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
    # the comparison with the earlier revision is a third verdict, and no key of it is in either of the others
    checks = sealed["revision"]["checks"]
    assert len(checks) == 15 and all(v is True for v in checks.values())
    assert not (set(checks) - {"all"}) & (set(sealed["ok"]) | set(behaviour))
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
    assert len(made) == len(steps) == 199 and world["firstBlockTime"] == plan["firstBlockTime"]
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
    assert (t["mainLine"], t["trials"], t["trialsAccepted"], t["trialsRefused"]) == ("33", "166", "43", "123")
    assert t["everyStepAsExpected"] is True and t["everyTimingRuleHolds"] is True and t["generationsHold"] is True
    assert (t["refusedSteps"], t["refusedStepsThatLeftTheStateAndStorageAsTheyWere"]) == ("123", "123")
    assert (t["acceptedSteps"], t["acceptedStepsThatLeftTheDerivedState"]) == ("76", "76")
    assert t["everyStructuralRuleHolds"] is True and set(t["structuralRefusalsRequired"]) == set(an.STRUCTURAL_REFUSALS)


def test_the_one_declared_difference_is_the_only_one() -> None:
    plan = load("inputs", "plan.json")
    r = load("records", "analysis.json")["revision"]
    assert r["previous"] == {
        "evidence": PREVIOUS.name,
        "identity": (PREVIOUS / "MANIFEST.wwip.identity.txt").read_text(encoding="ascii").split()[0],
    }
    st = r["steps"]
    assert (st["inBoth"], st["sameOutcome"], st["notTheSameCall"]) == ("160", "159", [])
    assert [(d["closure"], d["id"], d["was"], d["now"], d["declared"], d["asDeclared"]) for d in st["differences"]] == [
        ("recovery", "r18", "ACCEPT", "PrincipalReused", True, True)
    ]
    assert [d["id"] for d in st["removed"]] == ["r18-execution-with-the-incoming-credential-seated", "r18-quorum-withdraws"]
    assert len(st["added"]) == 39 and (st["movedTheClosureOnInBoth"], st["ofWhichLeftTheSameState"]) == ("27", "27")
    assert st["leftTheMainLine"] == ["recovery:r18"]
    assert (st["trialsWithTheSameOutcomeInBoth"], st["ofWhichLeftAndRestoredTheSameStates"]) == ("132", "132")
    # the same keys, parties and addresses in both studies, read from the two world records themselves
    then_world = json.loads((PREVIOUS / "records" / "world.json").read_text(encoding="ascii"))
    now_world = load("records", "world.json")
    assert r["setting"] == {"keys": "17", "principalsThen": "16", "principalsNow": "18", "theSameKeysPartiesAndAddresses": True}
    assert [(k["id"], k["pkSha512"], k["handle"]) for k in then_world["keys"]] == [
        (k["id"], k["pkSha512"], k["handle"]) for k in now_world["keys"]
    ]
    assert all(now_world["principals"][k] == v for k, v in then_world["principals"].items())
    assert {k: v["address"] for k, v in then_world["closures"].items()} == {k: v["address"] for k, v in now_world["closures"].items()}
    # read from the two world records themselves, not from the analysis
    then = {
        (m["closure"], m["id"]): m["outcome"]
        for m in json.loads((PREVIOUS / "records" / "world.json").read_text(encoding="ascii"))["transitions"]
    }
    now = {(m["closure"], m["id"]): m["outcome"] for m in load("records", "world.json")["transitions"]}
    assert {k for k in now if k in then and then[k] != now[k]} == {("recovery", "r18")}
    assert {k for k in then if k not in now} == {("recovery", d["id"]) for d in plan["previous"]["removed"]}
    # the guardian closure is untouched: same code, same outcomes, same gas, same messages
    by = {x["closure"]: x for x in st["byClosure"]}
    assert (
        by["guardian"]["inBoth"],
        by["guardian"]["sameOutcome"],
        by["guardian"]["acceptedInBoth"],
        by["guardian"]["acceptedWithTheSameGas"],
    ) == ("49", "49", "14", "14")
    code = {x["closure"]: x for x in r["closureCode"]}
    assert code["guardian"]["codeDiffers"] is False and code["recovery"]["codeDiffers"] is True
    assert (code["recovery"]["runtimeBytesThen"], code["recovery"]["runtimeBytesNow"]) == ("16037", "16146")
    messages = {x["closure"]: x for x in r["messages"]}
    assert (messages["guardian"]["messages"], messages["guardian"]["sameBytes"], messages["guardian"]["fieldsThatDiffer"]) == (
        "36",
        "36",
        {"none": "36"},
    )
    assert (messages["recovery"]["messages"], messages["recovery"]["sameBytes"], messages["recovery"]["fieldsThatDiffer"]) == (
        "47",
        "0",
        {"closureCodeHash": "47"},
    )
    assert r["conformance"] == {"casesThen": "2766", "casesNow": "2766", "sameCaseIds": True, "casesWithEveryPartysClassUnchanged": "2766"}
    assert (r["pins"]["filesPinned"], r["pins"]["sameBytes"], len(r["pins"]["changed"]), len(r["pins"]["added"])) == ("27", "21", 4, 2)


def test_the_revised_behaviour_and_its_boundary() -> None:
    plan = load("inputs", "plan.json")
    t = load("records", "analysis.json")["transitions"]
    o = {r["id"]: r["outcome"] for r in t["steps"] if r["closure"] == "recovery"}
    script = {s["id"]: s for s in next(c for c in plan["closures"] if c["id"] == "recovery")["script"]}
    # refused while the request is live: in each seat, and when one kind of key only is shared
    for i in (
        "r18",
        "r17-roster-seating-the-incoming-in-seat-1",
        "r17-roster-seating-the-incoming-in-seat-2",
        "r17-roster-sharing-the-incoming-ecdsa-key",
        "r17-roster-sharing-the-incoming-pq-key",
        "r19-new-roster-seating-the-incoming",
        "r21-roster-seating-the-incoming",
    ):
        assert o[i] == "PrincipalReused", i
    # the same roster one second apart, either side of expiry
    last, at = script["r17-roster-seating-the-incoming-in-the-last-live-second"], script["r17-roster-seating-the-incoming-at-expiry"]
    assert int(at["at"]) - int(last["at"]) == 1 and last["roster"] == at["roster"] == script["r18"]["roster"]
    assert (o[last["id"]], o[at["id"]]) == ("PrincipalReused", "ACCEPT")
    assert int(at["at"]) == int(script["r17"]["at"]) + 604800 + 1209600
    # accepted after either cancellation, each at two states; and a roster seating nobody the request names
    for i in (
        "r14b-roster-seating-the-withdrawn-incoming",
        "r22-roster-seating-the-withdrawn-incoming",
        "r16-roster-seating-the-cancelled-incoming",
        "r24-roster-seating-the-cancelled-incoming",
        "r17-roster-not-seating-the-incoming",
    ):
        assert o[i] == "ACCEPT", i
    # the order: deadline, nonce and seats first, signatures after; and, with no overlap, the same approvals are
    # refused for the signature
    assert (
        o["r17-deadline-before-overlap"],
        o["r17-nonce-before-overlap"],
        o["r17-seats-before-overlap"],
        o["r17-overlap-before-signatures"],
    ) == ("Expired", "BadNonce", "BadSeats", "PrincipalReused")
    assert o["r17-outsider-approvals-alone"] == "BadGuardianSignature(0)"
    assert script["r17-outsider-approvals-alone"]["seats"] == script["r17-overlap-before-signatures"]["seats"]
    # both errors of an incoming seat name the seat, in both closures
    g = {r["id"]: r["outcome"] for r in t["steps"] if r["closure"] == "guardian"}
    assert (o["r16-roster-incoming-seat-proved-by-another"], o["r16-roster-incoming-seat-pq-by-another"]) == (
        "BadIncomingSignature(1)",
        "IncomingPqRejected(1)",
    )
    assert (g["g4-roster-incoming-seat-proved-by-another"], g["g4-roster-incoming-seat-pq-by-another"]) == (
        "BadIncomingSignature(2)",
        "IncomingPqRejected(2)",
    )
    # a permitted replacement, then the execution; and no step is refused at execution for the roster any more
    assert o["r19"] == o["r20"] == "ACCEPT"
    assert not [r for r in t["steps"] if r["act"] == "executeRecovery" and r["outcome"] == "PrincipalReused"]
    after = {m["id"]: m for m in load("records", "world.json")["transitions"]}["r20"]["after"]["closureReports"]
    assert (after["credentialGeneration"], after["guardianGeneration"], after["challengesUsed"], after["cancelNonce"]) == (
        "4",
        "5",
        "0",
        "3",
    )
    # the mixed parties share exactly one kind of key with the first credential
    world = load("records", "world.json")
    signers, keys = world["principals"], plan["mixedPrincipals"]
    assert (
        signers["m-ecdsa-of-c0"]["ecdsaSigner"] == signers["c0"]["ecdsaSigner"] and signers["m-ecdsa-of-c0"]["key"] != signers["c0"]["key"]
    )
    assert signers["m-pq-of-c0"]["key"] == signers["c0"]["key"] and signers["m-pq-of-c0"]["ecdsaSigner"] != signers["c0"]["ecdsaSigner"]
    assert set(keys) == {"m-ecdsa-of-c0", "m-pq-of-c0"}


def test_every_class_is_borne_out_and_every_quotation_is_in_the_pinned_sources() -> None:
    plan = load("inputs", "plan.json")
    world = load("records", "world.json")
    r = load("records", "analysis.json")["revision"]
    assert [d["id"] for d in r["dispositions"]] == [f"T-A{i}" for i in range(1, 10)] and all(d["holds"] is True for d in r["dispositions"])
    assert r["dispositionsByClass"] == {
        "Behavior changed and verified": "1",
        "Documentation clarification confirmed": "6",
        "Independently confirmed": "2",
    }
    # parts a class does not cover are classed apart, and the two unresolved ones are the two the record names
    assert r["partsClassedApart"] == {"Outside measured scope": "6", "Unresolved": "2"}
    assert [d["id"] for d in r["dispositions"] if any(x["class"] == "Unresolved" for x in d["parts"])] == ["T-A5", "T-A8"]
    changed = [d for d in r["dispositions"] if d["class"] == "Behavior changed and verified"]
    assert [d["id"] for d in changed] == ["T-A7"] and changed[0]["ofWhichChangedAsDeclared"] == "1"
    # nothing measured before answers differently under a finding classed as a clarification or a confirmation
    for d in r["dispositions"]:
        if d["class"] != "Behavior changed and verified":
            assert d["ofWhichChangedAsDeclared"] == "0" and d["ofWhichUnchanged"] == d["stepsAlsoInThePreviousStudy"] != "0", d["id"]
        assert d["quotationsFound"] == d["quotations"] != "0", d["id"]
    assert len(world["statements"]) == len(plan["statements"]) == len(r["statements"]) == 22 and all(
        q["asStated"] is True for q in r["statements"]
    )
    # one text is stated to be on no line of its file, and is not there; every other one is found
    assert [(q["id"], q["found"]) for q in world["statements"] if not q["found"]] == [("S-A5-recovery", False)]
    assert [q["id"] for q in plan["statements"] if q.get("absent")] == ["S-A5-recovery"]
    # each quotation is pinned: its file is in the lock, under the commit read
    lock = load("inputs", "g2s03-vault.lock.json")
    for q in plan["statements"]:
        assert f"{plan['vault']['commits'][q['commit']]['commit']}/{q['file']}" in lock["files"], q["id"]


def test_the_crossed_controls_did_what_was_declared() -> None:
    c = load("verification", "revision-controls.json")
    plan = load("inputs", "plan.json")
    assert c["allAsDeclared"] is True and c["commit"] == load("verification", "reproduction.json")["commit"]
    a, b, e = c["controls"]
    assert [x["control"] for x in c["controls"]] == [
        "earlier-script-on-these-sources",
        "this-script-on-the-earlier-sources",
        "this-script-on-the-earlier-sources-as-they-answer",
    ]
    # the first two stopped at the declared step, each with the other revision's outcome
    assert (a["mustStopWith"], a["stoppedWith"]) == ("recovery/r18: expected ACCEPT, observed PrincipalReused",) * 2
    assert (b["mustStopWith"], b["stoppedWith"]) == ("recovery/r18: expected PrincipalReused, observed ACCEPT",) * 2
    assert a["stopped"] is b["stopped"] is True and (a["exit"], b["exit"]) != ("0", "0")
    # the third ran every step on the earlier sources, with nine expectations replaced by what those sources answer
    assert e["ranToTheEnd"] is True and (e["exit"], e["stepsMade"], e["steps"], e["expectationsReplaced"]) == ("0", "199", "199", "9")
    assert len(plan["previous"]["onTheEarlierSources"]) == 9
    # each read the commits it says, under a lock that agrees with the committed lock of those sources
    assert set(a["commits"].values()) == {v["commit"] for v in plan["vault"]["commits"].values()}
    earlier = set(json.loads((PREVIOUS / "inputs" / "g2g-vault.lock.json").read_text(encoding="ascii"))["commits"].values())
    assert set(b["commits"].values()) == set(e["commits"].values()) == earlier
    for x in c["controls"]:
        assert x["pinsAgree"] is True and x["pins"]["filesPinned"] == x["pins"]["ofWhichTheBytesOfTheCommittedLock"] != "0"


def test_the_pinned_files_are_the_same_at_the_pull_requests_later_head() -> None:
    env = load("inputs", "environment.json")["pullRequestHeadAfterPinning"]
    plan = load("inputs", "plan.json")
    assert {env["pinnedCommit"]} == {v["commit"] for v in plan["vault"]["commits"].values()}
    assert env["laterHead"] != env["pinnedCommit"] and env["pinnedCommitIsItsFirstParent"] is True
    assert (
        env["theSameTree"] is True and env["treeOfPrototypeVnextKernelAtThePinnedCommit"] == env["treeOfPrototypeVnextKernelAtTheLaterHead"]
    )
    # every file the study pins lies under that tree
    assert all(k.split("/", 1)[1].startswith("prototype/vnext-kernel/") for k in load("inputs", "g2s03-vault.lock.json")["files"])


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
    assert sha512(SEALED / "inputs" / "plan.json") == sha512(Path(REPO, "experiments", "g2s03", "plan.json"))
    for name in ("g2s03-vault.lock.json", "upstream.lock.json"):
        assert sha512(SEALED / "inputs" / name) == sha512(Path(REPO, "evm", name))
    env = load("records", "evm", "environment.json")
    a = load("records", "analysis.json")
    assert env["planSha512"] == a["inputs"]["planSha512"] == sha512(SEALED / "inputs" / "plan.json")
    assert env["vaultPins"]["lockSha512"] == a["inputs"]["pinsSha512"] == sha512(SEALED / "inputs" / "g2s03-vault.lock.json")
    assert a["inputs"]["previousIdentity"] == (PREVIOUS / "MANIFEST.wwip.identity.txt").read_text(encoding="ascii").split()[0]
    assert env["worldSha512"] == a["inputs"]["worldSha512"] == sha512(SEALED / "records" / "world.json")
    assert env["casesSha512"] == a["inputs"]["casesSha512"] == load("records", "cases-index.json")["fullCasesSha512"]
    for name, rel in (
        ("native", "native.json"),
        ("environment", "evm/environment.json"),
        ("verdicts", "evm/verdicts.json"),
        ("battery", "evm/battery.json"),
    ):
        assert a["inputs"][f"{name}Sha512"] == sha512(SEALED / "records" / rel)
    lock = load("inputs", "g2s03-vault.lock.json")
    plan = load("inputs", "plan.json")
    assert lock["commits"] == {n: c["commit"] for n, c in plan["vault"]["commits"].items()}
    assert env["vaultPins"]["commits"] == lock["commits"]


def test_the_verification_records_are_consistent() -> None:
    rep = load("verification", "reproduction.json")
    assert rep["allIdentical"] is True and len(rep["records"]) == 10
    assert all(r["identical"] and r["fileSha512Run1"] == r["fileSha512Run2"] for r in rep["records"])
    nc = load("verification", "negative-controls.json")
    assert nc["mutants"] == nc["killedByIntendedTest"] == str(len(nc["results"])) and int(nc["mutants"]) >= 113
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
    doc["revision"]["checks"]["everyDeclaredDifferenceIsObserved"] = False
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
    for path, least in ((RECORD, 18), (HANDOFF, 10)):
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
    # every row is of one kind: a regression result (R), the class given to one answer (D), or a note (N)
    rows = [ln.split("|") for ln in handoff.splitlines() if ln.startswith("| U-")]
    assert len(rows) == 22 and all(r[1].strip()[2] == r[2].strip() and r[2].strip() in ("R", "D", "N") for r in rows)
    # the class the handoff gives each answer is the class of the sealed analysis
    classes = {d["id"]: d["class"] for d in load("records", "analysis.json")["revision"]["dispositions"]}
    given = {r[3].split(":")[0].strip(): r[5].strip() for r in rows if r[2].strip() == "D"}
    assert given == classes
    assert "no contract was changed" in handoff.lower() and "does not assess intent" in handoff
