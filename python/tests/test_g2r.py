"""Gen-2 recovery conformance 04: the published documents as a rule model, and the reading of a run against it.

The model is written from the sentences the plans quote. Each test below names the rule it holds the model to; the
vaults are small, with a delay of 100 seconds and a window of 200, and nothing is executed.
"""

from __future__ import annotations

import copy
import hashlib
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from g2r_fixtures import EXPECTATIONS, PLANS, REPO, STUDY, expected_records, load

from walletwall_quantum.g2r import analysis, documented
from walletwall_quantum.g2r.__main__ import main
from walletwall_quantum.g2r.documented import ACCEPT, REFUSED

LATE = "4000000000"
T0 = 2_100_000_000


def parameters(limit: int) -> dict[str, Any]:
    values = {"recoveryDelay": 100, "recoveryExpiry": 200, "challengeLimit": limit}
    return {k: {"getter": k, "value": str(v)} for k, v in values.items()}


def delayed(limit: int, *script: dict[str, Any]) -> dict[str, Any]:
    c = {"id": "x", "initial": {"credential": "c0", "roster": ["g0", "g1", "g2"]}, "parameters": parameters(limit), "script": list(script)}
    return {"schema": "x/plan.v3", "closures": [c]}


def verifier(limit: int, *script: dict[str, Any]) -> dict[str, Any]:
    """Born over a switchable verifier that is off; the other eligible verifier answers."""
    c = {
        "id": "x",
        "kind": "verifierRecovery",
        "initial": {"credential": "c0", "roster": ["g0", "g1", "g2"], "verifier": "sw"},
        "parameters": parameters(limit),
        "script": list(script),
    }
    verifiers = [{"id": "v1", "kind": "primary"}, {"id": "sw", "kind": "fixture", "switchable": True, "initially": "off"}]
    return {"schema": "x/plan.v4", "verifiers": verifiers, "closures": [c]}


def step(act: str, at: int, *, main: bool = False, **kw: Any) -> dict[str, Any]:
    s = {"id": f"{act}@{at}{'' if main else '?'}", "act": act, "at": str(T0 + at), "what": "", "expect": "ACCEPT", **kw}
    return s if main else {**s, "trial": True}


SEATS = [["0", "g0"], ["1", "g1"]]


def initiate(at: int, nonce: int = 0, incoming: str = "c1", deadline: str = LATE, **kw: Any) -> dict[str, Any]:
    return step("initiateRecovery", at, incoming=incoming, nonce=str(nonce), deadline=deadline, seats=SEATS, **kw)


def replace(at: int, nonce: int = 0, incoming: str = "c1", deadline: str = LATE, **kw: Any) -> dict[str, Any]:
    more = {"incoming": incoming, "incomingVerifier": "v1", "nonce": str(nonce), "deadline": deadline, "seats": SEATS}
    return step("initiateVerifierRecovery", at, **more, **kw)


def cancel(at: int, nonce: int = 0, by: str = "c0", deadline: str = LATE, **kw: Any) -> dict[str, Any]:
    return step("cancelRecovery", at, nonce=str(nonce), deadline=deadline, ecdsaBy=by, **kw)


def withdraw(at: int, nonce: int = 1, deadline: str = LATE, **kw: Any) -> dict[str, Any]:
    return step("cancelRecoveryByQuorum", at, nonce=str(nonce), deadline=deadline, seats=SEATS, **kw)


def execute(at: int, by: str = "c1", **kw: Any) -> dict[str, Any]:
    return step("executeRecovery", at, ecdsaBy=by, **kw)


def spend(at: int, by: str = "c0", deadline: str = LATE, **kw: Any) -> dict[str, Any]:
    return step("spend", at, to="r", amount="1", nonce="0", deadline=deadline, ecdsaBy=by, **kw)


def rotate(at: int, nonce: int, *roster: str, **kw: Any) -> dict[str, Any]:
    return step("rotateGuardians", at, roster=list(roster), nonce=str(nonce), deadline=LATE, seats=SEATS, **kw)


def switch(at: int, to: str) -> dict[str, Any]:
    return step("switch", at, main=True, fixture="sw", to=to)


def says(plan: dict[str, Any]) -> list[str | None]:
    return [r["says"].answer for r in documented.walk(plan)]


def last(plan: dict[str, Any]) -> documented.Says:
    out = documented.walk(plan)[-1]["says"]
    assert isinstance(out, documented.Says)
    return out


# ------------------------------------------------------------------------------------------- deadlines and the window


def test_a_deadline_is_inclusive_and_the_refusal_after_it_has_no_printed_name():
    at = str(T0 + 10)
    assert says(delayed(2, spend(10, deadline=at), spend(11, deadline=at))) == [ACCEPT, REFUSED]
    assert last(delayed(2, spend(11, deadline=at))).by == ("D-deadlines",)
    assert last(verifier(2, replace(11, deadline=at))).by == ("V-deadlines",)


def test_the_delayed_closure_names_what_an_execution_outside_its_window_is_answered():
    first = initiate(0, main=True)
    assert says(delayed(2, first, execute(99), execute(100), execute(299), execute(300)))[1:] == [
        "TooEarly",
        ACCEPT,
        ACCEPT,
        "RecoveryExpired",
    ]


def test_the_verifier_recovery_documents_refuse_outside_the_window_without_a_name():
    first = replace(0, main=True)
    assert says(verifier(2, first, execute(99), execute(100), execute(299), execute(300)))[1:] == [REFUSED, ACCEPT, ACCEPT, REFUSED]


def test_an_expired_request_blocks_nothing_and_answers_neither_cancellation():
    first = initiate(0, main=True)
    assert says(delayed(2, first, initiate(299, 1), initiate(300, 1), cancel(300), withdraw(300)))[1:] == [
        "RecoveryLive",
        ACCEPT,
        "NoRecovery",
        "NoRecovery",
    ]


def test_the_name_an_expired_request_answers_a_cancellation_with_is_printed_for_the_delayed_closure_only():
    out = last(verifier(2, replace(0, main=True), switch(1, "on"), cancel(300)))
    assert out.answer == REFUSED
    assert "D-expired" in out.by and "V-deadlines" in out.by


# ----------------------------------------------------------------------------------------- the credential's cancellation


def test_with_a_limit_of_zero_the_credentials_cancellation_is_refused_by_name():
    out = last(delayed(0, initiate(0, main=True), cancel(1)))
    assert (out.answer, "T-cancelled" in out.by) == ("ChallengeExhausted", True)
    out = last(verifier(0, replace(0, main=True), cancel(1)))
    assert (out.answer, "V-exhausted" in out.by) == ("ChallengeExhausted", True)


def test_with_a_limit_of_zero_the_documents_do_not_say_what_an_invalid_cancellation_is_refused_as():
    first = initiate(0, main=True)
    assert says(delayed(0, first, cancel(1, by="g0"), cancel(1, nonce=1)))[1:] == [REFUSED, REFUSED]


def test_with_a_count_left_the_credential_cancels_and_nobody_else_does():
    first = initiate(0, main=True)
    assert says(delayed(2, first, cancel(1), cancel(1, by="g0"), cancel(1, by="c1")))[1:] == [ACCEPT, REFUSED, REFUSED]


def test_a_wrong_nonce_is_not_in_the_documents():
    out = last(delayed(2, initiate(0, main=True), cancel(1, nonce=5)))
    assert (out.answer, out.by) == (None, ())


def spent(kind: Any, first: Any) -> list[dict[str, Any]]:
    """Two requests, both cancelled: the count of two is spent, and a third request is live."""
    return [first(0, 0, main=True), cancel(1, 0, main=True), first(2, 1, main=True), cancel(3, 1, main=True), first(4, 2, main=True)]


def test_with_the_count_spent_the_next_cancellation_is_refused_by_name():
    assert last(delayed(2, *spent(delayed, initiate), cancel(5, 2))).answer == "ChallengeExhausted"
    assert last(verifier(2, *spent(verifier, replace), cancel(5, 2))).answer == "ChallengeExhausted"


def test_the_delayed_closure_reads_a_spent_count_before_the_nonce_and_the_signature():
    more = [cancel(5, 9), cancel(5, 2, by="g0")]
    assert says(delayed(2, *spent(delayed, initiate), *more))[-2:] == ["ChallengeExhausted", "ChallengeExhausted"]
    assert last(delayed(2, *spent(delayed, initiate), cancel(5, 9))).by == ("D-spent-first",)


def test_only_an_executed_recovery_gives_the_count_back():
    script = [*spent(delayed, initiate), execute(104, main=True), initiate(110, 3, "c2", main=True)]
    assert last(delayed(2, *script, cancel(111, 2, by="c1"))).answer == ACCEPT
    # an expiry and a new request do not
    script = [*spent(delayed, initiate), initiate(304, 3, main=True)]
    assert last(delayed(2, *script, cancel(305, 2))).answer == "ChallengeExhausted"


def test_past_its_deadline_and_refused_for_another_reason_the_documents_do_not_say_which_answers():
    first = initiate(0, main=True)
    assert last(delayed(0, first, cancel(12, deadline=str(T0 + 11)))).answer == REFUSED
    assert last(delayed(2, first, cancel(300, deadline=str(T0 + 299)))).answer == REFUSED


# ------------------------------------------------------------------------------------------- a request that has ended


def test_an_ended_request_cannot_be_executed_and_the_documents_do_not_name_the_refusal():
    first = initiate(0, main=True)
    assert last(delayed(2, first, withdraw(1, main=True), execute(100))).answer == REFUSED
    assert last(delayed(2, first, cancel(1, main=True), execute(100))).answer == REFUSED


def test_what_a_cancellation_answers_with_no_request_recorded_is_not_in_the_documents():
    assert says(delayed(2, cancel(0), withdraw(0, 0), execute(0))) == [None, None, None]
    assert says(delayed(2, initiate(0, main=True), withdraw(1, main=True), cancel(2), withdraw(2, 2)))[2:] == [None, None]


def test_a_roster_may_seat_the_incoming_credential_only_once_its_request_has_ended():
    first = initiate(0, main=True)
    live = says(delayed(2, first, rotate(1, 1, "h0", "h1", "h2"), rotate(299, 1, "c1", "h1", "h2"), rotate(300, 1, "c1", "h1", "h2")))
    assert live[1:] == [ACCEPT, REFUSED, ACCEPT]
    assert last(delayed(2, first, cancel(1, main=True), rotate(2, 1, "c1", "h1", "h2"))).answer == ACCEPT


def test_a_superseded_credential_neither_spends_nor_cancels():
    script = [initiate(0, main=True), execute(100, main=True), initiate(101, 1, "c2", main=True)]
    assert says(delayed(2, *script, spend(102, "c1"), spend(102, "c0"), cancel(102, by="c0")))[3:] == [ACCEPT, REFUSED, REFUSED]


# ------------------------------------------------------------------------------- the verifier in place, dead or answering


def test_under_a_dead_verifier_only_the_replacing_path_and_the_classical_cancellation_work():
    assert says(verifier(2, spend(0), initiate(0), replace(0))) == [REFUSED, REFUSED, ACCEPT]
    assert says(verifier(2, replace(0, main=True), cancel(1), withdraw(1), execute(100)))[1:] == [ACCEPT, REFUSED, ACCEPT]


def test_when_the_verifier_answers_again_the_credential_spends_and_the_guardians_can_withdraw():
    script = [replace(0, main=True), switch(1, "on")]
    assert says(verifier(2, *script, spend(2), withdraw(2), execute(100)))[2:] == [ACCEPT, ACCEPT, ACCEPT]


@pytest.mark.parametrize("answering", ["on", "off"])
def test_while_a_request_is_live_a_second_initiation_of_either_kind_is_refused_by_name(answering):
    script = [replace(0, main=True), *([switch(1, "on")] if answering == "on" else [])]
    assert says(verifier(2, *script, replace(2, 1), initiate(2, 1)))[-2:] == ["RecoveryLive", "RecoveryLive"]


@pytest.mark.parametrize("ending", [[withdraw(2, main=True)], [cancel(2, main=True)], []])
def test_once_a_request_has_ended_the_answering_verifier_shuts_the_replacing_path(ending):
    """Withdrawn, cancelled, or left to expire: one sentence, one answer; and the ordinary path is open."""
    nonce = 2 if ending and ending[0]["act"] == "cancelRecoveryByQuorum" else 1
    script = [replace(0, main=True), switch(1, "on"), *ending]
    after = [replace(300, nonce, "c2"), initiate(300, nonce, "c2")]
    rows = documented.walk(verifier(2, *script, *after))[-2:]
    assert [r["says"].answer for r in rows] == ["VerifierAvailable", ACCEPT]
    assert "V-ended" in rows[0]["says"].by


def test_with_no_request_before_it_the_shut_path_is_named_by_another_sentence():
    out = last(verifier(2, switch(0, "on"), replace(1)))
    assert (out.answer, out.by) == ("VerifierAvailable", ("V-refused-whatever", "V-available"))


def test_after_a_replacing_execution_the_installed_verifier_is_the_one_asked():
    script = [replace(0, main=True), execute(100, main=True)]
    assert says(verifier(2, *script, spend(101, "c1"), replace(101, 1, "c2")))[2:] == [ACCEPT, "VerifierAvailable"]


def test_a_replayed_call_is_judged_as_the_call_it_sends_again_at_its_own_time():
    kept = {**replace(2, 1, "c2"), "keep": True}
    again = step("replay", 300, of=kept["id"])
    rows = documented.walk(verifier(2, replace(0, main=True), switch(1, "on"), kept, again))
    assert [(r["act"], r["says"].answer) for r in rows[-2:]] == [
        ("initiateVerifierRecovery", "RecoveryLive"),
        ("initiateVerifierRecovery", "VerifierAvailable"),
    ]


def test_an_initiation_past_its_deadline_checks_it_before_the_live_request():
    script = [replace(0, main=True), switch(1, "on")]
    out = last(verifier(2, *script, replace(12, 1, deadline=str(T0 + 11))))
    assert (out.answer, out.by) == (REFUSED, ("V-deadlines", "V-live"))


# ------------------------------------------------------------------------------------------------------- the state


def test_the_documented_state_counts_accounts_and_resets():
    rows = documented.walk(
        delayed(
            2,
            initiate(0, main=True),
            cancel(7, main=True),
            initiate(20, 1, main=True),
            withdraw(30, 2, main=True),
            initiate(40, 3, main=True),
        )
    )
    after = [r["after"] for r in rows]
    assert [s["challengesUsed"] for s in after] == [0, 1, 1, 1, 1]
    assert [s["classicalCancellationSecondsUsed"] for s in after] == [0, 7, 7, 7, 7]
    assert after[0]["request"] == {"incoming": "c1", "initiatedAt": T0, "executableAt": T0 + 100, "expiresAt": T0 + 300}
    assert [s["request"] is None for s in after] == [False, True, False, True, False]
    done = documented.walk(delayed(2, initiate(0, main=True), cancel(7, main=True), initiate(20, 1, main=True), execute(120, main=True)))[
        -1
    ]["after"]
    assert (done["credential"], done["challengesUsed"], done["classicalCancellationSecondsUsed"], done["cancelNonce"]) == ("c1", 0, 0, 1)


def test_the_reported_bound_is_the_limit_times_the_delay_and_the_window():
    assert documented.walk(delayed(0, spend(0)))[0]["after"]["classicalCancellationSecondsBound"] == 0
    assert documented.walk(delayed(2, spend(0)))[0]["after"]["classicalCancellationSecondsBound"] == 600


def test_a_replacing_execution_installs_both_and_an_ordinary_one_leaves_the_verifier():
    rows = documented.walk(
        verifier(2, replace(0, main=True), execute(100, main=True), initiate(101, 1, "c2", main=True), execute(201, "c2", main=True))
    )
    assert [(r["after"]["credential"], r["after"]["verifier"]) for r in rows] == [("c0", "sw"), ("c1", "v1"), ("c1", "v1"), ("c2", "v1")]


def test_an_expired_request_keeps_its_fields():
    rows = documented.walk(verifier(2, replace(0, main=True), switch(400, "on")))
    assert rows[1]["after"]["request"]["expiresAt"] == T0 + 300


def test_a_main_line_the_documents_refuse_is_not_walked():
    with pytest.raises(documented.DocumentsError, match="refused"):
        documented.walk(delayed(0, initiate(0, main=True), cancel(1, main=True)))


# --------------------------------------------------------------------------------------------- what counts as agreeing


@pytest.mark.parametrize(
    ("answer", "observed", "agrees"),
    [
        (ACCEPT, "ACCEPT", True),
        (ACCEPT, "Expired", False),
        ("RecoveryLive", "RecoveryLive", True),
        ("RecoveryLive", "NoRecovery", False),
        ("RecoveryLive", "ACCEPT", False),
        (REFUSED, "Expired", True),
        (REFUSED, "ACCEPT", False),
        (None, "ACCEPT", None),
        (None, "NoRecovery", None),
    ],
)
def test_an_observed_answer_agrees_only_with_what_the_documents_state(answer, observed, agrees):
    assert documented.Says(answer, ()).agrees(observed) is agrees


# ------------------------------------------------------------------------- the committed plans and what they expect

SEALED = {"gen2-stateful-conformance-03": "g2s03", "gen2-verifier-conformance-02": "g2v02"}


def scripted(plan: dict[str, Any], closure: str) -> dict[str, dict[str, Any]]:
    return {s["id"]: s for c in plan["closures"] if c["id"] == closure for s in c["script"]}


def test_the_expectations_fit_the_plans():
    assert analysis.problems(EXPECTATIONS, PLANS) == []


def claim_of(e: dict[str, Any], i: str) -> dict[str, Any]:
    return next(c for c in e["claims"] if c["id"] == i)


MISFITS: dict[str, tuple[Callable[[dict[str, Any]], Any], str]] = {
    "a call no plan makes": (lambda e: claim_of(e, "Z-1")["answers"]["ChallengeExhausted"].append("dz/a9"), "Z-1: dz/a9 is in no plan"),
    "an answer the plan does not declare": (
        lambda e: claim_of(e, "Z-6")["answers"]["ACCEPT"].append("dz/a1-execution-at-the-expiry"),
        "Z-6: dz/a1-execution-at-the-expiry is declared as RecoveryExpired",
    ),
    "a claim no sentence settles": (lambda e: claim_of(e, "Z-1")["sentences"].clear(), "Z-1: documented, and no sentence is named"),
    "a sentence that is not quoted": (lambda e: claim_of(e, "Z-1")["sentences"].append("D-none"), "D-none is not quoted"),
    "a sentence nothing accounts for": (
        lambda e: e["coverage"].remove(next(x for x in e["coverage"] if x["sentence"] == "T-clock")),
        "T-clock is quoted and not accounted for",
    ),
    "a pair more than one second apart": (
        lambda e: e["boundaries"][0].update(after="a0-initiation-one-second-later"),
        "dz spend deadline: the two calls are not one second apart",
    ),
    "a pair that names a call no plan makes": (
        lambda e: e["boundaries"][0].update(after="a0-nothing"),
        "dz spend deadline: dz/a0-nothing is in no plan",
    ),
    "a pair under another function's name": (
        lambda e: e["boundaries"][0].update(function="executeRecovery"),
        "dz executeRecovery deadline: the two calls are to spend",
    ),
    "a vault whose limit is another": (lambda e: e["vaults"]["dz"].update(limit="2"), "dz: the plan deploys it with a limit of 0"),
}


@pytest.mark.parametrize("misfit", MISFITS)
def test_an_expectation_that_does_not_fit_its_plan_is_named(misfit):
    change, says_so = MISFITS[misfit]
    e = copy.deepcopy(EXPECTATIONS)
    change(e)
    assert says_so in analysis.problems(e, PLANS)


#: a change to one call of the vault with a limit of two -> its plan is no longer the other's
OTHER_SCRIPTS = {
    "another nonce": {"nonce": "7"},
    "another second": {"at": "2210001012"},
    "another deadline": {"deadline": "2210001012"},
    "another name": {"id": "p2-something-else"},
}


@pytest.mark.parametrize("change", OTHER_SCRIPTS)
def test_two_vaults_that_are_not_sent_one_script_are_not_compared(change):
    plans = copy.deepcopy(PLANS)
    scripted(plans["verifier"], "vc")["p2-cancellation-in-the-second-of-its-deadline"].update(OTHER_SCRIPTS[change])
    assert "vz and vc are not one script" in analysis.problems(EXPECTATIONS, plans)


def test_the_endings_are_what_they_say():
    """How the request ended, and whether the verifier answered again before it did, read from the script."""
    rows = {r["id"]: r for r in documented.walk(PLANS["verifier"]) if r["closure"] == "ve"}
    order = list(rows)
    endings = {"the guardians' withdrawal": "withdrawn", "the credential's cancellation": "cancelled"}
    for x in EXPECTATIONS["endings"]:
        new, dead = rows[x["replacing"]], rows[x["sameBytesUnderADeadVerifier"]]
        assert (new["answers"], dead["answers"]) == (True, False), x
        r = new["before"]["request"]
        # a trial is made from the state the steps before it in the script leave, whatever the main line does later
        main = [m for m in (rows[i] for i in order[: order.index(x["replacing"])]) if not m["trial"]]
        if x["ending"] == "the expiry":
            assert r is not None and new["at"] >= r["expiresAt"]
            then = [m for m in main if m["at"] < r["expiresAt"]][-1]
        else:
            assert r is None and new["before"]["ended"] == endings[x["ending"]]
            then = [m for m in main if m["act"] in ("cancelRecovery", "cancelRecoveryByQuorum")][-1]
        assert then["answers"] is (x["verifierAnswersAgain"] == "before it"), x
        # the same bytes: one of the two is the other sent again, or both send the bytes a third call kept
        script = scripted(PLANS["verifier"], "ve")
        sent = {script[i].get("of", i) for i in (x["replacing"], x["sameBytesUnderADeadVerifier"])}
        assert len(sent) == 1, x


def test_the_calls_cited_from_sealed_studies_are_in_their_records():
    cited = [x["record"] for x in EXPECTATIONS["coverage"] if "record" in x]
    assert {r["study"] for r in cited} == set(SEALED)
    for study in SEALED:
        world = load(REPO / "evidence" / study / "records" / "world.json")
        made = {f"{r['closure']}/{r['id']}" for r in world["transitions"]}
        assert {s for r in cited if r["study"] == study for s in r["steps"]} <= made


def test_the_two_delayed_plans_differ_in_the_limit_and_in_what_follows_it():
    a, b = (copy.deepcopy(PLANS[n]) for n in ("delayed-zero", "delayed-counted"))
    ca, cb = a["closures"][0], b["closures"][0]
    assert (ca["parameters"].pop("challengeLimit")["value"], cb["parameters"].pop("challengeLimit")["value"]) == ("0", "2")
    apart = ("id", "script", "constructorNote")
    assert {k: v for k, v in ca.items() if k not in apart} == {k: v for k, v in cb.items() if k not in apart}
    assert [s["id"] for s in ca["script"]] == [s["id"] for s in cb["script"]][: len(ca["script"])]
    assert all(s["id"].startswith("k") for s in cb["script"][len(ca["script"]) :])


# ------------------------------------------------------------------------------------------------ reading a record


def test_a_record_in_which_every_expectation_holds():
    a = analysis.analyze(EXPECTATIONS, PLANS, expected_records())
    assert a["ok"] == {**dict.fromkeys(analysis.CHECKS, True), "all": True}
    assert a["discrepancies"] == [] and all(q["held"] for q in a["questions"])
    n = a["summary"]
    assert (n["calls"], n["mainLine"], n["trials"], n["switches"]) == (310, 48, 262, 11)
    assert n["documented"] == {"accepted": 127, "refused, by name": 59, "refused, no name printed": 86, "not stated": 27}
    assert len(a["boundaries"]) == 51 and len(a["statements"]) == 87


def test_the_twins_differ_at_the_classical_cancellations_of_a_live_request_and_nowhere_else():
    a = analysis.analyze(EXPECTATIONS, PLANS, expected_records())
    assert [(t["zero"], t["counted"], t["calls"], len(t["answeredOtherwise"])) for t in a["twins"]] == [
        ("dz", "dc", 57, 11),
        ("vz", "vc", 64, 11),
    ]
    for t in a["twins"]:
        assert all("cancellation" in x["call"] and x["zero"] == "ChallengeExhausted" for x in t["answeredOtherwise"])
        assert t["reportedOtherwise"] == ["classicalCancellationSecondsBound"]


def made(records: dict[str, Any], vault: str, call: str) -> dict[str, Any]:
    return next(r for w in records.values() for r in w["transitions"] if (r["closure"], r["id"]) == (vault, call))


def quotation(records: dict[str, Any], i: str) -> dict[str, Any]:
    return next(q for q in records["verifier"]["statements"] if q["id"] == i)


#: a fault in a record -> (how it is made, the checks that must see it: these and no others)
FAULTS: dict[str, tuple[Callable[[dict[str, Any]], Any], set[str]]] = {
    "a zero limit that lets a cancellation through": (
        lambda w: made(w, "dz", "a1-cancellation-at-maturity").update(outcome="ACCEPT"),
        {"asDeclared", "asRead", "asDocumented", "claims", "twins"},
    ),
    "a replacing path open under a verifier that answers": (
        lambda w: made(w, "ve", "e7-replacing-initiation").update(outcome="ACCEPT"),
        {"asDeclared", "asRead", "asDocumented", "claims"},
    ),
    "another refusal where the documents print no name": (
        lambda w: made(w, "vz", "p0-spend").update(outcome="BadNonce"),
        {"asDeclared", "asRead", "twins"},
    ),
    "a spend refused under a verifier that answers": (
        lambda w: made(w, "ve", "e16-spend").update(outcome="Expired", storageUnchanged=True),
        {"asDeclared", "asRead", "asDocumented", "claims"},
    ),
    "a boundary call answered as its neighbour": (
        lambda w: made(w, "ve", "e14-ordinary-initiation-in-the-last-live-second").update(outcome="ACCEPT"),
        {"asDeclared", "asRead", "asDocumented", "claims", "boundaries"},
    ),
    "a deadline that excludes its own second": (
        lambda w: made(w, "dc", "a1-cancellation-in-the-second-of-its-deadline").update(outcome="Expired", storageUnchanged=True),
        {"asDeclared", "asRead", "asDocumented", "claims", "boundaries"},
    ),
    "a deadline that admits a second more": (
        lambda w: made(w, "vz", "p2-withdrawal-one-second-later").update(outcome="ACCEPT"),
        {"asDeclared", "asRead", "asDocumented", "twins", "boundaries"},
    ),
    "an execution refused in its first second": (
        lambda w: made(w, "vc", "p4-execution-at-maturity").update(outcome="TooEarly", storageUnchanged=True),
        {"asDeclared", "asRead", "asDocumented", "twins", "boundaries"},
    ),
    "a count one of two twins reports": (
        lambda w: made(w, "vz", "p4")["after"].update(guardianNonce="9"),
        {"states", "twins"},
    ),
    "a count that does not rise": (lambda w: made(w, "ve", "e7")["after"].update(challengesUsed="0"), {"states"}),
    "a verifier installed without the credential": (lambda w: made(w, "vc", "p3")["after"].update(credential="c0"), {"states"}),
    "a credential other than the one the documents install": (
        lambda w: made(w, "dc", "a5")["after"]["model"].update(credential="c0"),
        {"states"},
    ),
    "a bound that is not the limit's": (
        lambda w: made(w, "dz", "a5")["after"]["closureReports"].update(classicalCancellationSecondsBound="1814400"),
        {"states"},
    ),
    "a trial that was not undone": (lambda w: made(w, "ve", "e3-spend")["restored"].update(spendNonce="1"), {"states"}),
    "a refusal that wrote to storage": (lambda w: made(w, "dc", "a5-execution-again").update(storageUnchanged=False), {"refusals"}),
    "a call mined at another second": (lambda w: made(w, "ve", "e9").update(minedAt="2220000091"), {"calls"}),
    "a sentence that is not in its file": (lambda w: quotation(w, "V-ended").update(found=False), {"quotations"}),
    "a window reported a second longer": (
        lambda w: made(w, "dc", "a1-withdrawal-in-the-last-live-second")["restored"]["request"].update(expiresAt="2101815401"),
        {"states", "boundaries"},
    ),
}


@pytest.mark.parametrize("fault", FAULTS)
def test_each_fault_in_a_record_is_seen_by_the_checks_it_touches(fault):
    break_it, seen = FAULTS[fault]
    records = copy.deepcopy(expected_records())
    break_it(records)
    ok = analysis.analyze(EXPECTATIONS, PLANS, records)["ok"]
    assert {k for k, v in ok.items() if not v} == seen | {"all"}


def test_every_check_is_made_to_fail_by_some_fault():
    assert set().union(*(seen for _, seen in FAULTS.values())) == set(analysis.CHECKS)


def test_a_record_that_does_not_hold_the_plans_calls_is_not_read():
    records = copy.deepcopy(expected_records())
    del records["verifier"]["transitions"][7]
    with pytest.raises(analysis.AnalysisError, match="in the plan's order"):
        analysis.analyze(EXPECTATIONS, PLANS, records)


def test_expectations_that_do_not_fit_are_not_read_against_a_record():
    e = copy.deepcopy(EXPECTATIONS)
    e["vaults"]["dz"]["limit"] = "2"
    with pytest.raises(analysis.AnalysisError, match="dz"):
        analysis.analyze(e, PLANS, expected_records())


def test_a_failed_check_reaches_the_questions_that_rest_on_it():
    records = copy.deepcopy(expected_records())
    made(records, "ve", "e7-replacing-initiation")["outcome"] = "ACCEPT"
    a = analysis.analyze(EXPECTATIONS, PLANS, records)
    assert {q["id"]: q["held"] for q in a["questions"]} == {"Q1": True, "Q2": False, "Q3": False, "Q4": True}
    assert [(d["vault"], d["call"], d["declared"], d["observed"]) for d in a["discrepancies"]] == [
        ("ve", "e7-replacing-initiation", "VerifierAvailable", "ACCEPT")
    ]


# ------------------------------------------------------------------------------ a sealed script made again at this pin


def test_a_script_made_again_is_compared_field_by_field():
    was = {
        "transitions": [{"closure": "a", "id": "s1", "gasUsed": "5"}, {"closure": "a", "id": "s2", "gasUsed": "6"}],
        "statements": [{"id": "Q-1", "found": True}, {"id": "Q-2", "found": False}, {"id": "Q-3", "found": True}],
        "keys": {},
    }
    assert analysis.compare(was, copy.deepcopy(was)) == {
        "calls": 2,
        "callsThatDiffer": [],
        "blocksThatDiffer": [],
        "sentencesNoLongerFound": [],
        "sentencesNowFound": [],
        "sameCallsAndStates": True,
    }
    now = copy.deepcopy(was)
    now["transitions"][1]["gasUsed"] = "7"
    now["statements"][0]["found"], now["statements"][1]["found"] = False, True
    assert analysis.compare(was, now) == {
        "calls": 2,
        "callsThatDiffer": [{"closure": "a", "id": "s2", "fields": ["gasUsed"]}],
        "blocksThatDiffer": ["statements", "transitions"],
        "sentencesNoLongerFound": ["Q-1"],
        "sentencesNowFound": ["Q-2"],
        "sameCallsAndStates": False,
    }


def test_a_script_made_again_with_other_calls_is_not_the_same_script():
    was = {"transitions": [{"closure": "a", "id": "s1"}]}
    with pytest.raises(analysis.AnalysisError, match="other calls"):
        analysis.compare(was, {"transitions": [{"closure": "a", "id": "s2"}]})


# ---------------------------------------------------------------------------------------------------- the command line


@pytest.fixture
def worlds(tmp_path):
    for name, world in expected_records().items():
        (tmp_path / "worlds" / name).mkdir(parents=True)
        (tmp_path / "worlds" / name / "world.json").write_text(json.dumps(world), encoding="ascii")
    return tmp_path / "worlds"


def analyze_files(worlds: Path, out: Path) -> int:
    return main(["analyze", "--study", str(STUDY), "--worlds", str(worlds), "--out", str(out)])


def test_the_analysis_is_written_with_the_files_it_was_made_from(worlds, tmp_path):
    assert analyze_files(worlds, tmp_path / "out") == 0
    a = load(tmp_path / "out" / "analysis.json")
    assert a["ok"]["all"] is True and a["summary"]["calls"] == "310"  # a record holds no JSON number
    digest = hashlib.sha512((STUDY / "plan-verifier.json").read_bytes()).hexdigest()
    assert a["inputs"]["plansSha512"]["verifier"] == digest
    assert set(a["inputs"]) == {"expectationsSha512", "plansSha512", "worldsSha512"}


def test_a_run_in_which_something_does_not_hold_ends_with_an_error(worlds, tmp_path):
    broken = copy.deepcopy(expected_records()["verifier"])
    made({"verifier": broken}, "ve", "e7")["after"]["challengesUsed"] = "0"
    (worlds / "verifier" / "world.json").write_text(json.dumps(broken), encoding="ascii")
    assert analyze_files(worlds, tmp_path / "out") == 1
    assert load(tmp_path / "out" / "analysis.json")["ok"]["states"] is False  # and is written all the same


def test_two_records_of_one_script_are_compared_from_their_files(worlds, tmp_path, capsys):
    sealed, now = worlds / "verifier" / "world.json", tmp_path / "now.json"
    assert main(["compare", "--sealed", str(sealed), "--now", str(sealed)]) == 0
    assert json.loads(capsys.readouterr().out)["sameCallsAndStates"] is True
    other = copy.deepcopy(expected_records()["verifier"])
    made({"verifier": other}, "ve", "e7")["gasUsed"] = "1"
    now.write_text(json.dumps(other), encoding="ascii")
    assert main(["compare", "--sealed", str(sealed), "--now", str(now)]) == 1
    assert json.loads(capsys.readouterr().out)["callsThatDiffer"] == [{"closure": "ve", "fields": ["gasUsed"], "id": "e7"}]
