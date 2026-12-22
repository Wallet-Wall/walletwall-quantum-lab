"""Gen-2 verifier conformance, plan version 4: the second derivation of the verifier lifecycle.

Nothing here runs a chain. The committed plan is derived from itself alone, a record is made up from that derivation,
and each way a real record could depart from it is shown to be seen.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
from typing import Any

import pytest

from walletwall_quantum.g2v import analysis as an
from walletwall_quantum.g2v import lifecycle as lc

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), os.pardir, os.pardir))
CAP = 16_777_216


def plan() -> dict[str, Any]:
    with open(os.path.join(REPO, "experiments", "g2v02", "plan.json"), encoding="ascii") as fh:
        return json.load(fh)  # type: ignore[no-any-return]


def closure(p: dict[str, Any], cid: str) -> dict[str, Any]:
    return next(c for c in p["closures"] if c["id"] == cid)  # type: ignore[no-any-return]


def step(p: dict[str, Any], cid: str, sid: str) -> dict[str, Any]:
    return next(s for s in closure(p, cid)["script"] if s["id"] == sid)  # type: ignore[no-any-return]


def hashes_of(p: dict[str, Any]) -> dict[str, str]:
    """A code hash for each verifier: one per class of code, none for an address with no code."""
    out: dict[str, str] = {}
    for v in p["verifiers"]:
        cls = lc.code_class(v)
        out[v["id"]] = "" if cls is None else hashlib.sha256(cls.encode("ascii")).hexdigest()
    return out


def report(st: dict[str, Any], c: dict[str, Any], hashes: dict[str, str]) -> dict[str, Any]:
    """A derived state as the runner reports a closure: named, and every number a decimal string."""
    out: dict[str, Any] = {
        "credential": st["credential"],
        "verifier": st["verifier"],
        "verifierCodeHash": hashes[st["verifier"]],
        "verifierGeneration": str(st["verifierGeneration"]),
        "retired": sorted(st["retired"]),
        "spendNonce": str(st["spendNonce"]),
        "assetBalance": str(st["assetBalance"]),
    }
    if c["kind"] == "verifier":
        return out | {"verifierNonce": str(st["verifierNonce"])}
    q = {k: int(v["value"]) for k, v in c["parameters"].items()}
    r = st["request"]
    return out | {
        "roster": list(st["roster"]),
        **{
            k: str(st[k])
            for k in ("credentialGeneration", "guardianNonce", "cancelNonce", "challengesUsed", "classicalCancellationSecondsUsed")
        },
        "classicalCancellationSecondsBound": str(q["challengeLimit"] * (q["recoveryDelay"] + q["recoveryExpiry"])),
        "request": None
        if r is None
        else {
            "incoming": r["incoming"],
            "verifier": r["verifier"],
            "verifierCodeHash": hashes[r["verifier"]],
            "replacesVerifier": r["replacesVerifier"],
            **{k: str(r[k]) for k in lc.REQUEST_FIELDS},
        },
    }


def made_up(p: dict[str, Any]) -> dict[str, Any]:
    """The record a runner would write if every closure did exactly what is derived."""
    hashes = hashes_of(p)
    rows = []
    for d in lc.derive(p):
        c, s = d["closure"], d["step"]
        accepted = d["derived"] == "ACCEPT"
        row: dict[str, Any] = {
            "closure": c["id"],
            "id": s["id"],
            "act": s["act"],
            "trial": d["trial"],
            "at": s["at"],
            "minedAt": s["at"],
            "expect": s["expect"],
            "outcome": d["derived"],
            "gasUsed": "100000",
            "gasLimit": str(d["gas"] if d["gas"] is not None else CAP),
            "calldataBytes": "4",
            "storageUnchanged": not accepted or s["act"] == "switch",
            "answering": d["answering"],
        }
        if not d["trial"]:
            row["after"] = report(d["after"], c, hashes)
        else:
            row["afterTrial" if accepted else "afterRefusal"] = report(d["after"], c, hashes)
            row["restored"] = report(d["before"], c, hashes)
        rows.append(row)
    return {
        "transitions": rows,
        "lifecycle": {"verifiers": [{"id": v["id"], "codeHash": hashes[v["id"]]} for v in p["verifiers"]]},
        "closures": {
            c["id"]: {
                "born": {"eligibleCodeHashes": [hashes[x] if x != "none" else "0" * 64 for x in c["eligible"]]},
                "atBirth": report(lc.initial_state(c), c, hashes),
                "vaultMeasurements": {
                    f["record"]: {"gasUsed": 1, "calldataBytes": 4} for f in p["recordedFigures"] if f["closure"] == c["id"]
                },
            }
            for c in p["closures"]
        },
        "statements": [{"id": q["id"], "found": True} for q in p["statements"]],
    }


def test_plan_versions() -> None:
    p = plan()
    assert lc.is_version4(p) and an.is_version2(p) and not an.is_version3(p)
    assert not lc.is_version4({"schema": "walletwall.quantum-lab/gen2-verifier-conformance/plan.v3"})


def test_what_the_plan_says_each_verifier_is() -> None:
    p = plan()
    v = {x["id"]: x for x in p["verifiers"]}
    # the same code exactly where the plan says so: a build over the same helper, the same stand-in, the same fixture
    assert lc.code_class(v["v0"]) == lc.code_class(v["v1"]) == lc.code_class(v["v2"]) != lc.code_class(v["w0"])
    assert lc.code_class(v["w0"]) == lc.code_class(v["w1"]) != lc.code_class(v["x0"])
    assert lc.code_class(v["dead"]) == lc.code_class(v["dead2"]) != lc.code_class(v["false"])
    assert lc.code_class(v["sw"]) == lc.code_class(v["sw2"]) and lc.code_class(v["empty"]) is None
    assert [lc.behaviour(v[i]) for i in ("v0", "w0", "dead", "false", "true", "burn", "sw", "weak", "empty")] == [
        "verifies", "verifies", "reverts", "false", "true", "burns", "switchable", "weak", "absent",
    ]  # fmt: skip
    with pytest.raises(lc.LifecycleError):
        lc.behaviour({"id": "odd", "kind": "raw", "runtime": "00"})
    with pytest.raises(lc.LifecycleError):
        lc.code_class({"id": "odd", "kind": "other"})


def test_how_a_verifier_answers() -> None:
    w = lc.World(plan())
    leg = {"key": "c0", "message": ("m",), "context": "spend"}
    # one that verifies: exactly the required key, message and context
    assert w.pq_true("v0", leg, leg)
    for other in ({**leg, "key": "c1"}, {**leg, "message": ("n",)}, {**leg, "context": "replace"}, None):
        assert not w.pq_true("v0", other, leg)
    # the stand-ins and the fixtures do not look at the signature
    for vid, want in (("dead", False), ("false", False), ("burn", False), ("true", True), ("weak", True), ("sw2", False)):
        assert w.pq_true(vid, None, leg) is want and w.pq_true(vid, leg, leg) is want
    # the switchable fixture verifies while on and answers nothing while off
    assert w.answers("sw") == "reverts" and not w.pq_true("sw", leg, leg)
    w.switches["sw"] = "on"
    assert w.answers("sw") == "verifies" and w.pq_true("sw", leg, leg) and not w.pq_true("sw", None, leg)
    # a key published again is the same holder's
    assert w.root("c0r") == "c0" and w.root("c1") == "c1"


def test_the_known_answer_and_the_probe() -> None:
    w = lc.World(plan())
    assert [w.known_answer_true("v0", a) for a in ("committed", "damaged", "another", "empty", "another-damaged")] == [
        True,
        False,
        False,
        False,
        False,
    ]
    assert [w.known_answer_true("weak", a) for a in ("committed", "damaged", "another")] == [True, False, True]
    assert w.known_answer_true("true", "damaged") and not w.known_answer_true("dead", "committed")
    # the closure's own damage: one bit, so damaging the damaged answer gives the valid one again
    assert (
        lc.damaged_of("committed") == "damaged"
        and lc.damaged_of("damaged") == "committed"
        and lc.damaged_of("another") == "another-damaged"
    )
    # an allowance holds a verification, or cannot, or nothing is derived
    assert w.within("v0", 3_000_000) and not w.within("v0", 100_000) and w.within("true", 1)
    with pytest.raises(lc.LifecycleError):
        w.within("v0", 2_000_000)


def test_whether_a_gas_limit_funds_the_probe() -> None:
    # no limit stated is the transaction cap; at or under the allowance and its margin the probe cannot be funded; far
    # enough above it certainly is; in the band between, where the source's own comparison decides, nothing is derived
    assert lc.probe_funded(None, 3_000_000) is True
    assert lc.probe_funded(1_000_000, 3_000_000) is False and lc.probe_funded(3_050_000, 3_000_000) is False
    assert lc.probe_funded(3_498_413, 3_000_000) is True and lc.probe_funded(9_000_000, 3_000_000) is True
    for gas in (3_050_001, 3_200_000, 3_498_412):
        with pytest.raises(lc.LifecycleError, match="nothing is derived"):
            lc.probe_funded(gas, 3_000_000)
    # a call under a stated limit that would go on past the probe is not derived: it may run out of gas, unnamed
    p = plan()
    step(p, "ra", "b2-probe-with-a-million-gas")["gas"] = "9000000"
    with pytest.raises(lc.LifecycleError, match="goes on past the probe"):
        lc.derive(p)


def test_a_switchable_fixture_is_derived_only_over_a_build() -> None:
    p = plan()
    next(v for v in p["verifiers"] if v["id"] == "sw")["args"] = ["verifier:dead"]
    with pytest.raises(lc.LifecycleError, match="inner verifier is not a build"):
        lc.World(p)


def test_every_expected_outcome_of_the_committed_plan_is_the_derived_one() -> None:
    p = plan()
    d = lc.derive(p)
    assert len(d) == sum(len(c["script"]) for c in p["closures"]) == 227
    assert [(x["closure"]["id"], x["step"]["id"]) for x in d if x["derived"] != x["step"]["expect"]] == []
    main = [x for x in d if not x["trial"]]
    assert len(main) == 38 and all(x["derived"] == "ACCEPT" for x in main)
    refused = [x for x in d if x["derived"] != "ACCEPT"]
    assert len(refused) == 151
    # what is kept is shown to be good before the change it is refused after: the same bytes are accepted while the
    # verifier they were signed for is in place, and refused once it is not
    answer = {(x["closure"]["id"], x["step"]["id"]): x["derived"] for x in d}
    for vault, before, after in (
        ("va", "a1-earlier-spend-sent-again", "a2-earlier-spend-sent-again"),
        ("ra", "b1-earlier-spend-sent-again", "b12-earlier-spend-sent-again"),
        ("vt", "t0-spend-kept", "t1-earlier-spend-sent-again"),
    ):
        assert (answer[(vault, before)], answer[(vault, after)]) == ("ACCEPT", "BadSignature"), vault
    # a superseded ML-DSA-65 signature beside a fresh ECDSA signature: refused by a build, accepted by code that
    # accepts everything
    assert answer[("va", "a2-earlier-pq-signature-with-a-fresh-ecdsa")] == "PqRejected"
    assert answer[("vt", "t1-earlier-pq-signature-with-a-fresh-ecdsa")] == "ACCEPT"
    # each of the six kinds of call the sources make hybrid is derived as refused without its ML-DSA-65 legs
    for key in (
        ("vt", "t0-spend-with-ecdsa-alone"),
        ("va", "a1-replacement-classical-only"),
        ("ra", "b1-ordinary-initiation-classical-only"),
        ("ra", "b2-approvals-classical-only"),
        ("ra", "b4-quorum-withdrawal-classical-only"),
        ("ra", "b3-execution-classical-only"),
    ):
        assert answer[key] in ("PqRejected", "GuardianPqRejected(0)", "IncomingPqRejected"), key
    # every refusal is decided somewhere, and each place decides some
    where = {x["decided"].split(",")[0] for x in refused}
    assert where == {"before any signature", "at the known answer", "at an ECDSA signature", "at an ML-DSA-65 signature"}
    # the known answer is a signature, though no party's: a refusal at it is not said to come before any signature
    by = {(x["closure"]["id"], x["step"]["id"]): x["decided"] for x in d}
    assert by[("ra", "b2-replacement-by-accept-everything-unsigned")] == lc.BEFORE
    for sid in (
        "b1-replacing-initiation-unsigned",
        "b1-probe-with-a-million-gas",
        "b2-another-known-answer",
        "b2-replacement-by-eligible-code-that-does-not-answer-unsigned",
    ):
        assert by[("ra", sid)] == lc.AT_THE_KNOWN_ANSWER, sid
    assert (
        sum(1 for x in refused if x["decided"] == lc.AT_THE_KNOWN_ANSWER) == 25
        and sum(1 for x in refused if x["decided"] == lc.BEFORE) == 60
    )
    # the verifier in place answers, stops, answers again and stops again along one main line, with a request pending
    ra = [x for x in d if x["closure"]["id"] == "ra" and not x["trial"]]
    assert [x["answering"]["sw"] for x in ra if x["step"]["act"] == "switch"] == ["on", "off", "on", "off", "on", "off"]
    b4 = next(x for x in ra if x["step"]["id"] == "b4")
    assert b4["after"]["request"]["replacesVerifier"] is True and b4["after"]["verifier"] == "sw"
    # both closures end on another verifier than they were born over, at the generation derived
    last = {c["id"]: [x for x in d if x["closure"]["id"] == c["id"] and not x["trial"]] for c in p["closures"]}
    assert (last["va"][-1]["after"]["verifier"], last["va"][-1]["after"]["verifierGeneration"], last["va"][-1]["after"]["retired"]) == (
        "w0",
        2,
        ["v0", "v1"],
    )
    end = last["ra"][-1]["after"]
    assert (end["verifier"], end["verifierGeneration"], end["credential"], end["credentialGeneration"], end["retired"]) == (
        "v1",
        1,
        "c0",
        3,
        ["sw"],
    )


VA1 = ("va", "a1")
RA2 = ("ra", "b2")
RA3 = ("ra", "b3")


def state_after(p: dict[str, Any], cid: str, sid: str) -> tuple[dict[str, Any], lc.World]:
    """The derived state after a step of a main line, and the world as it then is."""
    world = lc.World(p)
    for d in lc.derive(p):
        if not d["trial"] and d["step"]["act"] == "switch":
            world.switches[d["step"]["fixture"]] = d["step"]["to"]
        if d["closure"]["id"] == cid and d["step"]["id"] == sid:
            return d["after"], world
    raise AssertionError(f"no step {cid}:{sid}")


@pytest.mark.parametrize(
    ("where", "base", "edit", "want"),
    [
        # the replacement closure, in the order its source checks
        (VA1, "a2", {}, "ACCEPT"),
        (VA1, "a2", {"deadline": "1"}, "Expired"),
        (VA1, "a2", {"deadline": "1", "nonce": "9"}, "Expired"),
        (VA1, "a2", {"nonce": "9", "incomingVerifier": "v0"}, "BadNonce"),
        (VA1, "a2", {"incomingVerifier": "v0", "handle": "c1"}, "SameVerifier"),
        (VA1, "a2", {"incomingVerifier": "empty", "handle": "c1"}, "NoCode"),
        (VA1, "a2", {"incomingVerifier": "true", "handle": "c1"}, "VerifierNotAdmissible"),
        (VA1, "a2", {"incomingVerifier": "x0"}, "VerifierNotAdmissible"),
        (VA1, "a2", {"handle": "c1", "unsigned": True}, "KeyChanged"),
        (VA1, "a2", {"handle": "c0r"}, "ACCEPT"),
        (VA1, "a2", {"omit": ["ecdsa", "pq"]}, "BadSignature"),
        (VA1, "a2", {"omit": ["pq", "continuity"]}, "PqRejected"),
        (VA1, "a2", {"omit": ["continuity"]}, "IncomingPqRejected"),
        (VA1, "a2", {"continuity": "authorization"}, "IncomingPqRejected"),
        (VA1, "a2", {"continuity": "replace-context"}, "IncomingPqRejected"),
        (VA1, "a2", {"signedFor": {"incomingVerifier": "v2"}}, "PqRejected"),
        (VA1, "a2", {"incomingVerifier": "w1"}, "ACCEPT"),
        # the recovery closure, the verifier in place not answering
        (RA2, "b3", {}, "ACCEPT"),
        (RA2, "b3", {"deadline": "1", "nonce": "9"}, "Expired"),
        (RA2, "b3", {"nonce": "9", "seats": [["1", "g1"], ["0", "g0"]], "unsigned": True}, "BadNonce"),
        (RA2, "b3", {"seats": [["1", "g1"], ["0", "g0"]], "unsigned": True, "incoming": "c0"}, "BadSeats"),
        (RA2, "b3", {"incoming": "c0", "incomingVerifier": "sw"}, "SameCredential"),
        (RA2, "b3", {"incoming": "g1", "incomingVerifier": "sw"}, "PrincipalReused"),
        (RA2, "b3", {"incomingVerifier": "sw", "knownAnswer": "another"}, "SameVerifier"),
        (RA2, "b3", {"incomingVerifier": "empty", "knownAnswer": "another"}, "NoCode"),
        (RA2, "b3", {"incomingVerifier": "w0", "knownAnswer": "another"}, "VerifierNotEligible"),
        (RA2, "b3", {"knownAnswer": "another", "gas": "1000000"}, "BadKnownAnswer"),
        (RA2, "b3", {"gas": "1000000"}, "ProbeUnderfunded"),
        (RA2, "b3", {"incomingVerifier": "sw2"}, "VerifierFailsKnownAnswers"),
        (RA2, "b3", {"omit": ["ecdsa"]}, "BadGuardianSignature(0)"),
        (RA2, "b3", {"omit": ["pq"]}, "GuardianPqRejected(0)"),
        (RA2, "b3", {"seats": [["0", "g0"], ["2", "g1"]]}, "BadGuardianSignature(2)"),
        (RA2, "b3", {"seats": [["0", "g0"], ["2", "g2", "g1"]]}, "GuardianPqRejected(2)"),
        (RA2, "b3", {"signedFor": {"ordinary": True}}, "GuardianPqRejected(0)"),
        (RA2, "b3", {"signedFor": {"incoming": "c2"}}, "GuardianPqRejected(0)"),
        # a request recorded: what refuses each later call, and when
        (RA3, "b3", {"nonce": "1", "deadline": "1"}, "Expired"),
        (RA3, "b3", {"nonce": "9"}, "RecoveryLive"),
        (RA3, "b3-execution-at-maturity", {"at": "2200000201"}, "TooEarly"),
        (RA3, "b3-execution-at-maturity", {"at": "2201814600"}, "RecoveryExpired"),
        (RA3, "b3-execution-at-maturity", {"at": "2201814599"}, "ACCEPT"),
        (RA3, "b3-execution-at-maturity", {"ecdsaBy": "c0"}, "BadIncomingSignature"),
        (RA3, "b3-execution-at-maturity", {"pqBy": "c0"}, "IncomingPqRejected"),
        (RA3, "b3-classical-cancellation-while-unavailable", {"nonce": "5"}, "BadNonce"),
        (RA3, "b3-classical-cancellation-while-unavailable", {"at": "2201814600", "nonce": "5"}, "NoRecovery"),
        (RA3, "b3-classical-cancellation-while-unavailable", {"ecdsaBy": "g0"}, "BadSignature"),
        (RA3, "b3-quorum-withdrawal-while-unavailable", {"nonce": "9", "seats": [["1", "g1"], ["0", "g0"]], "unsigned": True}, "BadNonce"),
        (RA3, "b3-quorum-withdrawal-while-unavailable", {"seats": [["1", "g1"], ["0", "g0"]], "unsigned": True}, "BadSeats"),
        (RA3, "b3-quorum-withdrawal-while-unavailable", {}, "GuardianPqRejected(0)"),
    ],
)
def test_what_a_call_must_answer_in_the_order_the_sources_check(where: tuple[str, str], base: str, edit: dict[str, Any], want: str) -> None:
    p = plan()
    c = closure(p, where[0])
    st, world = state_after(p, *where)
    s = {**step(p, where[0], base), **edit}
    for gone in ("trial", "expect", "what", "keep"):
        s.pop(gone, None)
    at = int(s["at"])
    sent = lc.provided(c, st, s, world, {})
    got, _ = lc.outcome(c, st, s, sent, at, world, int(s["gas"]) if "gas" in s else None)
    assert got == want


def test_the_state_an_accepted_call_leaves() -> None:
    p = plan()
    va, ra = closure(p, "va"), closure(p, "ra")
    st, _ = state_after(p, "va", "a1")
    after = lc.applied(va, st, step(p, "va", "a4"), 5)
    # a replacement: the verifier, its generation, the handle named and the retired address; the key's holder is the same
    assert (after["verifier"], after["verifierGeneration"], after["credential"], after["retired"], after["verifierNonce"]) == (
        "w0",
        1,
        "c0r",
        ["v0"],
        1,
    )
    assert st["verifier"] == "v0" and st["retired"] == []
    st, _ = state_after(p, "ra", "b11")
    assert st["request"]["replacesVerifier"] is True and (
        st["challengesUsed"],
        st["classicalCancellationSecondsUsed"],
        st["cancelNonce"],
    ) == (2, 200, 2)
    after = lc.applied(ra, st, step(p, "ra", "b12"), int(step(p, "ra", "b12")["at"]))
    # an execution of a replacing request: the credential and the verifier together, the count returned to zero and
    # the cancellation nonce left where it was
    assert (after["credential"], after["credentialGeneration"], after["verifier"], after["verifierGeneration"], after["retired"]) == (
        "c1",
        1,
        "v1",
        1,
        ["sw"],
    )
    assert (
        after["request"],
        after["challengesUsed"],
        after["classicalCancellationSecondsUsed"],
        after["cancelNonce"],
        after["recordedNonce"],
    ) == (None, 0, 0, 2, 0)
    st, _ = state_after(p, "ra", "b14")
    after = lc.applied(ra, st, step(p, "ra", "b15"), int(step(p, "ra", "b15")["at"]))
    # an execution of an ordinary request: the credential alone
    assert (after["credential"], after["credentialGeneration"], after["verifier"], after["verifierGeneration"], after["retired"]) == (
        "c2",
        2,
        "v1",
        1,
        ["sw"],
    )
    with pytest.raises(lc.LifecycleError):
        lc.applied(ra, st, {"act": "rotateGuardians"}, 1)


def test_a_record_of_what_is_derived_holds() -> None:
    p = plan()
    r = lc.lifecycle(p, made_up(p))
    assert all(r["checks"].values()), [k for k, v in r["checks"].items() if not v]
    assert (r["mainLine"], r["trials"], r["trialsAccepted"], r["trialsRefused"]) == (38, 189, 38, 151)
    assert (
        r["decidedBeforeAnySignature"] + r["decidedAtTheKnownAnswer"] + r["decidedAtAnEcdsaSignature"] + r["decidedAtAnMlDsaSignature"]
        == 151
    )
    assert (r["decidedBeforeAnySignature"], r["decidedAtTheKnownAnswer"]) == (60, 25)
    # the errors no scripted call met are named, for each contract
    assert r["errorsNeverTheOutcome"] == {
        k: ["ZeroAddress", "BadHandle", "BadParameter", "IdentityChanged", "TransferFailed"] for k in ("verifier", "verifierRecovery")
    }
    # every executed recovery is whole, of both kinds; every replacement keeps the key
    assert {x["replacesVerifier"] for x in r["installations"]} == {True, False} and all(x["whole"] for x in r["installations"])
    assert any(x["handleChanged"] for x in r["replacements"]) and all(x["keyUnchanged"] for x in r["replacements"])
    # a replacing request executed while the verifier in place answered, and others while it did not
    assert {x["verifierInPlaceAnswered"] for x in r["installations"] if x["replacesVerifier"]} == {"verifies", "reverts"}
    assert [(f["record"], f["calldataBytesEqual"]) for f in r["recordedFigures"]][0] == ("replaceVerifier", True)
    assert all(x["holds"] for x in [*r["boundaries"], *r["discrepancies"]])


def row(rec: dict[str, Any], cid: str, sid: str) -> dict[str, Any]:
    return next(t for t in rec["transitions"] if (t["closure"], t["id"]) == (cid, sid))  # type: ignore[no-any-return]


@pytest.mark.parametrize(
    ("edit", "fails"),
    [
        # an answer other than the one expected and derived
        (
            lambda r: row(r, "ra", "b4-second-replacing-initiation").update(outcome="VerifierAvailable"),
            ["everyStepIsAsThePlanExpects", "everyOutcomeIsAsDerivedFromThePlanAlone", "everyBoundaryAndDiscrepancyHolds"],
        ),
        (
            lambda r: row(r, "va", "a1-replacement-by-accept-everything").update(outcome="ACCEPT", storageUnchanged=False),
            ["everyStepIsAsThePlanExpects", "everyOutcomeIsAsDerivedFromThePlanAlone", "everyAcceptedCallLeavesTheDerivedState"],
        ),
        # a refusal after which the closure reports another state, or whose storage moved
        (
            lambda r: row(r, "ra", "b3-execution-ecdsa-by-another")["afterRefusal"].update(credential="c2"),
            ["everyRefusalLeavesTheStateAndStorageAsTheyWere", "everyRefusedExecutionInstallsNothing"],
        ),
        (
            lambda r: row(r, "ra", "b3-execution-at-expiry").update(storageUnchanged=False),
            ["everyRefusalLeavesTheStateAndStorageAsTheyWere", "everyRefusedExecutionInstallsNothing"],
        ),
        (
            lambda r: row(r, "va", "a1-replacement-key-changed")["restored"].update(verifierGeneration="1"),
            ["everyRefusalLeavesTheStateAndStorageAsTheyWere"],
        ),
        # an accepted call after which the storage read is as it was
        (
            lambda r: row(r, "va", "a2").update(storageUnchanged=True),
            ["everyAcceptedCallLeavesTheDerivedState", "everyReplacementIsWhole"],
        ),
        (
            lambda r: row(r, "ra", "b12").update(storageUnchanged=True),
            ["everyAcceptedCallLeavesTheDerivedState", "everyInstallationIsWhole"],
        ),
        # an execution that installs half: the credential without the verifier, or the verifier at the old generation
        (
            lambda r: row(r, "ra", "b12")["after"].update(verifier="sw"),
            ["everyAcceptedCallLeavesTheDerivedState", "everyInstallationIsWhole"],
        ),
        (
            lambda r: row(r, "ra", "b12")["after"].update(verifierGeneration="0"),
            ["everyAcceptedCallLeavesTheDerivedState", "everyInstallationIsWhole"],
        ),
        (lambda r: row(r, "ra", "b12")["after"].update(retired=[]), ["everyAcceptedCallLeavesTheDerivedState", "everyInstallationIsWhole"]),
        (
            lambda r: row(r, "ra", "b15")["after"].update(verifierGeneration="2"),
            ["everyAcceptedCallLeavesTheDerivedState", "everyInstallationIsWhole"],
        ),
        # a replacement that does not retire, or that leaves the first handle where the plan names another
        (lambda r: row(r, "va", "a2")["after"].update(retired=[]), ["everyAcceptedCallLeavesTheDerivedState", "everyReplacementIsWhole"]),
        (
            lambda r: row(r, "va", "a4")["after"].update(credential="c0"),
            ["everyAcceptedCallLeavesTheDerivedState", "everyReplacementIsWhole"],
        ),
        (
            lambda r: row(r, "va", "a4")["after"].update(verifierCodeHash="0" * 64),
            ["everyAcceptedCallLeavesTheDerivedState", "everyReplacementIsWhole"],
        ),
        # a request that names another verifier than the one approved
        (lambda r: row(r, "ra", "b3")["after"]["request"].update(verifier="v2"), ["everyAcceptedCallLeavesTheDerivedState"]),
        (lambda r: row(r, "ra", "b3")["after"]["request"].update(replacesVerifier=False), ["everyAcceptedCallLeavesTheDerivedState"]),
        # a classical cancellation counted or accounted otherwise
        (
            lambda r: row(r, "ra", "b8")["after"].update(challengesUsed="2"),
            ["everyAcceptedCallLeavesTheDerivedState", "classicalAccountingWithinItsBound"],
        ),
        (
            lambda r: row(r, "ra", "b10")["after"].update(classicalCancellationSecondsUsed="199"),
            ["everyAcceptedCallLeavesTheDerivedState", "classicalAccountingWithinItsBound"],
        ),
        # a vault born with another eligible set, or in another state
        (lambda r: r["closures"]["rn"]["born"].update(eligibleCodeHashes=["1" * 64, "2" * 64]), ["everyVaultIsBornAsThePlanSays"]),
        (lambda r: r["closures"]["va"]["atBirth"].update(verifierGeneration="1"), ["everyVaultIsBornAsThePlanSays"]),
        # two deployments the plan calls the same code with different code on chain, and the reverse
        (lambda r: r["lifecycle"]["verifiers"][1].update(codeHash="7" * 64), None),
        (lambda r: r["lifecycle"]["verifiers"][3].update(codeHash=r["lifecycle"]["verifiers"][0]["codeHash"]), None),
        # a quotation that is not in the pinned file
        (lambda r: r["statements"][0].update(found=False), ["everyQuotationIsFound", "everyBoundaryAndDiscrepancyHolds"]),
        (lambda r: r["statements"].pop(), ["everyQuotationIsFound"]),
    ],
)
def test_a_record_that_departs_from_the_derivation_is_seen(edit: Any, fails: list[str] | None) -> None:
    p = plan()
    rec = made_up(p)
    edit(rec)
    try:
        checks = lc.lifecycle(p, rec)["checks"]
    except (lc.LifecycleError, KeyError):
        # a code hash the states are read against: nothing can be concluded, and nothing is
        assert fails is None
        return
    failed = [k for k, v in checks.items() if not v]
    if fails is None:
        assert "theVerifiersAreWhatThePlanSays" in failed
    else:
        assert set(fails) <= set(failed), failed


@pytest.mark.parametrize(
    "edit",
    [
        lambda r: r["transitions"].pop(),
        lambda r: r["transitions"].append(copy.deepcopy(r["transitions"][-1])),
        lambda r: r["transitions"].insert(0, r["transitions"].pop(1)),
        lambda r: row(r, "va", "a2").update(minedAt="2100000101"),
        lambda r: row(r, "va", "a2").update(expect="BadNonce"),
        lambda r: row(r, "va", "a2").update(trial=True),
        lambda r: row(r, "va", "a2").update(outcome="BadNonce"),
        lambda r: row(r, "ra", "b1-probe-with-a-million-gas").update(gasLimit=str(CAP)),
        lambda r: row(r, "ra", "b3").update(answering={"sw": "on"}),
        lambda r: row(r, "ra", "b0").update(answering={"sw": "off"}),
    ],
)
def test_steps_that_are_not_the_plans_conclude_nothing(edit: Any) -> None:
    p = plan()
    rec = made_up(p)
    edit(rec)
    with pytest.raises(lc.LifecycleError):
        lc.lifecycle(p, rec)


def test_a_plan_that_expects_what_the_sources_do_not_give_is_seen() -> None:
    p = plan()
    # the answer the README states for a second replacing initiation while a request is pending is not the derived one
    step(p, "ra", "b4-second-replacing-initiation")["expect"] = "VerifierAvailable"
    rec = made_up(plan())
    row(rec, "ra", "b4-second-replacing-initiation")["expect"] = "VerifierAvailable"
    checks = lc.lifecycle(p, rec)["checks"]
    assert not checks["everyStepIsAsThePlanExpects"] and checks["everyOutcomeIsAsDerivedFromThePlanAlone"]
    # a main line that the derivation refuses cannot be derived further
    p = plan()
    step(p, "va", "a2")["incomingVerifier"] = "true"
    with pytest.raises(lc.LifecycleError, match="a step of the main line is derived as refused"):
        lc.derive(p)
    # nor a probe under a gas limit the bounds do not decide
    p = plan()
    step(p, "ra", "b1-probe-with-a-million-gas")["gas"] = "3200000"
    with pytest.raises(lc.LifecycleError, match="nothing is derived"):
        lc.derive(p)


def test_a_profile_read_in_another_state_than_it_expects_is_seen() -> None:
    for pid, key, value, check in (
        ("va@a3/spend", "verifiers", {"verifier": "v0"}, "everyProfileExpectationHolds"),
        ("va@a3/continuity", "expect", {"verifierGeneration": "1"}, "everyProfileExpectationHolds"),
        ("ra@b7/recover-possession", "verifiers", {"verifier": "sw", "verifierInPlace": "sw"}, "everyProfileExpectationHolds"),
        (
            "ra@b17/recover-possession",
            "expect",
            {"credentialGeneration": "2", "verifierGeneration": "2", "requestNonce": "6", "executableAt": "1", "expiresAt": "2"},
            "everyProfileExpectationHolds",
        ),
        ("ra@b13/spend", "bind", {"signer": "c0"}, "everyProfileExpectationHolds"),
    ):
        p = plan()
        next(q for q in p["profiles"] if q["id"] == pid)[key] = value
        checks = lc.lifecycle(p, made_up(plan()))["checks"]
        assert not checks[check], pid
    # a message function never read where its two verifiers, or its two generations, differ
    p = plan()
    p["profiles"] = [q for q in p["profiles"] if q["id"] != "va@a3/replace"]
    assert not lc.lifecycle(p, made_up(plan()))["checks"]["everyPairOfSlotsIsToldApart"]
    p = plan()
    p["profiles"] = [q for q in p["profiles"] if q["id"] != "ra@b16/recover-approval/seat0"]
    assert not lc.lifecycle(p, made_up(plan()))["checks"]["everyPairOfSlotsIsToldApart"]
    p = plan()
    p["profiles"].append({**p["profiles"][0], "id": "x", "stage": "va:a0-spend-with-the-next-nonce"})
    with pytest.raises(lc.LifecycleError, match="no accepted step"):
        lc.lifecycle(p, made_up(plan()))


def verdicts(p: dict[str, Any]) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    """Two cases, one valid and one not, answered alike at every supported deployment; and a battery of two."""
    others = p["supported"][1:]
    cases = [{"id": "P/1", "expect": "ACCEPT", "key": "C0"}, {"id": "N/1", "expect": "REJECT", "key": "C0"}]
    yes, no = {"outcome": "ACCEPT", "detail": "true", "gas": "1700000"}, {"outcome": "REJECT", "detail": "false", "gas": "1600000"}
    rows = [
        {
            "id": "P/1",
            "evm": dict(yes),
            "deployments": {d: dict(yes) for d in others},
            "republished": {"c0r": {d: dict(yes) for d in p["supported"]}},
        },
        {"id": "N/1", "evm": dict(no), "deployments": {d: dict(no) for d in others}},
    ]
    battery = [
        {"id": "b1", "evm": dict(yes), "deployments": {d: dict(yes) for d in others}},
        {"id": "b2", "evm": {"outcome": "KEY_REFUSED", "gas": "0"}},
    ]
    return cases, rows, battery


def test_the_same_cases_at_every_supported_deployment() -> None:
    p = plan()
    io = lc.interoperability(p, *verdicts(p))
    assert io["checks"]["all"] is True and all(io["checks"].values())
    assert (io["first"], io["others"], io["cases"], io["validCases"], io["sameGasEverywhere"]) == ("v0", ["v1", "w0", "x0"], 2, 1, True)
    assert io["handlesPublishedAgain"]["c0r"]["acceptedAt"] == dict.fromkeys(p["supported"], 1)
    assert all(q == {"cases": 1, "sameOutcome": 1, "sameDetail": 1, "sameGas": 1} for q in io["battery"].values())


@pytest.mark.parametrize(
    ("edit", "fails"),
    [
        # an invalid case accepted at one deployment
        (
            lambda rows, bat: rows[1]["deployments"]["w0"].update(outcome="ACCEPT", detail="true"),
            ["everyCaseHasTheSameOutcomeAtEveryDeployment", "noInvalidCaseIsAcceptedAtAnyDeployment"],
        ),
        # a valid case not accepted at one
        (
            lambda rows, bat: rows[0]["deployments"]["x0"].update(outcome="REJECT", detail="false"),
            ["everyCaseHasTheSameOutcomeAtEveryDeployment", "everyValidCaseIsAcceptedAtEveryDeployment"],
        ),
        # the same outcome for another reason
        (
            lambda rows, bat: rows[1]["deployments"]["v1"].update(outcome="REVERT", detail="empty"),
            ["everyCaseHasTheSameOutcomeAtEveryDeployment"],
        ),
        (lambda rows, bat: rows[1]["deployments"]["v1"].update(detail="0x12345678"), ["everyCaseHasTheSameOutcomeAtEveryDeployment"]),
        # the handle published again refused somewhere, or never asked
        (lambda rows, bat: rows[0]["republished"]["c0r"]["w0"].update(outcome="REJECT"), ["everyHandlePublishedAgainIsAcceptedEverywhere"]),
        (lambda rows, bat: rows[0].pop("republished"), ["everyHandlePublishedAgainIsAcceptedEverywhere"]),
        # the battery answering otherwise at one deployment, or put to none
        (lambda rows, bat: bat[0]["deployments"]["x0"].update(outcome="REJECT", detail="false"), ["theBatteryIsTheSameAtEveryDeployment"]),
        (lambda rows, bat: bat[0].pop("deployments"), ["theBatteryIsTheSameAtEveryDeployment"]),
    ],
)
def test_a_deployment_that_answers_otherwise_is_seen(edit: Any, fails: list[str]) -> None:
    p = plan()
    cases, rows, battery = verdicts(p)
    edit(rows, battery)
    io = lc.interoperability(p, cases, rows, battery)
    assert io["checks"]["all"] is False
    assert set(fails) == {k for k, v in io["checks"].items() if not v and k != "all"}


def test_gas_that_differs_is_reported_and_is_no_failure() -> None:
    p = plan()
    cases, rows, battery = verdicts(p)
    rows[0]["deployments"]["w0"]["gas"] = "1700001"
    io = lc.interoperability(p, cases, rows, battery)
    assert io["checks"]["all"] is True and io["sameGasEverywhere"] is False and io["perDeployment"]["w0"]["sameGas"] == 1


def test_a_case_not_put_to_every_deployment_concludes_nothing() -> None:
    p = plan()
    cases, rows, battery = verdicts(p)
    del rows[1]["deployments"]["x0"]
    with pytest.raises(lc.LifecycleError, match="not put to every supported deployment"):
        lc.interoperability(p, cases, rows, battery)


def test_a_message_with_no_head_states_no_length() -> None:
    p = plan()
    known = next(q for q in p["profiles"] if q.get("headless"))
    assert known["layout"] == [["knownAnswerText", str(len(p["knownAnswer"]["message"]))]] and known["signer"] == p["knownAnswer"]["key"]
    # every other profile's head is the length its closure's source states
    heads = {c["contract"]: int(c["headStatedInSource"]) for c in p["closures"]}
    for q in p["profiles"]:
        if q.get("headless"):
            continue
        names = [f[0] for f in q["layout"]]
        assert sum(int(f[1]) for f in q["layout"][: names.index("signer.keyBlobHash1") + 1]) == heads[q["contract"]], q["id"]
