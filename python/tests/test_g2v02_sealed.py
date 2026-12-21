"""Gen-2 verifier conformance 02: the sealed evidence package.

These tests read the committed package (evidence/gen2-verifier-conformance-02). The analysis must be what the current
code computes from the package and the sealed baseline, and must hold under its three verdicts, kept apart: the
conformance of the verifier, the lifecycle observed in the two closures, and the interoperability measured across the
supported deployments. Every scripted call must have been mined at its pinned time with the answer the plan expects
and the second derivation gives; every executed recovery must have installed whole; every case must have the same
answer at every deployment; every quotation must be in the pinned sources; the controls must have stopped where
declared; the five earlier studies must have been reproduced and their packages left as they were; the generated
tables must be the rendering of the package; the record must quote the identity and the producing commit; and every
figure in the record and the handoff must be a figure of the tables. Kept apart from test_g2v_lifecycle.py because
the mutation controls copy the repository without this package.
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
from walletwall_quantum.g2v import lifecycle as lc

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), os.pardir, os.pardir))
SEALED = Path(REPO, "evidence", "gen2-verifier-conformance-02")
EARLIER = (
    "gen2-verifier-conformance-01",
    "gen2-guardian-conformance-01",
    "gen2-stateful-conformance-01",
    "gen2-stateful-conformance-02",
    "gen2-stateful-conformance-03",
)
BASELINE = Path(REPO, "evidence", "evm-mldsa-conformance-01")
RESULTS = Path(REPO, "research", "gen2-verifier-conformance-02-results.md")
RECORD = Path(REPO, "research", "GEN2-VERIFIER-CONFORMANCE-02.md")
HANDOFF = Path(REPO, "research", "gen2-verifier-conformance-02-handoff.md")
PINNED = "24ec370dcb5476d4b91914c40389cc17166a779a"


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


def steps() -> dict[str, dict[str, Any]]:
    return {f"{r['closure']}:{r['id']}": r for r in load("records", "analysis.json")["lifecycle"]["steps"]}


def test_the_sealed_analysis_is_what_the_code_computes_and_it_holds() -> None:
    sealed = load("records", "analysis.json")
    again = json.loads(an.record_text(recomputed()))
    assert {k: v for k, v in sealed.items() if k != "inputs"} == again
    assert sealed["id"] == "gen2-verifier-conformance-02"
    assert sealed["ok"]["all"] is True and all(v is True for v in sealed["ok"].values()) and len(sealed["ok"]) == 12
    # the lifecycle observed and the interoperability measured each have a verdict of their own, and no key of one
    # is in another
    life, inter = sealed["lifecycleObserved"], sealed["interoperability"]["checks"]
    assert len(life) == 16 and all(v is True for v in life.values())
    assert len(inter) == 6 and all(v is True for v in inter.values())
    names = [set(sealed["ok"]) - {"all"}, set(life) - {"all"}, set(inter) - {"all"}]
    assert not names[0] & names[1] and not names[0] & names[2] and not names[1] & names[2]
    assert "behaviourObserved" not in sealed and "revision" not in sealed and "transitions" not in sealed
    s = sealed["conformance"]["summary"]
    assert (s["cases"], s["positives"], s["negatives"]) == ("2432", "152", "2280")
    assert (s["falseAccepts"], s["falseRejects"], s["anomalies"]) == ("0", "0", "0")
    assert s["positivesAcceptedByEveryParty"] == "152" and s["negativesAcceptedByNoParty"] == "2280"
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
    profiles = [p["id"] for p in plan["profiles"]]
    assert len(profiles) == 28
    for pid in profiles:
        assert sum(1 for i in ids if i.startswith(f"N/{pid}/SIGNATURE-OF-")) == 27
        assert any(i.startswith(f"P/{pid}/") for i in ids)
    # a verifier, its code hash and its generation in a message: one bit of each makes the signature invalid for all
    for pid in profiles:
        if pid.endswith("/known-answer"):
            continue
        for field in ("verifier", "verifierCodeHash", "verifierGeneration"):
            assert set(table[f"N/{pid}/FIELD-{field}"]["classes"].values()) == {"rejected"}, (pid, field)
    # the key that holds no role signs no profile, and is the one the invalid cases by "another key" are made with
    assert plan["keys"][0]["id"] == "X0" and "X0" not in {p["signer"] for p in plan["profiles"]}
    # the credential a recovery superseded: two cases at each spend read after it, rejected by every party
    named = [p["id"] for p in plan["profiles"] if "superseded" in p]
    assert named == ["ra@b13/spend", "ra@b16/spend"]
    for pid in named:
        for kind in ("SUPERSEDED-KEY-SIGNS", "SUPERSEDED-KEY-ARGUMENT"):
            assert set(table[f"N/{pid}/{kind}"]["classes"].values()) == {"rejected"}


def test_every_message_is_its_layout_and_no_two_are_the_same_bytes() -> None:
    plan = load("inputs", "plan.json")
    world = load("records", "world.json")
    cs.check_messages(plan, world)
    assert len(world["messages"]) == 76 and len({m["message"] for m in world["messages"]}) == 76
    triples = [(p["closure"], p["stage"], p["signer"], p["context"], p.get("seat")) for p in plan["profiles"]]
    assert len(set(triples)) == len(triples)
    assert all(set(v) == {"key", "ecdsaSigner"} for v in world["principals"].values())
    # the head of every message is the length the closure's source states; the known answer has no head
    a = load("records", "analysis.json")["messages"]
    assert a["statedLengthsThatDoNotHold"] == []
    heads = {(p["profile"].split("@")[0], p.get("headBytes")) for p in a["profiles"]}
    assert heads == {("va", "332"), ("ra", "340"), ("ra", None)}
    # a message that names two verifiers is read where their addresses and their code differ; one that carries two
    # generations where those differ
    slots = load("records", "analysis.json")["lifecycle"]["slots"]
    assert len(slots) == 8 and all(x["holds"] for x in slots)
    two = {x["messageFunction"] for x in slots if x["profilesThatTellTheVerifiersApart"]}
    assert two == {"replacementMessage", "continuityMessage", "verifierRecoveryApprovalMessage", "recoveryPossessionMessage"}
    # the known answer is one deterministic signature, the same bytes from all six implementations and noble
    sigs = {r["id"]: r for r in load("records", "analysis.json")["signatures"]["rows"]}
    known = sigs["P/ra@b1/known-answer/A1/deterministic"]
    assert known["identical"] == sorted(an.NATIVE) and known["nobleEqual"] is True


def test_every_call_was_mined_at_its_pinned_time_with_the_answer_expected_and_derived() -> None:
    plan = load("inputs", "plan.json")
    world = load("records", "world.json")
    scripted = [(c["id"], s) for c in plan["closures"] for s in c["script"]]
    made = world["transitions"]
    assert len(made) == len(scripted) == 227 and world["firstBlockTime"] == plan["firstBlockTime"]
    assert world["storageSlots"] == plan["storageSlots"] == "64"
    for (closure, s), m in zip(scripted, made, strict=True):
        assert (m["closure"], m["id"], m["at"], m["minedAt"], m["outcome"]) == (closure, s["id"], s["at"], s["at"], s["expect"])
        accepted = s["expect"] == "ACCEPT"
        assert m["storageUnchanged"] is (not accepted or s["act"] == "switch")
        if s.get("trial"):
            assert ("afterTrial" in m, "afterRefusal" in m) == (accepted, not accepted)
        else:
            assert accepted and "after" in m
    # the second derivation, made again here from the sealed plan alone, gives the answer of every call
    derived = lc.derive(plan)
    assert [d["derived"] for d in derived] == [m["outcome"] for m in made]
    life = load("records", "analysis.json")["lifecycle"]
    assert (life["mainLine"], life["trials"], life["trialsAccepted"], life["trialsRefused"]) == ("38", "189", "38", "151")
    # where each of the 151 refusals is decided: a refusal at the known answer, which is a signature though no
    # party's, is not counted as coming before any signature
    decided = ("decidedBeforeAnySignature", "decidedAtTheKnownAnswer", "decidedAtAnEcdsaSignature", "decidedAtAnMlDsaSignature")
    assert tuple(life[k] for k in decided) == ("60", "25", "20", "46")
    assert all(r["asExpected"] and r["asDerived"] and r["stateHolds"] for r in life["steps"])
    assert life["errorsNeverTheOutcome"] == {
        k: ["ZeroAddress", "BadHandle", "BadParameter", "IdentityChanged", "TransferFailed"] for k in ("verifier", "verifierRecovery")
    }
    assert len(life["births"]) == 20 and all(b["eligibleSetIsThePlans"] and b["stateAtBirthHolds"] for b in life["births"])


def test_the_verifiers_are_what_the_plan_says_they_are() -> None:
    plan = load("inputs", "plan.json")
    world = load("records", "world.json")
    v = {x["id"]: x for x in world["lifecycle"]["verifiers"]}
    assert [x["id"] for x in world["lifecycle"]["verifiers"]] == [x["id"] for x in plan["verifiers"]]
    # the same code exactly where the plan says so; an address with no code has no hash
    assert v["v0"]["codeHash"] == v["v1"]["codeHash"] == v["v2"]["codeHash"] and v["w0"]["codeHash"] == v["w1"]["codeHash"]
    assert len({v[i]["codeHash"] for i in ("v0", "w0", "x0", "dead", "false", "true", "burn", "sw", "weak")}) == 9
    assert (
        v["dead"]["codeHash"] == v["dead2"]["codeHash"]
        and v["sw"]["codeHash"] == v["sw2"]["codeHash"] == v["sx"]["codeHash"]
        and v["empty"]["codeHash"] == ""
    )
    assert len({x["address"] for x in v.values()}) == len(v)
    # the deployments every case is put to: two of the first code, two of other code
    assert plan["supported"] == ["v0", "v1", "w0", "x0"]
    assert [v[i]["sameCodeAsTheFirst"] for i in plan["supported"]] == [True, True, False, False]
    assert all(v[i]["runtimeBytes"] == v["v0"]["runtimeBytes"] for i in ("v1", "v2", "w0", "w1", "x0"))
    # a key published a second time: another handle, blobs of the same code
    again = world["lifecycle"]["republished"]["c0r"]
    assert again["otherHandle"] is True and again["sameBlobCode"] is True and again["of"] == "c0" and again["publishedAt"] == "w0"
    # the fixtures are compiled from pinned Vault sources
    lock = load("inputs", "g2v02-vault.lock.json")
    for f in plan["vault"]["fixtures"]:
        assert f"{PINNED}/{f['file']}" in lock["files"]


def test_verifier_replacement_as_measured() -> None:
    s = steps()
    life = load("records", "analysis.json")["lifecycle"]
    # authorized transitions on the main line: another deployment of the same code, then the other code named at birth
    main = [x for x in life["replacements"] if not x["trial"] and x["closure"] == "va"]
    assert [(x["verifier"], x["verifierGeneration"], x["sameCode"]) for x in main] == [
        (["v0", "v1"], ["0", "1"], True),
        (["v1", "w0"], ["1", "2"], False),
    ]
    # credential continuity: the key never changes; the handle is kept in one and changed in the other
    assert all(x["keyUnchanged"] and x["whole"] for x in life["replacements"]) and len(life["replacements"]) == 11
    assert [x["handleChanged"] for x in main] == [False, True] and main[1]["handle"] == ["c0", "c0r"]
    assert s["va:a1-replacement-key-changed-unsigned"]["outcome"] == "KeyChanged"
    # each signature is needed, and each is refused by the party that checks it
    for step, want in (
        ("a1-replacement-classical-only", "PqRejected"),
        ("a1-replacement-without-continuity", "IncomingPqRejected"),
        ("a1-replacement-without-ecdsa", "BadSignature"),
        ("a1-replacement-authorization-as-continuity", "IncomingPqRejected"),
        ("a1-continuity-signed-for-another-deployment", "IncomingPqRejected"),
        ("a1-replacement-signed-for-another-vault", "PqRejected"),
    ):
        assert s[f"va:{step}"]["outcome"] == want
    # eligible code that does not answer true cannot be moved to: the continuity check is the incoming verifier's
    assert s["vd:d0-replacement-by-eligible-code-that-reverts"]["outcome"] == "IncomingPqRejected"
    assert s["ve:e0-replacement-by-eligible-code-that-answers-false"]["outcome"] == "IncomingPqRejected"
    # eligibility is of code and is read before any signature; retirement is of an address
    for step in ("a1-replacement-by-accept-everything-unsigned", "a1-replacement-by-dead-code", "a1-replacement-by-an-unnamed-build"):
        assert (s[f"va:{step}"]["outcome"], s[f"va:{step}"]["decided"]) == ("VerifierNotAdmissible", "before any signature")
    for step in (
        "a2-return-to-the-first-verifier",
        "a2-return-to-the-first-verifier-unsigned",
        "a4-return-to-the-first-verifier",
        "a4-return-to-the-second-verifier",
    ):
        assert s[f"va:{step}"]["outcome"] == "VerifierRetired"
    assert s["va:a4-replacement-by-the-first-code-at-a-new-address"]["outcome"] == "ACCEPT"
    # what was signed under the superseded verifier: refused whole for its ECDSA leg, and by the verifier for the other
    assert (s["va:a2-earlier-spend-sent-again"]["outcome"], s["va:a2-earlier-spend-sent-again"]["decided"]) == (
        "BadSignature",
        "at an ECDSA signature",
    )
    fresh = s["va:a2-earlier-pq-signature-with-a-fresh-ecdsa"]
    assert (fresh["outcome"], fresh["decided"]) == ("PqRejected", "at an ML-DSA-65 signature, asked of v1")
    # the same of a replacement signed in full before the replacement, for the nonce current after it
    again = s["va:a2-earlier-replacement-sent-again"]
    assert (again["outcome"], again["decided"]) == ("BadSignature", "at an ECDSA signature")
    assert s["va:a2-earlier-replacement-pq-with-a-fresh-ecdsa"]["outcome"] == "PqRejected"
    # what is kept is good: the very bytes refused after the change were accepted before it, in three vaults
    world = {f"{m['closure']}:{m['id']}": m for m in load("records", "world.json")["transitions"]}
    for before, after in (
        ("va:a1-earlier-spend-sent-again", "va:a2-earlier-spend-sent-again"),
        ("ra:b1-earlier-spend-sent-again", "ra:b12-earlier-spend-sent-again"),
        ("vt:t0-spend-kept", "vt:t1-earlier-spend-sent-again"),
    ):
        assert (s[before]["outcome"], s[after]["outcome"]) == ("ACCEPT", "BadSignature"), before
        assert world[before]["storageUnchanged"] is False and world[after]["storageUnchanged"] is True
    # the refusal of a superseded ML-DSA-65 signature is the verifier's: accept-everything code does not give it
    assert s["vt:t1-earlier-pq-signature-with-a-fresh-ecdsa"]["outcome"] == "ACCEPT"
    assert s["vt:t1-earlier-pq-signature-with-a-fresh-ecdsa"]["verifierAnswers"] == "true"
    # a verifier that does not answer strands the vault of this closure
    for vault, step in (("vs", "s0"), ("vf", "f0")):
        assert s[f"{vault}:{step}-spend"]["outcome"] == s[f"{vault}:{step}-replacement-to-a-working-verifier"]["outcome"] == "PqRejected"


def test_verifier_independent_recovery_as_measured() -> None:
    s = steps()
    life = load("records", "analysis.json")["lifecycle"]
    # the path is shut while the verifier in place answers, and opens when the same verifier stops
    assert s["ra:b1-replacing-initiation-unsigned"]["outcome"] == "VerifierAvailable"
    assert s["ra:b1-probe-with-a-million-gas"]["outcome"] == s["ra:b1-probe-with-three-million-gas"]["outcome"] == "ProbeUnderfunded"
    # under gas limits that certainly fund the probe the verifier is read as available; the band between is not tried
    for limit in ("3600000", "5000000", "9000000"):
        assert (s[f"ra:b1-probe-with-{limit}-gas"]["outcome"], s[f"ra:b1-probe-with-{limit}-gas"]["gasLimit"]) == (
            "VerifierAvailable",
            limit,
        )
    assert s["ra:b2-probe-with-a-million-gas"]["outcome"] == "ProbeUnderfunded"
    # what the verifier in place is, read by the probe: accept-everything code is available, code that answers false is not
    assert (s["rt:u0-replacing-initiation"]["outcome"], s["rt:u0-spend-with-ecdsa-alone"]["outcome"]) == ("VerifierAvailable", "ACCEPT")
    assert (s["rf:f0-replacing-initiation"]["outcome"], s["rf:f0-spend"]["outcome"]) == ("ACCEPT", "PqRejected")
    assert (s["ra:b2-spend"]["outcome"], s["ra:b2-ordinary-initiation"]["outcome"], s["ra:b3"]["outcome"]) == (
        "PqRejected",
        "GuardianPqRejected(0)",
        "ACCEPT",
    )
    # an eligible replacement must be available: code that was named, and that passes both known answers
    assert s["rn:n0-replacement-by-a-working-verifier"]["outcome"] == "VerifierNotEligible"
    assert (
        s["rn:n0-replacement-by-the-dead-code-again"]["outcome"]
        == s["ra:b2-replacement-by-eligible-code-that-does-not-answer"]["outcome"]
        == "VerifierFailsKnownAnswers"
    )
    # accept-everything code named at birth passes the first known answer and fails the second
    assert s["ry:y0-replacement-by-accept-everything-code-named-at-birth"]["outcome"] == "VerifierFailsKnownAnswers"
    assert (
        s["ra:b2-replacement-by-dead-code"]["outcome"] == "VerifierNotEligible" and s["ra:b2-the-same-seat-twice"]["outcome"] == "BadSeats"
    )
    # a named replacement that stops answering before maturity installs nothing until it answers again
    assert s["rs:s3-execution-while-the-named-replacement-does-not-answer"]["outcome"] == "IncomingPqRejected"
    assert s["rs:s5"]["outcome"] == s["rs:s5-spend"]["outcome"] == "ACCEPT"
    # the window of a request: one second either side of each boundary
    for step, want in (
        ("b3-execution-one-second-early", "TooEarly"),
        ("b3-execution-at-maturity", "ACCEPT"),
        ("b3-execution-in-the-last-second", "ACCEPT"),
        ("b3-execution-at-expiry", "RecoveryExpired"),
    ):
        assert s[f"ra:{step}"]["outcome"] == want
    assert int(s["ra:b3-execution-at-maturity"]["at"]) - int(s["ra:b3-execution-one-second-early"]["at"]) == 1
    assert int(s["ra:b3-execution-at-expiry"]["at"]) - int(s["ra:b3-execution-in-the-last-second"]["at"]) == 1
    assert (s["ra:b3-initiation-in-the-last-live-second"]["outcome"], s["ra:b3-initiation-at-expiry"]["outcome"]) == (
        "RecoveryLive",
        "ACCEPT",
    )
    # cancellation: the credential's needs no verifier and is counted; the guardians' needs the verifier in place
    assert (s["ra:b3-classical-cancellation-while-unavailable"]["outcome"], s["ra:b3-quorum-withdrawal-while-unavailable"]["outcome"]) == (
        "ACCEPT",
        "GuardianPqRejected(0)",
    )
    assert s["ra:b11-third-classical-cancellation"]["outcome"] == s["ra:b11-count-before-the-nonce"]["outcome"] == "ChallengeExhausted"
    counted = [(x["id"], x["count"], x["seconds"]) for x in life["classicalCancellations"] if not x["trial"]]
    assert counted == [("b8", "1", "100"), ("b10", "2", "200")]
    # the verifier answers again while the request is pending
    assert all(
        s[f"ra:{x}"]["verifierAnswers"] == "verifies"
        for x in ("b4-spend", "b4-quorum-withdrawal", "b4-second-replacing-initiation", "b4-execution-with-the-verifier-answering")
    )
    assert (s["ra:b4-spend"]["outcome"], s["ra:b4-quorum-withdrawal"]["outcome"], s["ra:b4-classical-cancellation"]["outcome"]) == (
        "ACCEPT",
        "ACCEPT",
        "ACCEPT",
    )
    assert s["ra:b4-second-replacing-initiation"]["outcome"] == s["ra:b3-second-replacing-initiation"]["outcome"] == "RecoveryLive"
    assert s["ra:b4-execution-with-the-verifier-answering"]["outcome"] == "ACCEPT"
    assert s["ra:b5-replacing-initiation-after-the-withdrawal"]["outcome"] == "VerifierAvailable"
    # the verifier answers again with the credential's count spent: its cancellation is refused, the guardians'
    # withdrawal is accepted, and the request executes
    assert all(
        s[f"ra:b11a-{x}"]["verifierAnswers"] == "verifies" for x in ("classical-cancellation-with-the-count-spent", "quorum-withdrawal")
    )
    assert (
        s["ra:b11a-classical-cancellation-with-the-count-spent"]["outcome"],
        s["ra:b11a-quorum-withdrawal"]["outcome"],
        s["ra:b11a-execution-with-the-count-spent"]["outcome"],
    ) == ("ChallengeExhausted", "ACCEPT", "ACCEPT")
    # a cancellation signed for an earlier request is refused against a later one
    assert s["ra:b7-earlier-cancellation-sent-again"]["outcome"] == "BadSignature"
    # approvals by guardians who kept their seats, made before the installation: refused after it, both ways
    assert s["ra:b12-earlier-approvals-sent-again"]["outcome"] == "BadGuardianSignature(0)"
    assert s["ra:b12-earlier-approvals-with-fresh-ecdsa"]["outcome"] == "GuardianPqRejected(0)"
    assert s["rb:d0-approvals-signed-for-another-vault"]["outcome"] == "GuardianPqRejected(0)"
    # installation: whole, of both kinds, with the verifier in place answering and not
    done = life["installations"]
    assert len(done) == 10 and all(x["whole"] for x in done) and sum(1 for x in done if x["replacesVerifier"]) == 8
    assert {x["verifierInPlaceAnswered"] for x in done if x["replacesVerifier"]} == {"verifies", "reverts"}
    b12 = next(x for x in done if x["id"] == "b12")
    assert (b12["credential"], b12["credentialGeneration"], b12["verifier"], b12["verifierGeneration"], b12["retired"]) == (
        ["c0", "c1"],
        ["0", "1"],
        ["sw", "v1"],
        ["0", "1"],
        ["sw"],
    )
    b15 = next(x for x in done if x["id"] == "b15")
    assert (b15["replacesVerifier"], b15["credential"], b15["verifier"], b15["verifierGeneration"], b15["retired"]) == (
        False,
        ["c1", "c2"],
        ["v1", "v1"],
        ["1", "1"],
        [],
    )
    # the first credential, superseded two recoveries earlier, installed again
    b18 = next(x for x in done if x["id"] == "b18")
    assert (b18["replacesVerifier"], b18["credential"], b18["credentialGeneration"]) == (False, ["c2", "c0"], ["2", "3"])
    assert life["executionsRefused"] == "15"
    refused = [r for r in life["steps"] if r["callAct"] == "executeRecovery" and r["outcome"] != "ACCEPT"]
    assert len(refused) == 15 and all(r["stateHolds"] and r["storageUnchanged"] for r in refused)
    # what each of the things named at birth decides, each in a vault of its own
    assert s["rp:p0-spend"]["outcome"] == s["rp:p0-replacing-initiation-under-a-working-verifier"]["outcome"] == "ACCEPT"
    assert (s["rk:k0-spend"]["outcome"], s["rk:k0-replacing-initiation-with-the-committed-answer"]["outcome"]) == (
        "ACCEPT",
        "VerifierFailsKnownAnswers",
    )
    plan = load("inputs", "plan.json")
    assert next(c for c in plan["closures"] if c["id"] == "rk")["knownAnswer"] == "another"
    assert s["rw:w1-execution-ecdsa-by-another"]["outcome"] == "BadIncomingSignature"
    # each of the six kinds of call the sources make hybrid, sent without its ML-DSA-65 signature under a build
    for step, want in (
        ("vt:t0-spend-with-ecdsa-alone", "PqRejected"),
        ("va:a1-replacement-classical-only", "PqRejected"),
        ("ra:b1-ordinary-initiation-classical-only", "GuardianPqRejected(0)"),
        ("ra:b2-approvals-classical-only", "GuardianPqRejected(0)"),
        ("ra:b4-quorum-withdrawal-classical-only", "GuardianPqRejected(0)"),
        ("ra:b3-execution-classical-only", "IncomingPqRejected"),
    ):
        assert s[step]["outcome"] == want, step
    assert s["rw:w0-initiation-with-ecdsa-alone"]["outcome"] == s["rw:w1-execution-with-ecdsa-alone"]["outcome"] == "ACCEPT"
    assert s["rx:x0-the-same-with-ecdsa-alone"]["outcome"] == "VerifierAvailable"
    assert (s["vt:t0-spend-with-ecdsa-alone"]["outcome"], s["vt:t1-spend-with-ecdsa-alone"]["outcome"]) == ("PqRejected", "ACCEPT")


def test_the_order_of_checks_is_shown_by_calls_with_two_faults_and_says_where_each_is_decided() -> None:
    s = steps()
    before = [
        ("ra:b2-deadline-before-the-nonce", "Expired"),
        ("ra:b3-deadline-before-the-live-request", "Expired"),
        ("ra:b3-live-request-before-the-nonce", "RecoveryLive"),
        ("ra:b2-nonce-before-the-seats", "BadNonce"),
        ("ra:b2-seats-before-the-parties", "BadSeats"),
        ("ra:b2-parties-before-the-verifier", "SameCredential"),
        ("ra:b2-verifier-before-the-known-answer", "VerifierNotEligible"),
        ("ra:b12-return-to-the-retired-verifier", "VerifierRetired"),
        ("va:a1-deadline-before-the-nonce", "Expired"),
        ("va:a1-nonce-before-the-verifier", "BadNonce"),
        ("va:a1-admissibility-before-the-key", "VerifierNotAdmissible"),
        ("va:a1-replacement-key-changed-unsigned", "KeyChanged"),
    ]
    for step, want in before:
        assert (s[step]["outcome"], s[step]["decided"]) == (want, lc.BEFORE), step
    # the known answer is a signature, though no party's: what is decided at it comes before any party's signature
    # and is not said to come before any signature
    at_the_known_answer = [
        ("ra:b2-known-answer-before-the-probe", "BadKnownAnswer"),
        ("ra:b1-probe-with-a-million-gas", "ProbeUnderfunded"),
        ("ra:b1-replacing-initiation-unsigned", "VerifierAvailable"),
        ("ra:b1-availability-before-the-incoming-answers", "VerifierAvailable"),
        ("rx:x0-the-same-with-ecdsa-alone", "VerifierAvailable"),
        ("ra:b2-replacement-by-eligible-code-that-does-not-answer-unsigned", "VerifierFailsKnownAnswers"),
    ]
    for step, want in at_the_known_answer:
        assert (s[step]["outcome"], s[step]["decided"]) == (want, lc.AT_THE_KNOWN_ANSWER), step


def test_every_case_has_the_same_answer_at_every_supported_deployment() -> None:
    io = load("records", "analysis.json")["interoperability"]
    assert (io["first"], io["others"], io["cases"], io["validCases"], io["sameGasEverywhere"]) == (
        "v0",
        ["v1", "w0", "x0"],
        "2432",
        "152",
        True,
    )
    for d in io["others"]:
        assert io["perDeployment"][d] == {
            "cases": "2432",
            "sameOutcome": "2432",
            "sameDetail": "2432",
            "sameGas": "2432",
            "validAccepted": "152",
            "invalidAccepted": "0",
        }
        assert io["battery"][d] == {"cases": "221", "sameOutcome": "221", "sameDetail": "221", "sameGas": "221"}
    assert io["handlesPublishedAgain"] == {
        "c0r": {"of": "c0", "publishedAt": "w0", "validCases": "50", "acceptedAt": dict.fromkeys(["v0", "v1", "w0", "x0"], "50")}
    }
    # read again from the measurement itself: every row carries an answer of each other deployment
    rows = load("records", "evm", "verdicts.json")["verdicts"]
    assert len(rows) == 2432 and all(set(r["deployments"]) == {"v1", "w0", "x0"} for r in rows)
    assert all(r["deployments"][d]["outcome"] == r["evm"]["outcome"] for r in rows for d in r["deployments"])
    assert sum(1 for r in rows if "republished" in r) == 50


def test_every_boundary_and_discrepancy_holds_and_every_quotation_is_in_the_pinned_sources() -> None:
    plan = load("inputs", "plan.json")
    world = load("records", "world.json")
    life = load("records", "analysis.json")["lifecycle"]
    found = {q["id"]: q for q in world["statements"]}
    assert [q["id"] for q in world["statements"]] == [q["id"] for q in plan["statements"]] and len(found) == 30
    assert all(q["found"] is True and "statedAbsent" not in q for q in found.values())
    lock = load("inputs", "g2v02-vault.lock.json")
    assert all(f"{PINNED}/{q['file']}" in lock["files"] for q in plan["statements"])
    assert [b["id"] for b in life["boundaries"]] == [f"TB-{n}" for n in range(1, 11)] and all(b["holds"] for b in life["boundaries"])
    assert [d["id"] for d in life["discrepancies"]] == ["L-1", "L-2", "L-3", "L-4"] and all(d["holds"] for d in life["discrepancies"])
    assert [d["kind"] for d in life["discrepancies"]] == ["Documentation", "Documentation", "Open decision", "Open decision"]
    # each thing a property can rest on is named by some row, and each row by some step that was made
    rests = {x for b in life["boundaries"] for x in b["dependsOn"]}
    assert rests == {"genesis configuration", "verifier correctness", "verifier availability"}
    assert all(b["steps"] and all(x["holds"] for x in b["steps"]) for b in life["boundaries"])
    # the record's table of what each property rests on is the plan's
    record = RECORD.read_text(encoding="ascii")
    # a cell says "yes" where a vault or a call was varied in that respect and the property changed with it, "read"
    # where the sources state it and nothing here varied it, and "not shown" elsewhere: the table asserts no
    # independence
    cells = {"yes", "read", "not shown"}
    rows = [
        r
        for r in (ln.split("|") for ln in record.splitlines() if ln.startswith("| "))
        if len(r) == 7 and {c.strip() for c in r[2:5]} <= cells
    ]
    assert len(rows) == 10 and "| no |" not in record
    for row, b in zip(rows, plan["boundaries"], strict=True):
        assert row[1].strip() == b["property"], b["id"]
        three = ("genesis configuration", "verifier correctness", "verifier availability")
        for word, field in (("yes", "dependsOn"), ("read", "read")):
            said = [name for name, cell in zip(three, row[2:5], strict=True) if cell.strip() == word]
            assert sorted(said) == sorted(b.get(field, [])), (b["id"], word)
    assert [b["id"] for b in plan["boundaries"] if b.get("read")] == ["TB-9"] and plan["boundaries"][8]["dependsOn"] == []


def test_the_controls_stopped_the_runner_where_declared() -> None:
    controls = load("verification", "lifecycle-controls.json")
    assert controls["allAsDeclared"] is True and len(controls["controls"]) == 5
    by = {c["control"]: c for c in controls["controls"]}
    for c in by.values():
        assert (
            c["asDeclared"] is True and c["stopped"] is True and c["wroteAWorldRecord"] is False and c["stoppedWith"] == c["mustStopWith"]
        )
    # the two that expect what a sentence of a pinned document can be read to say stopped with what the plan expects
    readme = by["a-second-replacing-initiation-while-a-request-is-pending-expected-as-available"]
    assert (readme["expects"], readme["stoppedWith"]) == ("VerifierAvailable", "RecoveryLive")
    known = by["an-invalid-known-answer-expected-to-open-the-path"]
    assert (known["expects"], known["stoppedWith"]) == ("ACCEPT", "VerifierFailsKnownAnswers")
    assert controls["commit"] == load("verification", "reproduction.json")["commit"]


def test_the_pinned_commit_describes_the_closures_of_all_three_pull_requests() -> None:
    plan = load("inputs", "plan.json")
    assert {c["commit"] for c in plan["vault"]["commits"].values()} == {PINNED}
    stack = load("inputs", "environment.json")["pullRequests"]
    assert stack["pinnedCommit"] == PINNED == stack["pullRequestHeads"]["267"] and set(stack["pullRequestHeads"]) == {"264", "266", "267"}
    assert stack["theReplacementClosureIsTheSameTreeAtAllThree"] is True and stack["theVerifierSourcesAreTheSameTreeAtAllThree"] is True
    assert stack["theRecoveryContractIsTheSameFileAt266And267"] is True and stack["theRecoveryClosureIsAbsentAt264"] is True
    # each pull request was moved once more after the pin, by a merge of the repository's main: the directory that
    # holds every file read is the same tree at each later head as at the head read
    assert set(stack["laterPullRequestHeads"]) == {"264", "266", "267"} and PINNED not in stack["laterPullRequestHeads"].values()
    assert stack["theKernelDirectoryIsTheSameTreeAtTheLaterHeadOfEachPullRequest"] is True
    kernel = stack["treeOfTheKernelDirectoryAtEachHead"]
    assert all(re.fullmatch(r"[0-9a-f]{40}", k["atTheHeadRead"]) and k["atTheHeadRead"] == k["atTheLaterHead"] for k in kernel.values())
    lock = load("inputs", "g2v02-vault.lock.json")
    assert all(k.split("/", 1)[1].startswith("prototype/vnext-kernel/") for k in lock["files"])
    trees = stack["treeOfEachDirectoryReadAtEachHead"]
    assert len(set(trees["the verifier replacement closure"].values())) == 1
    assert trees["the verifier-independent recovery closure"]["264"] == "absent"


def test_the_five_earlier_studies_were_reproduced_and_their_packages_are_as_sealed() -> None:
    replay = load("verification", "replay-of-the-earlier-studies.json")
    assert replay["allIdentical"] is True and set(replay["studies"]) == set(EARLIER) and len(EARLIER) == 5
    for name in EARLIER:
        study = replay["studies"][name]
        assert study["allIdentical"] is True and len(study["records"]) == 7 and all(r["identical"] for r in study["records"])
        package = Path(REPO, "evidence", name)
        assert study["sealedPackageIdentity"] == (package / "MANIFEST.wwip.identity.txt").read_text(encoding="ascii").split()[0]
        # every file of the earlier package is the file its own list names, and the list names every file
        listed = {}
        for ln in (package / "SHA512SUMS").read_text(encoding="ascii").splitlines():
            if ln.strip():
                digest, rel = ln.split(maxsplit=1)
                listed[rel.strip().lstrip("*")] = digest
        on_disk = {p.relative_to(package).as_posix() for p in package.rglob("*") if p.is_file()} - {
            "SHA512SUMS",
            "MANIFEST.wwip.identity.txt",
        }
        assert on_disk <= set(listed) | {"MANIFEST.wwip.json"}, name
        for rel, digest in listed.items():
            assert sha512(package / rel) == digest, f"{name}/{rel}"
    assert replay["commit"] == load("verification", "reproduction.json")["commit"]


def test_the_inputs_are_the_committed_plan_and_locks_and_the_records_belong_together() -> None:
    assert sha512(SEALED / "inputs" / "plan.json") == sha512(Path(REPO, "experiments", "g2v02", "plan.json"))
    for name in ("g2v02-vault.lock.json", "upstream.lock.json"):
        assert sha512(SEALED / "inputs" / name) == sha512(Path(REPO, "evm", name))
    env = load("records", "evm", "environment.json")
    a = load("records", "analysis.json")
    assert env["planSha512"] == a["inputs"]["planSha512"] == sha512(SEALED / "inputs" / "plan.json")
    assert env["vaultPins"]["lockSha512"] == sha512(SEALED / "inputs" / "g2v02-vault.lock.json")
    assert env["worldSha512"] == a["inputs"]["worldSha512"] == sha512(SEALED / "records" / "world.json")
    assert env["casesSha512"] == a["inputs"]["casesSha512"] == load("records", "cases-index.json")["fullCasesSha512"]
    for name, rel in (
        ("native", "native.json"),
        ("environment", "evm/environment.json"),
        ("verdicts", "evm/verdicts.json"),
        ("battery", "evm/battery.json"),
    ):
        assert a["inputs"][f"{name}Sha512"] == sha512(SEALED / "records" / rel)
    lock = load("inputs", "g2v02-vault.lock.json")
    plan = load("inputs", "plan.json")
    assert lock["commits"] == {"lifecycle": PINNED} == {n: c["commit"] for n, c in plan["vault"]["commits"].items()}
    assert env["vaultPins"]["commits"] == lock["commits"] and len(lock["files"]) == 28
    assert all(k.startswith(f"{PINNED}/") for k in lock["files"])


def test_the_verification_records_are_consistent() -> None:
    rep = load("verification", "reproduction.json")
    assert rep["allIdentical"] is True and len(rep["records"]) == 10
    assert all(r["identical"] and r["fileSha512Run1"] == r["fileSha512Run2"] for r in rep["records"])
    nc = load("verification", "negative-controls.json")
    assert nc["mutants"] == nc["killedByIntendedTest"] == str(len(nc["results"])) and int(nc["mutants"]) >= 196
    assert all(r["verdict"] == "KILLED" and r["intendedTest"] in r["failedTests"] for r in nc["results"])
    assert sum(1 for r in nc["results"] if r["file"].endswith("lifecycle.py")) >= 50
    tests = load("verification", "test-runs.json")
    assert rep["commit"] == nc["commit"] == tests["commit"] and re.fullmatch(r"[0-9a-f]{40}", rep["commit"])
    assert int(tests["passed"]) > 1200 and "failed" not in tests["summary"]


def test_the_tables_are_the_rendering_of_the_package_and_are_refused_when_it_does_not_hold(tmp_path: Path) -> None:
    tool = report_tool()
    assert tool.render(str(SEALED)) == RESULTS.read_text(encoding="ascii")
    # each of the three verdicts is its own, and the tables are refused without any one of them
    for name, path in (
        ("conformance", ("ok", "noNegativeAccepted")),
        ("lifecycle", ("lifecycleObserved", "everyInstallationIsWhole")),
        ("derived", ("lifecycleObserved", "everyOutcomeIsAsDerivedFromThePlanAlone")),
        ("deployments", ("interoperability", "checks", "everyCaseHasTheSameOutcomeAtEveryDeployment")),
    ):
        dst = tmp_path / name
        shutil.copytree(SEALED, dst)
        doc = json.loads((dst / "records" / "analysis.json").read_text(encoding="ascii"))
        node = doc
        for key in path[:-1]:
            node = node[key]
        node[path[-1]] = False
        (dst / "records" / "analysis.json").write_text(an.record_text(doc), encoding="ascii", newline="\n")
        with pytest.raises(SystemExit, match="does not hold"):
            tool.render(str(dst))
    dst = tmp_path / "altered"
    shutil.copytree(SEALED, dst)
    doc = json.loads((dst / "records" / "world.json").read_text(encoding="ascii"))
    doc["transitions"][0]["minedAt"] = "2050000002"
    (dst / "records" / "world.json").write_text(an.record_text(doc), encoding="ascii", newline="\n")
    with pytest.raises(SystemExit, match="not the record the analysis read"):
        tool.render(str(dst))
    dst = tmp_path / "plan"
    shutil.copytree(SEALED, dst)
    doc = json.loads((dst / "inputs" / "plan.json").read_text(encoding="ascii"))
    doc["closures"][0]["eligible"] = ["dead", "none"]
    (dst / "inputs" / "plan.json").write_text(json.dumps(doc), encoding="ascii", newline="\n")
    with pytest.raises(SystemExit, match="not the plan the analysis read"):
        tool.render(str(dst))


def test_the_record_quotes_the_identity_and_the_producing_commit() -> None:
    record = RECORD.read_text(encoding="ascii")
    identity = (SEALED / "MANIFEST.wwip.identity.txt").read_text(encoding="ascii").split()[0]
    commit = load("verification", "reproduction.json")["commit"]
    assert record.count(identity) == 2 and record.count(commit) == 2
    for placeholder in ("MANIFEST_IDENTITY", "PRODUCING_COMMIT", "REVIEW_SECTION", "SECOND_PASS"):
        assert placeholder not in record


TOKEN = re.compile(r"(?<![A-Za-z0-9_.,-])(?:\d{1,3}(?:,\d{3})+|\d{3,})(?![0-9A-Za-z])")
ALLOWED = {
    "204": "FIPS 204",
    "2026": "year",
    "264": "a pull request of the Vault repository",
    "266": "a pull request of the Vault repository",
    "267": "a pull request of the Vault repository",
    "179": "the calls of the draft the independent review read, before its findings were applied",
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


def test_the_handoff_keeps_measured_interoperability_apart_from_assurance() -> None:
    handoff = HANDOFF.read_text(encoding="ascii")
    assert PINNED in handoff
    assert "Information only" in handoff and "What must not be said" in handoff
    assert "end-to-end authorization assurance" in handoff and "measured interoperability" in handoff
    assert "not assurance of the implementation" in handoff and "does not assess intent" in handoff
    assert "no contract was changed" in handoff.lower()
    assert "no change to a contract is proposed" in handoff
    # every row is of one kind: a sentence to look at (A), a statement with what was measured of it (C), or a note (N)
    rows = [ln.split("|") for ln in handoff.splitlines() if ln.startswith("| V-")]
    assert all(r[1].strip()[2] == r[2].strip() and r[2].strip() in ("A", "C", "N") for r in rows)
    kinds = [r[2].strip() for r in rows]
    assert (kinds.count("A"), kinds.count("C"), kinds.count("N")) == (2, 15, 8)
    # the two rows to look at are the two documentation items of the sealed analysis, and each open decision of it
    # is named in a row of statements
    found = {d["id"]: d["kind"] for d in load("records", "analysis.json")["lifecycle"]["discrepancies"]}
    act = "\n".join("|".join(r) for r in rows if r[2].strip() == "A")
    assert all(i in act for i, k in found.items() if k == "Documentation")
    stated = "\n".join("|".join(r) for r in rows if r[2].strip() == "C")
    assert all(i in stated for i, k in found.items() if k == "Open decision")
