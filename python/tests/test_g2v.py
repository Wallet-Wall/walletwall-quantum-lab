"""Gen-2 verifier conformance 01: the rules, on synthetic inputs (nothing external, no EVM, no implementation run).

What a case is, how one party's answer is read, what a case shows when every party's answer is put side by side, and
what the battery replay must equal. The sealed package has its own tests (test_g2v_sealed.py).
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
from typing import Any

import pytest

from walletwall_quantum.g2v import analysis as an
from walletwall_quantum.g2v import cases as cs

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), os.pardir, os.pardir))


def plan() -> dict[str, Any]:
    with open(os.path.join(REPO, "experiments", "g2v01", "plan.json"), encoding="ascii") as fh:
        doc: dict[str, Any] = json.load(fh)
    return doc


def fake_world(p: dict[str, Any]) -> dict[str, Any]:
    """A world record with one message per profile and act, each the concatenation of made-up field values."""
    messages = []
    for prof in p["profiles"]:
        for act in p["acts"]:
            fields = [
                [name, hashlib.shake_256(f"{prof['id']}/{act['id']}/{name}".encode()).hexdigest(int(width))]
                for name, width in prof["layout"]
            ]
            message = "".join(v for _n, v in fields)
            messages.append(
                {
                    "id": f"{prof['id']}/{act['id']}",
                    "profile": prof["id"],
                    "act": act["id"],
                    "key": prof["signer"],
                    "context": prof["context"].encode("ascii").hex(),
                    "message": message,
                    "messageBytes": str(len(message) // 2),
                    "fields": fields,
                }
            )
    return {"messages": messages}


# ---------------------------------------------------------------------------------------------------- the plan


def test_every_layout_is_as_long_as_its_message_and_contexts_are_distinct() -> None:
    p = plan()
    assert [pr["id"] for pr in p["profiles"]] == [
        "spend-closure/spend",
        "credential-closure/spend",
        "credential-closure/rotate-outgoing",
        "credential-closure/rotate-incoming",
    ]
    for pr in p["profiles"]:
        off = cs.offsets(pr["layout"])
        last = pr["layout"][-1][0]
        assert off[last][0] + off[last][1] == int(pr["messageBytes"])
        assert 1 <= len(pr["context"]) <= 255
    assert len({pr["context"] for pr in p["profiles"]}) == len(p["profiles"])
    # the two roles of a rotation sign under different contexts, message types and keys
    out, inc = p["profiles"][2], p["profiles"][3]
    assert out["signer"] != inc["signer"] and out["typeString"] != inc["typeString"] and out["roleString"] != inc["roleString"]
    # one key holds no role, so that "another key" is never a credential
    assert {k["id"] for k in p["keys"]} - {pr["signer"] for pr in p["profiles"]} == {"K3"}


def test_offsets_refuse_a_repeated_field() -> None:
    assert cs.offsets([["a", "2"], ["b", "3"]]) == {"a": (0, 2), "b": (2, 3)}
    with pytest.raises(cs.G2vError):
        cs.offsets([["a", "2"], ["a", "3"]])


# ---------------------------------------------------------------------------------------------------- messages


def test_a_world_record_that_follows_the_plan_passes() -> None:
    p = plan()
    cs.check_messages(p, fake_world(p))


@pytest.mark.parametrize(
    "edit",
    [
        lambda w: w["messages"].pop(),
        lambda w: w["messages"].append(copy.deepcopy(w["messages"][0])),
        lambda w: w["messages"][0]["fields"].reverse(),
        lambda w: w["messages"][0]["fields"][0].__setitem__(1, "00"),
        lambda w: w["messages"][0].__setitem__("message", w["messages"][0]["message"][:-2] + "00"),
        lambda w: w["messages"][0].__setitem__("message", w["messages"][0]["message"] + "00"),
        lambda w: w["messages"][0].__setitem__("context", "00"),
        lambda w: w["messages"][0].__setitem__("key", "K3"),
        lambda w: w["messages"][0]["fields"][0].__setitem__(0, "renamed"),
    ],
)
def test_a_world_record_that_departs_from_the_plan_is_refused(edit: Any) -> None:
    p = plan()
    w = fake_world(p)
    if w["messages"][0]["message"].endswith("00"):  # keep the "last byte" edit a change
        w["messages"][0]["fields"][-1][1] = "11" * int(p["profiles"][0]["layout"][-1][1])
        w["messages"][0]["message"] = "".join(v for _n, v in w["messages"][0]["fields"])
    edit(w)
    with pytest.raises(cs.G2vError):
        cs.check_messages(p, w)


# ---------------------------------------------------------------------------------------------------- one party's answer


@pytest.mark.parametrize(
    ("got", "want"),
    [
        ({"status": "ok", "valid": True}, "accepted"),
        ({"status": "ok", "valid": False, "detail": "rejected"}, "rejected"),
        ({"status": "ok", "valid": False, "detail": "refused: exit 1: Error"}, "refused"),
        ({"status": "ok", "valid": False, "detail": "signature length"}, "refused"),
        ({"status": "error", "detail": "malformed operation: signature length"}, "refused"),
        ({"status": "error", "detail": "the library returned an error"}, "refused"),
        ({"status": "error", "detail": "malformed operation: unknown field"}, "harness-failure"),
        ({"status": "error", "detail": "adapter: bad DER"}, "harness-failure"),
        ({"status": "error", "detail": "the implementation panicked: index out of bounds"}, "aborted"),
        ({"status": "unsupported", "detail": "no such function"}, "unsupported"),
        ({"status": "ok"}, "harness-failure"),
        ({"status": "ok", "valid": "true"}, "harness-failure"),
        ({}, "harness-failure"),
    ],
)
def test_one_implementations_answer(got: dict[str, Any], want: str) -> None:
    assert cs.native_class(got) == want


# ---------------------------------------------------------------------------------------------------- negative cases


def material() -> dict[str, Any]:
    return {
        "otherKey": "K3",
        "otherKeySignature": b"k" * cs.SIG_BYTES,
        "digestSignature": b"d" * cs.SIG_BYTES,
        "otherActSignature": b"a" * cs.SIG_BYTES,
        "crossContexts": {"other/one": b"ctx-one", "other/two": b"ctx-two"},
        "crossSignatures": {"other/one": b"1" * cs.SIG_BYTES, "other/two": b"2" * cs.SIG_BYTES},
        "prehashSignature": b"p" * cs.SIG_BYTES,
        "internalSignature": b"i" * cs.SIG_BYTES,
    }


def base_of(profile: dict[str, Any]) -> dict[str, Any]:
    n = int(profile["messageBytes"])
    return {
        "key": profile["signer"],
        "message": bytes(range(256)) * 4,
        "context": profile["context"].encode("ascii"),
        "signature": bytes([7]) * cs.SIG_BYTES,
    } | {"message": (bytes(range(256)) * 4)[:n]}


def test_each_negative_case_is_one_stated_change_from_its_base() -> None:
    profile = plan()["profiles"][0]
    base = base_of(profile)
    got = cs.negatives(profile, base, material())
    ids = [c["id"] for c in got]
    assert len(set(ids)) == len(ids)
    assert len(got) == len(profile["layout"]) + 3 + 4 + 2 + 2 + 6 + 11
    for c in got:
        changed = [k for k in ("key", "message", "context", "signature") if c[k] != base[k]]
        assert len(changed) == 1, c["id"]
        assert c["expect"] == "REJECT" and c["family"] == "negative" and c["profile"] == profile["id"]
        assert c["id"].startswith(f"N/{profile['id']}/")
    by = {c["id"].rsplit("/", 1)[1]: c for c in got}
    # a field case changes exactly the last byte of that field, by one bit
    off = cs.offsets(profile["layout"])
    for name, (at, width) in off.items():
        m = by[f"FIELD-{name}"]["message"]
        diff = [i for i in range(len(m)) if m[i] != base["message"][i]]
        assert diff == [at + width - 1] and m[diff[0]] ^ base["message"][diff[0]] == 1
    assert by["SIG-SHORT"]["signature"] == base["signature"][:-1] and not by["SIG-SHORT"]["wellFormed"]
    assert by["SIG-LONG"]["signature"] == base["signature"] + b"\x00" and not by["SIG-LONG"]["wellFormed"]
    assert by["SIG-EMPTY"]["signature"] == b"" and not by["SIG-EMPTY"]["wellFormed"]
    assert by["SIG-HINT-COUNT"]["signature"][-1] == cs.OMEGA + 1
    assert by["SIG-Z-NORM"]["signature"][cs.CTILDE_BYTES : cs.CTILDE_BYTES + 2] == b"\xff\xff"
    assert by["KEY-ARGUMENT"]["key"] == "K3" and by["KEY-ARGUMENT"]["signature"] == base["signature"]
    assert by["OTHER-KEY"]["key"] == base["key"]
    assert by["CONTEXT-EMPTY"]["context"] == b"" and by["CONTEXT-EMPTY"]["wellFormed"]
    assert sum(1 for c in got if not c["wellFormed"]) == 3


def test_the_cases_a_plan_calls_for() -> None:
    p = plan()
    want = cs.expected_case_ids(p)
    assert len(want) == 219
    assert sum(1 for i in want if i.startswith("P/")) == 2 * len(p["acts"]) * len(p["profiles"])
    for profile in p["profiles"]:
        others = [q["id"] for q in p["profiles"] if q["id"] != profile["id"]]
        m = material() | {"crossContexts": dict.fromkeys(others, b"c"), "crossSignatures": dict.fromkeys(others, b"s" * cs.SIG_BYTES)}
        made = {c["id"] for c in cs.negatives(profile, base_of(profile), m)}
        assert made == {i for i in want if i.startswith(f"N/{profile['id']}/")}


def test_negatives_need_a_base_signature_of_the_right_length() -> None:
    profile = plan()["profiles"][0]
    base = base_of(profile) | {"signature": b"x" * (cs.SIG_BYTES - 1)}
    with pytest.raises(cs.G2vError):
        cs.negatives(profile, base, material())


def test_the_index_keeps_everything_but_the_byte_strings() -> None:
    doc = {
        "parameterSet": "ML-DSA-65",
        "worldSha512": "w",
        "cases": [
            {
                "id": "P/x",
                "family": "positive",
                "expect": "ACCEPT",
                "message": "0011",
                "context": "aa",
                "signature": "ff" * 3,
                "rnd": "00" * 32,
                "what": "w",
                "wellFormed": True,
            }
        ],
    }
    idx = cs.index(doc, "c" * 128)
    row = idx["cases"][0]
    assert row["messageBytes"] == 2 and row["messageSha512"] == hashlib.sha512(b"\x00\x11").hexdigest()
    assert row["signatureBytes"] == 3 and row["contextBytes"] == 1
    assert not {"message", "context", "signature", "rnd"} & set(row)
    assert idx["fullCasesSha512"] == "c" * 128 and row["id"] == "P/x" and row["wellFormed"] is True


# ---------------------------------------------------------------------------------------------------- what a case shows

ALL_REJECT = dict.fromkeys(an.PARTIES, "rejected")
ALL_ACCEPT = dict.fromkeys(an.PARTIES, "accepted")


def test_judging_a_case() -> None:
    assert an.judge("ACCEPT", ALL_ACCEPT)["ok"] is True
    assert an.judge("REJECT", ALL_REJECT) == {"ok": True, "falseAccept": [], "falseReject": [], "anomalies": [], "levelDifference": False}
    # a refusal agrees with a rejection in verdict and differs in level
    mixed = ALL_REJECT | {"evm": "refused", "openssl": "refused"}
    assert an.judge("REJECT", mixed) == {"ok": True, "falseAccept": [], "falseReject": [], "anomalies": [], "levelDifference": True}
    assert an.judge("REJECT", dict.fromkeys(an.PARTIES, "refused"))["levelDifference"] is False
    # one party accepting what must be rejected is a false acceptance, whoever it is
    for party in an.PARTIES:
        j = an.judge("REJECT", ALL_REJECT | {party: "accepted"})
        assert j["ok"] is False and j["falseAccept"] == [party] and j["levelDifference"] is False
    # a valid input rejected or refused is a false rejection
    for answer in ("rejected", "refused"):
        j = an.judge("ACCEPT", ALL_ACCEPT | {"evm": answer})
        assert j["ok"] is False and j["falseReject"] == ["evm"]
    # no answer is never a rejection
    for answer in ("unsupported", "aborted", "harness-failure", "no-verdict", "unexpected"):
        j = an.judge("REJECT", ALL_REJECT | {"evm": answer})
        assert j["ok"] is False and j["anomalies"] == ["evm"] and j["falseAccept"] == []
        assert an.judge("ACCEPT", ALL_ACCEPT | {"rustcrypto": answer})["ok"] is False
    with pytest.raises(an.AnalysisError):
        an.judge("MAYBE", ALL_ACCEPT)


def synthetic() -> tuple[list[dict[str, Any]], dict[str, Any], list[dict[str, Any]]]:
    """Two valid and three invalid cases of one profile, on which every party answers as it should."""
    cases = [
        {"id": "P/p/A1/deterministic", "family": "positive", "profile": "p", "expect": "ACCEPT", "what": "valid", "wellFormed": True},
        {"id": "P/p/A1/hedged", "family": "positive", "profile": "p", "expect": "ACCEPT", "what": "valid", "wellFormed": True},
        {"id": "N/p/FIELD-to", "family": "negative", "profile": "p", "expect": "REJECT", "what": "a bit", "wellFormed": True},
        {"id": "N/p/SIG-SHORT", "family": "negative", "profile": "p", "expect": "REJECT", "what": "short", "wellFormed": False},
        {"id": "N/q/SIG-SHORT", "family": "negative", "profile": "q", "expect": "REJECT", "what": "short", "wellFormed": False},
    ]
    opinions = {c["id"]: dict.fromkeys(an.NATIVE, "accepted" if c["family"] == "positive" else "rejected") for c in cases}
    for cid in ("N/p/SIG-SHORT", "N/q/SIG-SHORT"):
        opinions[cid]["rustcrypto"] = "refused"
    who = dict.fromkeys(an.NATIVE, "identical")
    native = {
        "implementations": list(an.NATIVE),
        "opinions": opinions,
        "signatures": {"P/p/A1/deterministic": who, "P/p/A1/hedged": who, "X/p/prehash": {"dilithium-py": "identical"}},
        "keygen": {"K1": who},
    }
    verdicts = []
    for c in cases:
        pos = c["family"] == "positive"
        row: dict[str, Any] = {
            "id": c["id"],
            "family": c["family"],
            "expect": c["expect"],
            "noble": "ACCEPT" if pos else "REJECT",
            "evm": {"outcome": "ACCEPT" if pos else "REJECT", "gas": "1700000" if pos else "50000", "detail": ""},
            "calldataBytes": "4164",
        }
        if pos:
            row["nobleSignatureEqual"] = True
            row["transaction"] = {
                "status": "0x1",
                "gasUsed": "1780000",
                "executionGas": "1700000",
                "calldataStandardGas": "80000",
                "calldataFloorGas": "90000",
                "floorBinds": False,
            }
        if c["id"].endswith("SIG-SHORT"):
            row["evm"] = {"outcome": "REVERT", "gas": "3788", "detail": "0x"}
        verdicts.append(row)
    return cases, native, verdicts


def test_conformance_on_answers_that_are_all_as_they_should_be() -> None:
    cases, native, verdicts = synthetic()
    c = an.conformance(cases, native, verdicts, {c["id"] for c in cases})
    assert c["summary"] == {
        "cases": 5,
        "positives": 2,
        "negatives": 3,
        "positivesAcceptedByEveryParty": 2,
        "negativesAcceptedByNoParty": 3,
        "negativesRejectedByEveryParty": 1,
        "negativesWithALevelDifference": 2,
        "falseAccepts": 0,
        "falseRejects": 0,
        "anomalies": 0,
        "malformedNegatives": 2,
        "wellFormedNegativesRefusedBySomeParty": 0,
    }
    assert c["verdictDisagreements"] == [] and c["anomalies"] == []
    # the same change with the same answers on two profiles is one line, naming both
    assert [(g["change"], g["profiles"]) for g in c["levelDifferences"]] == [("SIG-SHORT", ["p", "q"])]
    assert c["levelDifferences"][0]["classes"]["evm"] == "refused" and c["levelDifferences"][0]["classes"]["noble"] == "rejected"
    assert c["negativeAnswersByParty"]["evm"] == {"refused": 2, "rejected": 1}


def test_conformance_reports_what_is_wrong_and_who() -> None:
    cases, native, verdicts = synthetic()
    verdicts[2]["evm"]["outcome"] = "ACCEPT"  # the verifier accepts a changed message
    c = an.conformance(cases, native, verdicts, {c["id"] for c in cases})
    assert c["summary"]["falseAccepts"] == 1 and c["summary"]["negativesAcceptedByNoParty"] == 2
    assert [(t["id"], t["falseAccept"]) for t in c["verdictDisagreements"]] == [("N/p/FIELD-to", ["evm"])]

    cases, native, verdicts = synthetic()
    native["opinions"]["P/p/A1/hedged"]["openssl"] = "rejected"
    c = an.conformance(cases, native, verdicts, {c["id"] for c in cases})
    assert c["summary"]["falseRejects"] == 1 and c["summary"]["positivesAcceptedByEveryParty"] == 1

    cases, native, verdicts = synthetic()
    verdicts[2]["evm"]["outcome"] = "NO_VERDICT"  # out of gas is not a rejection
    c = an.conformance(cases, native, verdicts, {c["id"] for c in cases})
    assert c["summary"]["anomalies"] == 1 and c["summary"]["negativesRejectedByEveryParty"] == 0
    assert c["anomalies"][0]["anomalies"] == ["evm"]

    cases, native, verdicts = synthetic()
    native["opinions"]["N/p/FIELD-to"]["libcrux-avx2"] = "unsupported"
    assert an.conformance(cases, native, verdicts, {c["id"] for c in cases})["summary"]["anomalies"] == 1


@pytest.mark.parametrize(
    "edit",
    [
        lambda c, n, v: v.pop(),
        lambda c, n, v: n["opinions"].pop("N/p/FIELD-to"),
        lambda c, n, v: n["opinions"]["N/p/FIELD-to"].pop("openssl"),
        lambda c, n, v: v.append(copy.deepcopy(v[0])),
        lambda c, n, v: v[2].__setitem__("expect", "ACCEPT"),
        lambda c, n, v: v[2].__setitem__("family", "positive"),
        lambda c, n, v: v[2].__setitem__("noble", "MAYBE"),
        lambda c, n, v: v[2]["evm"].__setitem__("outcome", "KEY_REFUSED"),
        lambda c, n, v: [
            c.pop(0),
            c.pop(0),
            v.pop(0),
            v.pop(0),
            n["opinions"].pop("P/p/A1/deterministic"),
            n["opinions"].pop("P/p/A1/hedged"),
        ],
        lambda c, n, v: c.__setitem__(2, c[2] | {"id": "N/other/FIELD-to"}),
        # a case missing from every record alike is still missing from what the plan calls for
        lambda c, n, v: [c.pop(2), v.pop(2), n["opinions"].pop("N/p/FIELD-to")],
        # an answer obtained some other way than the forwarded call is no answer of this harness
        lambda c, n, v: v[2]["evm"].__setitem__("forwardedNoVerdict", True),
    ],
)
def test_records_that_do_not_belong_together_conclude_nothing(edit: Any) -> None:
    cases, native, verdicts = synthetic()
    expected = {c["id"] for c in cases}
    edit(cases, native, verdicts)
    with pytest.raises(an.AnalysisError):
        an.conformance(cases, native, verdicts, expected)


def test_signatures_must_be_the_same_bytes_from_all_six_and_from_noble() -> None:
    cases, native, verdicts = synthetic()
    s = an.signatures(cases, native, verdicts)
    assert (s["positives"], s["identicalFromAllSix"], s["nobleEqual"]) == (2, 2, 2)
    assert list(s["optionalConstructions"]) == ["X/p/prehash"]
    native["signatures"]["P/p/A1/hedged"] = dict.fromkeys(an.NATIVE[:-1], "identical") | {an.NATIVE[-1]: "unsupported"}
    verdicts[0]["nobleSignatureEqual"] = False
    s = an.signatures(cases, native, verdicts)
    assert (s["identicalFromAllSix"], s["nobleEqual"]) == (1, 1)
    del verdicts[1]["nobleSignatureEqual"]
    assert an.signatures(cases, native, verdicts)["nobleEqual"] == 0


def test_keygen_needs_every_implementation() -> None:
    world = {"keys": [{"id": "K1", "pkSha512": "x"}]}
    who = dict.fromkeys(an.NATIVE, "identical")
    assert an.keygen(world, {"keygen": {"K1": who}})["everyKeyFromAllSix"] is True
    assert an.keygen(world, {"keygen": {"K1": who | {"openssl": "unsupported"}}})["everyKeyFromAllSix"] is False
    assert an.keygen(world, {"keygen": {}})["everyKeyFromAllSix"] is False
    assert an.keygen({"keys": []}, {"keygen": {}})["everyKeyFromAllSix"] is False


def test_messages_report_a_length_the_source_states_wrongly() -> None:
    p = plan()
    m = an.messages(p, fake_world(p))
    assert [r["messageBytes"] for r in m["profiles"]] == [436, 444, 496, 496]
    assert m["statedLengthsThatDoNotHold"] == [
        "credential-closure/spend",
        "credential-closure/rotate-outgoing",
        "credential-closure/rotate-incoming",
    ]
    assert m["profiles"][0]["statedLengthHolds"] is True and m["profiles"][0]["source"] == "published"


# ---------------------------------------------------------------------------------------------------- the battery replay


def battery_inputs() -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    emc = {
        "cases": [
            {"id": "A65-1", "parameterSet": "ML-DSA-65", "expected": "valid", "source": "acvp"},
            {"id": "W65-1", "parameterSet": "ML-DSA-65", "expected": "invalid", "source": "wycheproof"},
            {"id": "W65-2", "parameterSet": "ML-DSA-65", "expected": "invalid", "source": "wycheproof"},
            {"id": "W87-1", "parameterSet": "ML-DSA-87", "expected": "valid", "source": "wycheproof"},
        ]
    }
    rows = {
        "A65-1": ("ACCEPT", "true", "1500000"),
        "W65-1": ("REJECT", "false", "60000"),
        "W65-2": ("KEY_REFUSED", "the vendor key preparation refused this key", "0"),
    }
    replay = {
        "keys": [{"prepared": True}, {"prepared": False}],
        "cases": [{"id": i, "noble": "ACCEPT", "evm": {"outcome": o, "detail": d, "gas": g}} for i, (o, d, g) in rows.items()],
    }
    baseline = {
        "verdicts": [
            {
                "id": i,
                "parameterSet": "ML-DSA-65",
                "entries": {
                    "zknox-65-code": {"outcome": o, "detail": d, "gas": g},
                    "other": {"outcome": "REJECT", "detail": "false", "gas": "1"},
                },
            }
            for i, (o, d, g) in rows.items()
        ]
    }
    baseline["verdicts"].append(
        {"id": "W87-1", "parameterSet": "ML-DSA-87", "entries": {"zknox-87-calldata": {"outcome": "ACCEPT", "detail": "true", "gas": "9"}}}
    )
    return emc, replay, baseline


def test_a_replay_equal_to_the_baseline() -> None:
    b = an.battery(*battery_inputs(), "zknox-65-code")
    assert (b["cases"], b["sameOutcome"], b["sameDetail"], b["sameGas"], b["differences"]) == (3, 3, 3, 3, [])
    assert b["classes"] == {"accepted-valid": 1, "refused-invalid": 1, "rejected-invalid": 1}
    assert (b["falseAccepts"], b["falseRejects"], b["noVerdicts"], b["keysPrepared"], b["keysRefused"]) == (0, 0, 0, 1, 1)
    assert b["bySource"] == {"acvp": {"accepted-valid": 1}, "wycheproof": {"refused-invalid": 1, "rejected-invalid": 1}}
    # a case whose key the vendor's preparation refused never reached the verifier, and is counted apart
    assert (b["putToTheVerifier"], b["keyRefusedCases"]) == (2, 1)
    assert b["outcomes"] == {"ACCEPT": 1, "KEY_REFUSED": 1, "REJECT": 1}
    assert b["invalidCasesVerifierBesideNoble"] == {"KEY_REFUSED | ACCEPT": 1, "REJECT | ACCEPT": 1}


def test_a_replay_that_differs_from_the_baseline_says_where() -> None:
    emc, replay, baseline = battery_inputs()
    replay["cases"][1]["evm"]["gas"] = "60001"
    b = an.battery(emc, replay, baseline, "zknox-65-code")
    assert (b["sameOutcome"], b["sameGas"]) == (3, 2) and [d["id"] for d in b["differences"]] == ["W65-1"]
    emc, replay, baseline = battery_inputs()
    replay["cases"][1]["evm"]["outcome"] = "ACCEPT"
    b = an.battery(emc, replay, baseline, "zknox-65-code")
    assert b["falseAccepts"] == 1 and b["sameOutcome"] == 2
    emc, replay, baseline = battery_inputs()
    replay["cases"][0]["evm"]["outcome"] = "REVERT"
    assert an.battery(emc, replay, baseline, "zknox-65-code")["falseRejects"] == 1


@pytest.mark.parametrize(
    "edit",
    [
        lambda e, r, b: r["cases"].pop(),
        lambda e, r, b: b["verdicts"].pop(0),
        lambda e, r, b: e["cases"].pop(0),
        lambda e, r, b: r["cases"].append(copy.deepcopy(r["cases"][0])),
        lambda e, r, b: [e["cases"].clear(), r["cases"].clear(), b["verdicts"].clear()],
    ],
)
def test_a_replay_about_other_cases_concludes_nothing(edit: Any) -> None:
    emc, replay, baseline = battery_inputs()
    edit(emc, replay, baseline)
    with pytest.raises(an.AnalysisError):
        an.battery(emc, replay, baseline, "zknox-65-code")


def test_a_cost_is_kept_only_beside_an_accepted_signature() -> None:
    cases, native, verdicts = synthetic()
    p = {"profiles": [{"id": "p", "messageBytes": "436", "context": "c" * 46}]}
    world = {
        "keys": [{"setKeyGas": "8710000", "expandedKeyBytes": "40320"}],
        "deployments": [{"id": "verifier", "deployGas": "5", "runtimeBytes": "24272"}],
        "closures": {},
    }
    table = an.conformance(cases, native, verdicts, {c["id"] for c in cases})["table"]
    c = an.costs(p, world, table, verdicts)
    assert c["profiles"][0]["forwardedGas"] == {"n": 2, "min": 1700000, "max": 1700000, "mean": 1700000}
    assert c["negatives"] == {
        "rejected": {"n": 1, "min": 50000, "max": 50000, "mean": 50000},
        "refused": {"n": 2, "min": 3788, "max": 3788, "mean": 3788},
    }
    verdicts[0]["transaction"]["status"] = "0x0"
    with pytest.raises(an.AnalysisError):
        an.costs(p, world, table, verdicts)
    with pytest.raises(an.AnalysisError):
        an.stats([])


# ---------------------------------------------------------------------------------------------------- a version-2 plan


def guardian_plan() -> dict[str, Any]:
    with open(os.path.join(REPO, "experiments", "g2g01", "plan.json"), encoding="ascii") as fh:
        doc: dict[str, Any] = json.load(fh)
    return doc


def fake_world2(p: dict[str, Any]) -> dict[str, Any]:
    """Like fake_world, with a message only for the acts each profile has."""
    w = fake_world(p)
    keep = {f"{q['id']}/{a}" for q in p["profiles"] for a in cs.acts_of(p, q)}
    w["messages"] = [m for m in w["messages"] if m["id"] in keep]
    return w


def test_profiles_that_share_a_context_are_not_each_others_wrong_context() -> None:
    p = guardian_plan()
    own = {q["id"]: q["context"] for q in p["profiles"]}
    distinct = len(set(own.values()))
    assert distinct < len(own)  # seats share a context in this plan
    for pid, context in own.items():
        others = cs.other_contexts(p, pid)
        # one profile for each context that is not this profile's own, and never its own
        assert context not in {own[o] for o in others}
        assert len({own[o] for o in others}) == len(others) == distinct - 1
    # the three seats approving a recovery sign under one context: none is a wrong context for another
    seats = [q["id"] for q in p["profiles"] if q["id"].startswith("guardian/recover-approval/")]
    assert len(seats) == 3 and not set(seats) & set(cs.other_contexts(p, seats[1]))
    # in the first plan every context is its own, so nothing changes there
    first = plan()
    for q in first["profiles"]:
        assert cs.other_contexts(first, q["id"]) == [o["id"] for o in first["profiles"] if o["id"] != q["id"]]


def test_a_profile_has_a_message_for_every_act_unless_it_names_its_own() -> None:
    p = guardian_plan()
    every = [a["id"] for a in p["acts"]]
    single = [q for q in p["profiles"] if "acts" in q]
    assert [q["id"] for q in single] == ["recovery/recover-possession"] and cs.acts_of(p, single[0]) == ["A1"]
    assert all(cs.acts_of(p, q) == every for q in p["profiles"] if "acts" not in q)
    assert all(cs.acts_of(plan(), q) == [a["id"] for a in plan()["acts"]] for q in plan()["profiles"])
    cs.check_messages(p, fake_world2(p))
    # a message for an act the profile does not have, or none for one it has, is refused
    with pytest.raises(cs.G2vError):
        cs.check_messages(p, fake_world(p))
    w = fake_world2(p)
    w["messages"] = [m for m in w["messages"] if m["id"] != "recovery/recover-possession/A1"]
    with pytest.raises(cs.G2vError):
        cs.check_messages(p, w)


def test_the_cases_a_version_2_plan_calls_for() -> None:
    p = guardian_plan()
    want = cs.expected_case_ids(p)
    contexts = len({q["context"] for q in p["profiles"]})
    assert sum(1 for i in want if i.startswith("P/")) == 2 * sum(len(cs.acts_of(p, q)) for q in p["profiles"])
    for profile in p["profiles"]:
        pid = profile["id"]
        mine = {i for i in want if i.startswith(f"N/{pid}/")}
        # every other profile's signature, but only the contexts that are not this profile's own
        assert sum(1 for i in mine if "/SIGNATURE-OF-" in i) == len(p["profiles"]) - 1
        assert sum(1 for i in mine if "/CONTEXT-OF-" in i) == contexts - 1
        assert sum(1 for i in mine if "/FIELD-" in i) == len(profile["layout"])
        # another act's signature is a case exactly where the profile has another act
        one_act = len(cs.acts_of(p, profile)) == 1
        assert (f"N/{pid}/OTHER-ACT" in mine) is not one_act
        material_ = material() | {
            "crossContexts": dict.fromkeys(cs.other_contexts(p, pid), b"c"),
            "crossSignatures": dict.fromkeys([q["id"] for q in p["profiles"] if q["id"] != pid], b"s" * cs.SIG_BYTES),
        }
        if one_act:
            material_["otherActSignature"] = None
        assert {c["id"] for c in cs.negatives(profile, base_of(profile), material_)} == mine


def test_the_head_length_a_version_2_source_states_is_compared_with_the_layout() -> None:
    p = guardian_plan()
    m = an.messages(p, fake_world2(p))
    assert m["statedLengthsThatDoNotHold"] == []
    assert all(r["headBytes"] == r["headStatedInSource"] == 340 and r["statedLengthHolds"] for r in m["profiles"])
    assert [r["messageBytes"] for r in m["profiles"]] == [int(q["messageBytes"]) for q in p["profiles"]]
    p["closures"][0]["headStatedInSource"] = "320"
    m = an.messages(p, fake_world2(p))
    assert m["statedLengthsThatDoNotHold"] == [q["id"] for q in p["profiles"] if q["contract"] == p["closures"][0]["contract"]]
    # the first plan must state a length for every message: one that states none concludes nothing
    first = plan()
    del first["profiles"][0]["statedInSource"]
    with pytest.raises(KeyError):
        an.messages(first, fake_world(first))


def made_request(p: dict[str, Any]) -> dict[str, Any]:
    c = next(c for c in p["closures"] if "request" in c)
    r = c["request"]
    at = int(r["blockTimestamp"])
    executable = at + int(c["parameters"]["recoveryDelay"]["value"])
    return {
        c["id"]: {
            "function": r["function"],
            "minedAt": str(at),
            "executableAt": str(executable),
            "expiresAt": str(executable + int(c["parameters"]["recoveryExpiry"]["value"])),
            "nonce": r["nonce"],
            "deadline": r["deadline"],
        }
    }


def test_a_request_is_held_to_its_pinned_time_and_its_window_is_computed_again() -> None:
    p = guardian_plan()
    got = an.requests(p, {"requests": made_request(p)})
    assert got["everyRequestHolds"] is True and len(got["requests"]) == 1
    row = got["requests"][0]
    assert (row["pinnedBlockTime"], row["executableAt"], row["expiresAt"]) == (2100000000, 2100604800, 2101814400)
    for field, value in (
        ("minedAt", "2100000001"),
        ("executableAt", "2100604801"),
        ("expiresAt", "2101814399"),
        ("nonce", "1"),
        ("deadline", "1"),
        ("function", "other"),
    ):
        made = made_request(p)
        made["recovery"][field] = value
        assert an.requests(p, {"requests": made})["everyRequestHolds"] is False, field
    # a request the plan does not state, or a stated one that was not made, concludes nothing
    with pytest.raises(an.AnalysisError):
        an.requests(p, {"requests": {}})
    with pytest.raises(an.AnalysisError):
        an.requests(p, {"requests": made_request(p) | {"guardian": {}}})
    assert an.requests(plan(), {}) == {"requests": [], "everyRequestHolds": True}


# ---------------------------------------------------------------------------------------------------- a version-3 plan


def stateful_plan() -> dict[str, Any]:
    with open(os.path.join(REPO, "experiments", "g2s01", "plan.json"), encoding="ascii") as fh:
        doc: dict[str, Any] = json.load(fh)
    return doc


def made_steps(p: dict[str, Any]) -> list[dict[str, Any]]:
    """The transitions record of a run in which every step did what the plan expects."""
    out = []
    for n, c in enumerate(p["closures"]):
        cred = guard = 0
        request: dict[str, str] | None = None
        for s in c["script"]:
            row = {
                "closure": c["id"],
                "id": s["id"],
                "act": s["act"],
                "at": s["at"],
                "minedAt": s["at"],
                "blockNumber": 7,
                "expect": s["expect"],
            }
            row |= {"trial": s.get("trial", False), "outcome": s["expect"], "gasUsed": "100"}
            if not row["trial"]:
                cred += s["act"] in ("recover", "executeRecovery")
                guard += s["act"] == "rotateGuardians"
                if s["act"] == "initiateRecovery":
                    e = int(s["at"]) + int(c["parameters"]["recoveryDelay"]["value"])
                    x = e + int(c["parameters"]["recoveryExpiry"]["value"])
                    request = {
                        "requestNonce": s["nonce"],
                        "executableAt": str(e),
                        "expiresAt": str(x),
                        "boundGuardianGeneration": str(guard),
                    }
                if s["act"] in ("executeRecovery", "cancelRecoveryByQuorum"):
                    request = None
                reports: dict[str, Any] = {"credentialGeneration": str(cred), "guardianGeneration": str(guard)}
                if n == 1:
                    reports["request"] = dict(request) if request else None
                row["after"] = {"closureReports": reports}
            out.append(row)
    return out


def test_a_superseded_key_makes_two_cases_where_the_plan_names_one() -> None:
    p = stateful_plan()
    want = cs.expected_case_ids(p)
    named = [q for q in p["profiles"] if "superseded" in q]
    assert 0 < len(named) < len(p["profiles"])
    for profile in p["profiles"]:
        pid = profile["id"]
        has = "superseded" in profile
        assert (f"N/{pid}/SUPERSEDED-KEY-SIGNS" in want) is has and (f"N/{pid}/SUPERSEDED-KEY-ARGUMENT" in want) is has
        assert profile.get("superseded") != profile["signer"]
        material_ = material() | {
            "crossContexts": dict.fromkeys(cs.other_contexts(p, pid), b"c"),
            "crossSignatures": dict.fromkeys([q["id"] for q in p["profiles"] if q["id"] != pid], b"s" * cs.SIG_BYTES),
            "supersededKey": profile.get("superseded"),
            "supersededSignature": b"o" * cs.SIG_BYTES if has else None,
        }
        if len(cs.acts_of(p, profile)) == 1:
            material_["otherActSignature"] = None
        base = base_of(profile)
        made = {c["id"]: c for c in cs.negatives(profile, base, material_)}
        assert set(made) == {i for i in want if i.startswith(f"N/{pid}/")}
        if has:
            # the superseded key signs in place of the signer; and the signer's signature is checked against it
            assert made[f"N/{pid}/SUPERSEDED-KEY-SIGNS"]["key"] == base["key"]
            assert made[f"N/{pid}/SUPERSEDED-KEY-SIGNS"]["signature"] == b"o" * cs.SIG_BYTES
            assert made[f"N/{pid}/SUPERSEDED-KEY-ARGUMENT"]["key"] == profile["superseded"]
            assert made[f"N/{pid}/SUPERSEDED-KEY-ARGUMENT"]["signature"] == base["signature"]


def test_the_scripted_steps_of_the_committed_plan_as_derived() -> None:
    p = stateful_plan()
    t = an.transitions(p, {"transitions": made_steps(p)})
    assert t["everyStepAsExpected"] and t["everyTimingRuleHolds"] and t["generationsHold"]
    assert (t["mainLine"], t["trials"]) == (
        sum(1 for c in p["closures"] for s in c["script"] if not s.get("trial")),
        sum(1 for c in p["closures"] for s in c["script"] if s.get("trial")),
    )
    # every message function of both closures is read where its generation slots can be told apart
    assert t["everyMessageFunctionTellsTheSlotsApart"] and len(t["messageFunctions"]) == 11
    told = {(f["closure"], f["messageFunction"]): f["profilesThatTellTheSlotsApart"] for f in t["messageFunctions"]}
    assert all(told.values())
    # the two messages only the recovery closure has: told apart at the stage after the roster replaced itself twice
    assert told[("recovery", "recoveryPossessionMessage")] == ["recovery@r4b/recover-possession"]
    assert len(told[("recovery", "quorumCancelMessage")]) == 3
    by_id = {(r["closure"], r["id"]): r for r in t["steps"]}
    # the timing rules, derived from the plan's times alone
    assert by_id[("recovery", "r0-deadline-passed")]["timingRule"] == "Expired"
    assert by_id[("recovery", "r0-deadline-reached")]["timingRule"] == "permits"
    assert by_id[("recovery", "r1-one-second-early")]["timingRule"] == "TooEarly"
    assert by_id[("recovery", "r1-first-second")]["timingRule"] == "permits"
    assert by_id[("recovery", "r1-last-second")]["timingRule"] == "permits"
    assert by_id[("recovery", "r1-expired")]["timingRule"] == "RecoveryExpired"
    assert by_id[("recovery", "r1-second-request")]["timingRule"] == "RecoveryLive"
    assert by_id[("recovery", "r1-request-after-expiry")]["timingRule"] == "permits"
    assert by_id[("recovery", "r4-second-request-last-second")]["timingRule"] == "RecoveryLive"
    assert by_id[("recovery", "r4-cancel-last-second")]["timingRule"] == "permits"
    assert by_id[("recovery", "r4-cancel-expired")]["timingRule"] == "NoRecovery"
    assert by_id[("recovery", "r3-executed-again")]["timingRule"] == "NoRecovery"
    assert by_id[("guardian", "g1-recovery-replayed")]["timingRule"] == "permits"
    assert by_id[("recovery", "r3-superseded-credential-pq")]["timingRule"] == "permits"
    assert t["stepsATimingRuleRefuses"] == 8
    assert (
        set(t["timingRefusalsRequired"])
        == an.timing_refusals_of(p)
        == {"Expired", "TooEarly", "RecoveryExpired", "RecoveryLive", "NoRecovery"}
    )
    # a plan that scripts an execution and never requires TooEarly of a step leaves that refusal unobserved
    q = stateful_plan()
    q["closures"][1]["script"] = [x for x in q["closures"][1]["script"] if "one-second-early" not in x["id"]]
    assert "TooEarly" in an.timing_refusals_of(q) - set(an.transitions(q, {"transitions": made_steps(q)})["timingRefusalsRequired"])
    assert an.timing_refusals_of({"closures": [{"script": [{"act": "spend", "deadline": "1"}]}]}) == {"Expired"}
    # the boundary steps sit exactly on the window computed from the initiation's block time
    r1 = next(s for s in p["closures"][1]["script"] if s["id"] == "r1")
    delay, expiry = (int(p["closures"][1]["parameters"][k]["value"]) for k in ("recoveryDelay", "recoveryExpiry"))
    executable = int(r1["at"]) + delay
    assert (by_id[("recovery", "r1-one-second-early")]["at"], by_id[("recovery", "r1-first-second")]["at"]) == (executable - 1, executable)
    assert (by_id[("recovery", "r1-last-second")]["at"], by_id[("recovery", "r1-expired")]["at"]) == (
        executable + expiry - 1,
        executable + expiry,
    )
    assert [st["profiles"] for st in t["stages"]] == [1, 11, 2, 5, 10]
    assert [st["boundGuardianGeneration"] for st in t["stages"]] == [None, None, 0, 2, None]


def test_a_step_that_departs_from_the_plan_or_from_the_documented_timing_is_seen() -> None:
    p = stateful_plan()

    def run(edit: Any) -> dict[str, Any]:
        made = made_steps(p)
        edit({(m["closure"], m["id"]): m for m in made})
        return an.transitions(p, {"transitions": made})

    # an outcome other than the expected one
    t = run(lambda m: m[("guardian", "g1-superseded-credential-pq")].__setitem__("outcome", "ACCEPT"))
    assert t["everyStepAsExpected"] is False
    # a call accepted one second early, or refused in the first second: the timing rule fails even if a plan expected it
    t = run(lambda m: m[("recovery", "r1-one-second-early")].__setitem__("outcome", "ACCEPT"))
    assert t["everyTimingRuleHolds"] is False
    t = run(lambda m: m[("recovery", "r1-first-second")].__setitem__("outcome", "TooEarly"))
    assert t["everyTimingRuleHolds"] is False
    t = run(lambda m: m[("recovery", "r1-expired")].__setitem__("outcome", "ACCEPT"))
    assert t["everyTimingRuleHolds"] is False
    t = run(lambda m: m[("recovery", "r0-deadline-reached")].__setitem__("outcome", "Expired"))
    assert t["everyTimingRuleHolds"] is False
    for step_, outcome in (
        ("r4-second-request-last-second", "ACCEPT"),
        ("r1-request-after-expiry", "RecoveryLive"),
        ("r4-cancel-expired", "ACCEPT"),
        ("r4-cancel-last-second", "NoRecovery"),
    ):
        t = run(lambda m, step_=step_, outcome=outcome: m[("recovery", step_)].__setitem__("outcome", outcome))
        assert t["everyTimingRuleHolds"] is False, step_
    # a recorded request the closure reports with another window, nonce or bound generation than the one derived
    for field in ("executableAt", "expiresAt", "requestNonce", "boundGuardianGeneration"):
        t = run(lambda m, field=field: m[("recovery", "r4b")]["after"]["closureReports"]["request"].__setitem__(field, "9"))
        assert t["generationsHold"] is False, field
    t = run(lambda m: m[("recovery", "r3")]["after"]["closureReports"].__setitem__("request", {"requestNonce": "0"}))
    assert t["generationsHold"] is False
    # a generation the closure reports that is not the one derived
    t = run(lambda m: m[("guardian", "g3")]["after"]["closureReports"].__setitem__("credentialGeneration", "1"))
    assert t["generationsHold"] is False
    # a profile that expects another generation than the one derived for its stage
    q = stateful_plan()
    q["profiles"][1]["expect"]["guardianGeneration"] = "2"
    assert an.transitions(q, {"transitions": made_steps(q)})["generationsHold"] is False
    q = stateful_plan()
    next(x for x in q["profiles"] if x["id"] == "recovery@r2/recover-possession")["expect"]["boundGuardianGeneration"] = "1"
    assert an.transitions(q, {"transitions": made_steps(q)})["generationsHold"] is False
    for field in ("executableAt", "expiresAt", "requestNonce"):
        q = stateful_plan()
        next(x for x in q["profiles"] if x["id"] == "recovery@r4b/recover-possession")["expect"][field] = "5"
        assert an.transitions(q, {"transitions": made_steps(q)})["generationsHold"] is False


def test_a_message_function_never_read_where_its_slots_differ_is_seen() -> None:
    # without the stage after the two further roster replacements, the possession message of the recovery closure
    # is read only where the credential generation equals the bound one
    q = stateful_plan()
    q["profiles"] = [x for x in q["profiles"] if x["stage"] != "recovery:r4b"]
    t = an.transitions(q, {"transitions": made_steps(q)})
    assert t["everyMessageFunctionTellsTheSlotsApart"] is False
    assert [f["messageFunction"] for f in t["messageFunctions"] if not f["profilesThatTellTheSlotsApart"]] == ["recoveryPossessionMessage"]
    # a message read only where its two generations are zero, or nonzero and the same, does not tell them apart
    q = stateful_plan()
    q["profiles"] = [x for x in q["profiles"] if x["stage"] != "guardian:g3" or x["id"] == "guardian@g3/spend"]
    moved = next(x for x in q["profiles"] if x["id"] == "guardian@g3/spend")
    moved["stage"], moved["expect"] = "guardian:g2", {"credentialGeneration": "1", "guardianGeneration": "1"}
    t = an.transitions(q, {"transitions": made_steps(q)})
    assert t["generationsHold"] and t["everyMessageFunctionTellsTheSlotsApart"] is False
    assert {f["messageFunction"] for f in t["messageFunctions"] if not f["profilesThatTellTheSlotsApart"]} == {"spendMessage"}
    # a message that names a request, read at a stage with none recorded
    q = stateful_plan()
    next(x for x in q["profiles"] if x["id"] == "recovery@r4b/recover-possession")["stage"] = "recovery:r5"
    with pytest.raises(an.AnalysisError, match="none is recorded"):
        an.transitions(q, {"transitions": made_steps(q)})
    # a layout that names one generation only cannot be judged
    q = stateful_plan()
    q["profiles"][0]["layout"] = [x for x in q["profiles"][0]["layout"] if x[0] != "guardianGeneration"]
    with pytest.raises(an.AnalysisError):
        an.transitions(q, {"transitions": made_steps(q)})


@pytest.mark.parametrize(
    "edit",
    [
        lambda made: made.pop(),
        lambda made: made.append(dict(made[0])),
        lambda made: made[3].__setitem__("at", "1"),
        lambda made: made[3].__setitem__("minedAt", "1"),
        lambda made: made[3].__setitem__("id", "other"),
        lambda made: made[3].__setitem__("trial", False),
        lambda made: made[1].__setitem__("outcome", "BadNonce"),
        lambda made: made.reverse(),
    ],
)
def test_steps_that_are_not_the_plans_conclude_nothing(edit: Any) -> None:
    p = stateful_plan()
    made = made_steps(p)
    edit(made)
    with pytest.raises(an.AnalysisError):
        an.transitions(p, {"transitions": made})


def test_plan_versions() -> None:
    assert not an.is_version2(plan()) and not an.is_version3(plan())
    assert an.is_version2(guardian_plan()) and not an.is_version3(guardian_plan())
    assert an.is_version2(stateful_plan()) and an.is_version3(stateful_plan())
    cs.check_messages(stateful_plan(), fake_world2(stateful_plan()))
    m = an.messages(stateful_plan(), fake_world2(stateful_plan()))
    assert m["statedLengthsThatDoNotHold"] == [] and len(m["profiles"]) == 29


# ------------------------------------------------------------------ a version-3 plan that watches the closures' state


def watched_plan() -> dict[str, Any]:
    with open(os.path.join(REPO, "experiments", "g2s02", "plan.json"), encoding="ascii") as fh:
        doc: dict[str, Any] = json.load(fh)
    return doc


def reports_of(st: dict[str, Any], c: dict[str, Any]) -> dict[str, Any]:
    """What a closure in the state `st` would report through its getters, as the runner records it."""
    out: dict[str, Any] = {
        k: str(st[k]) for k in ("credentialGeneration", "guardianGeneration", "spendNonce", "guardianNonce", "assetBalance")
    }
    out |= {k: str(st[k]) for k in c.get("observe", [])}
    out |= {"credentialIsTheModels": True, "rosterIsTheModels": True}
    if "boundGetter" in c:
        q = c["parameters"]
        out[c["boundGetter"]] = str(
            int(q["challengeLimit"]["value"]) * (int(q["recoveryDelay"]["value"]) + int(q["recoveryExpiry"]["value"]))
        )
    if "requestGetter" in c:
        out["request"] = ({k: str(v) for k, v in st["request"].items()} | {"incomingIsTheModels": True}) if st["request"] else None
    return out


def watched_steps(p: dict[str, Any]) -> list[dict[str, Any]]:
    """The transitions record of a run in which every step did what the plan expects and left the derived state."""
    out = []
    for c in p["closures"]:
        st = an.initial_state(c)
        for s in c["script"]:
            call = next(x for x in c["script"] if x["id"] == s["of"]) if s["act"] == "replay" else s
            accepted = s["expect"] == "ACCEPT"
            row: dict[str, Any] = {"closure": c["id"], "id": s["id"], "act": s["act"], "at": s["at"], "minedAt": s["at"], "blockNumber": 7}
            row |= {
                "expect": s["expect"],
                "trial": s.get("trial", False),
                "outcome": s["expect"],
                "gasUsed": "100",
                "storageUnchanged": not accepted,
            }
            after = an.applied(st, call, int(s["at"]), c) if accepted else st
            if row["trial"]:
                row["afterTrial" if accepted else "afterRefusal"] = reports_of(after, c)
                row["restored"] = reports_of(st, c)
            else:
                row["after"] = {"closureReports": reports_of(after, c)}
                st = after
            out.append(row)
    return out


RECOVERY = {
    "parameters": {"recoveryDelay": {"value": "100"}, "recoveryExpiry": {"value": "50"}, "challengeLimit": {"value": "2"}},
    "mint": "10",
    "observe": list(an.COUNTERS),
    "requestGetter": "recovery",
}
LIVE = {"requestNonce": 4, "initiatedAt": 1000, "executableAt": 1100, "expiresAt": 1150, "boundGuardianGeneration": 0}
PAIR = [["0", "g0"], ["1", "g1"]]


def state(**kw: Any) -> dict[str, Any]:
    return an.initial_state(RECOVERY) | kw


@pytest.mark.parametrize(
    ("st", "call", "at", "want"),
    [
        # the deadline is inclusive, and comes before everything else
        (state(), {"act": "spend", "amount": "1", "nonce": "0", "deadline": "500"}, 500, None),
        (state(), {"act": "spend", "amount": "1", "nonce": "0", "deadline": "500"}, 501, "Expired"),
        (state(request=LIVE), {"act": "initiateRecovery", "nonce": "9", "deadline": "1000", "seats": PAIR}, 1001, "Expired"),
        # a live request refuses another initiation before the nonce is looked at; an expired one refuses nothing
        (state(request=LIVE), {"act": "initiateRecovery", "nonce": "9", "deadline": "9999", "seats": PAIR}, 1149, "RecoveryLive"),
        (state(request=LIVE), {"act": "initiateRecovery", "nonce": "9", "deadline": "9999", "seats": PAIR}, 1150, "BadNonce"),
        (state(request=LIVE), {"act": "initiateRecovery", "nonce": "0", "deadline": "9999", "seats": PAIR}, 1150, None),
        # a cancellation needs a live request, then (the classical one) a count not yet spent, then its nonce
        (state(), {"act": "cancelRecovery", "nonce": "0", "deadline": "9999"}, 1001, "NoRecovery"),
        (state(request=LIVE), {"act": "cancelRecovery", "nonce": "0", "deadline": "9999"}, 1149, None),
        (state(request=LIVE), {"act": "cancelRecovery", "nonce": "0", "deadline": "9999"}, 1150, "NoRecovery"),
        (state(request=LIVE, challengesUsed=2), {"act": "cancelRecovery", "nonce": "7", "deadline": "9999"}, 1001, "ChallengeExhausted"),
        (state(request=LIVE, challengesUsed=1), {"act": "cancelRecovery", "nonce": "7", "deadline": "9999"}, 1001, "BadNonce"),
        (state(challengesUsed=2), {"act": "cancelRecovery", "nonce": "0", "deadline": "9999"}, 1001, "NoRecovery"),
        (state(request=LIVE), {"act": "cancelRecoveryByQuorum", "nonce": "0", "deadline": "9999", "seats": PAIR}, 1149, None),
        (state(request=LIVE), {"act": "cancelRecoveryByQuorum", "nonce": "0", "deadline": "9999", "seats": PAIR}, 1150, "NoRecovery"),
        (
            state(request=LIVE, challengesUsed=2),
            {"act": "cancelRecoveryByQuorum", "nonce": "0", "deadline": "9999", "seats": PAIR},
            1001,
            None,
        ),
        # an execution: something recorded, not early, not expired; it has no nonce and no deadline
        (state(), {"act": "executeRecovery"}, 1100, "NoRecovery"),
        (state(request=LIVE), {"act": "executeRecovery"}, 1099, "TooEarly"),
        (state(request=LIVE), {"act": "executeRecovery"}, 1100, None),
        (state(request=LIVE), {"act": "executeRecovery"}, 1149, None),
        (state(request=LIVE), {"act": "executeRecovery"}, 1150, "RecoveryExpired"),
        # the nonce comes before the seats; each act has its own nonce
        (state(guardianNonce=3), {"act": "recover", "nonce": "4", "deadline": "9999", "seats": [["1", "a"], ["1", "a"]]}, 5, "BadNonce"),
        (state(guardianNonce=3), {"act": "recover", "nonce": "3", "deadline": "9999", "seats": [["1", "a"], ["1", "a"]]}, 5, "BadSeats"),
        (state(spendNonce=3, guardianNonce=5), {"act": "spend", "amount": "1", "nonce": "5", "deadline": "9999"}, 5, "BadNonce"),
        (state(cancelNonce=1, request=LIVE), {"act": "cancelRecovery", "nonce": "0", "deadline": "9999"}, 1001, "BadNonce"),
        # two different seats of the three, in increasing order, and nothing else
        (state(), {"act": "rotateGuardians", "nonce": "0", "deadline": "9", "seats": [["0", "a"], ["2", "b"]]}, 5, None),
        (state(), {"act": "rotateGuardians", "nonce": "0", "deadline": "9", "seats": [["1", "a"], ["2", "b"]]}, 5, None),
        (state(), {"act": "rotateGuardians", "nonce": "0", "deadline": "9", "seats": [["1", "a"], ["0", "b"]]}, 5, "BadSeats"),
        (state(), {"act": "rotateGuardians", "nonce": "0", "deadline": "9", "seats": [["2", "a"], ["2", "b"]]}, 5, "BadSeats"),
        (state(), {"act": "rotateGuardians", "nonce": "0", "deadline": "9", "seats": [["0", "a"], ["3", "b"]]}, 5, "BadSeats"),
        (state(), {"act": "rotateGuardians", "nonce": "0", "deadline": "9", "seats": [["2", "a"], ["255", "b"]]}, 5, "BadSeats"),
    ],
)
def test_what_refuses_a_call_before_any_signature_is_read(st: dict[str, Any], call: dict[str, Any], at: int, want: str | None) -> None:
    assert an.structural_rule(st, call, at, RECOVERY) == want


def test_the_state_an_accepted_call_leaves() -> None:
    st = state(guardianNonce=5, guardianGeneration=3)
    a = an.applied(st, {"act": "initiateRecovery", "nonce": "5"}, 1000, RECOVERY)
    assert a["request"] == {"requestNonce": 5, "initiatedAt": 1000, "executableAt": 1100, "expiresAt": 1150, "boundGuardianGeneration": 3}
    assert a["guardianNonce"] == 6 and st["request"] is None and st["guardianNonce"] == 5  # the state given is not changed
    # a roster replacement while a request is recorded: the request keeps the generation it was approved under
    b = an.applied(a, {"act": "rotateGuardians"}, 1010, RECOVERY)
    assert (b["guardianGeneration"], b["request"]["boundGuardianGeneration"], b["guardianNonce"]) == (4, 3, 7)
    # the classical cancellation: its own nonce, counted, the seconds the request had waited, and nothing else
    c = an.applied(b, {"act": "cancelRecovery"}, 1149, RECOVERY)
    assert (c["cancelNonce"], c["challengesUsed"], c["classicalCancellationSecondsUsed"], c["request"]) == (1, 1, 149, None)
    assert (c["guardianNonce"], c["spendNonce"], c["credentialGeneration"]) == (7, 0, 0)
    # a quorum's cancellation is not counted; a spend moves the amount; neither touches the classical count
    d = an.applied(
        an.applied(c, {"act": "initiateRecovery", "nonce": "7"}, 2000, RECOVERY), {"act": "cancelRecoveryByQuorum"}, 2001, RECOVERY
    )
    assert (d["challengesUsed"], d["classicalCancellationSecondsUsed"], d["guardianNonce"], d["request"]) == (1, 149, 9, None)
    e = an.applied(d, {"act": "spend", "amount": "4"}, 2002, RECOVERY)
    assert (e["spendNonce"], e["assetBalance"], e["challengesUsed"]) == (1, 6, 1)
    # the execution: the one place the count and the seconds return to zero; the cancellation nonce does not
    f = an.applied(an.applied(e, {"act": "initiateRecovery", "nonce": "9"}, 3000, RECOVERY), {"act": "executeRecovery"}, 3100, RECOVERY)
    assert (
        f["credentialGeneration"],
        f["challengesUsed"],
        f["classicalCancellationSecondsUsed"],
        f["cancelNonce"],
        f["guardianNonce"],
    ) == (1, 0, 0, 1, 10)
    g = an.applied(f, {"act": "recover"}, 3200, RECOVERY)
    assert (g["credentialGeneration"], g["guardianNonce"]) == (2, 11)


def test_the_watched_steps_of_the_committed_plan_as_derived() -> None:
    p = watched_plan()
    assert an.watches_state(p) and not an.watches_state(stateful_plan())
    t = an.transitions(p, {"transitions": watched_steps(p)})
    assert (t["mainLine"], t["trials"], t["trialsAccepted"], t["trialsRefused"]) == (28, 134, 31, 103)
    assert t["everyStepAsExpected"] and t["everyTimingRuleHolds"] and t["generationsHold"]
    assert t["everyStructuralRuleHolds"] and t["everyStateHolds"] and t["classicalAccountingWithinItsBound"]
    assert (t["refusedSteps"], t["refusedStepsThatLeftTheStateAndStorageAsTheyWere"]) == (103, 103)
    assert (t["acceptedSteps"], t["acceptedStepsThatLeftTheDerivedState"]) == (59, 59)
    # every refusal the rule can require is required of some step
    assert set(t["structuralRefusalsRequired"]) == set(an.STRUCTURAL_REFUSALS)
    assert t["structuralRefusalsRequired"]["BadSeats"] == 13 and t["structuralRefusalsRequired"]["ChallengeExhausted"] == 5
    # the classical cancellations of the main line, by hand: 1,000 seconds into the first request; the last second
    # of the second (its delay and expiry, less one); and, after the execution reset the count, 100 seconds
    main = [x for x in t["classicalCancellations"] if not x["trial"]]
    delay, expiry = 604800, 1209600
    assert [(x["id"], x["secondsOfThisRequest"], x["countReported"], x["secondsReported"]) for x in main] == [
        ("r7", 1000, 1, 1000),
        ("r9", delay + expiry - 1, 2, 1000 + delay + expiry - 1),
        ("r15", 100, 1, 100),
    ]
    assert all(x["boundIsThePlansArithmetic"] and x["asDerived"] for x in t["classicalCancellations"])
    assert {x["boundReported"] for x in t["classicalCancellations"]} == {2 * (delay + expiry)} and {
        x["limit"] for x in t["classicalCancellations"]
    } == {2}
    by_id = {(r["closure"], r["id"]): r for r in t["steps"]}
    for step_, rule in (
        ("r10-classical-cancel-beyond-the-limit", "ChallengeExhausted"),
        ("r12-classical-cancel-still-beyond-the-limit", "ChallengeExhausted"),
        ("r11-execution-after-the-quorum-cancel", "NoRecovery"),
        ("r7-execution-after-the-classical-cancel", "NoRecovery"),
        ("r12-initiation-replayed", "RecoveryLive"),
        # two faults at once: what is checked first is what the rule gives
        ("r10-count-before-nonce", "ChallengeExhausted"),
        ("r10-count-before-signature", "ChallengeExhausted"),
        ("r5-initiation-nonce-before-seats", "BadNonce"),
        ("r5-initiation-seats-before-the-incoming-party", "BadSeats"),
        ("r5-classical-cancel-deadline-before-liveness", "Expired"),
        ("r6-initiation-deadline-before-liveness", "Expired"),
        ("r12b-classical-cancel-after-an-expiry", "ChallengeExhausted"),
        # a cancellation or a proof made for an earlier request: no check before the signature refuses it
        ("r14c-cancellation-signed-for-the-withdrawn-request", "none requires a refusal"),
        ("r8-possession-made-for-the-earlier-request", "none requires a refusal"),
        ("r18-execution-with-the-incoming-credential-seated", "none requires a refusal"),
        ("r8-cancellation-of-the-earlier-request-replayed", "BadNonce"),
        ("r6-classical-cancel-at-expiry", "NoRecovery"),
        ("r6-classical-cancel-by-a-guardian", "none requires a refusal"),
        ("r14-classical-cancel-by-the-superseded-credential", "none requires a refusal"),
    ):
        assert by_id[("recovery", step_)]["structuralRule"] == rule, step_
    assert by_id[("guardian", "g4-seat-at-the-greatest-value")]["structuralRule"] == "BadSeats"
    assert by_id[("guardian", "g4-one-guardian-for-two-seats")]["structuralRule"] == "none requires a refusal"
    # the first study's main line is this one's beginning: the states its messages are read at are the same
    first = stateful_plan()
    for c1, c2 in zip(first["closures"], p["closures"], strict=True):
        assert c2["script"][: len(c1["script"])] == c1["script"]
    assert [q["stage"] for q in p["profiles"]] == [q["stage"] for q in first["profiles"]]


def test_a_watched_step_that_departs_is_seen() -> None:
    p = watched_plan()

    def run(edit: Any, plan_: dict[str, Any] | None = None) -> dict[str, Any]:
        made = watched_steps(plan_ or p)
        edit({(m["closure"], m["id"]): m for m in made})
        return an.transitions(plan_ or p, {"transitions": made})

    # a refused call after which the storage read has changed, or a counter, a nonce, the balance or the request
    t = run(lambda m: m[("recovery", "r10-classical-cancel-beyond-the-limit")].__setitem__("storageUnchanged", False))
    assert t["everyStateHolds"] is False and t["refusedStepsThatLeftTheStateAndStorageAsTheyWere"] == 102
    for field in ("challengesUsed", "cancelNonce", "classicalCancellationSecondsUsed", "guardianNonce", "spendNonce", "assetBalance"):
        t = run(lambda m, field=field: m[("recovery", "r10-classical-cancel-beyond-the-limit")]["afterRefusal"].__setitem__(field, "77"))
        assert t["everyStateHolds"] is False, field
    t = run(lambda m: m[("recovery", "r12-initiation-replayed")]["afterRefusal"].__setitem__("request", None))
    assert t["everyStateHolds"] is False
    t = run(lambda m: m[("recovery", "r12-initiation-replayed")].pop("afterRefusal"))
    assert t["everyStateHolds"] is False
    t = run(lambda m: m[("guardian", "g4-one-seat-twice")]["restored"].__setitem__("guardianNonce", "4"))
    assert t["everyStateHolds"] is False
    # an accepted call after which the storage read is as before, or the state is not the derived one
    t = run(lambda m: m[("recovery", "r7")].__setitem__("storageUnchanged", True))
    assert t["everyStateHolds"] is False and t["acceptedStepsThatLeftTheDerivedState"] == 58
    t = run(lambda m: m[("recovery", "r13")]["after"]["closureReports"].__setitem__("challengesUsed", "2"))
    assert t["everyStateHolds"] is False
    t = run(lambda m: m[("recovery", "r9")]["after"]["closureReports"].__setitem__("classicalCancellationSecondsUsed", "1815400"))
    assert t["everyStateHolds"] is False
    t = run(lambda m: m[("guardian", "g4")]["after"]["closureReports"].__setitem__("assetBalance", "1000000000"))
    assert t["everyStateHolds"] is False
    t = run(lambda m: m[("recovery", "r6-classical-cancel-in-the-window")]["afterTrial"].__setitem__("challengesUsed", "0"))
    assert t["everyStateHolds"] is False
    t = run(lambda m: m[("recovery", "r7")]["after"]["closureReports"].__setitem__("credentialIsTheModels", False))
    assert t["everyStateHolds"] is False
    t = run(lambda m: m[("recovery", "r11b")]["after"]["closureReports"].__setitem__("rosterIsTheModels", False))
    assert t["everyStateHolds"] is False
    t = run(lambda m: m[("recovery", "r6")]["after"]["closureReports"]["request"].__setitem__("incomingIsTheModels", False))
    assert t["everyStateHolds"] is False
    t = run(lambda m: m[("recovery", "r6-classical-cancel-in-the-window")].pop("afterTrial"))
    assert t["everyStateHolds"] is False and t["classicalAccountingWithinItsBound"] is False
    # the bound the closure reports is not the plan's arithmetic, or its count or seconds are not the derived ones
    t = run(lambda m: m[("recovery", "r9")]["after"]["closureReports"].__setitem__("classicalCancellationSecondsBound", "3628801"))
    assert t["classicalAccountingWithinItsBound"] is False
    t = run(lambda m: m[("recovery", "r15")]["after"]["closureReports"].__setitem__("challengesUsed", "2"))
    assert t["classicalAccountingWithinItsBound"] is False
    # an outcome other than the refusal the rule requires, and a structural refusal where the rule requires none
    for step_, outcome in (
        (("guardian", "g4-one-seat-twice"), "BadGuardianSignature(1)"),
        (("guardian", "g4-seats-0-and-2"), "BadSeats"),
        (("recovery", "r10-classical-cancel-beyond-the-limit"), "BadNonce"),
        (("recovery", "r6-classical-cancel-by-a-guardian"), "ChallengeExhausted"),
        (("recovery", "r6-classical-cancel-at-expiry"), "BadSignature"),
        (("guardian", "g4-nonce-ahead"), "BadGuardianSignature(0)"),
    ):
        t = run(lambda m, step_=step_, outcome=outcome: m[step_].__setitem__("outcome", outcome))
        assert t["everyStructuralRuleHolds"] is False, step_
    # a limit of one: the second classical cancellation of the main line would be beyond it
    q = watched_plan()
    made = watched_steps(q)
    q["closures"][1]["parameters"]["challengeLimit"]["value"] = "1"
    t = an.transitions(q, {"transitions": made})
    assert t["classicalAccountingWithinItsBound"] is False and t["everyStructuralRuleHolds"] is False


# ------------------------------------------------------------------- a study beside the sealed study it follows


def revision_fixture() -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], dict[str, Any], dict[str, Any]]:
    """Two small studies of two closures: the earlier one, and one on a later revision in which one call of closure b
    answers differently, the two steps after it are gone and two are new. Returns the later plan and world, the
    conformance table, the earlier study and the later pin lock."""

    def step(i: str, trial: bool = False, **kw: Any) -> dict[str, Any]:
        return {
            "id": i,
            "act": "rotateGuardians",
            **({"trial": True} if trial else {}),
            "at": "5",
            "nonce": "0",
            **kw,
            "expect": "ACCEPT",
            "what": "w",
        }

    def made(closure: str, s: dict[str, Any], outcome: str = "ACCEPT", gas: str = "100") -> dict[str, Any]:
        row = {"closure": closure, "id": s["id"], "trial": s.get("trial", False), "expect": outcome, "outcome": outcome, "gasUsed": gas}
        state = {"guardianNonce": "1", "spendNonce": "0"}
        if not row["trial"]:
            row["after"] = {"closureReports": state}
        else:
            row |= {"restored": dict(state), ("afterTrial" if outcome == "ACCEPT" else "afterRefusal"): dict(state)}
        return row

    def setting(mixed: bool) -> dict[str, Any]:
        return {
            "chainId": "31337",
            "keys": [{"id": "K1", "handle": "h1", "pkSha512": "p1", "blobCodeHash0": "b0", "blobCodeHash1": "b1", "setKeyGas": "9"}],
            "closures": {"A": {"address": "0xa", "asset": "0xaa"}, "B": {"address": "0xb", "asset": "0xbb"}},
            "principals": {"p1": {"key": "K1", "ecdsaSigner": "0x1"}} | ({"m1": {"key": "K1", "ecdsaSigner": "0x2"}} if mixed else {}),
        }

    def message(i: str, profile: str, code: str) -> dict[str, Any]:
        fields = [["messageType", "aa"], ["closureCodeHash", code], ["nonce", "07"]]
        return {"id": i, "profile": profile, "fields": fields, "messageBytes": "3", "messageSha512": "".join(v for _, v in fields)}

    a_script = [step("a1"), step("a2", True)]
    b_then = [step("b1"), step("b2", True), step("b3"), step("b3-after", True), step("b3-also", True)]
    b_now = [step("b1"), step("b2", True), {**step("b3", True), "expect": "PrincipalReused"}, step("b4"), step("b4-trial", True)]
    profiles = [{"id": "a@a1/spend", "stage": "a:a1"}, {"id": "b@b1/spend", "stage": "b:b1"}]

    def plan_of(b_script: list[dict[str, Any]]) -> dict[str, Any]:
        fresh: list[dict[str, Any]] = json.loads(json.dumps(a_script))  # each plan its own steps
        return {
            "closures": [{"id": "a", "contract": "A", "script": fresh}, {"id": "b", "contract": "B", "script": b_script}],
            "profiles": profiles,
        }

    table = [{"id": "P/1", "classes": {"evm": "accepted"}}, {"id": "N/1", "classes": {"evm": "rejected"}}]
    earlier = {
        "plan": plan_of(b_then),
        "world": setting(False)
        | {
            "transitions": [made("a", s) for s in a_script] + [made("b", s) for s in b_then],
            "messages": [message("a@a1/spend/A1", "a@a1/spend", "11"), message("b@b1/spend/A1", "b@b1/spend", "22")],
            "deployments": [
                {"id": "A", "runtimeBytes": "10", "runtimeSha512": "aa"},
                {"id": "B", "runtimeBytes": "20", "runtimeSha512": "bb"},
            ],
        },
        "analysis": {"conformance": {"table": table}},
        "lock": {"commits": {"a": "c1", "b": "c2"}, "files": {"c1/x/A.sol": "1", "c2/x/B.sol": "2", "c2/x/README.md": "3"}},
    }
    plan = plan_of(b_now) | {
        "previous": {
            "evidence": "earlier",
            "identity": "ee",
            "lock": "lock.json",
            "differences": [{"closure": "b", "id": "b3", "was": "ACCEPT", "now": "PrincipalReused", "why": "the revision"}],
            "removed": [{"closure": "b", "id": "b3-after", "why": "unreachable"}, {"closure": "b", "id": "b3-also", "why": "unreachable"}],
            "messageFieldsThatDiffer": {"a": [], "b": ["closureCodeHash"]},
            "closureCodeDiffers": {"a": False, "b": True},
        },
        "statements": [{"id": "S1", "commit": "b", "file": "x/README.md", "text": "a roster replacement refuses that"}],
        "dispositions": [
            {
                "id": "F1",
                "class": "Behavior changed and verified",
                "finding": "f",
                "engineering": "e",
                "observed": "o",
                "steps": ["b:b3", "b:b4"],
                "statements": ["S1"],
            },
            {
                "id": "F2",
                "class": "Documentation clarification confirmed",
                "finding": "f",
                "engineering": "e",
                "observed": "o",
                "steps": ["b:b2"],
                "statements": ["S1"],
            },
            {
                "id": "F3",
                "class": "Independently confirmed",
                "finding": "f",
                "engineering": "e",
                "observed": "o",
                "steps": ["a:a1", "b:b4-trial"],
                "statements": [],
            },
            {
                "id": "F4",
                "class": "Outside measured scope",
                "finding": "f",
                "engineering": "e",
                "observed": "not measured",
                "steps": [],
                "statements": [],
            },
        ],
    }
    world = setting(True) | {
        "transitions": [made("a", s) for s in a_script]
        + [
            made("b", b_now[0], gas="90"),
            made("b", b_now[1]),
            made("b", b_now[2], "PrincipalReused"),
            made("b", b_now[3]),
            made("b", b_now[4]),
        ],
        "messages": [message("a@a1/spend/A1", "a@a1/spend", "11"), message("b@b1/spend/A1", "b@b1/spend", "33")],
        "deployments": [{"id": "A", "runtimeBytes": "10", "runtimeSha512": "aa"}, {"id": "B", "runtimeBytes": "21", "runtimeSha512": "cc"}],
        "statements": [{"id": "S1", "found": True}],
    }
    lock = {
        "commits": {"a": "c3", "b": "c3"},
        "files": {"c3/x/A.sol": "1", "c3/x/B.sol": "9", "c3/x/README.md": "3", "c3/x/DISPOSITION.md": "4"},
    }
    return plan, world, {"table": table}, earlier, lock


def test_a_study_beside_the_one_it_follows() -> None:
    plan_, world, conf, earlier, lock = revision_fixture()
    r = an.revision(plan_, world, conf, earlier, lock)
    assert r["checks"]["all"] is True and all(r["checks"].values()) and len(r["checks"]) == 15
    assert r["setting"] == {"keys": 1, "principalsThen": 1, "principalsNow": 2, "theSameKeysPartiesAndAddresses": True}
    assert r["steps"]["leftTheMainLine"] == ["b:b3"]
    assert (r["steps"]["trialsWithTheSameOutcomeInBoth"], r["steps"]["ofWhichLeftAndRestoredTheSameStates"]) == (2, 2)
    assert [(q["id"], q["found"], q["statedAbsent"], q["asStated"]) for q in r["statements"]] == [("S1", True, False, True)]
    assert r["partsClassedApart"] == {} and all(d["parts"] == [] for d in r["dispositions"])
    assert r["pins"] | {"commitsThen": 0, "commitsNow": 0} == {
        "filesPinned": 4,
        "sameBytes": 2,
        "changed": ["x/B.sol"],
        "added": ["x/DISPOSITION.md"],
        "noLongerRead": [],
        "commitsThen": 0,
        "commitsNow": 0,
    }
    assert [(x["closure"], x["codeDiffers"], x["runtimeBytesThen"], x["runtimeBytesNow"]) for x in r["closureCode"]] == [
        ("a", False, 10, 10),
        ("b", True, 20, 21),
    ]
    st = r["steps"]
    assert (st["inBoth"], st["sameOutcome"], st["notTheSameCall"], st["added"]) == (5, 4, [], ["b:b4", "b:b4-trial"])
    assert [(d["id"], d["was"], d["now"], d["declared"], d["asDeclared"]) for d in st["differences"]] == [
        ("b3", "ACCEPT", "PrincipalReused", True, True)
    ]
    assert [d["id"] for d in st["removed"]] == ["b3-after", "b3-also"]
    # b3 moved the closure on then and is a trial now: only a1 and b1 moved a closure on in both
    assert (st["movedTheClosureOnInBoth"], st["ofWhichLeftTheSameState"]) == (2, 2)
    by = {x["closure"]: x for x in st["byClosure"]}
    assert (by["a"]["acceptedInBoth"], by["a"]["acceptedWithTheSameGas"]) == (2, 2)
    assert (by["b"]["acceptedInBoth"], by["b"]["acceptedWithTheSameGas"], by["b"]["gasDifferenceLeast"], by["b"]["gasDifferenceMost"]) == (
        2,
        1,
        -10,
        0,
    )
    assert [(m["closure"], m["sameBytes"], m["fieldsThatDiffer"], m["asDeclared"]) for m in r["messages"]] == [
        ("a", 1, {"none": 1}, True),
        ("b", 0, {"closureCodeHash": 1}, True),
    ]
    assert r["conformance"] == {"casesThen": 2, "casesNow": 2, "sameCaseIds": True, "casesWithEveryPartysClassUnchanged": 2}
    assert [
        (d["id"], d["holds"], d["stepsAlsoInThePreviousStudy"], d["ofWhichUnchanged"], d["ofWhichChangedAsDeclared"])
        for d in r["dispositions"]
    ] == [
        ("F1", True, 1, 0, 1),
        ("F2", True, 1, 1, 0),
        ("F3", True, 1, 1, 0),
        ("F4", True, 0, 0, 0),
    ]


def test_what_the_comparison_refuses() -> None:
    def check(edit: Any) -> dict[str, bool]:
        plan_, world, conf, earlier, lock = revision_fixture()
        edit(plan_, world, conf, earlier, lock)
        checks: dict[str, bool] = an.revision(plan_, world, conf, earlier, lock)["checks"]
        assert checks["all"] is False
        return checks

    def row(world: dict[str, Any], i: str) -> dict[str, Any]:
        found: dict[str, Any] = next(m for m in world["transitions"] if m["id"] == i)
        return found

    # an outcome that changed and was not declared
    c = check(lambda p, w, *_: row(w, "b2").update(outcome="BadNonce", expect="BadNonce"))
    assert c["everyUndeclaredStepHasTheSameOutcome"] is False
    # a declared difference that is not the one observed, or not observed at all
    c = check(lambda p, w, *_: row(w, "b3").update(outcome="BadSeats", expect="BadSeats"))
    assert c["everyDeclaredDifferenceIsObserved"] is False and c["everyDispositionIsSupported"] is False
    c = check(lambda p, w, *_: row(w, "b3").update(outcome="ACCEPT", expect="ACCEPT"))
    assert c["everyDeclaredDifferenceIsObserved"] is False
    c = check(
        lambda p, *_: p["previous"]["differences"].append({"closure": "a", "id": "a2", "was": "ACCEPT", "now": "BadSeats", "why": "x"})
    )
    assert c["everyDeclaredDifferenceIsObserved"] is False
    # a step made before and not now that the plan does not declare, and the other way round
    c = check(lambda p, *_: p["previous"]["removed"].pop())
    assert c["theStepsNoLongerMadeAreTheDeclaredOnes"] is False
    c = check(lambda p, *_: p["previous"]["removed"].append({"closure": "a", "id": "a2", "why": "x"}))
    assert c["theStepsNoLongerMadeAreTheDeclaredOnes"] is False
    # other keys, another party under the same name, or a closure at another address
    c = check(lambda p, w, *_: w["keys"][0].update(pkSha512="other"))
    assert c["theKeysPartiesAndAddressesAreTheSame"] is False
    c = check(lambda p, w, *_: w["principals"]["p1"].update(ecdsaSigner="0x9"))
    assert c["theKeysPartiesAndAddressesAreTheSame"] is False
    c = check(lambda p, w, *_: w["principals"].pop("p1"))
    assert c["theKeysPartiesAndAddressesAreTheSame"] is False
    c = check(lambda p, w, *_: w["closures"]["B"].update(address="0xc"))
    assert c["theKeysPartiesAndAddressesAreTheSame"] is False
    # a step that moved the closure on before and is a trial now, undeclared
    c = check(lambda p, w, *_: (row(w, "a1").update(trial=True, restored={}), row(w, "a1").pop("after")))
    assert c["onlyTheDeclaredStepsLeftTheMainLine"] is False
    # a trial with the same outcome that left, or restored, another state
    c = check(lambda p, w, *_: row(w, "b2")["restored"].update(guardianNonce="2"))
    assert c["theTrialsLeaveAndRestoreTheSameStates"] is False
    c = check(lambda p, w, *_: row(w, "a2")["afterTrial"].update(spendNonce="1"))
    assert c["theTrialsLeaveAndRestoreTheSameStates"] is False
    # a message read before and not now
    c = check(lambda p, w, *_: w["messages"].pop())
    assert c["theSameMessagesAreRead"] is False
    # a text stated to be on no line of a file and found there
    c = check(lambda p, w, *_: p["statements"][0].update(absent=True))
    assert c["everyQuotationIsInThePinnedSources"] is False
    # a step with the same id that is another call
    c = check(lambda p, *_: p["closures"][0]["script"][1].update(nonce="1"))
    assert c["everyCommonStepIsTheSameCall"] is False
    # a step that moved the closure on in both and left another state
    c = check(lambda p, w, *_: row(w, "b1")["after"]["closureReports"].update(guardianNonce="2"))
    assert c["theMainLineLeavesTheSameStateWhereTheCallsAreTheSame"] is False
    # deployed code that differs where the plan says it does not, and the other way round
    c = check(lambda p, w, *_: w["deployments"][0].update(runtimeSha512="zz"))
    assert c["closureCodeDiffersAsDeclared"] is False
    c = check(lambda p, w, *_: w["deployments"][1].update(runtimeSha512="bb"))
    assert c["closureCodeDiffersAsDeclared"] is False
    # a message that differs in a field the plan does not name, or does not differ in the one it names
    c = check(lambda p, w, *_: w["messages"][0]["fields"][2].__setitem__(1, "08"))
    assert c["messagesDifferOnlyAsDeclared"] is False
    c = check(lambda p, w, *_: w["messages"][1]["fields"][1].__setitem__(1, "22"))
    assert c["messagesDifferOnlyAsDeclared"] is False
    c = check(lambda p, w, *_: w["messages"][1].update(messageBytes="4"))
    assert c["messagesDifferOnlyAsDeclared"] is False
    # a party whose class on a case changed, or a case that is new
    c = check(lambda p, w, conf, *_: conf.update(table=[{"id": "P/1", "classes": {"evm": "rejected"}}, conf["table"][1]]))
    assert c["theConformanceCasesAndClassesAreUnchanged"] is False
    c = check(lambda p, w, conf, *_: conf.update(table=[*conf["table"], {"id": "N/2", "classes": {"evm": "rejected"}}]))
    assert c["theConformanceCasesAndClassesAreUnchanged"] is False
    # a quotation that is not in the pinned source
    c = check(lambda p, w, *_: w["statements"][0].update(found=False))
    assert c["everyQuotationIsInThePinnedSources"] is False and c["everyDispositionIsSupported"] is False
    c = check(lambda p, w, *_: w.pop("statements"))
    assert c["everyQuotationIsInThePinnedSources"] is False
    # a class the measurement does not bear out
    c = check(lambda p, *_: p["dispositions"][1].update({"class": "Behavior changed and verified"}))
    assert c["everyDispositionIsSupported"] is False  # nothing it names answers differently
    c = check(lambda p, *_: p["dispositions"][0].update({"class": "Documentation clarification confirmed"}))
    assert c["everyDispositionIsSupported"] is False  # a step it names answers differently
    c = check(lambda p, *_: p["dispositions"][0].update({"class": "Independently confirmed"}))
    assert c["everyDispositionIsSupported"] is False
    c = check(lambda p, *_: p["dispositions"][1].update(statements=[]))
    assert c["everyDispositionIsSupported"] is False  # a clarification without a quotation
    c = check(lambda p, *_: p["dispositions"][1].update(steps=["b:b4"]))
    assert c["everyDispositionIsSupported"] is False  # a clarification of something not measured before
    c = check(lambda p, *_: p["dispositions"][3].update(observed=""))
    assert c["everyDispositionIsSupported"] is False
    c = check(lambda p, w, *_: row(w, "a1").update(expect="BadNonce"))
    assert c["everyDispositionIsSupported"] is False  # a step it names did not go as the plan expected


def test_a_text_stated_absent_and_parts_classed_apart() -> None:
    plan_, world, conf, earlier, lock = revision_fixture()
    plan_["statements"].append({"id": "S2", "commit": "b", "file": "x/README.md", "text": "names none of these errors", "absent": True})
    world["statements"].append({"id": "S2", "found": False, "statedAbsent": True})
    plan_["dispositions"][2]["statements"] = ["S2"]
    plan_["dispositions"][2]["parts"] = [{"class": "Unresolved", "what": "u"}, {"class": "Outside measured scope", "what": "o"}]
    plan_["dispositions"][0]["parts"] = [{"class": "Outside measured scope", "what": "o"}]
    r = an.revision(plan_, world, conf, earlier, lock)
    assert r["checks"]["all"] is True
    assert [(q["id"], q["found"], q["statedAbsent"], q["asStated"]) for q in r["statements"]][1] == ("S2", False, True, True)
    assert r["partsClassedApart"] == {"Outside measured scope": 2, "Unresolved": 1}
    assert r["dispositions"][2]["parts"] == plan_["dispositions"][2]["parts"] and r["dispositions"][2]["quotationsFound"] == 1


def test_a_comparison_that_cannot_be_made_concludes_nothing() -> None:
    plan_, world, conf, earlier, lock = revision_fixture()
    plan_["dispositions"][0]["steps"].append("b:never")
    with pytest.raises(an.AnalysisError, match="a step that was not made"):
        an.revision(plan_, world, conf, earlier, lock)
    plan_, world, conf, earlier, lock = revision_fixture()
    plan_["dispositions"][0]["class"] = "Resolved"
    with pytest.raises(an.AnalysisError, match="unknown class"):
        an.revision(plan_, world, conf, earlier, lock)
    plan_, world, conf, earlier, lock = revision_fixture()
    world["messages"].append({"id": "b@b1/spend/A9", "profile": "b@b1/spend", "fields": [], "messageBytes": "0", "messageSha512": ""})
    with pytest.raises(an.AnalysisError, match="read no such message"):
        an.revision(plan_, world, conf, earlier, lock)


def test_the_committed_plan_of_the_revision_study() -> None:
    with open(os.path.join(REPO, "experiments", "g2s03", "plan.json"), encoding="ascii") as fh:
        p = json.load(fh)
    before = watched_plan()
    assert p["labels"] == before["labels"]  # the same keys, parties and addresses: differences are the sources'
    assert {c["commit"] for c in p["vault"]["commits"].values()} == {"0d4f53364e200eafa970dacf07418bf1f9ab1d23"}
    assert [(f["id"], f["class"]) for f in p["dispositions"]] == [
        ("T-A1", "Documentation clarification confirmed"),
        ("T-A2", "Documentation clarification confirmed"),
        ("T-A3", "Documentation clarification confirmed"),
        ("T-A4", "Independently confirmed"),
        ("T-A5", "Independently confirmed"),
        ("T-A6", "Documentation clarification confirmed"),
        ("T-A7", "Behavior changed and verified"),
        ("T-A8", "Documentation clarification confirmed"),
        ("T-A9", "Documentation clarification confirmed"),
    ]
    assert all(f["class"] in an.CLASSES for f in p["dispositions"])
    # the derived state and rules hold for the new script as for the old one
    t = an.transitions(p, {"transitions": watched_steps(p)})
    assert (t["mainLine"], t["trials"], t["trialsAccepted"], t["trialsRefused"]) == (33, 166, 43, 123)
    assert [f["parts"][0]["class"] for f in p["dispositions"] if f["id"] in ("T-A5", "T-A8")] == ["Unresolved", "Unresolved"]
    assert sum(1 for f in p["dispositions"] for x in f["parts"] if x["class"] == "Outside measured scope") == 6
    assert [q["id"] for q in p["statements"] if q.get("absent")] == ["S-A5-recovery"]
    assert t["everyStructuralRuleHolds"] and t["everyStateHolds"] and t["everyTimingRuleHolds"] and t["generationsHold"]
    by_id = {(r["closure"], r["id"]): r for r in t["steps"]}
    # the refusal the revision adds is checked after the deadline, the nonce and the seats, and before any signature
    for step_, rule in (
        ("r18", "none requires a refusal"),
        ("r17-overlap-before-signatures", "none requires a refusal"),
        ("r17-seats-before-overlap", "BadSeats"),
        ("r17-nonce-before-overlap", "BadNonce"),
        ("r17-deadline-before-overlap", "Expired"),
    ):
        assert by_id[("recovery", step_)]["structuralRule"] == rule, step_
    # the same roster one second apart, either side of the request's expiry
    last, at = (
        next(s for s in p["closures"][1]["script"] if s["id"] == i)
        for i in ("r17-roster-seating-the-incoming-in-the-last-live-second", "r17-roster-seating-the-incoming-at-expiry")
    )
    r17 = next(s for s in p["closures"][1]["script"] if s["id"] == "r17")
    expires = int(r17["at"]) + 604800 + 1209600
    assert (
        (int(last["at"]), int(at["at"])) == (expires - 1, expires)
        and last["roster"] == at["roster"]
        and (last["expect"], at["expect"]) == ("PrincipalReused", "ACCEPT")
    )
    # analysing it without the study it follows is refused
    with pytest.raises(an.AnalysisError, match="exactly when the plan names one"):
        an.analyze(p, {}, {}, {"implementations": {}}, {}, {}, {})
    with pytest.raises(an.AnalysisError, match="exactly when the plan names one"):
        an.analyze(before, {}, {}, {"implementations": {}}, {}, {}, {}, {"plan": {}}, {"files": {}})


def test_the_crossed_control_plans() -> None:
    import importlib.util

    spec = importlib.util.spec_from_file_location("g2v_revision_controls", os.path.join(REPO, "tools", "g2v_revision_controls.py"))
    assert spec is not None and spec.loader is not None
    tool = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tool)
    with open(os.path.join(REPO, "experiments", "g2s03", "plan.json"), encoding="ascii") as fh:
        now = json.load(fh)
    then = watched_plan()
    (a, b, c), expected = tool.controls(now, then)
    # the earlier script, unchanged, on these sources: nothing differs from the earlier plan but the commits
    assert {k: v for k, v in a.items() if k != "vault"} == {k: v for k, v in then.items() if k != "vault"}
    assert a["vault"]["commits"] == now["vault"]["commits"] and a["vault"]["commits"] != then["vault"]["commits"]
    assert {k: v for k, v in a["vault"].items() if k != "commits"} == {k: v for k, v in then["vault"].items() if k != "commits"}
    # this script on the earlier sources: the same scripts, without what is quoted from the later sources
    assert [x["script"] for x in b["closures"]] == [x["script"] for x in now["closures"]]
    assert b["vault"]["commits"] == then["vault"]["commits"] and "documents" not in b["vault"]
    assert not {"statements", "dispositions", "previous"} & set(b) and b["mixedPrincipals"] == now["mixedPrincipals"]
    # each of those two must stop at the declared step, with the other revision's outcome
    assert [x.get("mustStopWith") for x in expected] == [
        "recovery/r18: expected ACCEPT, observed PrincipalReused",
        "recovery/r18: expected PrincipalReused, observed ACCEPT",
        None,
    ]
    assert expected[0]["commits"] == {k: v["commit"] for k, v in now["vault"]["commits"].items()}
    assert expected[1]["commits"] == expected[2]["commits"] == {k: v["commit"] for k, v in then["vault"]["commits"].items()}
    # the third runs to the end: the same calls, and only the listed steps expect something else
    stated = now["previous"]["onTheEarlierSources"]
    assert expected[2]["mustRunToTheEnd"] is True and expected[2]["expectationsReplaced"] == len(stated) == 9
    assert expected[2]["steps"] == sum(len(x["script"]) for x in now["closures"])
    other = {}
    for x, y in zip(c["closures"], now["closures"], strict=True):
        for s1, s2 in zip(x["script"], y["script"], strict=True):
            assert {k: v for k, v in s1.items() if k != "expect"} == {k: v for k, v in s2.items() if k != "expect"}
            if s1["expect"] != s2["expect"]:
                other[f"{x['id']}:{s1['id']}"] = s1["expect"]
    assert other == stated and "recovery:r18" in stated
    # neither input is changed; a plan with another number of declared differences, or that lists a step of the main
    # line, or a step that answers the same on both, has no controls
    assert "previous" in now and now["vault"]["commits"] != then["vault"]["commits"]
    for edit, why in (
        (lambda p: p["previous"]["differences"].append(dict(p["previous"]["differences"][0])), "exactly one step"),
        (lambda p: p["previous"]["onTheEarlierSources"].update({"recovery:r19": "BadNonce"}), "a trial that answers differently"),
        (lambda p: p["previous"]["onTheEarlierSources"].update({"recovery:r18": "PrincipalReused"}), "a trial that answers differently"),
        (lambda p: p["previous"]["onTheEarlierSources"].update({"recovery:never": "ACCEPT"}), "steps of the script"),
        (lambda p: p["previous"]["onTheEarlierSources"].pop("recovery:r18"), "the declared one among them"),
    ):
        q = json.loads(json.dumps(now))
        edit(q)
        with pytest.raises(SystemExit, match=why):
            tool.controls(q, then)
