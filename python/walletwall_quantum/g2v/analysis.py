"""Join every party's answer on every case, and the battery replay with its sealed baseline.

A party is one of the six validated implementations, noble (the JavaScript library the harness runs) or the on-chain
verifier (``evm``). Each answer is one of:

    accepted     the verification answered yes
    rejected     the verification answered no
    refused      the input never reached the verification, or the tool around it declined it (a revert, a raised
                 error, an adapter that cannot express the input)
    anything else (unsupported, aborted, harness-failure, no-verdict, unexpected) is an anomaly: it is counted on its
    own and is never read as a rejection.

A positive case needs every party to accept. A negative case needs no party to accept and every party to reject or
refuse. A negative case on which some parties reject and others refuse is a difference of level, not of verdict: it
is listed, with every party's answer, and is not a failure.
"""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from ..emc.analysis import classify, record_text
from . import ID, PARAMETER_SET, lifecycle
from .cases import check_messages, expected_case_ids

SCHEMA = "walletwall.quantum-lab/gen2-verifier-conformance-01/analysis.v1"
NATIVE = ("dilithium-py", "integritychain", "libcrux-avx2", "libcrux-portable", "openssl", "rustcrypto")
PARTIES = (*NATIVE, "noble", "evm")
EVM_CLASS = {"ACCEPT": "accepted", "REJECT": "rejected", "REVERT": "refused", "NO_VERDICT": "no-verdict", "UNEXPECTED": "unexpected"}
NOBLE_CLASS = {"ACCEPT": "accepted", "REJECT": "rejected", "THROW": "refused"}
ANSWERS = ("accepted", "rejected", "refused")


class AnalysisError(ValueError):
    """The records do not belong together, or one is incomplete: nothing may be concluded from them."""


def stats(xs: Sequence[int]) -> dict[str, int]:
    if not xs:
        raise AnalysisError("statistics of nothing")
    s = sum(xs)
    return {"n": len(xs), "min": min(xs), "max": max(xs), "mean": (2 * s + len(xs)) // (2 * len(xs))}


def party_classes(native: Mapping[str, str], row: Mapping[str, Any]) -> dict[str, str]:
    """Every party's answer on one case. A party that gave none is a harness failure, not a silent omission."""
    out = {}
    for name in NATIVE:
        if name not in native:
            raise AnalysisError(f"{row['id']}: no opinion of {name}")
        out[name] = native[name]
    if row["noble"] not in NOBLE_CLASS or row["evm"]["outcome"] not in EVM_CLASS or row["evm"].get("forwardedNoVerdict"):
        raise AnalysisError(f"{row['id']}: unknown outcome")
    out["noble"] = NOBLE_CLASS[row["noble"]]
    out["evm"] = EVM_CLASS[row["evm"]["outcome"]]
    return out


def judge(expect: str, classes: Mapping[str, str]) -> dict[str, Any]:
    """What one case shows: which parties accepted what must be rejected, which did not accept what must be accepted,
    which gave no answer at all, and whether the answers of a negative case differ in level."""
    if expect not in ("ACCEPT", "REJECT"):
        raise AnalysisError(f"unknown expectation {expect}")
    anomalies = sorted(p for p, c in classes.items() if c not in ANSWERS)
    false_accept = sorted(p for p, c in classes.items() if expect == "REJECT" and c == "accepted")
    false_reject = sorted(p for p, c in classes.items() if expect == "ACCEPT" and c in ("rejected", "refused"))
    answered = {c for c in classes.values() if c in ANSWERS}
    split = expect == "REJECT" and not false_accept and answered == {"rejected", "refused"}
    ok = not anomalies and not false_accept and not false_reject
    return {"ok": ok, "falseAccept": false_accept, "falseReject": false_reject, "anomalies": anomalies, "levelDifference": split}


def change_of(case_id: str, profile: str) -> str:
    """The stated change of a negative case, without its profile: N/<profile>/<change>."""
    prefix = f"N/{profile}/"
    if not case_id.startswith(prefix):
        raise AnalysisError(f"{case_id}: not a negative case of {profile}")
    return case_id[len(prefix) :]


def _by_id(rows: Sequence[Mapping[str, Any]], what: str) -> dict[str, Mapping[str, Any]]:
    out = {r["id"]: r for r in rows}
    if len(out) != len(rows):
        raise AnalysisError(f"duplicate ids in {what}")
    return out


def conformance(
    cases: Sequence[Mapping[str, Any]], native: Mapping[str, Any], verdicts: Sequence[Mapping[str, Any]], expected: set[str]
) -> dict[str, Any]:
    rows = _by_id(verdicts, "the on-chain verdicts")
    ids = [c["id"] for c in cases]
    if set(ids) != expected:
        raise AnalysisError("the cases are not exactly the ones the plan calls for")
    if set(ids) != set(rows) or set(ids) != set(native["opinions"]) or len(set(ids)) != len(ids):
        raise AnalysisError("the cases, the opinions and the on-chain verdicts are not about the same cases")
    table = []
    for c in cases:
        r = rows[c["id"]]
        if r["expect"] != c["expect"] or r["family"] != c["family"]:
            raise AnalysisError(f"{c['id']}: the on-chain record holds another expectation")
        classes = party_classes(native["opinions"][c["id"]], r)
        table.append(
            {
                "id": c["id"],
                "family": c["family"],
                "profile": c["profile"],
                "expect": c["expect"],
                "what": c["what"],
                "wellFormed": c["wellFormed"],
                "classes": classes,
                **judge(c["expect"], classes),
            }
        )
    positives = [t for t in table if t["family"] == "positive"]
    negatives = [t for t in table if t["family"] == "negative"]
    if not positives or not negatives:
        raise AnalysisError("a run needs positive and negative cases")
    level = [t for t in negatives if t["levelDifference"]]
    # the level differences by stated change: which parties refuse where the others reject, and on how many profiles
    by_change: dict[str, dict[str, Any]] = {}
    for t in level:
        ch = change_of(t["id"], t["profile"])
        key = json.dumps(t["classes"], sort_keys=True)
        g = by_change.setdefault(f"{ch}|{key}", {"change": ch, "classes": t["classes"], "profiles": [], "what": t["what"]})
        g["profiles"].append(t["profile"])
    summary = {
        "cases": len(table),
        "positives": len(positives),
        "negatives": len(negatives),
        "positivesAcceptedByEveryParty": sum(1 for t in positives if all(c == "accepted" for c in t["classes"].values())),
        "negativesAcceptedByNoParty": sum(1 for t in negatives if not t["falseAccept"]),
        "negativesRejectedByEveryParty": sum(1 for t in negatives if all(c == "rejected" for c in t["classes"].values())),
        "negativesWithALevelDifference": len(level),
        "falseAccepts": sum(len(t["falseAccept"]) for t in table),
        "falseRejects": sum(len(t["falseReject"]) for t in table),
        "anomalies": sum(len(t["anomalies"]) for t in table),
        "malformedNegatives": sum(1 for t in negatives if not t["wellFormed"]),
        "wellFormedNegativesRefusedBySomeParty": sum(1 for t in negatives if t["wellFormed"] and "refused" in t["classes"].values()),
    }
    per_party = {p: dict(sorted(Counter(t["classes"][p] for t in negatives).items())) for p in PARTIES}
    return {
        "table": table,
        "summary": summary,
        "negativeAnswersByParty": per_party,
        "verdictDisagreements": [t for t in table if t["falseAccept"] or t["falseReject"]],
        "anomalies": [t for t in table if t["anomalies"]],
        "levelDifferences": sorted(by_change.values(), key=lambda g: g["change"]),
    }


def signatures(cases: Sequence[Mapping[str, Any]], native: Mapping[str, Any], verdicts: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Whether every implementation produced the same bytes: the six through the batch format, noble in the harness."""
    rows = _by_id(verdicts, "the on-chain verdicts")
    out = []
    for c in cases:
        if c["family"] != "positive":
            continue
        who = native["signatures"].get(c["id"], {})
        identical = sorted(n for n, v in who.items() if v == "identical")
        out.append(
            {
                "id": c["id"],
                "identical": identical,
                "others": {n: v for n, v in who.items() if v != "identical"},
                "nobleEqual": rows[c["id"]].get("nobleSignatureEqual") is True,
            }
        )
    return {
        "positives": len(out),
        "identicalFromAllSix": sum(1 for s in out if s["identical"] == sorted(NATIVE)),
        "nobleEqual": sum(1 for s in out if s["nobleEqual"]),
        "rows": out,
        "optionalConstructions": {k: v for k, v in sorted(native["signatures"].items()) if k.startswith("X/")},
    }


def keygen(world: Mapping[str, Any], native: Mapping[str, Any]) -> dict[str, Any]:
    out = {}
    for k in world["keys"]:
        who = native["keygen"].get(k["id"], {})
        out[k["id"]] = {"identical": sorted(n for n, v in who.items() if v == "identical"), "pkSha512": k["pkSha512"]}
    return {"keys": out, "everyKeyFromAllSix": all(v["identical"] == sorted(NATIVE) for v in out.values()) and bool(out)}


def is_version2(plan: Mapping[str, Any]) -> bool:
    """A plan that states its closures (version 2 or later)."""
    return str(plan.get("schema", "")).endswith(("/plan.v2", "/plan.v3", "/plan.v4"))


def is_version3(plan: Mapping[str, Any]) -> bool:
    """A plan whose closures carry a script of state transitions."""
    return str(plan.get("schema", "")).endswith("/plan.v3")


PERMITS = "permits"
TIMING_REFUSALS = ("Expired", "TooEarly", "RecoveryExpired", "RecoveryLive", "NoRecovery")
GENERATION_FIELDS = ("credentialGeneration", "guardianGeneration", "boundGuardianGeneration")


STRUCTURAL_REFUSALS = ("Expired", "RecoveryLive", "NoRecovery", "ChallengeExhausted", "TooEarly", "RecoveryExpired", "BadNonce", "BadSeats")
COUNTERS = ("cancelNonce", "challengesUsed", "classicalCancellationSecondsUsed")


def watches_state(plan: Mapping[str, Any]) -> bool:
    """A plan that has the closure's storage read around every step, and its balance and counters after it."""
    return "storageSlots" in plan


def initial_state(c: Mapping[str, Any]) -> dict[str, Any]:
    """A closure as deployed, as far as the plan alone says: nothing done, nothing recorded, the minted balance."""
    return {
        "credentialGeneration": 0,
        "guardianGeneration": 0,
        "spendNonce": 0,
        "guardianNonce": 0,
        "cancelNonce": 0,
        "challengesUsed": 0,
        "classicalCancellationSecondsUsed": 0,
        "assetBalance": int(c["mint"]),
        "request": None,
    }


def applied(st: Mapping[str, Any], call: Mapping[str, Any], at: int, c: Mapping[str, Any]) -> dict[str, Any]:
    """The state an accepted call leaves, derived from the plan alone. What each function changes is read from the
    pinned sources: a spend uses its nonce and moves the amount; every guardian act but the execution uses the
    guardians' nonce; a classical cancellation uses its own nonce, is counted, and is accounted in the seconds the
    request had waited; an execution returns that count and those seconds to zero, and nothing else does."""
    out = {**st, "request": dict(st["request"]) if st["request"] else None}
    act = call["act"]
    if act == "spend":
        out["spendNonce"] += 1
        out["assetBalance"] -= int(call["amount"])
    elif act == "cancelRecovery":
        out["cancelNonce"] += 1
        out["challengesUsed"] += 1
        out["classicalCancellationSecondsUsed"] += at - st["request"]["initiatedAt"]
        out["request"] = None
    elif act == "executeRecovery":
        out["credentialGeneration"] += 1
        out["challengesUsed"] = 0
        out["classicalCancellationSecondsUsed"] = 0
        out["request"] = None
    else:
        out["guardianNonce"] += 1
        if act == "recover":
            out["credentialGeneration"] += 1
        elif act == "rotateGuardians":
            out["guardianGeneration"] += 1
        elif act == "cancelRecoveryByQuorum":
            out["request"] = None
        elif act == "initiateRecovery":
            executable = at + int(c["parameters"]["recoveryDelay"]["value"])
            out["request"] = {
                "requestNonce": int(call["nonce"]),
                "initiatedAt": at,
                "executableAt": executable,
                "expiresAt": executable + int(c["parameters"]["recoveryExpiry"]["value"]),
                "boundGuardianGeneration": st["guardianGeneration"],
            }
    return out


def structural_rule(st: Mapping[str, Any], call: Mapping[str, Any], at: int, c: Mapping[str, Any]) -> str | None:
    """The refusal a call must meet before any signature is read, or None: derived from the plan alone, in the
    order the pinned sources check (deadline; whether a request is live, counted out, early or expired; the nonce;
    the seats). A call it does not refuse may still be refused for its parties or its signatures."""
    act = call["act"]
    request = st["request"]
    live = request is not None and at < request["expiresAt"]
    if "deadline" in call and at > int(call["deadline"]):
        return "Expired"
    if act == "initiateRecovery" and live:
        return "RecoveryLive"
    if act in ("cancelRecovery", "cancelRecoveryByQuorum") and not live:
        return "NoRecovery"
    if act == "cancelRecovery" and st["challengesUsed"] >= int(c["parameters"]["challengeLimit"]["value"]):
        return "ChallengeExhausted"
    if act == "executeRecovery":
        if request is None:
            return "NoRecovery"
        if at < request["executableAt"]:
            return "TooEarly"
        if at >= request["expiresAt"]:
            return "RecoveryExpired"
    nonce = {"spend": "spendNonce", "cancelRecovery": "cancelNonce", "executeRecovery": None}.get(act, "guardianNonce")
    if nonce is not None and int(call["nonce"]) != st[nonce]:
        return "BadNonce"
    if "seats" in call:
        seats = [int(x[0]) for x in call["seats"]]
        if not (len(seats) == 2 and seats[0] < seats[1] <= 2):
            return "BadSeats"
    return None


def state_matches(reports: Mapping[str, Any] | None, st: Mapping[str, Any], c: Mapping[str, Any]) -> bool:
    """What a closure reported through its getters against a derived state: generations, nonces, balance, the
    counters the plan watches and the recorded request."""
    if reports is None:
        return False
    names = ["credentialGeneration", "guardianGeneration", "spendNonce", "guardianNonce", "assetBalance", *c.get("observe", [])]
    if any(int(reports[n]) != st[n] for n in names):
        return False
    if not (reports.get("credentialIsTheModels") is True and reports.get("rosterIsTheModels") is True):
        return False
    reported = reports.get("request")
    if st["request"] is None or "requestGetter" not in c:
        return reported is None
    # who the request names is the runner's comparison of the closure's record with the party the plan names
    return (
        reported is not None
        and reported.get("incomingIsTheModels") is True
        and all(int(reported[k]) == v for k, v in st["request"].items())
    )


def timing_refusals_of(plan: Mapping[str, Any]) -> set[str]:
    """The timing refusals the functions a plan scripts can give: each must be required of at least one step."""
    acts = {s["act"] for c in plan["closures"] for s in c["script"]}
    out = {"Expired"} if any("deadline" in s for c in plan["closures"] for s in c["script"]) else set()
    if "executeRecovery" in acts:
        out |= {"TooEarly", "RecoveryExpired", "NoRecovery"}
    if "initiateRecovery" in acts:
        out |= {"RecoveryLive"}
    if "cancelRecoveryByQuorum" in acts or "cancelRecovery" in acts:
        out |= {"NoRecovery"}
    return out


def transitions(plan: Mapping[str, Any], world: Mapping[str, Any]) -> dict[str, Any]:
    """The scripted steps of a version-3 plan: authorization behaviour of the closures, observed, kept apart from the
    conformance of the verifier.

    Every step the plan states must have been made, in order, at its pinned block time, with the outcome the plan
    expects. Three things are derived again here, from the plan's steps alone and without the closures: the
    generations after each accepted step of the main line (a recovery advances the credential generation, a roster
    replacement the guardian generation); the window of each recorded request (the initiation's block time plus the
    delay, then plus the expiry); and what the timing rules read from the pinned sources say of each step. Those
    rules: a call is refused after its deadline and not in the second of it; a request is executable from its first
    second and no longer in the second it expires, and not at all when none is recorded; while a request has not
    expired another cannot be initiated; and a request can be cancelled only while it is recorded and has not expired. A rule either names the refusal it
    requires, or permits the step (then no timing refusal may be the outcome), or does not apply.
    """
    made = world.get("transitions", [])
    rows = []
    watch = watches_state(plan)
    classical: list[dict[str, Any]] = []
    stages: dict[str, dict[str, Any]] = {}
    at_stage: dict[str, Any] = {}
    i = 0
    for c in plan["closures"]:
        cred = guard = 0
        st = initial_state(c)
        request: dict[str, int] | None = None
        for s in c["script"]:
            if i >= len(made):
                raise AnalysisError("fewer steps were made than the plan states")
            m = made[i]
            i += 1
            if (m["closure"], m["id"], m["act"], m["at"], m["minedAt"], m["expect"], m["trial"]) != (
                c["id"],
                s["id"],
                s["act"],
                s["at"],
                s["at"],
                s["expect"],
                s.get("trial", False),
            ):
                raise AnalysisError(f"{c['id']}/{s['id']}: the step made is not the step the plan states")
            at = int(s["at"])
            # what the timing rules say of this step, whatever else may refuse it
            timing = None
            live = request is not None and at < request["expiresAt"]
            # a replay is judged as the call it sends again
            call = next(x for x in c["script"] if x["id"] == s["of"]) if s["act"] == "replay" else s
            if "deadline" in call:
                timing = "Expired" if at > int(call["deadline"]) else PERMITS
            if timing in (None, PERMITS):
                if call["act"] == "executeRecovery":
                    if request is None:
                        timing = "NoRecovery"
                    else:
                        timing = (
                            "TooEarly" if at < request["executableAt"] else "RecoveryExpired" if at >= request["expiresAt"] else PERMITS
                        )
                elif call["act"] == "initiateRecovery" and request is not None:
                    timing = "RecoveryLive" if live else PERMITS
                elif call["act"] in ("cancelRecoveryByQuorum", "cancelRecovery"):
                    timing = PERMITS if live else "NoRecovery"
            timing_holds = (m["outcome"] not in TIMING_REFUSALS) if timing in (None, PERMITS) else m["outcome"] == timing
            row = {
                "closure": c["id"],
                "id": s["id"],
                "act": s["act"],
                "trial": s.get("trial", False),
                "what": s["what"],
                "at": at,
                "expect": s["expect"],
                "outcome": m["outcome"],
                "asExpected": m["outcome"] == s["expect"],
                "timingRule": timing or "none applies",
                "minedAt": int(m["minedAt"]),
                "blockNumber": int(m["blockNumber"]),
                "timingHolds": timing_holds,
                "gasUsed": int(m["gasUsed"]),
            }
            if not s.get("trial", False):
                if m["outcome"] != "ACCEPT":
                    raise AnalysisError(f"{c['id']}/{s['id']}: a step of the main line was not accepted")
                if s["act"] in ("recover", "executeRecovery"):
                    cred += 1
                if s["act"] == "rotateGuardians":
                    guard += 1
                if s["act"] == "initiateRecovery":
                    executable = at + int(c["parameters"]["recoveryDelay"]["value"])
                    request = {
                        "requestNonce": int(s["nonce"]),
                        "executableAt": executable,
                        "expiresAt": executable + int(c["parameters"]["recoveryExpiry"]["value"]),
                        "boundGuardianGeneration": guard,
                    }
                if s["act"] in ("executeRecovery", "cancelRecoveryByQuorum", "cancelRecovery"):
                    request = None
                reported = m["after"]["closureReports"].get("request")
                row["requestHolds"] = (
                    reported is None if request is None else reported is not None and all(int(reported[k]) == v for k, v in request.items())
                )
                derived = {"credentialGeneration": cred, "guardianGeneration": guard}
                after = m["after"]["closureReports"]
                row["generationsAfter"] = derived
                row["generationsHold"] = (int(after["credentialGeneration"]), int(after["guardianGeneration"])) == (cred, guard)
                at_stage[f"{c['id']}:{s['id']}"] = {**derived, **(request or {})}
            if watch:
                # the state, derived a second way and in full: before the call, what must refuse it before any
                # signature is read; after it, what the closure must report, and whether its storage may have moved
                rule = structural_rule(st, call, at, c)
                accepted = m["outcome"] == "ACCEPT"
                row["structuralRule"] = rule or "none requires a refusal"
                row["structuralHolds"] = m["outcome"] == rule if rule else m["outcome"] not in STRUCTURAL_REFUSALS
                after = applied(st, call, at, c) if accepted else st
                if not row["trial"]:
                    reported = m["after"]["closureReports"]
                else:
                    reported = m.get("afterTrial") if accepted else m.get("afterRefusal")
                row["storageUnchanged"] = m["storageUnchanged"]
                row["stateHolds"] = (
                    state_matches(reported, after, c)
                    and m["storageUnchanged"] is (not accepted)
                    and (not row["trial"] or state_matches(m["restored"], st, c))
                )
                if accepted and call["act"] == "cancelRecovery":
                    # the accounting, from what the closure itself reported after the cancellation: its count against
                    # its limit, its seconds against the bound it reports, and that bound against the plan's arithmetic
                    limit = int(c["parameters"]["challengeLimit"]["value"])
                    bound = limit * (int(c["parameters"]["recoveryDelay"]["value"]) + int(c["parameters"]["recoveryExpiry"]["value"]))
                    said = reported or {}
                    count, seconds = int(said.get("challengesUsed", -1)), int(said.get("classicalCancellationSecondsUsed", -1))
                    said_bound = int(said.get(c["boundGetter"], -1))
                    classical.append(
                        {
                            "closure": c["id"],
                            "id": s["id"],
                            "trial": row["trial"],
                            "at": at,
                            "requestInitiatedAt": st["request"]["initiatedAt"],
                            "secondsOfThisRequest": at - st["request"]["initiatedAt"],
                            "countReported": count,
                            "limit": limit,
                            "secondsReported": seconds,
                            "boundReported": said_bound,
                            "boundIsThePlansArithmetic": said_bound == bound,
                            "asDerived": (count, seconds) == (after["challengesUsed"], after["classicalCancellationSecondsUsed"]),
                            "withinBound": 0 <= count <= limit and 0 <= seconds <= said_bound == bound,
                        }
                    )
                if not row["trial"]:
                    st = after
            rows.append(row)
    if i != len(made):
        raise AnalysisError("more steps were made than the plan states")
    # every profile's expectations against what is derived here for its stage; and, for each message function of
    # each closure, the profiles in whose message every generation is nonzero and no two are the same: only there
    # would a message that carried one generation in another's slot differ from the expected one. A generation
    # bound to a request must also differ from the closure's current one, which the message does not carry.
    functions: dict[tuple[str, str], list[str]] = {}
    for p in plan["profiles"]:
        want = at_stage.get(p["stage"])
        if want is None:
            raise AnalysisError(f"{p['id']}: its stage is no accepted step of the main line")
        holds = all(str(want.get(k)) == v for k, v in p["expect"].items())
        carried = [want.get(name) for name, _ in p["layout"] if name in GENERATION_FIELDS]
        if len(carried) != 2:
            raise AnalysisError(f"{p['id']}: a message carries two generations, its layout names {len(carried)}")
        apart = all(carried) and carried[0] != carried[1]
        if len(carried) == 2 and "boundGuardianGeneration" not in want and any(n == "boundGuardianGeneration" for n, _ in p["layout"]):
            raise AnalysisError(f"{p['id']}: its message names a request, and none is recorded at its stage")
        if any(name == "boundGuardianGeneration" for name, _ in p["layout"]):
            apart = apart and want["boundGuardianGeneration"] != want["guardianGeneration"]
        told = functions.setdefault((p["stage"].split(":")[0], p["messageFunction"]), [])
        if apart:
            told.append(p["id"])
        st = stages.setdefault(
            p["stage"],
            {
                "stage": p["stage"],
                "credentialGeneration": want["credentialGeneration"],
                "guardianGeneration": want["guardianGeneration"],
                "boundGuardianGeneration": want.get("boundGuardianGeneration"),
                "profiles": 0,
                "expectationsHold": True,
            },
        )
        st["profiles"] += 1
        st["expectationsHold"] = st["expectationsHold"] and holds
    main = [r for r in rows if not r["trial"]]
    watched: dict[str, Any] = {}
    if watch:
        refused = [r for r in rows if r["outcome"] != "ACCEPT"]
        watched = {
            "everyStructuralRuleHolds": all(r["structuralHolds"] for r in rows),
            "structuralRefusalsRequired": dict(
                sorted(Counter(r["structuralRule"] for r in rows if r["structuralRule"] in STRUCTURAL_REFUSALS).items())
            ),
            "refusedSteps": len(refused),
            "refusedStepsThatLeftTheStateAndStorageAsTheyWere": sum(1 for r in refused if r["stateHolds"] and r["storageUnchanged"]),
            "acceptedSteps": len(rows) - len(refused),
            "acceptedStepsThatLeftTheDerivedState": sum(1 for r in rows if r["outcome"] == "ACCEPT" and r["stateHolds"]),
            "everyStateHolds": all(r["stateHolds"] for r in rows),
            "classicalCancellations": classical,
            "classicalAccountingWithinItsBound": all(x["withinBound"] and x["asDerived"] for x in classical),
        }
    trials = [r for r in rows if r["trial"]]
    return {
        "steps": rows,
        **watched,
        "stages": sorted(stages.values(), key=lambda x: x["stage"]),
        "mainLine": len(main),
        "trials": len(trials),
        "trialsAccepted": sum(1 for r in trials if r["outcome"] == "ACCEPT"),
        "trialsRefused": sum(1 for r in trials if r["outcome"] != "ACCEPT"),
        "refusalsByError": dict(sorted(Counter(r["outcome"] for r in trials if r["outcome"] != "ACCEPT").items())),
        "everyStepAsExpected": all(r["asExpected"] for r in rows) and bool(rows),
        "everyTimingRuleHolds": all(r["timingHolds"] for r in rows),
        "stepsUnderATimingRule": sum(1 for r in rows if r["timingRule"] != "none applies"),
        "stepsATimingRuleRefuses": sum(1 for r in rows if r["timingRule"] not in ("none applies", PERMITS)),
        "timingRefusalsRequired": sorted({r["timingRule"] for r in rows if r["timingRule"] not in ("none applies", PERMITS)}),
        "generationsHold": all(r["generationsHold"] and r["requestHolds"] for r in main)
        and all(st["expectationsHold"] for st in stages.values()),
        "messageFunctions": [
            {"closure": c, "messageFunction": f, "profilesThatTellTheSlotsApart": ids} for (c, f), ids in sorted(functions.items())
        ],
        "everyMessageFunctionTellsTheSlotsApart": all(functions.values()) and bool(functions),
    }


def requests(plan: Mapping[str, Any], world: Mapping[str, Any]) -> dict[str, Any]:
    """The requests a version-2 plan states, each made once at a pinned block time: the record of each against the
    plan, and its window computed again here from the pinned time and the plan's two parameters."""
    stated = {c["id"]: c for c in plan.get("closures", []) if "request" in c}
    made = world.get("requests", {})
    if set(stated) != set(made):
        raise AnalysisError("the requests made are not the requests the plan states")
    rows = []
    for cid, c in sorted(stated.items()):
        r, m = c["request"], made[cid]
        at = int(r["blockTimestamp"])
        executable = at + int(c["parameters"]["recoveryDelay"]["value"])
        expires = executable + int(c["parameters"]["recoveryExpiry"]["value"])
        rows.append(
            {
                "closure": cid,
                "function": m["function"],
                "pinnedBlockTime": at,
                "minedAt": int(m["minedAt"]),
                "executableAt": executable,
                "expiresAt": expires,
                "holds": m["function"] == r["function"]
                and int(m["minedAt"]) == at
                and int(m["executableAt"]) == executable
                and int(m["expiresAt"]) == expires
                and m["nonce"] == r["nonce"]
                and m["deadline"] == r["deadline"],
            }
        )
    return {"requests": rows, "everyRequestHolds": all(r["holds"] for r in rows)}


def messages(plan: Mapping[str, Any], world: Mapping[str, Any]) -> dict[str, Any]:
    check_messages(plan, world)
    version2 = is_version2(plan)
    closures = {c["contract"]: c for c in plan.get("closures", [])}
    rows = []
    for p in plan["profiles"]:
        mine = [m for m in world["messages"] if m["profile"] == p["id"]]
        lengths = {int(m["messageBytes"]) for m in mine}
        if lengths != {int(p["messageBytes"])}:
            raise AnalysisError(f"{p['id']}: message lengths {sorted(lengths)}")
        if p.get("headless"):
            # a message with no head (a fixed text that names no closure and no party): nothing is stated of it
            stated, holds = {}, True
        elif version2:
            # the source states the head's length, not the message's: the head ends with the party that signs
            closure = closures[p["contract"]]
            names = [f[0] for f in p["layout"]]
            head = sum(int(f[1]) for f in p["layout"][: names.index("signer.keyBlobHash1") + 1])
            stated = {"headBytes": head, "headStatedInSource": int(closure["headStatedInSource"])}
            holds = head == int(closure["headStatedInSource"])
        else:
            # a length the Vault's source states for this message (the first plan must give one for each)
            stated = {"statedInSource": int(p["statedInSource"])}
            holds = p["statedInSource"] == p["messageBytes"]
        rows.append(
            {
                "profile": p["id"],
                "source": p["source"],
                "messages": len(mine),
                "messageBytes": int(p["messageBytes"]),
                "fields": len(p["layout"]),
                **stated,
                "statedLengthHolds": holds,
                "contextBytes": len(p["context"]),
                "signer": p["signer"],
            }
        )
    return {
        "profiles": rows,
        "everyMessageIsItsLayout": True,
        "statedLengthsThatDoNotHold": [r["profile"] for r in rows if not r["statedLengthHolds"]],
    }


def battery(emc_cases: Mapping[str, Any], replay: Mapping[str, Any], baseline: Mapping[str, Any], entry: str) -> dict[str, Any]:
    """The ML-DSA-65 battery on this deployment against the sealed records of the baseline's entry: the same cases,
    and for each the same outcome, the same detail and the same gas."""
    cases = [c for c in emc_cases["cases"] if c["parameterSet"] == PARAMETER_SET]
    rows = _by_id(replay["cases"], "the replay")
    base = {v["id"]: v["entries"][entry] for v in baseline["verdicts"] if v["parameterSet"] == PARAMETER_SET and entry in v["entries"]}
    if {c["id"] for c in cases} != set(rows) or set(rows) != set(base) or not cases:
        raise AnalysisError("the replay, the case file and the baseline are not about the same cases")
    classes: Counter[str] = Counter()
    by_source: dict[str, Counter[str]] = {}
    differences = []
    equal = {"outcome": 0, "detail": 0, "gas": 0}
    outcomes: Counter[str] = Counter()
    beside_noble: Counter[str] = Counter()
    for c in cases:
        now, then = rows[c["id"]]["evm"], base[c["id"]]
        cls = classify(c["expected"], now["outcome"])
        classes[cls] += 1
        outcomes[now["outcome"]] += 1
        # how the verifier and noble each said no to an invalid case: the differences of level within the battery
        if c["expected"] == "invalid":
            how = now["detail"] if now["outcome"] == "REVERT" else now["outcome"]
            beside_noble[f"{how} | {rows[c['id']]['noble']}"] += 1
        by_source.setdefault(c["source"], Counter())[cls] += 1
        same = {k: str(now[k]) == str(then[k]) for k in equal}
        for k, v in same.items():
            equal[k] += int(v)
        if not all(same.values()):
            differences.append({"id": c["id"], "now": {k: str(now[k]) for k in equal}, "baseline": {k: str(then[k]) for k in equal}})
    return {
        "entry": entry,
        "cases": len(cases),
        "bySource": {s: dict(sorted(c.items())) for s, c in sorted(by_source.items())},
        "classes": dict(sorted(classes.items())),
        "falseAccepts": classes.get("false-accept", 0),
        "falseRejects": classes.get("false-reject", 0),
        "noVerdicts": classes.get("no-verdict", 0),
        "putToTheVerifier": len(cases) - outcomes.get("KEY_REFUSED", 0),
        "keyRefusedCases": outcomes.get("KEY_REFUSED", 0),
        "outcomes": dict(sorted(outcomes.items())),
        "invalidCasesVerifierBesideNoble": dict(sorted(beside_noble.items())),
        "sameOutcome": equal["outcome"],
        "sameDetail": equal["detail"],
        "sameGas": equal["gas"],
        "differences": differences,
        "keysPrepared": sum(1 for k in replay["keys"] if k["prepared"]),
        "keysRefused": sum(1 for k in replay["keys"] if not k["prepared"]),
    }


def costs(
    plan: Mapping[str, Any], world: Mapping[str, Any], table: Sequence[Mapping[str, Any]], verdicts: Sequence[Mapping[str, Any]]
) -> dict[str, Any]:
    rows = _by_id(verdicts, "the on-chain verdicts")
    out: dict[str, Any] = {"profiles": [], "negatives": {}}
    for p in plan["profiles"]:
        pos = [rows[t["id"]] for t in table if t["family"] == "positive" and t["profile"] == p["id"]]
        if any(r["evm"]["outcome"] != "ACCEPT" or r["transaction"]["status"] != "0x1" for r in pos):
            raise AnalysisError(f"{p['id']}: a cost is kept only beside an accepted signature")
        out["profiles"].append(
            {
                "profile": p["id"],
                "messageBytes": int(p["messageBytes"]),
                "contextBytes": len(p["context"]),
                "calldataBytes": stats([int(r["calldataBytes"]) for r in pos]),
                "forwardedGas": stats([int(r["evm"]["gas"]) for r in pos]),
                "transactionGas": stats([int(r["transaction"]["gasUsed"]) for r in pos]),
                "transactionExecutionGas": stats([int(r["transaction"]["executionGas"]) for r in pos]),
                "transactionCalldataGas": stats([int(r["transaction"]["calldataStandardGas"]) for r in pos]),
                "calldataFloorBinds": sum(1 for r in pos if r["transaction"]["floorBinds"]),
            }
        )
    for cls in ("rejected", "refused"):
        gas = [int(rows[t["id"]]["evm"]["gas"]) for t in table if t["family"] == "negative" and t["classes"]["evm"] == cls]
        if gas:
            out["negatives"][cls] = stats(gas)
    out["setKeyGas"] = stats([int(k["setKeyGas"]) for k in world["keys"]])
    out["expandedKeyBytes"] = sorted({int(k["expandedKeyBytes"]) for k in world["keys"]})
    out["deployGas"] = {d["id"]: int(d["deployGas"]) for d in world["deployments"]}
    out["runtimeBytes"] = {d["id"]: int(d["runtimeBytes"]) for d in world["deployments"]}
    # the Vault's own recorded figures, read from its measurement files: whole calls of the closures, not verifications
    out["vaultRecorded"] = {name: c["vaultMeasurements"] for name, c in sorted(world["closures"].items())}
    return out


CLASSES = (
    "Independently confirmed",
    "Behavior changed and verified",
    "Documentation clarification confirmed",
    "Unresolved",
    "Outside measured scope",
)
NOT_THE_CALL = ("trial", "expect", "what", "keep")


def revision(
    plan: Mapping[str, Any],
    world: Mapping[str, Any],
    conf: Mapping[str, Any],
    previous: Mapping[str, Any],
    lock: Mapping[str, Any],
) -> dict[str, Any]:
    """This study beside the sealed study it follows: what a later revision of the sources changed, and what the
    plan says of the findings that revision answers.

    `previous` is the earlier package's plan, world record, analysis and pin lock. A step is the same call when its
    closure, its id and everything the plan says of the call are the same; then its outcome must be the same too,
    unless the plan declares the difference, and a declared difference must be the one observed. A message is
    compared field by field. Nothing here says what a change is for: the plan quotes what engineering says, the
    runner looks for each quotation in the pinned files, and the class the plan gives a finding is held to what
    was measured.
    """
    declared = plan["previous"]
    then_plan, then_world, then_analysis = previous["plan"], previous["world"], previous["analysis"]

    # the pinned files, by path, under whichever commit each was read from
    def by_path(files: Mapping[str, str]) -> dict[str, str]:
        return {k.split("/", 1)[1]: v for k, v in files.items()}

    was_files, now_files = by_path(previous["lock"]["files"]), by_path(lock["files"])
    pins = {
        "filesPinned": len(now_files),
        "sameBytes": sum(1 for k, v in now_files.items() if was_files.get(k) == v),
        "changed": sorted(k for k, v in now_files.items() if k in was_files and was_files[k] != v),
        "added": sorted(k for k in now_files if k not in was_files),
        "noLongerRead": sorted(k for k in was_files if k not in now_files),
        "commitsThen": dict(previous["lock"]["commits"]),
        "commitsNow": dict(lock["commits"]),
    }

    # the deployed closures
    then_code = {d["id"]: d for d in then_world["deployments"]}
    code = []
    for c in plan["closures"]:
        now_d = next(d for d in world["deployments"] if d["id"] == c["contract"])
        was_d = then_code[c["contract"]]
        differs = now_d["runtimeSha512"] != was_d["runtimeSha512"]
        code.append(
            {
                "closure": c["id"],
                "runtimeBytesThen": int(was_d["runtimeBytes"]),
                "runtimeBytesNow": int(now_d["runtimeBytes"]),
                "codeDiffers": differs,
                "asDeclared": differs is declared["closureCodeDiffers"][c["id"]],
            }
        )

    # the same labels are meant to give the same keys, parties and addresses in both studies: compared, not assumed
    def parties(w: Mapping[str, Any]) -> dict[str, Any]:
        return {
            "chainId": w["chainId"],
            "keys": {k["id"]: (k["handle"], k["pkSha512"], k["blobCodeHash0"], k["blobCodeHash1"]) for k in w["keys"]},
            "closures": {name: (c["address"], c["asset"]) for name, c in w["closures"].items()},
        }

    then_parties, now_parties = parties(then_world), parties(world)
    now_principals = world["principals"]
    same_parties = then_parties == now_parties and all(now_principals.get(k) == v for k, v in then_world["principals"].items())
    setting = {
        "keys": len(now_parties["keys"]),
        "principalsThen": len(then_world["principals"]),
        "principalsNow": len(now_principals),
        "theSameKeysPartiesAndAddresses": same_parties,
    }

    # the scripted steps
    def calls(doc: Mapping[str, Any]) -> dict[tuple[str, str], dict[str, Any]]:
        return {(c["id"], s["id"]): {k: v for k, v in s.items() if k not in NOT_THE_CALL} for c in doc["closures"] for s in c["script"]}

    then_calls, now_calls = calls(then_plan), calls(plan)
    then_made = {(m["closure"], m["id"]): m for m in then_world["transitions"]}
    now_made = {(m["closure"], m["id"]): m for m in world["transitions"]}
    both = [k for k in now_made if k in then_made]
    other_call = sorted(f"{c}:{i}" for c, i in both if then_calls[(c, i)] != now_calls[(c, i)])
    want = {(d["closure"], d["id"]): d for d in declared["differences"]}
    differences = []
    for k in both:
        was, now = then_made[k]["outcome"], now_made[k]["outcome"]
        if was != now or k in want:
            d = want.get(k)
            differences.append(
                {
                    "closure": k[0],
                    "id": k[1],
                    "was": was,
                    "now": now,
                    "declared": d is not None,
                    "asDeclared": d is not None and (d["was"], d["now"]) == (was, now) and was != now,
                    "why": d["why"] if d else "",
                }
            )
    # a step that moved the closure on in one study and is a trial in the other
    left_the_main_line = sorted(k for k in both if then_made[k]["trial"] != now_made[k]["trial"])
    # where a trial is the same call with the same outcome in both: the state it left before its snapshot was restored,
    # and the state restored
    same_trials = [k for k in both if then_made[k]["trial"] and now_made[k]["trial"] and then_made[k]["outcome"] == now_made[k]["outcome"]]
    same_trial_states = sum(
        1 for k in same_trials if all(then_made[k].get(x) == now_made[k].get(x) for x in ("restored", "afterTrial", "afterRefusal"))
    )
    gone = sorted(k for k in then_made if k not in now_made)
    gone_declared = sorted((d["closure"], d["id"]) for d in declared["removed"])
    why_gone = {(d["closure"], d["id"]): d["why"] for d in declared["removed"]}
    # where a step moved the closure on in both studies, the state it left: what each closure reported after it
    moved = [k for k in both if not then_made[k]["trial"] and not now_made[k]["trial"]]
    same_state = sum(1 for k in moved if then_made[k]["after"]["closureReports"] == now_made[k]["after"]["closureReports"])
    per_closure = []
    for c in plan["closures"]:
        mine = [k for k in both if k[0] == c["id"]]
        accepted = [k for k in mine if then_made[k]["outcome"] == "ACCEPT" == now_made[k]["outcome"]]
        deltas = [int(now_made[k]["gasUsed"]) - int(then_made[k]["gasUsed"]) for k in accepted]
        per_closure.append(
            {
                "closure": c["id"],
                "stepsThen": sum(1 for k in then_made if k[0] == c["id"]),
                "stepsNow": sum(1 for k in now_made if k[0] == c["id"]),
                "inBoth": len(mine),
                "sameOutcome": sum(1 for k in mine if then_made[k]["outcome"] == now_made[k]["outcome"]),
                "added": sum(1 for k in now_made if k[0] == c["id"] and k not in then_made),
                "removed": sum(1 for k in gone if k[0] == c["id"]),
                "acceptedInBoth": len(accepted),
                "acceptedWithTheSameGas": sum(1 for d in deltas if d == 0),
                "gasDifferenceLeast": min(deltas, default=0),
                "gasDifferenceMost": max(deltas, default=0),
            }
        )
    steps = {
        "inBoth": len(both),
        "notTheSameCall": other_call,
        "sameOutcome": sum(1 for k in both if then_made[k]["outcome"] == now_made[k]["outcome"]),
        "differences": differences,
        "removed": [{"closure": c, "id": i, "why": why_gone.get((c, i), "")} for c, i in gone],
        "added": sorted(f"{c}:{i}" for c, i in now_made if (c, i) not in then_made),
        "movedTheClosureOnInBoth": len(moved),
        "ofWhichLeftTheSameState": same_state,
        "leftTheMainLine": [f"{c}:{i}" for c, i in left_the_main_line],
        "trialsWithTheSameOutcomeInBoth": len(same_trials),
        "ofWhichLeftAndRestoredTheSameStates": same_trial_states,
        "byClosure": per_closure,
    }

    # the messages, field by field
    then_messages = {m["id"]: m for m in then_world["messages"]}
    same_messages_read = set(then_messages) == {m["id"] for m in world["messages"]}
    closure_of = {p["id"]: p["stage"].split(":")[0] for p in plan["profiles"]}
    by_closure: dict[str, dict[str, Any]] = {}
    for m in world["messages"]:
        was_m = then_messages.get(m["id"])
        if was_m is None:
            raise AnalysisError(f"{m['id']}: the earlier study read no such message")
        a, b = dict(was_m["fields"]), dict(m["fields"])
        differing = tuple(sorted(k for k in set(a) | set(b) if a.get(k) != b.get(k)))
        row = by_closure.setdefault(
            closure_of[m["profile"]], {"messages": 0, "sameBytes": 0, "fieldsThatDiffer": Counter(), "otherLength": 0}
        )
        row["messages"] += 1
        row["sameBytes"] += m["messageSha512"] == was_m["messageSha512"]
        row["otherLength"] += m["messageBytes"] != was_m["messageBytes"]
        row["fieldsThatDiffer"][", ".join(differing) or "none"] += 1
    messages_ = []
    for c in plan["closures"]:
        row = by_closure.get(c["id"], {"messages": 0, "sameBytes": 0, "fieldsThatDiffer": Counter(), "otherLength": 0})
        expected = ", ".join(sorted(declared["messageFieldsThatDiffer"][c["id"]])) or "none"
        messages_.append(
            {
                "closure": c["id"],
                "messages": row["messages"],
                "sameBytes": row["sameBytes"],
                "otherLength": row["otherLength"],
                "fieldsThatDiffer": dict(sorted(row["fieldsThatDiffer"].items())),
                "declared": expected,
                "asDeclared": row["messages"] > 0 and set(row["fieldsThatDiffer"]) == {expected} and row["otherLength"] == 0,
            }
        )

    # the conformance part: the same cases, and each party's class on each
    then_table = {t["id"]: t["classes"] for t in then_analysis["conformance"]["table"]}
    now_table = {t["id"]: t["classes"] for t in conf["table"]}
    cases_ = {
        "casesThen": len(then_table),
        "casesNow": len(now_table),
        "sameCaseIds": set(then_table) == set(now_table),
        "casesWithEveryPartysClassUnchanged": sum(1 for k, v in now_table.items() if then_table.get(k) == v),
    }

    # the quotations, and the findings
    # a quotation is stated to be in its file, or, where the plan says so, to be on no line of it; either way the
    # runner's finding must be what the plan states
    found = {q["id"]: q for q in world.get("statements", [])}
    statements = []
    for q in plan.get("statements", []):
        seen = found.get(q["id"], {}).get("found")
        absent = q.get("absent") is True
        statements.append(
            {
                "id": q["id"],
                "commit": q["commit"],
                "file": q["file"],
                "text": q["text"],
                "statedAbsent": absent,
                "found": seen is True,
                "asStated": isinstance(seen, bool) and seen is not absent,
            }
        )
    in_source = {q["id"]: q["asStated"] for q in statements}
    changed = {(d["closure"], d["id"]) for d in differences if d["asDeclared"]}
    as_expected = {(m["closure"], m["id"]): m["outcome"] == m["expect"] for m in world["transitions"]}
    dispositions = []
    for f in plan.get("dispositions", []):
        keys = [tuple(x.split(":", 1)) for x in f["steps"]]
        if f["class"] not in CLASSES or any(k not in as_expected for k in keys):
            raise AnalysisError(f"{f['id']}: an unknown class, or a step that was not made")
        earlier = [k for k in keys if k in then_made]
        unchanged = [k for k in earlier if then_made[k]["outcome"] == now_made[k]["outcome"]]
        measured = bool(keys) and all(as_expected[k] for k in keys)
        quoted = bool(f["statements"]) and all(in_source.get(x) is True for x in f["statements"])
        if f["class"] == "Behavior changed and verified":
            # a step of the earlier study answers differently now, as declared; and the sources state the change
            holds = measured and quoted and any(k in changed for k in keys)
        elif f["class"] == "Documentation clarification confirmed":
            # nothing measured before answers differently now, and the sources now state it
            holds = measured and quoted and bool(earlier) and len(unchanged) == len(earlier)
        elif f["class"] == "Independently confirmed":
            holds = measured and len(unchanged) == len(earlier)
        else:
            holds = bool(f["observed"])
        dispositions.append(
            {
                "id": f["id"],
                "class": f["class"],
                "finding": f["finding"],
                "engineering": f["engineering"],
                "observed": f["observed"],
                "parts": [{"class": x["class"], "what": x["what"]} for x in f.get("parts", [])],
                "steps": len(keys),
                "stepsAlsoInThePreviousStudy": len(earlier),
                "ofWhichUnchanged": len(unchanged),
                "ofWhichChangedAsDeclared": sum(1 for k in keys if k in changed),
                "quotationsFound": sum(1 for x in f["statements"] if in_source.get(x) is True),
                "quotations": len(f["statements"]),
                "holds": holds,
            }
        )
    checks = {
        "theKeysPartiesAndAddressesAreTheSame": same_parties,
        "everyCommonStepIsTheSameCall": not other_call and bool(both),
        "onlyTheDeclaredStepsLeftTheMainLine": left_the_main_line == sorted(want),
        "theTrialsLeaveAndRestoreTheSameStates": same_trial_states == len(same_trials) > 0,
        "theSameMessagesAreRead": same_messages_read,
        "everyUndeclaredStepHasTheSameOutcome": all(d["declared"] for d in differences),
        "everyDeclaredDifferenceIsObserved": all(d["asDeclared"] for d in differences) and len(differences) == len(want),
        "theStepsNoLongerMadeAreTheDeclaredOnes": gone == gone_declared,
        "theMainLineLeavesTheSameStateWhereTheCallsAreTheSame": same_state == len(moved) > 0,
        "closureCodeDiffersAsDeclared": all(x["asDeclared"] for x in code),
        "messagesDifferOnlyAsDeclared": all(x["asDeclared"] for x in messages_),
        "theConformanceCasesAndClassesAreUnchanged": cases_["sameCaseIds"]
        and cases_["casesWithEveryPartysClassUnchanged"] == cases_["casesNow"] > 0,
        "everyQuotationIsInThePinnedSources": all(q["asStated"] for q in statements) and bool(statements),
        "everyDispositionIsSupported": all(d["holds"] for d in dispositions) and bool(dispositions),
    }
    return {
        "previous": {"evidence": declared["evidence"], "identity": declared["identity"]},
        "setting": setting,
        "pins": pins,
        "closureCode": code,
        "steps": steps,
        "messages": messages_,
        "conformance": cases_,
        "statements": statements,
        "dispositions": dispositions,
        "dispositionsByClass": dict(sorted(Counter(d["class"] for d in dispositions).items())),
        "partsClassedApart": dict(sorted(Counter(x["class"] for d in dispositions for x in d["parts"]).items())),
        "checks": {**checks, "all": all(checks.values())},
    }


def analyze(
    plan: Mapping[str, Any],
    world: Mapping[str, Any],
    cases_doc: Mapping[str, Any],
    native: Mapping[str, Any],
    evm: Mapping[str, Any],
    emc_cases: Mapping[str, Any],
    baseline: Mapping[str, Any],
    previous: Mapping[str, Any] | None = None,
    lock: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    if ("previous" in plan) is not (previous is not None and lock is not None):
        raise AnalysisError("the study a plan follows is read exactly when the plan names one")
    if sorted(native["implementations"]) != sorted(NATIVE):
        raise AnalysisError("the opinions are not those of the six validated implementations")
    conf = conformance(cases_doc["cases"], native, evm["verdicts"]["verdicts"], expected_case_ids(plan))
    sigs = signatures(cases_doc["cases"], native, evm["verdicts"]["verdicts"])
    kg = keygen(world, native)
    msgs = messages(plan, world)
    bat = battery(emc_cases, evm["battery"], baseline, plan["battery"]["baselineEntry"])
    identity = world["identity"]
    deployed = {d["id"]: d for d in world["deployments"]}
    base_dep = {d["id"]: d for d in baseline["environment"]["deployments"]}[plan["battery"]["baselineEntry"]]
    closures = {
        name: {
            "runtimeBytes": int(c["runtimeBytes"]),
            "vaultRecordedRuntimeBytes": int(c["vaultRecordedRuntimeBytes"]),
            "equal": str(c["runtimeBytes"]) == str(c["vaultRecordedRuntimeBytes"]),
            "source": c["source"],
        }
        for name, c in sorted(world["closures"].items())
    }
    s = conf["summary"]
    ok = {
        "verifierIsTheVaultsBuild": identity["allHold"] is True and all(identity["checks"].values()),
        "closuresHaveTheRecordedSize": all(c["equal"] for c in closures.values()),
        "everyKeyFromEveryImplementation": kg["everyKeyFromAllSix"],
        "everySignatureIdentical": sigs["identicalFromAllSix"] == sigs["positives"] and sigs["nobleEqual"] == sigs["positives"],
        "everyPositiveAccepted": s["positivesAcceptedByEveryParty"] == s["positives"],
        "noNegativeAccepted": s["negativesAcceptedByNoParty"] == s["negatives"] and s["falseAccepts"] == 0,
        "noFalseReject": s["falseRejects"] == 0,
        "noAnomaly": s["anomalies"] == 0,
        "batteryWithoutWrongAnswer": bat["falseAccepts"] == 0 and bat["falseRejects"] == 0 and bat["noVerdicts"] == 0,
        "batteryEqualsBaseline": bat["sameOutcome"] == bat["cases"]
        and bat["sameDetail"] == bat["cases"]
        and bat["sameGas"] == bat["cases"],
    }
    extra: dict[str, Any] = {}
    if lifecycle.is_version4(plan):
        # a version-4 plan: the head length; the scripted calls against a second derivation of every outcome and state
        # (behaviour of the closures, observed, a verdict of its own); and every case at every supported deployment
        # under the same key handles (a third verdict: measured interoperability, which is not assurance)
        life = lifecycle.lifecycle(plan, world)
        ok["everyStatedHeadLengthHolds"] = not msgs["statedLengthsThatDoNotHold"]
        # the answer the vaults commit to is the signature of its case: the same bytes from all six and from noble
        known = evm["environment"].get("knownAnswer", {})
        case = next((r for r in sigs["rows"] if r["id"] == known.get("case")), None)
        life["checks"]["theKnownAnswerIsTheSignatureEveryImplementationProduces"] = (
            known.get("committedSignatureIsTheCasesSignature") is True
            and known.get("signatureSha512") == world["lifecycle"]["knownAnswer"]["signatureSha512"]
            and case is not None
            and case["identical"] == sorted(NATIVE)
            and case["nobleEqual"] is True
        )
        extra["lifecycle"] = {k: v for k, v in life.items() if k != "checks"}
        extra["lifecycleObserved"] = {**life["checks"], "all": all(life["checks"].values())}
        extra["interoperability"] = lifecycle.interoperability(
            plan, cases_doc["cases"], evm["verdicts"]["verdicts"], evm["battery"]["cases"]
        )
    elif is_version3(plan):
        # a version-3 plan: the head length, and the scripted transitions (authorization behaviour, kept apart)
        tr = transitions(plan, world)
        ok["everyStatedHeadLengthHolds"] = not msgs["statedLengthsThatDoNotHold"]
        ok["generationsAreAsDerived"] = tr["generationsHold"]
        ok["generationSlotsAreToldApart"] = tr["everyMessageFunctionTellsTheSlotsApart"]
        extra["transitions"] = tr
        # authorization behaviour of the closures, observed: a verdict of its own, no part of the conformance verdict
        behaviour = {
            "everyStepIsAsThePlanExpects": tr["everyStepAsExpected"],
            # and every timing refusal the scripted functions can give was required at least once
            "everyTimingRuleHolds": tr["everyTimingRuleHolds"] and set(tr["timingRefusalsRequired"]) >= timing_refusals_of(plan),
        }
        if watches_state(plan):
            # a plan that watches the state: every refusal the structural rules can require was required of a step
            behaviour["everyStructuralRuleHolds"] = tr["everyStructuralRuleHolds"] and set(tr["structuralRefusalsRequired"]) == set(
                STRUCTURAL_REFUSALS
            )
            behaviour["everyRefusalLeavesTheStateAsItWas"] = (
                tr["refusedStepsThatLeftTheStateAndStorageAsTheyWere"] == tr["refusedSteps"] > 0
            )
            behaviour["everyAcceptedCallLeavesTheDerivedState"] = tr["acceptedStepsThatLeftTheDerivedState"] == tr["acceptedSteps"] > 0
            behaviour["classicalAccountingWithinItsBound"] = tr["classicalAccountingWithinItsBound"] and bool(tr["classicalCancellations"])
        extra["behaviourObserved"] = {**behaviour, "all": all(behaviour.values())}
        if previous is not None and lock is not None:
            # this study beside the sealed one it follows: a third verdict, of neither kind above
            extra["revision"] = revision(plan, world, conf, previous, lock)
    elif is_version2(plan):
        # what only a version-2 plan has: the head length its sources state, and the requests it makes
        reqs = requests(plan, world)
        ok["everyStatedHeadLengthHolds"] = not msgs["statedLengthsThatDoNotHold"]
        ok["everyRequestIsAsPinned"] = reqs["everyRequestHolds"]
        extra["requests"] = reqs
    return {
        "schema": SCHEMA,
        "id": plan.get("evidenceId", ID),
        "parameterSet": PARAMETER_SET,
        "ok": {**ok, "all": all(ok.values())},
        "identity": {
            "checks": identity["checks"],
            "observations": identity["observations"],
            "vaultBuild": identity["vaultBuild"],
            "upstreamBuild": identity["upstreamBuild"],
            "vaultRecord": identity["vaultRecord"],
            "compiler": identity["compiler"],
            "crLfLinesInVendoredSources": sum(int(u["vaultCrLfLines"]) for u in identity["sourceUnits"]),
            "crLfLinesInUpstreamSources": sum(int(u["upstreamCrLfLines"]) for u in identity["sourceUnits"]),
            "sourceUnits": len(identity["sourceUnits"]),
            "deployedRuntimeSha512": deployed["verifier"]["runtimeSha512"],
            "baselineDeployedRuntimeSha512": base_dep["runtimeSha512"],
            "deployedRuntimeEqualsBaseline": deployed["verifier"]["runtimeSha512"] == base_dep["runtimeSha512"],
            "closures": closures,
        },
        **extra,
        "keygen": kg,
        "messages": msgs,
        "signatures": sigs,
        "conformance": conf,
        "battery": bat,
        "costs": costs(plan, world, conf["table"], evm["verdicts"]["verdicts"]),
        "versions": {
            "implementations": native["versions"],
            "harness": evm["environment"]["packages"],
            "node": evm["environment"]["node"],
            "evm": evm["environment"]["evm"],
            "solc": {k: v["longVersion"] for k, v in sorted(evm["environment"]["solc"].items())},
        },
    }


def _sha512(path: Path) -> str:
    return hashlib.sha512(path.read_bytes()).hexdigest()


def _load(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def previous_study(package: Path, plan_doc: Mapping[str, Any]) -> dict[str, Any]:
    """The sealed package of the study a plan follows: the one the plan names, with each file read being the file the
    package lists."""
    declared = plan_doc["previous"]
    if package.name != declared["evidence"]:
        raise AnalysisError("the earlier package is not the one the plan names")
    if (package / "MANIFEST.wwip.identity.txt").read_text(encoding="ascii").split()[0] != declared["identity"]:
        raise AnalysisError("the earlier package does not have the identity the plan names")
    sums: dict[str, str] = {}
    for ln in (package / "SHA512SUMS").read_text(encoding="ascii").splitlines():
        if ln.strip():
            digest, name = ln.split(maxsplit=1)
            sums[name.strip().lstrip("*")] = digest
    files = {
        "plan": "inputs/plan.json",
        "world": "records/world.json",
        "analysis": "records/analysis.json",
        "lock": f"inputs/{declared['lock']}",
    }
    for rel in files.values():
        if sums.get(rel) != _sha512(package / rel):
            raise AnalysisError(f"the earlier package's {rel} is not the file it lists")
    return {name: _load(package / rel) for name, rel in files.items()}


def run(
    plan: Path,
    world: Path,
    cases: Path,
    native: Path,
    evm: Path,
    emc_cases: Path,
    baseline: Path,
    out: Path,
    previous: Path | None = None,
    pins: Path | None = None,
) -> int:
    names = ("environment", "verdicts", "battery")
    evm_doc = {n: _load(evm / f"{n}.json") for n in names}
    env = evm_doc["environment"]
    plan_doc, native_doc = _load(plan), _load(native)
    # every record must be about the same plan, world, cases and battery, and the baseline must be the sealed one
    bound = {
        "planSha512": (_sha512(plan), [env["planSha512"], native_doc["inputs"]["planSha512"]]),
        "worldSha512": (_sha512(world), [env["worldSha512"], native_doc["inputs"]["worldSha512"], _sha512(evm / "world.json")]),
        "casesSha512": (_sha512(cases), [env["casesSha512"], native_doc["inputs"]["casesSha512"]]),
        "batterySha512": (_sha512(emc_cases), [env["batterySha512"], _load(baseline / "inputs" / "cases-index.json")["fullCasesSha512"]]),
    }
    for name, (mine, others) in bound.items():
        if any(o != mine for o in others):
            raise AnalysisError(f"{name}: the records were not made from the same input")
    identity = (baseline / "MANIFEST.wwip.identity.txt").read_text(encoding="ascii").split()[0]
    if identity != plan_doc["battery"]["baselineIdentity"]:
        raise AnalysisError("the baseline package is not the one the plan names")
    # the two baseline records read must be the files the sealed package lists
    sums: dict[str, str] = {}
    for ln in (baseline / "SHA512SUMS").read_text(encoding="ascii").splitlines():
        if ln.strip():
            digest, name = ln.split(maxsplit=1)
            sums[name.strip().lstrip("*")] = digest
    for rel in ("records/evm/verdicts.json", "records/evm/environment.json", "inputs/cases-index.json"):
        if sums.get(rel) != _sha512(baseline / rel):
            raise AnalysisError(f"the baseline's {rel} is not the file its package lists")
    base_doc = {
        "verdicts": _load(baseline / "records" / "evm" / "verdicts.json")["verdicts"],
        "environment": _load(baseline / "records" / "evm" / "environment.json"),
    }
    earlier, lock = None, None
    if "previous" in plan_doc:
        if previous is None or pins is None:
            raise AnalysisError("this plan follows an earlier study: name its package and this study's pin lock")
        if _sha512(pins) != env["vaultPins"]["lockSha512"]:
            raise AnalysisError("the pin lock is not the one the measurement was made under")
        earlier, lock = previous_study(previous, plan_doc), _load(pins)
    result = analyze(plan_doc, _load(world), _load(cases), native_doc, evm_doc, _load(emc_cases), base_doc, earlier, lock)
    result["inputs"] = {k: v[0] for k, v in bound.items()} | {
        "nativeSha512": _sha512(native),
        "baselineIdentity": identity,
        **{f"{n}Sha512": _sha512(evm / f"{n}.json") for n in names},
    }
    out.mkdir(parents=True, exist_ok=True)
    (out / "analysis.json").write_text(record_text(result), encoding="ascii", newline="\n")
    if earlier is not None and pins is not None:
        result["inputs"] |= {"previousIdentity": plan_doc["previous"]["identity"], "pinsSha512": _sha512(pins)}
        (out / "analysis.json").write_text(record_text(result), encoding="ascii", newline="\n")
    holds = result["ok"]["all"] and result.get("behaviourObserved", {"all": True})["all"]
    holds = (
        holds
        and result.get("lifecycleObserved", {"all": True})["all"]
        and result.get("interoperability", {"checks": {"all": True}})["checks"]["all"]
    )
    return 0 if holds and result.get("revision", {"checks": {"all": True}})["checks"]["all"] else 1
