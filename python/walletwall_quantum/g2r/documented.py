"""What the published documents of the two recovery closures say a scripted call is answered.

The rules below are written from the sentences the plans quote, and from nothing else: every answer names the
sentences it rests on, by the ids of the plan's ``statements``. A call has one of four answers:

- it is accepted;
- it is refused, by a refusal the documents print;
- it is refused, and the documents do not print by which one (``REFUSED``), or two rules refuse it and no sentence
  says which is read first;
- the documents do not say (``None``). Then what the call is answered rests on the source alone.

The state is walked along a plan's main line, from the plan's own calls: who holds the vault, which verifier it
trusts, the recorded request and its window, and the count, the seconds and the nonce of the credential's classical
cancellation. No contract source and no record of any run is read here.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

ACCEPT = "ACCEPT"
REFUSED = "refused"
DELAYED, VERIFIER = "delayed", "verifierRecovery"


class DocumentsError(ValueError):
    """A plan whose main line the documents refuse, or whose calls they cannot be put to."""


@dataclass(frozen=True)
class Says:
    """What the documents say one call is answered, and the sentences that say it."""

    answer: str | None
    by: tuple[str, ...]

    def agrees(self, observed: str) -> bool | None:
        """Whether an observed answer is the documented one; None where the documents do not say."""
        if self.answer is None:
            return None
        return observed != ACCEPT if self.answer == REFUSED else observed == self.answer


#: rule -> closure kind -> the refusal the documents print for it (None: they say only that it is refused), and where
REFUSALS: dict[str, dict[str, tuple[str | None, tuple[str, ...]]]] = {
    "the call is past its deadline": {DELAYED: (None, ("D-deadlines",)), VERIFIER: (None, ("V-deadlines",))},
    "a request is live": {DELAYED: ("RecoveryLive", ("D-live",)), VERIFIER: ("RecoveryLive", ("V-live",))},
    "the verifier in place answers, a request having ended": {VERIFIER: ("VerifierAvailable", ("V-ended",))},
    "the verifier in place answers": {VERIFIER: ("VerifierAvailable", ("V-refused-whatever", "V-available"))},
    "the verifier in place is dead": {VERIFIER: (None, ("V-stranded",))},
    "the guardians' signatures are checked by a dead verifier": {VERIFIER: (None, ("V-dead-withdrawal",))},
    "the request has expired": {DELAYED: ("NoRecovery", ("D-expired",)), VERIFIER: (None, ("V-deadlines", "D-expired"))},
    "the limit is zero": {DELAYED: ("ChallengeExhausted", ("T-cancelled",)), VERIFIER: ("ChallengeExhausted", ("V-exhausted",))},
    "the limit is zero, and the call has another fault": {DELAYED: (None, ("D-limit",)), VERIFIER: (None, ("V-zero",))},
    "the count is spent": {DELAYED: ("ChallengeExhausted", ("T-cancelled",)), VERIFIER: ("ChallengeExhausted", ("V-exhausted",))},
    "the count is spent, and the call has another fault": {
        DELAYED: ("ChallengeExhausted", ("D-spent-first",)),
        VERIFIER: (None, ("V-exhausted",)),
    },
    "the signature is not the credential's": {DELAYED: (None, ("D-only",)), VERIFIER: (None, ("V-cancel",))},
    "the credential was superseded": {DELAYED: (None, ("D-lose",)), VERIFIER: (None, ("V-nonce",))},
    "the delay has not passed": {DELAYED: ("TooEarly", ("D-too-early",)), VERIFIER: (None, ("V-delay",))},
    "the window has closed": {DELAYED: ("RecoveryExpired", ("D-half-open",)), VERIFIER: (None, ("V-window-closes",))},
    "the request was cancelled": {DELAYED: (None, ("D-ends",)), VERIFIER: (None, ("V-executes",))},
    "the request was withdrawn": {DELAYED: (None, ("D-withdraw",)), VERIFIER: (None, ("V-executes",))},
    "the request was executed": {DELAYED: (None, ("D-expired",))},
    "the roster would seat a live request's incoming credential": {DELAYED: (None, ("D-roster",))},
}
#: act -> closure kind -> the sentences that say a call with no fault is accepted
ACCEPTED: dict[str, dict[str, tuple[str, ...]]] = {
    "spend": {DELAYED: ("D-spend", "D-keeps"), VERIFIER: ("V-spend", "V-again")},
    "initiateRecovery": {DELAYED: ("D-initiate", "D-no-sweeper"), VERIFIER: ("V-initiate", "V-ordinary")},
    "initiateVerifierRecovery": {VERIFIER: ("V-opens", "V-window-closes")},
    "executeRecovery": {DELAYED: ("D-execute", "D-half-open"), VERIFIER: ("V-delay", "V-executes", "V-asks-nothing")},
    "cancelRecovery": {DELAYED: ("D-cancel", "D-counted"), VERIFIER: ("V-cancel", "V-dead-cancellation")},
    "cancelRecoveryByQuorum": {DELAYED: ("D-withdraw",), VERIFIER: ("V-withdraw", "V-again")},
    "rotateGuardians": {DELAYED: ("D-rotate", "D-survives", "D-roster")},
}
#: which nonce a call takes; an execution takes none
NONCE = {"spend": "spendNonce", "cancelRecovery": "cancelNonce", "executeRecovery": None}
ENDED = {"cancelRecovery": "cancelled", "cancelRecoveryByQuorum": "withdrawn", "executeRecovery": "executed"}


def kind_of(c: Mapping[str, Any]) -> str:
    return str(c.get("kind", DELAYED))


def parameter(c: Mapping[str, Any], name: str) -> int:
    return int(c["parameters"][name]["value"])


def _faults(c: Mapping[str, Any], st: Mapping[str, Any], call: Mapping[str, Any], at: int, answers: bool) -> list[str]:
    """The documented rules that refuse a call, in the state the main line has reached."""
    act, r = call["act"], st["request"]
    live = r is not None and at < r["expiresAt"]
    out = ["the call is past its deadline"] if "deadline" in call and at > int(call["deadline"]) else []
    if act in ("initiateRecovery", "initiateVerifierRecovery"):
        if live:  # read second, before anything else of the call (V-live)
            out.append("a request is live")
        elif act == "initiateVerifierRecovery" and answers:
            ended = r is not None or st["ended"] in ("cancelled", "withdrawn")
            out.append("the verifier in place answers, a request having ended" if ended else "the verifier in place answers")
        elif act == "initiateRecovery" and not answers:
            out.append("the verifier in place is dead")
    elif act == "spend":
        if call["ecdsaBy"] in st["superseded"]:
            out.append("the credential was superseded")
        if not answers:
            out.append("the verifier in place is dead")
    elif act == "executeRecovery":
        if r is None:
            rule = f"the request was {st['ended']}"
            out += [rule] if kind_of(c) in REFUSALS.get(rule, {}) else []
        elif at < r["executableAt"]:
            out.append("the delay has not passed")
        elif not live:
            out.append("the window has closed")
    elif act == "rotateGuardians":
        if live and r["incoming"] in call["roster"]:
            out.append("the roster would seat a live request's incoming credential")
    elif r is not None and not live:  # either cancellation
        out.append("the request has expired")
    elif act == "cancelRecoveryByQuorum":
        if live and not answers:
            out.append("the guardians' signatures are checked by a dead verifier")
    elif live:
        used, limit = st["challengesUsed"], parameter(c, "challengeLimit")
        other = [] if call["ecdsaBy"] == st["credential"] else ["the signature is not the credential's"]
        if call["ecdsaBy"] in st["superseded"]:
            other = ["the credential was superseded"]
        if used < limit:
            out += other
        else:
            fault = ", and the call has another fault" if other or int(call["nonce"]) != st["cancelNonce"] else ""
            out.append(("the limit is zero" if limit == 0 else "the count is spent") + fault)
    return out


def says(c: Mapping[str, Any], st: Mapping[str, Any], call: Mapping[str, Any], at: int, answers: bool) -> Says:
    """What the documents say a call is answered in a state, at a time, with the verifier in place answering or not."""
    kind, act = kind_of(c), call["act"]
    found = [REFUSALS[rule][kind] for rule in _faults(c, st, call, at, answers)]
    if found:
        names = {name for name, _ in found}
        by = tuple(dict.fromkeys(i for _, ids in found for i in ids))
        return Says(names.pop() or REFUSED if len(names) == 1 else REFUSED, by)
    nonce = NONCE.get(act, "guardianNonce")
    unsaid = (
        (nonce is not None and int(call["nonce"]) != st[nonce])
        or (st["request"] is None and act in ENDED)
        or (act == "executeRecovery" and call["ecdsaBy"] != st["request"]["incoming"])
        or (act == "spend" and call["ecdsaBy"] != st["credential"])
        or any(st["roster"][int(seat)] != by for seat, by, *_ in call.get("seats", []))
    )
    return Says(None, ()) if unsaid else Says(ACCEPT, ACCEPTED[act][kind])


def effect(c: Mapping[str, Any], st: Mapping[str, Any], call: Mapping[str, Any], at: int) -> dict[str, Any]:
    """The state an accepted call leaves, as the documents describe it: only an execution changes the credential or
    the verifier and gives the count and the seconds back; a classical cancellation is counted, and accounted from
    its request's initiation; nothing else touches them. An expired request keeps its fields until it is overwritten."""
    act, r = call["act"], st["request"]
    out = dict(st)
    nonce = NONCE.get(act, "guardianNonce")
    if nonce is not None:
        out[nonce] = st[nonce] + 1
    if act in ENDED:
        out |= {"request": None, "ended": ENDED[act]}
    if act == "cancelRecovery":
        out["challengesUsed"] += 1
        out["classicalCancellationSecondsUsed"] += at - r["initiatedAt"]
    elif act == "executeRecovery":
        out |= {"credential": r["incoming"], "superseded": [*st["superseded"], st["credential"]]}
        out |= {"challengesUsed": 0, "classicalCancellationSecondsUsed": 0, "verifier": st["replacing"] or st["verifier"]}
        out["superseded"] = [x for x in out["superseded"] if x != out["credential"]]
    elif act in ("initiateRecovery", "initiateVerifierRecovery"):
        executable = at + parameter(c, "recoveryDelay")
        window = {"initiatedAt": at, "executableAt": executable, "expiresAt": executable + parameter(c, "recoveryExpiry")}
        out |= {"request": {"incoming": call["incoming"], **window}, "replacing": call.get("incomingVerifier")}
    elif act == "rotateGuardians":
        out["roster"] = list(call["roster"])
    return out


def at_birth(c: Mapping[str, Any]) -> dict[str, Any]:
    bound = parameter(c, "challengeLimit") * (parameter(c, "recoveryDelay") + parameter(c, "recoveryExpiry"))
    return {
        "credential": c["initial"]["credential"],
        "superseded": [],
        "roster": list(c["initial"]["roster"]),
        "verifier": c["initial"].get("verifier"),
        "request": None,
        "replacing": None,
        "ended": None,
        "spendNonce": 0,
        "guardianNonce": 0,
        "cancelNonce": 0,
        "challengesUsed": 0,
        "classicalCancellationSecondsUsed": 0,
        "classicalCancellationSecondsBound": bound,
    }


def walk(plan: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Every scripted call of a plan put to the documents: what they say it is answered, the state before it, and the
    state after it where it is accepted. Which verifiers answer is the plan's: a switchable one answers while on."""
    on = {v["id"]: v.get("initially") != "off" for v in plan.get("verifiers", [])}
    out = []
    for c in plan["closures"]:
        st = at_birth(c)
        calls: dict[str, Mapping[str, Any]] = {}
        for s in c["script"]:
            call = calls[s["of"]] if s["act"] == "replay" else s
            calls[s["id"]] = call
            row = {"closure": c["id"], "id": s["id"], "act": call["act"], "trial": bool(s.get("trial")), "at": int(s["at"]), "before": st}
            row["answers"] = on.get(st["verifier"], True)
            if call["act"] == "switch":
                on[s["fixture"]] = s["to"] == "on"
                out.append({**row, "answers": on.get(st["verifier"], True), "says": Says(None, ()), "after": st})
                continue
            said = says(c, st, call, row["at"], row["answers"])
            if not row["trial"] and said.agrees(ACCEPT) is False:
                raise DocumentsError(f"{c['id']}/{s['id']}: a step of the main line is documented as refused ({said.answer})")
            made = said.answer == ACCEPT or not row["trial"]
            row |= {"says": said, "after": effect(c, st, call, row["at"]) if made else st}
            if not row["trial"]:
                st = row["after"]
            out.append(row)
    return out
