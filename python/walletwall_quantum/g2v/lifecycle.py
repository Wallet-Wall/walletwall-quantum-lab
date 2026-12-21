"""Gen-2 verifier conformance, plan version 4: the verifier lifecycle, derived a second time.

The runner (``evm/src/g2v_v4.mjs``) makes the scripted calls and holds every closure to a model of its own. This
module derives the same things again, from the plan alone and in another language, and reads the runner's record
against them:

- **every outcome**: for each scripted call, the answer the pinned sources require, in the order they check
  (deadline, a live request, the nonce, the seats, the parties, the incoming verifier's address and code, the known
  answer and the probe, then each signature in turn). Who signs each leg, and over which message, is in the plan; a
  signature is good for a call when it was made by the key the call requires, over the message the closure computes
  for that call in that state, under the context of that act, and the verifier that is asked verifies;
- **every state**: what an accepted call leaves, and that a refused one leaves everything as it was;
- **every installation**: an executed recovery changes the credential, and with a replacing request the verifier,
  in the one call;
- **what each profile expects**: the verifier its head names and the generations it carries, at its stage.

What a verifier does with a signature is not derived from its code. It is what the plan says the verifier is: a
build of the code under test verifies; the stand-ins revert, answer false, answer true or use up their gas; the
switchable fixture forwards while on; the weak fixture answers true to everything but the damaged known answer. The
conformance of the build under test is measured elsewhere in the analysis, and kept apart from this.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping, Sequence
from typing import Any

SCHEMA_SUFFIX = "/plan.v4"

#: The errors each contract declares (read from the pinned sources), for the list of those never met.
DECLARED = {
    "verifier": (
        "ZeroAddress", "NoCode", "BadHandle", "BadParameter", "Expired", "BadNonce", "BadSignature", "IdentityChanged", "PqRejected",
        "SameVerifier", "VerifierRetired", "VerifierNotAdmissible", "KeyChanged", "IncomingPqRejected", "TransferFailed",
    ),
    "verifierRecovery": (
        "ZeroAddress", "NoCode", "BadHandle", "BadParameter", "Expired", "BadNonce", "BadSeats", "PrincipalReused", "SameCredential",
        "BadSignature", "PqRejected", "BadGuardianSignature", "GuardianPqRejected", "BadIncomingSignature", "IncomingPqRejected",
        "IdentityChanged", "RecoveryLive", "NoRecovery", "TooEarly", "RecoveryExpired", "ChallengeExhausted", "SameVerifier",
        "VerifierRetired", "VerifierNotEligible", "BadKnownAnswer", "ProbeUnderfunded", "VerifierAvailable",
        "VerifierFailsKnownAnswers", "TransferFailed",
    ),
}  # fmt: skip
STAND_INS = {"60006000fd": "reverts", "600060005260206000f3": "false", "600160005260206000f3": "true", "fe": "burns"}
#: One verification by the build under test uses more gas than the first figure and less than the second. These two
#: bounds are the lab's, from its own sealed measurements of this build (about 1.7 million gas a verification), not
#: from the pinned sources: an allowance at or under the first cannot hold a verification, one at or over the second
#: can. Between them nothing is derived.
VERIFICATION_MORE_THAN = 1_000_000
VERIFICATION_LESS_THAN = 3_000_000
#: What the source adds to the probe's allowance when it asks whether the allowance could have been forwarded.
PROBE_MARGIN = 50_000
#: An upper bound on the gas a replacing initiation uses before that question is asked: the intrinsic gas of a
#: transaction with under 12,000 bytes of calldata, and the checks made first. A gas limit this far above what the
#: question needs has certainly funded the probe; closer to it nothing is derived.
BEFORE_THE_PROBE_AT_MOST = 400_000
#: Where a refusal is decided. The known answer is itself a signature, by a key that holds no place: a refusal at it
#: is after that signature was hashed or put to a verifier, and before any party's signature is read.
BEFORE = "before any signature"
AT_THE_KNOWN_ANSWER = "at the known answer, before any party's signature"
REQUEST_FIELDS = ("requestNonce", "initiatedAt", "executableAt", "expiresAt")


class LifecycleError(ValueError):
    """The plan and the record do not belong together, or the plan asks for something that cannot be derived."""


def is_version4(plan: Mapping[str, Any]) -> bool:
    """A plan that states several verifiers and scripts the closures that move between them."""
    return str(plan.get("schema", "")).endswith(SCHEMA_SUFFIX)


# ----------------------------------------------------------------------------------------------------- the verifiers


def code_class(v: Mapping[str, Any]) -> str | None:
    """Two verifiers have the same runtime code exactly when the plan gives them the same class: a build over the same
    helper, a stand-in of the same bytes, or a fixture built with the same arguments. An address with no code has none."""
    kind = v["kind"]
    if kind in ("primary", "build"):
        return f"build:{v.get('helper', 'primary')}"
    if kind == "raw":
        return f"raw:{v['runtime']}"
    if kind == "fixture":
        return f"fixture:{v['fixture']}:{','.join(v['args'])}"
    if kind == "absent":
        return None
    raise LifecycleError(f"verifier {v.get('id')}: unknown kind")


def behaviour(v: Mapping[str, Any]) -> str:
    """How the plan says a verifier answers."""
    kind = v["kind"]
    if kind in ("primary", "build"):
        return "verifies"
    if kind == "raw":
        if v["runtime"] not in STAND_INS:
            raise LifecycleError(f"verifier {v['id']}: a stand-in whose behaviour is not known")
        return STAND_INS[v["runtime"]]
    if kind == "fixture":
        return {"switchable": "switchable", "weak": "weak"}[v["fixture"]]
    return "absent"


class World:
    """What the plan says exists: the verifiers and how each answers, the parties, and which fixtures are on."""

    def __init__(self, plan: Mapping[str, Any]) -> None:
        self.verifiers = {v["id"]: v for v in plan["verifiers"]}
        self.republished = dict(plan.get("republished", {}))
        self.switches = {v["id"]: v["initially"] for v in plan["verifiers"] if v.get("switchable")}
        # a switchable fixture answers, while on, as the verifier it forwards to: here always a build of the code under test
        for v in plan["verifiers"]:
            if v["kind"] == "fixture" and v["fixture"] == "switchable":
                inner = [a.split(":", 1)[1] for a in v["args"] if a.startswith("verifier:")]
                if len(inner) != 1 or behaviour(self.verifiers[inner[0]]) != "verifies":
                    raise LifecycleError(
                        f"verifier {v['id']}: a switchable fixture whose inner verifier is not a build: nothing is derived"
                    )

    def root(self, party: str) -> str:
        """The holder of a party's keys: a key published again under another handle is the same holder's."""
        return str(self.republished[party]["of"]) if party in self.republished else party

    def answers(self, vid: str) -> str:
        """How a verifier answers now: a switchable fixture verifies while on (it forwards to a build) and reverts
        while off, and one the plan never switches stays off."""
        b = behaviour(self.verifiers[vid])
        if b == "switchable":
            return "verifies" if self.switches.get(vid, "off") == "on" else "reverts"
        return b

    def pq_true(self, vid: str, got: Mapping[str, Any] | None, want: Mapping[str, Any]) -> bool:
        """Whether a verifier answers true to one ML-DSA-65 leg: a verifying one exactly when the signature was made
        by the required key over the required message under the required context."""
        b = self.answers(vid)
        if b == "verifies":
            return got is not None and dict(got) == dict(want)
        return b in ("true", "weak")

    def known_answer_true(self, vid: str, answer: str) -> bool:
        """Whether a verifier answers true to an offered known answer. Only the committed signature is valid; the weak
        fixture refuses exactly that signature with one bit changed."""
        b = self.answers(vid)
        if b == "verifies":
            return answer == "committed"
        if b == "weak":
            return answer != "damaged"
        return b == "true"

    def within(self, vid: str, allowance: int) -> bool:
        """Whether a verifier can answer inside a gas allowance: one that verifies needs a whole verification."""
        if self.answers(vid) != "verifies":
            return True
        if allowance >= VERIFICATION_LESS_THAN:
            return True
        if allowance <= VERIFICATION_MORE_THAN:
            return False
        raise LifecycleError("a probe allowance between the two bounds of a verification's cost: nothing is derived")


def damaged_of(answer: str) -> str:
    """What the closure makes of an offered answer by changing one bit: the valid signature becomes the damaged one,
    and the damaged one the valid one again."""
    return {"committed": "damaged", "damaged": "committed"}.get(answer, f"{answer}-damaged")


# --------------------------------------------------------------------------------------------------------- the state


def initial_state(c: Mapping[str, Any]) -> dict[str, Any]:
    """A closure as born, as far as the plan alone says."""
    st: dict[str, Any] = {
        "credential": c["initial"]["credential"],
        "verifier": c["initial"]["verifier"],
        "verifierGeneration": 0,
        "retired": [],
        "spendNonce": 0,
        "assetBalance": int(c["mint"]),
    }
    if c["kind"] == "verifier":
        st["verifierNonce"] = 0
    else:
        st |= {
            "roster": list(c["initial"]["roster"]),
            "credentialGeneration": 0,
            "guardianNonce": 0,
            "cancelNonce": 0,
            "challengesUsed": 0,
            "classicalCancellationSecondsUsed": 0,
            "request": None,
            # the nonce the closure's storage holds for a request: kept by a cancellation, erased by an execution
            "recordedNonce": 0,
        }
    return st


def copy_state(st: Mapping[str, Any]) -> dict[str, Any]:
    out = dict(st)
    out["retired"] = list(st["retired"])
    if "roster" in st:
        out["roster"] = list(st["roster"])
        out["request"] = dict(st["request"]) if st["request"] else None
    return out


def parameter(c: Mapping[str, Any], name: str) -> int:
    return int(c["parameters"][name]["value"])


def live(st: Mapping[str, Any], at: int) -> bool:
    return st.get("request") is not None and at < st["request"]["expiresAt"]


def applied(c: Mapping[str, Any], st: Mapping[str, Any], call: Mapping[str, Any], at: int) -> dict[str, Any]:
    """The state an accepted call leaves. Read from the pinned sources: a spend uses its nonce and moves the amount; a
    replacement retires the verifier in place, installs the incoming one and the handle named, and advances the
    verifier generation; an initiation records a request and uses the guardians' nonce; an execution installs the
    incoming credential, and with a replacing request the verifier, erases the request and returns the classical
    count to zero; a classical cancellation is counted and accounted; a withdrawal uses the guardians' nonce."""
    out = copy_state(st)
    act = call["act"]
    if act == "switch":
        return out
    if act == "spend":
        out["spendNonce"] += 1
        out["assetBalance"] -= int(call["amount"])
    elif act == "replaceVerifier":
        out["retired"] = sorted([*st["retired"], st["verifier"]])
        out["verifier"] = call["incomingVerifier"]
        out["credential"] = call.get("handle", st["credential"])
        out["verifierGeneration"] += 1
        out["verifierNonce"] += 1
    elif act in ("initiateRecovery", "initiateVerifierRecovery"):
        executable = at + parameter(c, "recoveryDelay")
        replaces = act == "initiateVerifierRecovery"
        out["request"] = {
            "incoming": call["incoming"],
            "verifier": call["incomingVerifier"] if replaces else st["verifier"],
            "replacesVerifier": replaces,
            "requestNonce": int(call["nonce"]),
            "initiatedAt": at,
            "executableAt": executable,
            "expiresAt": executable + parameter(c, "recoveryExpiry"),
        }
        out["recordedNonce"] = int(call["nonce"])
        out["guardianNonce"] += 1
    elif act == "executeRecovery":
        r = st["request"]
        out["credential"] = r["incoming"]
        out["credentialGeneration"] += 1
        if r["replacesVerifier"]:
            out["retired"] = sorted([*st["retired"], st["verifier"]])
            out["verifier"] = r["verifier"]
            out["verifierGeneration"] += 1
        out["request"] = None
        out["recordedNonce"] = 0
        out["challengesUsed"] = 0
        out["classicalCancellationSecondsUsed"] = 0
    elif act == "cancelRecovery":
        out["cancelNonce"] += 1
        out["challengesUsed"] += 1
        out["classicalCancellationSecondsUsed"] += at - st["request"]["initiatedAt"]
        out["request"] = None
    elif act == "cancelRecoveryByQuorum":
        out["guardianNonce"] += 1
        out["request"] = None
    else:
        raise LifecycleError(f"no state is derived for {act}")
    return out


# ------------------------------------------------------------------------------------------------------ the messages


def _head(c: Mapping[str, Any], st: Mapping[str, Any], verifier: str, generation: int, signer: str) -> tuple[Any, ...]:
    """What the head of a message names: the closure, a verifier, a verifier generation, the credential generation
    where the closure has one, and the party that signs (by the handle it stands under)."""
    return (c["id"], verifier, generation, st.get("credentialGeneration"), signer)


def message(c: Mapping[str, Any], st: Mapping[str, Any], call: Mapping[str, Any], seat: str | None = None, **other: Any) -> tuple[Any, ...]:
    """The message the closure computes for a call in a state, as the things it names. ``other`` replaces arguments of
    the call: the message a signature was made over when the plan says it was made for something else."""
    act = other.get("act", call["act"])
    v, g = st["verifier"], st["verifierGeneration"]
    nonce, deadline = call.get("nonce"), call.get("deadline")
    if act == "spend":
        return ("spend", *_head(c, st, v, g, st["credential"]), call["to"], call["amount"], nonce, deadline)
    if act == "replaceVerifier":
        to = other.get("incomingVerifier", call["incomingVerifier"])
        return ("replace", *_head(c, st, v, g, st["credential"]), to, call.get("handle", st["credential"]), nonce, deadline)
    if act == "continuity":
        to = other.get("incomingVerifier", call["incomingVerifier"])
        return ("continuity", *_head(c, st, to, g + 1, call.get("handle", st["credential"])), v, nonce, deadline)
    if act == "initiateRecovery":
        incoming = other.get("incoming", call["incoming"])
        return ("recover", *_head(c, st, v, g, st["roster"][int(str(seat))]), seat, st["credential"], incoming, nonce, deadline)
    if act == "initiateVerifierRecovery":
        incoming = other.get("incoming", call["incoming"])
        to = other.get("incomingVerifier", call["incomingVerifier"])
        return (
            "recover-with-verifier",
            *_head(c, st, to, g + 1, st["roster"][int(str(seat))]),
            v,
            seat,
            st["credential"],
            incoming,
            nonce,
            deadline,
        )
    if act == "executeRecovery":
        r = st["request"] or {
            "incoming": None,
            "verifier": None,
            "replacesVerifier": False,
            "requestNonce": 0,
            "executableAt": 0,
            "expiresAt": 0,
        }
        head = _head(c, st, r["verifier"], g + (1 if r["replacesVerifier"] else 0), r["incoming"])
        return ("possession", *head, st["credential"], v, r["requestNonce"], r["executableAt"], r["expiresAt"])
    if act == "cancelRecovery":
        return ("classical-cancel", *_head(c, st, v, g, st["credential"]), st["recordedNonce"], nonce, deadline)
    if act == "cancelRecoveryByQuorum":
        return ("quorum-cancel", *_head(c, st, v, g, st["roster"][int(str(seat))]), seat, st["recordedNonce"], nonce, deadline)
    raise LifecycleError(f"no message is derived for {act}")


CONTEXT = {
    "spend": "spend",
    "replaceVerifier": "replace",
    "continuity": "continuity",
    "initiateRecovery": "recover",
    "initiateVerifierRecovery": "recover-with-verifier",
    "executeRecovery": "possession",
    "cancelRecoveryByQuorum": "cancel-quorum",
}


def _seats_ok(call: Mapping[str, Any]) -> bool:
    seats = [int(x[0]) for x in call["seats"]]
    return len(seats) == 2 and seats[0] < seats[1] <= 2


def leg_kinds(call: Mapping[str, Any]) -> list[str]:
    """The legs a call carries, in order, whatever its state: an ECDSA and an ML-DSA-65 signature for each party that
    signs, a second ML-DSA-65 signature for a replacement, and the ECDSA signature alone for a classical cancellation."""
    act = call["act"]
    if act in ("spend", "executeRecovery"):
        return ["ecdsa", "pq"]
    if act == "replaceVerifier":
        return ["ecdsa", "pq", "pq"]
    if act == "cancelRecovery":
        return ["ecdsa"]
    if act in ("initiateRecovery", "initiateVerifierRecovery", "cancelRecoveryByQuorum"):
        return ["ecdsa", "pq"] * len(call["seats"])
    raise LifecycleError(f"{act} carries no signature")


def required(c: Mapping[str, Any], st: Mapping[str, Any], call: Mapping[str, Any], world: World) -> list[dict[str, Any]]:
    """The signatures a call needs, in the order the pinned sources check them: for each, whether it is the ECDSA or
    the ML-DSA-65 leg, the error its failure gives, the key and the message, and for an ML-DSA-65 leg the context and
    the verifier that is asked."""
    act = call["act"]
    v = st["verifier"]

    def pair(key: str, msg: tuple[Any, ...], ctx: str, asked: str, bad_ecdsa: str, bad_pq: str) -> list[dict[str, Any]]:
        return [
            {"leg": "ecdsa", "error": bad_ecdsa, "want": {"key": world.root(key), "message": msg}},
            {"leg": "pq", "error": bad_pq, "verifier": asked, "want": {"key": world.root(key), "message": msg, "context": ctx}},
        ]

    if act == "spend":
        return pair(st["credential"], message(c, st, call), CONTEXT[act], v, "BadSignature", "PqRejected")
    if act == "replaceVerifier":
        nxt = call.get("handle", st["credential"])
        cont = {"key": world.root(nxt), "message": message(c, st, call, act="continuity"), "context": CONTEXT["continuity"]}
        return [
            *pair(st["credential"], message(c, st, call), CONTEXT[act], v, "BadSignature", "PqRejected"),
            {"leg": "pq", "error": "IncomingPqRejected", "verifier": call["incomingVerifier"], "want": cont},
        ]
    if act in ("initiateRecovery", "initiateVerifierRecovery", "cancelRecoveryByQuorum"):
        asked = call["incomingVerifier"] if act == "initiateVerifierRecovery" else v
        out: list[dict[str, Any]] = []
        for seat, *_ in call["seats"]:
            g = st["roster"][int(seat)]
            out += pair(g, message(c, st, call, seat), CONTEXT[act], asked, f"BadGuardianSignature({seat})", f"GuardianPqRejected({seat})")
        return out
    if act == "executeRecovery":
        r = st["request"]
        return pair(r["incoming"], message(c, st, call), CONTEXT[act], r["verifier"], "BadIncomingSignature", "IncomingPqRejected")
    if act == "cancelRecovery":
        return [{"leg": "ecdsa", "error": "BadSignature", "want": {"key": world.root(st["credential"]), "message": message(c, st, call)}}]
    raise LifecycleError(f"no signature is derived for {act}")


def provided(
    c: Mapping[str, Any],
    st: Mapping[str, Any],
    step: Mapping[str, Any],
    world: World,
    others: Mapping[str, tuple[Mapping[str, Any], Mapping[str, Any]]],
) -> list[dict[str, Any] | None]:
    """The signatures a step sends, in the same order: who made each, over which message and under which context, as
    the plan states it; ``None`` for a leg the step leaves out. A seat outside the roster signs nothing: such a call
    is refused for its seats before any signature is read."""
    act = step["act"]
    omit = {"ecdsa", "pq", "continuity"} if step.get("unsigned") else set(step.get("omit", ()))
    signed_for = dict(step.get("signedFor", {}))
    # the closure, and its state, whose message the ML-DSA-65 legs are made over
    for_c, for_st = others[signed_for["closure"]] if "closure" in signed_for else (c, st)
    over = {k: v for k, v in signed_for.items() if k in ("incomingVerifier", "incoming")}

    def ecdsa(by: str, msg: tuple[Any, ...]) -> dict[str, Any] | None:
        return None if "ecdsa" in omit else {"key": world.root(by), "message": msg}

    def pq(which: str, by: str, msg: tuple[Any, ...], ctx: str) -> dict[str, Any] | None:
        return None if which in omit else {"key": world.root(by), "message": msg, "context": ctx}

    if act == "spend":
        by = step["ecdsaBy"]
        return [ecdsa(by, message(c, st, step)), pq("pq", step.get("pqBy", by), message(for_c, for_st, step), CONTEXT[act])]
    if act == "replaceVerifier":
        by = step["ecdsaBy"]
        auth = pq("pq", step.get("pqBy", by), message(for_c, for_st, step, **over), CONTEXT[act])
        if step.get("continuity") == "authorization":
            cont = auth
        else:
            ctx = CONTEXT["replaceVerifier"] if step.get("continuity") == "replace-context" else CONTEXT["continuity"]
            named = {**over, **step.get("continuityFor", {})}
            cont = pq(
                "continuity", step.get("continuityBy", st["credential"]), message(for_c, for_st, step, act="continuity", **named), ctx
            )
        return [ecdsa(by, message(c, st, step)), auth, cont]
    if act in ("initiateRecovery", "initiateVerifierRecovery", "cancelRecoveryByQuorum"):
        out: list[dict[str, Any] | None] = []
        made_as = "initiateRecovery" if signed_for.get("ordinary") else act
        for seat, by, *rest in step["seats"]:
            if step.get("unsigned") or not 0 <= int(seat) <= 2:
                out += [None, None]
                continue
            out += [
                ecdsa(by, message(c, st, step, seat)),
                pq("pq", rest[0] if rest else by, message(for_c, for_st, step, seat, act=made_as, **over), CONTEXT[made_as]),
            ]
        return out
    if act == "executeRecovery":
        by = step["ecdsaBy"]
        return [ecdsa(by, message(c, st, step)), pq("pq", step.get("pqBy", by), message(c, st, step), CONTEXT[act])]
    if act == "cancelRecovery":
        return [ecdsa(step["ecdsaBy"], message(c, st, step))]
    raise LifecycleError(f"no signature is derived for {act}")


# ------------------------------------------------------------------------------------------------------- the outcome


def _eligible(c: Mapping[str, Any], world: World, vid: str) -> bool:
    named = {code_class(world.verifiers[x]) for x in c["eligible"] if x != "none"}
    return code_class(world.verifiers[vid]) in named


def probe_funded(gas: int | None, allowance: int) -> bool:
    """Whether the probe's allowance could have been forwarded under a gas limit: certainly not at or under the
    allowance and its margin, certainly so far enough above it (and under the transaction cap, which is no limit
    stated by a step). In the band between, where the source's own comparison is the boundary, nothing is derived."""
    if gas is None:
        return True
    need = allowance + PROBE_MARGIN
    if gas <= need:
        return False
    if gas >= need * 64 // 63 + 1 + BEFORE_THE_PROBE_AT_MOST:
        return True
    raise LifecycleError("a gas limit in the band where the funding of the probe is decided: nothing is derived")


def early_refusal(
    c: Mapping[str, Any], st: Mapping[str, Any], call: Mapping[str, Any], at: int, world: World, gas: int | None
) -> tuple[str, str] | None:
    """The refusal a call meets before any party's signature is read, and where it is decided, or None. In the order
    of the pinned sources. A replacing initiation carries one signature that is no party's, the known answer: what
    is decided at it (that it is the one committed, that the probe was funded, that the verifier in place fails it,
    that the incoming one accepts it and refuses it damaged) is said to be decided there."""
    act = call["act"]
    recovery = c["kind"] == "verifierRecovery"
    v = st["verifier"]

    def first(error: str | None) -> tuple[str, str] | None:
        return None if error is None else (error, BEFORE)

    if "deadline" in call and at > int(call["deadline"]):
        return first("Expired")
    if act == "spend":
        return first(None if int(call["nonce"]) == st["spendNonce"] else "BadNonce")
    if act == "replaceVerifier":
        if int(call["nonce"]) != st["verifierNonce"]:
            return first("BadNonce")
        to = call["incomingVerifier"]
        if to == v:
            return first("SameVerifier")
        if to in st["retired"]:
            return first("VerifierRetired")
        if behaviour(world.verifiers[to]) == "absent":
            return first("NoCode")
        if not _eligible(c, world, to):
            return first("VerifierNotAdmissible")
        # the key named at the incoming verifier must be the credential's own key, whatever handle it stands under
        return first(None if world.root(call.get("handle", st["credential"])) == world.root(st["credential"]) else "KeyChanged")
    if not recovery:
        raise LifecycleError(f"{act} is no act of this closure")
    if act in ("initiateRecovery", "initiateVerifierRecovery"):
        if live(st, at):
            return first("RecoveryLive")
        if int(call["nonce"]) != st["guardianNonce"]:
            return first("BadNonce")
        if not _seats_ok(call):
            return first("BadSeats")
        who = world.root(call["incoming"])
        if who == world.root(st["credential"]):
            return first("SameCredential")
        if who in {world.root(g) for g in st["roster"]}:
            return first("PrincipalReused")
        if act == "initiateRecovery":
            return None
        to = call["incomingVerifier"]
        if to == v:
            return first("SameVerifier")
        if to in st["retired"]:
            return first("VerifierRetired")
        if behaviour(world.verifiers[to]) == "absent":
            return first("NoCode")
        if not _eligible(c, world, to):
            return first("VerifierNotEligible")
        answer = call.get("knownAnswer", "committed")
        if answer != c["knownAnswer"]:
            return "BadKnownAnswer", AT_THE_KNOWN_ANSWER
        allowance = parameter(c, "probeGas")
        if not probe_funded(gas, allowance):
            return "ProbeUnderfunded", AT_THE_KNOWN_ANSWER
        if world.within(v, allowance) and world.known_answer_true(v, answer):
            return "VerifierAvailable", AT_THE_KNOWN_ANSWER
        if gas is not None:
            # past the probe a call verifies several signatures: under a stated gas limit it may run out, unnamed
            raise LifecycleError("a call under a stated gas limit that goes on past the probe: nothing is derived")
        if not world.known_answer_true(to, answer) or world.known_answer_true(to, damaged_of(answer)):
            return "VerifierFailsKnownAnswers", AT_THE_KNOWN_ANSWER
        return None
    if act == "executeRecovery":
        r = st["request"]
        if r is None:
            return first("NoRecovery")
        if at < r["executableAt"]:
            return first("TooEarly")
        return first("RecoveryExpired" if at >= r["expiresAt"] else None)
    if act == "cancelRecovery":
        if not live(st, at):
            return first("NoRecovery")
        if st["challengesUsed"] >= parameter(c, "challengeLimit"):
            return first("ChallengeExhausted")
        return first(None if int(call["nonce"]) == st["cancelNonce"] else "BadNonce")
    if act == "cancelRecoveryByQuorum":
        if not live(st, at):
            return first("NoRecovery")
        if int(call["nonce"]) != st["guardianNonce"]:
            return first("BadNonce")
        return first(None if _seats_ok(call) else "BadSeats")
    raise LifecycleError(f"no rule is derived for {act}")


def outcome(
    c: Mapping[str, Any],
    st: Mapping[str, Any],
    call: Mapping[str, Any],
    sent: Sequence[Mapping[str, Any] | None],
    at: int,
    world: World,
    gas: int | None,
) -> tuple[str, str]:
    """What a call must answer, and where the answer is decided: before any signature, at the known answer, at a
    party's signature, or nowhere."""
    if call["act"] == "switch":
        return "ACCEPT", "no call of the closure"
    early = early_refusal(c, st, call, at, world, gas)
    if early is not None:
        return early
    for need, got in zip(required(c, st, call, world), sent, strict=True):
        if need["leg"] == "ecdsa":
            if got is None or dict(got) != need["want"]:
                return need["error"], "at an ECDSA signature"
        elif not world.pq_true(need["verifier"], got, need["want"]):
            return need["error"], f"at an ML-DSA-65 signature, asked of {need['verifier']}"
    return "ACCEPT", "every check passed"


def state_matches(reports: Mapping[str, Any] | None, st: Mapping[str, Any], c: Mapping[str, Any], hashes: Mapping[str, str]) -> bool:
    """What a closure reported through its getters, named by the runner, against a derived state."""
    if reports is None:
        return False
    same = (
        reports["credential"] == st["credential"]
        and reports["verifier"] == st["verifier"]
        and reports["verifierCodeHash"] == hashes[st["verifier"]]
        and int(reports["verifierGeneration"]) == st["verifierGeneration"]
        and list(reports["retired"]) == sorted(st["retired"])
        and int(reports["spendNonce"]) == st["spendNonce"]
        and int(reports["assetBalance"]) == st["assetBalance"]
    )
    if c["kind"] == "verifier":
        return same and int(reports["verifierNonce"]) == st["verifierNonce"]
    bound = parameter(c, "challengeLimit") * (parameter(c, "recoveryDelay") + parameter(c, "recoveryExpiry"))
    same = (
        same
        and list(reports["roster"]) == st["roster"]
        and all(
            int(reports[k]) == st[k]
            for k in ("credentialGeneration", "guardianNonce", "cancelNonce", "challengesUsed", "classicalCancellationSecondsUsed")
        )
        and int(reports["classicalCancellationSecondsBound"]) == bound
    )
    got, want = reports["request"], st["request"]
    if want is None or got is None:
        return same and got is None and want is None
    return (
        same
        and got["incoming"] == want["incoming"]
        and got["verifier"] == want["verifier"]
        and got["verifierCodeHash"] == hashes[want["verifier"]]
        and got["replacesVerifier"] is want["replacesVerifier"]
        and all(int(got[k]) == want[k] for k in REQUEST_FIELDS)
    )


# ------------------------------------------------------------------------------------------------------ the analysis


def _stage_holds(p: Mapping[str, Any], st: Mapping[str, Any], world: World, principals: Mapping[str, str]) -> bool:
    """One profile's expectations against the state derived for its stage."""
    if p.get("headless"):
        return True
    named, expect, bind = p["verifiers"], p["expect"], p["bind"]
    r = st.get("request")
    head = p["head"]
    if head == "inPlace":
        ok = named["verifier"] == st["verifier"] and int(expect["verifierGeneration"]) == st["verifierGeneration"]
    elif head == "incoming":
        ok = (
            named["verifier"] != st["verifier"]
            and named.get("verifierInPlace") == st["verifier"]
            and int(expect["verifierGeneration"]) == st["verifierGeneration"] + 1
        )
    else:
        ok = (
            r is not None
            and named["verifier"] == r["verifier"]
            and named.get("verifierInPlace") == st["verifier"]
            and int(expect["verifierGeneration"]) == st["verifierGeneration"] + (1 if r["replacesVerifier"] else 0)
            and int(expect["executableAt"]) == r["executableAt"]
            and int(expect["expiresAt"]) == r["expiresAt"]
        )
    if "credentialGeneration" in expect:
        ok = ok and int(expect["credentialGeneration"]) == st["credentialGeneration"]
    if "requestNonce" in expect:
        ok = ok and r is not None and int(expect["requestNonce"]) == r["requestNonce"]
    if "credential" in bind:
        ok = ok and bind["credential"] == st["credential"]
    role = str(p["roleString"])
    if "seat" in p:
        ok = ok and bind["signer"] == st["roster"][int(p["seat"])]
    elif role.endswith(".IncomingCredential"):
        ok = ok and r is not None and bind["signer"] == r["incoming"]
    elif head == "inPlace":
        ok = ok and bind["signer"] == st["credential"]
    else:
        # the credential as it would stand under the incoming verifier: the same holder, under the handle named
        ok = ok and world.root(bind["signer"]) == world.root(st["credential"])
    return bool(ok and principals.get(world.root(bind["signer"])) == p["signer"])


def derive(plan: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Every scripted call of a plan, derived from the plan alone: the call sent, what it must answer and where that
    is decided, and the state before and after. No record of any run is read."""
    world = World(plan)
    final: dict[str, tuple[Mapping[str, Any], Mapping[str, Any]]] = {}
    out: list[dict[str, Any]] = []
    for c in plan["closures"]:
        st = initial_state(c)
        kept: dict[str, dict[str, Any]] = {}
        for s in c["script"]:
            trial = bool(s.get("trial", False))
            at = int(s["at"])
            gas = int(s["gas"]) if "gas" in s else None
            call: Mapping[str, Any]
            sent: list[dict[str, Any] | None]
            if s["act"] == "replay":
                # the call it sends again, with the signatures as they were made in the state it was kept in
                call, sent = kept[s["of"]]["call"], kept[s["of"]]["sent"]
            elif s["act"] == "switch":
                call, sent = s, []
            else:
                call, sent = s, provided(c, st, s, world, final)
                if "pqFrom" in s:
                    # the ML-DSA-65 legs of an earlier step, as they were made then, beside this step's own ECDSA legs
                    was = kept[s["pqFrom"]]
                    old = [x for leg, x in zip(leg_kinds(was["call"]), was["sent"], strict=True) if leg == "pq"]
                    kinds = leg_kinds(s)
                    if len(old) != kinds.count("pq"):
                        raise LifecycleError(f"{c['id']}/{s['id']}: the kept step made another number of ML-DSA-65 signatures")
                    taken = iter(old)
                    sent = [next(taken) if leg == "pq" else x for leg, x in zip(kinds, sent, strict=True)]
            derived, where = outcome(c, st, call, sent, at, world, gas)
            if s.get("keep") or not trial:
                # what a step sent is kept as it was made, whatever the call then answered
                kept[s["id"]] = {"call": call, "sent": sent}
            after = applied(c, st, call, at) if derived == "ACCEPT" else st
            answers = world.answers(st["verifier"])
            if not trial:
                if derived != "ACCEPT":
                    raise LifecycleError(f"{c['id']}/{s['id']}: a step of the main line is derived as refused ({derived})")
                if s["act"] == "switch":
                    world.switches[s["fixture"]] = s["to"]
            out.append(
                {
                    "closure": c,
                    "step": s,
                    "call": call,
                    "trial": trial,
                    "at": at,
                    "gas": gas,
                    "derived": derived,
                    "decided": where,
                    "before": st,
                    "after": after,
                    "verifierAnswers": answers,
                    "answering": dict(world.switches),
                }
            )
            if not trial:
                st = after
        final[c["id"]] = (c, st)
    return out


def lifecycle(plan: Mapping[str, Any], record: Mapping[str, Any]) -> dict[str, Any]:
    """The scripted calls of a version-4 plan, as made, against what is derived here from the plan alone."""
    world = World(plan)
    reported = {v["id"]: v for v in record["lifecycle"]["verifiers"]}
    hashes = {vid: str(v["codeHash"]) for vid, v in reported.items()}
    # the plan's classes of code against the code hashes read from the chain: the same class, the same hash, and no other
    classes = {v["id"]: code_class(v) for v in plan["verifiers"]}
    ids = [v["id"] for v in plan["verifiers"]]
    classes_hold = set(reported) == set(ids) and all(
        (classes[a] == classes[b]) == (hashes[a] == hashes[b])
        for a in ids
        for b in ids
        if classes[a] is not None and classes[b] is not None
    )
    classes_hold = classes_hold and all(hashes[i] == "" for i in ids if classes[i] is None)
    made = list(record.get("transitions", []))
    steps = derive(plan)
    if len(made) != len(steps):
        raise LifecycleError("the steps made are not as many as the plan states")
    rows: list[dict[str, Any]] = []
    installations: list[dict[str, Any]] = []
    replacements: list[dict[str, Any]] = []
    cancellations: list[dict[str, Any]] = []
    stage_state: dict[str, dict[str, Any]] = {}
    births: list[dict[str, Any]] = []
    for c in plan["closures"]:
        born = record["closures"][c["id"]]
        want = [hashes[x] if x != "none" else "0" * 64 for x in c["eligible"]]
        births.append(
            {
                "closure": c["id"],
                "kind": c["kind"],
                "bornOver": c["initial"]["verifier"],
                "eligible": list(c["eligible"]),
                "eligibleSetIsThePlans": list(born["born"]["eligibleCodeHashes"]) == want,
                "stateAtBirthHolds": state_matches(born["atBirth"], initial_state(c), c, hashes),
            }
        )
    for d, m in zip(steps, made, strict=True):
        c, s, call, trial, at, st, after = d["closure"], d["step"], d["call"], d["trial"], d["at"], d["before"], d["after"]
        derived, where = d["derived"], d["decided"]
        if (m["closure"], m["id"], m["act"], m["at"], m["minedAt"], m["expect"], m["trial"]) != (
            c["id"],
            s["id"],
            s["act"],
            s["at"],
            s["at"],
            s["expect"],
            trial,
        ):
            raise LifecycleError(f"{c['id']}/{s['id']}: the step made is not the step the plan states")
        if int(m["gasLimit"]) != (d["gas"] if d["gas"] is not None else 16_777_216):
            raise LifecycleError(f"{c['id']}/{s['id']}: mined under another gas limit than the plan states")
        if dict(m["answering"]) != d["answering"]:
            raise LifecycleError(f"{c['id']}/{s['id']}: the fixtures answering are not the ones derived")
        accepted = m["outcome"] == "ACCEPT"
        if not trial and not accepted:
            raise LifecycleError(f"{c['id']}/{s['id']}: a step of the main line was not accepted")
        says = m.get("after") if not trial else m.get("afterTrial") if accepted else m.get("afterRefusal")
        state_holds = (
            state_matches(says, after, c, hashes)
            and m["storageUnchanged"] is (not accepted or s["act"] == "switch")
            and (not trial or state_matches(m.get("restored"), st, c, hashes))
        )
        rows.append(
            {
                "closure": c["id"],
                "id": s["id"],
                "act": s["act"],
                "callAct": call["act"],
                "trial": trial,
                "what": s["what"],
                "at": at,
                "expect": s["expect"],
                "outcome": m["outcome"],
                "derived": derived,
                "decided": where,
                "asExpected": m["outcome"] == s["expect"],
                "asDerived": m["outcome"] == derived,
                "stateHolds": state_holds,
                "storageUnchanged": m["storageUnchanged"],
                "verifierInPlace": st["verifier"],
                "verifierAnswers": d["verifierAnswers"],
                "gasUsed": int(m["gasUsed"]),
                "gasLimit": int(m["gasLimit"]),
                "calldataBytes": int(m["calldataBytes"]),
            }
        )
        if accepted and derived == "ACCEPT" and call["act"] == "executeRecovery":
            r = st["request"]
            installations.append(
                {
                    "closure": c["id"],
                    "id": s["id"],
                    "trial": trial,
                    "replacesVerifier": r["replacesVerifier"],
                    "verifierInPlaceAnswered": d["verifierAnswers"],
                    "credential": [st["credential"], after["credential"]],
                    "credentialGeneration": [st["credentialGeneration"], after["credentialGeneration"]],
                    "verifier": [st["verifier"], after["verifier"]],
                    "verifierGeneration": [st["verifierGeneration"], after["verifierGeneration"]],
                    "retired": sorted(set(after["retired"]) - set(st["retired"])),
                    # the credential, and with a replacing request the verifier, in the one call; else the verifier stays
                    "whole": state_holds
                    and after["credential"] == r["incoming"]
                    and after["credentialGeneration"] == st["credentialGeneration"] + 1
                    and (
                        (
                            after["verifier"] == r["verifier"] != st["verifier"]
                            and after["verifierGeneration"] == st["verifierGeneration"] + 1
                            and st["verifier"] in after["retired"]
                        )
                        if r["replacesVerifier"]
                        else (
                            after["verifier"] == st["verifier"]
                            and after["verifierGeneration"] == st["verifierGeneration"]
                            and after["retired"] == st["retired"]
                        )
                    ),
                }
            )
        if accepted and derived == "ACCEPT" and call["act"] == "replaceVerifier":
            replacements.append(
                {
                    "closure": c["id"],
                    "id": s["id"],
                    "trial": trial,
                    "verifier": [st["verifier"], after["verifier"]],
                    "sameCode": classes[st["verifier"]] == classes[after["verifier"]],
                    "verifierGeneration": [st["verifierGeneration"], after["verifierGeneration"]],
                    "handle": [st["credential"], after["credential"]],
                    "handleChanged": st["credential"] != after["credential"],
                    "keyUnchanged": world.root(st["credential"]) == world.root(after["credential"]),
                    "retired": sorted(set(after["retired"]) - set(st["retired"])),
                    "whole": state_holds
                    and after["verifierGeneration"] == st["verifierGeneration"] + 1
                    and st["verifier"] in after["retired"]
                    and world.root(st["credential"]) == world.root(after["credential"]),
                }
            )
        if accepted and derived == "ACCEPT" and call["act"] == "cancelRecovery":
            limit = parameter(c, "challengeLimit")
            bound = limit * (parameter(c, "recoveryDelay") + parameter(c, "recoveryExpiry"))
            cancellations.append(
                {
                    "closure": c["id"],
                    "id": s["id"],
                    "trial": trial,
                    "verifierInPlaceAnswered": d["verifierAnswers"],
                    "count": after["challengesUsed"],
                    "limit": limit,
                    "seconds": after["classicalCancellationSecondsUsed"],
                    "bound": bound,
                    "withinBound": state_holds
                    and 0 < after["challengesUsed"] <= limit
                    and 0 <= after["classicalCancellationSecondsUsed"] <= bound,
                }
            )
        if not trial:
            stage_state[f"{c['id']}:{s['id']}"] = copy_state(after)

    # every profile's expectations against the state derived for its stage
    principals = dict(plan["principals"])
    stages: dict[str, dict[str, Any]] = {}
    told: dict[tuple[str, str], dict[str, list[str]]] = {}
    for p in plan["profiles"]:
        st = stage_state.get(p["stage"])
        if st is None:
            raise LifecycleError(f"{p['id']}: its stage is no accepted step of the main line")
        holds = _stage_holds(p, st, world, principals)
        row = stages.setdefault(
            p["stage"],
            {
                "stage": p["stage"],
                "verifier": st["verifier"],
                "verifierGeneration": st["verifierGeneration"],
                "credential": st["credential"],
                "credentialGeneration": st.get("credentialGeneration"),
                "request": None
                if not st.get("request")
                else {k: st["request"][k] for k in ("incoming", "verifier", "replacesVerifier", "requestNonce")},
                "profiles": 0,
                "expectationsHold": True,
            },
        )
        row["profiles"] += 1
        row["expectationsHold"] = row["expectationsHold"] and holds
        if p.get("headless"):
            continue
        # a message that carries two things of one width side by side shows them apart only where they differ: two
        # verifiers, or the two generations of the recovery closure
        names = [n for n, _ in p["layout"]]
        apart = told.setdefault(
            (p["contract"], p["messageFunction"]), {"verifiers": [], "generations": [], "needsVerifiers": [], "needsGenerations": []}
        )
        second = next((r for r in ("incomingVerifier", "verifierInPlace") if r in names), None)
        if second is not None:
            apart["needsVerifiers"].append(p["id"])
            if (
                p["verifiers"][second] != p["verifiers"]["verifier"]
                and hashes[p["verifiers"][second]] != hashes[p["verifiers"]["verifier"]]
            ):
                apart["verifiers"].append(p["id"])
        if "credentialGeneration" in names:
            apart["needsGenerations"].append(p["id"])
            if p["expect"]["credentialGeneration"] != p["expect"]["verifierGeneration"]:
                apart["generations"].append(p["id"])
    slots = [
        {
            "contract": contract,
            "messageFunction": fn,
            "profilesThatTellTheVerifiersApart": a["verifiers"],
            "profilesThatTellTheGenerationsApart": a["generations"],
            "holds": (bool(a["verifiers"]) or not a["needsVerifiers"]) and (bool(a["generations"]) or not a["needsGenerations"]),
        }
        for (contract, fn), a in sorted(told.items())
    ]

    by_key = {f"{r['closure']}:{r['id']}": r for r in rows}
    statements = {q["id"]: q for q in record.get("statements", [])}

    def tied(row: Mapping[str, Any]) -> dict[str, Any]:
        steps = [
            {
                "step": x,
                "outcome": by_key[x]["outcome"],
                "holds": by_key[x]["asExpected"] and by_key[x]["asDerived"] and by_key[x]["stateHolds"],
            }
            for x in row["steps"]
        ]
        quotes = [{"statement": x, "found": statements.get(x, {}).get("found") is True} for x in row.get("statements", [])]
        return {
            **{k: v for k, v in row.items() if k not in ("steps", "statements")},
            "steps": steps,
            "statements": quotes,
            "holds": all(x["holds"] for x in steps) and all(x["found"] for x in quotes),
        }

    boundaries = [tied(b) for b in plan.get("boundaries", [])]
    discrepancies = [tied(d) for d in plan.get("discrepancies", [])]
    # the Vault's recorded figures (Read) beside the scripted call most like each (Measured): gas depends on the
    # addresses of a deployment and is set side by side, not compared; the calldata of the same call is the same length
    figures = []
    for f in plan.get("recordedFigures", []):
        said = record["closures"][f["closure"]]["vaultMeasurements"][f["record"]]
        mine = by_key[f["step"]]
        figures.append(
            {
                "record": f["record"],
                "what": f["what"],
                "step": f["step"],
                "vaultGasUsed": int(said["gasUsed"]),
                "gasUsed": mine["gasUsed"],
                "vaultCalldataBytes": int(said["calldataBytes"]) if "calldataBytes" in said else None,
                "calldataBytes": mine["calldataBytes"],
                "calldataBytesEqual": int(said["calldataBytes"]) == mine["calldataBytes"] if "calldataBytes" in said else None,
            }
        )
    trials = [r for r in rows if r["trial"]]
    refused = [r for r in rows if r["outcome"] != "ACCEPT"]
    met = Counter((next(c["kind"] for c in plan["closures"] if c["id"] == r["closure"]), r["outcome"].split("(")[0]) for r in refused)
    never = {kind: [e for e in errors if (kind, e) not in met] for kind, errors in DECLARED.items()}
    executions_refused = [r for r in refused if r["callAct"] == "executeRecovery"]
    return {
        "steps": rows,
        "births": births,
        "stages": sorted(stages.values(), key=lambda x: x["stage"]),
        "slots": slots,
        "installations": installations,
        "replacements": replacements,
        "classicalCancellations": cancellations,
        "recordedFigures": figures,
        "boundaries": boundaries,
        "discrepancies": discrepancies,
        "mainLine": len(rows) - len(trials),
        "trials": len(trials),
        "trialsAccepted": sum(1 for r in trials if r["outcome"] == "ACCEPT"),
        "trialsRefused": sum(1 for r in trials if r["outcome"] != "ACCEPT"),
        "refusalsByError": dict(sorted(Counter(r["outcome"] for r in refused).items())),
        "decidedBeforeAnySignature": sum(1 for r in refused if r["decided"] == BEFORE),
        "decidedAtTheKnownAnswer": sum(1 for r in refused if r["decided"] == AT_THE_KNOWN_ANSWER),
        "decidedAtAnEcdsaSignature": sum(1 for r in refused if r["decided"] == "at an ECDSA signature"),
        "decidedAtAnMlDsaSignature": sum(1 for r in refused if r["decided"].startswith("at an ML-DSA-65 signature")),
        "errorsNeverTheOutcome": never,
        "executionsRefused": len(executions_refused),
        "checks": {
            "everyStepIsAsThePlanExpects": all(r["asExpected"] for r in rows) and bool(rows),
            "everyOutcomeIsAsDerivedFromThePlanAlone": all(r["asDerived"] for r in rows),
            "everyAcceptedCallLeavesTheDerivedState": all(r["stateHolds"] for r in rows if r["outcome"] == "ACCEPT")
            and len(refused) < len(rows),
            "everyRefusalLeavesTheStateAndStorageAsTheyWere": all(r["stateHolds"] and r["storageUnchanged"] for r in refused)
            and bool(refused),
            "everyVaultIsBornAsThePlanSays": all(b["eligibleSetIsThePlans"] and b["stateAtBirthHolds"] for b in births),
            "theVerifiersAreWhatThePlanSays": classes_hold,
            "everyInstallationIsWhole": all(x["whole"] for x in installations)
            and any(x["replacesVerifier"] for x in installations)
            and any(not x["replacesVerifier"] for x in installations),
            "everyRefusedExecutionInstallsNothing": all(r["stateHolds"] and r["storageUnchanged"] for r in executions_refused)
            and bool(executions_refused),
            "everyReplacementIsWhole": all(x["whole"] for x in replacements) and bool(replacements),
            "classicalAccountingWithinItsBound": all(x["withinBound"] for x in cancellations) and bool(cancellations),
            "everyProfileExpectationHolds": all(x["expectationsHold"] for x in stages.values()) and bool(stages),
            "everyPairOfSlotsIsToldApart": all(x["holds"] for x in slots) and bool(slots),
            "everyQuotationIsFound": all(q["found"] is True and not q.get("statedAbsent") for q in statements.values())
            and len(statements) == len(plan.get("statements", [])),
            "everyBoundaryAndDiscrepancyHolds": all(x["holds"] for x in [*boundaries, *discrepancies]) and bool(boundaries),
        },
    }


# --------------------------------------------------------------------------------------------------- interoperability


def interoperability(
    plan: Mapping[str, Any], cases: Sequence[Mapping[str, Any]], verdicts: Sequence[Mapping[str, Any]], battery: Sequence[Mapping[str, Any]]
) -> dict[str, Any]:
    """The same cases, under the same key handles, at every deployment the plan calls supported. The first deployment
    is the one the conformance verdict is about; here every other deployment's answer is set beside it. A handle is
    compatible across the deployments when each answers every case as the first does: the valid cases accepted, the
    invalid ones not, each refusal of the same kind."""
    first, others = plan["supported"][0], list(plan["supported"][1:])
    rows = {v["id"]: v for v in verdicts}
    per: dict[str, dict[str, int]] = {
        d: {"cases": 0, "sameOutcome": 0, "sameDetail": 0, "sameGas": 0, "validAccepted": 0, "invalidAccepted": 0} for d in others
    }
    valid = 0
    for case in cases:
        r = rows[case["id"]]
        got = r.get("deployments", {})
        if set(got) != set(others):
            raise LifecycleError(f"{case['id']}: not put to every supported deployment")
        valid += case["expect"] == "ACCEPT"
        for d in others:
            p = per[d]
            p["cases"] += 1
            p["sameOutcome"] += got[d]["outcome"] == r["evm"]["outcome"]
            p["sameDetail"] += (got[d]["outcome"], got[d].get("detail")) == (r["evm"]["outcome"], r["evm"].get("detail"))
            p["sameGas"] += int(got[d]["gas"]) == int(r["evm"]["gas"])
            p["validAccepted"] += case["expect"] == "ACCEPT" and got[d]["outcome"] == "ACCEPT"
            p["invalidAccepted"] += case["expect"] != "ACCEPT" and got[d]["outcome"] == "ACCEPT"
    again: dict[str, dict[str, Any]] = {}
    for name, r in sorted(plan.get("republished", {}).items()):
        mine = [rows[c["id"]] for c in cases if c["expect"] == "ACCEPT" and c["key"] == plan["principals"][r["of"]]]
        asked = [x.get("republished", {}).get(name, {}) for x in mine]
        again[name] = {
            "of": r["of"],
            "publishedAt": r["at"],
            "validCases": len(mine),
            "acceptedAt": {d: sum(1 for a in asked if a.get(d, {}).get("outcome") == "ACCEPT") for d in plan["supported"]},
        }
    bat = {d: {"cases": 0, "sameOutcome": 0, "sameDetail": 0, "sameGas": 0} for d in others}
    for b in battery:
        got = b.get("deployments")
        if got is None:
            continue
        for d in others:
            q = bat[d]
            q["cases"] += 1
            q["sameOutcome"] += got[d]["outcome"] == b["evm"]["outcome"]
            q["sameDetail"] += (got[d]["outcome"], got[d].get("detail")) == (b["evm"]["outcome"], b["evm"].get("detail"))
            q["sameGas"] += int(got[d]["gas"]) == int(b["evm"]["gas"])
    n = len(cases)
    checks = {
        "everyCaseHasTheSameOutcomeAtEveryDeployment": all(p["cases"] == n == p["sameOutcome"] == p["sameDetail"] for p in per.values())
        and n > 0,
        "everyValidCaseIsAcceptedAtEveryDeployment": all(p["validAccepted"] == valid for p in per.values()) and valid > 0,
        "noInvalidCaseIsAcceptedAtAnyDeployment": all(p["invalidAccepted"] == 0 for p in per.values()),
        "everyHandlePublishedAgainIsAcceptedEverywhere": all(
            a["validCases"] > 0 and all(k == a["validCases"] for k in a["acceptedAt"].values()) for a in again.values()
        ),
        "theBatteryIsTheSameAtEveryDeployment": all(
            q["cases"] > 0 and q["cases"] == q["sameOutcome"] == q["sameDetail"] for q in bat.values()
        ),
    }
    return {
        "first": first,
        "others": others,
        "cases": n,
        "validCases": valid,
        "perDeployment": per,
        "handlesPublishedAgain": again,
        "battery": bat,
        "sameGasEverywhere": all(p["sameGas"] == n for p in per.values()),
        "checks": {**checks, "all": all(checks.values())},
    }
