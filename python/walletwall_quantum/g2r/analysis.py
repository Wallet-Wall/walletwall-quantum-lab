"""The reading of a run of the three plans against what was stated before it.

Every scripted call has one observed answer and three stated ones, which are kept apart: what its plan declared; what
the published documents say, by the rules of ``documented`` (from the quoted sentences alone, and possibly nothing);
and what the lab's earlier readings of the two contracts derive from the plan (``g2v.lifecycle``, ``g2v.analysis``).
Where the documents do not say what a call is answered, the row says so: its answer rests on the source and on the
measurement, and on no document.
"""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..emc.analysis import record_text
from ..g2v import analysis as g2v
from ..g2v import lifecycle
from . import documented
from .documented import ACCEPT, REFUSED

SCHEMA = "walletwall.quantum-lab/gen2-recovery-conformance/analysis.v1"
CHECKS = {
    "calls": "every scripted call was made, in its plan's order and at its second",
    "asDeclared": "every call was answered as its plan declared before the first run",
    "asRead": "every call was answered as the lab's earlier reading of the contracts derives from the plan alone",
    "asDocumented": "no call was answered otherwise than the documents say",
    "states": "after every call, and after every trial was undone, the vault reported the state the documents describe",
    "refusals": "no refused call changed the vault's storage",
    "claims": "the calls of every claim were answered as it expects",
    "twins": "two vaults that differ in their limit answer otherwise at the classical cancellations of a live request, and nowhere else",
    "boundaries": "at every boundary the answer changes between the two seconds the documents name",
    "quotations": "every quoted sentence is in the file it is quoted from",
}
#: what each question rests on besides its own claims
RESTS_ON = {"Q1": ("twins",), "Q2": ("asDocumented", "states", "refusals", "quotations"), "Q3": (), "Q4": ("boundaries",)}
#: how a sentence is covered: by calls made here ("state", "steps"), or as the coverage row says
MEASURED_HERE = ("state", "steps")
COUNTS = (
    "spendNonce",
    "guardianNonce",
    "cancelNonce",
    "challengesUsed",
    "classicalCancellationSecondsUsed",
    "classicalCancellationSecondsBound",
)
WINDOW = ("initiatedAt", "executableAt", "expiresAt")
#: the refusals only a live request gives, and those only an ended one gives
LIVE, ENDED = {"RecoveryLive", "PrincipalReused"}, {"RecoveryExpired", "NoRecovery"}
#: what two vaults' scripts may differ in and still be one script
APART = ("at", "deadline", "fixture", "what", "expect")

Doc = Mapping[str, Any]


class AnalysisError(ValueError):
    """Expectations that do not fit their plans, or a record that was not made from them."""


# ------------------------------------------------------------------------------- the expectations against the plans


def _scripts(plans: Doc) -> dict[str, dict[str, Doc]]:
    return {c["id"]: {s["id"]: s for s in c["script"]} for p in plans.values() for c in p["closures"]}


def _same_script(zero: Mapping[str, Doc], counted: Mapping[str, Doc]) -> bool:
    """Whether every call of one vault is made to the other: the same call, its times moved by one fixed amount."""
    if not set(zero) <= set(counted):
        return False
    first = next(iter(zero))
    shift = int(zero[first]["at"]) - int(counted[first]["at"])
    for i, a in zero.items():
        b = counted[i]
        if {k: v for k, v in a.items() if k not in APART} != {k: v for k, v in b.items() if k not in APART}:
            return False
        if int(a["at"]) - int(b["at"]) != shift:
            return False
        if "deadline" in a and a["deadline"] != b["deadline"] and int(a["deadline"]) - int(b["deadline"]) != shift:
            return False
    return True


def problems(expectations: Doc, plans: Doc) -> list[str]:
    """Where the expectations do not fit the plans they are about; nothing, for the ones that may be read."""
    out: list[str] = []
    scripts = _scripts(plans)
    quoted = {q["id"] for p in plans.values() for q in p.get("statements", [])}
    walked = {(r["closure"], r["id"]): r for p in plans.values() for r in documented.walk(p)}
    accounted = {i for r in walked.values() for i in r["says"].by}
    for v, about in expectations["vaults"].items():
        c = next((c for c in plans[about["plan"]]["closures"] if c["id"] == v), None)
        limit = None if c is None else c["parameters"]["challengeLimit"]["value"]
        if limit != about["limit"]:
            out.append(f"{v}: the plan deploys it with a limit of {limit}")
    for c in expectations["claims"]:
        for answer, calls in c["answers"].items():
            for x in calls:
                vault, _, step = x.partition("/")
                s = scripts.get(vault, {}).get(step)
                if s is None:
                    out.append(f"{c['id']}: {x} is in no plan")
                elif s["expect"] != answer:
                    out.append(f"{c['id']}: {x} is declared as {s['expect']}")
        if c["basis"] == "documented" and not c["sentences"]:
            out.append(f"{c['id']}: documented, and no sentence is named")
    named = [i for c in expectations["claims"] for i in c["sentences"]] + [x["sentence"] for x in expectations["coverage"]]
    out += [f"{i} is not quoted" for i in dict.fromkeys([*named, *sorted(accounted)]) if i not in quoted]
    out += [f"{i} is quoted and not accounted for" for i in sorted(quoted - accounted - set(named))]
    for b in expectations["boundaries"]:
        about, script = f"{b['vault']} {b['function']} {b['edge']}", scripts[b["vault"]]
        missing = [f"{about}: {b['vault']}/{b[k]} is in no plan" for k in ("before", "after") if b[k] not in script]
        out += missing
        if missing:
            continue
        if int(script[b["after"]]["at"]) - int(script[b["before"]]["at"]) != 1:
            out.append(f"{about}: the two calls are not one second apart")
        made = {walked[b["vault"], b[k]]["act"] for k in ("before", "after")}  # a call sent again is the call it repeats
        if made != {b["function"]}:
            out.append(f"{about}: the two calls are to {' and '.join(sorted(made))}")
    for t in expectations["twins"]:
        if not _same_script(scripts[t["zero"]], scripts[t["counted"]]):
            out.append(f"{t['zero']} and {t['counted']} are not one script")
    return out


# ---------------------------------------------------------------------------------------------- the calls, one by one


@dataclass(frozen=True)
class Call:
    """One scripted call: its script, what the documents say, what the source was read to answer, and its record."""

    script: Doc
    said: Doc
    read: str | None
    made: Doc

    @property
    def id(self) -> str:
        return str(self.script["id"])

    @property
    def observed(self) -> str:
        return str(self.made["outcome"])

    @property
    def reports(self) -> Doc:
        """What the vault reported after the call."""
        after = next(self.made[k] for k in ("after", "afterTrial", "afterRefusal") if k in self.made)
        return dict(after.get("closureReports", after))

    @property
    def as_read(self) -> bool:
        return self.observed not in g2v.STRUCTURAL_REFUSALS if self.read is None else self.observed == self.read


def _readings(plan: Doc) -> list[str | None]:
    """What the lab's earlier reading of the contract derives for each call from the plan alone. For the delayed
    closure it covers the refusals that come before any party or signature is read; None says it finds none."""
    if lifecycle.is_version4(plan):
        return [d["derived"] for d in lifecycle.derive(plan)]
    out: list[str | None] = []
    for c in plan["closures"]:
        st = g2v.initial_state(c)
        for s in c["script"]:
            out.append(g2v.structural_rule(st, s, int(s["at"]), c))
            if not s.get("trial"):
                st = g2v.applied(st, s, int(s["at"]), c)
    return out


def calls_of(plan: Doc, world: Doc) -> dict[tuple[str, str], Call]:
    rows = world["transitions"]
    script = [(c["id"], s) for c in plan["closures"] for s in c["script"]]
    if [(r["closure"], r["id"]) for r in rows] != [(v, s["id"]) for v, s in script]:
        raise AnalysisError(f"{plan['id']}: the record does not hold the plan's calls, in the plan's order")
    joined = zip(script, documented.walk(plan), _readings(plan), rows, strict=True)
    return {(v, s["id"]): Call(s, said, read, made) for (v, s), said, read, made in joined}


def _holds(reports: Doc, st: Doc) -> bool:
    """A vault's own report against a documented state. For the delayed closure the runner compares the parties with
    its model's and reports the comparison."""
    r, want = reports["request"], st["request"]
    if "credential" in reports:
        parties = all(reports[k] == st[k] for k in ("credential", "verifier", "roster"))
        named = r is None or want is None or r["incoming"] == want["incoming"]
    else:
        parties = reports["credentialIsTheModels"] is True and reports["rosterIsTheModels"] is True
        named = r is None or r["incomingIsTheModels"] is True
    window = r is None and want is None if r is None or want is None else all(int(r[k]) == want[k] for k in WINDOW)
    return parties and named and window and all(int(reports[k]) == st[k] for k in COUNTS)


def _state_holds(x: Call) -> bool:
    model = x.made.get("after", {}).get("model")
    if model is not None and any(model[k] != x.said["after"][k] for k in ("credential", "roster")):
        return False
    return _holds(x.reports, x.said["after"]) and ("restored" not in x.made or _holds(x.made["restored"], x.said["before"]))


# ------------------------------------------------------------------------------------------------- the four readings


def _claim(c: Doc, calls: Mapping[tuple[str, str], Call]) -> dict[str, Any]:
    wanted = [(x, answer) for answer, xs in c["answers"].items() for x in xs]
    otherwise = [x for x, answer in wanted if calls[_key(x)].observed != answer]
    about = {k: c[k] for k in ("id", "question", "claim", "basis", "sentences")}
    return about | {
        "calls": len(wanted),
        "answers": {a: len(xs) for a, xs in c["answers"].items()},
        "otherwise": otherwise,
        "held": not otherwise,
    }


def _key(x: str) -> tuple[str, str]:
    vault, _, step = x.partition("/")
    return vault, step


def _twin(t: Doc, calls: Mapping[tuple[str, str], Call]) -> dict[str, Any]:
    """Two vaults that differ in their limit, call by call. Where they answer alike their reports are compared, the
    counts and the length of the window; where they do not, the call must be a classical cancellation of a live
    request, inside its deadline."""
    pairs = [(x, calls[t["counted"], step]) for (vault, step), x in calls.items() if vault == t["zero"]]
    otherwise, expected, reported = [], [], set()
    for a, b in pairs:
        if a.observed != b.observed:
            otherwise.append({"call": a.id, "zero": a.observed, "counted": b.observed})
        else:
            reported |= {k for k in COUNTS if a.reports[k] != b.reports[k]}
        r = a.said["before"]["request"]
        if (
            a.said["act"] == "cancelRecovery"
            and r is not None
            and a.said["at"] < r["expiresAt"]
            and a.said["at"] <= int(a.script["deadline"])
        ):
            expected.append(a.id)
    return {
        "zero": t["zero"],
        "counted": t["counted"],
        "calls": len(pairs),
        "answeredOtherwise": otherwise,
        "reportedOtherwise": sorted(reported),
        "held": [x["call"] for x in otherwise] == expected and reported <= {"classicalCancellationSecondsBound"},
    }


def _changes(edge: str, before: str, after: str) -> bool:
    if edge == "deadline":
        return before != "Expired" and after == "Expired"
    if edge == "maturity":
        return before == "TooEarly" and after == ACCEPT
    return (before in LIVE or after in ENDED) and before not in ENDED and after not in LIVE


def _boundary(b: Doc, calls: Mapping[tuple[str, str], Call]) -> dict[str, Any]:
    """Two calls one second apart. The second between them is the call's own deadline, or the one the vault itself
    reports for the recorded request."""
    before, after = calls[b["vault"], b["before"]], calls[b["vault"], b["after"]]
    if b["edge"] == "deadline":
        last = int(before.script["deadline"])
    else:
        last = int(before.made["restored"]["request"]["executableAt" if b["edge"] == "maturity" else "expiresAt"]) - 1
    held = (int(before.made["minedAt"]), int(after.made["minedAt"])) == (last, last + 1) and _changes(
        b["edge"], before.observed, after.observed
    )
    return {**b, "lastSecond": last, "answerBefore": before.observed, "answerAfter": after.observed, "held": held}


def _sentence(q: Doc, row: Doc | None, calls: Sequence[Call], claims: Sequence[Doc]) -> dict[str, Any]:
    how = row["how"] if row is not None else "steps"
    out = {k: q[k] for k in ("id", "commit", "file", "text", "found")}
    out |= {"how": "measured here" if how in MEASURED_HERE else how, "claims": [c["id"] for c in claims if q["id"] in c["sentences"]]}
    out["callsItSettles"] = sum(1 for x in calls if q["id"] in x.said["says"].by)
    return out | {k: row[k] for k in ("steps", "record", "note") if row is not None and k in row}


# --------------------------------------------------------------------------------------------------------- the whole


def _level(answer: str | None) -> str:
    names = {None: "not stated", REFUSED: "refused, no name printed", ACCEPT: "accepted"}
    return names.get(answer, "refused, by name")


def analyze(expectations: Doc, plans: Doc, worlds: Doc) -> dict[str, Any]:
    wrong = problems(expectations, plans)
    if wrong:
        raise AnalysisError("the expectations do not fit the plans: " + "; ".join(wrong))
    calls = {k: x for name, plan in plans.items() for k, x in calls_of(plan, worlds[name]).items()}
    rows, discrepancies = [], []
    for (vault, step), x in calls.items():
        said = x.said["says"]
        agrees = said.agrees(x.observed)
        answers = {"declared": x.script["expect"], "read": x.read, "documented": said.answer, "observed": x.observed}
        about = {"vault": vault, "call": step, "act": x.said["act"], "trial": x.said["trial"], "at": x.said["at"]}
        state = {"stateHolds": _state_holds(x), "storageUnchanged": x.made["storageUnchanged"]}
        rows.append(about | answers | {"sentences": list(said.by), "agreesWithTheDocuments": agrees} | state)
        if x.observed != x.script["expect"] or not x.as_read or agrees is False:
            discrepancies.append(about | answers | {"sentences": list(said.by)})
    claims = [_claim(c, calls) for c in expectations["claims"]]
    twins = [_twin(t, calls) for t in expectations["twins"]]
    boundaries = [_boundary(b, calls) for b in expectations["boundaries"]]
    covered = {x["sentence"]: x for x in expectations["coverage"]}
    statements = [
        _sentence(q, covered.get(q["id"]), list(calls.values()), claims) for name in plans for q in worlds[name].get("statements", [])
    ]
    ok = {
        "calls": all(x.made["minedAt"] == x.script["at"] for x in calls.values()),
        "asDeclared": all(x.observed == x.script["expect"] for x in calls.values()),
        "asRead": all(x.as_read for x in calls.values()),
        "asDocumented": all(r["agreesWithTheDocuments"] is not False for r in rows),
        "states": all(r["stateHolds"] for r in rows),
        "refusals": all(r["storageUnchanged"] is True for r in rows if r["observed"] != ACCEPT),
        "claims": all(c["held"] for c in claims),
        "twins": all(t["held"] for t in twins),
        "boundaries": all(b["held"] for b in boundaries),
        "quotations": bool(statements) and all(q["found"] is True for q in statements),
    }
    made = [r for r in rows if r["act"] != "switch"]
    return {
        "schema": SCHEMA,
        "id": expectations["id"],
        "evidenceId": expectations["evidenceId"],
        "vaults": expectations["vaults"],
        "ok": ok | {"all": all(ok.values())},
        "checks": CHECKS,
        "summary": {
            "calls": len(rows),
            "mainLine": sum(1 for r in rows if not r["trial"]),
            "trials": sum(1 for r in rows if r["trial"]),
            "switches": len(rows) - len(made),
            "documented": dict(Counter(_level(r["documented"]) for r in made)),
            "observed": dict(Counter(r["observed"] for r in made)),
        },
        "questions": [
            {**q, "claims": [c["id"] for c in claims if c["question"] == q["id"]], "restsOn": list(RESTS_ON[q["id"]])}
            | {"held": all(c["held"] for c in claims if c["question"] == q["id"]) and all(ok[k] for k in RESTS_ON[q["id"]])}
            for q in expectations["questions"]
        ],
        "claims": claims,
        "twins": twins,
        "endings": [
            {
                **e,
                "answers": {k: calls[e["vault"], e[k]].observed for k in ("replacing", "ordinary", "spend", "sameBytesUnderADeadVerifier")},
            }
            for e in expectations["endings"]
        ],
        "boundaries": boundaries,
        "statements": statements,
        "discrepancies": discrepancies,
        "rows": rows,
    }


# ------------------------------------------------------------------------------- a sealed script made again elsewhere


def compare(sealed: Doc, now: Doc) -> dict[str, Any]:
    """The record of a sealed study's script, and of the same script made again at another pin: which blocks of the
    two records differ, for each call that differs in what, and which quoted sentences are in their files at one pin only."""
    a, b = sealed["transitions"], now["transitions"]
    if [(r["closure"], r["id"]) for r in a] != [(r["closure"], r["id"]) for r in b]:
        raise AnalysisError("the two records hold other calls")
    differ = [
        {"closure": x["closure"], "id": x["id"], "fields": sorted(k for k in {*x, *y} if x.get(k) != y.get(k))}
        for x, y in zip(a, b, strict=True)
        if x != y
    ]
    blocks = sorted(k for k in {*sealed, *now} if sealed.get(k) != now.get(k))
    then, today = ({q["id"] for q in doc.get("statements", []) if q["found"]} for doc in (sealed, now))
    return {
        "calls": len(a),
        "callsThatDiffer": differ,
        "blocksThatDiffer": blocks,
        "sentencesNoLongerFound": sorted(then - today),
        "sentencesNowFound": sorted(today - then),
        "sameCallsAndStates": not differ,
    }


# ------------------------------------------------------------------------------------------------------- the records


def _load(path: Path) -> Any:
    return json.loads(path.read_text(encoding="ascii"))


def _sha512(path: Path) -> str:
    return hashlib.sha512(path.read_bytes()).hexdigest()


def run(study: Path, worlds: Path, out: Path) -> int:
    """Read STUDY/expectations.json, the plans it names and WORLDS/<plan>/world.json; write OUT/analysis.json."""
    expectations = _load(study / "expectations.json")
    plan_files = {name: study / file for name, file in expectations["plans"].items()}
    world_files = {name: worlds / name / "world.json" for name in plan_files}
    result = analyze(expectations, {k: _load(p) for k, p in plan_files.items()}, {k: _load(p) for k, p in world_files.items()})
    result["inputs"] = {
        "expectationsSha512": _sha512(study / "expectations.json"),
        "plansSha512": {k: _sha512(p) for k, p in plan_files.items()},
        "worldsSha512": {k: _sha512(p) for k, p in world_files.items()},
    }
    out.mkdir(parents=True, exist_ok=True)
    (out / "analysis.json").write_text(record_text(result), encoding="ascii", newline="\n")
    return 0 if result["ok"]["all"] else 1
