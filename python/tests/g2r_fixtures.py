"""What the tests of Gen-2 recovery conformance 04 share: the committed study, and records that hold all it expects.

The records are built here from the repository's own readings of the two contracts. They test how a record is read and
rendered; they are not measurements and say nothing of the vaults.
"""

from __future__ import annotations

import json
from functools import cache
from pathlib import Path
from typing import Any

from walletwall_quantum.g2r import documented
from walletwall_quantum.g2r.documented import ACCEPT
from walletwall_quantum.g2v import analysis as g2v
from walletwall_quantum.g2v import lifecycle

REPO = Path(__file__).resolve().parents[2]
STUDY = REPO / "experiments" / "g2r04"


def load(path: Path) -> Any:
    return json.loads(path.read_text(encoding="ascii"))


EXPECTATIONS = load(STUDY / "expectations.json")
PLANS = {name: load(STUDY / file) for name, file in EXPECTATIONS["plans"].items()}


def reported(c: dict[str, Any], st: dict[str, Any]) -> dict[str, Any]:
    """A state as the runner writes what a closure reports."""
    counts = ("credentialGeneration", "spendNonce", "guardianNonce", "cancelNonce", "challengesUsed", "classicalCancellationSecondsUsed")
    bound = int(c["parameters"]["challengeLimit"]["value"]) * 1_814_400
    r = st["request"]
    out: dict[str, Any] = {k: str(st[k]) for k in counts} | {"classicalCancellationSecondsBound": str(bound)}
    window = None if r is None else {k: str(r[k]) for k in ("initiatedAt", "executableAt", "expiresAt")}
    if c.get("kind") == "verifierRecovery":
        who = {k: st[k] for k in ("credential", "verifier", "roster")}
        return out | who | {"request": window and {**window, "incoming": r["incoming"]}}
    return out | {"credentialIsTheModels": True, "rosterIsTheModels": True, "request": window and {**window, "incomingIsTheModels": True}}


def model(now: dict[str, Any], st: dict[str, Any]) -> dict[str, Any]:
    """The runner's own state beside the reports of a delayed closure, in which the parties have names."""
    r = now["request"]
    named = r and {k: v for k, v in r.items() if k != "incomingIsTheModels"} | {"incoming": st["request"]["incoming"]}
    return {"credential": st["credential"], "roster": st["roster"], "request": named}


def states(plan: dict[str, Any]) -> list[tuple[dict[str, Any], dict[str, Any], dict[str, Any], dict[str, Any]]]:
    """Closure, call, state before and state after, from the repository's own readings of the two contracts."""
    if plan["schema"].endswith("v4"):
        return [(d["closure"], d["step"], d["before"], d["after"]) for d in lifecycle.derive(plan)]
    out = []
    for c in plan["closures"]:
        st = g2v.initial_state(c)
        for s in c["script"]:
            after = g2v.applied(st, s, int(s["at"]), c) if s["expect"] == ACCEPT else st
            out.append((c, s, st, after))
            st = st if s.get("trial") else after
    return out


def record(plan: dict[str, Any]) -> dict[str, Any]:
    """What the runner would write if every expectation of a plan held. It tests the reading of a record; it is not
    one, and says nothing of the vaults."""
    rows = []
    for (c, s, before, after), d in zip(states(plan), documented.walk(plan), strict=True):
        refused, was, now = s["expect"] != ACCEPT, reported(c, before), reported(c, after)
        row = {"closure": c["id"], "id": s["id"], "act": s["act"], "trial": bool(s.get("trial")), "at": s["at"]}
        row |= {
            "what": s["what"],
            "minedAt": s["at"],
            "expect": s["expect"],
            "outcome": s["expect"],
            "storageUnchanged": refused or s["act"] == "switch",
        }
        if row["trial"]:
            row |= {"afterRefusal" if refused else "afterTrial": now, "restored": was}
        else:
            row["after"] = now if c.get("kind") else {"closureReports": now, "model": model(now, d["after"])}
        rows.append(row)
    return {"transitions": rows, "statements": [{**q, "found": True} for q in plan.get("statements", [])]}


@cache
def expected_records() -> dict[str, Any]:
    """The records of the three plans; made when a test asks, so that a model that cannot walk a plan fails that test."""
    return {name: record(plan) for name, plan in PLANS.items()}
