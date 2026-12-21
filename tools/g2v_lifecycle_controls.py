"""Controls of the verifier lifecycle study: plans derived from the committed plan, each with one expectation replaced
by an answer the plan does not expect, to be run with the ordinary runner.

A lifecycle plan states what every scripted call must answer, and a second derivation agrees with it. Both could be
wrong together if the runner did not hold a closure to them. So each control changes one expectation and must stop the
runner at that step, with the answer the committed plan expects observed there. Two of the controls expect what a
sentence of a pinned Vault document can be read to say, where the measurement answers otherwise: they tie the two
documentation findings of the study to a refusal of the instrument, not to a reading of a table.

Usage: python -I tools/g2v_lifecycle_controls.py PLAN.json OUT_DIR
Writes OUT_DIR/<control>.json for each control and OUT_DIR/controls.json, which says what each must do.
"""

from __future__ import annotations

import copy
import json
import os
import sys
from typing import Any

#: control -> (closure, step, the expectation put in its place, why)
STEPS = {
    "a-second-replacing-initiation-while-a-request-is-pending-expected-as-available": (
        "ra",
        "b4-second-replacing-initiation",
        "VerifierAvailable",
        "one sentence of the README of the verifier-independent recovery closure can be read to give this answer for a second replacing initiation while a request is pending; it is the answer after a withdrawal",
    ),
    "an-invalid-known-answer-expected-to-open-the-path": (
        "rk",
        "k0-replacing-initiation-with-the-committed-answer",
        "ACCEPT",
        "one sentence of the trust-boundaries document can be read to say that a known answer that is not a valid signature leaves the replacing path open from birth; it holds of the availability check alone",
    ),
    "a-retired-verifier-expected-to-return": (
        "va",
        "a2-return-to-the-first-verifier",
        "ACCEPT",
        "no document states it: a control on the rule that a replaced verifier is never admissible again",
    ),
    "a-working-verifier-expected-to-be-replaceable-by-recovery": (
        "ra",
        "b1-replacing-initiation-while-the-verifier-answers",
        "ACCEPT",
        "no document states it: a control on the rule that the replacing path is shut while the verifier in place answers",
    ),
}
#: control -> (profile, the verifier generation put in its place)
PROFILES = {
    "a-message-expected-at-the-generation-before-the-replacement": ("va@a3/spend", "0"),
}


def derive(plan: dict[str, Any]) -> tuple[dict[str, dict[str, Any]], list[dict[str, Any]]]:
    plans: dict[str, dict[str, Any]] = {}
    declared: list[dict[str, Any]] = []
    for name, (closure, step, expect, why) in STEPS.items():
        p = copy.deepcopy(plan)
        s = next(x for c in p["closures"] if c["id"] == closure for x in c["script"] if x["id"] == step)
        if not s.get("trial") or s["expect"] == expect:
            raise SystemExit(f"{name}: the step must be a trial that the plan expects to answer otherwise")
        was, s["expect"] = s["expect"], expect
        plans[name] = p
        declared.append({"control": name, "closure": closure, "step": step, "expects": expect, "mustStopWith": was, "why": why})
    for name, (profile, generation) in PROFILES.items():
        p = copy.deepcopy(plan)
        q = next(x for x in p["profiles"] if x["id"] == profile)
        if q["expect"]["verifierGeneration"] == generation:
            raise SystemExit(f"{name}: the profile must expect another generation")
        was, q["expect"]["verifierGeneration"] = q["expect"]["verifierGeneration"], generation
        plans[name] = p
        declared.append(
            {
                "control": name,
                "profile": profile,
                "expects": f"verifier generation {generation}",
                "mustStopWith": f"verifier generation {was}",
                "why": "no document states it: a control on the rule that every message is read in the state the runner's model holds; what stops the runner here is its model, before any message is read from the closure",
            }
        )
    return plans, declared


def main(argv: list[str]) -> int:
    plan_path, out = argv[1], argv[2]
    with open(plan_path, encoding="ascii") as fh:
        plan = json.load(fh)
    plans, declared = derive(plan)
    os.makedirs(out, exist_ok=True)
    for name, p in plans.items():
        with open(os.path.join(out, f"{name}.json"), "w", encoding="ascii", newline="\n") as fh:
            json.dump(p, fh, indent=1)
            fh.write("\n")
    with open(os.path.join(out, "controls.json"), "w", encoding="ascii", newline="\n") as fh:
        json.dump(declared, fh, indent=1)
        fh.write("\n")
    print(f"{len(plans)} control plans")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
