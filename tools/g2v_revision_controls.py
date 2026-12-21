#!/usr/bin/env python3
"""Two control plans for a study that follows an earlier one on a later revision of the sources.

A comparison of two studies shows that one step answers differently. That could be the sources, or it could be a
harness that no longer tells the two revisions apart. The controls cross the two: the earlier study's script is run on
the later sources, and this study's script on the earlier sources. Each must stop at the step the plan declares as
different, with the outcome of the other revision; a run that goes through, or stops elsewhere, is a failed control.

Those two stop at the first step that tells the revisions apart, so the steps after it are not run on the earlier
sources. A third control runs this study's script on the earlier sources to the end, with the expectation of every
step the plan lists under `previous.onTheEarlierSources` replaced by the outcome the plan states for those sources.
It must complete: every listed step then answers on the earlier sources as stated, and every other step as here.

    python -I tools/g2v_revision_controls.py PLAN PREVIOUS_PLAN OUT_DIR

writes the three plans and OUT_DIR/controls.json, which names for each the commits it reads and either the line its
world phase must stop with or that it must run to the end. The plans are run with the ordinary runner, each under a
pin lock written for it (`--write-pins`).

Python standard library only.
"""

from __future__ import annotations

import copy
import json
import os
import sys
from typing import Any

# what a plan says of the findings it answers and of the study it follows: not part of a script, and tied to files
# the earlier revision does not have
ANSWERS = ("statements", "dispositions", "previous")


def controls(plan: dict[str, Any], previous_plan: dict[str, Any]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """The three control plans, and what each must do."""
    declared = plan["previous"]["differences"]
    if len(declared) != 1:
        raise SystemExit("the controls are written for a plan that declares exactly one step as different")
    d = declared[0]
    earlier_on_these = copy.deepcopy(previous_plan)
    earlier_on_these["vault"]["commits"] = copy.deepcopy(plan["vault"]["commits"])
    this_on_earlier = copy.deepcopy(plan)
    this_on_earlier["vault"]["commits"] = copy.deepcopy(previous_plan["vault"]["commits"])
    this_on_earlier["vault"].pop("documents", None)
    for key in ANSWERS:
        this_on_earlier.pop(key, None)
    # the same script on the earlier sources, expecting of each listed step what those sources answer
    as_they_answer = copy.deepcopy(this_on_earlier)
    stated = plan["previous"].get("onTheEarlierSources", {})
    replaced = 0
    for c in as_they_answer["closures"]:
        for s in c["script"]:
            outcome = stated.get(f"{c['id']}:{s['id']}")
            if outcome is not None:
                if outcome == s["expect"] or not s.get("trial"):
                    raise SystemExit(
                        f"{c['id']}:{s['id']}: a step listed for the earlier sources is a trial that answers differently there"
                    )
                s["expect"] = outcome
                replaced += 1
    if replaced != len(stated) or f"{d['closure']}:{d['id']}" not in stated:
        raise SystemExit("the steps listed for the earlier sources are steps of the script, the declared one among them")
    expected = [
        {
            "control": "earlier-script-on-these-sources",
            "what": "the script of the earlier study, unchanged, on the sources this study pins",
            "commits": {k: v["commit"] for k, v in earlier_on_these["vault"]["commits"].items()},
            "mustStopWith": f"{d['closure']}/{d['id']}: expected {d['was']}, observed {d['now']}",
        },
        {
            "control": "this-script-on-the-earlier-sources",
            "what": "the script of this study on the sources the earlier study pinned, without what it quotes from the later ones",
            "commits": {k: v["commit"] for k, v in this_on_earlier["vault"]["commits"].items()},
            "mustStopWith": f"{d['closure']}/{d['id']}: expected {d['now']}, observed {d['was']}",
        },
        {
            "control": "this-script-on-the-earlier-sources-as-they-answer",
            "what": "the same, with the expectation of each step that tells the revisions apart replaced by what the plan states the earlier sources answer",
            "commits": {k: v["commit"] for k, v in as_they_answer["vault"]["commits"].items()},
            "mustRunToTheEnd": True,
            "steps": sum(len(c["script"]) for c in as_they_answer["closures"]),
            "expectationsReplaced": replaced,
        },
    ]
    return [earlier_on_these, this_on_earlier, as_they_answer], expected


def main(argv: list[str]) -> int:
    if len(argv) != 4:
        print(__doc__)
        return 2
    with open(argv[1], encoding="ascii") as fh:
        plan = json.load(fh)
    with open(argv[2], encoding="ascii") as fh:
        previous_plan = json.load(fh)
    plans, expected = controls(plan, previous_plan)
    os.makedirs(argv[3], exist_ok=True)
    for name, doc in (*((e["control"], q) for e, q in zip(expected, plans, strict=True)), ("controls", expected)):
        with open(os.path.join(argv[3], f"{name}.json"), "w", encoding="ascii", newline="\n") as fh:
            json.dump(doc, fh, indent=1)
            fh.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
