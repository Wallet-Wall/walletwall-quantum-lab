"""Make the controls of recovery conformance 04: alter one thing, run the ordinary runner, and see where it stops.

The controls are declared in experiments/g2r04/controls.json, with what each must do. A control alters one expectation
of a plan, in a copy; or one fragment of a closure's source, in a scratch clone of the pinned Vault checkout that is
committed and pinned on its own; or nothing, and then a sealed script is made again and its record is compared with
the sealed one. The pinned checkout itself is only read, and must be clean.

Usage: python -I tools/g2r_controls.py --controls FILE --vault CHECKOUT --work DIR --out OUT.json [--jobs N]
           [--root DIR] [--evidence DIR] -- NODE evm/src/g2v.mjs [the runner's other arguments]
The runner is called with --plan, --vault, --pins and --out added, from the evm directory: give absolute paths.
Ends with an error if a control does anything but what it declares.
"""

from __future__ import annotations

import argparse
import copy
import json
import os
import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "python"))

from walletwall_quantum.emc.analysis import record_text  # noqa: E402
from walletwall_quantum.g2r.analysis import compare  # noqa: E402

SCHEMA = "walletwall.quantum-lab/gen2-recovery-conformance/controls-result.v1"
STOP = re.compile(r"^Error: (?:(\w+/[\w-]+): (expected \S+, observed \S+)|(\w+): (the closure's state is not the model's))", re.M)
#: the scratch commits are nobody's work and are kept nowhere
WHO = {f"GIT_{x}_{k}": v for x in ("AUTHOR", "COMMITTER") for k, v in (("NAME", "control"), ("EMAIL", "control@example.invalid"))}


class ControlError(ValueError):
    """A control that cannot be made as it is declared."""


def stop_of(printed: str) -> tuple[str, str] | None:
    """The call, or the vault, at which the runner stopped, and what it said there."""
    m = STOP.search(printed)
    return None if m is None else (m[1] or m[3], m[2] or m[4])


def altered(text: str, find: str, replace: str) -> str:
    if text.count(find) != 1 or find == replace:
        raise ControlError(f"the fragment must be there once and be changed: {find!r}")
    return text.replace(find, replace)


def expecting(plan: dict[str, Any], call: str, expects: str) -> dict[str, Any]:
    """A copy of a plan in which one call expects another answer."""
    out = copy.deepcopy(plan)
    vault, _, step = call.partition("/")
    found = [s for c in out["closures"] if c["id"] == vault for s in c["script"] if s["id"] == step and s["expect"] != expects]
    if len(found) != 1:
        raise ControlError(f"{call}: the plan must make this call once and expect another answer")
    found[0]["expect"] = expects
    return out


def git(where: Path, *args: str) -> str:
    settings = ["-c", "core.autocrlf=false", "-c", "commit.gpgsign=false", "-c", f"core.hooksPath={os.devnull}"]
    r = subprocess.run(["git", *settings, "-C", str(where), *args], capture_output=True, text=True, check=True, env={**os.environ, **WHO})
    return r.stdout.strip()


def scratch(vault: Path, where: Path, source: dict[str, str]) -> Path:
    """A clone of the pinned checkout with one fragment of one file replaced, committed there."""
    commit = git(vault, "rev-parse", "HEAD")
    git(vault, "clone", "--quiet", "--no-checkout", str(vault), str(where))
    git(where, "checkout", "--quiet", "--detach", commit)
    file = where / source["file"]
    text = altered(file.read_bytes().decode("ascii"), source["find"], source["replace"])
    file.write_bytes(text.encode("ascii"))
    git(where, "commit", "--quiet", "--all", "--message", "a control")
    return where


def make(control: dict[str, Any], run: dict[str, Any], checkout: Path, work: Path, args: argparse.Namespace) -> dict[str, Any]:
    """One run of a control: the plan as it is or with its one expectation replaced, pinned to the checkout given."""
    plan = json.loads((args.root / run["plan"]).read_text(encoding="ascii"))
    if "expectation" in control:
        plan = expecting(plan, control["expectation"]["call"], control["expectation"]["expects"])
    commit = git(checkout, "rev-parse", "HEAD")
    for v in plan["vault"]["commits"].values():
        v["commit"] = commit
    work.mkdir(parents=True)
    (work / "plan.json").write_text(json.dumps(plan), encoding="ascii", newline="\n")
    vaults = [x for name in plan["vault"]["commits"] for x in ("--vault", f"{name}={checkout}")]
    common = [*args.runner, "--plan", str(work / "plan.json"), *vaults, "--pins", str(work / "pins.json")]
    subprocess.run([*common, "--write-pins"], cwd=REPO / "evm", capture_output=True, text=True, check=True, timeout=600)
    world = [*common, "--phase", "world", "--out", str(work / "out")]
    r = subprocess.run(world, cwd=REPO / "evm", capture_output=True, text=True, check=False, timeout=1800)
    stop, record = stop_of(r.stdout + "\n" + r.stderr), work / "out" / "world.json"
    out = {
        "plan": run["plan"],
        "declared": "completes" if run.get("completes") else f"stops at {run['stopsAt']}: {run['with']}",
        "exitStatus": r.returncode,
        "stoppedAt": stop and stop[0],
        "stoppedWith": stop and stop[1],
        "wroteARecord": record.exists(),
    }
    if not run.get("completes"):
        out["asDeclared"] = r.returncode != 0 and stop == (run["stopsAt"], run["with"]) and not record.exists()
    else:
        out["asDeclared"] = r.returncode == 0 and record.exists()
        if out["asDeclared"] and "sameAs" in run:
            sealed = (args.evidence / run["sameAs"] / "records" / "world.json").read_text(encoding="ascii")
            out["sameAs"] = run["sameAs"]
            out["comparison"] = compare(json.loads(sealed), json.loads(record.read_text(encoding="ascii")))
            out["asDeclared"] = out["comparison"]["sameCallsAndStates"]
    if not out["asDeclared"]:
        print(f"{control['id']}: not as declared\n{(r.stdout + r.stderr)[-2000:]}", file=sys.stderr)
    return out


def control_of(control: dict[str, Any], args: argparse.Namespace) -> dict[str, Any]:
    work = args.work / control["id"]
    checkout = scratch(args.vault, work / "vault", control["source"]) if "source" in control else args.vault
    runs = [make(control, r, checkout, work / str(n), args) for n, r in enumerate(control["runs"])]
    return {"id": control["id"], "what": control["what"], "runs": runs}


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="g2r_controls")
    for name in ("--controls", "--vault", "--work", "--out"):
        ap.add_argument(name, required=True, type=lambda p: Path(p).resolve())
    ap.add_argument("--root", default=REPO, type=lambda p: Path(p).resolve(), help="where the plans' paths start")
    ap.add_argument("--evidence", default=REPO / "evidence", type=lambda p: Path(p).resolve())
    ap.add_argument("--jobs", default=1, type=int)
    ap.add_argument("runner", nargs="+")
    args = ap.parse_args(argv)
    declared = json.loads(args.controls.read_text(encoding="ascii"))
    if git(args.vault, "status", "--porcelain"):
        raise ControlError("the pinned Vault checkout is not clean")
    args.work.mkdir(parents=True)
    with ThreadPoolExecutor(args.jobs) as pool:
        controls = list(pool.map(lambda c: control_of(c, args), declared["controls"]))
    held = all(r["asDeclared"] for c in controls for r in c["runs"])
    about = {
        "schema": SCHEMA,
        "id": declared["id"],
        "evidenceId": declared["evidenceId"],
        "vaultCommit": git(args.vault, "rev-parse", "HEAD"),
    }
    args.out.write_text(record_text({**about, "allAsDeclared": held, "controls": controls}), encoding="ascii", newline="\n")
    print(f"{len(controls)} controls, {sum(len(c['runs']) for c in controls)} runs; all as declared: {held}")
    return 0 if held else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
