"""python -m walletwall_quantum.vreg compare|register-check|detect ...

compare         the comparison record of one run (the run's records against the suite's sealed baseline)
register-check  check that each fixture register version extends the one before it
detect          the release-change detector (offline over saved `git ls-remote` output, or --live)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

from . import baseline as baseline_mod
from . import compare, detect, register
from .records import record_text

RECORDS = ("environment", "observations", "keys", "binding", "boundary", "controls")


def _sha512(path: Path) -> str:
    return hashlib.sha512(path.read_bytes()).hexdigest()


def _repo_root(suite_path: Path) -> Path:
    # experiments/<id>/suite.json -> the repository root
    return suite_path.resolve().parent.parent.parent


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="walletwall_quantum.vreg")
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("compare")
    c.add_argument("--suite", required=True, type=Path)
    c.add_argument("--run", required=True, type=Path, help="directory holding the run's records")
    c.add_argument("--out", required=True, type=Path)
    r = sub.add_parser("register-check")
    r.add_argument("paths", nargs="+", type=Path)
    d = sub.add_parser("detect")
    d.add_argument("--suite", required=True, type=Path)
    g = d.add_mutually_exclusive_group(required=True)
    g.add_argument("--observations", type=Path, help="directory of saved git ls-remote output, one file per repository")
    g.add_argument("--live", type=Path, help="fetch with git ls-remote (network) into this directory first")
    d.add_argument("--out", type=Path)
    args = ap.parse_args(argv)

    if args.cmd == "register-check":
        chain = register.verify_chain(args.paths)
        print(f"register OK: {len(chain)} version(s); latest sha512 {chain[-1][:32]}...", file=sys.stderr)
        return 0

    suite = json.loads(args.suite.read_text(encoding="ascii"))
    if args.cmd == "detect":
        watch = suite["watch"]["refs"]
        directory = args.live if args.live else args.observations
        if args.live:
            detect.fetch_live(watch, directory)
        rep = detect.detect(watch, detect.read_observations(directory, watch))
        text = record_text(rep)
        if args.out:
            args.out.write_text(text, encoding="ascii", newline="\n")
        print(f"{rep['result']}: {rep['changed']} changed, {rep['notObserved']} not observed", file=sys.stderr)
        for row in rep["refs"]:
            print(
                f"  {row['status']:<12} {row['repository']} {row['ref']} pinned {row['pinned'][:10]} observed {row['observed'][:10]}",
                file=sys.stderr,
            )
        return {"UNCHANGED": 0, "CHANGED": 3, "INCOMPLETE": 4}[rep["result"]]

    root = _repo_root(args.suite)
    base = baseline_mod.load(root, suite)
    reg_path = root / suite["fixtures"]
    reg = register.load(reg_path)
    run: dict[str, Any] = {}
    digests: dict[str, str] = {"suite": _sha512(args.suite)}
    for name in RECORDS:
        p = args.run / f"{name}.json"
        if p.is_file():
            run[name] = json.loads(p.read_text(encoding="ascii"))
            digests[f"{name}Sha512"] = _sha512(p)
    for need in ("environment", "observations", "keys", "binding"):
        if need not in run:
            print(f"the run has no {need}.json", file=sys.stderr)
            return 2
    digests["casesSha512"] = str(run["environment"]["casesSha512"])
    controls_path = root / suite["controls"]
    digests["controls"] = _sha512(controls_path)
    digests["lock"] = _sha512(root / "evm" / "vreg-upstream.lock.json")
    controls_doc = json.loads(controls_path.read_text(encoding="ascii"))
    try:
        out = compare.compare_run(suite, base, run, reg, _sha512(reg_path), digests, controls_doc)
    except compare.RunError as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 2
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(record_text(out), encoding="ascii", newline="\n")
    print(
        f"replay exact {out['summary']['replayExact']}; candidates {out['summary']['candidates']}; controls detected {out['summary']['controlsDetected']}",
        file=sys.stderr,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
