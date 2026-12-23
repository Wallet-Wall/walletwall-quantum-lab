"""python -m walletwall_quantum.g2r analyze|compare ..."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from ..emc.analysis import record_text
from . import analysis


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="walletwall_quantum.g2r")
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("analyze", help="read the records of the three plans against what was stated before the run")
    a.add_argument("--study", required=True, type=Path, help="the directory of expectations.json and the plans it names")
    a.add_argument("--worlds", required=True, type=Path, help="the directory of <plan>/world.json")
    a.add_argument("--out", required=True, type=Path)
    c = sub.add_parser("compare", help="a sealed study's record against the same script made again at another pin")
    c.add_argument("--sealed", required=True, type=Path)
    c.add_argument("--now", required=True, type=Path)
    args = ap.parse_args(argv)
    if args.cmd == "analyze":
        return analysis.run(args.study, args.worlds, args.out)
    result = analysis.compare(*(json.loads(p.read_text(encoding="ascii")) for p in (args.sealed, args.now)))
    sys.stdout.write(record_text(result))
    return 0 if result["sameCallsAndStates"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
