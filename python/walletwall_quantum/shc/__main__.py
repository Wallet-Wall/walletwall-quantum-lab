"""Command line: python -m walletwall_quantum.shc COMMAND ...

Commands:
  analyze --evm DIR --vectors FILE --plan FILE --out DIR
        read the records of evm/src/shc.mjs in --evm, the cases they were measured on and the plan the cases were made
        from; writes OUT/analysis.json (number-free, canonical JSON)
Exit codes: 0 ok, 1 the inputs cannot be analysed, 64 usage.
"""

from __future__ import annotations

import argparse
import os
import sys

from ..jcs import canonicalize
from .analysis import AnalysisError, analyze


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m walletwall_quantum.shc", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    sub = parser.add_subparsers(dest="command", required=True)
    a = sub.add_parser("analyze")
    a.add_argument("--evm", required=True)
    a.add_argument("--vectors", required=True)
    a.add_argument("--plan", required=True)
    a.add_argument("--out", required=True)
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return 0 if exc.code == 0 else 64
    try:
        result = analyze(args.evm, args.vectors, args.plan)
    except (AnalysisError, OSError, KeyError, ValueError) as exc:
        print(f"cannot analyse: {exc!r}", file=sys.stderr)
        return 1
    os.makedirs(args.out, exist_ok=True)
    with open(os.path.join(args.out, "analysis.json"), "wb") as fh:
        fh.write((canonicalize(result) + "\n").encode("ascii"))
    print(f"wrote {os.path.join(args.out, 'analysis.json')}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
