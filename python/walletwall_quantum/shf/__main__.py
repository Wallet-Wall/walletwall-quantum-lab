"""Command line: python -m walletwall_quantum.shf COMMAND ...

Commands:
  analyze --evm DIR --vectors FILE --params FILE --claims FILE --out DIR
        read the records of evm/src/shf.mjs in --evm, the synthetic vectors they were measured on, the parameter
        sets of --params and the published figures of --claims; writes OUT/analysis.json (number-free, canonical JSON)
  counts --params FILE
        print the sizes and the hash-chain step counts of every LMS parameter set of FILE
Exit codes: 0 ok, 1 the inputs cannot be analysed, 64 usage.
"""

from __future__ import annotations

import argparse
import os
import sys

from ..jcs import canonicalize
from .analysis import AnalysisError, analyze
from .counts import ParameterError, load, step_stats


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m walletwall_quantum.shf", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    sub = parser.add_subparsers(dest="command", required=True)
    a = sub.add_parser("analyze")
    a.add_argument("--evm", required=True)
    a.add_argument("--vectors", required=True)
    a.add_argument("--params", required=True)
    a.add_argument("--claims", required=True)
    a.add_argument("--out", required=True)
    c = sub.add_parser("counts")
    c.add_argument("--params", required=True)
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return 0 if exc.code == 0 else 64
    try:
        if args.command == "counts":
            _, lms, _ = load(args.params)
            for p in lms:
                s = step_stats(p.n, p.w)
                print(
                    f"{p.name}: key {p.pk_bytes} B, signature {p.sig_bytes} B, steps {s.minimum}..{s.maximum} (expected {float(s.mean):.1f})"
                )
            return 0
        result = analyze(args.evm, args.vectors, args.params, args.claims)
    except (AnalysisError, ParameterError, OSError, KeyError, ValueError) as exc:
        print(f"cannot analyse: {exc!r}", file=sys.stderr)
        return 1
    os.makedirs(args.out, exist_ok=True)
    with open(os.path.join(args.out, "analysis.json"), "wb") as fh:
        fh.write((canonicalize(result) + "\n").encode("ascii"))
    print(f"wrote {os.path.join(args.out, 'analysis.json')}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
