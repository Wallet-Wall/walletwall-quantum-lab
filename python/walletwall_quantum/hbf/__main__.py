"""Command line: python -m walletwall_quantum.hbf COMMAND ...

Commands:
  analyze --package DIR --evm DIR --params FILE --out DIR
        split the sealed verification measurements of DIR (the diverse authorization 01 package) by hash function
        with the records of evm/src/hbf.mjs in --evm, and derive costs for every parameter set of FILE; writes
        OUT/analysis.json (number-free, canonical JSON)
  counts --params FILE [--message-bytes N]
        print the hash calls of one verification for every parameter set of FILE
Exit codes: 0 ok, 1 the inputs cannot be analysed, 64 usage.
"""

from __future__ import annotations

import argparse
import os
import sys

from ..jcs import canonicalize
from .analysis import AnalysisError, analyze
from .counts import ParameterError, load, verification_counts


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m walletwall_quantum.hbf", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    sub = parser.add_subparsers(dest="command", required=True)
    a = sub.add_parser("analyze")
    a.add_argument("--package", required=True)
    a.add_argument("--evm", required=True)
    a.add_argument("--params", required=True)
    a.add_argument("--out", required=True)
    c = sub.add_parser("counts")
    c.add_argument("--params", required=True)
    c.add_argument("--message-bytes", type=int, default=417)
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return 0 if exc.code == 0 else 64
    try:
        if args.command == "counts":
            _, sets = load(args.params)
            for p in sets:
                n = verification_counts(p, args.message_bytes)
                print(
                    f"{p.name}: F {n['f']['min']}..{n['f']['max']} (expected {float(n['f']['expected']):.1f}), H {n['h']}, SHA-512 blocks {n['sha512']['resumed']}"
                )
            return 0
        result = analyze(args.package, args.evm, args.params)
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
