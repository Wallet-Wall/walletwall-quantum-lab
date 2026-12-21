"""python -m walletwall_quantum.g2v cases|analyze ..."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import analysis, cases


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="walletwall_quantum.g2v")
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("cases", help="keys, signatures and opinions of every implementation on the closures' messages")
    c.add_argument("--plan", required=True, type=Path)
    c.add_argument("--world", required=True, type=Path)
    c.add_argument("--openssl", required=True)
    c.add_argument("--repo", default=".", type=Path)
    c.add_argument("--out", required=True, type=Path)
    a = sub.add_parser("analyze", help="join the opinions, the on-chain verdicts and the sealed battery baseline")
    a.add_argument("--plan", required=True, type=Path)
    a.add_argument("--world", required=True, type=Path)
    a.add_argument("--cases", required=True, type=Path)
    a.add_argument("--native", required=True, type=Path)
    a.add_argument("--evm", required=True, type=Path)
    a.add_argument("--emc-cases", required=True, type=Path)
    a.add_argument("--baseline", required=True, type=Path, help="the sealed EVM ML-DSA conformance 01 package")
    a.add_argument("--out", required=True, type=Path)
    a.add_argument("--previous", type=Path, help="the sealed package of the study this plan follows, where it names one")
    a.add_argument("--pins", type=Path, help="this study's Vault pin lock, where the plan follows an earlier study")
    args = ap.parse_args(argv)
    if args.cmd == "cases":
        n = cases.run(args.plan, args.world, args.openssl, args.repo, args.out)
        print(f"{n} cases", file=sys.stderr)
        return 0
    return analysis.run(
        args.plan, args.world, args.cases, args.native, args.evm, args.emc_cases, args.baseline, args.out, args.previous, args.pins
    )


if __name__ == "__main__":
    raise SystemExit(main())
