"""python -m walletwall_quantum.emc build|analyze ..."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import analysis, cases


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="walletwall_quantum.emc")
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build", help="write the case file from the pinned batteries")
    b.add_argument("--acvp", required=True, type=Path)
    b.add_argument("--wycheproof", required=True, type=Path)
    b.add_argument("--out", required=True, type=Path)
    a = sub.add_parser("analyze", help="join the EVM records with the expectations and the independent expansion")
    a.add_argument("--cases", required=True, type=Path)
    a.add_argument("--evm", required=True, type=Path)
    a.add_argument("--blobs", required=True, type=Path)
    a.add_argument("--native", required=True, type=Path, help="the sealed crypto resilience 01 wycheproof record")
    a.add_argument("--out", required=True, type=Path)
    args = ap.parse_args(argv)
    if args.cmd == "build":
        doc = cases.build(args.acvp, args.wycheproof)
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(doc, sort_keys=True, separators=(",", ":")) + "\n", encoding="ascii")
        print(f"{len(doc['cases'])} cases; not expressible {sum(x['cases'] for x in doc['notExpressible'])}", file=sys.stderr)
        return 0
    return analysis.run(args.cases, args.evm, args.blobs, args.native, args.out)


if __name__ == "__main__":
    raise SystemExit(main())
