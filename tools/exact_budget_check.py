#!/usr/bin/env python3
"""Record the exact rational error-budget check of QL-02 artifacts as canonical JSON.

Usage: python tools/exact_budget_check.py OUT.json ARTIFACT.json [ARTIFACT.json ...]
Exit status 1 if any checked row fails to meet its budget exactly.
"""

from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), os.pardir, "python"))

from walletwall_quantum.artifact import verify  # noqa: E402
from walletwall_quantum.jcs import canonicalize  # noqa: E402
from walletwall_quantum.jsonstrict import admit_file  # noqa: E402
from walletwall_quantum.ql02_exact import check_artifact, summary  # noqa: E402


def main(argv: list[str]) -> int:
    if len(argv) < 3:
        print(__doc__, file=sys.stderr)
        return 64
    records = []
    for path in argv[2:]:
        art = admit_file(path)
        rows = check_artifact(art)
        records.append(
            {
                "file": os.path.basename(path),
                "identity": verify(art)["identity"],
                "model": art["inputs"]["model"],
                "summary": summary(rows),
                "rows": rows,
            }
        )
    doc = {
        "tool": "tools/exact_budget_check.py",
        "condition": "a (p/p*)^((d+1)/2) <= eps / (3 Q_alg C), evaluated exactly with rational arithmetic over the decimal parameters in each artifact's inputs",
        "artifacts": records,
    }
    with open(argv[1], "wb") as fh:
        fh.write((canonicalize(doc) + "\n").encode("utf-8"))
    for r in records:
        print(f"{r['file']}: {r['summary']}")
    return 0 if all(r["summary"]["allMeetBudgetExactly"] for r in records) else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
