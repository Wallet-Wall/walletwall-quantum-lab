#!/usr/bin/env python3
"""Compare the commitments of artifact pairs (original versus reproduction).

For each pair both artifacts are verified, then their inputs commitments, results commitments
and identities are compared. A deterministic computation must reproduce the results commitment;
identities may differ when run ids or provenance differ.
Usage: python tools/compare_commitments.py OUT.json LABEL ORIGINAL REPRODUCTION [LABEL ORIGINAL REPRODUCTION ...]
"""

from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), os.pardir, "python"))

from walletwall_quantum.artifact import verify  # noqa: E402
from walletwall_quantum.jcs import canonicalize  # noqa: E402
from walletwall_quantum.jsonstrict import admit_file  # noqa: E402


def main(argv: list[str]) -> int:
    if len(argv) < 5 or (len(argv) - 2) % 3:
        print(__doc__, file=sys.stderr)
        return 64
    rows = []
    for i in range(2, len(argv), 3):
        label, a, b = argv[i], argv[i + 1], argv[i + 2]
        ra, rb = verify(admit_file(a)), verify(admit_file(b))
        rows.append(
            {
                "label": label,
                "original": os.path.basename(a),
                "originalIdentity": ra["identity"],
                "reproductionIdentity": rb["identity"],
                "inputsCommitmentEqual": ra["inputsCommitment"] == rb["inputsCommitment"],
                "resultsCommitmentEqual": ra["resultsCommitment"] == rb["resultsCommitment"],
                "resultsCommitment": ra["resultsCommitment"],
                "identityEqual": ra["identity"] == rb["identity"],
            }
        )
    doc = {
        "tool": "tools/compare_commitments.py",
        "comparisons": rows,
        "allResultsReproduced": all(r["resultsCommitmentEqual"] for r in rows),
    }
    with open(argv[1], "wb") as fh:
        fh.write((canonicalize(doc) + "\n").encode("utf-8"))
    for r in rows:
        print(f"{r['label']}: results equal {r['resultsCommitmentEqual']}, identity equal {r['identityEqual']}")
    return 0 if doc["allResultsReproduced"] else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
