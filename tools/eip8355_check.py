"""Compare the EIP-8355 test vectors with the pinned Wycheproof ML-DSA verification files (standard library, offline).

Each EIP-8355 vector names a Wycheproof file and test id, or is an extra input. A vector equals its Wycheproof case
when its input is that case's public key, signature and message, in that order, and its expected answer is the
Wycheproof result read under the empty context (EIP-8355 verifies with the empty context): a case valid only under a
non-empty context is then expected false, and is counted apart. Prints the counts per Wycheproof file and in all, as
one JSON object.

Usage: python -I tools/eip8355_check.py EIP8355_VECTORS.json WYCHEPROOF_TESTVECTORS_V1_DIR
"""

from __future__ import annotations

import json
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Any

NAME_RE = re.compile(r"^wycheproof/(mldsa_(?:44|65|87)_verify_test\.json) tcId (\d+):")


def wycheproof_cases(directory: Path, name: str) -> dict[int, tuple[dict[str, Any], dict[str, Any]]]:
    doc = json.loads((directory / name).read_text(encoding="utf-8"))
    return {int(t["tcId"]): (g, t) for g in doc["testGroups"] for t in g["tests"]}


def classify(vector: dict[str, str], directory: Path, cache: dict[str, Any]) -> str:
    m = NAME_RE.match(vector["Name"])
    if m is None:
        return "not a Wycheproof case: " + vector["Name"]
    name, tc = m.group(1), int(m.group(2))
    if name not in cache:
        cache[name] = wycheproof_cases(directory, name)
    group, test = cache[name][tc]
    expected_true = vector["Expected"].endswith("1") and set(vector["Expected"][:-1]) == {"0"}
    if vector["Input"].lower() != (group["publicKey"] + test["sig"] + test["msg"]).lower():
        return "input differs from the named case"
    ctx = test.get("ctx", "")
    if ctx and test["result"] == "valid":
        return "valid only under a non-empty context: expected false" if not expected_true else "valid only under a context, expected true"
    wy_true = test["result"] in ("valid", "acceptable")
    return "equal: the case and its expectation" if wy_true == expected_true else "expectation differs from Wycheproof"


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    vectors = json.loads(Path(argv[0]).read_text(encoding="utf-8"))
    cache: dict[str, Any] = {}
    per_set: dict[str, Counter[str]] = {}
    for v in vectors:
        m = NAME_RE.match(v["Name"])
        per_set.setdefault(m.group(1) if m else "other", Counter())[classify(v, Path(argv[1]), cache)] += 1
    totals = sum(per_set.values(), Counter())
    print(
        json.dumps(
            {
                "vectors": str(len(vectors)),
                "bySet": {s: {k: str(n) for k, n in sorted(c.items())} for s, c in sorted(per_set.items())},
                "counts": {k: str(n) for k, n in sorted(totals.items())},
            },
            indent=1,
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
