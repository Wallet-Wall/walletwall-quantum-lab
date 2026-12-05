#!/usr/bin/env python3
"""Turn a `cargo test` stdout log and a pytest JUnit XML file into one canonical JSON summary.

Positive controls: every Rust test binary must report a "test result" line matching its
"running N tests" header, and both suites must have run at least one test; otherwise the tool
fails instead of writing a summary that could count nothing.
Usage: python tools/summarize_test_runs.py CARGO_STDOUT.log PYTEST.xml OUT.json
"""

from __future__ import annotations

import os
import re
import sys
import xml.etree.ElementTree as ET

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), os.pardir, "python"))

from walletwall_quantum.jcs import canonicalize  # noqa: E402

RUNNING = re.compile(r"^running (\d+) tests?$")
RESULT = re.compile(r"^test result: (ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored")
TEST = re.compile(r"^test (\S+) \.\.\. (ok|FAILED|ignored)")


def rust(path: str) -> dict:
    with open(path, encoding="utf-8", errors="replace") as fh:
        lines = [line.rstrip("\r\n") for line in fh]
    blocks, current, failed = [], None, []
    for line in lines:
        if m := RUNNING.match(line):
            current = {"expected": int(m.group(1))}
        elif (m := RESULT.match(line)) and current is not None:
            passed, nfail, ignored = int(m.group(2)), int(m.group(3)), int(m.group(4))
            if passed + nfail + ignored != current["expected"]:
                raise SystemExit(f"parser control failed: {line!r} does not add up to {current['expected']}")
            blocks.append((passed, nfail, ignored))
            current = None
        elif (m := TEST.match(line)) and m.group(2) == "FAILED":
            failed.append(m.group(1))
    total = sum(p + f + i for p, f, i in blocks)
    if total == 0:
        raise SystemExit("parser control failed: no Rust test counted")
    return {
        "binaries": str(len(blocks)),
        "tests": str(total),
        "passed": str(sum(b[0] for b in blocks)),
        "failed": str(sum(b[1] for b in blocks)),
        "ignored": str(sum(b[2] for b in blocks)),
        "failedTests": sorted(failed),
    }


def python(path: str) -> dict:
    root = ET.parse(path).getroot()
    cases = list(root.iter("testcase"))
    failed = [f"{c.get('classname')}::{c.get('name')}" for c in cases if c.find("failure") is not None or c.find("error") is not None]
    skipped = [c for c in cases if c.find("skipped") is not None]
    if not cases:
        raise SystemExit("parser control failed: no Python test counted")
    return {
        "tests": str(len(cases)),
        "passed": str(len(cases) - len(failed) - len(skipped)),
        "failed": str(len(failed)),
        "skipped": str(len(skipped)),
        "failedTests": sorted(failed),
    }


def main(argv: list[str]) -> int:
    if len(argv) != 4:
        print(__doc__, file=sys.stderr)
        return 64
    doc = {"tool": "tools/summarize_test_runs.py", "rust": rust(argv[1]), "python": python(argv[2])}
    with open(argv[3], "wb") as fh:
        fh.write((canonicalize(doc) + "\n").encode("utf-8"))
    print(canonicalize(doc))
    return 0 if doc["rust"]["failed"] == "0" and doc["python"]["failed"] == "0" else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
