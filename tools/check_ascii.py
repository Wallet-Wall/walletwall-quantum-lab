#!/usr/bin/env python3
"""Report every byte outside printable ASCII (plus LF) in the given files; exit 1 if any.

The lab keeps its source, schemas and documents ASCII-only so that no editor or tool can
silently change a character (for example by turning an escape sequence into a literal).
CR bytes are reported too: files are LF-only.
Usage: python -I tools/check_ascii.py FILE...
"""

import sys


def scan(path: str) -> list[str]:
    problems = []
    with open(path, "rb") as fh:
        data = fh.read()
    line, col = 1, 0
    for b in data:
        col += 1
        if b == 0x0A:
            line, col = line + 1, 0
            continue
        if b == 0x09 and path.endswith(("Makefile", ".mk")):
            continue
        if b < 0x20 or b > 0x7E:
            problems.append(f"{path}:{line}:{col}: byte 0x{b:02x}")
    return problems


def main(argv: list[str]) -> int:
    found = []
    for p in argv[1:]:
        found.extend(scan(p))
    for f in found:
        print(f)
    print(f"checked {len(argv) - 1} files, {len(found)} non-ASCII/control bytes")
    return 1 if found else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
