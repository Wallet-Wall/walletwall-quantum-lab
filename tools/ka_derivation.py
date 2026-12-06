#!/usr/bin/env python3
"""Check that the code which produced a derived evidence package is unchanged.

A derived package (verification/derivation.json) lists, for the commit whose code produced its records, the SHA-512
of the exact source text of every definition the retained steps depend on (whole lines, decorators included) and of
every unchanged file. This tool recomputes those digests from the working tree and compares them.

Usage: python -I tools/ka_derivation.py EVIDENCE_DIR
Exit status 0 when every digest matches; 1 when any differs or is missing; 64 on a usage error.
"""

from __future__ import annotations

import ast
import hashlib
import json
import os
import sys
from collections.abc import Sequence
from typing import Any

REPO = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), os.pardir))


def sha512_text(text: str) -> str:
    return hashlib.sha512(text.encode("ascii")).hexdigest()


def _name_of(node: ast.stmt) -> str | None:
    if isinstance(node, (ast.FunctionDef, ast.ClassDef)):
        return node.name
    if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
        return node.targets[0].id
    if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
        return node.target.id
    return None


def definition_digests(source: str, names: Sequence[str]) -> dict[str, str]:
    """SHA-512 of the source text (whole lines, decorators included) of each named top-level definition."""
    lines = source.split("\n")
    found: dict[str, str] = {}
    for node in ast.parse(source).body:
        name = _name_of(node)
        if name is None or name not in names:
            continue
        starts = [node.lineno] + [d.lineno for d in getattr(node, "decorator_list", [])]
        end = node.end_lineno if node.end_lineno is not None else node.lineno
        found[name] = sha512_text("\n".join(lines[min(starts) - 1 : end]))
    missing = [n for n in names if n not in found]
    if missing:
        raise KeyError(f"no top-level definition named {', '.join(missing)}")
    return found


def file_digest(path: str) -> str:
    with open(path, "rb") as fh:
        return hashlib.sha512(fh.read()).hexdigest()


def read_ascii(path: str) -> str:
    with open(path, encoding="ascii", newline="") as fh:
        return fh.read()


def compare(equivalence: dict[str, Any], repo: str = REPO) -> list[str]:
    """The differences between the recorded digests and the working tree (empty when none)."""
    problems: list[str] = []
    for entry in equivalence["definitions"]:
        path, recorded = entry["path"], entry["digests"]
        try:
            now = definition_digests(read_ascii(os.path.join(repo, *path.split("/"))), sorted(recorded))
        except (OSError, KeyError, SyntaxError) as exc:
            problems.append(f"{path}: {exc}")
            continue
        problems += [f"{path}: {n} differs from the producing commit" for n in sorted(recorded) if now[n] != recorded[n]]
    for entry in equivalence["files"]:
        path = os.path.join(repo, *entry["path"].split("/"))
        try:
            same = file_digest(path) == entry["sha512"]
        except OSError as exc:
            problems.append(f"{entry['path']}: {exc}")
            continue
        if not same:
            problems.append(f"{entry['path']}: differs from the producing commit")
    return problems


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(__doc__, file=sys.stderr)
        return 64
    with open(os.path.join(argv[1], "verification", "derivation.json"), encoding="ascii") as fh:
        equivalence = json.load(fh)["sourceEquivalence"]
    problems = compare(equivalence)
    count = sum(len(e["digests"]) for e in equivalence["definitions"]) + len(equivalence["files"])
    for p in problems:
        print(p)
    print(f"{count} source digests compared with commit {equivalence['producingCommit']}: {len(problems)} differ")
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
