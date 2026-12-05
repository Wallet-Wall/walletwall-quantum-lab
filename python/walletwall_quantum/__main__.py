"""Command line: python -m walletwall_quantum COMMAND ...

Commands:
  run-ql01 --params FILE [--out FILE] [--run-id ID] [--allow-large]
  verify FILE                 admission, contract, JSON Schema and commitments of one artifact
  canon FILE                  print the JCS-WW canonical text of an admitted document
  evidence build DIR --kind KIND --id ID
  evidence check DIR
Exit codes follow wwql: 0 ok, 1 check failed, 64 usage, 65 not admitted/invalid, 66 unreadable,
73 output not writable.
"""

from __future__ import annotations

import argparse
import os
import sys
from typing import Any

from . import artifact, evidence, ql01
from .jcs import canonicalize
from .jsonstrict import AdmissionError, admit
from .provenance import default_run_id


def _read(path: str) -> bytes:
    try:
        with open(path, "rb") as fh:
            return fh.read()
    except OSError as exc:
        print(f"cannot read {path}: {exc}", file=sys.stderr)
        raise SystemExit(66) from None


def _admit(path: str) -> Any:
    try:
        return admit(_read(path))
    except AdmissionError as exc:
        print(f"{path} not admitted: {exc}", file=sys.stderr)
        raise SystemExit(65) from None


def _write(path: str, value: Any) -> None:
    try:
        parent = os.path.dirname(path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(path, "wb") as fh:
            fh.write((canonicalize(value) + "\n").encode("utf-8"))
    except OSError as exc:
        print(f"cannot write {path}: {exc}", file=sys.stderr)
        raise SystemExit(73) from None


def _report(label: str, value: Any) -> int:
    try:
        r = artifact.verify(value)
    except artifact.ArtifactError as exc:
        print(f"{label}: NOT VERIFIED: {exc}")
        return 1
    print(label)
    print(f"  identity           {r['identity']}")
    print(f"  inputs commitment  {r['inputsCommitment']}")
    print(f"  results commitment {r['resultsCommitment']}")
    print(f"  JSON Schema        {'valid' if artifact.schema_valid(value) else 'INVALID'}")
    return 0 if artifact.schema_valid(value) else 1


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="walletwall_quantum")
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run-ql01")
    r.add_argument("--params", required=True)
    r.add_argument("--out", default="ql01-entanglement-grover.json")
    r.add_argument("--run-id", default=None)
    r.add_argument("--allow-large", action="store_true")
    v = sub.add_parser("verify")
    v.add_argument("file")
    c = sub.add_parser("canon")
    c.add_argument("file")
    e = sub.add_parser("evidence")
    esub = e.add_subparsers(dest="evcmd", required=True)
    eb = esub.add_parser("build")
    eb.add_argument("dir")
    eb.add_argument("--kind", required=True)
    eb.add_argument("--id", required=True)
    ec = esub.add_parser("check")
    ec.add_argument("dir")
    try:
        a = ap.parse_args(argv)
    except SystemExit as exc:
        return 64 if exc.code not in (0, None) else 0

    if a.cmd == "run-ql01":
        run_id = a.run_id or default_run_id()
        if not artifact.is_id(run_id):
            print("--run-id must match [a-z0-9][a-z0-9._-]{2,127}", file=sys.stderr)
            return 64
        try:
            value = ql01.build_artifact(_admit(a.params), run_id, a.allow_large)
        except (ql01.ParamError, ql01.BudgetError) as exc:
            print(f"refused: {exc}", file=sys.stderr)
            return 65
        _write(a.out, value)
        return _report(a.out, value)
    if a.cmd == "verify":
        return _report(a.file, _admit(a.file))
    if a.cmd == "canon":
        print(canonicalize(_admit(a.file)))
        return 0
    if a.cmd == "evidence" and a.evcmd == "build":
        try:
            pkg = evidence.build(a.dir, a.kind, a.id)
        except evidence.EvidenceError as exc:
            print(str(exc), file=sys.stderr)
            return 65
        evidence.write(a.dir, pkg)
        print(f"manifest identity {pkg['identity']}")
        print(f"files             {len(pkg['manifest']['files'])}")
        return 0
    if a.cmd == "evidence" and a.evcmd == "check":
        rep = evidence.check(a.dir)
        if rep["identity"]:
            print(f"manifest identity {rep['identity']}")
        print(f"files checked     {rep['filesChecked']}")
        for path, ident in rep["artifacts"]:
            print(f"artifact          {path} {ident}")
        for code, path in rep["findings"]:
            print(f"FINDING           {code} {path!r}")
        ok = evidence.passed(rep)
        print(
            "RESULT            "
            + ("CONSISTENT (integrity relative to the manifest identity above; not authenticity)" if ok else "NOT CONSISTENT")
        )
        return 0 if ok else 1
    return 64


if __name__ == "__main__":
    raise SystemExit(main())
