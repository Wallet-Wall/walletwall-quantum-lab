"""Command line: python -m walletwall_quantum.gec COMMAND ...

Commands (offline unless stated):
  inventory [--out FILE | --check]     build the dependency inventory from the repository, or check the committed one
  integrity [--out FILE]               verify every study's sealed package against its recorded identities
  observe --revision REV (--store GIT_DIR | --checkout DIR) --out FILE
                                       read a revision from a local object store (reads objects, runs nothing)
  evaluate (--observation FILE | --revision REV (--store GIT_DIR | --checkout DIR)) --out FILE
           [--study ID]... [--execution FILE]
                                       evaluate every study, or the ones named, against a revision
  cases --cases FILE (--store GIT_DIR | --observations DIR) --out DIR [--execution FILE]
                                       evaluate a declared set of revisions and compare with what was declared;
                                       writes observations/, reports/, matrix.json and integrity.json
  execution --lab-commit COMMIT --run STUDY=DIR... --out FILE
                                       compare the records fresh runs of the studies wrote with the sealed ones
  summary REPORT [--out FILE]          the report as text
  verify-report REPORT [--store GIT_DIR]
                                       recompute a report from what it holds; with a store, read the revision again
  acquire --store GIT_DIR --url URL --revision REV
                                       NETWORK, only when asked: fetch one public revision into a bare store
Common options: --repo DIR (the laboratory repository, default .), --inventory FILE, --definitions FILE, and
--integrity FILE (use a recorded result of `integrity` instead of verifying the packages now: for recomputing a
sealed report from its own sealed inputs).
Exit codes follow wwql: 0 ok, 1 check failed, 64 usage, 65 invalid input, 66 unreadable.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from walletwall_quantum.vreg.records import record_text

from . import cases, evaluate, inventory, observe, summary
from .store import GitStore, StoreError, acquire

DEFINITIONS = "experiments/gec01/definitions.json"
INVENTORY = "experiments/gec01/inventory.json"


def _load(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        print(f"cannot read {path}: {exc.strerror}", file=sys.stderr)
        raise SystemExit(66) from None
    except ValueError:
        print(f"{path} is not JSON", file=sys.stderr)
        raise SystemExit(65) from None


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="ascii", newline="\n")


def _store(args: argparse.Namespace) -> GitStore:
    if (args.store is None) == (args.checkout is None):
        print("name one source: --store GIT_DIR or --checkout DIR", file=sys.stderr)
        raise SystemExit(64)
    return GitStore(args.store) if args.store is not None else GitStore.from_checkout(args.checkout)


def _source(p: argparse.ArgumentParser) -> None:
    p.add_argument("--revision")
    p.add_argument("--store", type=Path, help="a Git directory (a bare repository, or the .git of a clone); read only")
    p.add_argument("--checkout", type=Path, help="a clean checkout; its objects are read, not its working files")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="walletwall_quantum.gec")
    ap.add_argument("--repo", type=Path, default=Path("."))
    ap.add_argument("--inventory", type=Path)
    ap.add_argument("--definitions", type=Path)
    ap.add_argument("--integrity", type=Path)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("inventory")
    p.add_argument("--out", type=Path)
    p.add_argument("--check", action="store_true")
    p = sub.add_parser("integrity")
    p.add_argument("--out", type=Path)
    p = sub.add_parser("observe")
    _source(p)
    p.add_argument("--out", type=Path, required=True)
    p = sub.add_parser("evaluate")
    _source(p)
    p.add_argument("--observation", type=Path)
    p.add_argument("--study", action="append")
    p.add_argument("--execution", type=Path)
    p.add_argument("--out", type=Path, required=True)
    p = sub.add_parser("summary")
    p.add_argument("report", type=Path)
    p.add_argument("--out", type=Path)
    p = sub.add_parser("cases")
    p.add_argument("--cases", type=Path, required=True)
    p.add_argument("--store", type=Path)
    p.add_argument("--observations", type=Path)
    p.add_argument("--execution", type=Path)
    p.add_argument("--out", type=Path, required=True)
    p = sub.add_parser("execution")
    p.add_argument("--lab-commit", required=True)
    p.add_argument("--run", action="append", required=True, metavar="STUDY=DIR")
    p.add_argument("--out", type=Path, required=True)
    p = sub.add_parser("verify-report")
    p.add_argument("report", type=Path)
    p.add_argument("--store", type=Path)
    p = sub.add_parser("acquire")
    p.add_argument("--store", type=Path, required=True)
    p.add_argument("--url", required=True)
    p.add_argument("--revision", required=True)
    try:
        args = ap.parse_args(argv)
    except SystemExit as exc:
        return 64 if exc.code not in (0, None) else 0
    repo = inventory.Repo(args.repo)
    try:
        return _run(args, repo)
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else 1
    except StoreError as exc:
        print(f"store: {exc}", file=sys.stderr)
        return 66
    except (inventory.InventoryError, evaluate.EvaluationError) as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 65


def _run(args: argparse.Namespace, repo: inventory.Repo) -> int:
    definitions_path = args.definitions or args.repo / DEFINITIONS
    inventory_path = args.inventory or args.repo / INVENTORY
    if args.cmd == "acquire":
        print(acquire(args.store, args.url, args.revision))
        return 0
    if args.cmd == "summary":
        text = summary.render(_load(args.report))
        if args.out:
            _write(args.out, text)
        else:
            print(text)
        return 0
    if args.cmd == "inventory":
        built = inventory.build(repo, _load(definitions_path))
        if args.check:
            diffs = list(inventory.difference(_load(inventory_path), built))
            for d in diffs[:40]:
                print(f"DIFFERS           {d}")
            print(
                f"RESULT            {'the committed inventory is what the repository gives' if not diffs else 'NOT the inventory the repository gives'}"
            )
            return 1 if diffs else 0
        _write(args.out or inventory_path, record_text(built))
        print(f"inventory SHA-512 {evaluate.inventory_sha512(built)}")
        print(f"studies           {len(built['studies'])}")
        return 0
    inv = _load(inventory_path)
    integ = _load(args.integrity) if args.integrity else inventory.integrity(repo, inv)
    if args.cmd == "integrity":
        if args.out:
            _write(args.out, record_text(integ))
        for sid, r in integ.items():
            failed = [c["id"] for c in r["checks"] if not c["holds"]] + [c["id"] for c in r["harness"]["checks"] if not c["holds"]]
            print(f"{sid:32} evidence {r['status']:11} harness {r['harness']['status']:13} {' '.join(failed)}".rstrip())
        # verified is every study of the inventory, with checks that all hold: never a result's own word, never none
        return 0 if evaluate.evidence_verifies(inv, integ) else 1
    if args.cmd == "observe":
        if not args.revision:
            return 64
        obs = observe.observe(inv, _store(args), args.revision)
        _write(args.out, record_text(obs))
        print(f"commit            {obs['target']['commit']}")
        return 0 if obs["target"]["available"] and not obs["target"]["moved"] else 1
    if args.cmd == "evaluate":
        if args.observation is not None:
            obs = _load(args.observation)
        elif args.revision:
            obs = observe.observe(inv, _store(args), args.revision)
        else:
            return 64
        execution = _load(args.execution) if args.execution else None
        report = evaluate.evaluate(inv, obs, integ, execution, args.study)
        _write(args.out, evaluate.report_text(report))
        print(f"commit            {report['target']['commit']}")
        for s in report["studies"]:
            print(
                f"{s['id']:32} "
                + " ".join(s["dimensions"][k]["value"] for k in (evaluate.A, evaluate.B, evaluate.C, evaluate.D, evaluate.E))
                + f" [{s['standing']}]"
            )
        # a report on a revision that could not be read, or that moved, is written but is not a success
        return 0 if report["target"]["available"] and not report["target"]["moved"] else 1
    if args.cmd == "execution":
        runs = {r.partition("=")[0]: Path(r.partition("=")[2]) for r in args.run}
        record = inventory.execution_record(repo, inv, runs, args.lab_commit)
        _write(args.out, record_text(record))
        same = True
        for sid, run in record["studies"].items():
            n = sum(1 for r in run["records"] if r["identical"])
            same = same and n == len(run["records"])
            print(f"{sid:32} {n} of {len(run['records'])} records identical to the sealed ones")
        return 0 if same else 1
    if args.cmd == "cases":
        doc = _load(args.cases)
        if (args.store is None) == (args.observations is None):
            print("name one source: --store GIT_DIR or --observations DIR", file=sys.stderr)
            return 64
        if args.store is not None:
            store = GitStore(args.store)
            seen = {rev["id"]: observe.observe(inv, store, rev["commit"]) for rev in doc["revisions"]}
        else:
            seen = {rev["id"]: _load(args.observations / f"{rev['id']}.json") for rev in doc["revisions"]}
        out = cases.run(inv, integ, doc, seen, _load(args.execution) if args.execution else None)
        _write(args.out / "integrity.json", record_text(integ))
        _write(args.out / "matrix.json", record_text(out["matrix"]))
        for rid, report in out["reports"].items():
            _write(args.out / "observations" / f"{rid}.json", record_text(seen[rid]))
            _write(args.out / "reports" / f"{rid}.json", evaluate.report_text(report))
        for rev in out["matrix"]["revisions"]:
            row = out["matrix"]["cells"][rev["id"]]
            print(f"{rev['id']:22} {rev['commit'][:12]} " + " ".join(c["dimensions"][evaluate.E] for c in row.values()))
        for u in out["matrix"]["expectations"]["unmet"]:
            print(f"NOT AS DECLARED   {u['revision']} {u['study']} {u['column']}: declared {u['expected']}, observed {u['observed']}")
        met = out["matrix"]["expectations"]["allMet"]
        print(f"RESULT            {'every study at every revision is as declared' if met else 'NOT as declared'}")
        return 0 if met else 1
    if args.cmd == "verify-report":
        findings = evaluate.verify_report(_load(args.report), inv, integ, GitStore(args.store) if args.store else None)
        for f in findings:
            print(f"FINDING           {f}")
        print(f"RESULT            {'the report is what its inputs give' if not findings else 'NOT VERIFIED'}")
        return 1 if findings else 0
    return 64


if __name__ == "__main__":
    raise SystemExit(main())
