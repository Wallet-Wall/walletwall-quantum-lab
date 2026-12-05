"""Run the crypto-validation experiments and write their records (number-free JSON).

usage: python -m walletwall_quantum.cv run --vectors DIR --out DIR [--only NAMES] [--openssl EXE]
       python -m walletwall_quantum.cv bench-summary --out FILE SESSION.json...
       python -m walletwall_quantum.cv reanalyze-independence --record INDEPENDENCE.json --out FILE

`reanalyze-independence` recomputes the independence analysis from the measurements an existing
record holds (its dependency graph and environment), without measuring again; it names the record
and its SHA-512, and exits 1 when the record holds no measured graph.

`run` exits with status 1, without writing that step's record or the run log, when the independence
step cannot measure the complete Rust dependency graph.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import time
from typing import Any

from .. import provenance
from . import acvp, experiments, independence, oracles

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), os.pardir, os.pardir, os.pardir))
ML_PARAMS = ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87")
SLH_PARAMS = ("SLH-DSA-SHA2-192s", "SLH-DSA-SHA2-128f")


def write(path: str, obj: Any) -> None:
    with open(path, "w", encoding="ascii", newline="\n") as fh:
        json.dump(obj, fh, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        fh.write("\n")


def stamp() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def cmd_run(a: argparse.Namespace) -> int:
    os.makedirs(a.out, exist_ok=True)
    names = a.only.split(",") if a.only else list(oracles.ALL_IMPLEMENTATIONS)
    ors = oracles.make(names, REPO, a.openssl)
    o = ors.get("openssl")
    ssl_exe = o.exe if isinstance(o, oracles.OpenSSLOracle) else (a.openssl or oracles.DEFAULT_OPENSSL)
    with open(oracles.find_wwcv(REPO), "rb") as fh:
        wwcv_sha512 = hashlib.sha512(fh.read()).hexdigest()
    prov = {"sourceRevision": provenance.source_revision(REPO), "wwcvExecutableSha512": wwcv_sha512, "opensslExecutable": ssl_exe}
    steps = [s.strip() for s in a.steps.split(",")]
    log: list[dict[str, str]] = []
    for step in steps:
        t0 = time.time()
        started = stamp()
        if step == "acvp":
            out: Any = acvp.run(ors, a.vectors)
        elif step == "interop":
            out = experiments.interop(ors, ML_PARAMS, SLH_PARAMS)
        elif step == "malformed":
            out = experiments.malformed(ors, ML_PARAMS, ("SLH-DSA-SHA2-192s",))
        elif step == "semantics":
            out = experiments.semantics(ors, ("ML-DSA-65", "ML-DSA-87"), ("SLH-DSA-SHA2-192s",))
        elif step == "admission":
            out = experiments.admission(ors, ("ML-DSA-65", "ML-DSA-87"), ("SLH-DSA-SHA2-192s",))
        elif step == "independence":
            try:
                graph = independence.cargo_closure(REPO)
            except independence.IndependenceError as exc:
                # No record and no run log: a record without the measured graph would read as complete.
                print(f"independence: {exc}", file=sys.stderr)
                return 1
            env = independence.environment(ssl_exe)
            out = {"lineage": independence.LINEAGE, "rustDependencyGraph": graph, "environment": env, **independence.analyse(graph, env)}
        else:
            print(f"unknown step {step}", file=sys.stderr)
            return 64
        out = {
            "step": step,
            "provenance": prov,
            "implementations": names,
            "startedAt": started,
            "finishedAt": stamp(),
            "seconds": f"{time.time() - t0:.1f}",
            "result": out,
        }
        write(os.path.join(a.out, f"{step}.json"), out)
        log.append({"step": step, "seconds": out["seconds"]})
        print(f"{step}: {out['seconds']} s", flush=True)
    write(os.path.join(a.out, "run-log.json"), {"steps": log, "finishedAt": stamp()})
    return 0


def cmd_reanalyze_independence(a: argparse.Namespace) -> int:
    with open(a.record, "rb") as fh:
        raw = fh.read()
    record = json.loads(raw.decode("ascii"))
    result = record.get("result") or {}
    graph = result.get("rustDependencyGraph") or {}
    if "crates" not in graph:
        print(f"reanalyze-independence: {a.record} holds no measured Rust dependency graph", file=sys.stderr)
        return 1
    doc = {
        "analysis": "QUANTUM-LAB-INDEPENDENCE-02: the independence matrix recomputed from a record's measurements",
        "input": {
            "record": a.record.replace(os.sep, "/"),
            "sha512": hashlib.sha512(raw).hexdigest(),
            "step": record.get("step"),
            "provenance": record.get("provenance"),
        },
        **independence.analyse(graph, result.get("environment") or {}),
    }
    with open(a.out, "w", encoding="ascii", newline="\n") as fh:
        json.dump(doc, fh, sort_keys=True, indent=2, ensure_ascii=True)
        fh.write("\n")
    return 0


def cmd_bench_summary(a: argparse.Namespace) -> int:
    sessions = []
    for p in a.sessions:
        with open(p, encoding="ascii") as fh:
            sessions.append(json.load(fh))
    medians: dict[tuple[str, str, str], list[int]] = {}
    for s in sessions:
        for ser in s["series"]:
            key = (ser["param"], ser["implementation"], ser["op"])
            medians.setdefault(key, []).append(int(ser["summary"]["median"]))
    rows: list[dict[str, Any]] = []
    for (param, imp, op), ms in sorted(medians.items()):
        spread = (max(ms) - min(ms)) / min(ms) if min(ms) else 0.0
        rows.append(
            {
                "param": param,
                "implementation": imp,
                "op": op,
                "sessionMediansNs": [str(m) for m in ms],
                "medianOfMediansNs": str(sorted(ms)[(len(ms) - 1) // 2]),
                "relativeSpread": f"{spread:.3f}",
            }
        )
    by = {(r["param"], r["implementation"], r["op"]): int(r["medianOfMediansNs"]) for r in rows}
    ratios = []
    for imp in sorted({k[1] for k in by}):
        for op in ("keygen", "sign", "verify"):
            a65, a87 = by.get(("ML-DSA-65", imp, op)), by.get(("ML-DSA-87", imp, op))
            if a65 and a87:
                ratios.append({"implementation": imp, "op": op, "mlDsa87OverMlDsa65": f"{a87 / a65:.2f}"})
    consistency = [c for s in sessions for c in s.get("consistency", [])]
    write(
        a.out,
        {
            "sessions": str(len(sessions)),
            "rows": rows,
            "ratios87over65": ratios,
            "consistency": consistency,
            "allSignaturesIdentical": all(c["mismatches"] == "0" and c["failures"] == "0" for c in consistency),
        },
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m walletwall_quantum.cv")
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--vectors", required=True)
    r.add_argument("--out", required=True)
    r.add_argument("--only", default="")
    r.add_argument("--openssl", default=None)
    r.add_argument("--steps", default="acvp,interop,malformed,semantics,admission,independence")
    b = sub.add_parser("bench-summary")
    b.add_argument("--out", required=True)
    b.add_argument("sessions", nargs="+")
    x = sub.add_parser("reanalyze-independence")
    x.add_argument("--record", required=True)
    x.add_argument("--out", required=True)
    a = ap.parse_args(argv)
    if a.cmd == "run":
        return cmd_run(a)
    if a.cmd == "reanalyze-independence":
        return cmd_reanalyze_independence(a)
    return cmd_bench_summary(a)


if __name__ == "__main__":
    raise SystemExit(main())
