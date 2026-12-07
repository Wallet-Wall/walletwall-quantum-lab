"""Run the crypto-validation experiments and write their records (number-free JSON).

usage: python -m walletwall_quantum.cv run --vectors DIR --out DIR [--only NAMES] [--openssl EXE]
       python -m walletwall_quantum.cv authorization --out DIR [--vectors DIR] [--only NAMES] [--openssl EXE]
       python -m walletwall_quantum.cv key-admission --vectors DIR --out DIR [--only NAMES] [--openssl EXE]
                                       [--reference-record FILE] [--quick]
       python -m walletwall_quantum.cv bench-summary --out FILE SESSION.json...
       python -m walletwall_quantum.cv reanalyze-independence --record INDEPENDENCE.json --out FILE
       python -m walletwall_quantum.cv resilience --wycheproof DIR --crucible EXE --crucible-source DIR --out DIR
                                       [--only NAMES] [--openssl EXE] [--steps NAMES] [--pins FILE] [--control-base NAME]
       python -m walletwall_quantum.cv diverse --out DIR [--acvp DIR --evm-inputs FILE] [--vectors DIR]
                                       [--only NAMES] [--openssl EXE] [--steps NAMES]

`resilience` runs the external conformance batteries of crypto resilience 01 (``wycheproof``, ``crucible``), the
defect-class controls (``controls``) and the published-defect register (``defects``, which reads the first two
records from the output directory). The battery directories are used only after every file named in the pin file
(default: experiments/cr01/external-batteries.json) has been matched by SHA-512. An implementation that cannot be
started is recorded as unavailable, never left out. Exit status 1 when the pins do not match or a step cannot run.

`diverse` runs the steps of diverse authorization 01 (``diverse``): ``composition`` (two published ways of joining an
ML-DSA and an SLH-DSA signature, executed on every implementation) and ``slh-inputs`` (the inputs of the EVM
measurement, which needs the NIST vector directory, refuses a vector file that differs from the one crypto validation
01's download record names, and writes the input file named by ``--evm-inputs``; that file holds signatures in full
and the public labelled seeds of the synthetic keys, and is not a record). Every named implementation must start. Exit status 1 when a step meets
a result it cannot classify or a check does not hold.

`key-admission` runs the key admission 01 steps (``admission_conformance``) on the ML-DSA key-generation and
signature-verification vector files in DIR (ACVP layout) and writes one record per step and a run log. It compares
each vector file with the SHA-512 in the reference record (by default crypto validation 01's download record).
`--quick` shrinks the synthetic counts for tests.

`authorization` runs the authorization message format 1 interface checks (``authorization_interop``) on the
golden vectors in DIR (default: tests/vectors/authorization) and writes ``authorization-interop.json`` and a run log.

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
from . import acvp, authorization_interop, crucible, defects, diverse, experiments, independence, oracles, pins, resilience, wycheproof
from . import admission_conformance as ac

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), os.pardir, os.pardir, os.pardir))
ML_PARAMS = ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87")
SLH_PARAMS = ("SLH-DSA-SHA2-192s", "SLH-DSA-SHA2-128f")
KA_STEPS = ("ka-vectors", "ka-binding", "ka-encoding", "ka-keygen", "ka-possession")
KA_REFERENCE = "evidence/crypto-validation-01/inputs/acvp-download-record.json"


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


def cmd_key_admission(a: argparse.Namespace) -> int:
    os.makedirs(a.out, exist_ok=True)
    names = a.only.split(",") if a.only else list(oracles.ALL_IMPLEMENTATIONS)
    ors = oracles.make(names, REPO, a.openssl)
    o = ors.get("openssl")
    ssl_exe = o.exe if isinstance(o, oracles.OpenSSLOracle) else None
    with open(oracles.find_wwcv(REPO), "rb") as fh:
        wwcv_sha512 = hashlib.sha512(fh.read()).hexdigest()
    prov = {"sourceRevision": provenance.source_revision(REPO), "wwcvExecutableSha512": wwcv_sha512, "opensslExecutable": ssl_exe}
    reference = a.reference_record or os.path.join(REPO, *KA_REFERENCE.split("/"))
    reference_name = KA_REFERENCE if a.reference_record is None else os.path.basename(a.reference_record)
    seeds, encodings = (1, 4) if a.quick else (3, 256)
    official, _ = ac.load_official(a.vectors)
    log: list[dict[str, str]] = []
    for step in KA_STEPS:
        t0 = time.time()
        started = stamp()
        if step == "ka-vectors":
            out: Any = ac.official_vectors(a.vectors, reference, reference_name)
        elif step == "ka-binding":
            out = ac.parameter_binding(ors, ML_PARAMS)
        elif step == "ka-encoding":
            out = ac.encoding_round_trip(ML_PARAMS, encodings, official)
        elif step == "ka-keygen":
            out = ac.key_generation(ors, ML_PARAMS, seeds, official)
        elif step == "ka-possession":
            out = ac.proof_of_possession(ors, ML_PARAMS)
        else:
            raise ValueError(f"unknown key admission step {step}")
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


def cmd_authorization(a: argparse.Namespace) -> int:
    os.makedirs(a.out, exist_ok=True)
    names = a.only.split(",") if a.only else list(oracles.ALL_IMPLEMENTATIONS)
    ors = oracles.make(names, REPO, a.openssl)
    o = ors.get("openssl")
    ssl_exe = o.exe if isinstance(o, oracles.OpenSSLOracle) else None
    with open(oracles.find_wwcv(REPO), "rb") as fh:
        wwcv_sha512 = hashlib.sha512(fh.read()).hexdigest()
    prov = {"sourceRevision": provenance.source_revision(REPO), "wwcvExecutableSha512": wwcv_sha512, "opensslExecutable": ssl_exe}
    vectors = a.vectors or os.path.join(REPO, "tests", "vectors", "authorization")
    t0, started = time.time(), stamp()
    result = authorization_interop.run(ors, vectors)
    seconds = f"{time.time() - t0:.1f}"
    out: dict[str, Any] = {
        "step": "authorization-interop",
        "provenance": prov,
        "implementations": names,
        "startedAt": started,
        "result": result,
        "finishedAt": stamp(),
        "seconds": seconds,
    }
    write(os.path.join(a.out, "authorization-interop.json"), out)
    write(os.path.join(a.out, "run-log.json"), {"steps": [{"step": "authorization-interop", "seconds": seconds}], "finishedAt": stamp()})
    ok = bool(result["everyExpectationMetOrUnsupported"])
    print(f"authorization-interop: {seconds} s; every expectation met or unsupported: {ok}")
    return 0 if ok else 1


def cmd_resilience(a: argparse.Namespace) -> int:
    os.makedirs(a.out, exist_ok=True)
    names = a.only.split(",") if a.only else list(oracles.ALL_IMPLEMENTATIONS)
    pin = pins.load(a.pins)
    ors, unavailable = resilience.availability(names, REPO, a.openssl)
    o = ors.get("openssl")
    ssl_exe = o.exe if isinstance(o, oracles.OpenSSLOracle) else a.openssl
    try:
        with open(oracles.find_wwcv(REPO), "rb") as fh:
            wwcv_sha512: str | None = hashlib.sha512(fh.read()).hexdigest()
    except FileNotFoundError:
        wwcv_sha512 = None
    prov = {"sourceRevision": provenance.source_revision(REPO), "wwcvExecutableSha512": wwcv_sha512, "opensslExecutable": ssl_exe}
    measured = resilience.versions(REPO, ssl_exe)
    if any(n in oracles.WWCV_IMPLEMENTATIONS for n in ors) and measured["wwcvBuiltFromThisLock"] is not True:
        # The versions a record states are read from Cargo.lock; a binary built from another lock would make them false.
        print("resilience: the wwcv binary was not built from this Cargo.lock; rebuild it", file=sys.stderr)
        return 1
    limits = resilience.empty_message_limits(ors)
    log: list[dict[str, str]] = []
    for step in [s.strip() for s in a.steps.split(",")]:
        t0, started = time.time(), stamp()
        versions_used: Any = measured
        try:
            if step == "wycheproof":
                out: Any = wycheproof.run(ors, unavailable, a.wycheproof, pin["wycheproof"], limits)
            elif step == "crucible":
                out = crucible.run(list(ors), unavailable, a.crucible, a.crucible_source, pin["crucible"], sys.executable, ssl_exe, limits)
            elif step == "controls":
                out = resilience.controls_step(
                    a.control_base,
                    REPO,
                    a.wycheproof,
                    pin["wycheproof"],
                    a.crucible,
                    a.crucible_source,
                    pin["crucible"],
                    sys.executable,
                    ssl_exe,
                )
            elif step == "defects":
                with open(os.path.join(a.out, "wycheproof.json"), encoding="ascii") as fh:
                    w = json.load(fh)
                with open(os.path.join(a.out, "crucible.json"), encoding="ascii") as fh:
                    c = json.load(fh)
                if not defects.same_versions(w["versions"], c["versions"]):
                    raise defects.RegisterError("the two battery records were produced by different versions")
                # The statuses are about the code that produced the records, so their versions are used, not today's.
                versions_used = w["versions"]
                out = defects.evaluate(defects.load(a.register), versions_used, w["result"], c["result"])
            else:
                print(f"unknown step {step}", file=sys.stderr)
                return 64
        except (pins.PinError, wycheproof.VectorError, defects.RegisterError, OSError) as exc:
            # No record: a record written after a failed pin or register check would read as a result.
            print(f"{step}: {type(exc).__name__}: {exc}", file=sys.stderr)
            return 1
        record = {
            "step": step,
            "provenance": prov,
            "implementations": names,
            "unavailable": unavailable,
            "versions": versions_used,
            "emptyMessageLimits": limits,
            "startedAt": started,
            "finishedAt": stamp(),
            "seconds": f"{time.time() - t0:.1f}",
            "result": out,
        }
        write(os.path.join(a.out, f"{step}.json"), record)
        log.append({"step": step, "seconds": record["seconds"]})
        print(f"{step}: {record['seconds']} s", flush=True)
    write(os.path.join(a.out, "run-log.json"), {"steps": log, "finishedAt": stamp()})
    return 0


def cmd_diverse(a: argparse.Namespace) -> int:
    os.makedirs(a.out, exist_ok=True)
    names = a.only.split(",") if a.only else list(oracles.ALL_IMPLEMENTATIONS)
    ors, unavailable = resilience.availability(names, REPO, a.openssl)
    if unavailable:
        # Two implementations agreeing is the basis of every expectation here; a missing one is not worked around.
        print(f"diverse: unavailable: {unavailable}", file=sys.stderr)
        return 1
    o = ors.get("openssl")
    ssl_exe = o.exe if isinstance(o, oracles.OpenSSLOracle) else a.openssl
    measured = resilience.versions(REPO, ssl_exe)
    if any(n in oracles.WWCV_IMPLEMENTATIONS for n in ors) and measured["wwcvBuiltFromThisLock"] is not True:
        print("diverse: the wwcv binary was not built from this Cargo.lock; rebuild it", file=sys.stderr)
        return 1
    with open(oracles.find_wwcv(REPO), "rb") as fh:
        wwcv_sha512 = hashlib.sha512(fh.read()).hexdigest()
    prov = {"sourceRevision": provenance.source_revision(REPO), "wwcvExecutableSha512": wwcv_sha512, "opensslExecutable": ssl_exe}
    log: list[dict[str, str]] = []
    ok = True
    for step in [s.strip() for s in a.steps.split(",")]:
        t0, started = time.time(), stamp()
        try:
            if step == "composition":
                out: Any = diverse.composition(ors)
                ok = ok and bool(out["everyCheckHeld"])
            elif step == "slh-inputs":
                if not a.acvp or not a.evm_inputs:
                    print("slh-inputs needs --acvp and --evm-inputs", file=sys.stderr)
                    return 64
                out, evm = diverse.slh_inputs(
                    ors,
                    a.vectors or os.path.join(REPO, "tests", "vectors", "authorization"),
                    a.acvp,
                    acvp_reference=os.path.join(REPO, *KA_REFERENCE.split("/")),
                )
                text = json.dumps(evm, sort_keys=True, separators=(",", ":")) + "\n"
                with open(a.evm_inputs, "w", encoding="ascii", newline="\n") as fh:
                    fh.write(text)
                out["evmInputsSha512"] = hashlib.sha512(text.encode("ascii")).hexdigest()
            else:
                print(f"unknown step {step}", file=sys.stderr)
                return 64
        except (diverse.DiverseError, OSError) as exc:
            # No record: a record written after an unclassified result would read as a finding.
            print(f"{step}: {type(exc).__name__}: {exc}", file=sys.stderr)
            return 1
        record = {
            "step": step,
            "provenance": prov,
            "implementations": names,
            "versions": measured,
            "startedAt": started,
            "finishedAt": stamp(),
            "seconds": f"{time.time() - t0:.1f}",
            "result": out,
        }
        write(os.path.join(a.out, f"{step}.json"), record)
        log.append({"step": step, "seconds": record["seconds"]})
        print(f"{step}: {record['seconds']} s", flush=True)
    write(os.path.join(a.out, "run-log.json"), {"steps": log, "finishedAt": stamp()})
    return 0 if ok else 1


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
    k = sub.add_parser("key-admission")
    k.add_argument("--vectors", required=True)
    k.add_argument("--out", required=True)
    k.add_argument("--only", default="")
    k.add_argument("--openssl", default=None)
    k.add_argument("--reference-record", default=None)
    k.add_argument("--quick", action="store_true")
    b = sub.add_parser("bench-summary")
    b.add_argument("--out", required=True)
    b.add_argument("sessions", nargs="+")
    x = sub.add_parser("reanalyze-independence")
    x.add_argument("--record", required=True)
    x.add_argument("--out", required=True)
    z = sub.add_parser("authorization")
    z.add_argument("--out", required=True)
    z.add_argument("--vectors", default=None)
    z.add_argument("--only", default="")
    z.add_argument("--openssl", default=None)
    e = sub.add_parser("resilience")
    e.add_argument("--wycheproof", required=True)
    e.add_argument("--crucible", required=True)
    e.add_argument("--crucible-source", required=True)
    e.add_argument("--out", required=True)
    e.add_argument("--only", default="")
    e.add_argument("--openssl", default=None)
    e.add_argument("--steps", default="wycheproof,crucible,controls,defects")
    e.add_argument("--pins", default=None)
    e.add_argument("--register", default=None)
    e.add_argument("--control-base", default="integritychain")
    d = sub.add_parser("diverse")
    d.add_argument("--out", required=True)
    d.add_argument("--acvp", default=None)
    d.add_argument("--evm-inputs", default=None)
    d.add_argument("--vectors", default=None)
    d.add_argument("--only", default="")
    d.add_argument("--openssl", default=None)
    d.add_argument("--steps", default="composition,slh-inputs")
    a = ap.parse_args(argv)
    if a.cmd == "run":
        return cmd_run(a)
    if a.cmd == "diverse":
        return cmd_diverse(a)
    if a.cmd == "resilience":
        return cmd_resilience(a)
    if a.cmd == "authorization":
        return cmd_authorization(a)
    if a.cmd == "key-admission":
        return cmd_key_admission(a)
    if a.cmd == "reanalyze-independence":
        return cmd_reanalyze_independence(a)
    return cmd_bench_summary(a)


if __name__ == "__main__":
    raise SystemExit(main())
