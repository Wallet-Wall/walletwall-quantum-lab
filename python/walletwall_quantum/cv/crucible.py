"""Symbolic Software's Crucible ML-DSA battery, driven against the implementations behind the batch interface.

Crucible talks to an implementation through a harness: a process that prints one handshake line and then answers one
JSON request per line (``ML_DSA_KeyGen``, ``ML_DSA_Sign``, ``ML_DSA_Verify``). Its ML-DSA functions are the internal
ones of FIPS 204 section 6 (the ``message`` input is M'), so each request becomes one batch operation with interface
``internal``. This module is both that harness (``python -m walletwall_quantum.cv.crucible IMPLEMENTATION TRANSCRIPT
OPENSSL``; positional arguments only, because the Crucible command line takes every ``--`` argument for itself) and
the driver that runs the battery and maps its verdicts.

The harness answers honestly: an operation the implementation lacks is ``unsupported``, a refusal is an ``error``, and
nothing is emulated. It writes a transcript (function, parameter set, input lengths, status; no key and no signature)
so the driver can tell an implementation's refusal from a panic and from a fault of the adapter, which Crucible's own
``error`` verdict does not distinguish. When a run holds anything but passes, or any panic, every test is run again
alone so that each transcript belongs to one test.

Mapping: Crucible ``pass`` is ``composite-pass`` (a test bundles several checks) unless its transcript holds a panic
(``aborted``) or an adapter fault (``harness-failure``); ``fail`` is ``disagreement``; ``skip`` is ``unsupported``;
``error`` is ``harness-failure``, ``aborted`` or ``disagreement`` (mode ``refused``) according to the transcript.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from collections import Counter
from collections.abc import Mapping, Sequence
from typing import Any, TextIO

from . import outcomes as oc
from . import pins
from .oracles import Op, Oracle
from .wycheproof import CODES, OUTCOME_OF

FUNCTIONS = ("ML_DSA_KeyGen", "ML_DSA_Sign", "ML_DSA_Verify")
PARAM = {44: "ML-DSA-44", 65: "ML-DSA-65", 87: "ML-DSA-87"}
TIMEOUT_SECONDS = 7200

Entry = dict[str, Any]


def _hex(inputs: Mapping[str, Any], name: str) -> str:
    value = inputs.get(name)
    if not isinstance(value, str):
        raise ValueError(f"missing '{name}'")
    text = value.lower()
    if len(text) % 2 or any(c not in "0123456789abcdef" for c in text):
        raise ValueError(f"bad hex '{name}'")
    return text


def respond(oracle: Oracle, line: str) -> tuple[dict[str, Any], Entry]:
    """One request line to one response and one transcript entry."""
    entry: Entry = {"function": "", "param": "", "status": "bad-request", "panic": False, "detail": "", "lengths": {}}
    try:
        request = json.loads(line)
        function = request["function"]
        inputs = request.get("inputs") or {}
        params = request.get("params") or {}
    except (ValueError, KeyError, TypeError) as exc:
        entry["detail"] = f"invalid request: {exc}"[:160]
        return {"error": entry["detail"]}, entry
    entry["function"] = str(function)
    if function not in FUNCTIONS:
        entry["status"] = "unsupported"
        return {"unsupported": True}, entry
    param_set = params.get("param_set")
    param = PARAM.get(param_set) if isinstance(param_set, int) else None
    entry["param"] = param or ""
    try:
        if param is None:
            raise ValueError(f"unsupported param_set {params.get('param_set')!r}")
        entry["lengths"] = {k: str(len(v) // 2) for k, v in inputs.items() if isinstance(v, str)}
        op: Op = {"id": "crucible", "alg": "ML-DSA", "param": param}
        if function == "ML_DSA_KeyGen":
            op.update(op="keygen", seed=_hex(inputs, "seed"))
        elif function == "ML_DSA_Sign":
            op.update(op="sign", interface="internal", sk=_hex(inputs, "sk"), message=_hex(inputs, "message"), rnd=_hex(inputs, "rnd"))
        else:
            op.update(
                op="verify", interface="internal", pk=_hex(inputs, "pk"), message=_hex(inputs, "message"), signature=_hex(inputs, "sigma")
            )
    except ValueError as exc:
        entry["detail"] = str(exc)[:160]
        return {"error": entry["detail"]}, entry
    try:
        results = oracle.run([op])
        if len(results) != 1:
            raise RuntimeError(f"{len(results)} results for one operation")
        got = results[0]
    except Exception as exc:  # noqa: BLE001 - an adapter fault must reach the transcript, not end the harness
        entry.update(status="adapter-exception", detail=f"{type(exc).__name__}: {str(exc)[:160]}")
        return {"error": "harness failure: " + entry["detail"]}, entry
    status, detail = got.get("status"), str(got.get("detail", ""))
    entry.update(status=str(status), detail=detail[:160], panic=detail.startswith(oc.PANIC_PREFIX))
    if status == "unsupported":
        return {"unsupported": True}, entry
    if status != "ok":
        return {"error": detail or "refused"}, entry
    if function == "ML_DSA_KeyGen":
        return {"outputs": {"pk": got["pk"], "sk": got["sk"]}}, entry
    if function == "ML_DSA_Sign":
        return {"outputs": {"signature": got["signature"]}}, entry
    entry["valid"] = bool(got.get("valid"))
    return {"outputs": {"valid": "01" if got.get("valid") is True else "00"}}, entry


def serve(oracle: Oracle, name: str, stdin: TextIO, stdout: TextIO, transcript: TextIO) -> None:
    """The harness loop: handshake, then one response line per request line, until end of input."""
    stdout.write(json.dumps({"implementation": name, "functions": list(FUNCTIONS)}) + "\n")
    stdout.flush()
    for line in stdin:
        if not line.strip():
            break
        response, entry = respond(oracle, line)
        transcript.write(json.dumps(entry, sort_keys=True) + "\n")
        transcript.flush()
        stdout.write(json.dumps(response) + "\n")
        stdout.flush()


def harness_main(argv: Sequence[str]) -> int:
    if len(argv) != 4:
        print("usage: python -m walletwall_quantum.cv.crucible IMPLEMENTATION TRANSCRIPT OPENSSL|-", file=sys.stderr)
        return 64
    from . import controls

    name, transcript_path, openssl = argv[1], argv[2], (None if argv[3] == "-" else argv[3])
    oracle = controls.build(name, pins.REPO, openssl)
    with open(transcript_path, "w", encoding="ascii", newline="\n") as transcript:
        serve(oracle, name, sys.stdin, sys.stdout, transcript)
    return 0


# ---------------------------------------------------------------- driver


def invoke(
    crucible: str, python: str, implementation: str, openssl: str | None, workdir: str, test_id: str | None = None
) -> tuple[dict[str, Any] | None, list[Entry], str]:
    """Run the battery (or the one test whose identifier is ``test_id``) once. Returns the Crucible report, the
    harness transcript, and a reason when no report was obtained."""
    fd, transcript = tempfile.mkstemp(prefix="transcript-", suffix=".jsonl", dir=workdir)
    os.close(fd)
    cmd = [crucible, python, "-m", "walletwall_quantum.cv.crucible", implementation, transcript, openssl or "-"]
    cmd += ["--battery", "ml-dsa", "--json"]
    if test_id is not None:
        cmd += ["--filter", test_id]
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=TIMEOUT_SECONDS)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return None, [], f"{type(exc).__name__}: {str(exc)[:160]}"
    entries: list[Entry] = []
    with open(transcript, encoding="ascii") as fh:
        entries = [json.loads(ln) for ln in fh if ln.strip()]
    os.remove(transcript)
    if p.returncode not in (0, 1):
        return None, entries, f"crucible exit {p.returncode}: {p.stderr.strip()[-200:]}"
    try:
        report: dict[str, Any] = json.loads(p.stdout)
    except ValueError as exc:
        return None, entries, f"crucible wrote no JSON report ({exc}); stderr: {p.stderr.strip()[-200:]}"
    if not isinstance(report.get("results"), list):
        return None, entries, "the report has no results"
    return report, entries, ""


def test_meta(result: Mapping[str, Any]) -> dict[str, str]:
    meta = result["meta"]
    return {
        "id": str(meta["id"]),
        "name": str(meta["name"]),
        "bugClass": f"{meta['bug_class']['category']}/{meta['bug_class']['subcategory']}",
        "specRef": f"{meta['spec_ref']['standard']} {meta['spec_ref']['location']}",
        "severity": str(meta["severity"]),
        "parameterSet": str(result["parameter_set"]),
    }


def classify(result: Mapping[str, Any], entries: Sequence[Entry] | None) -> tuple[str, str, str]:
    """Outcome and explanation for one Crucible result; ``entries`` is that test's own transcript, or ``None`` when
    the test was not run alone (possible only when the whole run passed without a panic or an adapter fault)."""
    outcome = result["outcome"]
    status = outcome.get("status")
    faults = [e for e in (entries or []) if e["status"] in ("adapter-exception", "bad-request")]
    panics = [e for e in (entries or []) if e.get("panic")]
    refusals = [e for e in (entries or []) if e["status"] == "error" and not e.get("panic")]
    if status == "pass":
        if faults:
            return oc.HARNESS_FAILURE, "", f"passed, but the adapter faulted: {faults[0]['detail']}"
        if panics:
            return oc.ABORTED, "", f"passed by the battery, but {panics[0]['function']} panicked: {panics[0]['detail']}"
        return oc.COMPOSITE_PASS, "", ""
    if status == "fail":
        return oc.DISAGREEMENT, "", f"expected {outcome.get('expected')}; observed {outcome.get('actual')}"[:300]
    if status == "skip":
        return oc.UNSUPPORTED, "", str(outcome.get("reason", ""))[:200]
    if status == "error":
        message = str(outcome.get("message", ""))[:200]
        if faults:
            return oc.HARNESS_FAILURE, "", f"{message} (adapter: {faults[0]['detail']})"
        if panics:
            return oc.ABORTED, "", f"{message} ({panics[0]['function']} panicked: {panics[0]['detail']})"
        if refusals:
            return oc.DISAGREEMENT, oc.MODE_REFUSED, f"{message} (the implementation refused: {refusals[0]['detail']})"
        return oc.HARNESS_FAILURE, "", message
    return oc.HARNESS_FAILURE, "", f"unknown Crucible status {status!r}"


def calls(entries: Sequence[Entry]) -> dict[str, dict[str, str]]:
    c: Counter[tuple[str, str]] = Counter()
    for e in entries:
        c[(e["function"] or "(unparsed)", "panic" if e.get("panic") else e["status"])] += 1
    out: dict[str, dict[str, str]] = {}
    for (function, status), n in sorted(c.items()):
        out.setdefault(function, {})[status] = str(n)
    return out


def run_one(crucible: str, python: str, implementation: str, openssl: str | None, workdir: str) -> dict[str, Any]:
    """The whole battery on one implementation, with attribution runs when anything is not a clean pass."""
    report, entries, why = invoke(crucible, python, implementation, openssl, workdir)
    if report is None:
        return {"failed": why, "tests": [], "verdicts": [], "calls": calls(entries), "attribution": "none", "summary": None}
    results = report["results"]
    clean = all(r["outcome"].get("status") == "pass" for r in results) and not any(
        e.get("panic") or e["status"] in ("adapter-exception", "bad-request") for e in entries
    )
    verdicts: list[tuple[str, str, str]] = []
    if clean:
        verdicts = [classify(r, None) for r in results]
    else:
        for r in results:
            alone, own, reason = invoke(crucible, python, implementation, openssl, workdir, test_id=r["meta"]["id"])
            if alone is None or len(alone["results"]) != 1:
                verdicts.append((oc.HARNESS_FAILURE, "", f"the test could not be run alone: {reason or 'no single result'}"))
            elif alone["results"][0]["outcome"].get("status") != r["outcome"].get("status"):
                verdicts.append((oc.HARNESS_FAILURE, "", "the verdict run alone differs from the verdict in the whole battery"))
            else:
                verdicts.append(classify(alone["results"][0], own))
    return {
        "failed": "",
        "tests": [test_meta(r) for r in results],
        "verdicts": verdicts,
        "calls": calls(entries),
        "attribution": "none needed (every test passed, no panic, no adapter fault)" if clean else "every test run again alone",
        "summary": {k: str(v) for k, v in sorted(report.get("summary", {}).items())},
        "harnessName": str(report.get("implementation", "")),
    }


def run(
    names: Sequence[str],
    unavailable: Mapping[str, str],
    crucible: str,
    source: str,
    pin: Mapping[str, Any],
    python: str,
    openssl: str | None,
) -> dict[str, Any]:
    """The battery on every implementation. ``source`` is the directory the executable was built from; its pinned
    files are verified before anything runs."""
    checked = pins.verify(source, pin)
    battery = pins.summary("Symbolic Software Crucible, ML-DSA battery", pin, checked)
    battery["executableSha512"] = pins.sha512_file(crucible)
    tests: list[dict[str, str]] = []
    per: dict[str, dict[str, Any]] = {}
    with tempfile.TemporaryDirectory(prefix="crucible-") as workdir:
        for name in names:
            per[name] = run_one(crucible, python, name, openssl, workdir)
            if per[name]["tests"] and not tests:
                tests = per[name]["tests"]
    codes: dict[str, str] = {}
    not_passing: list[dict[str, Any]] = []
    failed: dict[str, str] = {}
    for name in names:
        got = per[name]
        if got["failed"] or [t["id"] for t in got["tests"]] != [t["id"] for t in tests]:
            failed[name] = got["failed"] or "the list of tests differs from the first implementation's"
            codes[name] = CODES[(oc.HARNESS_FAILURE, "")] * len(tests)
            continue
        codes[name] = "".join(CODES[(outcome, mode)] for outcome, mode, _ in got["verdicts"])
        for t, (outcome, _mode, why) in zip(tests, got["verdicts"], strict=True):
            if not oc.is_pass(outcome):
                not_passing.append({"implementation": name, "id": t["id"], "outcome": outcome, "why": why})
    for name, why in unavailable.items():
        codes[name] = CODES[(oc.UNAVAILABLE, "")] * len(tests)
        failed[name] = f"unavailable: {why}"
    return {
        "battery": battery,
        "units": "one case is one Crucible test for one parameter set; a test bundles several checks",
        "interface": "ML-DSA.KeyGen_internal, Sign_internal and Verify_internal (the message input is M')",
        "tests": tests,
        "outcomes": codes,
        "totals": {n: oc.tally(OUTCOME_OF[c] for c in codes[n]) for n in codes},
        "crucibleSummaries": {n: per[n]["summary"] for n in names},
        "harnessCalls": {n: per[n]["calls"] for n in names},
        "attributionRuns": {n: per[n]["attribution"] for n in names},
        "notRun": failed,
        "notPassing": not_passing,
    }


if __name__ == "__main__":
    raise SystemExit(harness_main(sys.argv))
