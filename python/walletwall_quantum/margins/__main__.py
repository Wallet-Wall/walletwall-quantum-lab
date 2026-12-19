"""Command line: python -m walletwall_quantum.margins COMMAND ...

Commands:
  model --params FILE [--out FILE] [--run-id ID]
        the margin model (deterministic arithmetic); exit 1 if a standards table cell disagrees
  validate --params FILE [--out FILE] [--run-id ID] [--allow-large]
        the bounded computational checks; exit 1 if a row is outside its tolerance
  signatures --params FILE [--out FILE] [--run-id ID]
        signature margins 01: the few-time exponent of SLH-DSA sets against signatures issued;
        exit 1 if a standards cell or a published figure disagrees
  few-time --params FILE [--out FILE] [--run-id ID]
        the few-time formula checked at small sizes; exit 1 if a row fails
  check FILE...
        verify each artifact, recompute its results from its own inputs and compare commitments;
        exit 1 if any file does not verify, cannot be recomputed or computes to other results
Exit codes follow the lab's other tools: 0 ok, 1 check failed, 64 usage, 65 a file that is not
admitted or parameters that are refused (model and validate), 66 unreadable, 73 output not
writable.
"""

from __future__ import annotations

import argparse
import os
import sys
from typing import Any

from .. import artifact
from ..digest import TAG_LAB_RESULTS, l1_digest
from ..jcs import canonicalize
from ..jsonstrict import AdmissionError, admit
from ..provenance import default_run_id
from . import FEW_TIME_ID, MODEL_ID, SIGNATURE_MODEL_ID, VALIDATION_ID, model, sigmodel


def _admit(path: str) -> Any:
    try:
        with open(path, "rb") as fh:
            data = fh.read()
    except OSError as exc:
        print(f"cannot read {path}: {exc}", file=sys.stderr)
        raise SystemExit(66) from None
    try:
        return admit(data)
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


def _report(label: str, value: Any) -> dict[str, str]:
    r = artifact.verify(value)
    print(label)
    print(f"  identity           {r['identity']}")
    print(f"  inputs commitment  {r['inputsCommitment']}")
    print(f"  results commitment {r['resultsCommitment']}")
    return r


def _model_ok(results: dict[str, Any]) -> bool:
    return bool(results["standardsAgreement"]["allAgree"]) and all(r["identical"] for r in results["latticeParameterIdentity"])


def _validation_ok(results: dict[str, Any]) -> bool:
    s = results["summary"]
    return bool(s["statisticalRows"] == s["statisticalRowsWithinTolerance"] and s["groverRows"] == s["groverRowsMatching"])


def _recompute(value: dict[str, Any]) -> dict[str, Any]:
    inputs = value["inputs"]
    if inputs.get("model") == MODEL_ID:
        return model.run_model(inputs)
    if inputs.get("experiment") == VALIDATION_ID:
        return model.run_validation(inputs, allow_large=True)
    if inputs.get("model") == SIGNATURE_MODEL_ID:
        return sigmodel.run_signature_model(inputs)
    if inputs.get("experiment") == FEW_TIME_ID:
        return sigmodel.run_few_time_validation(inputs)
    raise model.ParamError("NOT_A_QL04_ARTIFACT")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="walletwall_quantum.margins")
    sub = ap.add_subparsers(dest="cmd", required=True)
    m = sub.add_parser("model")
    m.add_argument("--params", required=True)
    m.add_argument("--out", default="ql04-security-margins-01.json")
    m.add_argument("--run-id", default=None)
    v = sub.add_parser("validate")
    v.add_argument("--params", required=True)
    v.add_argument("--out", default="ql04-generic-attack-validation-01.json")
    v.add_argument("--run-id", default=None)
    v.add_argument("--allow-large", action="store_true")
    s = sub.add_parser("signatures")
    s.add_argument("--params", required=True)
    s.add_argument("--out", default="ql04-signature-margins-01.json")
    s.add_argument("--run-id", default=None)
    f = sub.add_parser("few-time")
    f.add_argument("--params", required=True)
    f.add_argument("--out", default="ql04-few-time-validation-01.json")
    f.add_argument("--run-id", default=None)
    c = sub.add_parser("check")
    c.add_argument("files", nargs="+")
    try:
        a = ap.parse_args(argv)
    except SystemExit as exc:
        return 64 if exc.code not in (0, None) else 0

    if a.cmd in ("model", "validate", "signatures", "few-time"):
        run_id = a.run_id or default_run_id()
        if not artifact.is_id(run_id):
            print("--run-id must match [a-z0-9][a-z0-9._-]{2,127}", file=sys.stderr)
            return 64
        try:
            if a.cmd == "model":
                value = model.build_model_artifact(_admit(a.params), run_id)
                ok = _model_ok(value["results"])
            elif a.cmd == "validate":
                value = model.build_validation_artifact(_admit(a.params), run_id, a.allow_large)
                ok = _validation_ok(value["results"])
            elif a.cmd == "signatures":
                value = sigmodel.build_signature_artifact(_admit(a.params), run_id)
                ok = sigmodel.signature_model_ok(value["results"])
            else:
                value = sigmodel.build_few_time_artifact(_admit(a.params), run_id)
                ok = sigmodel.few_time_ok(value["results"])
        except (model.ParamError, sigmodel.ParamError, artifact.ArtifactError) as exc:
            # A parameter file the model refuses, or one whose content cannot be put in an artifact.
            print(f"refused: {exc}", file=sys.stderr)
            return 65
        _write(a.out, value)
        _report(a.out, value)
        print(f"  result             {'OK' if ok else 'CHECK FAILED (see the artifact)'}")
        return 0 if ok else 1
    status = 0
    for path in a.files:
        value = _admit(path)
        try:
            r = _report(path, value)
            recomputed = l1_digest(TAG_LAB_RESULTS, _recompute(value))
        except artifact.ArtifactError as exc:
            print(f"{path}: NOT VERIFIED: {exc}")
            status = 1
            continue
        except (model.ParamError, sigmodel.ParamError) as exc:
            print(f"{path}: NOT A QL-04 ARTIFACT THIS VERSION CAN RECOMPUTE: {exc}")
            status = 1
            continue
        same = recomputed == r["resultsCommitment"]
        print(f"  recomputed results {'IDENTICAL' if same else 'DIFFERENT: ' + recomputed}")
        schema_ok = artifact.schema_valid(value)
        if not schema_ok:
            print("  JSON Schema        INVALID")
        if not same or not schema_ok:
            status = 1
    return status


if __name__ == "__main__":
    raise SystemExit(main())
