"""The permanent regression fixtures: an append-only, versioned register.

Version N is a file whose `previous` names version N-1 by path and SHA-512 and which holds every fixture of N-1 byte
for byte (compared as canonical JSON). New fixtures carry addedIn = N. A sealed run records the SHA-512 of the
version it used, so adding a fixture never changes historical evidence; evaluated against a run that did not execute
it, a fixture is not-executed, never held.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

SCHEMA = "walletwall.quantum-lab/verifier-regression/fixtures.v1"
EXPECTATIONS = ("not-accepted", "accepted", "as-reference")
ID_RE = re.compile(r"^VRF-[0-9]{4}$")
STATUSES = ("held", "violated", "not-executed")


class RegisterError(Exception):
    """The register is malformed, or a version does not extend its predecessor."""


def canonical(fixture: dict[str, Any]) -> str:
    return json.dumps(fixture, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def load(path: Path) -> dict[str, Any]:
    doc: dict[str, Any] = json.loads(path.read_text(encoding="ascii"))
    if doc.get("schema") != SCHEMA:
        raise RegisterError(f"{path.name}: unknown schema {doc.get('schema')!r}")
    version = doc.get("version")
    if not isinstance(version, str) or not version.isdigit() or version.startswith("0"):
        raise RegisterError(f"{path.name}: version must be a positive decimal string")
    if version == "1" and doc.get("previous") is not None:
        raise RegisterError(f"{path.name}: version 1 has no predecessor")
    if version != "1" and not isinstance(doc.get("previous"), dict):
        raise RegisterError(f"{path.name}: version {version} must name its predecessor")
    seen: set[str] = set()
    for f in doc["fixtures"]:
        fid = f.get("id", "")
        if not ID_RE.match(fid):
            raise RegisterError(f"{path.name}: bad fixture id {fid!r}")
        if fid in seen:
            raise RegisterError(f"{path.name}: duplicate fixture {fid}")
        seen.add(fid)
        if f.get("expect") not in EXPECTATIONS:
            raise RegisterError(f"{fid}: unknown expectation {f.get('expect')!r}")
        added = f.get("addedIn")
        if not isinstance(added, str) or not added.isdigit() or int(added) > int(version) or int(added) < 1:
            raise RegisterError(f"{fid}: addedIn {added!r} is not a version up to {version}")
        sel = f.get("select", {})
        if ("binding" in sel) == ("battery" in sel):
            raise RegisterError(f"{fid}: select names either binding inputs or a battery")
        if "battery" in sel and ("labelIn" in sel) == ("flag" in sel):
            raise RegisterError(f"{fid}: a battery selector names either labelIn or flag")
    return doc


def verify_chain(paths: list[Path]) -> list[str]:
    """Check that each version extends the one before it; returns the versions' SHA-512 digests in order."""
    docs = [(p, load(p)) for p in paths]
    docs.sort(key=lambda x: int(x[1]["version"]))
    digests: list[str] = []
    for i, (p, doc) in enumerate(docs):
        if int(doc["version"]) != i + 1:
            raise RegisterError(f"{p.name}: versions must run 1, 2, ... without a gap")
        digests.append(hashlib.sha512(p.read_bytes()).hexdigest())
        if i == 0:
            if any(f["addedIn"] != "1" for f in doc["fixtures"]):
                raise RegisterError(f"{p.name}: every fixture of version 1 has addedIn 1")
            continue
        prev_path, prev = docs[i - 1]
        named = doc["previous"]
        if Path(named.get("file", "")).name != prev_path.name or named.get("sha512") != digests[i - 1]:
            raise RegisterError(f"{p.name}: previous does not name {prev_path.name} by its SHA-512")
        mine = {f["id"]: canonical(f) for f in doc["fixtures"]}
        for f in prev["fixtures"]:
            if mine.get(f["id"]) != canonical(f):
                raise RegisterError(f"{p.name}: fixture {f['id']} of version {prev['version']} is missing or changed")
        for f in doc["fixtures"]:
            if f["id"] not in {g["id"] for g in prev["fixtures"]} and f["addedIn"] != doc["version"]:
                raise RegisterError(f"{p.name}: new fixture {f['id']} must have addedIn {doc['version']}")
    return digests


def select_cases(fixture: dict[str, Any], cases: dict[str, dict[str, Any]]) -> list[str]:
    """The battery case ids a fixture names (empty for a binding fixture). Refuses a selector that names nothing."""
    sel = fixture["select"]
    if "binding" in sel:
        return []
    out: list[str] = []
    for cid in sorted(cases):
        c = cases[cid]
        if sel["battery"] != "any" and c.get("source") != sel["battery"]:
            continue
        if "labelIn" in sel and c.get("label") in sel["labelIn"]:
            out.append(cid)
        elif "flag" in sel and sel["flag"] in c.get("flags", []):
            out.append(cid)
    if not out:
        raise RegisterError(f"{fixture['id']}: the selector names no case")
    return out


def evaluate(
    fixture: dict[str, Any],
    observed: dict[str, str],
    expected: dict[str, str],
    reference: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Evaluate one fixture for one subject.

    observed: input id -> the subject's outcome code (absent: not executed); expected: input id -> valid/invalid
    (battery cases) or, for binding inputs, the expectation the fixture assumes; reference: input id -> outcome code,
    for as-reference fixtures. Returns the status and the inputs that decided it.
    """
    mode = fixture["expect"]
    violated: list[str] = []
    missing: list[str] = []
    for iid in sorted(expected):
        out = observed.get(iid, "NOT_EXECUTED")
        if out in ("NOT_EXPRESSIBLE", "NO_VERDICT", "UNEXPECTED", "HARNESS_ERROR", "NOT_EXECUTED"):
            missing.append(iid)
            continue
        if mode == "not-accepted":
            if expected[iid] == "valid":
                raise RegisterError(f"{fixture['id']}: {iid} is a valid input; not-accepted names invalid inputs only")
            if out == "ACCEPT":
                violated.append(iid)
        elif mode == "accepted":
            if out != "ACCEPT":
                violated.append(iid)
        else:
            ref = (reference or {}).get(iid)
            if ref is None or ref in ("NOT_EXPRESSIBLE", "NO_VERDICT", "UNEXPECTED", "HARNESS_ERROR", "NOT_EXECUTED"):
                missing.append(iid)
            elif ref != out:
                violated.append(iid)
    status = "violated" if violated else ("not-executed" if missing else "held")
    return {"status": status, "violated": violated, "notExecuted": missing, "inputs": len(expected)}


def battery_class_check(fixture: dict[str, Any], case_ids: list[str], cases: dict[str, dict[str, Any]]) -> None:
    """Every case a not-accepted battery fixture selects must be invalid (the register's own consistency rule)."""
    if fixture["expect"] != "not-accepted":
        return
    for cid in case_ids:
        if cases[cid]["expected"] != "invalid":
            raise RegisterError(f"{fixture['id']}: {cid} is expected {cases[cid]['expected']}")
