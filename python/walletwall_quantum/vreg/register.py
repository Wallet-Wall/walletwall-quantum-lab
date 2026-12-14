"""The permanent regression fixtures: an append-only, versioned register.

Version N is a file whose `previous` names version N-1 by path and SHA-512 and which holds every fixture of N-1 byte
for byte (compared as canonical JSON). New fixtures carry addedIn = N. A sealed run records the SHA-512 of the
version it used, so adding a fixture never changes historical evidence.

A fixture's status for one subject is held only if every input it names for that subject was executed and met the
expectation. Otherwise it is violated (an input contradicts the expectation), harness-failure, no-verdict,
unsupported or not-executed (the worst kind present, in that order), or not-applicable when it names no input for
that subject (for example a case of another parameter set, or cases a later battery adds that the run did not hold).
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
STATUSES = ("held", "violated", "harness-failure", "no-verdict", "unsupported", "not-executed", "not-applicable")
#: Outcome codes that are not an observation of the expectation, with the status each gives, worst first.
_NON_OBSERVATIONS = {
    "UNEXPECTED": "harness-failure",
    "HARNESS_ERROR": "harness-failure",
    "NO_VERDICT": "no-verdict",
    "NOT_EXPRESSIBLE": "unsupported",
    "NOT_EXECUTED": "not-executed",
}
_ORDER = ("harness-failure", "no-verdict", "unsupported", "not-executed")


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


def select_cases(fixture: dict[str, Any], cases: dict[str, dict[str, Any]], strict: bool = True) -> list[str]:
    """The battery case ids a fixture names (empty for a binding fixture). With strict (the register's consistency check
    against the battery it was written for), a selector that names nothing is refused; without it (evaluating a later
    fixture against a run whose battery does not hold its cases), it names nothing and the fixture is not-applicable."""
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
    if not out and strict:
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
    kinds: dict[str, list[str]] = {k: [] for k in _ORDER}
    for iid in sorted(expected):
        out = observed.get(iid, "NOT_EXECUTED")
        if out in _NON_OBSERVATIONS:
            kinds[_NON_OBSERVATIONS[out]].append(iid)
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
            ref = (reference or {}).get(iid, "NOT_EXECUTED")
            if ref in _NON_OBSERVATIONS:
                kinds["not-executed"].append(iid)
            elif ref != out:
                violated.append(iid)
    if violated:
        status = "violated"
    elif not expected:
        status = "not-applicable"
    else:
        status = next((k for k in _ORDER if kinds[k]), "held")
    return {
        "status": status,
        "violated": violated,
        "harnessFailure": kinds["harness-failure"],
        "noVerdict": kinds["no-verdict"],
        "unsupported": kinds["unsupported"],
        "notExecuted": kinds["not-executed"],
        "inputs": len(expected),
    }


def battery_class_check(fixture: dict[str, Any], case_ids: list[str], cases: dict[str, dict[str, Any]]) -> None:
    """Every case a not-accepted battery fixture selects must be invalid (the register's own consistency rule)."""
    if fixture["expect"] != "not-accepted":
        return
    for cid in case_ids:
        if cases[cid]["expected"] != "invalid":
            raise RegisterError(f"{fixture['id']}: {cid} is expected {cases[cid]['expected']}")
