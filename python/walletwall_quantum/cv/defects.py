"""The published-defect register and its evaluation against the measured results.

``experiments/cr01/published-defects.json`` lists defects that primary sources document in ML-DSA software: for each
one the source, the class of defect, the library and version range it was reported for (when it is a library under
test here), and the probes that exercise the class: selectors over the Wycheproof cases and the Crucible tests.

For every defect and every implementation this module derives one status from the records, by fixed rules:

- ``confirmed-affected``: on a probe case the implementation gave a wrong answer or aborted.
- ``confirmed-unaffected-within-tested-conditions``: at least one probe case was executed and every executed one passed.
  A probe case the implementation refused to process (a valid input it gave no answer to), and one the adapter
  rejected because it does not fit the implementation's fixed-size interface, are not executed: they are counted
  apart and decide nothing.
- ``fixed-upstream-not-evaluated-locally``: the defect is in a library under test, no probe can measure it here, and
  every locked version of that library is outside the published affected range.
- ``not-applicable``: the defect is specific to a platform, build option or library that is not part of this study,
  and no probe exercises its class.
- ``unresolved``: anything else (no probe executed, an adapter fault, or a locked version inside the affected range
  with nothing here to measure it).

A status says what these probes showed for these versions on this machine. It is not a statement that an
implementation is free of the class, and it says nothing about properties the batteries do not measure.
"""

from __future__ import annotations

import json
import os
from collections.abc import Mapping, Sequence
from typing import Any

from . import outcomes as oc
from .pins import REPO
from .wycheproof import OUTCOME_OF

DEFAULT = os.path.join(REPO, "experiments", "cr01", "published-defects.json")

AFFECTED = "confirmed-affected"
UNAFFECTED = "confirmed-unaffected-within-tested-conditions"
FIXED_UPSTREAM = "fixed-upstream-not-evaluated-locally"
NOT_APPLICABLE = "not-applicable"
UNRESOLVED = "unresolved"
STATUSES = (AFFECTED, UNAFFECTED, FIXED_UPSTREAM, NOT_APPLICABLE, UNRESOLVED)


class RegisterError(ValueError):
    """The register is malformed or does not match what was measured."""


# ---------------------------------------------------------------- version ranges


def version_key(version: str) -> tuple[tuple[int, ...], tuple[Any, ...]]:
    """Semantic-version precedence: numeric core, then a pre-release sorts before its release."""
    core, _, pre = version.strip().partition("-")
    try:
        numbers = tuple(int(x) for x in core.split("."))
    except ValueError as exc:
        raise RegisterError(f"not a version: {version!r}") from exc
    numbers += (0,) * (3 - len(numbers))  # 1.5 and 1.5.0 are the same version
    if not pre:
        return numbers, (1,)
    ids = tuple((0, int(p), "") if p.isdigit() else (1, 0, p) for p in pre.split("."))
    return numbers, (0, ids)


def in_range(version: str, constraints: str) -> bool:
    """``constraints`` is a comma-separated list such as ``>= 0.0.4, < 0.1.0-rc.4`` (all must hold)."""
    v = version_key(version)
    for part in constraints.split(","):
        text = part.strip()
        for op in ("<=", ">=", "<", ">", "="):
            if text.startswith(op):
                bound = version_key(text[len(op) :])
                holds = {"<=": v <= bound, ">=": v >= bound, "<": v < bound, ">": v > bound, "=": v == bound}[op]
                break
        else:
            raise RegisterError(f"not a version constraint: {text!r}")
        if not holds:
            return False
    return True


# ---------------------------------------------------------------- register


def load(path: str | None = None) -> dict[str, Any]:
    with open(path or DEFAULT, encoding="ascii") as fh:
        register: dict[str, Any] = json.load(fh)
    seen: set[str] = set()
    for d in register["defects"]:
        for key in ("id", "title", "class", "basis", "sources", "library", "probes", "scope"):
            if key not in d:
                raise RegisterError(f"{d.get('id', '?')}: no {key}")
        if d["library"] is not None:
            for key in ("implementations", "package", "affected", "fixed", "lockedVersions"):
                if key not in d["library"]:
                    raise RegisterError(f"{d['id']}: the library entry has no {key}")
        if d["id"] in seen:
            raise RegisterError(f"{d['id']}: listed twice")
        seen.add(d["id"])
        if d["scope"] not in ("class", "library"):
            raise RegisterError(f"{d['id']}: scope must be class or library")
        for p in d["probes"]:
            if p.get("battery") not in ("wycheproof", "crucible"):
                raise RegisterError(f"{d['id']}: unknown battery in a probe")
    return register


NOT_EXECUTED = "N"
WRONG = ("D", "X")
# Not executed by the implementation: unsupported, unavailable, unassessed, a refusal of a valid input, and a
# rejection the adapter made because the input does not fit the implementation's fixed-size interface.
INCONCLUSIVE = ("U", "V", "N", "d", "r")
ARCHITECTURES = {"arm64": "aarch64", "aarch64": "aarch64", "amd64": "x86_64", "x86_64": "x86_64"}


def architecture(machine: str) -> str:
    """One name per processor architecture, whatever the operating system calls it."""
    return ARCHITECTURES.get(machine.lower(), machine.lower())


def wycheproof_matches(probe: Mapping[str, Any], record: Mapping[str, Any], implementation: str) -> list[str]:
    """Outcome codes of the Wycheproof cases a probe selects (by kind, flag, expectation and comment text)."""
    out: list[str] = []
    codes = record["outcomes"].get(implementation, {})
    for f in record["files"]:
        if probe.get("kind") and f["kind"] != probe["kind"]:
            continue
        if probe.get("param") and f["param"] != probe["param"]:
            continue
        file_codes = codes.get(f["path"], "")
        for i, case in enumerate(f["cases"]):
            if probe.get("flag") and probe["flag"] not in case["flags"]:
                continue
            if probe.get("expected") and case["expected"] != probe["expected"]:
                continue
            if probe.get("commentContains") and probe["commentContains"] not in case["comment"]:
                continue
            out.append(file_codes[i] if i < len(file_codes) else NOT_EXECUTED)
    return out


def crucible_matches(probe: Mapping[str, Any], record: Mapping[str, Any], implementation: str) -> list[str]:
    codes = record["outcomes"].get(implementation, "")
    return [codes[i] if i < len(codes) else NOT_EXECUTED for i, t in enumerate(record["tests"]) if t["id"].startswith(probe["idPrefix"])]


def status_of(
    defect: Mapping[str, Any], named: bool, in_affected_range: bool | None, machine: str, probe_codes: Sequence[str]
) -> tuple[str, str]:
    """The status and the reason, from the rules in the module description."""
    platform_only = defect.get("platform")
    if not defect["probes"]:
        if platform_only and architecture(platform_only) != architecture(machine):
            return NOT_APPLICABLE, f"reported for {platform_only}; this machine is {machine}"
        if not named:
            if defect["scope"] == "library":
                return NOT_APPLICABLE, "reported for another library, and no probe here exercises its class"
            return UNRESOLVED, "no probe here exercises this class"
        if in_affected_range is None:
            return UNRESOLVED, "the source gives no affected version range, and nothing here measures the defect"
        if in_affected_range:
            return UNRESOLVED, "a locked version is inside the published affected range and nothing here measures the defect"
        return FIXED_UPSTREAM, "every locked version is outside the published affected range; " + str(
            defect.get("notMeasured", "no probe measures it here")
        )
    executed = [c for c in probe_codes if c not in INCONCLUSIVE]
    refused = sum(1 for c in probe_codes if c == "d")
    by_adapter = sum(1 for c in probe_codes if c == "r")
    note = f"; {refused} more were refused and decide nothing" if refused else ""
    note += f"; {by_adapter} more were rejected by the adapter and decide nothing" if by_adapter else ""
    if any(c in WRONG for c in executed):
        return AFFECTED, "on a probe case the implementation gave a wrong answer or aborted" + note
    if any(c == "H" for c in executed):
        return UNRESOLVED, "an adapter fault left a probe case without a result"
    if not executed:
        return UNRESOLVED, "no probe case was executed for this implementation" + note
    if not all(oc.is_pass(OUTCOME_OF[c]) for c in executed):
        raise RegisterError("an executed probe outcome is neither a pass nor a known failure")
    return UNAFFECTED, f"{len(executed)} probe cases executed, all passed" + note


def same_versions(a: Mapping[str, Any], b: Mapping[str, Any]) -> bool:
    """Whether two records were produced by the same code under test, as far as the records say."""
    keys = ("cargoLockSha512", "wwcvCargoLockSha512", "packages", "machine")
    return all(a.get(k) == b.get(k) for k in keys)


def evaluate(
    register: Mapping[str, Any], measured: Mapping[str, Any], wycheproof: Mapping[str, Any], crucible: Mapping[str, Any]
) -> dict[str, Any]:
    """``measured`` must be the versions recorded with the two battery records, not those of the present
    environment: a status is about the code that produced the results."""
    implementations = list(wycheproof["outcomes"])
    if list(crucible["outcomes"]) != implementations:
        raise RegisterError("the two battery records name different implementations")
    packages: Mapping[str, list[str]] = measured["packages"]
    rows: list[dict[str, Any]] = []
    for d in register["defects"]:
        lib = d["library"]
        locked: list[str] = []
        in_affected: bool | None = None
        if lib is not None:
            locked = list(packages.get(lib["package"], []))
            if sorted(lib["lockedVersions"]) != sorted(locked):
                raise RegisterError(f"{d['id']}: the register was reviewed for {lib['package']} {lib['lockedVersions']}, measured {locked}")
            if lib["affected"] is not None:
                in_affected = any(in_range(v, lib["affected"]) for v in locked)
        per: dict[str, dict[str, Any]] = {}
        for name in implementations:
            got: list[str] = []
            for p in d["probes"]:
                got += wycheproof_matches(p, wycheproof, name) if p["battery"] == "wycheproof" else crucible_matches(p, crucible, name)
            named = lib is not None and name in lib["implementations"]
            status, why = status_of(d, named, in_affected if named else None, str(measured["machine"]), got)
            per[name] = {
                "status": status,
                "reason": why,
                "namedLibrary": named,
                "probeCases": oc.tally(OUTCOME_OF[c] for c in got),
                "probeCasesRefused": str(sum(1 for c in got if c == "d")),
            }
        rows.append(
            {
                "id": d["id"],
                "title": d["title"],
                "class": d["class"],
                "basis": d["basis"],
                "sources": d["sources"],
                "library": None
                if lib is None
                else {
                    "package": lib["package"],
                    "affected": lib["affected"],
                    "fixed": lib.get("fixed"),
                    "lockedVersions": locked,
                    "aLockedVersionIsInTheAffectedRange": in_affected,
                },
                "probes": d["probes"],
                "implementations": per,
            }
        )
    return {
        "register": {"defects": str(len(rows)), "reviewedAt": register["reviewedAt"], "note": register["note"]},
        "statuses": list(STATUSES),
        "machine": measured["machine"],
        "rows": rows,
    }
