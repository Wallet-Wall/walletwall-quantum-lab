"""From an inventory and an observation to a report: one study at a time, one dimension at a time.

Five things are answered separately for each study, each with reason codes and never folded into one colour: whether
the sealed evidence still verifies (``historicalEvidenceIntegrity``), whether the upstream inputs that are compiled
or run are the bytes that were evaluated (``upstreamSourceApplicability``), whether the documents an interpretation
rests on are the bytes that were read (``documentationCorrespondence``), whether the records were reproduced and when
(``reproductionStatus``), and what follows (``recommendedDisposition``). An input that is unknown, unreadable or not
covered by the inventory never gives an affirmative answer. The function reads no file and no store: it is a pure
function of its arguments, so a report can be recomputed from what it holds.
"""

from __future__ import annotations

import copy
import hashlib
import re
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from walletwall_quantum.vreg.records import record_text

from . import SCHEMA, observe
from .sol import resolve
from .store import GitStore

TOOL = {"name": "walletwall_quantum.gec", "version": "1"}
REPRODUCTIONS = ("REPRODUCED", "PREVIOUSLY_REPRODUCED")
A, B, C, D, E = (
    "historicalEvidenceIntegrity",
    "upstreamSourceApplicability",
    "documentationCorrespondence",
    "reproductionStatus",
    "recommendedDisposition",
)
SOURCE = ("executable", "compilation")
DOCUMENTARY = "documentary"
CATEGORIES = (*SOURCE, DOCUMENTARY)
DIFFERENT = ("CHANGED", "MISSING", "MOVED")
UNKNOWN = ("UNREADABLE", "UNKNOWN")
METADATA = "solidity-metadata-commits-to-the-source-text"
MEASURED = "measurement-record"  # parsed by the harness and compared with what it measures
CODE_KINDS = ("contract-source", "helper-bytecode")  # the kinds whose bytes become deployed code


class EvaluationError(Exception):
    pass


def report_text(report: Mapping[str, Any]) -> str:
    """The bytes of a report: number-free JSON, keys sorted, ASCII, one line feed at the end."""
    return record_text(report)


def inventory_sha512(inventory: Mapping[str, Any]) -> str:
    return hashlib.sha512(record_text(inventory).encode("ascii")).hexdigest()


def study(report: Mapping[str, Any], sid: str) -> dict[str, Any]:
    for s in report["studies"]:
        if s["id"] == sid:
            return s  # type: ignore[no-any-return]
    raise EvaluationError(f"no study {sid} in the report")


def _blocked(observation: Mapping[str, Any]) -> str | None:
    target = observation["target"]
    if not target["available"]:
        return "target-revision-unavailable"
    return "revision-moved-during-the-evaluation" if target["moved"] else None


def _status(e: Mapping[str, Any], observation: Mapping[str, Any], blocked: str | None) -> str:
    here = None if blocked else observation["entries"].get(e["path"])
    if here is None:
        return "UNKNOWN"
    if not here["present"]:
        return "MOVED" if here.get("movedTo") else "MISSING"
    if here.get("sha512") is None:
        return "UNREADABLE"
    return "IDENTICAL" if here["sha512"] == e["sha512"] else "CHANGED"


def _pinned(e: Mapping[str, Any], observation: Mapping[str, Any]) -> str:
    """What stands against the recorded digest at the pinned commit: nothing (an empty text), a commit the store does
    not hold, no such file there, an object there that cannot be read, or another digest. Whatever cannot be seen is
    named and never passed over: an answer must not be more affirmative with something withheld than with it present."""
    pin = observation["pinned"].get(e["commit"])
    if pin is None or not pin["available"]:
        return "UNAVAILABLE"
    rec = pin["files"].get(e["path"])
    if rec is None or not rec["present"]:
        return "MISSING"
    if rec.get("sha512") is None:
        # the commit is held and names an object here that the store lacks, or that is not a file: whether the recorded
        # digest is that object's cannot be seen, and it is not assumed
        return "UNREADABLE"
    return "" if rec["sha512"] == e["sha512"] else "MISMATCH"


def _class(e: Mapping[str, Any], status: str, observation: Mapping[str, Any]) -> str:
    if status == "MISSING":
        relation = (observation["pinned"].get(e["commit"]) or {}).get("relation")
        if relation == "pinned-descends-from-target":
            return "absent-at-an-earlier-revision"
        # removed is said only of a target that descends from the pinned commit; on another line of history, or where
        # the relation is not known, the file is absent and nothing says it was taken away
        return "removed" if relation == "target-descends-from-pinned" else "absent"
    if status == "MOVED":
        return "moved"
    if e["kind"] != "contract-source":
        return str(e["kind"])
    before = observation["sources"].get(e["sha512"])
    after = observation["sources"].get(observation["entries"][e["path"]]["sha512"])
    if before is None or after is None:
        return "contract-source"
    return "contract-source-comments-or-spacing-only" if before["codeSha512"] == after["codeSha512"] else "contract-source-code"


def _worst(statuses: Sequence[str], pins: Sequence[str], changed: str, same: str) -> str:
    if not statuses:
        return "NOT_APPLICABLE"
    if any(s in UNKNOWN for s in statuses) or any(pins):
        return "INDETERMINATE"
    return changed if any(s in DIFFERENT for s in statuses) else same


def _assess(s: Mapping[str, Any], inventory: Mapping[str, Any], observation: Mapping[str, Any], blocked: str | None) -> dict[str, Any]:
    """What the observation says of one study's own entries, before any other study is considered."""
    entries = s["upstream"]["entries"]
    rows = [{**e, "status": _status(e, observation, blocked), "pinned": _pinned(e, observation)} for e in entries]
    covered = {(e["commit"], e["path"]) for e in entries}
    uncovered = []
    unread = []
    for e in rows:
        if not e["path"].endswith(".sol"):
            continue
        src = observation["sources"].get(e["sha512"])
        if src is None:
            # the recorded bytes were read nowhere, so what they import is not known; an answer that would otherwise be
            # affirmative rests on it
            if e["status"] == "IDENTICAL":
                unread.append(e["path"])
            continue
        for spec in src["imports"]:
            path = resolve(e["path"], spec, inventory.get("importRemappings", {}))
            if path is None or (e["commit"], path) not in covered:
                uncovered.append({"importer": e["path"], "import": spec, "resolved": path})
    known = {u["id"] for u in s["upstream"]["units"]}
    astray = any(e["unit"] not in known for e in entries) or any(
        d not in known for u in s["upstream"]["units"] for d in u.get("dependsOn", [])
    )
    gap = bool(uncovered) or astray or any(e["category"] not in CATEGORIES for e in entries)
    incomplete = gap or bool(unread)
    units = []
    for u in s["upstream"]["units"]:
        mine = [r for r in rows if r["unit"] == u["id"]]
        src = [r for r in mine if r["category"] in SOURCE]
        doc = [r for r in mine if r["category"] == DOCUMENTARY]
        source = _worst([r["status"] for r in src], [r["pinned"] for r in src], "CHANGED", "IDENTICAL")
        if incomplete and source == "IDENTICAL":
            source = "INDETERMINATE"  # no unit of a study whose inputs are not all known is called identical
        units.append(
            {
                "id": u["id"],
                "kind": u["kind"],
                "directory": u["directory"],
                "dependsOn": list(u.get("dependsOn", [])),
                "sourceIdentity": source,
                "documents": _worst([r["status"] for r in doc], [r["pinned"] for r in doc], "CHANGED", "CURRENT"),
                "sourcePaths": sorted({r["path"] for r in src}),
                "documentPaths": sorted({r["path"] for r in doc}),
                "different": sorted(r["path"] for r in mine if r["status"] in DIFFERENT),
                "sameTree": _same_tree(u, mine, observation),
            }
        )
    return {"rows": rows, "units": units, "uncovered": uncovered, "unread": sorted(unread), "gap": gap, "incomplete": incomplete}


def _same_tree(u: Mapping[str, Any], rows: Sequence[Mapping[str, Any]], observation: Mapping[str, Any]) -> bool | None:
    """Whether the unit's directory is the same tree object at the pinned commit and at the target (None: not known)."""
    commits = {r["commit"] for r in rows}
    here = observation["trees"].get(u["directory"])
    if len(commits) != 1 or here is None:
        return None
    pin = observation["pinned"].get(next(iter(commits)))
    there = pin["trees"].get(u["directory"]) if pin and pin["available"] else None
    return None if there is None else there == here


def _dimension(value: str, reasons: Sequence[str], evidence: Sequence[Any] = ()) -> dict[str, Any]:
    return {"value": value, "reasons": list(reasons), "evidence": list(evidence)}


def _source_dimension(a: Mapping[str, Any], blocked: str | None) -> dict[str, Any]:
    src = [r for r in a["rows"] if r["category"] in SOURCE]
    if blocked:
        return _dimension("INDETERMINATE", [blocked])
    if not src:
        # a study with nothing compiled or run on record is not one whose sources can be called identical
        return _dimension("INDETERMINATE", ["no-source-input-recorded"])
    reasons = ["incomplete-inventory"] if a["gap"] else []
    reasons += ["imports-of-a-recorded-source-were-not-read"] if a["unread"] else []
    reasons += ["pinned-commit-not-in-the-store"] if any(r["pinned"] == "UNAVAILABLE" for r in src) else []
    reasons += ["recorded-digest-is-not-the-pinned-source"] if any(r["pinned"] == "MISMATCH" for r in src) else []
    reasons += ["pinned-source-missing"] if any(r["pinned"] == "MISSING" for r in src) else []
    reasons += ["pinned-source-unreadable"] if any(r["pinned"] == "UNREADABLE" for r in src) else []
    reasons += ["target-object-unreadable"] if any(r["status"] in UNKNOWN for r in src) else []
    if reasons:
        return _dimension("INDETERMINATE", reasons)
    different = sorted(r["path"] for r in src if r["status"] in DIFFERENT)
    if different:
        return _dimension("CHANGED", ["recorded-inputs-differ-at-the-target"], different)
    return _dimension("IDENTICAL", ["every-recorded-input-has-its-recorded-digest"], [f"{len(src)} inputs compared by SHA-512"])


def _statements(s: Mapping[str, Any], observation: Mapping[str, Any]) -> list[dict[str, Any]]:
    out = []
    for q in s.get("statements", []):
        found = observation["statements"].get(q["path"], {}).get(q["text"])
        out.append(
            {
                "id": q["id"],
                "path": q["path"],
                "recordedAbsent": q["absent"],
                "found": found,
                "asRecorded": found is not None and found != q["absent"],
            }
        )
    return out


def _document_dimension(a: Mapping[str, Any], statements: Sequence[Mapping[str, Any]], blocked: str | None) -> dict[str, Any]:
    doc = [r for r in a["rows"] if r["category"] == DOCUMENTARY]
    if blocked:
        return _dimension("INDETERMINATE", [blocked])
    reasons = ["incomplete-inventory"] if any(r["category"] not in CATEGORIES for r in a["rows"]) else []
    reasons += ["pinned-commit-not-in-the-store"] if any(r["pinned"] == "UNAVAILABLE" for r in doc) else []
    reasons += ["recorded-digest-is-not-the-pinned-source"] if any(r["pinned"] == "MISMATCH" for r in doc) else []
    reasons += ["pinned-source-missing"] if any(r["pinned"] == "MISSING" for r in doc) else []
    reasons += ["pinned-source-unreadable"] if any(r["pinned"] == "UNREADABLE" for r in doc) else []
    reasons += ["target-object-unreadable"] if any(r["status"] in UNKNOWN for r in doc) else []
    if reasons:
        return _dimension("INDETERMINATE", reasons)
    different = sorted(r["path"] for r in doc if r["status"] in DIFFERENT)
    reasons = ["recorded-documents-differ-at-the-target"] if different else []
    reasons += ["quotations-no-longer-as-recorded"] if any(not q["asRecorded"] for q in statements) else []
    if reasons:
        return _dimension("CHANGED", reasons, different)
    if not doc:
        return _dimension("CURRENT", ["no-document-on-record"])
    return _dimension("CURRENT", ["every-recorded-document-has-its-recorded-digest"], [f"{len(doc)} documents compared by SHA-512"])


def _integrity_dimension(result: Mapping[str, Any] | None) -> dict[str, Any]:
    """VERIFIED is never taken on a result's word: it needs at least one check, and every check must hold."""
    if result is None or result.get("status") not in ("VERIFIED", "FAILED", "UNAVAILABLE"):
        return _dimension("UNAVAILABLE", ["no-integrity-result"])
    checks = result.get("checks") or []
    failed = [c["id"] for c in checks if c.get("holds") is not True]
    if result["status"] != "VERIFIED":
        return _dimension(result["status"], failed or ["the-sealed-package-does-not-verify"])
    if not checks:
        return _dimension("UNAVAILABLE", ["no-check-was-made"])
    if failed:
        return _dimension("FAILED", failed)
    return _dimension("VERIFIED", ["the-sealed-package-verifies-against-its-recorded-identities"], [f"{len(checks)} checks hold"])


def _reproduction_dimension(s: Mapping[str, Any], execution: Mapping[str, Any] | None, inventory: Mapping[str, Any]) -> dict[str, Any]:
    """A run record handed to the evaluation counts only when it names this sealed package and the harness set the
    inventory lists, and covers every record a run writes; the checker runs nothing itself and cannot know more of a
    run than its record says. Without one, the sealed records of earlier reproductions speak."""
    run = (execution or {}).get("studies", {}).get(s["id"])
    if run is not None:
        harness = inventory.get("harness", {}).get("setSha512")
        expected = inventory.get("runRecords")
        if not harness or not expected:
            # nothing says which harness a run must be by, or which records it must write: no record can be accepted
            return _dimension("UNAVAILABLE", ["the-inventory-does-not-say-what-a-run-is"])
        if (execution or {}).get("harnessSetSha512") != harness:
            return _dimension("UNAVAILABLE", ["run-record-names-another-harness"])
        if run.get("sealedPackageIdentity") != s["package"]["identity"]:
            return _dimension("UNAVAILABLE", ["run-record-is-not-of-this-sealed-package"])
        records = run.get("records") or []
        if not records:
            return _dimension("UNAVAILABLE", ["run-record-has-no-records"])
        if [r.get("record") for r in records] != list(expected):
            return _dimension("UNAVAILABLE", ["run-record-does-not-cover-what-a-run-writes"])
        if all(r.get("identical") is True for r in records):
            return _dimension(
                "REPRODUCED", ["run-record-supplied-and-identical-to-the-sealed-records"], [f"{len(records)} records compared"]
            )
        differing = [r.get("record") for r in records if r.get("identical") is not True]
        return _dimension("FAILED", ["run-record-supplied-differs-from-the-sealed-records"], differing)
    sealed = s.get("historical", {}).get("reproductions")
    if sealed is None:
        return _dimension("UNAVAILABLE", ["reproduction-records-unreadable"])
    if not sealed:
        return _dimension("NOT_RUN", ["no-reproduction-on-record"])
    if all(r.get("allIdentical") is True and r.get("namesThisPackage") is True for r in sealed):
        return _dimension("PREVIOUSLY_REPRODUCED", ["sealed-reproduction-on-record"], [f"{r['kind']} in {r['package']}" for r in sealed])
    return _dimension(
        "FAILED",
        ["a-sealed-reproduction-differs"],
        [r["package"] for r in sealed if r.get("allIdentical") is not True or r.get("namesThisPackage") is not True],
    )


def _followers(sid: str, studies: Sequence[Mapping[str, Any]], accept: Callable[[str], bool] | None = None) -> list[str]:
    """The studies that name this one as the study they follow, directly or through another, in inventory order. With
    ``accept``, a study counts, and a chain passes through it, only if it is accepted."""
    found: set[str] = set()
    grew = True
    while grew:
        grew = False
        for t in studies:
            named = t.get("historical", {}).get("follows") in ({sid} | found)
            if t["id"] not in found and named and (accept is None or accept(t["id"])):
                found.add(t["id"])
                grew = True
    return [t["id"] for t in studies if t["id"] in found]


def _established(
    sid: str,
    inventory: Mapping[str, Any],
    assessed: Mapping[str, Mapping[str, Any]],
    integrity: Mapping[str, Any],
    execution: Mapping[str, Any] | None,
) -> bool:
    """Whether a study can stand in for another: its own sealed evidence verifies, its own inventory is complete, and
    its own records were reproduced. A study that is itself in question supersedes nothing."""
    s = next(x for x in inventory["studies"] if x["id"] == sid)
    return (
        _integrity_dimension(integrity.get(sid))["value"] == "VERIFIED"
        and not assessed[sid]["incomplete"]
        and _reproduction_dimension(s, execution, inventory)["value"] in REPRODUCTIONS
    )


def _unit(a: Mapping[str, Any], directory: str) -> Mapping[str, Any] | None:
    return next((u for u in a["units"] if u["directory"] == directory), None)


def _remeasured(unit: Mapping[str, Any], mine: Mapping[str, Any], theirs: Mapping[str, Any]) -> bool:
    """A follower measured a unit's sources again when, for the unit and for each unit it depends on, the follower
    pins a unit of the same directory that holds every source this study pins there and whose sources are the
    target's bytes. Documents are a separate matter, settled path by path."""
    needed = [unit, *(u for u in mine["units"] if u["id"] in unit["dependsOn"])]
    for u in needed:
        t = _measured_at_the_target(theirs, u["directory"])
        if t is None or not set(u["sourcePaths"]) <= set(t["sourcePaths"]):
            return False
    return True


def _measured_at_the_target(theirs: Mapping[str, Any], directory: str) -> Mapping[str, Any] | None:
    """A follower's unit of a directory, when what the follower measured there is what the target holds: the unit's own
    sources and the sources of every unit the follower's unit calls are the target's bytes. None otherwise."""
    t = _unit(theirs, directory)
    if t is None or t["sourceIdentity"] != "IDENTICAL":
        return None
    if any(d["sourceIdentity"] != "IDENTICAL" for d in theirs["units"] if d["id"] in t["dependsOn"]):
        return None
    return t


def _held(a: Mapping[str, Any]) -> set[str]:
    """The paths a study pins with the bytes the target holds, leaving out a row that is itself in doubt (a recorded
    digest that is not its pinned file's, or a pinned file that is missing or cannot be read)."""
    return {r["path"] for r in a["rows"] if r["status"] == "IDENTICAL" and not r["pinned"]}


def _changes_of(a: Mapping[str, Any], observation: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Every recorded input of a study that is not the recorded bytes at the target, in path order."""
    changes = []
    for r in a["rows"]:
        if r["status"] in DIFFERENT:
            here = observation["entries"][r["path"]]
            row = {
                "path": r["path"],
                "unit": r["unit"],
                "commit": r["commit"],
                "category": r["category"],
                "kind": r["kind"],
                "status": r["status"],
                "class": _class(r, r["status"], observation),
                "recordedSha512": r["sha512"],
                "targetSha512": here.get("sha512"),
            }
            if r["status"] == "MOVED":
                row["movedTo"] = list(here["movedTo"])
            changes.append(row)
    changes.sort(key=lambda c: (c["path"], c["commit"]))
    return changes


def _conclude(
    s: Mapping[str, Any],
    assessed: Mapping[str, Mapping[str, Any]],
    inventory: Mapping[str, Any],
    observation: Mapping[str, Any],
    integrity: Mapping[str, Any],
    execution: Mapping[str, Any] | None,
    comparisons: Mapping[str, Any],
    blocked: str | None,
) -> dict[str, Any]:
    a = assessed[s["id"]]
    units = {u["id"]: u for u in a["units"]}
    statements = _statements(s, observation) if not blocked else []
    evidence = _integrity_dimension(integrity.get(s["id"]))
    verified = evidence["value"] == "VERIFIED"
    dims = {
        A: evidence,
        B: _source_dimension(a, blocked),
        C: _document_dimension(a, statements, blocked),
        # a reproduction is of the sealed records: when those do not verify, none can be counted
        D: _reproduction_dimension(s, execution, inventory)
        if verified
        else _dimension("UNAVAILABLE", ["the-sealed-records-are-not-verified"]),
    }
    # a study stands for something only when its own evidence verifies and its own records were reproduced
    established = verified and dims[D]["value"] in REPRODUCTIONS
    changes = [] if blocked else _changes_of(a, observation)
    # what has to be measured again: a unit whose own inputs changed, and a unit that calls one
    own = [u["id"] for u in a["units"] if u["sourceIdentity"] == "CHANGED"]
    scope = sorted(set(own) | {u["id"] for u in a["units"] if any(d in own for d in u["dependsOn"])})
    # a follower that is itself established may have measured a unit's sources again, or read a document again
    followers = _followers(s["id"], inventory["studies"], lambda f: _established(f, inventory, assessed, integrity, execution))
    remeasured: dict[str, str] = {}
    reread: dict[str, str] = {}
    for follower in reversed(followers):
        theirs = assessed[follower]
        held = _held(theirs)
        remeasured.update({uid: follower for uid in scope if _remeasured(units[uid], a, theirs)})
        for c in changes:
            if c["category"] != DOCUMENTARY or c["path"] not in held:
                continue
            # a measurement record is compared with what a run measures: only a follower that measured that unit as it
            # is at the target made the comparison again
            if c["kind"] == MEASURED:
                mine = units.get(c["unit"])  # an entry may name a unit the study does not have: it settles nothing
                if mine is None or _measured_at_the_target(theirs, mine["directory"]) is None:
                    continue
            reread[c["path"]] = follower
    open_scope = [u for u in scope if u not in remeasured]
    lost = [c for c in changes if (c["unit"] not in remeasured if c["category"] in SOURCE else c["path"] not in reread)]
    open_documents = sorted({c["path"] for c in lost if c["category"] == DOCUMENTARY and c["kind"] != MEASURED})
    compared = sorted({c["path"] for c in lost if c["kind"] == MEASURED})
    unit_of = {r["path"]: r["unit"] for r in a["rows"]}
    quotations = [
        q["id"] for q in statements if not q["asRecorded"] and q["path"] not in reread and unit_of.get(q["path"]) not in remeasured
    ]
    notes, added_documents = _notes(a, assessed, comparisons, followers)
    closures = [u["id"] for u in a["units"] if u["kind"] == "closure"]
    whole = bool(open_scope) and all(c in open_scope for c in closures)
    if not verified:
        disposition = _dimension("MANUAL_REVIEW", ["historical-evidence-not-verified"])
    elif blocked:
        disposition = _dimension("MANUAL_REVIEW", [blocked])
    elif "INDETERMINATE" in (dims[B]["value"], dims[C]["value"]):
        disposition = _dimension("MANUAL_REVIEW", ["a-dimension-is-indeterminate"])
    elif dims[D]["value"] == "FAILED":
        disposition = _dimension("MANUAL_REVIEW", ["reproduction-failed"])
    elif dims[D]["value"] == "UNAVAILABLE":
        disposition = _dimension("MANUAL_REVIEW", ["reproduction-records-unavailable"])
    elif any(c["status"] == "MISSING" for c in lost):
        missing = [c for c in lost if c["status"] == "MISSING"]
        earlier = all(c["class"] == "absent-at-an-earlier-revision" for c in missing)
        reason = "recorded-input-absent-at-an-earlier-revision" if earlier else "recorded-input-missing-at-the-target"
        disposition = _dimension("MANUAL_REVIEW", [reason], [c["path"] for c in missing])
    elif any(c["status"] == "MOVED" for c in lost):
        disposition = _dimension("MANUAL_REVIEW", ["recorded-input-moved"], [c["path"] for c in lost if c["status"] == "MOVED"])
    elif open_scope:
        disposition = _dimension(
            "FULL_REVALIDATION" if whole else "TARGETED_REVALIDATION", ["executable-or-compilation-inputs-changed"], open_scope
        )
    elif dims[D]["value"] == "NOT_RUN":
        disposition = _dimension("TARGETED_REVALIDATION", ["no-reproduction-on-record"])
    elif compared:
        # the harness parses these records and compares what it measures with them: the comparison has to be made again
        disposition = _dimension("TARGETED_REVALIDATION", ["a-recorded-measurement-the-study-compares-with-changed"], compared)
    elif open_documents or added_documents or quotations:
        reasons = ["recorded-documents-changed"] if open_documents else []
        reasons += ["documents-added-beside-the-documents-read"] if added_documents else []
        reasons += ["quotations-no-longer-as-recorded"] if quotations else []
        disposition = _dimension("DOCUMENTATION_REVIEW", reasons, [*open_documents, *added_documents, *quotations])
    elif remeasured or reread:
        again = sorted(set(remeasured.values()) | set(reread.values()))
        disposition = _dimension("NO_ACTION", ["changed-inputs-measured-by-a-study-that-follows-this-one"], again)
    else:
        disposition = _dimension("NO_ACTION", ["nothing-this-study-depends-on-changed"])
    dims[E] = disposition
    if not established or "INDETERMINATE" in (dims[B]["value"], dims[C]["value"]):
        # nothing is said to apply on evidence that does not verify or was not reproduced, or while an input is unknown
        standing = "INDETERMINATE"
    elif dims[B]["value"] == "IDENTICAL":
        standing = "APPLICABLE"
    elif not open_scope:
        # every unit whose inputs changed, and every unit that calls one, was measured again by a follower
        standing = "SUPERSEDED"
    else:
        standing = "NOT_APPLICABLE" if whole else "PARTLY_APPLICABLE"
    still_open = set(open_documents) | set(compared)
    return {
        "id": s["id"],
        "dimensions": dims,
        "standing": standing,
        "units": [_unit_result(u, a, own, remeasured, changes, still_open, established) for u in a["units"]],
        "changes": changes,
        "revalidationScope": open_scope,
        "comparisonScope": sorted({unit_of[p] for p in compared}),
        "remeasuredBy": remeasured,
        "rereadBy": reread,
        "documentsOpen": sorted(still_open),
        "statements": statements,
        "uncovered": a["uncovered"],
        "notes": notes,
    }


def _unit_result(
    u: Mapping[str, Any],
    a: Mapping[str, Any],
    own: Sequence[str],
    remeasured: Mapping[str, str],
    changes: Sequence[Mapping[str, Any]],
    still_open: set[str],
    trusted: bool,
) -> dict[str, Any]:
    source = u["sourceIdentity"]
    upstream = [d for d in u["dependsOn"] if d in own]
    unknown = [d for d in u["dependsOn"] if any(x["id"] == d and x["sourceIdentity"] == "INDETERMINATE" for x in a["units"])]
    mine = [c for c in changes if c["unit"] == u["id"]]
    # only a changed contract or helper is expected to give other code; a changed configuration or record, or a file
    # that is gone, predicts nothing about the artifact
    code = any(c["status"] == "CHANGED" and c["kind"] in CODE_KINDS for c in mine)
    reasons = [f"depends-on-a-changed-unit:{d}" for d in upstream]
    if any(c["status"] == "CHANGED" and c["kind"] == "contract-source" for c in mine):
        reasons.append(METADATA)
    if source == "CHANGED" and not code:
        reasons.append("no-code-input-changed:the-artifact-is-not-predicted")
    if source == "NOT_APPLICABLE":
        artifact = behaviour = "NOT_APPLICABLE"
    elif source == "INDETERMINATE":
        artifact = behaviour = "UNKNOWN"
    else:
        artifact = "EXPECTED_IDENTICAL" if source == "IDENTICAL" else "EXPECTED_DIFFERENT" if code else "UNKNOWN"
        if unknown or not trusted:
            behaviour = "UNKNOWN"
        else:
            behaviour = "OBSERVED_ON_IDENTICAL_INPUTS" if source == "IDENTICAL" and not upstream else "NOT_OBSERVED_FOR_THESE_INPUTS"
    return {
        "id": u["id"],
        "kind": u["kind"],
        "directory": u["directory"],
        "sourceIdentity": source,
        "artifactIdentity": artifact,
        "behaviour": behaviour,
        "documents": u["documents"],
        "sameTree": u["sameTree"],
        "different": u["different"],
        "remeasuredBy": remeasured.get(u["id"]),
        "documentsOpen": sorted(c["path"] for c in mine if c["path"] in still_open),
        "reasons": reasons,
    }


def _notes(
    a: Mapping[str, Any],
    assessed: Mapping[str, Mapping[str, Any]],
    comparisons: Mapping[str, Any],
    followers: Sequence[str],
) -> tuple[list[str], list[str]]:
    """Files added since the pinned commit inside one of the study's unit directories: a contract beside the ones
    measured, or a document beside the ones read. A document that a follower pins, with the bytes it has at the target,
    is not one this study still has to be read against."""
    pinned_there = {path for f in followers for path in _held(assessed[f])}
    notes: set[str] = set()
    documents: set[str] = set()
    for u in a["units"]:
        commits = {r["commit"] for r in a["rows"] if r["unit"] == u["id"]}
        has_source = any(r["unit"] == u["id"] and r["category"] in SOURCE for r in a["rows"])
        has_documents = any(r["unit"] == u["id"] and r["category"] == DOCUMENTARY for r in a["rows"])
        for commit in sorted(commits):
            for ch in comparisons.get(commit, {}).get("changes") or []:
                if ch["status"] != "A" or not ch["path"].startswith(u["directory"] + "/"):
                    continue
                if ch["class"] == "contract-source" and has_source:
                    notes.add(f"source-added-beside-a-unit:{ch['path']}")
                if ch["class"] == "documentation" and has_documents and ch["path"] not in pinned_there:
                    notes.add(f"document-added-beside-a-unit:{ch['path']}")
                    documents.add(ch["path"])
    return sorted(notes), sorted(documents)


def _comparisons(inventory: Mapping[str, Any], observation: Mapping[str, Any]) -> dict[str, Any]:
    """Every path that differs between a pinned commit and the target, with what kind of file it is, which studies
    pin it at that commit, and which unit directories it lies in."""
    rules = [(re.compile(r["pattern"]), r["class"]) for r in inventory.get("changeRules", [])]
    directories = sorted({(u["directory"], u["id"]) for s in inventory["studies"] for u in s["upstream"]["units"]})
    out: dict[str, Any] = {}
    for commit, pin in sorted(observation["pinned"].items()):
        if not pin["available"]:
            out[commit] = {"pinnedAvailable": False, "relation": "unknown", "sameTree": None, "changes": None}
            continue
        changes = []
        for ch in pin["changes"]:
            pinning = [
                s["id"]
                for s in inventory["studies"]
                if any(e["commit"] == commit and e["path"] == ch["path"] for e in s["upstream"]["entries"])
            ]
            changes.append(
                {
                    "path": ch["path"],
                    "status": ch["status"],
                    "class": next((name for rx, name in rules if rx.search(ch["path"])), "other"),
                    "relation": "recorded-input" if pinning else "outside-every-dependency-set",
                    "studies": pinning,
                    "beside": sorted({uid for d, uid in directories if ch["path"].startswith(d + "/")}),
                }
            )
        out[commit] = {"pinnedAvailable": True, "relation": pin["relation"], "sameTree": pin["sameTree"], "changes": changes}
    return out


def _matrix(
    inventory: Mapping[str, Any],
    results: Sequence[Mapping[str, Any]],
    assessed: Mapping[str, Mapping[str, Any]],
    established: Sequence[str],
) -> list[dict[str, Any]]:
    """One row for each input that differs at the target for some study evaluated. A path can be pinned with other
    bytes by different studies, so what a row says of a pin (its status and class) is said per recorded digest."""
    studies = inventory["studies"]
    order = [s["id"] for s in studies]
    by_id = {r["id"]: r for r in results}
    rows: dict[str, dict[str, Any]] = {}
    units: dict[str, dict[str, str]] = {}
    for res in results:
        for c in res["changes"]:
            row = rows.setdefault(
                c["path"],
                {
                    "path": c["path"],
                    "category": c["category"],
                    "kind": c["kind"],
                    "targetSha512": c["targetSha512"],
                    "recorded": [],
                    "directlyAffected": [],
                },
            )
            if res["id"] not in row["directlyAffected"]:
                row["directlyAffected"].append(res["id"])
            units.setdefault(c["path"], {})[res["id"]] = c["unit"]
            pin = next((p for p in row["recorded"] if (p["commit"], p["sha512"]) == (c["commit"], c["recordedSha512"])), None)
            if pin is None:
                pin = {"commit": c["commit"], "sha512": c["recordedSha512"], "status": c["status"], "class": c["class"], "studies": []}
                row["recorded"].append(pin)
            if res["id"] not in pin["studies"]:
                pin["studies"].append(res["id"])
    out = []
    for path in sorted(rows):
        row = rows[path]
        direct = row["directlyAffected"]
        # a study is named as having measured these bytes only if it is itself established and its own pin is not in doubt
        measured = [sid for sid in order if sid in established and path in _held(assessed[sid])]
        row["indirectlyAffected"] = [sid for sid in order if sid not in direct and any(sid in _followers(d, studies) for d in direct)]
        row["measuredAtTheTargetBy"] = measured
        row["evidenceRecords"] = list(inventory.get("recordsAffectedBy", {}).get(row["category"], []))
        # the least revalidation this input asks of each study: its own unit, where that unit is still open
        row["revalidation"] = {
            sid: [u for u in sorted({*by_id[sid]["revalidationScope"], *by_id[sid]["comparisonScope"]}) if u == units[path][sid]]
            for sid in direct
        }
        open_ones = [sid for sid in direct if by_id[sid]["dimensions"][E]["value"] != "NO_ACTION"]
        row["interpretation"] = (
            ["another-study-measured-these-bytes:whether-it-covers-this-studys-observations-is-a-research-judgment"]
            if measured and open_ones
            else []
        )
        out.append(row)
    return out


def _evidence_only(result: Mapping[str, Any] | None) -> dict[str, Any] | None:
    """The part of an integrity result an evaluation reads: the standing of the sealed evidence and its checks. What
    it says of the laboratory's present harness files is left out, so a report does not change when they do."""
    if result is None:
        return None
    return {"status": result.get("status"), "checks": copy.deepcopy(list(result.get("checks") or []))}


def evaluate(
    inventory: Mapping[str, Any],
    observation: Mapping[str, Any],
    integrity: Mapping[str, Any],
    execution: Mapping[str, Any] | None = None,
    only: Sequence[str] | None = None,
) -> dict[str, Any]:
    """The report for one target revision. ``only`` limits the studies reported; every study is still assessed, since
    whether one study was measured again depends on another."""
    studies = inventory["studies"]
    ids = [s["id"] for s in studies]
    for sid in only or []:
        if sid not in ids:
            raise EvaluationError(f"no study {sid} in the inventory")
    evidence = {sid: _evidence_only(integrity.get(sid)) for sid in ids}
    blocked = _blocked(observation)
    comparisons = {} if blocked else _comparisons(inventory, observation)
    assessed = {s["id"]: _assess(s, inventory, observation, blocked) for s in studies}
    results = [
        _conclude(s, assessed, inventory, observation, evidence, execution, comparisons, blocked)
        for s in studies
        if not only or s["id"] in only
    ]
    return {
        "schema": f"{SCHEMA}/report.v1",
        "tool": dict(TOOL),
        "inventory": {"sha512": inventory_sha512(inventory), "version": inventory["inventoryVersion"]},
        "comparison": {
            "direction": "from each study's pinned commit to the target commit",
            "digest": "SHA-512 of file bytes as Git stores them, against the digests the studies' pin locks record",
        },
        "target": copy.deepcopy(observation["target"]),
        "observation": copy.deepcopy(observation),
        "integrity": evidence,
        "execution": copy.deepcopy(execution),
        "comparisons": comparisons,
        "studies": results,
        "matrix": _matrix(
            inventory, results, assessed, [sid for sid in ids if _established(sid, inventory, assessed, evidence, execution)]
        ),
    }


def evidence_verifies(inventory: Mapping[str, Any], integrity: Mapping[str, Any]) -> bool:
    """Whether the sealed evidence of every study of the inventory verifies: each has a result, with checks, all holding."""
    return all(_integrity_dimension(integrity.get(s["id"]))["value"] == "VERIFIED" for s in inventory["studies"])


def verify_report(
    report: Mapping[str, Any], inventory: Mapping[str, Any], integrity: Mapping[str, Any], store: GitStore | None = None
) -> list[str]:
    """Why a report cannot be relied on now (an empty list: it can). Offline unless a store is given: the report is
    recomputed from the observation it holds; with a store, the observation is read again as well. The standing of
    every study's sealed evidence is compared, not only of the studies reported: what a report says of one study can
    rest on another."""
    if report.get("inventory", {}).get("sha512") != inventory_sha512(inventory):
        return ["stale:the-inventory-is-not-the-one-the-report-was-made-from"]
    if report.get("tool") != TOOL:
        return ["stale:the-report-was-made-by-another-version-of-the-tool"]
    ids = [s["id"] for s in report["studies"]]
    out = []
    then = report.get("integrity") or {}
    now = {s["id"]: _integrity_dimension(integrity.get(s["id"]))["value"] for s in inventory["studies"]}
    if any(_integrity_dimension(then.get(sid))["value"] != value for sid, value in now.items()):
        out.append("stale:the-historical-evidence-no-longer-verifies-as-the-report-states")
    everything = ids == [s["id"] for s in inventory["studies"]]
    again = evaluate(inventory, report["observation"], then, report.get("execution"), None if everything else ids)
    if report_text(again) != report_text(report):
        out.append("the-report-is-not-what-its-observation-gives")
    if store is not None:
        target = report["target"]
        seen = observe.observe(inventory, store, target["requested"])
        if seen["target"]["commit"] != target["commit"]:
            out.append("stale:the-name-asked-for-now-resolves-to-another-commit")
            seen = observe.observe(inventory, store, target["commit"] or target["requested"])
            seen["target"] = {**seen["target"], "requested": target["requested"]}
        if seen != report["observation"]:
            out.append("the-observation-is-not-what-the-store-holds")
    return out
