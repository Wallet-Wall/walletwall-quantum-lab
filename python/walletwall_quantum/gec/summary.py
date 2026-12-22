"""A report as text a person reads: the same content as the JSON, nothing added."""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping, Sequence
from typing import Any

from .evaluate import A, B, C, D, E

HEADS = {A: "Sealed evidence", B: "Upstream sources", C: "Documents", D: "Reproduction", E: "Disposition"}


def _table(head: Sequence[str], rows: Sequence[Sequence[str]]) -> list[str]:
    return ["| " + " | ".join(head) + " |", "|" + "|".join("---" for _ in head) + "|", *("| " + " | ".join(r) + " |" for r in rows), ""]


def _short(digest: str | None) -> str:
    return "none" if digest is None else digest[:12]


def render(report: Mapping[str, Any]) -> str:
    target = report["target"]
    out = [
        f"# Evidence applicability at {target['commit'] or 'an unavailable revision'}",
        "",
        f"- Revision asked for: `{target['requested']}`",
        f"- Commit: `{target['commit']}`, tree `{target['tree']}`",
        f"- Still the commit that name denotes after reading: {'no' if target['moved'] else 'yes' if target['available'] else 'not available'}",
        f"- Inventory SHA-512: `{report['inventory']['sha512']}` (version {report['inventory']['version']})",
        f"- Tool: {report['tool']['name']} version {report['tool']['version']}",
        f"- Direction: {report['comparison']['direction']}",
        "",
        "Each column is a separate answer. Reproduction is of a study's own records from its own pinned inputs; no",
        "experiment is run against the target by this tool.",
        "",
        "## Studies",
        "",
    ]
    rows = [[s["id"], *(s["dimensions"][k]["value"] for k in (A, B, C, D, E)), s["standing"]] for s in report["studies"]]
    out += _table(["Study", *(HEADS[k] for k in (A, B, C, D, E)), "Standing"], rows)
    for s in report["studies"]:
        out += [f"## {s['id']}", ""]
        for k in (A, B, C, D, E):
            dim = s["dimensions"][k]
            out.append(f"- {HEADS[k]}: **{dim['value']}** ({', '.join(dim['reasons'])})")
        if s["revalidationScope"]:
            out.append(f"- Least revalidation justified: {', '.join(s['revalidationScope'])}")
        for unit, by in sorted(s["remeasuredBy"].items()):
            out.append(f"- {unit} was measured again by {by}; this study remains an observation of the revision it pinned")
        for path, by in sorted(s["rereadBy"].items()):
            out.append(f"- `{path}` was read again by {by}")
        out += [f"- Still to be read against this study: `{p}`" for p in s["documentsOpen"]]
        out += [f"- Note: {n}" for n in s["notes"]]
        out += [f"- Quotation {q['id']} is no longer as recorded in {q['path']}" for q in s["statements"] if not q["asRecorded"]]
        out += [f"- Import not covered by the inventory: {u['importer']} imports {u['import']}" for u in s["uncovered"]]
        out.append("")
        units = [
            [
                u["id"],
                u["kind"],
                u["sourceIdentity"],
                u["artifactIdentity"],
                u["behaviour"],
                u["documents"],
                {True: "yes", False: "no", None: "not known"}[u["sameTree"]],
            ]
            for u in s["units"]
        ]
        out += _table(["Unit", "Kind", "Source identity", "Artifact identity", "Behaviour", "Documents", "Same tree"], units)
        if s["changes"]:
            changes = [
                [f"`{c['path']}`", c["class"], c["status"], _short(c["recordedSha512"]), _short(c["targetSha512"])] for c in s["changes"]
            ]
            out += _table(["Recorded input that differs", "Class", "Status", "Recorded SHA-512", "SHA-512 at the target"], changes)
    if report["matrix"]:
        out += ["## Inputs that differ, across studies", ""]
        rows = [
            [
                f"`{m['path']}`",
                ", ".join(sorted({p["class"] for p in m["recorded"]})),
                ", ".join(m["directlyAffected"]),
                ", ".join(m["indirectlyAffected"]) or "none",
                ", ".join(m["measuredAtTheTargetBy"]) or "none",
                "; ".join(f"{k}: {', '.join(v) or 'none'}" for k, v in sorted(m["revalidation"].items())),
            ]
            for m in report["matrix"]
        ]
        out += _table(
            ["Input", "Class", "Directly affected", "Indirectly affected", "Measured at the target by", "Revalidation scope"], rows
        )
    out += ["## What else differs between each pinned commit and the target", ""]
    rows = []
    for commit, comp in sorted(report["comparisons"].items()):
        if not comp["pinnedAvailable"]:
            rows.append([f"`{commit}`", "not in the store", "not known", "not known", "not known"])
            continue
        outside = [c for c in comp["changes"] if c["relation"] == "outside-every-dependency-set"]
        counts = Counter(c["class"] for c in outside)
        rows.append(
            [
                f"`{commit}`",
                comp["relation"],
                "yes" if comp["sameTree"] else "no",
                str(len(comp["changes"]) - len(outside)),
                ", ".join(f"{n} {k}" for k, n in sorted(counts.items())) or "none",
            ]
        )
    out += _table(["Pinned commit", "Relation", "Same tree", "Recorded inputs that differ", "Other paths that differ, by class"], rows)
    return "\n".join(out)
