"""A declared set of revisions: each is evaluated, and what the checker says is compared with what was declared.

The revisions are named by full commit identifier in a cases file, together with what every study is expected to be
at each of them. One observation per revision goes in (read from a store, or kept from an earlier reading); one
report per revision comes out, and a matrix of study by revision. Revisions whose content is the same at every path
the studies pin are grouped, which is how a moved branch is told from a changed implementation.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from . import SCHEMA
from .evaluate import TOOL, A, B, C, D, E, EvaluationError, evaluate, inventory_sha512


def _content(observation: Mapping[str, Any]) -> tuple[tuple[str, str | None], ...]:
    return tuple((path, rec.get("sha512") if rec["present"] else None) for path, rec in sorted(observation["entries"].items()))


def run(
    inventory: Mapping[str, Any],
    integrity: Mapping[str, Any],
    cases: Mapping[str, Any],
    observations: Mapping[str, Mapping[str, Any]],
    execution: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """The reports and the matrix for the declared revisions. ``matrix["expectations"]["allMet"]`` says whether every
    study at every revision is what the cases file declared."""
    reports: dict[str, Any] = {}
    revisions = []
    cells: dict[str, Any] = {}
    unmet = []
    classes: dict[tuple[tuple[str, str | None], ...], list[str]] = {}
    columns = list(cases["expectColumns"])
    for rev in cases["revisions"]:
        rid = rev["id"]
        obs = observations.get(rid)
        if obs is None:
            raise EvaluationError(f"no observation of revision {rid}")
        if obs["target"]["commit"] != rev["commit"]:
            raise EvaluationError(f"the observation of revision {rid} is of another commit")
        report = evaluate(inventory, obs, integrity, execution)
        reports[rid] = report
        revisions.append({**rev, "tree": obs["target"]["tree"], "parents": list(obs["target"]["parents"]), "trees": dict(obs["trees"])})
        classes.setdefault(_content(obs), []).append(rid)
        cells[rid] = {}
        for s in report["studies"]:
            values = {k: s["dimensions"][k]["value"] for k in (A, B, C, D, E)}
            cells[rid][s["id"]] = {
                "dimensions": values,
                "standing": s["standing"],
                "reasons": list(s["dimensions"][E]["reasons"]),
                "revalidationScope": list(s["revalidationScope"]),
                "remeasuredBy": dict(s["remeasuredBy"]),
                "rereadBy": dict(s["rereadBy"]),
                "different": sorted({c["path"] for c in s["changes"]}),
            }
            expected = cases["expect"].get(rid, {}).get(s["id"])
            if expected is None:
                unmet.append({"revision": rid, "study": s["id"], "column": "every column", "expected": None, "observed": "not declared"})
                continue
            observed = {**values, "standing": s["standing"]}
            for column, want in zip(columns, expected, strict=True):
                if observed[column] != want:
                    unmet.append({"revision": rid, "study": s["id"], "column": column, "expected": want, "observed": observed[column]})
    same = list(classes.values())
    as_declared = all(group in same for group in cases["sameContent"])
    return {
        "reports": reports,
        "matrix": {
            "schema": f"{SCHEMA}/matrix.v1",
            "tool": dict(TOOL),
            "inventory": {"sha512": inventory_sha512(inventory), "version": inventory["inventoryVersion"]},
            "revisions": revisions,
            "cells": cells,
            "sameContent": same,
            "expectations": {"columns": columns, "unmet": unmet, "sameContentAsDeclared": as_declared, "allMet": not unmet and as_declared},
            "notEvaluated": list(cases["notEvaluated"]),
        },
    }
