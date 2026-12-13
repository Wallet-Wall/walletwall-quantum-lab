"""Regression detection: one run's records against the sealed baseline, the replay check, the fixtures and the
defective controls. Pure and deterministic: everything it reads is a committed or sealed record, so the comparison
can be recomputed from the evidence package without an EVM.

Reference rule: a candidate is compared with the sealed baseline's observation of its lineage on the same input. The
comparison counts only if the harness reproduced the sealed baseline exactly (the baseline's own builds, run again in
this harness, give the sealed outcome and gas on every input); otherwise every comparison of that lineage is a
harness-induced failure. Inputs the sealed baseline does not hold (binding inputs added after it) are compared with
the replay in the same run.
"""

from __future__ import annotations

from collections import Counter
from fractions import Fraction
from typing import Any

from .baseline import Baseline
from .register import battery_class_check, evaluate, select_cases
from .taxonomy import ANSWERS, OBSERVATION_CLASSES, REGRESSION_CLASSES, classify, level

SCHEMA = "walletwall.quantum-lab/verifier-regression/comparison.v1"
NOT_AN_OBSERVATION = ("NOT_EXPRESSIBLE", "NO_VERDICT", "UNEXPECTED", "HARNESS_ERROR", "NOT_EXECUTED")
#: Outcomes of a call the harness measured; a key refused off chain has no gas and never enters cost figures.
MEASURED = ("ACCEPT", "REJECT", "REVERT")
BINDING_IDS_SEALED = ("BX-VALID", "BX-A-PLUS-1", "BX-T1-PLUS-1", "BX-TR-BIT", "BX-A-PLUS-Q", "BX-T1-PLUS-Q", "BX-TR-SUBST", "BX-TR-SUBST-B")


def decimal(x: Fraction, digits: int = 4) -> str:
    """A non-negative fraction as a decimal string with `digits` fraction digits, rounded half up."""
    if x < 0:
        raise ValueError("negative")
    scale = 10**digits
    q = (x.numerator * scale * 2 + x.denominator) // (2 * x.denominator)
    s = str(q).rjust(digits + 1, "0")
    return f"{s[:-digits]}.{s[-digits:]}"


def tolerance(text: str) -> Fraction:
    t = Fraction(text)
    if t < 0 or t >= 1:
        raise ValueError(f"a cost tolerance must be in [0, 1): {text}")
    return t


def case_regressions(expected: str, ref: dict[str, Any], cand: dict[str, Any], tol: Fraction) -> list[str]:
    """The regression classes one candidate observation shows against its reference on the same input."""
    rc = classify(expected, ref["outcome"])
    cc = classify(expected, cand["outcome"])
    out: list[str] = []
    if cc == "false-accept":
        out.append("FALSE_ACCEPTANCE")
    if cc == "false-reject":
        out.append("FALSE_REJECTION")
    if cc == "refused-valid" or (level(cand["outcome"]) == "refusal" and level(ref["outcome"]) == "answer"):
        out.append("INTERFACE_REFUSAL")
    if cc == "unsupported" and rc != "unsupported":
        out.append("UNSUPPORTED_INPUT")
    if cc == "no-verdict":
        out.append("NO_VERDICT")
    if cc in ("harness-failure", "not-executed"):
        out.append("HARNESS_INDUCED_FAILURE")
    if cand["outcome"] in MEASURED and ref["outcome"] in MEASURED:
        rg, cg = int(ref["gas"]), int(cand["gas"])
        if rg > 0 and Fraction(cg) > Fraction(rg) * (1 + tol):
            out.append("RESOURCE_COST_REGRESSION")
    return out


def _gas_stats(xs: list[int]) -> dict[str, str]:
    if not xs:
        return {"n": "0"}
    s = sorted(xs)
    return {"n": str(len(s)), "min": str(s[0]), "max": str(s[-1]), "mean": str((2 * sum(s) + len(s)) // (2 * len(s)))}


def _ratio_stats(pairs: list[tuple[int, int]]) -> dict[str, str]:
    """Candidate gas over reference gas, per case: min, median and max as 4-digit decimals."""
    rs = sorted(Fraction(c, r) for r, c in pairs if r > 0)
    if not rs:
        return {"n": "0"}
    mid = rs[len(rs) // 2] if len(rs) % 2 else (rs[len(rs) // 2 - 1] + rs[len(rs) // 2]) / 2
    return {"n": str(len(rs)), "min": decimal(rs[0]), "median": decimal(mid), "max": decimal(rs[-1])}


def _obs_map(rows: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for r in rows:
        if r["id"] in out:
            raise ValueError(f"duplicate observation of {r['id']}")
        out[r["id"]] = r
    return out


def compare_cases(
    cases: dict[str, dict[str, Any]],
    parameter_set: str,
    reference: dict[str, dict[str, Any]],
    candidate: dict[str, dict[str, Any]],
    tol: Fraction,
    reference_ok: bool,
) -> dict[str, Any]:
    """Every case of a parameter set: observation classes, regression classes, level changes and cost."""
    classes: Counter[str] = Counter()
    regressions: dict[str, list[str]] = {k: [] for k in REGRESSION_CLASSES}
    level_changes: list[dict[str, str]] = []
    cost: dict[str, list[tuple[int, int]]] = {"valid": [], "invalid": []}
    gas: dict[str, list[int]] = {"valid": [], "invalid": []}
    for cid in sorted(c for c in cases if cases[c]["parameterSet"] == parameter_set):
        exp = cases[cid]["expected"]
        cand = candidate.get(cid, {"outcome": "NOT_EXECUTED", "gas": "0"})
        ref = reference.get(cid, {"outcome": "NOT_EXECUTED", "gas": "0"})
        classes[classify(exp, cand["outcome"])] += 1
        found = case_regressions(exp, ref, cand, tol)
        if not reference_ok:
            found = sorted(set(found) | {"HARNESS_INDUCED_FAILURE"})
        for k in found:
            regressions[k].append(cid)
        if level(cand["outcome"]) != level(ref["outcome"]) and "none" not in (level(cand["outcome"]), level(ref["outcome"])):
            level_changes.append({"id": cid, "reference": ref["outcome"], "candidate": cand["outcome"]})
        if cand["outcome"] in MEASURED and ref["outcome"] in MEASURED:
            cost[exp].append((int(ref["gas"]), int(cand["gas"])))
            gas[exp].append(int(cand["gas"]))
    return {
        "classes": {k: str(classes[k]) for k in OBSERVATION_CLASSES if classes[k]},
        "regressions": regressions,
        "levelChanges": level_changes,
        "cost": {
            pop: {
                "candidateGas": _gas_stats(gas[pop]),
                "referenceGas": _gas_stats([r for r, _ in cost[pop]]),
                "ratio": _ratio_stats(cost[pop]),
                "increased": str(sum(1 for r, c in cost[pop] if c > r)),
                "largestIncrease": str(max((c - r for r, c in cost[pop] if c > r), default=0)),
            }
            for pop in ("valid", "invalid")
        },
    }


def _binding_reference(
    baseline: Baseline, replay_rows: dict[str, dict[str, Any]], ps: str, lineage: str, iid: str
) -> tuple[str, dict[str, Any] | None]:
    sealed = baseline.derived_row(iid, ps, lineage)
    if sealed is not None:
        return "sealed", sealed
    return "replay", replay_rows.get(iid)


def compare_binding(
    baseline: Baseline, ps: str, lineage: str, replay: dict[str, dict[str, Any]], cand: dict[str, dict[str, Any]], reference_ok: bool
) -> dict[str, Any]:
    """Binding inputs: the candidate's outcome against the reference's, input by input; a change is reported with its
    direction (stricter: an acceptance became a rejection or refusal; looser: the reverse; level: rejection and
    refusal swapped)."""
    rows = []
    changes: list[str] = []
    harness: list[str] = []
    unsupported: list[str] = []
    # every input the candidate or the replay ran: an input the replay ran and the candidate did not is not executed
    for iid in sorted((set(cand) | set(replay)) - {"NOBLE"}):
        c = cand.get(iid, {"outcome": "NOT_EXECUTED", "gas": "0"})
        source, r = _binding_reference(baseline, replay, ps, lineage, iid)
        row: dict[str, Any] = {"id": iid, "candidate": c["outcome"], "referenceSource": source}
        if r is None:
            row.update({"reference": "NOT_EXECUTED", "direction": "", "sameInputs": False})
            harness.append(iid)
            rows.append(row)
            continue
        same = r.get("keySha512") == c.get("keySha512") and r.get("signatureSha512") == c.get("signatureSha512")
        row.update({"reference": r["outcome"], "sameInputs": same})
        direction = ""
        if not same or not reference_ok:
            harness.append(iid)
        elif c["outcome"] == "NOT_EXPRESSIBLE":
            unsupported.append(iid)
        elif c["outcome"] in NOT_AN_OBSERVATION:
            harness.append(iid)
        elif c["outcome"] != r["outcome"]:
            if r["outcome"] == "ACCEPT":
                direction = "stricter"
            elif c["outcome"] == "ACCEPT":
                direction = "looser"
            else:
                direction = "level"
            changes.append(iid)
        row["direction"] = direction
        rows.append(row)
    return {"rows": rows, "changes": changes, "harness": harness, "unsupported": unsupported}


def replay_check(
    baseline: Baseline,
    subject: dict[str, Any],
    rows: dict[str, dict[str, Any]],
    binding: dict[str, dict[str, Any]],
    keys: list[dict[str, Any]],
    build: dict[str, Any] | None,
) -> dict[str, Any]:
    """Does this harness reproduce the sealed baseline? Outcome and gas on every case and binding input, and the same
    key argument bytes, for the baseline's own build."""
    lineage, ps = subject["lineage"], subject["parameterSet"]
    mismatches: list[dict[str, str]] = []
    n = 0
    for cid in sorted(c for c in baseline.cases if baseline.cases[c]["parameterSet"] == ps):
        n += 1
        sealed = baseline.outcome(cid, lineage)
        got = rows.get(cid)
        if sealed is None or got is None or sealed["outcome"] != got["outcome"] or str(sealed["gas"]) != str(got["gas"]):
            mismatches.append(
                {
                    "id": cid,
                    "sealed": f"{sealed and sealed['outcome']}/{sealed and sealed['gas']}",
                    "replay": f"{got and got['outcome']}/{got and got['gas']}",
                }
            )
    bind_mismatch: list[str] = []
    for iid in BINDING_IDS_SEALED:
        sealed_row = baseline.derived_row(iid, ps, lineage)
        got_row = binding.get(iid)
        if sealed_row is None or got_row is None:
            bind_mismatch.append(iid)
            continue
        for k in ("outcome", "gas", "keySha512", "signatureSha512"):
            if str(sealed_row[k]) != str(got_row[k]):
                bind_mismatch.append(iid)
                break
    key_mismatch: list[str] = []
    mine: dict[str, dict[str, Any]] = {k["pkSha512"]: k for k in keys if k["commit"] == subject["commit"] and k["js"] == subject["js"]}
    for pk_sha, rec in sorted(mine.items()):
        sealed_blob = baseline.key_blob_sha512(pk_sha, lineage)
        got_blob = rec.get("blobSha512") if rec.get("prepared") else None
        if sealed_blob != got_blob:
            key_mismatch.append(pk_sha[:32])
    sealed_deps = {d["id"]: d for d in baseline.environment.get("deployments", [])}
    runtime_equal = bool(build) and sealed_deps.get(lineage, {}).get("runtimeSha512") == (build or {}).get("runtimeSha512")
    return {
        "lineage": lineage,
        "cases": str(n),
        "caseMismatches": mismatches,
        "bindingMismatches": bind_mismatch,
        "keyMismatches": key_mismatch,
        "keys": str(len(mine)),
        "runtimeEqual": runtime_equal,
        "exact": not mismatches and not bind_mismatch and not key_mismatch and len(mine) > 0,
    }


def _decision(outcome: str | None) -> str | None:
    if outcome == "ACCEPT":
        return "accept"
    if outcome in ("REJECT", "REVERT", "KEY_REFUSED", "THROW"):
        return "not-accept"
    return None


def differential(
    baseline: Baseline, ps: str, cand: dict[str, dict[str, Any]], others: dict[str, dict[str, dict[str, Any]]]
) -> dict[str, Any]:
    """Accept or not, case by case, against every other implementation's sealed or replayed answer."""
    out: dict[str, Any] = {}
    comparators: dict[str, dict[str, str]] = {"noble": {}, "dilithium-py": {}}
    for cid, c in baseline.cases.items():
        if c["parameterSet"] != ps:
            continue
        comparators["dilithium-py"][cid] = c["dilithiumPy"]
        row = baseline.verdicts.get(cid, {})
        comparators["noble"][cid] = row.get("noble", "")
        for e, o in row.get("entries", {}).items():
            comparators.setdefault(f"sealed:{e}", {})[cid] = o["outcome"]
    for name, rows in others.items():
        comparators[name] = {k: v["outcome"] for k, v in rows.items()}
    for name in sorted(comparators):
        agree = disagree = 0
        disagreements: list[str] = []
        for cid in sorted(cand):
            a, b = _decision(cand[cid]["outcome"]), _decision(comparators[name].get(cid))
            if a is None or b is None:
                continue
            if a == b:
                agree += 1
            else:
                disagree += 1
                disagreements.append(cid)
        if agree or disagree:
            out[name] = {"agree": str(agree), "disagree": str(disagree), "disagreements": disagreements}
    return out


def boundary_summary(sweeps: list[dict[str, Any]], subject_id: str) -> dict[str, Any]:
    """Gas-boundary sweep of one subject: wrong verdicts at any stipend, and the least stipend that answers."""
    out = []
    wrong: list[str] = []
    unreadable: list[str] = []
    for s in sweeps:
        if s["subject"] != subject_id:
            continue
        exp = s["expected"]
        bad = []
        for smp in [s["least"], s["response"], *s["samples"]]:
            if smp["outcome"] == "UNEXPECTED":
                if s["id"] not in unreadable:
                    unreadable.append(s["id"])
            elif smp["outcome"] in ANSWERS and classify(exp, smp["outcome"]) in ("false-accept", "false-reject"):
                bad.append(f"{smp['stipend']}:{smp['outcome']}")
        counts = Counter(smp["outcome"] for smp in s["samples"])
        out.append(
            {
                "id": s["id"],
                "expected": exp,
                "fullOutcome": s["full"]["outcome"],
                "fullGas": str(s["full"]["gas"]),
                "leastStipend": str(s["least"]["stipend"]),
                "leastOutcome": s["least"]["outcome"],
                "responseStipend": str(s["response"]["stipend"]),
                "responseOutcome": s["response"]["outcome"],
                "samples": str(len(s["samples"])),
                "sampleOutcomes": {k: str(v) for k, v in sorted(counts.items())},
                "wrong": bad,
            }
        )
        if bad:
            wrong.append(s["id"])
    return {"cases": out, "wrong": wrong, "unreadable": unreadable}


def compare_run(
    suite: dict[str, Any],
    baseline: Baseline,
    run: dict[str, Any],
    register: dict[str, Any],
    register_sha512: str,
    input_digests: dict[str, str],
) -> dict[str, Any]:
    """The whole comparison record of one run."""
    tol = tolerance(suite["comparison"]["costTolerance"])
    env = run["environment"]
    if env["casesSha512"] != baseline.cases_sha512:
        raise ValueError("the run's case file is not the sealed baseline's (fullCasesSha512 differs)")
    obs = {sid: _obs_map(rows) for sid, rows in run["observations"]["subjects"].items()}
    bind_by: dict[str, dict[str, dict[str, Any]]] = {}
    for r in run["binding"]["rows"]:
        bind_by.setdefault(r["subject"], {})[r["id"]] = r
    builds = {d["id"]: d for d in env["deployments"]}
    subjects = {s["id"]: s for s in suite["subjects"]}
    keys = run["keys"]["keys"]

    replay: dict[str, Any] = {}
    replay_of: dict[str, str] = {}
    for s in suite["subjects"]:
        if s["role"] != "baseline-replay":
            continue
        replay[s["id"]] = replay_check(baseline, s, obs.get(s["id"], {}), bind_by.get(s["id"], {}), keys, builds.get(s["id"]))
        replay_of[s["lineage"]] = s["id"]

    reference_rows: dict[str, dict[str, dict[str, Any]]] = {}
    for lineage in suite["baseline"]["lineages"]:
        reference_rows[lineage] = {}
        for cid in baseline.cases:
            o = baseline.outcome(cid, lineage)
            if o is not None:
                reference_rows[lineage][cid] = o

    fixtures = register["fixtures"]
    sealed_entries = sorted({e for v in baseline.verdicts.values() for e in v["entries"]})

    def assess(subject: dict[str, Any], rows: dict[str, dict[str, Any]], brows: dict[str, dict[str, Any]]) -> dict[str, Any]:
        lineage, ps = subject["lineage"], subject["parameterSet"]
        ref_ok = bool(replay[replay_of[lineage]]["exact"])
        res = compare_cases(baseline.cases, ps, reference_rows[lineage], rows, tol, ref_ok)
        b = compare_binding(baseline, ps, lineage, bind_by.get(replay_of[lineage], {}), brows, ref_ok)
        for iid in b["changes"]:
            res["regressions"]["KEY_BINDING_CHANGE"].append(iid)
        for iid in b["harness"]:
            res["regressions"]["HARNESS_INDUCED_FAILURE"].append(iid)
        for iid in b["unsupported"]:
            res["regressions"]["UNSUPPORTED_INPUT"].append(iid)
        for k in ("FALSE_ACCEPTANCE", "FALSE_REJECTION"):
            for iid in sorted(brows):
                if iid == "NOBLE":
                    continue
                # a binding input's own expectation comes from the fixtures that name it
                for f in fixtures:
                    if iid in f["select"].get("binding", []):
                        out_ = brows[iid]["outcome"]
                        if k == "FALSE_ACCEPTANCE" and f["expect"] == "not-accepted" and out_ == "ACCEPT":
                            res["regressions"][k].append(iid)
                        if k == "FALSE_REJECTION" and f["expect"] == "accepted" and out_ == "REJECT":
                            res["regressions"][k].append(iid)
        for k in res["regressions"]:
            res["regressions"][k] = sorted(set(res["regressions"][k]))
        res["binding"] = b
        res["referenceReproduced"] = ref_ok
        # fixtures
        fx: dict[str, Any] = {}
        ref_bind = {
            r["id"]: (_binding_reference(baseline, bind_by.get(replay_of[lineage], {}), ps, lineage, r["id"])[1] or {}).get(
                "outcome", "NOT_EXECUTED"
            )
            for r in brows.values()
            if r["id"] != "NOBLE"
        }
        for f in fixtures:
            if f["family"] != suite["family"]:
                continue
            if "binding" in f["select"]:
                ids = f["select"]["binding"]
                expected = {i: ("valid" if f["expect"] == "accepted" else "invalid") for i in ids}
                observed = {i: brows[i]["outcome"] for i in ids if i in brows}
                fx[f["id"]] = evaluate(f, observed, expected, ref_bind)
            else:
                ids = [c for c in select_cases(f, baseline.cases) if baseline.cases[c]["parameterSet"] == ps]
                battery_class_check(f, ids, baseline.cases)
                expected = {i: baseline.cases[i]["expected"] for i in ids}
                observed = {i: rows[i]["outcome"] for i in ids if i in rows}
                fx[f["id"]] = evaluate(
                    f, observed, expected, {i: reference_rows[lineage].get(i, {}).get("outcome", "NOT_EXECUTED") for i in ids}
                )
        res["fixtures"] = fx
        found = [k for k in REGRESSION_CLASSES if res["regressions"][k]]
        res["detected"] = found
        return res

    candidates: dict[str, Any] = {}
    for s in suite["subjects"]:
        if s["role"] != "candidate":
            continue
        res = assess(s, obs.get(s["id"], {}), bind_by.get(s["id"], {}))
        others = {f"replay:{replay_of[s['lineage']]}": obs.get(replay_of[s["lineage"]], {})}
        for o in suite["subjects"]:
            if o["role"] == "candidate" and o["id"] != s["id"] and o["parameterSet"] == s["parameterSet"]:
                others[f"run:{o['id']}"] = obs.get(o["id"], {})
        res["differential"] = differential(baseline, s["parameterSet"], obs.get(s["id"], {}), others)
        res["boundary"] = boundary_summary(run.get("boundary", {}).get("sweeps", []), s["id"])
        for iid in res["boundary"]["wrong"]:
            sweep_exp = next(x["expected"] for x in res["boundary"]["cases"] if x["id"] == iid)
            res["regressions"]["FALSE_ACCEPTANCE" if sweep_exp == "invalid" else "FALSE_REJECTION"].append(f"boundary:{iid}")
        for iid in res["boundary"]["unreadable"]:
            res["regressions"]["HARNESS_INDUCED_FAILURE"].append(f"boundary:{iid}")
        for k in res["regressions"]:
            res["regressions"][k] = sorted(set(res["regressions"][k]))
        res["detected"] = [k for k in REGRESSION_CLASSES if res["regressions"][k]]
        mine = {k["pkSha512"]: k.get("blobSha512") for k in keys if k["commit"] == s["commit"] and k["js"] == s["js"]}
        rep = subjects[replay_of[s["lineage"]]]
        theirs = {k["pkSha512"]: k.get("blobSha512") for k in keys if k["commit"] == rep["commit"] and k["js"] == rep["js"]}
        res["keyArgument"] = {"keys": str(len(mine)), "equalToReplay": bool(mine) and mine == theirs}
        res["build"] = (
            {k: builds[s["id"]][k] for k in ("commit", "compiler", "runtimeBytes", "deployGas", "runtimeSha512")}
            if s["id"] in builds
            else {}
        )
        res["lineage"] = s["lineage"]
        res["verdict"] = "REGRESSION_DETECTED" if res["detected"] else "NO_REGRESSION_DETECTED"
        candidates[s["id"]] = res

    replay_boundary = {sid: boundary_summary(run.get("boundary", {}).get("sweeps", []), sid) for sid in replay}

    controls: dict[str, Any] = {}
    for c in run.get("controls", {}).get("controls", []):
        base = subjects[c["base"]]
        subj = {**base, "id": c["id"], "role": "control", "interface": c["interface"]}
        res = assess(subj, _obs_map(c["observations"]), {r["id"]: r for r in c["binding"]})
        detected = res["detected"]
        controls[c["id"]] = {
            "targets": c["targets"],
            "expect": c["expect"],
            "detected": detected,
            "counts": {k: str(len(res["regressions"][k])) for k in REGRESSION_CLASSES if res["regressions"][k]},
            "functionPresent": c["functionPresent"],
            "patches": c["build"].get("patches", []),
            "ok": set(c["expect"]) <= set(detected),
            "collateral": [k for k in detected if k not in c["expect"]],
            "examples": {k: res["regressions"][k][:3] for k in c["expect"] if res["regressions"].get(k)},
        }

    sealed_fwd: dict[str, Any] = next((d for d in baseline.environment.get("deployments", []) if d["id"] == "harness-forward"), {})
    return {
        "schema": SCHEMA,
        "frameworkVersion": "1",
        "suite": {"id": suite["id"], "sha512": input_digests["suite"]},
        "register": {"version": register["version"], "sha512": register_sha512, "fixtures": str(len(fixtures))},
        "baseline": {"package": suite["baseline"]["package"], "identity": baseline.identity, "sealedEntries": sealed_entries},
        "inputs": input_digests,
        "coverage": {
            "cases": str(len(baseline.cases)),
            "byParameterSet": {
                ps: str(sum(1 for c in baseline.cases.values() if c["parameterSet"] == ps))
                for ps in sorted({c["parameterSet"] for c in baseline.cases.values()})
            },
            "notExecuted": [{"what": x["what"], "why": x["why"], "cases": str(x["cases"])} for x in baseline.not_expressible],
        },
        "harness": {"forwarderRuntimeEqual": sealed_fwd.get("runtimeSha512") == builds.get("harness-forward", {}).get("runtimeSha512")},
        "replay": replay,
        "replayBoundary": replay_boundary,
        "candidates": candidates,
        "controls": controls,
        "summary": {
            "replayExact": all(r["exact"] for r in replay.values()),
            "candidates": {k: v["verdict"] for k, v in candidates.items()},
            "controlsDetected": f"{sum(1 for v in controls.values() if v['ok'])} of {len(controls)}",
        },
    }
