"""Regression detection: one run's records against the sealed baseline, the replay check, the fixtures and the
defective controls. Pure and deterministic: everything it reads is a committed or sealed record, so the comparison
can be recomputed from the evidence package without an EVM.

Reference rule: a candidate is compared with the sealed baseline's observation of its lineage on the same input. The
comparison counts only if the harness reproduced the sealed baseline exactly: the baseline's own builds, run again in
this harness, give the sealed outcome and gas on every input, deploy the sealed runtime bytes, are read through the
sealed forwarding probe, and show the baseline's complete key inventory (no key missing, unexpected or recorded twice;
the sealed preparation status and key-argument digest for each). Otherwise every comparison of that lineage is a
harness-induced failure. Inputs the sealed baseline does not hold (binding inputs added after it) are compared with
the replay in the same run. A candidate that names a previous candidate of its lineage is also compared with it in
the same run, and a defective control is compared with the unpatched build it was made from: a control counts as
detected only if its target class appears, against that build, on an input whose observation the defect changed and
whose observation by the base build does not already show that class (so a defect the base build already had is never
credited to a control).

One rule set for every input: a battery case and a binding input are classified alike, against the expectation the
battery or the fixture register gives (a binding input whose fixture records a property rather than an expectation
is held to the reference's outcome). Cost is compared only where the candidate and its reference gave the same
outcome. Nothing missing passes: an input a fixture names that no build ran, a gas sweep the suite lists that is
missing or empty, an unreadable result and a reference that was not observed are all harness-induced failures.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Callable
from fractions import Fraction
from typing import Any

from .baseline import Baseline
from .register import battery_class_check, evaluate, select_cases
from .taxonomy import ANSWERS, OBSERVATION_CLASSES, OUTCOMES, REFUSALS, REGRESSION_CLASSES, classify, level

SCHEMA = "walletwall.quantum-lab/verifier-regression/comparison.v1"
#: Outcomes of a call the harness measured; a key refused off chain has no gas and never enters cost figures.
MEASURED = ("ACCEPT", "REJECT", "REVERT")
BINDING_IDS_SEALED = ("BX-VALID", "BX-A-PLUS-1", "BX-T1-PLUS-1", "BX-TR-BIT", "BX-A-PLUS-Q", "BX-T1-PLUS-Q", "BX-TR-SUBST", "BX-TR-SUBST-B")
REQUIRED_PHASES = ("boundary", "controls", "main")
NOT_EXECUTED = {"outcome": "NOT_EXECUTED", "gas": "0"}
_DIGEST_RE = re.compile(r"^[0-9a-f]{128}$")
#: A reference outcome nothing can be compared with.
UNREADABLE_REFERENCE = ("NOT_EXECUTED", "UNEXPECTED", "HARNESS_ERROR")
#: The outcomes a stipend call can be read as; anything else in a sweep is unreadable.
READABLE_PROBE = ("ACCEPT", "REJECT", "REVERT", "NO_VERDICT")


class RunError(Exception):
    """The run's records are not a run of this suite (another suite, other controls, another pin lock, other builds or
    compilers, other cases), or they hold an input twice."""


def same_digest(a: Any, b: Any) -> bool:
    """Two SHA-512 digests that are both present, well formed (128 lower-case hex digits) and equal. A missing or
    malformed digest equals nothing, another missing digest included."""
    return isinstance(a, str) and isinstance(b, str) and _DIGEST_RE.match(a) is not None and a == b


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


def cost_regressed(ref: dict[str, Any], cand: dict[str, Any], tol: Fraction) -> bool:
    """The same outcome, measured both times, at more than the reference's gas times (1 + tolerance)."""
    if cand["outcome"] != ref["outcome"] or cand["outcome"] not in MEASURED:
        return False
    rg, cg = int(ref["gas"]), int(cand["gas"])
    return rg > 0 and Fraction(cg) > Fraction(rg) * (1 + tol)


def input_regressions(expected: str | None, ref: dict[str, Any], cand: dict[str, Any], tol: Fraction) -> list[str]:
    """The regression classes one observation shows against its reference on the same input.

    expected is "valid" or "invalid" (from the battery, or from the fixture that names a binding input), or None for
    an input whose fixture records a property: it is then held to the reference's outcome by the key-binding rule
    and only the classes that need no expectation apply here.
    """
    out: list[str] = []
    co, ro = cand["outcome"], ref["outcome"]
    if co not in OUTCOMES or ro not in OUTCOMES:
        raise ValueError(f"unknown outcome code {co!r} or {ro!r}")
    if expected is not None:
        cc = classify(expected, co)
        rc = classify(expected, ro)
        if cc == "false-accept":
            out.append("FALSE_ACCEPTANCE")
        if cc == "false-reject":
            out.append("FALSE_REJECTION")
        if cc == "refused-valid" or (level(co) == "refusal" and level(ro) == "answer"):
            out.append("INTERFACE_REFUSAL")
    else:
        cc = {"NOT_EXPRESSIBLE": "unsupported", "NO_VERDICT": "no-verdict"}.get(co, "")
        if co in ("UNEXPECTED", "HARNESS_ERROR"):
            cc = "harness-failure"
        elif co == "NOT_EXECUTED":
            cc = "not-executed"
        rc = "unsupported" if ro == "NOT_EXPRESSIBLE" else ""
    if cc == "unsupported" and rc != "unsupported":
        out.append("UNSUPPORTED_INPUT")
    if cc == "no-verdict":
        out.append("NO_VERDICT")
    if cc in ("harness-failure", "not-executed") or ro in UNREADABLE_REFERENCE:
        out.append("HARNESS_INDUCED_FAILURE")
    if cost_regressed(ref, cand, tol):
        out.append("RESOURCE_COST_REGRESSION")
    return out


def case_regressions(expected: str, ref: dict[str, Any], cand: dict[str, Any], tol: Fraction) -> list[str]:
    """A battery case: input_regressions with the battery's expectation."""
    return input_regressions(expected, ref, cand, tol)


def _gas_stats(xs: list[int]) -> dict[str, str]:
    if not xs:
        return {"n": "0"}
    s = sorted(xs)
    mid2 = s[len(s) // 2] * 2 if len(s) % 2 else s[len(s) // 2 - 1] + s[len(s) // 2]
    return {
        "n": str(len(s)),
        "min": str(s[0]),
        "max": str(s[-1]),
        "mean": str((2 * sum(s) + len(s)) // (2 * len(s))),
        "median": decimal(Fraction(mid2, 2), 1),
    }


def _ratio_stats(pairs: list[tuple[int, int]]) -> dict[str, str]:
    """Candidate gas over reference gas, per input: min, median and max as 4-digit decimals."""
    rs = sorted(Fraction(c, r) for r, c in pairs if r > 0)
    if not rs:
        return {"n": "0"}
    mid = rs[len(rs) // 2] if len(rs) % 2 else (rs[len(rs) // 2 - 1] + rs[len(rs) // 2]) / 2
    return {"n": str(len(rs)), "min": decimal(rs[0]), "median": decimal(mid), "max": decimal(rs[-1])}


def _cost_block(pairs: list[tuple[int, int]]) -> dict[str, Any]:
    return {
        "candidateGas": _gas_stats([c for _, c in pairs]),
        "referenceGas": _gas_stats([r for r, _ in pairs]),
        "ratio": _ratio_stats(pairs),
        "increased": str(sum(1 for r, c in pairs if c > r)),
        "unchanged": str(sum(1 for r, c in pairs if c == r)),
        "largestIncrease": str(max((c - r for r, c in pairs if c > r), default=0)),
    }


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
    """Every case of a parameter set: observation classes, regression classes, level changes and cost (the same
    outcome, measured both times)."""
    classes: Counter[str] = Counter()
    regressions: dict[str, list[str]] = {k: [] for k in REGRESSION_CLASSES}
    level_changes: list[dict[str, str]] = []
    cost: dict[str, list[tuple[int, int]]] = {"valid": [], "invalid": []}
    for cid in sorted(c for c in cases if cases[c]["parameterSet"] == parameter_set):
        exp = cases[cid]["expected"]
        cand = candidate.get(cid, NOT_EXECUTED)
        ref = reference.get(cid, NOT_EXECUTED)
        classes[classify(exp, cand["outcome"])] += 1
        found = input_regressions(exp, ref, cand, tol)
        if not reference_ok:
            found = sorted(set(found) | {"HARNESS_INDUCED_FAILURE"})
        for k in found:
            regressions[k].append(cid)
        if level(cand["outcome"]) != level(ref["outcome"]) and "none" not in (level(cand["outcome"]), level(ref["outcome"])):
            level_changes.append({"id": cid, "reference": ref["outcome"], "candidate": cand["outcome"]})
        if cand["outcome"] == ref["outcome"] and cand["outcome"] in MEASURED:
            cost[exp].append((int(ref["gas"]), int(cand["gas"])))
    return {
        "classes": {k: str(classes[k]) for k in OBSERVATION_CLASSES if classes[k]},
        "regressions": regressions,
        "levelChanges": level_changes,
        "cost": {pop: _cost_block(cost[pop]) for pop in ("valid", "invalid")},
    }


BindingRef = Callable[[str], tuple[str, dict[str, Any] | None]]


def binding_expectations(fixtures: list[dict[str, Any]]) -> dict[str, str | None]:
    """A binding input's expectation from the fixtures that name it: valid (accepted), invalid (not-accepted) or
    None (as-reference: a recorded property). Refuses an input two fixtures disagree on."""
    out: dict[str, str | None] = {}
    for f in fixtures:
        for iid in f["select"].get("binding", []):
            e = {"accepted": "valid", "not-accepted": "invalid"}.get(f["expect"])
            if iid in out and out[iid] != e:
                raise ValueError(f"{iid}: fixtures disagree on its expectation")
            out[iid] = e
    return out


def compare_binding(
    reference: BindingRef,
    ref_ids: set[str],
    cand: dict[str, dict[str, Any]],
    expectations: dict[str, str | None],
    tol: Fraction,
    reference_ok: bool,
    required: frozenset[str] = frozenset(),
) -> dict[str, Any]:
    """Binding inputs, input by input, by the rules of the battery cases, then the key-binding rule: a change of
    outcome on the same input bytes is a key-binding change with its direction (stricter: an acceptance became a
    rejection or a refusal; looser: the reverse; level: rejection and refusal swapped); the same signature under key
    data of other bytes (the vendor's key preparation changed) is a key-binding change of direction key-argument;
    any other difference of input bytes is a harness-induced failure. Every input the candidate or its reference ran,
    and every input in `required` (those the fixture register names), is compared: one nobody ran is a harness-induced
    failure, never left out."""
    rows = []
    regressions: dict[str, list[str]] = {k: [] for k in REGRESSION_CLASSES}
    for iid in sorted((set(cand) | ref_ids | set(required)) - {"NOBLE"}):
        c = cand.get(iid, NOT_EXECUTED)
        source, r = reference(iid)
        for code in (c["outcome"], None if r is None else r["outcome"]):
            if code is not None and code not in OUTCOMES:
                raise ValueError(f"{iid}: unknown outcome code {code!r}")
        row: dict[str, Any] = {"id": iid, "candidate": c["outcome"], "referenceSource": source, "direction": ""}
        if r is None:
            row.update({"reference": "NOT_EXECUTED", "sameInputs": False})
            regressions["HARNESS_INDUCED_FAILURE"].append(iid)
            rows.append(row)
            continue
        same_sig = r.get("signatureSha512") == c.get("signatureSha512")
        same = same_sig and r.get("keySha512") == c.get("keySha512")
        row.update({"reference": r["outcome"], "sameInputs": same})
        if not reference_ok:
            regressions["HARNESS_INDUCED_FAILURE"].append(iid)
        elif c["outcome"] == "NOT_EXECUTED":
            regressions["HARNESS_INDUCED_FAILURE"].append(iid)
        elif not same:
            if same_sig and c.get("keySha512"):
                row["direction"] = "key-argument"
                regressions["KEY_BINDING_CHANGE"].append(iid)
            else:
                regressions["HARNESS_INDUCED_FAILURE"].append(iid)
        else:
            for k in input_regressions(expectations.get(iid), r, c, tol):
                regressions[k].append(iid)
            observed = (*ANSWERS, *REFUSALS)
            if c["outcome"] != r["outcome"] and c["outcome"] in observed and r["outcome"] in observed:
                if r["outcome"] == "ACCEPT":
                    row["direction"] = "stricter"
                elif c["outcome"] == "ACCEPT":
                    row["direction"] = "looser"
                else:
                    row["direction"] = "level"
                regressions["KEY_BINDING_CHANGE"].append(iid)
        rows.append(row)
    return {"rows": rows, "regressions": regressions, "changes": regressions["KEY_BINDING_CHANGE"]}


def key_argument_changes(keys: list[dict[str, Any]], subject: dict[str, Any], reference: dict[str, Any]) -> list[str]:
    """Public keys whose key argument (the vendor's preparation) differs between a subject and its reference build:
    other bytes, or prepared by one and refused by the other."""
    mine, _ = key_records(keys, subject)
    theirs, _ = key_records(keys, reference)
    return sorted(f"key-argument:{pk[:16]}" for pk in set(mine) | set(theirs) if mine.get(pk) != theirs.get(pk))


def key_records(keys: list[dict[str, Any]], subject: dict[str, Any]) -> tuple[dict[str, tuple[bool, str | None]], list[str]]:
    """The run's key records of one build (its commit and key-preparation module): the public key's SHA-512 ->
    (prepared, the key argument's SHA-512 or None), and the public keys recorded more than once. The first record of
    a key is the one read; a repeated record is reported, never silently preferred."""
    out: dict[str, tuple[bool, str | None]] = {}
    repeated: set[str] = set()
    for k in keys:
        if k["commit"] != subject["commit"] or k["js"] != subject["js"]:
            continue
        pk = k["pkSha512"]
        if pk in out:
            repeated.add(pk)
            continue
        prepared = k.get("prepared") is True
        out[pk] = (prepared, str(k["blobSha512"]) if prepared and k.get("blobSha512") else None)
    return out, sorted(repeated)


def key_inventory_check(
    expected: dict[str, tuple[bool, str | None]], observed: dict[str, tuple[bool, str | None]], repeated: list[str]
) -> dict[str, list[str]]:
    """A replay's key records against the inventory the baseline holds for its lineage: keys the run does not record
    (missing), keys the baseline does not hold (unexpected), keys recorded more than once (duplicate), and keys whose
    preparation status or key-argument digest differs (differing; a prepared key without a well-formed digest on
    either side differs)."""
    differing = []
    for pk in sorted(set(expected) & set(observed)):
        (e_prepared, e_blob), (o_prepared, o_blob) = expected[pk], observed[pk]
        if e_prepared != o_prepared or (e_prepared and not same_digest(e_blob, o_blob)):
            differing.append(pk)
    return {
        "missing": sorted(set(expected) - set(observed)),
        "unexpected": sorted(set(observed) - set(expected)),
        "duplicate": sorted(repeated),
        "differing": differing,
    }


def replay_check(
    baseline: Baseline,
    subject: dict[str, Any],
    rows: dict[str, dict[str, Any]],
    binding: dict[str, dict[str, Any]],
    keys: list[dict[str, Any]],
    build: dict[str, Any] | None,
    forwarder_equal: bool,
) -> dict[str, Any]:
    """Does this harness reproduce the sealed baseline, for the baseline's own build? Exact only if all of these hold:
    the sealed outcome and gas on every case and on every binding input the baseline holds for the lineage; the
    complete key inventory the baseline holds for the lineage (no key missing, unexpected or recorded twice, each
    with the sealed preparation status and key-argument digest); the sealed runtime bytes of the build; and the sealed
    runtime bytes of the forwarding probe every observation is read through. A digest missing on either side is never
    equal."""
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
    # every binding input the baseline holds for this lineage (eight for EVM ML-DSA conformance 01; a sealed regression
    # package as the baseline also holds the inputs its own run added)
    held = sorted({d["id"] for d in baseline.derived if d["parameterSet"] == ps and d["entry"] == lineage} - {"NOBLE"})
    for iid in held:
        sealed_row = baseline.derived_row(iid, ps, lineage)
        got_row = binding.get(iid)
        if sealed_row is None or got_row is None:
            bind_mismatch.append(iid)
            continue
        for k in ("outcome", "gas", "keySha512", "signatureSha512"):
            if str(sealed_row[k]) != str(got_row[k]):
                bind_mismatch.append(iid)
                break
    expected_keys = baseline.key_inventory(lineage)
    observed_keys, repeated = key_records(keys, subject)
    inventory = key_inventory_check(expected_keys, observed_keys, repeated)
    inventory_complete = len(expected_keys) > 0 and not any(inventory.values())
    sealed_deps = {d["id"]: d for d in baseline.environment.get("deployments", [])}
    runtime_equal = same_digest(sealed_deps.get(lineage, {}).get("runtimeSha512"), (build or {}).get("runtimeSha512"))
    return {
        "lineage": lineage,
        "cases": str(n),
        "caseMismatches": mismatches,
        "bindingMismatches": bind_mismatch,
        "keysExpected": str(len(expected_keys)),
        "keys": str(len(observed_keys)),
        "keysMissing": [pk[:32] for pk in inventory["missing"]],
        "keysUnexpected": [pk[:32] for pk in inventory["unexpected"]],
        "keysDuplicate": [pk[:32] for pk in inventory["duplicate"]],
        "keyMismatches": [pk[:32] for pk in inventory["differing"]],
        "runtimeEqual": runtime_equal,
        "forwarderEqual": forwarder_equal,
        "exact": not mismatches and not bind_mismatch and inventory_complete and runtime_equal and forwarder_equal,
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


def _rank(outcome: str, full: str) -> int | None:
    """Where an outcome sits on the expected order as the stipend grows: no verdict, then a refusal, then the full-gas
    outcome. None for anything else (a different answer, or an unreadable result)."""
    return {"NO_VERDICT": 0, "REVERT": 1}.get(outcome, 2 if outcome == full else None)


def boundary_summary(sweeps: list[dict[str, Any]], subject_id: str) -> dict[str, Any]:
    """Gas-boundary sweep of one subject, over every stipend the runner tried (the binary searches' probes included):
    wrong verdicts, unreadable results, the two thresholds the searches located (where the outcome changed, not proven
    least stipends), and whether the outcomes follow the expected order. Nothing is said of stipends not tried."""
    out = []
    wrong: list[str] = []
    unreadable: list[str] = []
    non_monotone: list[str] = []
    for s in sweeps:
        if s["subject"] != subject_id:
            continue
        exp, full = s["expected"], s["full"]["outcome"]
        probes = sorted(s["probes"], key=lambda p: int(p["stipend"]))
        bad = []
        order_breaks = 0
        prev: int | None = None
        for p in probes:
            if p["outcome"] not in READABLE_PROBE:
                if s["id"] not in unreadable:
                    unreadable.append(s["id"])
                continue
            if p["outcome"] in ANSWERS and classify(exp, p["outcome"]) in ("false-accept", "false-reject"):
                bad.append(f"{p['stipend']}:{p['outcome']}")
            r = _rank(p["outcome"], full)
            if r is None or (prev is not None and r < prev):
                order_breaks += 1
            if r is not None:
                prev = r
        counts = Counter(p["outcome"] for p in probes)
        out.append(
            {
                "id": s["id"],
                "expected": exp,
                "fullOutcome": full,
                "fullGas": str(s["full"]["gas"]),
                "responseStipend": str(s["response"]["stipend"]),
                "responseOutcome": s["response"]["outcome"],
                "answerStipend": str(s["answer"]["stipend"]),
                "answerOutcome": s["answer"]["outcome"],
                "stipends": str(len(probes)),
                "outcomes": {k: str(v) for k, v in sorted(counts.items())},
                "orderBreaks": str(order_breaks),
                "wrong": bad,
            }
        )
        if bad:
            wrong.append(s["id"])
        if order_breaks:
            non_monotone.append(s["id"])
    return {"cases": out, "wrong": wrong, "unreadable": unreadable, "nonMonotone": non_monotone}


def _sweep_gaps(sweeps: list[dict[str, Any]], subject_id: str, listed: list[str]) -> list[str]:
    """The gas sweeps the suite lists for one subject that are missing or hold no stipend, as harness-induced failures.
    A sweep the suite does not list, or two sweeps of one case, is not a run of the suite."""
    mine = [x for x in sweeps if x["subject"] == subject_id]
    counts = Counter(x["id"] for x in mine)
    extra = sorted(set(counts) - set(listed))
    if extra or any(n > 1 for n in counts.values()):
        raise RunError(f"{subject_id}: gas sweeps the suite does not list, or a case swept twice: {extra or sorted(counts)}")
    return [f"boundary:{cid}:not-executed" for cid in listed if counts[cid] == 0 or not next(x for x in mine if x["id"] == cid)["probes"]]


def _changed_inputs(
    rows: dict[str, dict[str, Any]],
    base_rows: dict[str, dict[str, Any]],
    brows: dict[str, dict[str, Any]],
    base_brows: dict[str, dict[str, Any]],
) -> set[str]:
    """The inputs on which a control's observation differs from its base build's: the outcome or the gas, and for a
    binding input also the key or signature bytes. An input only one of them ran is changed."""

    def case_key(r: dict[str, Any] | None) -> tuple[str, ...] | None:
        return None if r is None else (r["outcome"], str(r["gas"]))

    def bind_key(r: dict[str, Any] | None) -> tuple[str, ...] | None:
        return None if r is None else (r["outcome"], str(r["gas"]), str(r.get("keySha512")), str(r.get("signatureSha512")))

    out = {i for i in set(rows) | set(base_rows) if case_key(rows.get(i)) != case_key(base_rows.get(i))}
    out |= {i for i in (set(brows) | set(base_brows)) - {"NOBLE"} if bind_key(brows.get(i)) != bind_key(base_brows.get(i))}
    return out


def _check_run(suite: dict[str, Any], env: dict[str, Any], input_digests: dict[str, str], controls_doc: dict[str, Any] | None) -> list[str]:
    """Refuse records that are not a run of this suite; return the phases the run did not execute. The commits a
    deployment record names are the suite's (the runner writes them), so the pin lock binds the compiled files: the run
    must have used the committed lock, and every build the suite's compiler."""
    if env.get("suiteSha512") != input_digests["suite"]:
        raise RunError("the run was made with another suite file")
    if "controls" in input_digests and env.get("controlsSha512") != input_digests["controls"]:
        raise RunError("the run was made with another controls file")
    if "lock" in input_digests and env.get("pins", {}).get("lockSha512") != input_digests["lock"]:
        raise RunError("the run was made with another pin lock")
    builds = {d["id"]: d for d in env["deployments"]}
    for s in suite["subjects"]:
        b = builds.get(s["id"])
        if b is None or b.get("commit") != s["commit"]:
            raise RunError(f"{s['id']}: the run's build is not of commit {s['commit']}")
        if not str(b.get("compiler", "")).startswith(s["build"]["compiler"] + "+"):
            raise RunError(f"{s['id']}: the run's build is not of solc {s['build']['compiler']}")
    for c in (controls_doc or {}).get("controls", []):
        b = builds.get(c["id"])
        base = next(s for s in suite["subjects"] if s["id"] == c["base"])
        if b is not None and b.get("commit") != base["commit"]:
            raise RunError(f"{c['id']}: the control's build is not of commit {base['commit']}")
    return [p for p in REQUIRED_PHASES if p not in env.get("phases", [])]


def compare_run(
    suite: dict[str, Any],
    baseline: Baseline,
    run: dict[str, Any],
    register: dict[str, Any],
    register_sha512: str,
    input_digests: dict[str, str],
    controls_doc: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """The whole comparison record of one run."""
    tol = tolerance(suite["comparison"]["costTolerance"])
    env = run["environment"]
    if env["casesSha512"] != baseline.cases_sha512:
        raise RunError("the run's case file is not the sealed baseline's (fullCasesSha512 differs)")
    missing_phases = _check_run(suite, env, input_digests, controls_doc)
    obs = {sid: _obs_map(rows) for sid, rows in run["observations"]["subjects"].items()}
    bind_by: dict[str, dict[str, dict[str, Any]]] = {}
    for r in run["binding"]["rows"]:
        rows_of = bind_by.setdefault(r["subject"], {})
        if r["id"] in rows_of:
            raise RunError(f"{r['subject']}: two binding rows for {r['id']}")
        rows_of[r["id"]] = r
    builds = {d["id"]: d for d in env["deployments"]}
    subjects = {s["id"]: s for s in suite["subjects"]}
    keys = run["keys"]["keys"]
    sweeps = run.get("boundary", {}).get("sweeps", [])
    fixtures = [f for f in register["fixtures"] if f["family"] == suite["family"]]
    expectations = binding_expectations(fixtures)
    # every binding input a fixture names must be observed by every build compared, and by its reference
    required_binding = frozenset(expectations)

    # the forwarding probe is the instrument every outcome and gas figure is read through: a run read through another
    # probe than the baseline's has not reproduced the baseline's harness, whatever its figures
    sealed_fwd: dict[str, Any] = next((d for d in baseline.environment.get("deployments", []) if d["id"] == "harness-forward"), {})
    forwarder_equal = same_digest(sealed_fwd.get("runtimeSha512"), builds.get("harness-forward", {}).get("runtimeSha512"))

    replay: dict[str, Any] = {}
    replay_of: dict[str, str] = {}
    for s in suite["subjects"]:
        if s["role"] != "baseline-replay":
            continue
        replay[s["id"]] = replay_check(
            baseline, s, obs.get(s["id"], {}), bind_by.get(s["id"], {}), keys, builds.get(s["id"]), forwarder_equal
        )
        replay_of[s["lineage"]] = s["id"]

    sealed_rows: dict[str, dict[str, dict[str, Any]]] = {}
    for lineage in suite["baseline"]["lineages"]:
        sealed_rows[lineage] = {}
        for cid in baseline.cases:
            o = baseline.outcome(cid, lineage)
            if o is not None:
                sealed_rows[lineage][cid] = o

    def sealed_binding(lineage: str, ps: str) -> BindingRef:
        replay_rows = bind_by.get(replay_of[lineage], {})

        def ref(iid: str) -> tuple[str, dict[str, Any] | None]:
            row = baseline.derived_row(iid, ps, lineage)
            return ("sealed", row) if row is not None else ("replay", replay_rows.get(iid))

        return ref

    def in_run_binding(other: str) -> BindingRef:
        rows = bind_by.get(other, {})
        return lambda iid: (f"run:{other}", rows.get(iid))

    def assess(
        subject: dict[str, Any],
        rows: dict[str, dict[str, Any]],
        brows: dict[str, dict[str, Any]],
        ref_rows: dict[str, dict[str, Any]],
        ref_binding: BindingRef,
        ref_binding_ids: set[str],
        ref_ok: bool,
        ref_subject: dict[str, Any],
    ) -> dict[str, Any]:
        ps = subject["parameterSet"]
        res = compare_cases(baseline.cases, ps, ref_rows, rows, tol, ref_ok)
        b = compare_binding(ref_binding, ref_binding_ids, brows, expectations, tol, ref_ok, required_binding)
        for k, ids in b["regressions"].items():
            res["regressions"][k].extend(ids)
        res["regressions"]["KEY_BINDING_CHANGE"].extend(key_argument_changes(keys, subject, ref_subject))
        # a key the run records twice for this build is a fault of the harness's record, never silently resolved
        res["regressions"]["HARNESS_INDUCED_FAILURE"].extend(f"key-record:{pk[:16]}:duplicate" for pk in key_records(keys, subject)[1])
        for k in res["regressions"]:
            res["regressions"][k] = sorted(set(res["regressions"][k]))
        res["binding"] = {"rows": b["rows"], "changes": b["changes"]}
        res["detected"] = [k for k in REGRESSION_CLASSES if res["regressions"][k]]
        return res

    def fixture_statuses(
        subject: dict[str, Any], rows: dict[str, dict[str, Any]], brows: dict[str, dict[str, Any]], ref: BindingRef
    ) -> dict[str, Any]:
        ps, lineage = subject["parameterSet"], subject["lineage"]
        fx: dict[str, Any] = {}
        for f in fixtures:
            if "binding" in f["select"]:
                ids = f["select"]["binding"]
                expected = {i: ("valid" if f["expect"] == "accepted" else "invalid") for i in ids}
                observed = {i: brows[i]["outcome"] for i in ids if i in brows}
                reference = {i: (ref(i)[1] or NOT_EXECUTED)["outcome"] for i in ids}
                fx[f["id"]] = evaluate(f, observed, expected, reference)
            else:
                ids = [c for c in select_cases(f, baseline.cases, strict=False) if baseline.cases[c]["parameterSet"] == ps]
                battery_class_check(f, ids, baseline.cases)
                expected = {i: baseline.cases[i]["expected"] for i in ids}
                observed = {i: rows[i]["outcome"] for i in ids if i in rows}
                fx[f["id"]] = evaluate(f, observed, expected, {i: sealed_rows[lineage].get(i, NOT_EXECUTED)["outcome"] for i in ids})
        return fx

    candidates: dict[str, Any] = {}
    for s in suite["subjects"]:
        if s["role"] != "candidate":
            continue
        lineage, ps = s["lineage"], s["parameterSet"]
        rows, brows = obs.get(s["id"], {}), bind_by.get(s["id"], {})
        ref_ok = bool(replay[replay_of[lineage]]["exact"])
        sref = sealed_binding(lineage, ps)
        rep = subjects[replay_of[lineage]]
        res = assess(s, rows, brows, sealed_rows[lineage], sref, set(bind_by.get(replay_of[lineage], {})), ref_ok, rep)
        res["referenceReproduced"] = ref_ok
        res["fixtures"] = fixture_statuses(s, rows, brows, sref)
        # a fixture an input of which did not run, or ran unreadably, is a harness-induced failure in its own right
        for fid, st in res["fixtures"].items():
            if st["status"] in ("not-executed", "harness-failure"):
                res["regressions"]["HARNESS_INDUCED_FAILURE"].append(f"fixture:{fid}")
        others = {f"replay:{replay_of[lineage]}": obs.get(replay_of[lineage], {})}
        for o in suite["subjects"]:
            if o["role"] == "candidate" and o["id"] != s["id"] and o["parameterSet"] == ps:
                others[f"run:{o['id']}"] = obs.get(o["id"], {})
        res["differential"] = differential(baseline, ps, rows, others)
        if "boundary" in missing_phases:
            res["boundary"] = {"cases": [], "wrong": [], "unreadable": [], "nonMonotone": [], "notExecuted": True}
            res["regressions"]["HARNESS_INDUCED_FAILURE"].append("boundary:not-executed")
        else:
            res["boundary"] = boundary_summary(sweeps, s["id"])
            res["regressions"]["HARNESS_INDUCED_FAILURE"].extend(_sweep_gaps(sweeps, s["id"], suite["boundary"]["cases"].get(ps, [])))
        for iid in res["boundary"]["wrong"]:
            sweep_exp = next(x["expected"] for x in res["boundary"]["cases"] if x["id"] == iid)
            res["regressions"]["FALSE_ACCEPTANCE" if sweep_exp == "invalid" else "FALSE_REJECTION"].append(f"boundary:{iid}")
        for iid in res["boundary"]["unreadable"]:
            res["regressions"]["HARNESS_INDUCED_FAILURE"].append(f"boundary:{iid}")
        for k in res["regressions"]:
            res["regressions"][k] = sorted(set(res["regressions"][k]))
        res["detected"] = [k for k in REGRESSION_CLASSES if res["regressions"][k]]
        if s.get("previous"):
            p = subjects[s["previous"]]
            prev = assess(s, rows, brows, obs.get(p["id"], {}), in_run_binding(p["id"]), set(bind_by.get(p["id"], {})), True, p)
            res["againstPrevious"] = {
                "previous": p["id"],
                "regressions": prev["regressions"],
                "detected": prev["detected"],
                "cost": prev["cost"],
                "levelChanges": prev["levelChanges"],
                "bindingChanges": prev["binding"]["changes"],
            }
        mine, _ = key_records(keys, s)
        theirs, _ = key_records(keys, rep)
        res["keyArgument"] = {"keys": str(len(mine)), "equalToReplay": bool(mine) and mine == theirs}
        res["build"] = {k: builds[s["id"]][k] for k in ("commit", "compiler", "runtimeBytes", "deployGas", "runtimeSha512")}
        res["lineage"] = lineage
        flagged = res["detected"] or res.get("againstPrevious", {}).get("detected")
        res["verdict"] = "REGRESSION_DETECTED" if flagged else "NO_REGRESSION_DETECTED"
        candidates[s["id"]] = res

    replay_boundary = {sid: boundary_summary(sweeps, sid) for sid in replay}

    controls: dict[str, Any] = {}
    run_controls = {c["id"]: c for c in run.get("controls", {}).get("controls", [])}
    declared = [c["id"] for c in (controls_doc or {}).get("controls", [])] or sorted(run_controls)
    for cid in declared:
        c = run_controls.get(cid)
        spec: dict[str, Any] | None = next((x for x in (controls_doc or {}).get("controls", []) if x["id"] == cid), c)
        if spec is None:
            raise RunError(f"{cid}: a control the run records is not declared")
        if c is None or "controls" in missing_phases:
            controls[cid] = {
                "targets": spec["targets"],
                "expect": spec["expect"],
                "executed": False,
                "ok": False,
                "detected": [],
                "detectedAgainstBaseline": [],
            }
            continue
        base = subjects[c["base"]]
        subj = {**base, "id": c["id"], "role": "control", "interface": c["interface"]}
        rows, brows = _obs_map(c["observations"]), _obs_map(c["binding"])
        # against the unpatched build it was made from, in the same run: what the defect itself changed
        vs_base = assess(
            subj, rows, brows, obs.get(base["id"], {}), in_run_binding(base["id"]), set(bind_by.get(base["id"], {})), True, base
        )
        # against the sealed baseline, as a candidate would be judged
        lineage = base["lineage"]
        vs_sealed = assess(
            subj,
            rows,
            brows,
            sealed_rows[lineage],
            sealed_binding(lineage, base["parameterSet"]),
            set(bind_by.get(replay_of[lineage], {})),
            bool(replay[replay_of[lineage]]["exact"]),
            subjects[replay_of[lineage]],
        )
        base_rows, base_brows = obs.get(base["id"], {}), bind_by.get(base["id"], {})
        changed = _changed_inputs(rows, base_rows, brows, base_brows)

        def base_shows(
            iid: str, base_rows: dict[str, dict[str, Any]] = base_rows, base_brows: dict[str, dict[str, Any]] = base_brows
        ) -> set[str]:
            """The classes the base build's own observation of an input already shows (read against itself)."""
            if iid in baseline.cases:
                b = base_rows.get(iid, NOT_EXECUTED)
                return set(input_regressions(baseline.cases[iid]["expected"], b, b, tol))
            b = base_brows.get(iid, NOT_EXECUTED)
            return set(input_regressions(expectations.get(iid), b, b, tol))

        # a class is credited only where the defect caused it: the observation changed, and the base build did not show it
        by_change = {k: [i for i in vs_base["regressions"][k] if i in changed and k not in base_shows(i)] for k in REGRESSION_CLASSES}
        detected = [k for k in REGRESSION_CLASSES if by_change[k]]
        controls[cid] = {
            "targets": c["targets"],
            "expect": c["expect"],
            "executed": True,
            "changedInputs": str(len(changed)),
            "detected": detected,
            "counts": {k: str(len(by_change[k])) for k in detected},
            "detectedAgainstBaseline": vs_sealed["detected"],
            "countsAgainstBaseline": {k: str(len(vs_sealed["regressions"][k])) for k in REGRESSION_CLASSES if vs_sealed["regressions"][k]},
            "functionPresent": c["functionPresent"],
            "patches": c["build"].get("patches", []),
            "ok": set(c["expect"]) <= set(detected),
            "collateral": [k for k in detected if k not in c["expect"]],
            "examples": {k: by_change[k][:3] for k in c["expect"] if by_change.get(k)},
        }

    return {
        "schema": SCHEMA,
        "frameworkVersion": "1",
        "suite": {"id": suite["id"], "sha512": input_digests["suite"]},
        "register": {"version": register["version"], "sha512": register_sha512, "fixtures": str(len(register["fixtures"]))},
        "baseline": {
            "package": suite["baseline"]["package"],
            "identity": baseline.identity,
            "sealedEntries": sorted({e for v in baseline.verdicts.values() for e in v["entries"]}),
        },
        "inputs": input_digests,
        "costTolerance": suite["comparison"]["costTolerance"],
        "missingPhases": missing_phases,
        "coverage": {
            "cases": str(len(baseline.cases)),
            "byParameterSet": {
                ps: str(sum(1 for c in baseline.cases.values() if c["parameterSet"] == ps))
                for ps in sorted({c["parameterSet"] for c in baseline.cases.values()})
            },
            "notExecuted": [{"what": x["what"], "why": x["why"], "cases": str(x["cases"])} for x in baseline.not_expressible],
        },
        "harness": {"forwarderRuntimeEqual": forwarder_equal},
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
