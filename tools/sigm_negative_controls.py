#!/usr/bin/env python3
"""Negative controls for signature margins 01.

Usage: python tools/sigm_negative_controls.py SCRATCH_DIR OUT.json

Copies the working tree into SCRATCH_DIR (which must not exist), then applies one deliberate
defect at a time to the copy, runs python/tests/test_signature_margins.py there and records the
tests that fail. A defect counts as caught only if the test written for it is among them. The
unchanged copy is run before and after and must pass both times. The checkout is never modified.
Exit 0 when every defect is caught by its intended test and both baselines pass, 1 otherwise.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
from typing import Any

TEST_FILE = "python/tests/test_signature_margins.py"
SIG = "python/walletwall_quantum/margins/signatures.py"
MODEL = "python/walletwall_quantum/margins/sigmodel.py"
RECOUNT = "tools/sigm_recount.mjs"
KNOWN = "tools/sigm_known_answers.py"
COPY = ("python", "tools", "experiments", "schemas", "tests", "pyproject.toml")

# (id, file, text to find (exactly once), replacement, what the defect is, the test written for it)
MUTANTS = [
    (
        "NC-01",
        SIG,
        "return c.power(c.subtract(Decimal(1), power), k)",
        "return c.power(c.subtract(Decimal(1), power), k - 1)",
        "one set too few in the coverage product",
        "test_one_signature_is_worked_by_hand",
    ),
    (
        "NC-02",
        SIG,
        "u = c.subtract(Decimal(1), c.power(Decimal(2), -a))",
        "u = c.subtract(Decimal(1), c.power(Decimal(2), 1 - a))",
        "each set holds half as many values",
        "test_one_signature_is_worked_by_hand",
    ),
    (
        "NC-03",
        SIG,
        "odds = Decimal((1 << h) - 1) if h > 0 else None",
        "odds = Decimal(1 << h) if h > 0 else None",
        "the binomial weights use 2^h in place of 2^h - 1",
        "test_decimal_sum_matches_exact_rational",
    ),
    (
        "NC-04",
        SIG,
        "    while g > 0:\n        ratio = c.divide(Decimal(1), up_ratio(g - 1))",
        "    while g < 0:\n        ratio = c.divide(Decimal(1), up_ratio(g - 1))",
        "the sum never runs below its starting point",
        "test_decimal_sum_matches_exact_rational",
    ),
    (
        "NC-05",
        SIG,
        "_TAIL = Decimal(1).scaleb(-40)",
        "_TAIL = Decimal(1).scaleb(-2)",
        "the sums stop at one part in a hundred",
        "test_decimal_sum_matches_exact_rational",
    ),
    (
        "NC-06",
        SIG,
        "exponent = log2_q_hundredths - 100 * h\n",
        "exponent = log2_q_hundredths - 100 * (h + 1)\n",
        "the Poisson mean is halved",
        "test_poisson_form_is_the_binomial_form_at_cryptographic_sizes",
    ),
    (
        "NC-07",
        SIG,
        "            high = mid\n    return low\n",
        "            high = mid\n    return high\n",
        "the threshold is the first hundredth that fails",
        "test_threshold_is_the_last_hundredth_that_holds",
    ),
    (
        "NC-08",
        SIG,
        "return base + 1 if holds_thousandths(10 * base + 5) else base",
        "return base",
        "the published rounding ignores the half-hundredth point",
        "test_published_figures_typed_by_hand",
    ),
    (
        "NC-09",
        SIG,
        "weight = weight * (q - g) / (g + 1) * p / (1 - p)",
        "weight = weight * (q - g) / (g + 1) * p",
        "the exact form drops the 1 - p factor",
        "test_two_keys_two_signatures_by_hand",
    ),
    (
        "NC-10",
        SIG,
        "sets = revealed.setdefault(leaf, [set() for _ in range(k)])",
        "sets = revealed.setdefault(0, [set() for _ in range(k)])",
        "the listing treats every signature as using one key",
        "test_two_keys_two_signatures_by_hand",
    ),
    (
        "NC-11",
        SIG,
        "leaf = row[0] >> (32 - h) if h else 0",
        "leaf = 0",
        "every sampled signature uses the same key",
        "test_few_time_validation_rows",
    ),
    (
        "NC-12",
        SIG,
        "return CTX.minus(CTX.divide(CTX.ln(epsilon), _LN2))",
        "return CTX.divide(CTX.ln(epsilon), _LN2)",
        "the exponent has the wrong sign",
        "test_one_signature_is_worked_by_hand",
    ),
    (
        "NC-13",
        MODEL,
        'rows.append({**row, "status": "NOT_COMPUTED", "reason": str(exc), "kind": "UNRESOLVED"})\n            continue\n        c = signatures.CTX',
        'rows.append({**row, "fewTimeExponentBits": "0", "status": "NOT_COMPUTED", "reason": str(exc), "kind": "UNRESOLVED"})\n            continue\n        c = signatures.CTX',
        "a row that was not computed is given a figure",
        "test_a_row_that_was_not_computed_carries_no_figure",
    ),
    (
        "NC-14",
        MODEL,
        "grover = c.add(c.divide(exponent, Decimal(2)), Decimal(fmt(LOG2_PI_OVER_4, 12)))",
        "grover = c.add(exponent, Decimal(fmt(LOG2_PI_OVER_4, 12)))",
        "the Grover exponent is not halved",
        "test_rows_agree_with_direct_evaluation",
    ),
    (
        "NC-15",
        MODEL,
        'used = s["k"] * s["a"] + s["h"]',
        'used = s["k"] * s["a"]',
        "the bits used by signing leave out the key index",
        "test_message_binding_rows_by_hand",
    ),
    (
        "NC-16",
        MODEL,
        "-(-(k * a) // 8)",
        "(k * a) // 8",
        "the digest length rounds the few-time part down",
        "test_message_binding_rows_by_hand",
    ),
    (
        "NC-17",
        MODEL,
        '"agrees": computed == stated,',
        '"agrees": True,',
        "every published figure is reported as agreeing",
        "test_a_wrong_published_figure_is_reported_not_hidden",
    ),
    (
        "NC-18",
        MODEL,
        'expected_below = s["name"] not in not_below',
        'expected_below = bool(binding["digestLengthCollisionBelowHashBits"])',
        "the standard's list is replaced by the model's own answer",
        "test_a_wrong_normative_list_or_digest_length_is_reported",
    ),
    (
        "NC-19",
        MODEL,
        '"withinLimit": x <= s["limitLog2"]',
        '"withinLimit": x < s["limitLog2"]',
        "the stated limit itself is counted as beyond the limit",
        "test_rows_agree_with_direct_evaluation",
    ),
    (
        "NC-20",
        MODEL,
        'fmt(Fraction(x, 100) - s["limitLog2"], 2)',
        'fmt(Fraction(x, 100) + s["limitLog2"], 2)',
        "the headroom adds the limit",
        "test_thresholds_report_headroom_over_the_stated_limit",
    ),
    (
        "NC-21",
        MODEL,
        "within = variance > 0 and (mean - expected) ** 2 * trials <= z_max * z_max * variance",
        "within = variance > 0",
        "sampling rows pass whatever the mean",
        "test_few_time_validation_fails_when_the_formula_is_not_the_model",
    ),
    (
        "NC-22",
        MODEL,
        '"formulaEqualsEnumeration": listed == formula,',
        '"formulaEqualsEnumeration": True,',
        "listing rows pass whatever the formula",
        "test_few_time_validation_fails_when_the_formula_is_not_the_model",
    ),
    (
        "NC-23",
        MODEL,
        'agreement["allAgree"] and agreement["everyStatedDigestLengthFollowsTheFormula"] and results["publishedAgreement"]["allAgree"]',
        'agreement["allAgree"] and agreement["everyStatedDigestLengthFollowsTheFormula"]',
        "the run succeeds although a published figure disagrees",
        "test_a_wrong_published_figure_is_reported_not_hidden",
    ),
    (
        "NC-24",
        RECOUNT,
        "if (sealed !== mine) differences.push({ where, sealed, recounted: mine });",
        "if (sealed !== sealed) differences.push({ where, sealed, recounted: mine });",
        "the recount reports no difference",
        "test_both_implementations_agree_and_the_recount_sees_a_changed_value",
    ),
    (
        "NC-25",
        RECOUNT,
        "process.exit(differences.length === 0 && tally.rowsRecounted > 0 ? 0 : 1);",
        "process.exit(0);",
        "the recount always exits with success",
        "test_both_implementations_agree_and_the_recount_sees_a_changed_value",
    ),
    (
        "NC-26",
        RECOUNT,
        "const bits = (P << F) - log2Fixed(closedBinomial(h, a, k, 1n << BigInt(x)));",
        "const bits = (P << F) - log2Fixed(closedBinomial(h, a, k, 1n << BigInt(x))) + (1n << (F - 12n));",
        "the recount's exponent is off by 2^-12",
        "test_both_implementations_agree_and_the_recount_sees_a_changed_value",
    ),
    (
        "NC-28",
        RECOUNT,
        "    const term = c[j] * powFixed(ONE - ((ONE - uj) >> BigInt(h)), q);\n    total += j % 2 === 0 ? term : -term;",
        "    const term = c[j] * powFixed(ONE - ((ONE - uj) >> BigInt(h)), q);\n    total += term;",
        "the recount's closed form does not alternate its signs",
        "test_both_implementations_agree_and_the_recount_sees_a_changed_value",
    ),
    (
        "NC-29",
        RECOUNT,
        "const confirmed = x === null ? !holds(h, a, k, 0, level) : holds(h, a, k, 10 * x, level) && !holds(h, a, k, 10 * (x + 1), level);",
        "const confirmed = true;",
        "the recount confirms any threshold",
        "test_both_implementations_agree_and_the_recount_sees_a_changed_value",
    ),
    (
        "NC-30",
        SIG,
        "if ratio < _ONE and _tail(w, ratio) <= c.multiply(_TAIL, numerator):\n            break\n    # Downward",
        "if ratio < _ONE and _tail(w, ratio) <= c.multiply(_TAIL, weight_sum):\n            break\n    # Downward",
        "the upward sum stops against the weights, not against the terms",
        "test_decimal_sum_matches_exact_rational",
    ),
    (
        "NC-31",
        MODEL,
        "applicable = exponent >= GROVER_MIN_EXPONENT",
        "applicable = True",
        "a Grover figure is given where the formula does not describe a search",
        "test_no_grover_figure_where_the_formula_does_not_describe_a_search",
    ),
    (
        "NC-32",
        SIG,
        "    if base is None:\n        return 0\n",
        "    if base is None:\n        return 1\n",
        "a level that fails at one signature is printed as one hundredth",
        "test_threshold_is_the_last_hundredth_that_holds",
    ),
    (
        "NC-27",
        KNOWN,
        '(m.group(2) or "0").ljust(2, "0")',
        '(m.group(2) or "0").rjust(2, "0")',
        "a published figure with one decimal is read as hundredths",
        "test_known_answer_extractor_reads_figures_strictly",
    ),
]


def run(scratch: str, tag: str) -> tuple[list[str], str]:
    report = os.path.join(scratch, f"junit-{tag}.xml")
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "WWQL_REQUIRED": "1"}
    p = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "--tb=no", f"--junitxml={report}", TEST_FILE],
        cwd=scratch,
        env=env,
        capture_output=True,
        text=True,
        timeout=1800,
        check=False,
    )
    failed: set[str] = set()
    suite = ET.parse(report).getroot()
    cases = list(suite.iter("testcase"))
    for case in cases:
        if case.find("failure") is not None or case.find("error") is not None:
            failed.add((case.get("name") or "").split("[")[0])
    summary = (p.stdout.strip().splitlines() or ["no output"])[-1]
    if not cases:
        raise SystemExit(f"{tag}: no test ran ({summary})")
    return sorted(failed), summary


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(__doc__, file=sys.stderr)
        return 64
    scratch, out = os.path.abspath(argv[0]), argv[1]
    if os.path.exists(scratch):
        print(f"{scratch} exists; give a new directory", file=sys.stderr)
        return 64
    os.makedirs(scratch)
    ignore = shutil.ignore_patterns("__pycache__", "*.pyc", ".pytest_cache", ".mypy_cache", ".ruff_cache")
    for name in COPY:
        if os.path.isdir(name):
            shutil.copytree(name, os.path.join(scratch, name), ignore=ignore)
        else:
            shutil.copyfile(name, os.path.join(scratch, name))
    failed, before = run(scratch, "baseline-before")
    if failed:
        print(f"baseline fails: {failed}", file=sys.stderr)
        return 1
    results: list[dict[str, Any]] = []
    for ident, rel, old, new, change, intended in MUTANTS:
        path = os.path.join(scratch, *rel.split("/"))
        with open(path, encoding="ascii", newline="") as fh:
            original = fh.read()
        if original.count(old) != 1:
            print(f"{ident}: the text to change occurs {original.count(old)} times in {rel}", file=sys.stderr)
            return 1
        with open(path, "w", encoding="ascii", newline="") as fh:
            fh.write(original.replace(old, new))
        try:
            failed, _ = run(scratch, ident)
        finally:
            with open(path, "w", encoding="ascii", newline="") as fh:
                fh.write(original)
        verdict = "KILLED" if intended in failed else ("KILLED_BY_ANOTHER_TEST_ONLY" if failed else "SURVIVED")
        results.append({"id": ident, "file": rel, "change": change, "intendedTest": intended, "failedTests": failed, "verdict": verdict})
        print(f"{ident} {verdict} ({len(failed)} failing)")
    failed, after = run(scratch, "baseline-after")
    killed = sum(1 for r in results if r["verdict"] == "KILLED")
    record = {
        "statement": "Each deliberate defect was applied alone to a scratch copy; the suite of signature margins 01 was run on the copy; the copy was restored. A defect is counted only when the test written for it fails.",
        "suite": TEST_FILE,
        "baselineBefore": before,
        "baselineAfter": after,
        "mutants": str(len(results)),
        "killedByIntendedTest": str(killed),
        "results": results,
    }
    with open(out, "w", encoding="ascii", newline="\n") as fh:
        json.dump(record, fh, indent=1, sort_keys=True)
        fh.write("\n")
    ok = killed == len(results) and not failed
    print(f"{killed} of {len(results)} caught by the intended test; baseline after: {after}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
