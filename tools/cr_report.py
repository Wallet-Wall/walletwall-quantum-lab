#!/usr/bin/env python3
"""Render the crypto resilience 01 records (number-free JSON) of an evidence package as Markdown tables.

Every figure in the generated file is read from the records; nothing is typed by hand. Upstream text (test comments,
test names) is shown as the batteries give it, with non-ASCII characters transliterated.

Usage: python -I tools/cr_report.py EVIDENCE_DIR OUT.md [--check]
With --check the file is not written: the tool exits 1 unless OUT.md already equals what it would write.
"""

from __future__ import annotations

import json
import os
import sys
from collections import Counter
from typing import Any

ORDER = (
    "accepted-valid",
    "rejected-invalid",
    "composite-pass",
    "unsupported",
    "unavailable",
    "harness-failure",
    "aborted",
    "wrong answer",
    "refusal of a valid input",
    "unassessed",
)
PASSING = ("accepted-valid", "rejected-invalid", "composite-pass")
CODE = {"A": "accepted-valid", "R": "rejected-invalid", "r": "rejected-invalid", "C": "composite-pass", "U": "unsupported",
        "V": "unavailable", "H": "harness-failure", "X": "aborted", "D": "wrong answer", "d": "refusal of a valid input", "N": "unassessed"}  # fmt: skip
STATUS_SHORT = {
    "confirmed-affected": "AFFECTED",
    "confirmed-unaffected-within-tested-conditions": "unaffected (tested)",
    "fixed-upstream-not-evaluated-locally": "fixed upstream, not evaluated",
    "not-applicable": "not applicable",
    "unresolved": "unresolved",
}
# Code points the batteries' own text uses, written as numbers so that this file stays ASCII.
TRANSLIT = {
    0x03C9: "omega",
    0x03BC: "mu",
    0x00A7: "section ",
    0x2014: "-",
    0x2013: "-",
    0x2264: "<=",
    0x2265: ">=",
    0x03B3: "gamma",
    0x03B2: "beta",
    0x03C4: "tau",
    0x03B7: "eta",
    0x2192: "->",
    0x2016: "||",
    0x221E: "inf",
}


def ascii_text(s: Any) -> str:
    out = "".join(TRANSLIT.get(ord(c), c) for c in str(s))
    return "".join(c if " " <= c <= "~" else "?" for c in out).replace("|", "/")


def load(d: str, *parts: str) -> Any:
    with open(os.path.join(d, *parts), encoding="ascii") as fh:
        return json.load(fh)


def table(head: list[str], rows: list[list[str]]) -> str:
    out = ["| " + " | ".join(head) + " |", "| " + " | ".join("---" for _ in head) + " |"]
    out += ["| " + " | ".join(r) + " |" for r in rows]
    return "\n".join(out)


def counts(codes: str) -> Counter[str]:
    return Counter(CODE[c] for c in codes)


def passed(c: Counter[str]) -> int:
    return sum(c[o] for o in PASSING)


def cell(c: Counter[str]) -> str:
    """passes/cases, then every non-pass count by name."""
    n = sum(c.values())
    if n == 0:
        return "-"
    rest = ", ".join(f"{c[o]} {o}" for o in ORDER if o not in PASSING and c[o])
    return f"{passed(c)}/{n}" + (f" ({rest})" if rest else "")


def battery_lines(b: Any) -> list[str]:
    return [
        f"- **{ascii_text(b['name'])}**: {b['repository']} at revision `{b['revision']}` ({b['revisionDate']}), tree "
        f"`{b['tree']}`; licence: {ascii_text(b['licence'])}; {b['filesVerified']} pinned files matched by SHA-512 before use"
        + (f"; executable SHA-512 `{b['executableSha512']}`." if "executableSha512" in b else ".")
    ]


def source_section(w: Any, c: Any) -> list[str]:
    p, rev, v = w["provenance"], w["provenance"]["sourceRevision"], w["versions"]
    rows = [[name, ", ".join(f"{k} {ascii_text(x)}" for k, x in pk.items())] for name, pk in v["implementations"].items()]
    return [
        "## Source and versions",
        "",
        f"Commit `{rev['commit']}` (dirty: {str(rev['dirty']).lower()}). `wwcv` SHA-512 `{p['wwcvExecutableSha512']}`; "
        f"`Cargo.lock` SHA-512 `{v['cargoLockSha512']}`; the binary was built from this lock: {str(v['wwcvBuiltFromThisLock']).lower()}. "
        f"Machine: {v['machine']}; Python {v['python']}.",
        "",
        *battery_lines(w["result"]["battery"]),
        *battery_lines(c["result"]["battery"]),
        "",
        table(["Implementation", "Code under test (locked versions)"], rows),
        "",
        "Unavailable in this run: " + (", ".join(f"{k} ({ascii_text(x)})" for k, x in w["unavailable"].items()) or "none") + ".",
        "",
        "Measured limits (each implementation was asked to sign and to verify a valid empty message; a battery case with "
        "an empty message that such an implementation refuses is unsupported, whatever the battery expected): "
        + ("; ".join(f"{n}: {ascii_text(' / '.join(v.values()))}" for n, v in sorted(w["emptyMessageLimits"].items()) if v) or "none")
        + ".",
        "",
    ]


def matrix_section(w: Any, c: Any) -> list[str]:
    wr, cr = w["result"], c["result"]
    names = list(wr["outcomes"])
    rows = []
    for n in names:
        cw = counts("".join(wr["outcomes"][n].values()))
        ck = counts("".join(wr["keyGenerationOutcomes"][n].values()))
        cc = counts(cr["outcomes"].get(n, ""))
        by_interface = "".join(wr["outcomes"][n].values()).count("r")
        rows.append(
            [
                n,
                str(sum(cw.values())),
                str(cw["accepted-valid"]),
                f"{cw['rejected-invalid']} ({by_interface})",
                str(cw["unsupported"]),
                str(cw["aborted"]),
                str(cw["wrong answer"]),
                str(cw["refusal of a valid input"]),
                str(cw["harness-failure"] + cw["unassessed"] + cw["unavailable"]),
                cell(ck),
                cell(cc),
            ]
        )
    return [
        "## Implementation-resilience matrix",
        "",
        "Wycheproof columns count cases (one test in one form). A pass is an accepted valid input or a rejected invalid "
        "one; the number in brackets after the rejections is how many were refused by the adapter because the "
        "implementation's interface takes fixed-size values. A disagreement is shown as a wrong answer (an invalid input "
        "accepted, a valid one rejected after processing, or different bytes) or as a refusal of a valid input (no answer). "
        "The last two columns give passes out of cases, then every other outcome by name. Unsupported, aborted, unassessed "
        "and unavailable cases are never counted as passes.",
        "",
        table(
            ["Implementation", "Wycheproof cases", "accepted valid", "rejected invalid (by interface)", "unsupported", "aborted",
             "wrong answer", "refusal of a valid input", "harness failure, unassessed or unavailable", "Wycheproof key generation checks", "Crucible tests"],
            rows,
        ),
        "",
    ]  # fmt: skip


def by_kind_section(w: Any) -> list[str]:
    wr = w["result"]
    names = list(wr["outcomes"])
    groups: dict[tuple[str, str], dict[str, Counter[str]]] = {}
    for f in wr["files"]:
        for n in names:
            codes = wr["outcomes"][n][f["path"]]
            for case, code in zip(f["cases"], codes, strict=True):
                groups.setdefault((f["kind"], case["form"]), {}).setdefault(n, Counter())[CODE[code]] += 1
    rows = [[k, form, *[cell(per.get(n, Counter())) for n in names]] for (k, form), per in sorted(groups.items())]
    files = [
        [f["path"], f["param"], f["tests"], str(len(f["cases"])), str(len(f["keyGenerationChecks"])), f"`{f['sha512'][:16]}...`"]
        for f in wr["files"]
    ]
    return [
        "## Wycheproof: files, and outcomes by file kind and form",
        "",
        table(["File", "Parameter set", "Tests", "Cases", "Key generation checks", "SHA-512 (first 16 hex digits)"], files),
        "",
        f"{sum(int(f['tests']) for f in wr['files'])} tests in {len(wr['files'])} files, run as "
        f"{sum(len(f['cases']) for f in wr['files'])} cases, and {sum(len(f['keyGenerationChecks']) for f in wr['files'])} key "
        f"generation checks. Units: {wr['units']}. All three parameter sets together:",
        "",
        table(["Kind", "Form", *names], rows),
        "",
    ]


def by_flag_section(w: Any) -> list[str]:
    wr = w["result"]
    names = list(wr["outcomes"])
    groups: dict[tuple[str, str, str], dict[str, Counter[str]]] = {}
    for f in wr["files"]:
        kind = "verify" if f["kind"] == "verify" else "sign"
        for n in names:
            codes = wr["outcomes"][n][f["path"]]
            for case, code in zip(f["cases"], codes, strict=True):
                for flag in case["flags"]:
                    groups.setdefault((kind, flag, case["expected"]), {}).setdefault(n, Counter())[CODE[code]] += 1
    rows = [[k, flag, exp, *[cell(per.get(n, Counter())) for n in names]] for (k, flag, exp), per in sorted(groups.items())]
    return [
        "## Wycheproof: outcomes by upstream flag",
        "",
        "The flags and expectations are the vectors' own. A case with several flags is counted under each. Signing rows "
        "cover both signing files and both forms.",
        "",
        table(["Operation", "Flag", "Expected", *names], rows),
        "",
    ]


def not_passing_section(w: Any) -> list[str]:
    wr = w["result"]
    grouped: Counter[tuple[str, str, str, str, str, str, str]] = Counter()
    ids: dict[tuple[str, str, str, str, str, str, str], list[str]] = {}
    for r in wr["notPassing"]:
        key = (r["implementation"], r["outcome"] + (f" ({r['mode']})" if r.get("mode") else ""), r["path"].split("/")[-1].replace("_test.json", ""), r["form"],
               "+".join(r.get("flags", [])), ascii_text(r.get("comment", "")), ascii_text(r["why"]))  # fmt: skip
        grouped[key] += 1
        ids.setdefault(key, []).append(str(r.get("tcId", r.get("group", ""))))
    rows = [[*key[:6], ", ".join(ids[key]), key[6]] for key in sorted(grouped)]
    skipped = [[r["implementation"], r["outcome"], r["cases"], ascii_text(r["why"])] for r in wr["notExecuted"]]
    out = ["## Wycheproof: cases that did not pass", ""]
    if rows:
        out += [table(["Implementation", "Outcome", "File", "Form", "Flags", "Upstream comment", "Test ids", "What happened"], rows), ""]
    else:
        out += ["No case disagreed, aborted or failed in the harness.", ""]
    out += ["Cases not executed, grouped by reason:", ""]
    out += [table(["Implementation", "Outcome", "Cases", "Reason"], skipped) if skipped else "None.", ""]
    return out


def crucible_section(c: Any) -> list[str]:
    cr = c["result"]
    names = list(cr["outcomes"])
    tests: dict[str, list[int]] = {}
    meta: dict[str, Any] = {}
    for i, t in enumerate(cr["tests"]):
        base = t["id"][: -len(t["parameterSet"]) - 1] if t["id"].endswith(t["parameterSet"]) else t["id"]
        tests.setdefault(base, []).append(i)
        meta[base] = t
    rows = []
    for base, idx in tests.items():
        t = meta[base]
        rows.append(
            [f"`{base}`", ascii_text(t["name"]), ascii_text(t["bugClass"]), t["severity"]]
            + [cell(counts("".join(cr["outcomes"][n][i] for i in idx if i < len(cr["outcomes"][n])))) for n in names]
        )
    sets = sorted({t["parameterSet"] for t in cr["tests"]})
    out = [
        "## Crucible: the ML-DSA battery",
        "",
        f"Interface: {ascii_text(cr['interface'])}. Units: {cr['units']}. {len(cr['tests'])} cases: {len(tests)} tests on "
        f"{', '.join(sets)}. Each cell is passes out of parameter sets.",
        "",
        table(["Test", "Upstream name", "Upstream bug class", "Upstream severity", *names], rows),
        "",
        table(
            ["Implementation", "Crucible's own summary", "Harness calls by status", "Attribution runs"],
            [
                [
                    n,
                    ascii_text(", ".join(f"{k} {v}" for k, v in (cr["crucibleSummaries"].get(n) or {}).items()) or "-"),
                    ascii_text(
                        "; ".join(
                            f"{fn}: " + ", ".join(f"{k} {v}" for k, v in st.items()) for fn, st in cr["harnessCalls"].get(n, {}).items()
                        )
                        or "-"
                    ),
                    ascii_text(cr["attributionRuns"].get(n, "-")),
                ]
                for n in names
            ],
        ),
        "",
    ]
    if cr["notPassing"] or cr["notRun"]:
        out += [table(["Implementation", "Test", "Outcome", "What happened"],
                      [[r["implementation"], f"`{r['id']}`", r["outcome"] + (f" ({r['mode']})" if r.get("mode") else ""), ascii_text(r["why"])] for r in cr["notPassing"]]
                      + [[n, "(whole battery)", "not run", ascii_text(why)] for n, why in cr["notRun"].items()]), ""]  # fmt: skip
    else:
        out += ["Every test passed on every implementation; no panic and no adapter fault was observed.", ""]
    return out


def controls_section(k: Any) -> list[str]:
    kr = k["result"]
    rows = []
    for r in kr["controls"]:
        flags = "; ".join(f"{x['cases']} {x['kind']} {x['expected']} [{x['flags']}]" for x in r["wycheproof"]["byKindExpectationAndFlags"])
        rows.append(
            [
                f"`{r['control']}`",
                r["wycheproof"]["casesNoLongerPassing"],
                r["wycheproof"]["keyGenerationChecksNoLongerPassing"],
                r["crucible"]["testsNoLongerPassing"],
                (", ".join(r["detectedBy"]) or "NOT DETECTED") + ("" if r["conclusive"] else " (RUN INCONCLUSIVE)"),
                ascii_text(flags) or "-",
                ascii_text(", ".join(f"`{i}`" for i in r["crucible"]["ids"])) or "-",
            ]
        )
    lost = kr["lostSecret"]
    return [
        "## Defect-class controls",
        "",
        f"Base implementation: {kr['base']}. Baseline on the unmodified base: Wycheproof {cell(Counter({o: int(n) for o, n in kr['baseline']['wycheproof'].items()}))}, "
        f"Crucible {cell(Counter({o: int(n) for o, n in kr['baseline']['crucible'].items()}))}; clean: {str(kr['baseline']['clean']).lower()}. "
        f"Every control run conclusive (each case that passed on the base still passes, or became a disagreement or an "
        f"abort): {str(kr['everyControlRunConclusive']).lower()}. "
        f"Controls valid: {str(kr['valid']).lower()}. Every control detected by at least one battery: "
        f"{str(kr['everyControlDetectedByAtLeastOneBattery']).lower()}.",
        "",
        table(
            ["Control", "Wycheproof cases no longer passing", "Wycheproof key generation checks no longer passing",
             "Crucible tests no longer passing", "Detected by", "Wycheproof cases by kind, expectation and flags", "Crucible tests"],
            rows,
        ),
        "",
        f"Lost secret: {ascii_text(lost['statement'])}",
        "",
        table(
            ["Parameter set", "Signature differs from the correct one", "Accepted by the unmodified verifier"],
            [[r["param"], str(r["signatureDiffersFromTheCorrectOne"]).lower(), str(r["acceptedByTheUnmodifiedVerifier"]).lower()] for r in lost["rows"]],
        ),
        "",
    ]  # fmt: skip


def defects_section(d: Any) -> list[str]:
    dr = d["result"]
    names = list(dr["rows"][0]["implementations"])
    summary = [[r["id"], ascii_text(r["title"]), *[STATUS_SHORT[r["implementations"][n]["status"]] for n in names]] for r in dr["rows"]]
    detail = []
    for r in dr["rows"]:
        lib = r["library"]
        named = [n for n in names if r["implementations"][n]["namedLibrary"]]
        probes: Counter[str] = Counter()
        refused = 0
        for n in names:
            refused += int(r["implementations"][n]["probeCasesRefused"])
            for o, v in r["implementations"][n]["probeCases"].items():
                probes[o] += int(v)
        probe_cell = (
            "no probe" if not sum(probes.values()) else cell(probes) + (f"; {refused} of the disagreements are refusals" if refused else "")
        )
        detail.append(
            [
                r["id"],
                ascii_text("; ".join(s["id"] for s in r["sources"])),
                ascii_text(r["class"]),
                ascii_text(r["basis"]),
                "-"
                if lib is None
                else ascii_text(
                    f"{lib['package']} {lib['affected'] or 'range not given'}; fixed {lib['fixed'] or 'not given'}; locked {', '.join(lib['lockedVersions'])}; "
                    f"a locked version in range: {str(lib['aLockedVersionIsInTheAffectedRange']).lower() if lib['aLockedVersionIsInTheAffectedRange'] is not None else 'unknown'}"
                ),
                ", ".join(named) or "-",
                probe_cell,
            ]
        )
    return [
        "## Published defects: status of the locked versions",
        "",
        f"{dr['register']['defects']} register entries, reviewed {dr['register']['reviewedAt']}; machine {dr['machine']}. "
        "Statuses are derived from the records by fixed rules (`python/walletwall_quantum/cv/defects.py`): AFFECTED = a "
        "probe case got a wrong answer or the implementation aborted; unaffected (tested) = at least one probe case "
        "executed and every executed one passed (a refused case is not executed and decides nothing); fixed upstream, "
        "not evaluated = no probe can measure it and every locked version is "
        "outside the published range; unresolved = nothing here settles it. A status describes these probes on these "
        "versions on this machine, not the absence of the defect class.",
        "",
        table(["Id", "Defect", *names], summary),
        "",
        table(["Id", "Source", "Class", "Basis", "Library and versions", "Implementations using that library", "Probe cases, all implementations"], detail),
        "",
    ]  # fmt: skip


def verification_section(d: str) -> list[str]:
    out = ["## Reproduction and tests", ""]
    rep = load(d, "verification", "reproduction.json")
    rows = [[s["record"], str(s["resultIdentical"]).lower(), f"`{s['resultSha512Run1'][:16]}...`"] for s in rep["records"]]
    out += [
        ascii_text(rep["statement"]),
        "",
        table(["Record", "Result identical in both runs", "Result SHA-512 (first 16 hex digits)"], rows),
        "",
    ]
    tests = load(d, "verification", "test-runs.json")
    out += [f"Test suite at the producing commit: {ascii_text(tests['summary'])} (`{ascii_text(tests['suite'])}`).", ""]
    nc = load(d, "verification", "negative-controls.json")
    out += [
        f"Negative controls on the new code: {nc['killedByIntendedTest']} of {nc['mutants']} deliberate changes made their intended test fail.",
        "",
    ]
    return out


def render(d: str) -> str:
    w, c, k, df = (load(d, "records", f"{n}.json") for n in ("wycheproof", "crucible", "controls", "defects"))
    lines = [
        "# Crypto resilience 01: results",
        "",
        "Generated by `tools/cr_report.py` from the records in `evidence/crypto-resilience-01`. Do not edit: regenerate.",
        "These tables report conformance and negative testing only. They do not measure execution time, side channels,",
        "fault behaviour, the soundness of the schemes or how keys are generated in deployment.",
        "",
        *source_section(w, c),
        *matrix_section(w, c),
        *by_kind_section(w),
        *by_flag_section(w),
        *not_passing_section(w),
        *crucible_section(c),
        *controls_section(k),
        *defects_section(df),
        *verification_section(d),
    ]
    return "\n".join(lines).rstrip("\n") + "\n"


def main(argv: list[str]) -> int:
    args = [a for a in argv[1:] if a != "--check"]
    if len(args) != 2:
        print(__doc__, file=sys.stderr)
        return 64
    text = render(args[0])
    if "--check" in argv[1:]:
        with open(args[1], encoding="ascii", newline="") as fh:
            same = fh.read() == text
        print("results tables match the sealed package" if same else "results tables DIFFER from the sealed package")
        return 0 if same else 1
    with open(args[1], "w", encoding="ascii", newline="\n") as fh:
        fh.write(text)
    print(f"wrote {args[1]}: {len(text.splitlines())} lines")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
