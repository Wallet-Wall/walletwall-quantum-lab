#!/usr/bin/env python3
"""Render the crypto-validation records (number-free JSON) as Markdown tables.

Every figure in the generated file is read from the records; nothing is typed by hand.
Usage: python -I tools/cv_report.py RECORDS_DIR OUT.md
       python -I tools/cv_report.py --independence-analysis ANALYSIS.json OUT.md
"""

from __future__ import annotations

import json
import os
import sys
from collections import defaultdict
from typing import Any


def load(d: str, name: str) -> Any:
    """A record from a run directory or from an evidence package (records/ and bench/)."""
    p = os.path.join(d, name)
    if not os.path.exists(p):
        p = os.path.join(d, "records", name)
    if not os.path.exists(p):
        return None
    with open(p, encoding="ascii") as fh:
        return json.load(fh)


def table(head: list[str], rows: list[list[str]]) -> str:
    out = ["| " + " | ".join(head) + " |", "| " + " | ".join("---" for _ in head) + " |"]
    out += ["| " + " | ".join(r) + " |" for r in rows]
    return "\n".join(out)


def acvp_section(a: Any) -> str:
    r = a["result"]
    lines = ["## NIST ACVP vectors", ""]
    lines.append("Tests per file: " + ", ".join(f"{k} {v}" for k, v in sorted(r["testsPerFile"].items())) + ".")
    lines.append("")
    rows = [[imp, t["pass"], t["fail"], t["unsupported"], t["error"]] for imp, t in r["totals"].items()]
    lines.append(table(["Implementation", "pass", "fail", "unsupported", "error"], rows))
    lines.append("")
    agg: dict[tuple[str, str, str, str], dict[str, int]] = defaultdict(lambda: defaultdict(int))
    for row in r["table"]:
        key = (row["implementation"], row["alg"], row["testType"], row["setting"])
        for o in ("pass", "fail", "unsupported", "error"):
            agg[key][o] += int(row[o])
    rows = [
        [k[0], k[1], k[2], k[3], str(v["pass"]), str(v["fail"]), str(v["unsupported"]), str(v["error"])] for k, v in sorted(agg.items())
    ]
    lines.append("By interface (all parameter sets of each file together):")
    lines.append("")
    lines.append(table(["Implementation", "Algorithm", "Test", "Interface/pre-hash/mode", "pass", "fail", "unsupported", "error"], rows))
    lines.append("")
    if r["failures"]:
        lines.append(f"Failures and errors ({len(r['failures'])}):")
        lines.append("")
        rows = [
            [
                f["implementation"],
                f["alg"],
                f["testType"],
                f["param"],
                f["setting"],
                f"tg {f['tgId']} tc {f['tcId']}",
                f["outcome"],
                f.get("detail", f.get("expectedValid", ""))[:80],
            ]
            for f in r["failures"][:60]
        ]
        lines.append(table(["Implementation", "Algorithm", "Test", "Parameter set", "Setting", "Case", "Outcome", "Detail"], rows))
    else:
        lines.append("No failures and no errors.")
    return "\n".join(lines)


def interop_section(i: Any) -> str:
    s = i["result"]["summary"]
    lines = ["## Interoperability (synthetic inputs)", ""]

    def show(v: Any) -> str:
        if isinstance(v, dict):
            return "; ".join(f"{k}: {x}" for k, x in v.items()) or "none"
        return str(v)

    lines.append(table(["Measure", "Value"], [[k, show(v)] for k, v in s.items()]))
    lines.append("")
    rows = [
        [
            v["alg"],
            v["param"],
            v["verifier"],
            v["distinctSignatures"],
            v["accepted"],
            v.get("refusedByTheTool", "?"),
            v.get("rejectedCryptographically", "?"),
            v["negativeControlsRejected"] + " of " + v["negativeControls"],
        ]
        for v in i["result"]["verification"]
    ]
    lines.append(
        table(
            [
                "Algorithm",
                "Parameter set",
                "Verifier",
                "Distinct signatures",
                "Accepted",
                "Refused by the tool",
                "Rejected cryptographically",
                "Negative controls rejected",
            ],
            rows,
        )
    )
    return "\n".join(lines)


def malformed_section(m: Any) -> str:
    res = m["result"]
    lines = ["## Malformed inputs", ""]
    lines.append(
        f"{res['summary']['casesWhereEveryImplementationBehavedAsExpected']} of {res['summary']['cases']} cases: every implementation behaved as expected."
    )
    acc = res["summary"]["acceptancesOfMalformedInput"]
    lines.append("Acceptances of malformed input: " + ("none." if not acc else "; ".join(acc)))
    lines.append("")
    impls = sorted({n for c in res["cases"] for n in c["implementations"]})
    rows = []
    for c in res["cases"]:
        cells = []
        for n in impls:
            v = c["implementations"].get(n)
            cells.append(
                "n/a"
                if v is None
                else (
                    ("accept" if v["valid"] else "reject") + ("" if v["detail"] in ("accepted", "rejected") else f" ({v['detail'][:40]})")
                )
            )
        rows.append([c["param"], c["case"], "accept" if c["expectedValid"] else "reject", *cells])
    lines.append(table(["Parameter set", "Case", "Expected", *impls], rows))
    return "\n".join(lines)


def semantics_section(s: Any) -> str:
    res = s["result"]
    lines = ["## Context, interface and pre-hash semantics", ""]
    lines.append(f"{res['summary']['holding']} of {res['summary']['checks']} checks hold.")
    lines.append("")
    rows = []
    for c in res["checks"]:
        detail = "; ".join(f"{n}: {json.dumps(v, sort_keys=True)[:70]}" for n, v in c["implementations"].items())
        rows.append([c["param"], c["check"], "yes" if c["holds"] else "NO", detail[:400]])
    lines.append(table(["Parameter set", "Check", "Holds", "Per implementation"], rows))
    return "\n".join(lines)


def admission_section(a: Any) -> str:
    lines = ["## Key admission probes", ""]
    rows = []
    for p in a["result"]["probes"]:
        detail = "; ".join(f"{n}: {json.dumps(v, sort_keys=True)[:80]}" for n, v in p["implementations"].items())
        rows.append([p["param"], p["probe"], detail[:500]])
    lines.append(table(["Parameter set", "Probe", "Per implementation"], rows))
    return "\n".join(lines)


LEVELS = ("source", "algorithm", "arithmetic", "hashLayer")


def cell(v: Any) -> str:
    """A matrix cell: plain text in records made before INDEPENDENCE-02, otherwise the relation and its basis."""
    return f"{v['relation']} ({v['basis']})" if isinstance(v, dict) else str(v)


def families_table(fams: Any) -> str:
    rows = [
        [
            fam,
            ", ".join(v["implementation"]) or "not measured",
            "yes" if v["documentationApplies"] else "no",
            str(v["identities"]),
            ", ".join(v["hashCode"]) or "none",
            ", ".join(v["latticeArithmetic"]) or "none",
            ", ".join(v["notReviewed"]) or "none",
        ]
        for fam, v in fams.items()
    ]
    head = ["Family", "Implementation", "Documentation applies", "Identities", "Hash code", "Lattice arithmetic", "Not reviewed"]
    return table(head, rows)


def independence_section(x: Any) -> str:
    r = x["result"]
    lines = ["## Implementation independence", ""]
    rows = [[fam, v["source"], v["algorithm"], v["arithmetic"], v["hashLayer"]] for fam, v in r["lineage"].items()]
    lines.append(table(["Family", "Source", "Algorithm", "Arithmetic", "Hash layer"], rows))
    lines.append("")
    rows = [[p["pair"], *(cell(p[level]) for level in LEVELS)] for p in r["pairwise"]]
    lines.append(table(["Pair", "Source", "Algorithm", "Arithmetic", "Hash layer"], rows))
    lines.append("")
    if "families" in r:
        lines.append(families_table(r["families"]))
        lines.append("")
    g = r["rustDependencyGraph"]
    if "crates" in g:
        rows = [[k, v["version"], v["license"], ", ".join(v["hashCrates"]) or "none"] for k, v in g["crates"].items()]
        lines.append(table(["Crate", "Version", "Licence", "Hash crates in its resolved graph"], rows))
        lines.append("")
        rows = [[k, ", ".join(v) or "none"] for k, v in g["sharedResolvedDependencies"].items()]
        lines.append(table(["Pair of crates", "Shared resolved dependencies"], rows))
    env = r["environment"]
    lines.append("")
    lines.append(
        f"OpenSSL command: {' / '.join(env['opensslCommand']['version'][:1])}; CPython {env['python']['version']} with {env['python']['sslModuleOpenssl']}; hashlib SHAKE type {env['python']['hashlibShakeType']}; dilithium-py {env['pythonPackages']['dilithium-py']}."
    )
    return "\n".join(lines)


def bench_section(b: Any) -> str:
    lines = ["## Benchmarks (preliminary)", ""]
    lines.append(
        f"Sessions: {b['sessions']}. Every signature identical across implementations in every session: {'yes' if b['allSignaturesIdentical'] else 'NO'}."
    )
    lines.append("")
    rows = []
    for r in b["rows"]:
        med = int(r["medianOfMediansNs"])
        rows.append(
            [
                r["param"],
                r["implementation"],
                r["op"],
                f"{med / 1000:.1f} us" if med < 10_000_000 else f"{med / 1_000_000:.1f} ms",
                r["relativeSpread"],
            ]
        )
    lines.append(
        table(["Parameter set", "Implementation", "Operation", "Median of session medians", "Spread between sessions (max-min)/min"], rows)
    )
    lines.append("")
    rows = [[r["implementation"], r["op"], r["mlDsa87OverMlDsa65"]] for r in b["ratios87over65"]]
    lines.append(table(["Implementation", "Operation", "ML-DSA-87 / ML-DSA-65"], rows))
    return "\n".join(lines)


def independence_analysis_report(x: Any) -> str:
    """The tables of an INDEPENDENCE-02 analysis (python -m walletwall_quantum.cv reanalyze-independence)."""
    inp = x["input"]
    commit = ((inp.get("provenance") or {}).get("sourceRevision") or {}).get("commit", "unknown")
    doc = x["documented"]
    lines = [
        "# Independence 02: generated tables",
        "",
        "Generated by `tools/cv_report.py --independence-analysis` from `research/independence-02-analysis.json`; do not edit by hand.",
        "",
        f"Input: `{inp['record']}`, SHA-512 `{inp['sha512']}`, measured at commit `{commit}`.",
        "",
        "## Pairwise relations",
        "",
        "Each cell is the relation and what supports it: measured (the dependency graph or the environment),",
        "documented (the reviewed identities and lineage below), both, or none, in which case the relation is unknown.",
        "",
        table(
            ["Pair", "Source", "Algorithm", "Arithmetic", "Hash layer"],
            [[p["pair"], *(cell(p[lv]) for lv in LEVELS)] for p in x["pairwise"]],
        ),
        "",
        "Claims (the Details table gives each relation's):",
        "",
        *(f"- {claim}: {meaning}." for claim, meaning in x["claims"].items()),
        "",
        f"Demonstrated implementation independence: {x['demonstratedIndependence']}.",
        "",
        "## Families (measured identities)",
        "",
        families_table(x["families"]),
        "",
        "## Details",
        "",
        table(
            ["Pair", "Level", "Relation", "Basis", "Claim", "Detail"],
            [[p["pair"], lv, p[lv]["relation"], p[lv]["basis"], p[lv]["claim"], p[lv]["detail"]] for p in x["pairwise"] for lv in LEVELS],
        ),
        "",
        "## Packages both families resolve (measured, compared by name)",
        "",
        table(
            ["Pair", "Packages"],
            [
                [p["pair"], "not measured" if p["measuredSharedPackages"] is None else ", ".join(p["measuredSharedPackages"]) or "none"]
                for p in x["pairwise"]
            ],
        ),
        "",
        "## Documented lineage",
        "",
        table(
            ["Family", "Project", "Written from", "Arithmetic code"],
            [
                [
                    fam,
                    v.get("project", "not documented"),
                    f"{v['basis']['name']} ({v['basis']['kind']}; {v['basis']['source']})" if "basis" in v else "not documented",
                    f"{v['arithmetic']['code']} ({v['arithmetic']['source']})" if "arithmetic" in v else "not documented",
                ]
                for fam, v in doc.items()
            ],
        ),
        "",
        "## Reviewed identities",
        "",
        f"{x['reviewedIdentities']['method']}",
        "",
        table(
            ["Identity", "Kind", "Project", "Carries", "Implementation of", "Note"],
            [
                [identity, e["kind"], e["project"], ", ".join(e["carries"]) or "neither", e.get("family", ""), e["note"]]
                for identity, e in x["reviewedIdentities"]["identities"].items()
            ],
        ),
    ]
    return "\n".join(lines)


def main(argv: list[str]) -> int:
    if len(argv) == 4 and argv[1] == "--independence-analysis":
        with open(argv[2], encoding="ascii") as fh:
            analysis = json.load(fh)
        with open(argv[3], "w", encoding="ascii", newline="\n") as fh:
            fh.write(independence_analysis_report(analysis).rstrip() + "\n")
        return 0
    d, out = argv[1], argv[2]
    parts = [
        "# Crypto validation 01: generated result tables",
        "",
        "Generated by `tools/cv_report.py` from the records of the evidence package; do not edit by hand.",
        "",
    ]
    for name, fn in (
        ("acvp.json", acvp_section),
        ("interop.json", interop_section),
        ("malformed.json", malformed_section),
        ("semantics.json", semantics_section),
        ("admission.json", admission_section),
        ("independence.json", independence_section),
    ):
        rec = load(d, name)
        if rec is not None:
            parts += [fn(rec), ""]
    bench = load(d, os.path.join("bench", "summary.json"))
    if bench is not None:
        parts += [bench_section(bench), ""]
    with open(out, "w", encoding="ascii", newline="\n") as fh:
        fh.write("\n".join(parts).rstrip() + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
