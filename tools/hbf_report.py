#!/usr/bin/env python3
"""Render the hash-based feasibility 01 records (number-free JSON) of an evidence package as Markdown tables.

Every figure in the generated file is read from the records. Measured figures come from the records of the EVM
measurement; derived figures come from the analysis record, which names the sealed package of diverse authorization
01 it split. The tool refuses a package whose analysis was not computed from the records beside it, and one with an
empty table.

Usage: python -I tools/hbf_report.py EVIDENCE_DIR OUT.md [--check]
With --check the file is not written: the tool exits 1 unless OUT.md already equals what it would write.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
from typing import Any

EVM_RECORDS = ("environment", "deployments", "digests", "primitives")
SCENARIOS = {
    "verifier-as-measured": "the measured verifier's costs",
    "cheapest-measured-resumed": "cheapest measured compression, seed state saved (no published code does this)",
    "cheapest-measured-from-scratch": "cheapest measured implementation as published",
    "sha256-price": "SHA-512 at the gas measured for the SHA-256 path (no such precompile is proposed)",
}
NAMES = {
    "skale": "skalenetwork/slhdsa-solidity (the measured verifier's own)",
    "scl": "get-smooth/crypto-lib",
    "nitro": "base/nitro-validator",
    "rarimo": "rarimo/passport-contracts",
}
PROFILES = {"ir": "IR pipeline", "legacy": "legacy pipeline"}


class ReportError(RuntimeError):
    """The package cannot be rendered truthfully."""


def load(d: str, *parts: str) -> Any:
    with open(os.path.join(d, *parts), encoding="ascii") as fh:
        return json.load(fh)


def sha512_file(path: str) -> str:
    with open(path, "rb") as fh:
        return hashlib.sha512(fh.read()).hexdigest()


def table(head: list[str], rows: list[list[str]]) -> str:
    if not rows:
        raise ReportError(f"no rows for the table {head}")
    out = ["| " + " | ".join(head) + " |", "| " + " | ".join("---" for _ in head) + " |"]
    out += ["| " + " | ".join(r) + " |" for r in rows]
    return "\n".join(out)


def num(x: Any) -> str:
    return f"{int(x):,}"


def span(low: Any, high: Any) -> str:
    """One figure, or a range when the two ends differ."""
    return num(low) if int(low) == int(high) else f"{num(low)} to {num(high)}"


def short(name: str) -> str:
    return name.replace("SLH-DSA-SHA2-", "")


def ratio(a: Any, b: Any) -> str:
    """a / b with two decimals (round half up), by integer arithmetic."""
    a, b = int(a), int(b)
    h = (a * 200 + b) // (2 * b)
    return f"{h // 100}.{h % 100:02d}"


def source_section(env: Any, analysis: Any) -> list[str]:
    up = env["upstream"]
    rows = [
        [
            "the measured SLH-DSA verifier",
            up["verifier"]["repository"],
            f"`{up['verifier']['commit']}`",
            up["verifier"]["license"],
            "measured",
        ]
    ]
    for key in sorted(up["sha512"]):
        u = up["sha512"][key]
        rows.append(
            [
                f"SHA-512 implementation `{key}`",
                u["repository"],
                f"`{u['commit']}`",
                u["license"],
                "measured" if u["measured"] else "read, not measured",
            ]
        )
    b = env["solc"]["builds"]
    if len(b) != 1:
        raise ReportError("one compiler build expected")
    pkg = analysis["inputs"]["sealedPackage"]
    return [
        "## 1. Where the figures come from",
        "",
        f"Simulated EVM: `{env['evm']['capped']['client']}`, node `{env['node']}`, compiler solc `{b[0]['version']}`. Three",
        f"local networks: the rules in force (`{env['evm']['capped']['hardfork']}`, per-transaction cap {num(env['evm']['capped']['txGasCap'])} gas),",
        f"the rules before the cap (`{env['evm']['uncapped']['hardfork']}`, {num(env['evm']['uncapped']['blockGasLimit'])} gas per block), and the latter without",
        "the contract size limits. A figure from the second is not a transaction Ethereum accepts today when it exceeds the",
        "cap; a figure from the third belongs to code that cannot be deployed today.",
        "",
        table(["Upstream", "Repository", "Commit", "Licence", "Use"], rows),
        "",
        f"{up['verifier']['files']} verifier files and {up['sha512Files']} SHA-512 upstream files were compared with their pinned SHA-512 before",
        "anything was compiled.",
        "",
        "Whole verifications are not measured again here. They are read from the sealed package of diverse authorization",
        f"01 (`{pkg['subject']}`, vector `{pkg['vector']}`), manifest identity",
        "",
        f"`{pkg['manifestIdentity']}`",
        "",
    ]


def implementations_section(analysis: Any, env: Any) -> list[str]:
    vendor = next(i for i in analysis["implementations"] if (i["implementation"], i["profile"]) == ("skale", "ir"))
    rows = []
    for i in analysis["implementations"]:
        name = f"{NAMES[i['implementation']]}, {PROFILES[i['profile']]}"
        if not i["compiled"]:
            rows.append([name, "does not compile", "-", "-", "-", "-", "-", "-"])
            continue
        deploy = "yes" if i["deployable"] else f"no ({num(-int(i['eip170Headroom']))} bytes over)"
        correct = f"{i['correct']} of {i['readings']}"
        state = "yes" if i["resumable"] else "no"
        if i["perBlock"] is None:
            rows.append([name, num(i["runtimeBytes"]), deploy, correct, "no figure", "no figure", "-", state])
            continue
        pb = i["perBlock"]
        rows.append(
            [
                name,
                num(i["runtimeBytes"]),
                deploy,
                correct,
                num(i["oneBlockGas"]),
                span(pb["min"], pb["max"]),
                ratio(pb["max"], vendor["perBlock"]["max"]),
                state,
            ]
        )
    errors = [
        f"- {NAMES[i['implementation']]}, {PROFILES[i['profile']]}: `{i['compileError']}`"
        for i in analysis["implementations"]
        if not i["compiled"]
    ]
    unmeasured = sorted(k for k, u in env["upstream"]["sha512"].items() if not u["measured"])
    c = analysis["cheapest"]
    out = [
        "## 2. SHA-512 of whole messages, by published implementation (Measured)",
        "",
        "Each implementation is called through a probe contract of its own with one entry point; gas is the `gasleft()`",
        "difference around the library call. `Per further block` is the difference between consecutive readings of a",
        "ladder of message lengths (111 bytes plus whole 128-byte blocks). `Relative` sets its largest value beside that of",
        "the measured verifier's own implementation under the profile the verifier was measured with. `State can be saved`",
        "says whether the published interface lets a caller keep the state after a block and resume from it. A gas figure",
        "is kept only with a correct digest: every reading was compared with the SHA-512 of the same bytes computed outside",
        "the EVM.",
        "",
        table(
            [
                "Implementation, compiler pipeline",
                "Runtime bytes of the probe",
                "Deployable under EIP-170",
                "Correct digests",
                "Gas, one block",
                "Gas per further block",
                "Relative",
                "State can be saved",
            ],
            rows,
        ),
        "",
    ]
    if errors:
        out += ["Does not compile under the named pipeline (first compiler error line):", "", *errors, ""]
    if unmeasured:
        out += [
            f"Read and not measured: {', '.join('`' + k + '`' for k in unmeasured)} (its own header says the work is not working yet).",
            "",
        ]
    out += [
        f"The cheapest deployable implementation with every digest correct is `{c['implementation']}` under the {PROFILES[c['profile']]}:",
        f"at most {num(c['perBlock'])} gas per further block, in its own probe."
        + ("" if c["resumable"] else " Its published interface hashes a whole message and offers no way to save a state."),
        "",
    ]
    return out


def primitives_section(prim: Any, analysis: Any) -> list[str]:
    rows = []
    for r in prim["rows"]:
        for name in ("F", "H", "Tk", "Tlen"):
            if r[name].get("linear") is not True or r[name].get("knownAnswer") is not True:
                raise ReportError(f"{r['parameterSet']} {name}: no exact per-call figure")
        rows.append(
            [
                short(r["parameterSet"]),
                r["category"],
                r["H"]["hash"],
                num(r["F"]["gas"]),
                num(r["H"]["gas"]),
                f"{num(r['Tk']['gas'])} ({r['Tk']['values']} values, {r['Tk']['sha512Blocks']} blocks)",
                f"{num(r['Tlen']['gas'])} ({r['Tlen']['values']} values, {r['Tlen']['sha512Blocks']} blocks)",
            ]
        )
    m = analysis["model"]
    fit = m["callFit"]
    return [
        "## 3. The measured verifier's own hash functions, one call at a time (Measured)",
        "",
        "`F`, `H` and `T` of FIPS 205 section 11.2 as the pinned library implements them, called in a loop by",
        "`evm/probe/HbfPrimitives.sol`. Each figure is exact: the readings for several loop lengths differ by the same",
        "whole number of gas per call (it includes the probe's loop step). Every output was compared with the standard's",
        "formula computed outside the EVM. `F` uses SHA-256 in every set; `H` and `T` use SHA-256 for n = 16 and SHA-512",
        "for n = 24 and n = 32. `blocks` counts SHA-512 compressions after the saved seed state.",
        "",
        table(["Set", "Category", "Hash of H and T", "F", "H", "T over the FORS roots", "T over a WOTS+ key"], rows),
        "",
        f"One `H` costs {num(m['gasOfHWide'])} gas with SHA-512 in contract code and {num(m['gasOfHNarrow'])} gas with the SHA-256 precompile:",
        f"{m['hWideOverNarrow']} times as much.",
        "",
        "Derived from the table: the `H` and `T` readings of the SHA-512 sets lie on one line, "
        f"{num(fit['fixed'])} gas per call plus {num(fit['perBlockInContext'])} gas",
        f"per block; no reading is further than {num(fit['largestDistance'])} gas from it. So one compression costs {num(fit['perBlockInContext'])} gas inside this build,",
        f"{num(m['contextPenalty'])} more than the {num(m['perBlockIsolated'])} that section 2 reads for the same source in a probe of its own. The same code",
        "costs differently in different contracts; that difference is carried below as the context penalty.",
        "",
    ]


def decomposition_section(analysis: Any) -> list[str]:
    rows, slopes = [], []
    m = analysis["model"]
    for r in analysis["decomposition"]:
        c, p, meas = r["counts"], r["parts"], r["measured"]
        rows.append(
            [
                short(r["parameterSet"]),
                r["category"],
                num(meas["forwardedCallGas"]),
                f"{c['f']['expected']} ({num(c['f']['min'])} to {num(c['f']['max'])})",
                num(c["h"]),
                num(c["sha512"]["resumed"]),
                num(p["sha512Compressions"]),
                num(p["sha512AroundCompressions"]),
                num(int(p["sha256F"]) + int(p["sha256HT"])),
                num(p["other"]),
                r["sha512SharePercent"],
                r["remainderPerExpectedF"],
            ]
        )
        if r["wide"]:
            slopes.append(
                [
                    short(r["parameterSet"]),
                    r["messageSlope"]["cases"],
                    num(r["messageSlope"]["gasPerBlock"]),
                    num(m["callFit"]["perBlockInContext"]),
                    num(m["perBlockIsolated"]),
                ]
            )
    checks = [
        [
            short(r["parameterSet"]),
            num(r["measured"]),
            f"{num(r['predictedLow'])} to {num(r['predictedHigh'])}",
            "yes" if r["inside"] else f"no, by {r['missPercent']} percent",
        ]
        for r in analysis["outOfSample"]
    ]
    return [
        "## 4. The sealed verifications, split by hash function (Derived from two measurements)",
        "",
        "One accepted verification of the same authorization message per set, as sealed by diverse authorization 01 (the",
        "forwarded call on the network without the cap). The numbers of calls follow from the parameter set and the",
        "message length. `Gas of the compressions` is their number times the in-context cost of section 3. `Around them`",
        "is the rest of the `H` and `T` calls. `SHA-256` is `F`, and for n = 16 also `H` and `T`, at their measured cost.",
        "`Remainder` is what the measured verification cost beyond all of these: loops, address arithmetic, copies. The",
        "number of `F` calls depends on the signature; its expectation over uniform digits is used, so the remainder, and",
        "the last column, also carry the difference between the expected and the actual number for the signature measured.",
        "",
        table(
            [
                "Set",
                "Category",
                "Measured gas",
                "F calls, expected (range)",
                "H calls",
                "SHA-512 compressions",
                "Gas of the compressions",
                "Around them",
                "SHA-256 gas",
                "Remainder",
                "Compressions' share, percent",
                "Remainder per expected F call",
            ],
            rows,
        ),
        "",
        "A second reading from the sealed package alone: its well-formed cases have messages of many lengths for every",
        "set. The least-squares slope of their gas over the number of blocks of the message hash is shown beside the two",
        "per-block figures. The slope also carries the copies of a longer message and the variation of the `F` calls, so it",
        "is not a reading of one compression; it is expected near the in-context figure.",
        "",
        table(
            ["Set", "Well-formed sealed cases", "Slope, gas per message block", "In context, gas per block", "Probe, gas per block"], slopes
        ),
        "",
        "### 4.1 The counting, checked out of sample on sets of the FIPS 205 shape",
        "",
        "Each measured transaction is predicted from its own hash calls and from two quantities taken over the other five",
        f"sets only: the remainder per expected `F` call ({m['remainderPerExpectedF']['min']} to {m['remainderPerExpectedF']['max']} gas over all six) and the gas per byte of",
        f"signature, key, message and context between the forwarded call and a direct transaction ({m['transactionGasPerPayloadByte']['min']} to {m['transactionGasPerPayloadByte']['max']}). All six",
        "sets are sets of FIPS 205, with its Winternitz parameter and its many tree layers: the check says nothing about a",
        "set of another shape.",
        "",
        table(["Set", "Measured transaction gas", "Predicted from the other five", "Inside the range"], checks),
        "",
    ]


def parameters_section(analysis: Any) -> list[str]:
    sources = analysis["inputs"]["parameterSets"]["sources"]
    rows = []
    for r in analysis["projections"]:
        c = r["counts"]
        s = c["sha512"]
        rows.append(
            [
                short(r["parameterSet"]),
                "FIPS 205" if r["source"] == "fips205" else "SP 800-230 draft",
                r["category"],
                num(r["signatureBytes"]),
                num(c["f"]["chainsPerLayer"]),
                c["f"]["expected"],
                num(c["h"]),
                num(s["resumed"]) if r["wide"] else "none",
                num(s["fromScratch"]) if r["wide"] else "none",
            ]
        )
    lines = [
        f"- `{k}`: {v['document']}. Status: {v['status']}. Signatures per key: 2^{v['signatureLimitLog2']}. Hash functions: {v['instantiation']}."
        for k, v in sorted(sources.items())
    ]
    return [
        "## 5. Parameter sets and the hash calls of one verification (Published values; derived counts)",
        "",
        *lines,
        "",
        f"Counts are for a message of {analysis['model']['messageBytes']} bytes with its context. `resumed` computes the seed block once; `from scratch`",
        "hashes every input whole.",
        "",
        table(
            [
                "Set",
                "Source",
                "Category",
                "Signature bytes",
                "WOTS+ chains per layer",
                "F calls, expected",
                "H calls",
                "SHA-512 compressions, resumed",
                "SHA-512 compressions, from scratch",
            ],
            rows,
        ),
        "",
    ]


def projection_section(analysis: Any) -> list[str]:
    cap = int(analysis["txGasCap"])
    rows, even, bounds = [], [], []
    for r in analysis["projections"]:
        for s in r["scenarios"]:
            low, high = int(s["transactionGasLow"]), int(s["transactionGasHigh"])
            if (high <= cap, low > cap) != (s["verdict"] == "below the cap", s["verdict"] == "above the cap"):
                raise ReportError(f"{r['parameterSet']} {s['id']}: verdict and range disagree")
            if s["isMeasurement"] and not (r["measuredHere"] and low == high):
                raise ReportError(f"{r['parameterSet']} {s['id']}: marked as a measurement")
            kind = "measured" if s["isMeasurement"] else ("what-if on a measured set" if r["measuredHere"] else "derived for a draft set")
            label = "as measured (sealed)" if s["isMeasurement"] else SCENARIOS[s["id"]]
            rows.append(
                [
                    short(r["parameterSet"]),
                    r["category"],
                    kind,
                    label,
                    span(low, high),
                    span_text(s["percentOfCapLow"], s["percentOfCapHigh"]),
                    s["verdict"],
                ]
            )
        b = r["breakEvenGasPerCompression"]
        if r["wide"]:
            even.append(
                [
                    short(r["parameterSet"]),
                    r["category"],
                    num(r["counts"]["sha512"]["resumed"]),
                    "none: above the cap at any cost" if b is None else span(b["low"], b["high"]),
                ]
            )
        if "remainderBoundedBy" in r:
            bounds.append(f"`{short(r['parameterSet'])}` by `{short(r['remainderBoundedBy'])}`")
    c, m = analysis["cheapest"], analysis["model"]
    return [
        "## 6. What one verification would cost under stated assumptions (Derived)",
        "",
        "Only the rows marked `measured` are measurements. The others are of two kinds.",
        "",
        "- **What-if on a measured set.** The measured transaction, with the cost of its SHA-512 compressions exchanged and",
        "  nothing else changed. A compression that was only measured in a probe of its own is priced as a range: from",
        f"  its probe figure to that figure plus the context penalty of section 3 ({num(c['perBlock'])} to {num(c['perBlockInContextHigh'])} gas for the cheapest).",
        "- **Derived for a draft set.** Hash calls from the counts of section 5 at the per-call costs of section 3, plus a",
        "  remainder that is bounded, not known: at least the smallest remainder per expected `F` call of section 4, at most",
        "  the whole remainder of the measured set with the same n and the smallest signature, which has more tree",
        f"  layers, more chains and more signature bytes ({', '.join(bounds)}). The upper bound is an assumption. No verifier",
        "  of a draft set was run: the measured verifier fixes lg_w = 4 and cannot verify them, and none was found.",
        "",
        f"The percentages are of the per-transaction cap of {num(cap)} gas.",
        "",
        table(["Set", "Category", "Kind", "Assumption", "Transaction gas", "Percent of the cap", "Against the cap"], rows),
        "",
        "The gas per SHA-512 compression at which a verification with a saved seed state would meet the cap, everything",
        f"else as above. For comparison: {num(m['callFit']['perBlockInContext'])} gas in the measured verifier's own build, {num(m['perBlockIsolated'])} for the same source in a",
        f"probe of its own, and {num(c['perBlock'])} for the cheapest measured (`{c['implementation']}`, {PROFILES[c['profile']]}) in a probe of its own.",
        "",
        table(["Set", "Category", "SHA-512 compressions", "Break-even gas per compression"], even),
        "",
    ]


def span_text(low: str, high: str) -> str:
    return low if low == high else f"{low} to {high}"


def verification_section(d: str) -> list[str]:
    rep, nc, tests = (load(d, "verification", f"{n}.json") for n in ("reproduction", "negative-controls", "test-runs"))
    if rep["allIdentical"] is not True:
        raise ReportError("the two runs are not identical")
    if nc["killedByIntendedTest"] != nc["mutants"]:
        raise ReportError("a negative control survived")
    rows = [[r["id"], r["change"], f"`{r['file']}`", r["verdict"]] for r in nc["results"]]
    return [
        "## 7. Verification records",
        "",
        f"Produced from commit `{rep['commit']}`. {rep['statement']}",
        "",
        f"Test suites at that commit: {tests['summary']} (Python); {tests['nodeSummary']} (Node.js).",
        "",
        f"Negative controls: {nc['killedByIntendedTest']} of {nc['mutants']} deliberate changes to the new code were caught by the test written for",
        "that behaviour.",
        "",
        table(["Id", "Change", "File", "Result"], rows),
        "",
    ]


def render(d: str) -> str:
    env, _deployments, digests, prim = (load(d, "records", "evm", f"{n}.json") for n in EVM_RECORDS)
    analysis = load(d, "records", "analysis.json")
    for name in EVM_RECORDS:
        if analysis["inputs"]["evmRecords"][name] != sha512_file(os.path.join(d, "records", "evm", f"{name}.json")):
            raise ReportError(f"the analysis was not computed from this package's {name} record")
    if analysis["inputs"]["parameterSets"]["sha512"] != sha512_file(os.path.join(d, "inputs", "parameter-sets.json")):
        raise ReportError("the analysis was not computed from this package's parameter sets")
    if not any(r["measured"] for r in digests["rows"]):
        raise ReportError("no digest was measured")
    lines = [
        "# Hash-based feasibility 01: generated tables",
        "",
        "Generated by `tools/hbf_report.py` from the evidence package `evidence/hash-based-feasibility-01`. Do not edit:",
        "CI renders the package again and compares. Gas is gas on a local simulated EVM, not a fee. `Measured` sections",
        "repeat records; `Derived` sections are arithmetic on them and are not measurements of any verifier.",
        "",
        *source_section(env, analysis),
        *implementations_section(analysis, env),
        *primitives_section(prim, analysis),
        *decomposition_section(analysis),
        *parameters_section(analysis),
        *projection_section(analysis),
        *verification_section(d),
    ]
    text = "\n".join(lines).rstrip("\n") + "\n"
    text.encode("ascii")
    return text


def main(argv: list[str]) -> int:
    args = [a for a in argv[1:] if a != "--check"]
    check = "--check" in argv[1:]
    if len(args) != 2:
        print(__doc__, file=sys.stderr)
        return 64
    try:
        text = render(args[0])
    except (ReportError, OSError, KeyError, ValueError, StopIteration) as exc:
        print(f"cannot render: {exc!r}", file=sys.stderr)
        return 1
    if check:
        try:
            with open(args[1], encoding="ascii", newline="") as fh:
                current = fh.read()
        except OSError as exc:
            print(f"cannot read {args[1]}: {exc}", file=sys.stderr)
            return 1
        if current != text:
            print(f"{args[1]} is not the rendering of {args[0]}", file=sys.stderr)
            return 1
        print(f"{args[1]} is the rendering of {args[0]}")
        return 0
    with open(args[1], "w", encoding="ascii", newline="\n") as fh:
        fh.write(text)
    print(f"wrote {args[1]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
