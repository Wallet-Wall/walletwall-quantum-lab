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
    "verifier-as-measured": "per-call costs of the measured verifier",
    "cheapest-measured-resumed": "cheapest measured compression, seed state saved (no published verifier does this)",
    "cheapest-measured-from-scratch": "cheapest measured implementation as published (whole-message interface, no saved state)",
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
            rows.append([name, "does not compile", "-", "-", "-", "-", "-"])
            continue
        deploy = "yes" if i["deployable"] else f"no ({num(-int(i['eip170Headroom']))} bytes over)"
        correct = f"{i['correct']} of {i['readings']}"
        if i["perBlock"] is None:
            rows.append([name, num(i["runtimeBytes"]), deploy, correct, "no figure", "no figure", "-"])
            continue
        pb = i["perBlock"]
        span = num(pb["first"]) if pb["min"] == pb["max"] else f"{num(pb['min'])} to {num(pb['max'])}"
        rows.append(
            [name, num(i["runtimeBytes"]), deploy, correct, num(i["oneBlockGas"]), span, ratio(pb["max"], vendor["perBlock"]["max"])]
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
        "Each implementation is called through a probe with one entry point; gas is the `gasleft()` difference around the",
        "library call. `Per further block` is the difference between consecutive readings of a ladder of message lengths",
        "(111 bytes plus whole 128-byte blocks), and the last column sets it beside the measured verifier's own",
        "implementation under the profile the verifier was measured with. A gas figure is kept only with a correct digest:",
        "every reading was compared with the SHA-512 of the same bytes computed outside the EVM.",
        "",
        table(
            [
                "Implementation, compiler pipeline",
                "Runtime bytes of the probe",
                "Deployable under EIP-170",
                "Correct digests",
                "Gas, one block",
                "Gas per further block",
                "Relative to the verifier's",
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
        f"at most {num(c['perBlock'])} gas per further block. It hashes a whole message and offers no way to save a state.",
        "",
    ]
    return out


def primitives_section(prim: Any, analysis: Any) -> list[str]:
    rows = []
    for r in prim["rows"]:
        for name in ("F", "H", "Tk", "Tlen"):
            if r[name].get("linear") is not True or r[name].get("knownAnswer") is not True:
                raise ReportError(f"{r['parameterSet']} {name}: no exact per-call figure")
        rows.append([
            short(r["parameterSet"]), r["category"], r["H"]["hash"], num(r["F"]["gas"]), num(r["H"]["gas"]),
            f"{num(r['Tk']['gas'])} ({r['Tk']['values']} values, {r['Tk']['sha512Blocks']} blocks)",
            f"{num(r['Tlen']['gas'])} ({r['Tlen']['values']} values, {r['Tlen']['sha512Blocks']} blocks)",
        ])  # fmt: skip
    m = analysis["model"]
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
        f"{m['hWideOverNarrow']} times as much. Of the {num(m['gasOfHWide'])}, {num(m['vendorPerBlock'])} is one compression as section 2 measures it and",
        f"{num(m['hOverhead'])} is the rest of the call.",
        "",
    ]


def decomposition_section(analysis: Any) -> list[str]:
    rows, slopes = [], []
    for r in analysis["decomposition"]:
        c, p, m = r["counts"], r["parts"], r["measured"]
        rows.append([
            short(r["parameterSet"]), r["category"], num(m["forwardedCallGas"]), f"{c['f']['expected']} ({num(c['f']['min'])} to {num(c['f']['max'])})",
            num(c["h"]), num(c["sha512"]["resumed"]), num(p["sha512"]), num(int(p["sha256F"]) + int(p["sha256HT"])), num(p["other"]),
            r["sha512SharePercent"], r["otherPerChainStep"],
        ])  # fmt: skip
        if r["wide"]:
            slopes.append(
                [
                    short(r["parameterSet"]),
                    r["messageSlope"]["cases"],
                    num(r["messageSlope"]["gasPerBlock"]),
                    num(analysis["model"]["vendorPerBlock"]),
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
    m = analysis["model"]
    return [
        "## 4. The sealed verifications, split by hash function (Derived from two measurements)",
        "",
        "One accepted verification of the same authorization message per set, as sealed by diverse authorization 01 (the",
        "forwarded call, on the network without the cap for categories 3 and 5). The numbers of calls follow from the",
        "parameter set and the message length; the number of `F` calls depends on the signature, so its expectation over",
        "uniform digits is used and its range is shown. `SHA-512` is the `H` and `T` calls at their measured cost plus the",
        "seed block and the message hash at the measured cost per block. `Other` is what remains of the measured",
        "verification: loops, address arithmetic, copies.",
        "",
        table(
            [
                "Set",
                "Category",
                "Measured gas",
                "F calls, expected (range)",
                "H calls",
                "SHA-512 compressions",
                "SHA-512 gas",
                "SHA-256 gas",
                "Other gas",
                "SHA-512 share, percent",
                "Other per F call",
            ],
            rows,
        ),
        "",
        "A second, independent reading of the cost of one compression inside the verifier: the sealed package holds",
        "well-formed cases with messages of many lengths for every set. The least-squares slope of their gas over the",
        "number of blocks of the message hash is set beside the per-block figure of section 2.",
        "",
        table(["Set", "Well-formed sealed cases", "Slope, gas per message block", "Probe, gas per block"], slopes),
        "",
        "### 4.1 The model, checked out of sample",
        "",
        "The projections of section 6 price a verification as: `F` calls times the gas of `F` plus a bookkeeping cost per",
        f"call ({m['bookkeepingPerChainStep']['min']} to {m['bookkeepingPerChainStep']['max']} gas over the six sets), `H` calls times the gas of `H`, the `T` calls ({m['tOverheadPerBlock']['min']} to",
        f"{m['tOverheadPerBlock']['max']} gas per block above one compression), the message hash, and {m['transactionGasPerPayloadByte']['min']} to {m['transactionGasPerPayloadByte']['max']} gas per byte of signature,",
        "key, message and context between the forwarded call and a direct transaction. Each set's transaction is predicted",
        "here from ranges taken over the other five sets only.",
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
        rows.append([
            short(r["parameterSet"]), "FIPS 205" if r["source"] == "fips205" else "SP 800-230 draft", r["category"], num(r["signatureBytes"]),
            num(c["f"]["chainsPerLayer"]), c["f"]["expected"], num(c["h"]), num(s["resumed"]) if r["wide"] else "none", num(s["fromScratch"]) if r["wide"] else "none",
        ])  # fmt: skip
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
    rows, even = [], []
    for r in analysis["projections"]:
        for s in r["scenarios"]:
            low, high = int(s["transactionGasLow"]), int(s["transactionGasHigh"])
            if (high <= cap, low > cap) != (s["verdict"] == "below the cap", s["verdict"] == "above the cap"):
                raise ReportError(f"{r['parameterSet']} {s['id']}: verdict and range disagree")
            kind = "measured set, model" if r["measuredHere"] else "draft set, derived"
            rows.append(
                [
                    short(r["parameterSet"]),
                    r["category"],
                    kind,
                    SCENARIOS[s["id"]],
                    f"{num(low)} to {num(high)}",
                    f"{s['percentOfCapLow']} to {s['percentOfCapHigh']}",
                    s["verdict"],
                ]
            )
        if "breakEvenGasPerBlock" in r:
            b = r["breakEvenGasPerBlock"]
            even.append(
                [
                    short(r["parameterSet"]),
                    r["category"],
                    num(r["counts"]["sha512"]["resumed"]),
                    f"{num(b['pessimistic'])} to {num(b['optimistic'])}",
                ]
            )
    c, m = analysis["cheapest"], analysis["model"]
    return [
        "## 6. What one verification would cost under stated assumptions (Derived)",
        "",
        "Nothing in this section is a measurement of a verifier. Each row applies per-call costs to the counts of section 5",
        "and adds the transaction's own cost. For the six sets of FIPS 205 the first scenario is the model of section 4.1",
        "applied to the set itself. For the three sets of the draft there is nothing to compare with: the measured verifier",
        "fixes lg_w = 4 and cannot verify them, and no verifier of them was found. The percentages are of the",
        f"per-transaction cap of {num(cap)} gas.",
        "",
        table(["Set", "Category", "Kind", "Assumption", "Transaction gas", "Percent of the cap", "Against the cap"], rows),
        "",
        "The gas per SHA-512 compression at which a verification with a saved seed state would meet the cap, with the",
        f"other costs as modelled. Measured: {num(m['vendorPerBlock'])} gas in the measured verifier's implementation; at most {num(c['perBlock'])} in the",
        f"cheapest measured one (`{c['implementation']}`, {PROFILES[c['profile']]}).",
        "",
        table(["Set", "Category", "SHA-512 compressions", "Break-even gas per compression"], even),
        "",
    ]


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
