#!/usr/bin/env python3
"""Render the diverse authorization 01 records (number-free JSON) of an evidence package as Markdown tables.

Every figure in the generated file is read from the records, or computed from them by the arithmetic its column
names. One table sets this package's figures beside figures of the accepted verifier economics 01 package, which is
read from EVIDENCE_DIR/../verifier-economics-01.

Usage: python -I tools/da_report.py EVIDENCE_DIR OUT.md [--check]
With --check the file is not written: the tool exits 1 unless OUT.md already equals what it would write.
"""

from __future__ import annotations

import json
import os
import sys
from typing import Any

MADE_HERE = ("negative", "control")
VECTOR = "AM1/A-TRANSFER-NATIVE"


def load(d: str, *parts: str) -> Any:
    with open(os.path.join(d, *parts), encoding="ascii") as fh:
        return json.load(fh)


def table(head: list[str], rows: list[list[str]]) -> str:
    out = ["| " + " | ".join(head) + " |", "| " + " | ".join("---" for _ in head) + " |"]
    out += ["| " + " | ".join(r) + " |" for r in rows]
    return "\n".join(out)


def num(x: Any) -> str:
    return f"{int(x):,}"


def pct(a: Any, b: Any) -> str:
    """How much a exceeds b, in percent of b with one decimal (round half up), by integer arithmetic."""
    a, b = int(a), int(b)
    tenths = (abs(a - b) * 2000 + b) // (2 * b)
    return f"{'-' if a < b and tenths else ''}{tenths // 10}.{tenths % 10}"


def vendor_gas(text: str) -> int:
    """The vendor's figure, written like 26.4M, as gas."""
    whole, _, frac = text.rstrip("M").partition(".")
    assert text.endswith("M") and whole.isdigit() and len(frac) == 1 and frac.isdigit(), text
    return int(whole) * 1_000_000 + int(frac) * 100_000


def short(name: str) -> str:
    return name.replace("SLH-DSA-SHA2-", "")


def source_section(comp: Any, env: Any) -> list[str]:
    rev = comp["provenance"]["sourceRevision"]
    v = comp["versions"]
    impl_rows = []
    for name in comp["implementations"]:
        packages = ", ".join(f"{k} {val}" for k, val in sorted(v["implementations"][name].items()))
        impl_rows.append([f"`{name}`", packages, comp["result"]["implementations"][name]])
    up = env["upstream"]
    prof = up["vendorProfile"]
    nets = [
        [
            f"`{e['network']}`",
            e["hardfork"],
            num(e["txGasCap"]) if e["txGasCap"] != "none" else "none",
            num(e["blockGasLimit"]),
            use,
        ]
        for e, use in (
            (env["evm"]["capped"], "Ethereum's rules in force: what a transaction may do today"),
            (env["evm"]["uncapped"], "the rules before the per-transaction cap: what a verification the cap forbids would cost"),
        )
    ]
    ml = env["mldsaUpstream"]
    commits = sorted({c["commit"] for c in ml["commits"].values()})
    return [
        "## 1. What ran",
        "",
        f"Source revision `{rev['commit']}`, working tree {'clean' if rev['dirty'] is False else 'NOT CLEAN'}.",
        "",
        table(["Implementation", "Packages", "Provides"], impl_rows),
        "",
        f"Simulated EVM: {env['evm']['capped']['client']}, Node.js {env['node'].lstrip('v')}, "
        + ", ".join(f"{k} {val}" for k, val in sorted(env["packages"].items()))
        + ".",
        "",
        table(["Network", "Hardfork", "Gas cap per transaction", "Block gas limit", "Used for"], nets),
        "",
        f"SLH-DSA verifier measured: {up['verifier']['repository']} at `{up['verifier']['commit']}` ({up['verifier']['license']}), with",
        f"{up['interface']['repository']} at `{up['interface']['commit']}` ({up['interface']['license']}); {up['files']} files pinned by SHA-512",
        f"(`evm/slh-upstream.lock.json`). Compiled with the vendor's own profile: solc {prof['compiler']}, EVM version {prof['evmVersion']},",
        f"via-IR, optimizer runs {num(prof['optimizer']['runs'])}. The vendor states that the code is unaudited.",
        "",
        f"ML-DSA verifiers used beside it (verifier economics 01, unchanged): {ml['repository']} at "
        + " and ".join(f"`{c}`" for c in commits)
        + f" ({ml['license']}), solc {ml['compiler']}.",
        "",
    ]


def composition_section(comp: Any) -> list[str]:
    r = comp["result"]
    pairs = r["pairs"]
    ids = [c["id"] for c in pairs[0]["checks"]]
    rows = []
    for i in ids:
        cells = []
        first = None
        for p in pairs:
            c = next(x for x in p["checks"] if x["id"] == i)
            first = first or c
            want = ("accepted",) if c["expect"] == "accepted" else ("rejected", "refused")
            given = [val for val in c["opinions"].values() if val != "unsupported"]
            cells.append(f"{sum(1 for val in given if val in want)} of {len(given)}" + ("" if c["holds"] else " DOES NOT HOLD"))
        assert first is not None
        rows.append([f"`{i}`", first["construction"], first["what"], first["expect"], *cells])
    size_rows = [
        [
            p["pair"],
            f"{p['categories']['mlDsa']} and {p['categories']['slhDsa']}",
            num(p["sizes"]["publicKeysBytes"]),
            num(p["sizes"]["signaturesBytes"]),
            num(p["sizes"]["outerSignedBytes"]["ml-inside"]),
            num(p["sizes"]["outerSignedBytes"]["slh-inside"]),
        ]
        for p in pairs
    ]
    signers: dict[str, set[int]] = {}
    for p in pairs:
        for s in p["signatures"]:
            scheme = "ML-DSA" if s["parameterSet"].startswith("ML-DSA") else "SLH-DSA"
            assert set(s["signedBy"].values()) == {"identical"}
            signers.setdefault(scheme, set()).add(len(s["signedBy"]))
    s = r["summary"]
    return [
        "## 2. Two signatures joined: concatenation and strong nesting",
        "",
        "Two published constructions, executed with an ML-DSA and an SLH-DSA key on every implementation:",
        "",
        f"- concatenation: {r['sources']['concatenation']};",
        f"- strong nesting: {r['sources']['strongNesting']}.",
        "",
        "Each row is one verification. The pair columns give how many implementations gave the expected answer, out of",
        "those that gave an answer. `ml` and `slh` name the component; `ml-inside` and `slh-inside` name which scheme signs",
        "first in the nesting. The context strings are test labels of this experiment, one per setting.",
        "",
        table(["Check", "Construction", "What is verified", "Expected", *[p["pair"] for p in pairs]], rows),
        "",
        f"{s['checks']} checks, {s['held']} held ({s['expectAccepted']} expecting acceptance, {s['expectRejected']} expecting rejection). Opinions: "
        + ", ".join(f"{s['opinions'][k]} {k}" for k in ("accepted", "rejected", "refused", "unsupported", "disagreement"))
        + ".",
        "",
        f"{s['signatures']} signatures were made for these checks, each deterministically. Every implementation that signs with a scheme produced",
        "the same bytes: "
        + "; ".join(f"{scheme}: {', '.join(str(n) for n in sorted(ns))} implementations" for scheme, ns in sorted(signers.items()))
        + ".",
        "",
        "Sizes (bytes). In the nesting columns, the outer scheme signs the 371-byte message followed by the inner signature.",
        "",
        table(
            [
                "Pair",
                "NIST categories claimed",
                "Two public keys",
                "Two signatures",
                "Outer signs (ML-DSA inside)",
                "Outer signs (SLH-DSA inside)",
            ],
            size_rows,
        ),
        "",
        "What these checks do not measure:",
        "",
        table(["Property", "Why no check here bears on it"], [[x["property"], x["why"]] for x in r["notMeasured"]]),
        "",
    ]


def offchain_section(slh: Any) -> list[str]:
    sets = slh["result"]["sets"]
    rows = [
        [
            s["parameterSet"],
            s["counts"]["cases"],
            s["counts"]["expectAccept"],
            s["counts"]["expectReject"],
            s["counts"]["nistVectors"],
            s["counts"]["nistPreHashVectorsNotRun"],
            s["counts"]["notExpressibleOffChain"],
            *[s["counts"]["opinions"][k] for k in ("accepted", "rejected", "refused", "unsupported")],
        ]
        for s in sets
    ]
    impls = slh["result"]["implementations"]
    made = [c["id"] for c in sets[0]["cases"] if c["family"] in MADE_HERE]
    how = []
    for cid in made:
        cells = []
        for name in impls:
            seen = {next(c for c in s["cases"] if c["id"] == cid)["opinions"].get(name, "not asked") for s in sets}
            cells.append(" / ".join(sorted(seen)))
        what = next(c for c in sets[0]["cases"] if c["id"] == cid)["what"]
        how.append([f"`{cid}`", what, *cells])
    return [
        "## 3. The inputs of the EVM measurement and the off-chain opinions behind them",
        "",
        "For each SHA2 parameter set: three published authorization messages (one per class, with its class context)",
        "and a 32-byte message under the empty context, signed here; negative vectors made from the first; and the NIST",
        "verification vectors of the set. Every expectation made here rests on at least two implementations giving it.",
        f"{slh['result']['preHashNote'][0].upper()}{slh['result']['preHashNote'][1:]}.",
        "",
        table(
            ["Parameter set", "Cases", "Expect accept", "Expect reject", "NIST vectors run", "NIST pre-hash vectors not run",
             "Not expressible off-chain", "Accepted", "Rejected", "Refused", "Unsupported"],
            rows,
        ),
        "",
        "How each implementation answered the vectors made here, over the six parameter sets. `rejected`: it processed the",
        "input and said no. `refused`: the input did not reach the primitive. `not asked`: the batch format cannot express it.",
        "",
        table(["Case", "What it is", *[f"`{n}`" for n in impls]], how),
        "",
    ]  # fmt: skip


def evm_section(dep: Any, ver: Any, rec: Any) -> list[str]:
    cap = int(ver["txGasCap"])
    dep_rows = [
        [f"`{r['contract']}`", r["compiler"], num(r["runtimeBytesDeployed"]), num(r["eip170Headroom"]), num(r["deployGas"])]
        for r in dep["rows"]
        if r["network"] == "capped"
    ]
    sets = ver["sets"]
    gas_rows, tx_rows, cap_rows, nist_rows, len_rows = [], [], [], [], []
    for s in sets:
        a, rj = s["summary"]["acceptGas"], s["summary"]["rejectGas"]
        gas_rows.append(
            [
                s["parameterSet"],
                s["category"],
                num(s["signatureBytes"]),
                a["n"],
                num(a["min"]),
                num(a["mean"]),
                num(a["max"]),
                rj["n"],
                num(rj["min"]),
                num(rj["max"]),
            ]
        )
        p = next(x for x in s["positives"] if x["id"] == VECTOR)
        u = p["uncappedTx"]
        fits = p["fitsCap"]
        tx_rows.append(
            [
                s["parameterSet"],
                num(u["gasUsed"]),
                num(u["calldata"]["bytes"]),
                num(int(u["calldata"]["standard"]) - 21000),
                num(u["executionGas"]),
                "succeeds" if p["cappedTx"]["status"] == "0x1" else "fails (out of gas)",
                num(p["headroom"]) if fits else f"exceeds by {num(-int(p['headroom']))}",
                f"{int(u['gasUsed']) / cap:.2f}",
                num(p["secondCompilerGas"]),
            ]
        )
        cases = s["cases"]
        oog = [c for c in cases if c["capped"]["outcome"] == "OUT_OF_GAS"]
        verdicts = [c for c in cases if c["capped"]["outcome"] != "OUT_OF_GAS"]
        cap_rows.append(
            [
                s["parameterSet"],
                str(len(cases)),
                str(sum(1 for c in verdicts if c["capped"]["outcome"] == "ACCEPT")),
                str(sum(1 for c in verdicts if c["capped"]["outcome"] == "REJECT")),
                str(sum(1 for c in oog if c["expect"] == "ACCEPT")),
                str(sum(1 for c in oog if c["expect"] == "REJECT")),
                num(max(int(c["capped"]["gas"]) for c in verdicts if c["capped"]["outcome"] == "REJECT")),
            ]
        )
        nist = [c for c in cases if c["family"] == "acvp"]
        acc = [c for c in nist if c["expect"] == "ACCEPT"]
        nist_rows.append(
            [
                s["parameterSet"],
                str(len(nist)),
                str(sum(1 for c in acc if c["uncapped"]["outcome"] == "ACCEPT")),
                str(sum(1 for c in nist if c["expect"] == "REJECT" and c["uncapped"]["outcome"] == "REJECT")),
                str(sum(1 for c in nist if c["interface"] == "internal")),
            ]
        )
        ok = sorted(
            (c for c in cases if c["expect"] == "ACCEPT" and c["interface"] == "external"), key=lambda c: (int(c["messageBytes"]), c["id"])
        )
        lo, hi = ok[0], ok[-1]
        len_rows.append(
            [s["parameterSet"], num(lo["messageBytes"]), num(lo["uncapped"]["gas"]), num(hi["messageBytes"]), num(hi["uncapped"]["gas"])]
        )
    bound = sum(1 for s in sets for p in s["positives"] for t in ("cappedTx", "uncappedTx") if p[t]["floorBinds"] is not False)
    floor = "set the price of no transaction measured here" if bound == 0 else f"set the price of {bound} transactions measured here"
    made = [c["id"] for c in sets[0]["cases"] if c["family"] in MADE_HERE]
    neg_rows = []
    for cid in made:
        cells = []
        for s in sets:
            c = next(x for x in s["cases"] if x["id"] == cid)
            cells.append(f"{c['uncapped']['outcome'].lower()} {num(c['uncapped']['gas'])}")
        neg_rows.append([f"`{cid}`", *cells])
    rec_rows = [
        [
            r["parameterSet"],
            r["vendorStates"],
            num(r["oursLibraryCall"]),
            pct(r["oursLibraryCall"], vendor_gas(r["vendorStates"])),
            num(r["oursVendorContractCall"]),
            pct(r["oursVendorContractCall"], vendor_gas(r["vendorStates"])),
            pct(r["oursLibraryCall"], r["oursVendorContractCall"]),
        ]
        for r in rec["rows"]
    ]
    return [
        "## 4. SLH-DSA verification on the simulated EVM",
        "",
        "All gas figures are from the local simulated EVM. A figure from the network without the cap is what the",
        "verification would cost; whether it can be paid for in one transaction today is stated separately.",
        "",
        f"### 4.1 Deployment (solc {ver['compiler']} and, for sensitivity, {ver['secondCompiler']})",
        "",
        table(["Contract", "Compiler", "Runtime bytes", "EIP-170 headroom", "Deployment gas"], dep_rows),
        "",
        "`SlhTarget` and `SlhMeter` are this harness's probe (`evm/probe/SlhProbe.sol`); `SLHDSAVerifier` is the vendor's",
        "deployable contract. Both networks deployed each contract with the same gas and the same code.",
        "",
        "### 4.2 Gas of one verification, by parameter set (forwarded call, network without the cap)",
        "",
        table(
            [
                "Parameter set",
                "Category",
                "Signature bytes",
                "Accepted cases",
                "Gas min",
                "Gas mean",
                "Gas max",
                "Rejected cases",
                "Gas min",
                "Gas max",
            ],
            gas_rows,
        ),
        "",
        "### 4.3 A transaction that verifies one authorization-sized message",
        "",
        f"Vector `{VECTOR}`: a 371-byte message under a 44-byte context, sent straight to the library target. The cap is",
        f"{num(cap)} gas per transaction (EIP-7825). Calldata gas excludes the 21,000 base; the EIP-7623 calldata floor {floor}.",
        "",
        table(
            [
                "Parameter set",
                "Transaction gas",
                "Calldata bytes",
                "Calldata gas",
                "Execution gas",
                "Under the cap",
                "Headroom under the cap",
                "Multiple of the cap",
                f"Forwarded call, solc {ver['secondCompiler']}",
            ],
            tx_rows,
        ),
        "",
        "### 4.4 Under the cap: verdicts and no verdict",
        "",
        "Each case as an `eth_call` with the cap as its gas limit. A call that runs out of gas returns no verdict: it is",
        "counted apart and never as a rejection. The last column is the most gas any rejection under the cap used.",
        "",
        table(
            [
                "Parameter set",
                "Cases",
                "Accepted under the cap",
                "Rejected under the cap",
                "No verdict, expected accept",
                "No verdict, expected reject",
                "Largest rejection under the cap (gas)",
            ],
            cap_rows,
        ),
        "",
        "### 4.5 The negative vectors made here (verdict and gas, network without the cap)",
        "",
        table(["Case", *[short(s["parameterSet"]) for s in sets]], neg_rows),
        "",
        "### 4.6 The NIST verification vectors",
        "",
        table(
            ["Parameter set", "Vectors run", "Accepted as NIST expects", "Rejected as NIST expects", "Of which internal interface"],
            nist_rows,
        ),
        "",
        "### 4.7 Shortest and longest accepted message (external interface)",
        "",
        "The two rows of a set differ in key and signature as well as in message length, so the difference in gas is not",
        "the cost of the extra message bytes alone.",
        "",
        table(["Parameter set", "Shortest message (bytes)", "Gas", "Longest message (bytes)", "Gas"], len_rows),
        "",
        "### 4.8 The vendor's own figures",
        "",
        f"Source: {rec['source']}. The vendor's figure is for a 32-byte message, measured with its own tooling; ours is the",
        "same setting (32-byte message, empty context), once through this harness's target and once through the vendor's",
        "deployable contract. Both contracts contain the same library source; each is compiled with it separately.",
        "",
        "The percentages are differences from the vendor's rounded figure, and in the last column of the harness target",
        "over the vendor's contract.",
        "",
        table(
            [
                "Parameter set",
                "Vendor states",
                "Ours, harness target",
                "Percent",
                "Ours, vendor contract",
                "Percent",
                "Target over contract, percent",
            ],
            rec_rows,
        ),
        "",
    ]


def dual_section(dual: Any, ver: Any, ve: Any) -> list[str]:
    rows = []
    for r in dual["rows"]:
        u = r["uncapped"]
        calls = {c["scheme"]: c["gas"] for c in u["calls"]}
        single_ml = next(
            x for x in ve["results"][f"{r['mldsa']}@{ve_compiler(ve, r['mldsa'])}"]["directTx"] if f"AM1/{x['id']}" == r["vector"]
        )
        s = next(x for x in ver["sets"] if x["parameterSet"] == r["slh"])
        single_slh = next(x for x in s["positives"] if x["id"] == r["vector"])["uncappedTx"]
        both = int(single_ml["gasUsed"]) + int(single_slh["gasUsed"])
        rows.append(
            [
                f"`{r['mldsa']}`",
                r["slh"],
                num(u["gasUsed"]),
                num(u["calldata"]["bytes"]),
                num(calls[r["mldsaParameterSet"]]),
                num(calls[r["slh"]]),
                under_cap(r),
                num(r["headroom"]) if r["fitsCap"] else f"exceeds by {num(-int(r['headroom']))}",
                num(both),
                num(both - int(u["gasUsed"])),
            ]
        )
    fit = sum(1 for r in dual["rows"] if r["fitsCap"])
    return [
        "## 5. Two verifications in one transaction",
        "",
        "One ML-DSA verification and one SLH-DSA verification of the same message under the same context, forwarded one",
        "after the other by the measurement probe. No rule for combining the two verdicts is implemented: the table prices",
        "two signatures on a common message. The ML-DSA rows reuse the pinned verifiers and inputs of verifier economics 01.",
        "The last two columns add the two single-verification transactions (verifier economics 01 for ML-DSA, section 4.3",
        "for SLH-DSA) and subtract the measured transaction. One transaction pays the 21,000 base once and carries the",
        "message once; the probe's forwarding of two calls costs gas in the other direction. The last column is therefore",
        "the error made by adding the two single figures.",
        "",
        table(
            ["ML-DSA verifier", "SLH-DSA set", "Transaction gas", "Calldata bytes", "ML-DSA call gas", "SLH-DSA call gas", "Under the cap", "Headroom under the cap",
             "Sum of the two single transactions", "Sum minus measured"],
            rows,
        ),
        "",
        f"{fit} of {len(dual['rows'])} combinations fit under the cap of {num(dual['txGasCap'])} gas.",
        "",
    ]  # fmt: skip


def under_cap(r: Any) -> str:
    """What the one transaction returned under the cap. A mined transaction is not two verdicts: each call is read."""
    calls = r["capped"].get("calls")
    if r["fitsCap"]:
        return "both verified"
    if not calls:
        return "transaction fails"
    return "; ".join(f"{c['scheme']} {'verified' if c['outcome'] == 'ACCEPT' else 'no verdict (out of gas)'}" for c in calls)


def ve_compiler(ve: Any, impl: str) -> str:
    """The vendor compiler of verifier economics 01: the one whose results carry direct transactions."""
    (key,) = [k for k, v in ve["results"].items() if k.startswith(impl + "@") and "directTx" in v]
    return key.split("@", 1)[1]


def verification_section(d: str) -> list[str]:
    rep = load(d, "verification", "reproduction.json")
    nc = load(d, "verification", "negative-controls.json")
    tests = load(d, "verification", "test-runs.json")
    rows = [[f"`{r['record']}`", "identical" if r["identical"] else "DIFFERENT"] for r in rep["records"]]
    return [
        "## 6. Verification of this package",
        "",
        f"Commit `{rep['commit']}`. {rep['statement']}",
        "",
        table(["Record", "Run 1 against run 2"], rows),
        "",
        f"Negative controls: {nc['killedByIntendedTest']} of {nc['mutants']} single changes to the new code were caught by the test written for",
        "that behaviour.",
        "",
        table(["Id", "Change", "Caught by"], [[r["id"], r["change"], f"`{r['intendedTest']}`"] for r in nc["results"]]),
        "",
        f"Tests: {tests['suite']}: {tests['summary']}. {tests['nodeSuite']}: {tests['nodeSummary']}.",
        "",
    ]


def render(d: str) -> str:
    comp, slh = load(d, "records", "composition.json"), load(d, "records", "slh-inputs.json")
    env, dep, ver, rec, dual = (
        load(d, "records", "evm", f"{n}.json") for n in ("environment", "deployments", "verification", "vendor-reconciliation", "dual")
    )
    ve = load(d, os.pardir, "verifier-economics-01", "records", "verification.json")
    lines = [
        "# Diverse authorization 01: results",
        "",
        "Generated by `tools/da_report.py` from the records in `evidence/diverse-authorization-01`. Do not edit: regenerate.",
        "These tables report what implementations answered and what a local simulated EVM charged. They are not a",
        "security proof of any construction, not fees on any network, and not evidence that any verifier is correct.",
        "",
        *source_section(comp, env),
        *composition_section(comp),
        *offchain_section(slh),
        *evm_section(dep, ver, rec),
        *dual_section(dual, ver, ve),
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
