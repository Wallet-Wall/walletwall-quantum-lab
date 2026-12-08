#!/usr/bin/env python3
"""Render the stateful hash feasibility 01 records (number-free JSON) of an evidence package as Markdown tables.

Every figure in the generated file is read from the records. Measured figures come from the records of the EVM
measurement; published figures repeat claims that were read; derived figures come from the analysis record. The tool
refuses a package whose analysis was not computed from the records beside it, one in which a negative case was
accepted, and one with an empty table.

Usage: python -I tools/shf_report.py EVIDENCE_DIR OUT.md [--check]
With --check the file is not written: the tool exits 1 unless OUT.md already equals what it would write.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
from typing import Any

EVM_RECORDS = ("environment", "deployments", "inputs", "entry", "probe", "transactions", "interface", "gaslimits")
CONTRACTS = {
    "v1": "`LMSVerifier` (LMS, n = 32)",
    "v2": "`LMSVerifier2` (LMS and HSS, n = 32)",
    "v3": "`LMSVerifier3` (LMS and HSS, n = 32 and n = 24)",
    "meter": "`Meter` (the authors' measuring contract)",
    "probe": "`LmsProbe` (this harness: the function on a whole message)",
    "caller": "`LmsCaller` (this harness: a call with a gas limit)",
}
BUILDS = {
    "published": "the authors' build (solc 0.8.28, IR pipeline)",
    "lab": "the same settings, solc 0.8.37",
    "legacy": "solc 0.8.37 without the IR pipeline",
}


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


def yes(flag: Any) -> str:
    if flag is True:
        return "yes"
    if flag is False:
        return "no"
    raise ReportError(f"not a yes or a no: {flag!r}")


def short(name: str) -> str:
    """LMS_SHA256_M32_H10/LMOTS_SHA256_N32_W4 -> M32_H10 / N32_W4."""
    return name.replace("LMS_SHA256_", "").replace("/LMOTS_SHA256_", " / ")


def later_vectors_stated(entry: Any) -> bool:
    """Whether the authors' later statement on the RFC test vectors is there; the text that reports it names the two
    releases, so a statement that does not name them is refused rather than misreported."""
    if entry is None:
        return False
    statement = entry["statement"]
    if not all(part in statement for part in ("RFC 8554 Appendix F", "(v2.6)", "RFC 9858 Appendix A", "(v2.7)")):
        raise ReportError("the text on the authors' later test vectors assumes releases v2.6 and v2.7")
    return True


def source_section(d: str, env: Any, a: Any) -> list[str]:
    v, n = env["upstream"]["verifier"], env["upstream"]["vectors"]
    tools = load(d, "inputs", "tools-record.json")
    c = a["consistency"]
    must_be_zero = (
        "negativeAcceptedAnywhere",
        "entryInconsistent",
        "functionInconsistent",
        "nistDisagreements",
        "nistWithoutAVerdict",
        "formsInconsistent",
        "gasLimitInconsistent",
    )
    if any(int(c[k]) for k in must_be_zero):
        raise ReportError("a negative case was accepted, a reading contradicts what its input expects, or a NIST case has no verdict")
    counts = env["vectors"]["counts"]
    rows = []
    for b in a["builds"]:
        if b["compiled"]:
            rows.append(
                [
                    CONTRACTS[b["contract"]],
                    b["origin"],
                    BUILDS[b["profile"]],
                    num(b["runtimeBytes"]),
                    num(b["eip170Headroom"]),
                    num(b["deployGas"]),
                    yes(b["sameCodeAsReferenceBuild"]),
                ]
            )
        else:
            rows.append([CONTRACTS[b["contract"]], b["origin"], BUILDS[b["profile"]], "does not compile", "", "", ""])
    errors = sorted({b["compileError"].split(": ", 2)[-1].split(". ")[0] for b in a["builds"] if not b["compiled"]})
    compared = " and ".join(BUILDS[p] for p in sorted(c["buildsCompared"], key=lambda x: x != a["referenceBuild"]))
    return [
        "## 1. What was measured, and on what (Measured)",
        "",
        f"The verifier: `{v['repository']}`, licence {v['license']} by its own `LICENSE` file, commit `{v['commit']}` (the authors' release",
        f"{v['release']}), {len(v['files'])} contract files and {len(v['records'])} other files pinned by SHA-512. NIST's own vectors: `{n['repository']}`,",
        f"commit `{n['commit']}`, {len(n['files'])} files pinned. Nothing of either is carried in this repository.",
        "",
        f"Synthetic inputs: {num(counts['valid'])} valid signatures, {num(counts['negative'])} negative cases, {num(counts['reuse'])} signatures made with a leaf counter set",
        f"back and {num(counts['composed'])} HSS signatures that a conforming signer would not make, made off chain with `hsslms` {tools['packages']['hsslms']} and judged a second time with",
        f"`pyhsslms` {tools['packages']['pyhsslms']} (`tools/shf_vectors.py`; neither is a dependency of this repository). {num(c['hssComposedFromLmsSignatures'])} of the HSS signatures were composed",
        "from LMS signatures, as SP 800-208 section 7.1 describes; the others were made by the library. Every seed, identifier,",
        f"randomizer and message is derived from a public label. Also {num(env['vectors']['nist'])} NIST verification cases.",
        "",
        f"Simulated EVM: {env['evm']['capped']['client'].split('/')[0]} under the `{env['evm']['capped']['hardfork']}` rules (per-transaction cap {num(env['evm']['capped']['txGasCap'])} gas) and under the",
        f"`{env['evm']['uncapped']['hardfork']}` rules; every reading was taken on both and is identical on both.",
        "",
        table(
            [
                "Contract",
                "Origin",
                "Build",
                "Runtime bytes",
                "Bytes below the EIP-170 limit",
                "Deployment gas",
                "Same code as under the authors' compiler release",
            ],
            rows,
        ),
        "",
        "`Same code` compares the code this harness compiled, without the compiler's metadata, between its builds. The authors'",
        "own bytecode was not obtained.",
        "",
        *([f"Without the IR pipeline the compiler reports: `{'`; `'.join(errors)}`.", ""] if errors else []),
        f"Readings: {num(c['entryReadings'])} of the published entry points and {num(c['functionReadings'])} of the function on whole messages; {num(c['formReadings'])} of inputs of",
        f"another form and {num(c['gasLimitReadings'])} under a gas limit. Readings that contradict what their input expects: {num(c['entryInconsistent'])}, {num(c['functionInconsistent'])}, {num(c['formsInconsistent'])} and {num(c['gasLimitInconsistent'])}.",
        f"Negative cases accepted anywhere, on chain or off: {num(c['negativeAcceptedAnywhere'])} of {num(c['negativeCases'])}; negative cases that ended without a verdict on",
        f"chain: {num(c['negativeWithoutAVerdict'])}. NIST cases on which the function disagrees with NIST: {num(c['nistDisagreements'])} of {num(c['nistCases'])}; without a verdict: {num(c['nistWithoutAVerdict'])}.",
        f"Every level of {num(c['levelsRecounted'])} inputs (type codes, leaf, digest, hash-chain steps, right turns) was read a second time, in",
        f"another language, from the signature bytes: no difference. Builds compared: {compared}.",
        "",
    ]


def relation_section(a: Any) -> list[str]:
    ref = a["referenceBuild"]
    rows = []
    for r in a["relations"]:
        if r["profile"] != ref:
            continue
        if not r.get("exact"):
            raise ReportError(f"the relation of {r['contract']} n={r['n']} w={r['w']} is not exact")
        co = r["coefficients"]
        if int(co["perRightTurn"]) >= 0 or int(co["perStep"]) <= 0:
            raise ReportError("the text below assumes that a step costs gas and a right turn saves gas")
        fixed = ", ".join(f"h={h}: {num(co['fixedH' + h])}" for h in r["heights"])
        turns = ", ".join(f"h={h}: {r['rightTurnsMeasured'][h][0]} to {r['rightTurnsMeasured'][h][1]}" for h in r["heights"])
        rows.append(
            [
                CONTRACTS[r["contract"]].split(" ")[0],
                r["n"],
                r["w"],
                f"{num(r['readings'])} ({r['unknowns']})",
                turns,
                fixed,
                num(co["perStep"]),
                co["perRightTurn"],
                r["maxResidual"],
            ]
        )
    other = [r for r in a["relations"] if r["profile"] != ref]
    same = all(
        r.get("coefficients")
        == next(x for x in a["relations"] if (x["contract"], x["profile"], x["n"], x["w"]) == (r["contract"], ref, r["n"], r["w"])).get(
            "coefficients"
        )
        for r in other
    )
    over = [o for o in a["callOverhead"] if o["profile"] == ref]
    distinct = sorted({v for o in over for v in o["distinct"]}, key=int)
    lengths = max(int(o["inputLengths"]) for o in over)
    if all(o["explainedByOneWordOfMemory"] for o in over) and len({(o["constant"], o["wordsInUseBeforeTheInput"]) for o in over}) == 1:
        why = (
            f"The difference is the same for every input of one length, and one rule fits all of up to {lengths} lengths per contract: {num(over[0]['constant'])} gas plus"
            " the quadratic part of the EVM's memory cost for one more word in the measuring contract, which is 0 or 1 gas (Derived)."
        )
    else:
        why = "The spread was not explained."
    return [
        "## 2. The cost of one verification as a relation (Measured)",
        "",
        "Gas read by the authors' `Meter` contract around one call of a published entry point `pk || sig || msg32`, verifier",
        "account cold. Each relation is fitted on the stated number of accepted signatures (in brackets: the unknowns fitted)",
        "and every one of them lies on it to the gas unit: gas = fixed part for the tree height + per step x hash-chain steps",
        "+ per right turn x levels of the authentication path that put the sibling on the left. The right turns measured are",
        "given per height.",
        "",
        table(
            [
                "Contract",
                "n",
                "w",
                "Readings (unknowns)",
                "Right turns measured",
                "Fixed part",
                "Per step",
                "Per right turn",
                "Largest residual",
            ],
            rows,
        ),
        "",
        f"The other compiler ({BUILDS['lab']}) gives {'the same relations' if same else 'different relations'}. A second reading inside one call, when the verifier's",
        f"account is already warm, is {num(a['limits']['warmDiscount'])} gas lower for every one of the {num(a['consistency']['acceptedReadingsWithAWarmReading'])} accepted readings of every kind. The `Meter` reading exceeds",
        f"the execution gas of a transaction sent straight to the verifier by {' or '.join(num(v) for v in distinct)} gas.",
        why,
        "",
    ]


def reproduction_section(a: Any) -> list[str]:
    rep = a["reproduction"]
    fits = []
    for r in rep["regressions"]:
        p = r["published"]
        for point in r["points"]:
            fits.append(
                [
                    f"`{r['source']}`", f"{p['intercept']} + {p['perStep']} per step", num(point["steps"]), num(point["published"]),
                    f"{num(point['relationColdLow'])} to {num(point['relationColdHigh'])}", f"{num(point['relationWarmLow'])} to {num(point['relationWarmHigh'])}",
                    f"{point['publishedOverColdHighPercent']} %", f"{point['publishedOverWarmHighPercent']} %",
                ]
            )  # fmt: skip
    first = rep["regressions"][0]
    if any((r["contract"], r["set"], r["measured"]) != (first["contract"], first["set"], first["measured"]) for r in rep["regressions"]):
        raise ReportError("the text below assumes that the published lines are for one contract and one parameter set")
    m = first["measured"]
    readings = []
    gaps: dict[int, list[str]] = {}
    for r in rep["readings"]:
        parts = []
        for s in r["solutions"]:
            note = "" if s.get("insidePublishedSteps", True) else " (outside the published range of steps)"
            parts.append(
                f"{s['access']}: {num(s['steps'])} steps, {s['rightTurns']} right turn{'' if s['rightTurns'] == '1' else 's'}{note}"
            )
        steps = r["achievableSteps"]
        if (int(steps["min"]), int(steps["max"]), steps["spacing"]) != (45, 750 if "N24" in r["set"] else 990, "15"):
            raise ReportError("the text below assumes w = 4")
        gaps.setdefault(24 if "N24" in r["set"] else 32, steps["missing"])
        readings.append(
            [
                f"`{r['source']}`",
                CONTRACTS[r["contract"]].split(" ")[0],
                short(r["set"]),
                r["statistic"],
                num(r["gas"]),
                "; ".join(parts) or "none",
                f"{r['chanceForAnArbitraryFigure']} (about 1 in {num(r['chanceAboutOneIn'])})",
            ]
        )
    hss = []
    for h in rep["hss"]:
        if "measuredReadings" not in h:
            continue
        p, mr = h["published"], h["measuredReadings"]
        inside = h["publishedInsideMeasuredWarmReadings"]
        rel = h.get("relationCold")
        hss.append(
            [
                f"`{h['source']}`", f"{num(p['min'])} / {num(p['median'])} / {num(p['max'])}", f"{num(mr['coldMin'])} to {num(mr['coldMax'])} cold, {num(mr['warmMin'])} to {num(mr['warmMax'])} warm ({num(mr['readings'])} readings)",
                f"{yes(inside['min'])} / {yes(inside['median'])} / {yes(inside['max'])}", f"{num(rel['min'])} / {num(rel['mean'])} / {num(rel['max'])}" if rel else "no relation",
            ]
        )  # fmt: skip
    gap_parts = []
    for n in sorted(gaps, reverse=True):
        values = [num(v) for v in gaps[n]]
        if not values:
            raise ReportError("the text below assumes that some multiples of 15 are not possible step counts")
        listed = values[0] if len(values) == 1 else ", ".join(values[:-1]) + " or " + values[-1]
        gap_parts.append(f"with n = {n} {'none produces' if gap_parts else 'no digest produces'} {listed} steps")
    gap_text = "; ".join(gap_parts)
    solved_all = sum(1 for r in rep["readings"] if r["solutions"])
    unsolved = [r for r in rep["readings"] if not r["solutions"]]
    named = [num(r["gas"]) + " gas (`" + r["source"] + "`, " + r["statistic"] + ")" for r in unsolved]
    unsolved_text = ("; " + ", ".join(named) + (" is not." if len(named) == 1 else " are not.")) if named else "."
    residuals = [
        f"`{r['source']}` gives its own fit a largest residual of {r['published']['maxAbsResidual']} gas."
        for r in rep["regressions"]
        if "maxAbsResidual" in r["published"]
    ]
    later = rep.get("later")
    later_text = []
    if later is not None:
        lp = later["published"]
        measured_per_step = [f"{num(v)} gas for {CONTRACTS[c].split(' ')[0]}" for c, v in later["measuredPerStep"].items()]
        later_text = [
            "The change log at the latest commit of the authors' repository read here (its first entry is an unreleased version),",
            "whose three contract files are those measured here byte for byte, reports a regression of",
            f"{lp['perStep']} gas per step (residuals of {num(lp['residualMin'])} to {num(lp['residualMax'])} gas) at a mean of {lp['meanSteps']} steps, for signatures it describes",
            f"as {later['setAsStated']} (Published claim). It names neither the contract nor n and w. Read here as {short(later['set'])}, whose",
            f"exact mean over a random digest is {later['exactMeanSteps']} steps. Measured here, the part per step of the exact relation for",
            "those n and w is "
            + (", ".join(measured_per_step[:-1]) + " and " + measured_per_step[-1] if len(measured_per_step) > 1 else measured_per_step[0])
            + ".",
            "",
        ]
    return [
        "## 3. The published figures against the measured relation (Published, Measured, Derived)",
        "",
        f"The authors published two fitted lines for {CONTRACTS[first['contract']].split(' ')[0]} with {first['set'].replace('/', ' and ')}. Measured here, exactly: {num(m['fixedCold'])}",
        f"gas with the verifier's account cold ({num(m['fixedWarm'])} warm) plus {num(m['perStep'])} per step and {m['perRightTurn']} per right turn, on {num(m['readings'])} signatures. The table gives",
        "each published line at the ends of its sample and at the most steps a digest can need, beside what the measured",
        "relation gives there over the right turns. The relation's figures are derived from the measurement: no signature with",
        "the most steps exists to be measured.",
        "",
        table(
            [
                "Source",
                "Published line",
                "Steps",
                "Published line gives",
                "Relation, cold (Derived)",
                "Relation, warm (Derived)",
                "Published over relation, cold",
                "Published over relation, warm",
            ],
            fits,
        ),
        "",
        *([*residuals, ""] if residuals else []),
        *later_text,
        "The authors also published single readings. A reading taken with this code is a possible reading of the relation: a",
        f"step count some digest produces (for w = 4 a multiple of 15, and not every multiple: {gap_text}), a whole number",
        "of right turns,",
        "cold or warm. Every such solution is listed. A whole number drawn at random between the least and the most possible",
        "reading is a possible reading only in the stated share of cases.",
        f"{solved_all} of the {len(rep['readings'])} published readings are possible readings{unsolved_text}",
        "",
        table(
            [
                "Source",
                "Contract",
                "Parameter set",
                "Statistic",
                "Published gas",
                "Possible readings it equals on the measured relation",
                "Chance for an arbitrary figure",
            ],
            readings,
        ),
        "",
        *(
            [
                "Two-level HSS, two trees of height 10 (w = 4, n = 32), `LMSVerifier2`. The readings taken here are of other signatures",
                "than the authors', with other step counts.",
                "",
                table(
                    [
                        "Source",
                        "Published min / median / max",
                        "Readings taken here (Measured)",
                        "Published inside the warm readings: min / median / max",
                        "Relation, cold: least / expected / most (Derived)",
                    ],
                    hss,
                ),
                "",
            ]
            if hss
            else []
        ),
    ]


def sets_section(a: Any) -> list[str]:
    ref = a["referenceBuild"]
    out = [
        "## 4. Cost by parameter set (Measured, and Derived where labelled)",
        "",
        "Category is the security category NIST IR 8547 states for the hash function: 5 for SHA-256 (n = 32) and 3 for",
        "SHA-256/192 (n = 24). Steps are the hash-chain steps of one verification: the least and the most over every digest,",
        "the exact expectation for a digest drawn at random, and the count a random digest exceeds with probability at most",
        "2^-32. `Readings` are the `Meter` readings taken (verifier account cold), with the steps of the signatures read.",
        "`Relation` is what the exact relation of section 2 gives at the four step counts: derived from the measurement, since",
        "no signature with the fewest or the most steps exists to be measured. The least takes every level as a right turn",
        "and the others take none, except the expectation, which takes half.",
        "",
    ]
    for contract in ("v3", "v2"):
        rows = []
        derived = []
        for s in a["sets"]:
            if s["contract"] != contract or s["profile"] != ref:
                continue
            g, st = s["relationGas"], s["steps"]
            line = [
                short(s["set"]),
                s["category"],
                num(s["signatures"]),
                num(s["publicKeyBytes"]),
                num(s["signatureBytes"]),
                f"{num(st['min'])} / {st['mean']} / {num(st['tail32'])} / {num(st['max'])}",
            ]
            relation = f"{num(g['min'])} / {num(g['mean'])} / {num(g['tail32'])} / {num(g['max'])}"
            if s["height"] == "measured":
                t, m = s["transaction"], s["measured"]
                rows.append(
                    [
                        *line,
                        f"{num(m['gasMin'])} to {num(m['gasMax'])} ({num(m['readings'])} readings, {num(m['stepsMin'])} to {num(m['stepsMax'])} steps)",
                        relation,
                        f"{num(t['gasUsed'])} ({num(t['steps'])} steps)",
                        num(t["atMaxSteps"]),
                        f"{t['atMaxStepsShareOfCap']} %",
                    ]
                )
            else:
                derived.append([*line, relation])
        out += [
            f"### {CONTRACTS[contract]}, measured heights",
            "",
            table(
                [
                    "Parameter set",
                    "Category",
                    "Signatures per key",
                    "Key bytes",
                    "Signature bytes",
                    "Steps: least / expected / 2^-32 / most",
                    "Readings (Measured)",
                    "Relation at those steps (Derived)",
                    "One transaction (Measured)",
                    "That transaction at the most steps (Derived)",
                    "Share of the transaction cap",
                ],
                rows,
            ),
            "",
        ]
        if derived:
            out += [
                f"### {CONTRACTS[contract]}, heights that were not measured (Derived)",
                "",
                "The fixed part of an unmeasured height continues the increments measured for w = 4 between heights 5, 10 and 15,",
                "with their change (0 or 1 gas) kept constant. It is given for another w only where five more levels cost that w",
                "exactly what they cost w = 4.",
                "",
                table(
                    [
                        "Parameter set",
                        "Category",
                        "Signatures per key",
                        "Key bytes",
                        "Signature bytes",
                        "Steps: least / expected / 2^-32 / most",
                        "Relation at those steps (Derived)",
                    ],
                    derived,
                ),
                "",
            ]
    return out


def whole_message_section(a: Any) -> list[str]:
    ref = a["referenceBuild"]
    rel = []
    for r in a["wholeMessage"]["relations"]:
        if r["profile"] != ref:
            continue
        if not r.get("exact"):
            raise ReportError("a whole-message relation is not exact")
        co = r["coefficients"]
        over = r["entryPointOverProbe"]
        fixed = sorted((int(h[6:]), v) for h, v in co.items() if h.startswith("fixedH"))
        rel.append(
            [
                r["n"], r["w"], f"{num(r['readings'])} ({r['unknowns']})", ", ".join(f"h={h}: {num(v)}" for h, v in fixed), num(co["perStep"]), co["perRightTurn"],
                ", ".join(f"h={h}: {num(v)}" for h, v in sorted((int(h), v) for h, v in over["fixed"].items())), over["perStep"], over["perRightTurn"],
            ]
        )  # fmt: skip
    rows = [
        [r["key"], num(r["messageBytes"]), num(r["hashedBytes"]), num(r["hashedWords"]), num(r["gas"]), num(r["overA32ByteMessage"])]
        for r in a["wholeMessage"]["lengths"]
        if r["profile"] == ref
    ]
    return [
        "## 5. Verification of a whole message (Measured)",
        "",
        "The published entry points take a 32-byte value. The verification function behind them (RFC 8554 Algorithm 6a) takes a",
        "message of any length; it was called on whole messages through a probe contract that inherits the published source",
        "unchanged. The source is the same, the compiled code is not: the compiler generates different code for the function",
        "inside the probe, so these figures are the probe build's. Gas is read around the function inside the probe; the",
        "relations are exact, as in section 2. The last three columns say by how much the published entry point of",
        "`LMSVerifier3` differs. Its fixed part is read at another place (by the `Meter`, around an external call with the",
        "verifier's account cold and its input copied), so that difference is not the compiler's alone; the difference per",
        "step is.",
        "",
        table(
            [
                "n",
                "w",
                "Readings (unknowns)",
                "Fixed part",
                "Per step",
                "Per right turn",
                "Entry point over probe: fixed part",
                "per step",
                "per right turn",
            ],
            rel,
        ),
        "",
        "Messages of other lengths, with the steps and right turns of each signature taken out by the relation above: what a",
        "message costs over a 32-byte one, in the same build. 371 bytes is the length of authorization message format 1.",
        "",
        table(
            ["Key", "Message bytes", "Bytes hashed with the message", "32-byte words hashed", "Function gas", "Over a 32-byte message"],
            rows,
        ),
        "",
    ]


def hss_section(a: Any) -> list[str]:
    ref = a["referenceBuild"]
    rows = []
    for h in a["hss"]:
        if h["profile"] != ref:
            continue
        m = h["measured"]
        rel = h.get("relation", {})
        if rel.get("fitted") and not rel.get("exact"):
            raise ReportError("an HSS relation is fitted and not exact")
        if rel.get("exact"):
            co = rel["coefficients"]
            text = f"{num(co['fixed'])} + {co['perTopStep']} per top step + {co['perBottomStep']} per bottom step, {co['perTopRightTurn']} and {co['perBottomRightTurn']} per right turn"
            g = h["relationGas"]
            derived = f"{num(g['min'])} / {num(g['mean'])} / {num(g['max'])}"
        else:
            text, derived = "too few readings", ""
        rows.append(
            [
                CONTRACTS[h["contract"]].split(" ")[0],
                h["n"],
                h["w"],
                " and ".join(h["heights"]),
                num(h["publicKeyBytes"]),
                num(h["signatureBytes"]),
                num(h["readings"]),
                f"{num(m['gasMin'])} to {num(m['gasMax'])} ({num(m['stepsMin'])} to {num(m['stepsMax'])} steps)",
                text,
                derived,
            ]
        )
    return [
        "## 6. HSS (Measured, and Derived where labelled)",
        "",
        "An HSS signature carries one LMS signature per level and the public key of each lower tree. `Meter` readings of the",
        "published entry point, verifier account cold. A relation is given only where readings were left over to test it, and",
        "it is then exact; what it gives at the fewest, the expected and the most steps is derived.",
        "",
        table(
            [
                "Contract",
                "n",
                "w",
                "Tree heights",
                "Key bytes",
                "Signature bytes",
                "Readings",
                "Gas read (Measured)",
                "Relation",
                "Relation: least / expected / most (Derived)",
            ],
            rows,
        ),
        "",
    ]


def acceptance_section(a: Any) -> list[str]:
    neg = []
    for n in a["negatives"]:
        on = n["onChain"]
        off = n["offChain"]
        neg.append(
            [
                f"`{n['base'].split('/')[0]}`",
                n["mutation"],
                off.get("hsslms", ""),
                off.get("pyhsslms", ""),
                on["v1"],
                on["v2"],
                on["v3"],
                on["function"],
                yes(n["sameInEveryBuild"]),
            ]
        )
    nist = [
        [
            f"`{n['vector']}`",
            short(n["set"]),
            num(n["messageBytes"]),
            n["change"],
            "accept" if n["expected"] == "ACCEPT" else "do not accept",
            n["function"],
            n["agrees"],
        ]
        for n in a["nist"]
    ]
    forms: dict[tuple[str, str], dict[str, str]] = {}
    for f in a["forms"]["rows"]:
        forms.setdefault((f["form"], f["inputBytes"]), {})[f["contract"]] = f"{f['outcome']} ({f['detail']})"
    form_rows = [[form, num(size), per["v1"], per["v2"], per["v3"]] for (form, size), per in forms.items()]
    limits = [
        [
            g["input"],
            f"`{g['reference']}`",
            num(g["referenceGas"]),
            g["share"],
            num(g["gasLimit"]),
            yes(g["callOk"]),
            f"{g['outcome']} ({g['detail']})",
        ]
        for g in a["gasLimits"]["rows"]
        if g["contract"] == "v3"
    ]
    return [
        "## 7. What the verifier accepts, rejects, refuses, and leaves without a verdict (Measured)",
        "",
        "ACCEPT: the call returned 1 (the entry point) or true (the function). REJECT: it stated that a signature check failed.",
        "REFUSE: it stated that the input's form is not one it takes. NO_VERDICT: it ended without a stated reason, or with a",
        "panic. A call that ends without a stated reason is never counted as a rejection. `not run`: the contract does not take",
        "inputs of that kind (the digest length, or HSS), or the probe, which takes LMS inputs only.",
        "",
        "### 7.1 Negative cases: one change to a valid input each",
        "",
        table(
            [
                "From",
                "Change",
                "`hsslms`",
                "`pyhsslms`",
                "`LMSVerifier`",
                "`LMSVerifier2`",
                "`LMSVerifier3`",
                "Function, whole message",
                "Same in every build",
            ],
            neg,
        ),
        "",
        "### 7.2 NIST's LMS signature verification vectors, on the function",
        "",
        table(["Case", "Parameter set", "Message bytes", "NIST's change", "NIST expects", "Function", "Agrees"], nist),
        "",
        *(
            [
                "These vectors cover n = 24 with w = 1 and w = 2 only. The authors' change log reports that the verifier passed the RFC",
                "8554 Appendix F test vectors at release v2.6 and the RFC 9858 Appendix A SHA-256/192 vectors at release v2.7",
                "(Published claim; not run here, and the contract files of those releases were not compared with the ones measured).",
                "",
            ]
            if later_vectors_stated(a["reproduction"].get("laterVectors"))
            else []
        ),
        "### 7.3 Inputs of a form the entry point does not take",
        "",
        table(["Input", "Bytes", "`LMSVerifier`", "`LMSVerifier2`", "`LMSVerifier3`"], form_rows),
        "",
        f"Same in every build compared: {yes(a['forms']['sameInEveryBuild'])}.",
        "",
        "### 7.4 A valid input and a rejected one with less and less gas offered to the verifier",
        "",
        "`LMSVerifier3`. The reference is the `Meter` reading of an accepted signature: of the valid input itself, and for the",
        "rejected input (one changed message bit) of the valid input it was derived from. The share is the part of that reading",
        "offered to the verifier as its gas limit; the reading includes what the call itself costs the caller, so the whole",
        "reading is somewhat more than the verifier needs. `Call succeeded` is the only thing the authors' `Meter` reports.",
        "",
        table(["Input", "Reference", "Reference gas", "Share offered", "Gas limit", "Call succeeded", "Outcome"], limits),
        "",
        f"Same in every build compared: {yes(a['gasLimits']['sameInEveryBuild'])}. Same outcomes at each share for the other two contracts: {yes(a['gasLimits']['sameForEveryContract'])}.",
        "",
    ]


def reuse_section(a: Any) -> list[str]:
    rows = []
    for r in a["reuse"]:
        accepted = "; ".join(
            f"{', '.join(sorted({o.split(' ')[0] for o in v['onChain'].values() if o != 'not run'}))} on chain, {', '.join(sorted(set(v['offChain'].values())))} off chain"
            for v in r["vectors"]
        )
        leaves = " and ".join("/".join(v["leaves"]) for v in r["vectors"])
        digests = "/".join(sorted({"-".join(v["digestLengths"]) for v in r["vectors"]}))
        if "revealed" in r:
            rv = r["revealed"]
            count = f"2^{rv['twoSignaturesDigestsLog2']} of 2^{rv['digestBits']} (one in 2^{rv['shareOfAllDigestsIsOneIn2ToThe']}); one signature alone: {rv['oneSignatureAloneDigests']}"
        else:
            count = "not a reuse: one signature"
        rows.append([f"`{r['group']}`", r["kind"], leaves, digests, accepted, count])
    return [
        "## 8. One leaf used twice, and levels with different hash functions (Measured acceptance, Derived count)",
        "",
        "`reuse-*`: two different messages signed under the same leaf of one LMS key, the leaf counter having been set back",
        "between them. `hss-top-reuse-*`: two different lower trees certified by the same leaf of one top tree. `hss-mixed-hash`:",
        "a top tree with n = 32 certifying a lower tree with n = 24 (no leaf is used twice). Leaves are given per level, top",
        "first; digest lengths in bytes per level. `Accepted` lists the outcomes of every contract that takes the input.",
        "",
        "The count is of message digests whose every digit, checksum digits included, is at least the smaller of the two digits",
        "revealed for its chain: a signature for such a digest can be assembled from the two signatures by walking chains",
        "forward. Nothing was assembled. One signature alone reveals exactly its own digest.",
        "",
        table(["Case", "Kind", "Leaves", "Digest lengths", "Accepted", "Digests two signatures reveal (Derived)"], rows),
        "",
        "How much that share varies: the same count for pairs of digests derived from a public label (w = 4). A sample, not a",
        "bound.",
        "",
        table(
            ["n", "w", "Pairs", "One in 2^x: least x", "Median x", "Most x"],
            [[s["n"], s["w"], num(s["pairs"]), s["least"], s["median"], s["most"]] for s in a["reuseSample"]],
        ),
        "",
    ]


def xmss_section(a: Any) -> list[str]:
    x = a["xmss"]
    rows = [
        [
            s["set"],
            s["category"],
            num(s["signatures"]),
            num(s["publicKeyBytes"]),
            num(s["signatureBytes"]),
            f"{num(s['min']['sha256Calls'])} / {num(s['mean']['sha256Calls'])} / {num(s['max']['sha256Calls'])}",
            f"{num(s['min']['precompileGasFloor'])} / {num(s['mean']['precompileGasFloor'])} / {num(s['max']['precompileGasFloor'])}",
        ]
        for s in x["sets"]
    ]
    lms = [
        [
            short(s["set"]),
            num(s["meanSha256Calls"]),
            num(s["precompileGasFloorAtMean"]),
            num(s["relationGasAtMean"]) + ("" if s["height"] == "measured" else " (derived height)"),
            s["relationOverFloor"],
        ]
        for s in x["lmsForComparison"]
        if "relationGasAtMean" in s
    ]
    return [
        "## 9. XMSS and XMSS^MT: counts only (Derived)",
        "",
        "No verifier of XMSS or XMSS^MT with the hash functions NIST SP 800-208 approves was measured. From RFC 8391: one",
        "hash-chain step is three hash calls and every node of an L-tree or of an authentication path is four. The floor is",
        "what those calls alone cost through the SHA-256 precompile (100 gas for the call, 60 plus 12 per 32-byte word of each",
        "call's own input), for a 32-byte message: it is not an estimate of a verifier's cost.",
        "",
        table(
            [
                "Parameter set",
                "Category",
                "Signatures per key",
                "Key bytes",
                "Signature bytes",
                "SHA-256 calls: least / expected / most",
                "Precompile floor in gas: least / expected / most",
            ],
            rows,
        ),
        "",
        "The same floor for LMS at the expected steps, each call at its own input length, beside what the relation of section 2",
        "gives there for `LMSVerifier3`:",
        "",
        table(
            ["Parameter set", "SHA-256 calls, expected", "Precompile floor", "Relation at the expected steps", "Relation over floor"], lms
        ),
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
        "## 10. Verification records",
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
    env = load(d, "records", "evm", "environment.json")
    a = load(d, "records", "analysis.json")
    for name in EVM_RECORDS:
        if a["inputs"][f"{name}Sha512"] != sha512_file(os.path.join(d, "records", "evm", f"{name}.json")):
            raise ReportError(f"the analysis was not computed from this package's {name} record")
    for key, rel in (
        ("vectorsSha512", "vectors.json"),
        ("parametersSha512", "parameter-sets.json"),
        ("publishedClaimsSha512", "published-claims.json"),
    ):
        if a["inputs"][key] != sha512_file(os.path.join(d, "inputs", rel)):
            raise ReportError(f"the analysis was not computed from this package's {rel}")
    if env["vectors"]["sha512"] != a["inputs"]["vectorsSha512"]:
        raise ReportError("the records were not measured on this package's vectors")
    lines = [
        "# Stateful hash feasibility 01: generated tables",
        "",
        "Generated by `tools/shf_report.py` from the evidence package `evidence/stateful-hash-feasibility-01`. Do not edit:",
        "CI renders the package again and compares. Gas is gas on a local simulated EVM, not a fee. `Measured` sections",
        "repeat records; `Published` figures repeat claims that were read; `Derived` figures are arithmetic on the records.",
        "Every key is synthetic and public by construction. Nothing here is a verifier, a signer or a profile to use.",
        "",
        *source_section(d, env, a),
        *relation_section(a),
        *reproduction_section(a),
        *sets_section(a),
        *whole_message_section(a),
        *hss_section(a),
        *acceptance_section(a),
        *reuse_section(a),
        *xmss_section(a),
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
