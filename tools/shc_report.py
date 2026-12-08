#!/usr/bin/env python3
"""Render the stateful hash conformance 01 records (number-free JSON) of an evidence package as Markdown tables.

Every figure in the generated file is read from the records. The tool refuses a package whose analysis was not
computed from the records beside it, one in which a changed signature was accepted, one whose two builds answered
differently, and one with an empty table.

Usage: python -I tools/shc_report.py EVIDENCE_DIR OUT.md [--check]
With --check the file is not written: the tool exits 1 unless OUT.md already equals what it would write.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
from typing import Any

EVM_RECORDS = ("environment", "deployments", "cases", "entry", "function", "gaslimits", "replay")
TARGET = {"v1": "`LMSVerifier`", "v2": "`LMSVerifier2`", "v3": "`LMSVerifier3`", "function": "the function"}
BUILDS = {"published": "the authors' build (solc 0.8.28, IR pipeline)", "lab": "the same settings, solc 0.8.37"}
SHORT = {"standard": "as published", "stand-in": "SHA-256 of the message in its place"}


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
    """LMS_SHA256_M32_H10 / LMOTS_SHA256_N32_W4 -> SHA256 M32_H10 / N32_W4."""
    return name.replace("LMS_", "").replace("LMOTS_SHA256_", "").replace("LMOTS_SHAKE_", "")


def sets(pairs: list[list[str]]) -> str:
    return "; ".join(f"{short(a)} / {short(b)}" for a, b in pairs)


def cell(c: dict[str, Any], with_category: bool = True) -> str:
    text = f"{c['outcome']} ({c['detail']})"
    return f"{text}: {c['category']}" if with_category else text


def counts(d: dict[str, Any]) -> str:
    return ", ".join(f"{k} {num(v)}" for k, v in sorted(d.items()))


def opinion(o: dict[str, str]) -> str:
    return f"{o['hsslms']} / {o['pyhsslms']}"


def source_section(d: str, env: Any, a: Any) -> list[str]:
    up = env["upstream"]["verifier"]
    vectors = load(d, "inputs", "vectors.json")
    known = load(d, "inputs", "known-answers.json")
    tools = load(d, "inputs", "tools-record.json")
    scope_rows = []
    for t, s in a["statedScope"].items():
        forms = " and ".join("LMS keys" if k == "lms" else "HSS keys" for k in s["keys"])
        levels = ", ".join(s["levels"]) if s["levels"] else "-"
        message = f"{s['messageBytes']} bytes (the last 32 of the input)" if s["messageBytes"] else "any length"
        scope_rows.append([TARGET[t], forms, ", ".join(s["n"]), levels, message])
    copies = ", ".join("`" + s["sha512"][:16] + "...`" for s in known["sources"])
    build_rows = [
        [TARGET.get(b["contract"], "`LmsProbe`"), BUILDS[b["profile"]], num(b["runtimeBytes"]) if b["compiled"] else "does not compile"]
        for b in a["builds"]
        if b["profile"] in BUILDS
    ]
    return [
        "## 1. What was run, and on what (Measured)",
        "",
        f"Verifier: `{up['repository']}` at `{up['commit']}` (release {up['release']}, {up['license']}), the three contracts measured by",
        "stateful hash feasibility 01, unchanged; its verification function on whole messages through the probe of that study",
        f"(`evm/probe/LmsProbe.sol`, SHA-512 `{env['probes']['probe/LmsProbe.sol'][:16]}...`), which inherits the published source and adds no check.",
        f"Known answers: RFC 8554 Appendix F and RFC 9858 Appendix A, extracted from copies with SHA-512 {copies}.",
        f"NIST's LMS verification cases: {num(env['vectors']['nist'])}. Cases made here: {counts(vectors['counts'])}. Off-chain opinions:",
        f"hsslms {tools['packages']['hsslms']} and pyhsslms {tools['packages']['pyhsslms']}. Every reading was taken on two simulated networks",
        f"({env['evm']['capped']['hardfork']} with the per-transaction cap, {env['evm']['uncapped']['hardfork']} without it) and under the two builds below, and had to",
        f"agree: {num(a['consistency']['caseTargetPairs'])} pairs of a case and a target, {num(a['consistency']['readings'])} readings in all. The counts below are of",
        "pairs.",
        "",
        table(["Contract", "Build", "Runtime bytes"], build_rows),
        "",
        "What each target states it implements (its own header in the pinned source; SHA-256 only, heights 5 to 25,",
        "Winternitz parameters 1, 2, 4 and 8):",
        "",
        table(["Target", "Keys", "Digest bytes (n)", "HSS levels", "Message"], scope_rows),
        "",
        "Categories. A valid input within the stated scope is accepted, wrongly rejected, wrongly refused or left without a",
        "verdict. A valid input outside it is unsupported and refused, unsupported and reported as rejected (a stated failed",
        "signature check where the true cause is an unimplemented form), accepted beyond the stated scope, or left without a",
        "verdict. A changed input is rejected (a stated failed signature check), refused (a stated unreadable or unimplemented",
        "form), wrongly accepted, or left without a verdict (no return data, a panic, a reason the reading rules do not list,",
        "or an unexpected return value). What was not run is unexecuted, with the reason.",
        "",
    ]


def known_answer_section(a: Any) -> list[str]:
    overview, levels, entry = [], [], []
    for k in a["knownAnswers"]:
        # a section title that names another hash function than the section's figures is shown with the figures' name
        differs = "figuresFor" in k and ("SHAKE" in k["figuresFor"]) != ("SHAKE" in k["title"])
        where = k["where"] if k["title"] in k["where"] else f"{k['where']}: {k['title']}"
        where += f" (its figures: {k['figuresFor']})" if differs else ""
        overview.append(
            [
                f"`{k['id']}`", where, sets([[lv["lms"], lv["ots"]] for lv in k["levels"]]), ", ".join(lv["q"] for lv in k["levels"]),
                num(k["messageBytes"]), num(k["signatureBytes"]), ", ".join(k["levelCategories"]), "yes" if k["oneHashFunction"] else "no",
            ]
        )  # fmt: skip
        for lv in k["levels"]:
            f = lv["function"]
            levels.append(
                [
                    f"`{k['id']}`", lv["level"], f"{short(lv['lms'])} / {short(lv['ots'])}", lv["signsWhat"], num(lv["messageBytes"]),
                    cell(f), num(f["gas"]) if "gas" in f else "-", opinion(lv["opinions"]),
                ]
            )  # fmt: skip
        if set(k["entry"]) != set(SHORT):
            raise ReportError(f"{k['id']}: entry forms {sorted(k['entry'])}")
        for form, label in SHORT.items():
            entry.append([f"`{k['id']}`", label, *(cell(k["entry"][form][t]) for t in ("v1", "v2", "v3"))])
    whole = a["knownAnswers"][0]["wholeMessageHss"]
    other = a["knownAnswers"][0]["functionOfOtherContracts"]
    c = a["consistency"]
    return [
        "## 2. The known answers (Measured)",
        "",
        "Every case both appendices publish, each signature as published. Levels are listed from the top; q is the leaf each",
        "level's signature uses; the category is the one NIST IR 8547 states for the level's hash function.",
        "",
        table(
            ["Case", "Where", "Parameter sets", "Leaves q", "Message bytes", "Signature bytes", "Categories", "One hash function"], overview
        ),
        "",
        "### 2.1 Each LMS signature of a known answer, on the verification function",
        "",
        "The signature at each level, verified on what it signs: the encoded public key of the level below, or the message.",
        "Gas is the gasleft() delta around the function in the probe's build of it (the authors' compiler), only for an",
        "accepted signature; stateful hash feasibility 01 measured that build at 15 gas per hash-chain step below the published",
        "contract. The last column is what hsslms / pyhsslms say of the same key, signature and message.",
        "",
        table(["Case", "Level", "Parameter set", "Signs", "Bytes signed", "Function", "Gas", "hsslms / pyhsslms"], levels),
        "",
        f"{num(c['knownAnswerLevelsAccepted'])} of the {num(c['knownAnswerLevels'])} signatures are accepted; {num(c['knownAnswerLevelsUnsupported'])} are of SHAKE256 parameter sets, which the function does",
        "not implement and refuses. Unexecuted: the whole HSS verification of a known answer on its message, because "
        + whole["reason"]
        + "; and the verification functions of the other two contracts, because "
        + other["reason"]
        + ".",
        "",
        "### 2.2 The whole known answer at the published entry points",
        "",
        "Each entry point reads its input as public key || signature || the last 32 bytes as the message. A known answer is",
        "given as published (its message is not 32 bytes long) and with SHA-256 of its message in the message's place (what",
        "an application that pre-hashes would pass, and not what the case signs). For two-level cases a stated `sig` failure",
        "comes after the top level's signature on the lower key was checked and passed; `hss top` would mean it failed.",
        "",
        table(["Case", "Message given", "`LMSVerifier`", "`LMSVerifier2`", "`LMSVerifier3`"], entry),
        "",
        f"Known answers accepted at an entry point, in either form: {num(c['knownAnswersTheEntryPointsAccept'])}.",
        "",
    ]


def signer_section(a: Any) -> list[str]:
    rows = []
    for k in a["knownAnswers"]:
        out = []
        for lib in ("hsslms", "pyhsslms"):
            s = k["signers"][lib]
            out.append(s["result"] if s["result"] != "UNEXECUTED" else f"UNEXECUTED: {s['reason']}")
        rows.append([f"`{k['id']}`", *out])
    return [
        "## 3. The published signers against the known answers (Measured)",
        "",
        "Each library rebuilt the case's keys from the published SEED and I, signed what each level signs at the published leaf",
        "with the published randomizer, and the result was compared with the published public key and signature byte for byte.",
        "",
        table(["Case", "hsslms 0.1.3", "pyhsslms 2.0.1"], rows),
        "",
    ]


def nist_section(a: Any) -> list[str]:
    rows = [
        [
            f"`{r['case']}`", sets(r["parameterSets"]), num(r["messageBytes"]), r["change"] or "-", "accept" if r["expected"] == "ACCEPT" else "do not accept",
            cell(r["function"], with_category=False), "yes" if r["agrees"] else "no",
        ]
        for r in a["nist"]
    ]  # fmt: skip
    return [
        "## 4. NIST's LMS verification cases, on the function (Measured)",
        "",
        "The standardized negative cases available for LMS: NIST's ACVP sample vectors, with NIST's expected results. They",
        "cover SHA-256/192 with w = 1 and w = 2 only. Neither RFC appendix publishes a negative case.",
        "",
        table(["Case", "Parameter set", "Message bytes", "NIST's change", "NIST expects", "Function", "Agrees"], rows),
        "",
    ]


def change_section(a: Any) -> list[str]:
    rows = [
        [
            f"`{c['change']}`",
            c["description"],
            num(c["cases"]),
            counts(c["details"]),
            counts(c["libraries"]["hsslms"]),
            counts(c["libraries"]["pyhsslms"]),
        ]
        for c in a["changes"]
    ]
    return [
        "## 5. One stated change to each SHA-256 LMS signature of a known answer (Measured)",
        "",
        "Derived cases, not published ones: each of the six SHA-256 LMS signatures above with one change, on the function.",
        "`returned false` is a rejection (the signature check failed); `len`, `hdr` and `lms type` are refusals.",
        "",
        table(["Change", "What changes", "Cases", "Function", "hsslms", "pyhsslms"], rows),
        "",
    ]


def entry_section(a: Any) -> list[str]:
    def row(e: dict[str, Any]) -> list[str]:
        out = [f"`{e['case']}`", sets(e["parameterSets"]), ", ".join(e["levelCategories"]), "yes" if e["oneHashFunction"] else "no"]
        for t in ("v1", "v2", "v3"):
            c = e["contracts"][t]
            out.append(cell(c) + (f", {num(c['gas'])} gas" if "gas" in c else ""))
        return out

    levels = [[f"`{e['case']}`", e["form"], *(cell(e["contracts"][t]) for t in ("v1", "v2", "v3"))] for e in a["levelsField"]]
    return [
        "## 6. HSS inputs at the published entry points (Measured)",
        "",
        "### 6.1 The levels field of a known answer",
        "",
        "RFC 8554 allows one to eight levels. The case's public key with its first word changed, the signature unchanged, and",
        "SHA-256 of its message in the message's place.",
        "",
        table(["Case", "Form", "`LMSVerifier`", "`LMSVerifier2`", "`LMSVerifier3`"], levels),
        "",
        "### 6.2 Synthetic HSS signatures with a 32-byte message",
        "",
        "Made by pyhsslms (which reproduced the published signatures, section 3) from keys and randomizers derived from a",
        "public label. Gas is what the authors' Meter read, under the authors' build, only for an accepted input. One hash",
        "function: whether every level uses the same one, as NIST SP 800-208 requires of one HSS key.",
        "",
        table(
            ["Case", "Parameter sets", "Categories", "One hash function", "`LMSVerifier`", "`LMSVerifier2`", "`LMSVerifier3`"],
            [row(e) for e in a["synthetic"]],
        ),
        "",
    ]


def gas_section(a: Any) -> list[str]:
    reference = a["profiles"][0]
    rows = [
        [
            f"`{r['case']}`",
            r["input"],
            r["share"],
            num(r["gasLimit"]),
            f"{r['outcome']} ({r['detail']})",
            "yes" if r["consistent"] else "no",
        ]
        for r in a["gasLadder"]
        if r["profile"] == reference
    ]
    return [
        "## 7. Less and less gas offered to the function (Measured)",
        "",
        "The share is of the call gas of the valid signature's accepted reading, offered to the valid signature and to the same",
        "signature with one message bit changed. Consistent: a valid signature is accepted or left without a verdict, a",
        "changed one rejected or left without a verdict. Under the authors' build; the other build answers alike.",
        "",
        table(["Case", "Input", "Share", "Gas limit", "Outcome", "Consistent"], rows),
        "",
    ]


def replay_section(a: Any) -> list[str]:
    rows = [
        [f"`{r['case']}`", TARGET[r["contract"]], r["transaction"], r["status"], "yes" if r["accepted"] else "no", num(r["gasUsed"])]
        for r in a["replay"]
    ]
    return [
        "## 8. One valid input sent twice (Measured)",
        "",
        "The same input sent as two transactions to one published entry point. The verifier keeps no state.",
        "",
        table(["Case", "Contract", "Transaction", "Status", "Accepted", "Gas used"], rows),
        "",
    ]


def consistency_section(a: Any) -> list[str]:
    c = a["consistency"]
    signers = "; ".join(f"{lib}: {counts(v)}" for lib, v in c["signers"].items())
    lines = [
        f"- Wrongly accepted: {num(c['wronglyAccepted'])}. Wrongly rejected within the stated scope: {num(c['wronglyRejected'])}. Wrongly refused within it: {num(c['wronglyRefused'])}.",
        f"- Unsupported inputs reported as rejected: {num(c['unsupportedReportedAsRejected'])}. Accepted beyond the stated scope: {num(c['acceptedBeyondStatedScope'])}.",
        f"- Left without a verdict with ample gas: {num(c['noVerdictWithAmpleGas'])}. The two builds answer differently: {num(c['buildsDisagree'])} readings.",
        f"- The libraries disagree with the function on a signature it implements: {num(c['librariesDisagreeWithTheFunction'])}. Accepted by a library that implements what the",
        f"  function does not: {', '.join(f'`{x}`' for x in c['acceptedByALibraryThatImplementsWhatTheFunctionDoesNot']) or 'none'}.",
        f"- Changed cases accepted by a library: {num(c['changedCasesAcceptedByALibrary'])}. NIST cases the function disagrees with: {num(c['nistDisagreements'])}.",
        f"- Signers against the known answers: {signers}.",
        f"- Gas limits inconsistent: {num(c['gasLadderInconsistent'])}. The replayed input accepted every time: {'yes' if c['replayAcceptedEveryTime'] else 'no'}.",
    ]
    return ["## 9. Consistency (Measured)", "", *lines, ""]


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
    for key, rel in (("vectorsSha512", "vectors.json"), ("planSha512", "case-plan.json"), ("knownAnswersSha512", "known-answers.json")):
        if a["inputs"][key] != sha512_file(os.path.join(d, "inputs", rel)):
            raise ReportError(f"the analysis was not computed from this package's {rel}")
    c = a["consistency"]
    if c["wronglyAccepted"] != "0" or c["changedCasesAcceptedByALibrary"] != "0":
        raise ReportError("a changed signature was accepted: the package needs investigation, not a rendering")
    if c["buildsDisagree"] != "0":
        raise ReportError("the two builds answered differently")
    lines = [
        "# Stateful hash conformance 01: generated tables",
        "",
        "Generated by `tools/shc_report.py` from the evidence package `evidence/stateful-hash-conformance-01`. Do not edit:",
        "CI renders the package again and compares. Gas is gas on a local simulated EVM, not a fee. Every section repeats",
        "records of the measurement (Measured). Known answers are published by the RFCs; every other key is synthetic and",
        "public by construction. Nothing here is a verifier, a signer or a profile to use.",
        "",
        *source_section(d, env, a),
        *known_answer_section(a),
        *signer_section(a),
        *nist_section(a),
        *change_section(a),
        *entry_section(a),
        *gas_section(a),
        *replay_section(a),
        *consistency_section(a),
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
