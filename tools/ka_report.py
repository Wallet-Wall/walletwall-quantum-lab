#!/usr/bin/env python3
"""Render the key admission 01 records (number-free JSON) of an evidence package as Markdown tables.

Every figure in the generated file is read from the records; nothing is typed by hand.
Usage: python -I tools/ka_report.py EVIDENCE_DIR OUT.md
"""

from __future__ import annotations

import json
import os
import sys
from typing import Any

IMPLEMENTATIONS = ("rustcrypto", "integritychain", "libcrux-portable", "libcrux-avx2", "openssl", "dilithium-py")


def load(d: str, *parts: str) -> Any:
    with open(os.path.join(d, *parts), encoding="ascii") as fh:
        return json.load(fh)


def table(head: list[str], rows: list[list[str]]) -> str:
    out = ["| " + " | ".join(head) + " |", "| " + " | ".join("---" for _ in head) + " |"]
    out += ["| " + " | ".join(r) + " |" for r in rows]
    return "\n".join(out)


def verdict(v: Any) -> str:
    return {True: "accepted", False: "refused", None: "error"}[v]


def source_section(rec: Any) -> list[str]:
    p = rec["provenance"]
    rev = p["sourceRevision"]
    return [
        "## Source",
        "",
        f"Commit `{rev['commit']}` (dirty: {str(rev['dirty']).lower()}); implementations: {', '.join(rec['implementations'])}.",
        f"`wwcv` SHA-512 `{p['wwcvExecutableSha512']}`.",
        "",
    ]


def vectors_section(r: Any) -> list[str]:
    rows = [[f["directory"], f["bytes"], f"`{f['sha512'][:16]}...`", str(f["matchesReferenceRecord"]).lower()] for f in r["files"]]
    pairs = [[k.split("/")[0], k.split("/")[1], v] for k, v in sorted(r["keyPairs"].items())]
    return [
        "## Official vectors",
        "",
        f"Reference record `{r['referenceRecord']['path']}` (SHA-512 `{r['referenceRecord']['sha512'][:16]}...`).",
        "",
        table(["ACVP file", "Bytes", "SHA-512 (first 16 hex digits)", "Matches the reference record"], rows),
        "",
        table(["Source", "Parameter set", "Key pairs"], pairs),
        "",
    ]


def binding_section(r: Any) -> list[str]:
    rows = [
        [c["param"], c["variant"], c["publicKeyBytes"], *(verdict(c["implementations"][i]["valid"]) for i in IMPLEMENTATIONS)]
        for c in r["cases"]
    ]
    s = r["summary"]
    return [
        "## Parameter-set binding (verification of an honest signature)",
        "",
        table(["Parameter set", "Public key presented", "Bytes", *IMPLEMENTATIONS], rows),
        "",
        f"Positive controls accepted everywhere: {str(s['positiveControlsAccepted']).lower()}; "
        f"every other length refused everywhere: {str(s['allWrongLengthsRefused']).lower()}.",
        "",
    ]


def encoding_section(r: Any) -> list[str]:
    rows = [
        [
            c["param"],
            c["publicKeyBytes"],
            f"{c['official']['roundTripIdentical']} of {c['official']['encodings']}",
            f"{c['synthetic']['roundTripIdentical']} of {c['synthetic']['encodings']}",
            str(c["decoderRefusesOtherLengths"]).lower(),
        ]
        for c in r["cases"]
    ]
    head = [
        "Parameter set",
        "Bytes",
        "Official keys re-encoded identically",
        "Synthetic strings re-encoded identically",
        "Decoder refuses +-1 byte",
    ]
    return ["## Encoding round trip (pkDecode, then pkEncode)", "", table(head, rows), ""]


def keygen_section(r: Any) -> list[str]:
    rows = []
    for k in r["keys"]:
        trs = [str(k["implementations"][i].get("trMatchesPublicKey", "error")).lower() for i in IMPLEMENTATIONS]
        rows.append([k["param"], k["seedIndex"], str(k["identicalAcrossImplementations"]).lower(), *trs])
    official = [[o["source"], o["param"], f"{o['trMatchesPublicKey']} of {o['keys']}"] for o in r["official"]]
    same = r["sameSeedAcrossParameterSets"]
    return [
        "## Key generation and tr",
        "",
        "Synthetic seeds; tr = H(pk, 64) per implementation:",
        "",
        table(["Parameter set", "Seed", "Identical in all", *IMPLEMENTATIONS], rows),
        "",
        "Official private keys whose tr equals H(pk, 64):",
        "",
        table(["Source", "Parameter set", "tr matches"], official),
        "",
        f"One seed under {', '.join(same['params'])}: rho distinct {str(same['rhoDistinct']).lower()}.",
        "",
    ]


def possession_section(r: Any) -> list[str]:
    rows = []
    controls: dict[str, list[str]] = {}
    for c in r["cases"]:
        signed = sum(1 for s in c["signers"].values() if s["status"] == "ok")
        rows.append(
            [
                c["param"],
                c["messageBytes"],
                f"{signed} of {len(c['signers'])}",
                c["distinctSignatures"],
                *(c["accepted"][i] for i in IMPLEMENTATIONS),
            ]
        )
        for label, per in c["negativeControls"].items():
            accepted = sum(1 for v in per.values() if v is True)
            controls.setdefault(label, []).append(f"{accepted} of {len(per)}")
    first = r["cases"][0]
    return [
        "## Assurance of possession",
        "",
        f"Message layout: {first['messageLayout']}; context `{first['context']}`.",
        "",
        table(["Parameter set", "Message bytes", "Signed", "Distinct signatures", *(f"{i} accepted" for i in IMPLEMENTATIONS)], rows),
        "",
        "Negative controls (implementations that accepted):",
        "",
        table(["Control", *(c["param"] for c in r["cases"])], [[label, *v] for label, v in controls.items()]),
        "",
    ]


def reproduction_section(v: Any) -> list[str]:
    rows = [
        [s["step"], str(s["resultIdentical"]).lower(), str(s["provenanceIdentical"]).lower(), f"`{s['resultSha512Run1'][:16]}...`"]
        for s in v["steps"]
    ]
    return [
        "## Reproduction",
        "",
        f"Comparison: {v['comparison']}. Rule: {v['rule']}. Scope: {v['scope']}.",
        "",
        table(["Record", "Result identical", "Provenance identical", "Result SHA-512 (first 16 hex digits)"], rows),
        "",
        f"All identical: {str(v['allIdentical']).lower()}.",
        "",
    ]


def derivation_section(d: Any) -> list[str]:
    src, eq = d["sourcePackage"], d["sourceEquivalence"]
    rows = [
        [
            e["path"],
            "copied unchanged" if e["identicalToSource"] else "recomputed",
            f"`{e['sha512'][:16]}...`",
            f"`{e['sourceSha512'][:16]}...`",
        ]
        for e in d["retained"] + d["recomputed"]
    ]
    definitions = sum(len(x["digests"]) for x in eq["definitions"])
    return [
        "## Derivation from the earlier package",
        "",
        f"Package `{d['package']['subjectId']}` is derived from package `{src['subjectId']}` "
        f"(manifest identity `{src['manifestIdentity']}`, first published in commit `{src['firstPublishedInCommit']}`). "
        f"Its records were produced by commit `{src['recordsProducedByCommit']}`.",
        "",
        f"{d['operation']} {d['rerun'][:1].upper()}{d['rerun'][1:]}.",
        "",
        table(["File", "Treatment", "SHA-512 here (first 16)", "SHA-512 in the source package (first 16)"], rows),
        "",
        *[f"- `{e['path']}`: {e['method']}" for e in d["recomputed"]],
        "",
        f"Source equivalence: the source text of {definitions} definitions and {len(eq['files'])} unchanged file(s) equals the "
        f"producing commit's (`tools/ka_derivation.py`, checked by a test). {eq['orchestration']}",
        "",
    ]


def render(ev: str) -> str:
    rec = {s: load(ev, "records", f"{s}.json") for s in ("ka-vectors", "ka-binding", "ka-encoding", "ka-keygen", "ka-possession")}
    lines = [
        "# Key admission 01: generated result tables",
        "",
        "Generated by `tools/ka_report.py` from the records of the evidence package; do not edit by hand.",
        "",
    ]
    lines += source_section(rec["ka-vectors"])
    lines += vectors_section(rec["ka-vectors"]["result"])
    lines += binding_section(rec["ka-binding"]["result"])
    lines += encoding_section(rec["ka-encoding"]["result"])
    lines += keygen_section(rec["ka-keygen"]["result"])
    lines += possession_section(rec["ka-possession"]["result"])
    lines += reproduction_section(load(ev, "verification", "reproduction.json"))
    lines += derivation_section(load(ev, "verification", "derivation.json"))
    return "\n".join(lines).rstrip("\n") + "\n"


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print(__doc__, file=sys.stderr)
        return 64
    text = render(argv[1])
    with open(argv[2], "w", encoding="ascii", newline="\n") as fh:
        fh.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
