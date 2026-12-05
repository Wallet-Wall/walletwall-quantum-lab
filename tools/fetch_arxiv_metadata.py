#!/usr/bin/env python3
"""Fetch arXiv metadata (title, authors, dates, abstract, versions) for citation checks.

Writes one JSON file with the raw Atom entry text and the parsed fields, plus the query time.
Network access is explicit and opt-in; tests and CI never run this tool.
Usage: python -I tools/fetch_arxiv_metadata.py OUT.json ARXIV_ID...
"""

from __future__ import annotations

import datetime as _dt
import json
import sys
import time
import urllib.request
import xml.etree.ElementTree as ET

API = "https://export.arxiv.org/api/query?id_list={}"
NS = {"a": "http://www.w3.org/2005/Atom", "arxiv": "http://arxiv.org/schemas/atom"}
UA = "walletwall-quantum-lab-citation-check/0.1"


def fetch(arxiv_id: str) -> dict:
    req = urllib.request.Request(API.format(arxiv_id), headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=60) as resp:
        raw = resp.read().decode("utf-8")
    root = ET.fromstring(raw)
    entry = root.find("a:entry", NS)
    if entry is None:
        return {"id": arxiv_id, "error": "no entry"}

    def text(tag: str) -> str | None:
        el = entry.find(tag, NS)
        return " ".join(el.text.split()) if el is not None and el.text else None

    return {
        "id": arxiv_id,
        "entryId": text("a:id"),
        "title": text("a:title"),
        "authors": [" ".join(a.findtext("a:name", default="", namespaces=NS).split()) for a in entry.findall("a:author", NS)],
        "published": text("a:published"),
        "updated": text("a:updated"),
        "journalRef": text("arxiv:journal_ref"),
        "doi": text("arxiv:doi"),
        "abstract": text("a:summary"),
    }


def main(argv: list[str]) -> int:
    if len(argv) < 3:
        print(__doc__, file=sys.stderr)
        return 64
    out = {
        "tool": "tools/fetch_arxiv_metadata.py",
        "queriedAt": _dt.datetime.now(_dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "entries": [],
    }
    for i, arxiv_id in enumerate(argv[2:]):
        if i:
            time.sleep(3)  # arXiv API etiquette: at most one request every 3 seconds
        try:
            out["entries"].append(fetch(arxiv_id))
        except Exception as exc:  # recorded, not fatal: the report shows what failed
            out["entries"].append({"id": arxiv_id, "error": f"{type(exc).__name__}: {exc}"})
    with open(argv[1], "w", encoding="utf-8", newline="\n") as fh:
        json.dump(out, fh, indent=2, ensure_ascii=True)
        fh.write("\n")
    print(f"wrote {argv[1]}: {len(out['entries'])} entries")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
