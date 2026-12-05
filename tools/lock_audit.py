#!/usr/bin/env python3
"""Audit every resolved dependency: known advisories (OSV) and declared licence (registries).

Reads Cargo.lock and python/requirements-lock.txt, sends one OSV batch query for all exact
versions, and asks crates.io / PyPI for each package version's licence (crates.io at most one
request per second, per its crawler policy). Network access is explicit and opt-in.
Usage: python -I tools/lock_audit.py [--osv-only] OUT.json
Exit status 1 when any locked version has a known OSV vulnerability (CI fails on it).
"""

from __future__ import annotations

import datetime as _dt
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request

UA = "walletwall-quantum-lab-lock-audit/0.1"


def get(url: str, body: dict | None = None) -> tuple[int, dict]:
    data = json.dumps(body).encode() if body is not None else None
    headers = {"User-Agent": UA, "Accept": "application/json"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    try:
        with urllib.request.urlopen(urllib.request.Request(url, data=data, headers=headers), timeout=60) as r:
            return r.status, json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, {}
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return 0, {"error": str(exc)}


def cargo_packages(path: str) -> list[tuple[str, str, bool]]:
    text = open(path, encoding="utf-8").read()
    out = []
    for block in text.split("[[package]]")[1:]:
        name = re.search(r'^name = "([^"]+)"', block, re.M)
        ver = re.search(r'^version = "([^"]+)"', block, re.M)
        registry = "source = " in block
        if name and ver:
            out.append((name.group(1), ver.group(1), registry))
    return out


def py_packages(path: str) -> list[tuple[str, str]]:
    out = []
    with open(path, encoding="utf-8") as fh:
        lines = [raw.strip() for raw in fh]
    for line in lines:
        if line and not line.startswith("#") and "==" in line:
            n, v = line.split("==", 1)
            out.append((n.strip(), v.split()[0].rstrip("\\")))
    return out


def main(argv: list[str]) -> int:
    osv_only = "--osv-only" in argv[1:]
    args = [a for a in argv[1:] if a != "--osv-only"]
    if len(args) != 1:
        print(__doc__, file=sys.stderr)
        return 64
    crates = [(n, v) for n, v, reg in cargo_packages("Cargo.lock") if reg]
    pys = py_packages("python/requirements-lock.txt")
    if os.path.exists("python/requirements-cv-lock.txt"):
        pys += py_packages("python/requirements-cv-lock.txt")
    queries = [{"package": {"name": n, "ecosystem": "crates.io"}, "version": v} for n, v in crates]
    queries += [{"package": {"name": n, "ecosystem": "PyPI"}, "version": v} for n, v in pys]
    status, osv = get("https://api.osv.dev/v1/querybatch", {"queries": queries})
    results = osv.get("results", []) if status == 200 else []
    rows = []
    for i, q in enumerate(queries):
        vulns = [v.get("id") for v in (results[i].get("vulns", []) if i < len(results) else [])]
        rows.append(
            {
                "ecosystem": q["package"]["ecosystem"],
                "name": q["package"]["name"],
                "version": q["version"],
                "osvVulnerabilities": vulns,
                "osvQueried": status == 200,
            }
        )
    for row in [] if osv_only else rows:
        if row["ecosystem"] == "crates.io":
            st, doc = get(f"https://crates.io/api/v1/crates/{row['name']}/{row['version']}")
            row["license"] = (doc.get("version") or {}).get("license") if st == 200 else None
            time.sleep(1.0)
        else:
            st, doc = get(f"https://pypi.org/pypi/{row['name']}/{row['version']}/json")
            info = doc.get("info", {}) if st == 200 else {}
            lic = info.get("license_expression") or info.get("license") or ""
            if not lic or len(lic) > 120:
                classifiers = [c.split(" :: ")[-1] for c in info.get("classifiers", []) if c.startswith("License")]
                lic = "; ".join(classifiers) or (lic[:120] + "...") if lic else "; ".join(classifiers)
            row["license"] = lic or None
    out = {
        "tool": "tools/lock_audit.py",
        "queriedAt": _dt.datetime.now(_dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "osvStatus": status,
        "packages": rows,
        "summary": {
            "crates": len(crates),
            "python": len(pys),
            "withVulnerabilities": [f"{r['ecosystem']}:{r['name']}@{r['version']}" for r in rows if r["osvVulnerabilities"]],
            "withoutLicense": [] if osv_only else [f"{r['ecosystem']}:{r['name']}@{r['version']}" for r in rows if not r.get("license")],
        },
    }
    with open(args[0], "w", encoding="utf-8", newline="\n") as fh:
        json.dump(out, fh, indent=2, sort_keys=True)
        fh.write("\n")
    print(f"wrote {args[0]}: {len(rows)} packages, {len(out['summary']['withVulnerabilities'])} with OSV entries")
    if status != 200:
        print("OSV query failed", file=sys.stderr)
        return 2
    return 1 if out["summary"]["withVulnerabilities"] else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
