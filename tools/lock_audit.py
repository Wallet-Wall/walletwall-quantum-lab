#!/usr/bin/env python3
"""Audit every resolved dependency: known advisories (OSV) and declared licence (registries).

Reads Cargo.lock, python/requirements-lock.txt (and the crypto-validation lock) and the EVM
harness's npm lockfile evm/package-lock.json (read only: the harness is never installed here),
sends one OSV batch query for all exact versions, and asks crates.io / PyPI for each package
version's licence (crates.io at most one request per second, per its crawler policy; npm licences
come from the lockfile). Network access is explicit and opt-in.
Usage: python -I tools/lock_audit.py [--osv-only] OUT.json
Exit status 1 when a locked version has an OSV entry that is not an accepted exception in
tools/advisory-exceptions.json, or when an exception no longer matches (CI fails on both); 2 when
the OSV query fails or its answer is not one well-formed result for every query; 3 when a lockfile
cannot be read in its expected format (a missing npm lockfile included). Accepted exceptions are
printed on every run.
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
EXCEPTIONS = "tools/advisory-exceptions.json"
NPM_LOCK = "evm/package-lock.json"
# The fields of an OSV batch answer and of each of its results (api.osv.dev/v1/querybatch). Any other field, such
# as an error object, means the answer is not a plain list of advisories.
OSV_BATCH_FIELDS = frozenset({"results"})
OSV_RESULT_FIELDS = frozenset({"vulns", "next_page_token"})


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


class LockfileError(Exception):
    """A lockfile cannot be read in its expected format."""


def npm_packages(path: str) -> list[tuple[str, str, str | None]]:
    """(name, version, licence) of every package a package-lock.json (lockfile version 3) installs.

    Every entry of the "packages" map except the root is a locked version, optional platform packages
    included. Fails closed: a missing file, another lockfile version, a missing root entry, an entry
    that is not under node_modules/ (a link or workspace) or one without a version raises
    LockfileError, so an unreadable lockfile can never pass as "no npm packages".
    """
    try:
        with open(path, encoding="utf-8") as fh:
            doc = json.load(fh)
    except (OSError, ValueError) as exc:
        raise LockfileError(f"{path}: {exc}") from exc
    if not isinstance(doc, dict) or doc.get("lockfileVersion") != 3:
        raise LockfileError(f"{path}: lockfile version 3 expected")
    packages = doc.get("packages")
    if not isinstance(packages, dict) or "" not in packages:
        raise LockfileError(f"{path}: no packages map with a root entry")
    out: list[tuple[str, str, str | None]] = []
    for key, entry in packages.items():
        if key == "":
            continue
        if not isinstance(entry, dict) or entry.get("link") or "node_modules/" not in key:
            raise LockfileError(f"{path}: {key!r} is not an installed package entry")
        name = key.rsplit("node_modules/", 1)[1]
        version = entry.get("version")
        if not name or not isinstance(version, str) or not version:
            raise LockfileError(f"{path}: {key!r} has no name or version")
        licence = entry.get("license")
        out.append((name, version, licence if isinstance(licence, str) else None))
    return sorted(set(out))


class IncompleteOSVResponse(Exception):
    """The OSV batch answer does not give every query exactly one well-formed result."""


def osv_vulns(queries: list[dict], status: int, body: object) -> list[list[str]]:
    """The advisory ids OSV gives each query, in query order.

    OSV answers a batch with one result per query, in query order. Any other answer is refused: a
    failed request, a missing, extra or malformed result, a result continued on a further page, or a
    field the answer format does not have, such as an error object. Read leniently, a missing result
    or an error-only result would pass as "no advisories" for its package.
    """
    if status != 200:
        raise IncompleteOSVResponse(f"HTTP status {status}")
    if not isinstance(body, dict):
        raise IncompleteOSVResponse("the answer is not an object")
    unexpected = sorted(set(body) - OSV_BATCH_FIELDS)
    if unexpected:
        raise IncompleteOSVResponse(f"unexpected field(s) beside the results: {', '.join(unexpected)}")
    results = body.get("results")
    if not isinstance(results, list):
        raise IncompleteOSVResponse("no results list")
    if len(results) != len(queries):
        raise IncompleteOSVResponse(f"{len(results)} results for {len(queries)} queries")
    found: list[list[str]] = []
    for q, result in zip(queries, results, strict=True):
        where = f"the result for {q['package']['ecosystem']}:{q['package']['name']}@{q['version']}"
        if not isinstance(result, dict):
            raise IncompleteOSVResponse(f"{where} is not an object")
        unexpected = sorted(set(result) - OSV_RESULT_FIELDS)
        if unexpected:
            raise IncompleteOSVResponse(f"{where} has unexpected field(s): {', '.join(unexpected)}")
        if result.get("next_page_token"):
            raise IncompleteOSVResponse(f"{where} continues on a further page")
        vulns = result.get("vulns", [])
        if not isinstance(vulns, list) or not all(isinstance(v, dict) and isinstance(v.get("id"), str) and v["id"] for v in vulns):
            raise IncompleteOSVResponse(f"{where} has a malformed vulns list")
        found.append([v["id"] for v in vulns])
    return found


def load_exceptions(path: str = EXCEPTIONS) -> list[dict]:
    """The recorded advisory exceptions (none when the file is absent)."""
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8") as fh:
        return list(json.load(fh)["exceptions"])


def informational_kind(advisory: dict, ecosystem: str, name: str) -> str | None:
    """The OSV 'informational' class an advisory gives one package; None for a vulnerability or no data."""
    for affected in advisory.get("affected", []):
        pkg = affected.get("package", {})
        if pkg.get("ecosystem") == ecosystem and pkg.get("name") == name:
            return (affected.get("database_specific") or {}).get("informational")
    return None


def classify(rows: list[dict], exceptions: list[dict], advisories: dict[str, dict]) -> dict[str, list[str]]:
    """Split the OSV entries into accepted exceptions and entries that fail the audit.

    An exception covers one advisory for one exact package version, and only while OSV still classes
    that advisory as the informational kind the exception names; missing advisory data fails closed.
    An exception that covered nothing is stale and fails the audit too, so the register cannot
    outlive the dependency it was written for.
    """
    accepted: list[str] = []
    unexcepted: list[str] = []
    used: set[int] = set()
    for r in rows:
        for vid in r["osvVulnerabilities"]:
            label = f"{vid} {r['ecosystem']}:{r['name']}@{r['version']}"
            key = (vid, r["ecosystem"], r["name"], r["version"])
            match = next((i for i, e in enumerate(exceptions) if (e["advisory"], e["ecosystem"], e["package"], e["version"]) == key), None)
            kind = informational_kind(advisories.get(vid, {}), r["ecosystem"], r["name"])
            if match is not None and kind is not None and kind == exceptions[match]["informational"]:
                accepted.append(label)
                used.add(match)
            else:
                unexcepted.append(label)
    stale = [f"{e['advisory']} {e['ecosystem']}:{e['package']}@{e['version']}" for i, e in enumerate(exceptions) if i not in used]
    return {"acceptedExceptions": accepted, "unexcepted": unexcepted, "staleExceptions": stale}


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
    try:
        npms = npm_packages(NPM_LOCK)
    except LockfileError as exc:
        print(f"lockfile refused: {exc}", file=sys.stderr)
        return 3
    npm_licence = {(n, v): lic for n, v, lic in npms}
    queries = [{"package": {"name": n, "ecosystem": "crates.io"}, "version": v} for n, v in crates]
    queries += [{"package": {"name": n, "ecosystem": "PyPI"}, "version": v} for n, v in pys]
    queries += [{"package": {"name": n, "ecosystem": "npm"}, "version": v} for n, v, _lic in npms]
    status, osv = get("https://api.osv.dev/v1/querybatch", {"queries": queries})
    osv_error: str | None = None
    try:
        found = osv_vulns(queries, status, osv)
    except IncompleteOSVResponse as exc:
        found, osv_error = [], str(exc)
    rows = []
    for i, q in enumerate(queries):
        rows.append(
            {
                "ecosystem": q["package"]["ecosystem"],
                "name": q["package"]["name"],
                "version": q["version"],
                # null, not [], without a usable answer: unknown is not "no advisories".
                "osvVulnerabilities": found[i] if osv_error is None else None,
                "osvQueried": osv_error is None,
            }
        )
    for row in [] if osv_only else rows:
        if row["ecosystem"] == "npm":
            row["license"] = npm_licence.get((row["name"], row["version"]))
        elif row["ecosystem"] == "crates.io":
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
        "osvError": osv_error,
        "packages": rows,
        "summary": {
            "crates": len(crates),
            "python": len(pys),
            "npm": len(npms),
            "withVulnerabilities": [f"{r['ecosystem']}:{r['name']}@{r['version']}" for r in rows if r["osvVulnerabilities"]],
            "withoutLicense": [] if osv_only else [f"{r['ecosystem']}:{r['name']}@{r['version']}" for r in rows if not r.get("license")],
        },
    }
    verdict: dict[str, list[str]] = {"acceptedExceptions": [], "unexcepted": [], "staleExceptions": []}
    if osv_error is None:
        exceptions = load_exceptions()
        advisories: dict[str, dict] = {}
        for vid in sorted({v for r in rows for v in r["osvVulnerabilities"]} & {e["advisory"] for e in exceptions}):
            st, doc = get(f"https://api.osv.dev/v1/vulns/{vid}")
            advisories[vid] = doc if st == 200 else {}
        verdict = classify(rows, exceptions, advisories)
    out["summary"]["acceptedExceptions"] = verdict["acceptedExceptions"]
    out["summary"]["unexceptedVulnerabilities"] = verdict["unexcepted"]
    out["summary"]["staleExceptions"] = verdict["staleExceptions"]
    with open(args[0], "w", encoding="utf-8", newline="\n") as fh:
        json.dump(out, fh, indent=2, sort_keys=True)
        fh.write("\n")
    print(f"wrote {args[0]}: {len(rows)} packages, {len(out['summary']['withVulnerabilities'])} with OSV entries")
    if osv_error is not None:
        print(f"OSV batch answer refused: {osv_error}", file=sys.stderr)
        return 2
    for label in verdict["acceptedExceptions"]:
        print(f"accepted exception ({EXCEPTIONS}): {label}")
    for label in verdict["unexcepted"]:
        print(f"OSV entry without an accepted exception: {label}", file=sys.stderr)
    for label in verdict["staleExceptions"]:
        print(f"stale exception, revisit it: {label}", file=sys.stderr)
    return 1 if verdict["unexcepted"] or verdict["staleExceptions"] else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
