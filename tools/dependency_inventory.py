#!/usr/bin/env python3
"""Dependency inventory: query authoritative upstream registries for candidate dependencies.

Reads a candidates JSON file and writes one raw JSON record per candidate:
  - crates.io registry API (versions, licenses, MSRV, yanked flags, release dates)
  - PyPI JSON API (versions, licenses, Python requirement, wheel tags, release dates)
  - OSV.dev (known advisories for the package, and those affecting the selected version)
  - GitHub repository metadata (archived flag, last push) for maintenance status

Network access is explicit and opt-in: this tool is never run by tests or CI.
Usage: python -I tools/dependency_inventory.py <candidates.json> <out.json>
The output is raw registry data plus the query time; interpretation happens elsewhere.
"""

from __future__ import annotations

import datetime as _dt
import json
import sys
import urllib.error
import urllib.request
from typing import Any

USER_AGENT = "walletwall-quantum-lab-dependency-inventory/0.1"
TIMEOUT_S = 30


def _get_json(url: str, body: dict[str, Any] | None = None) -> tuple[int, Any]:
    data = None
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT_S) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, {"error": f"HTTP {exc.code}"}
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return 0, {"error": f"{type(exc).__name__}: {exc}"}


def _is_prerelease_semver(num: str) -> bool:
    return "-" in num


def crate_record(name: str, selected: str | None) -> dict[str, Any]:
    status, doc = _get_json(f"https://crates.io/api/v1/crates/{name}")
    rec: dict[str, Any] = {"ecosystem": "crates.io", "name": name, "httpStatus": status}
    if status != 200:
        rec["error"] = doc.get("error")
        return rec
    crate = doc["crate"]
    versions = doc.get("versions", [])
    unyanked = [v for v in versions if not v.get("yanked")]
    stable = [v for v in unyanked if not _is_prerelease_semver(v["num"])]
    pre = [v for v in unyanked if _is_prerelease_semver(v["num"])]
    one_year_ago = _dt.datetime.now(_dt.UTC) - _dt.timedelta(days=365)
    recent = [v for v in versions if _dt.datetime.fromisoformat(v["created_at"].replace("Z", "+00:00")) >= one_year_ago]

    def slim(v: dict[str, Any] | None) -> dict[str, Any] | None:
        if v is None:
            return None
        return {
            "num": v["num"],
            "createdAt": v["created_at"],
            "license": v.get("license"),
            "rustVersion": v.get("rust_version"),
            "yanked": v.get("yanked"),
            "checksumSha256": v.get("checksum"),
        }

    sel = None
    if selected is not None:
        sel = next((v for v in versions if v["num"] == selected), None)
    rec.update(
        {
            "repository": crate.get("repository"),
            "updatedAt": crate.get("updated_at"),
            "maxStableVersion": crate.get("max_stable_version"),
            "maxVersion": crate.get("max_version"),
            "newestStable": slim(stable[0] if stable else None),
            "newestPrerelease": slim(pre[0] if pre else None),
            "selected": slim(sel),
            "selectedRequested": selected,
            "versionsPublishedLast365Days": len(recent),
            "totalVersions": len(versions),
            "recentDownloads": crate.get("recent_downloads"),
        }
    )
    return rec


def pypi_record(name: str, selected: str | None) -> dict[str, Any]:
    status, doc = _get_json(f"https://pypi.org/pypi/{name}/json")
    rec: dict[str, Any] = {"ecosystem": "PyPI", "name": name, "httpStatus": status}
    if status != 200:
        rec["error"] = doc.get("error")
        return rec
    info = doc["info"]
    latest = info["version"]
    releases = doc.get("releases", {})

    def files_of(ver: str) -> list[dict[str, Any]]:
        return [
            {
                "filename": f["filename"],
                "uploadTime": f.get("upload_time_iso_8601"),
                "yanked": f.get("yanked"),
                "requiresPython": f.get("requires_python"),
                "sha256": f.get("digests", {}).get("sha256"),
            }
            for f in releases.get(ver, [])
        ]

    def tags(files: list[dict[str, Any]]) -> dict[str, bool]:
        names = [f["filename"] for f in files]
        return {
            "cp313_win_amd64_or_abi3_or_pure": any(
                ("cp313" in n and "win_amd64" in n) or ("abi3" in n and "win_amd64" in n) or n.endswith("-none-any.whl") for n in names
            ),
            "linux_x86_64_wheel": any(("manylinux" in n and "x86_64" in n) or n.endswith("-none-any.whl") for n in names),
        }

    latest_files = files_of(latest)
    rec.update(
        {
            "latest": latest,
            "latestUploadTime": min((f["uploadTime"] for f in latest_files if f["uploadTime"]), default=None),
            "licenseExpression": info.get("license_expression"),
            "license": (info.get("license") or "")[:200] or None,
            "requiresPython": info.get("requires_python"),
            "yanked": info.get("yanked"),
            "classifiers": [c for c in info.get("classifiers", []) if c.startswith(("Development Status", "License"))],
            "projectUrls": info.get("project_urls"),
            "latestWheelAvailability": tags(latest_files),
            "selectedRequested": selected,
        }
    )
    if selected is not None and selected != latest:
        sel_files = files_of(selected)
        rec["selected"] = {
            "num": selected,
            "uploadTime": min((f["uploadTime"] for f in sel_files if f["uploadTime"]), default=None),
            "wheelAvailability": tags(sel_files),
        }
    return rec


def osv_record(ecosystem: str, name: str, version: str | None) -> dict[str, Any]:
    out: dict[str, Any] = {}
    status, doc = _get_json("https://api.osv.dev/v1/query", {"package": {"name": name, "ecosystem": ecosystem}})
    out["allKnownHttpStatus"] = status
    out["allKnown"] = [
        {
            "id": v.get("id"),
            "aliases": v.get("aliases", []),
            "summary": v.get("summary"),
            "published": v.get("published"),
            "modified": v.get("modified"),
        }
        for v in (doc.get("vulns", []) if status == 200 else [])
    ]
    if version:
        status2, doc2 = _get_json("https://api.osv.dev/v1/query", {"package": {"name": name, "ecosystem": ecosystem}, "version": version})
        out["affectingVersion"] = version
        out["affectingHttpStatus"] = status2
        out["affecting"] = [v.get("id") for v in (doc2.get("vulns", []) if status2 == 200 else [])]
    return out


def github_record(repo: str) -> dict[str, Any]:
    status, doc = _get_json(f"https://api.github.com/repos/{repo}")
    if status != 200:
        return {"repo": repo, "httpStatus": status, "error": doc.get("error") if isinstance(doc, dict) else None}
    return {
        "repo": repo,
        "httpStatus": status,
        "archived": doc.get("archived"),
        "pushedAt": doc.get("pushed_at"),
        "license": (doc.get("license") or {}).get("spdx_id"),
        "openIssues": doc.get("open_issues_count"),
        "stars": doc.get("stargazers_count"),
    }


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print(__doc__, file=sys.stderr)
        return 64
    with open(argv[1], encoding="utf-8") as fh:
        candidates = json.load(fh)
    started = _dt.datetime.now(_dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    records: list[dict[str, Any]] = []
    for c in candidates["crates"]:
        rec = crate_record(c["name"], c.get("selected"))
        ver = c.get("selected") or (rec.get("newestStable") or rec.get("newestPrerelease") or {}).get("num")
        rec["osv"] = osv_record("crates.io", c["name"], ver)
        rec["role"] = c.get("role")
        records.append(rec)
    for p in candidates["pypi"]:
        rec = pypi_record(p["name"], p.get("selected"))
        ver = p.get("selected") or rec.get("latest")
        rec["osv"] = osv_record("PyPI", p["name"], ver)
        rec["role"] = p.get("role")
        records.append(rec)
    repos = [github_record(r) for r in candidates.get("githubRepos", [])]
    eol_status, eol = _get_json("https://endoflife.date/api/python.json")
    rust_status, rust = _get_json("https://api.github.com/repos/rust-lang/rust/releases/latest")
    out = {
        "tool": "tools/dependency_inventory.py",
        "queriedAt": started,
        "records": records,
        "githubRepos": repos,
        "pythonLifecycle": eol[:4] if eol_status == 200 else {"httpStatus": eol_status},
        "rustLatestRelease": (
            {"tag": rust.get("tag_name"), "publishedAt": rust.get("published_at")} if rust_status == 200 else {"httpStatus": rust_status}
        ),
    }
    with open(argv[2], "w", encoding="utf-8", newline="\n") as fh:
        json.dump(out, fh, indent=2, sort_keys=True)
        fh.write("\n")
    print(f"wrote {argv[2]}: {len(records)} packages, {len(repos)} repos")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
