"""A lightweight release-change detector: are the refs a suite depends on still at their pinned commits?

It reads `git ls-remote` output (one file per repository, collected by whoever runs it, or fetched with --live) and
compares each watched ref with its pin. It decides nothing and starts nothing: a change means the suite may be stale
and a person may choose to run it again. Nothing schedules it. The files it writes hold one space where ls-remote
prints a TAB (the repository's text files hold no TAB byte); it reads either form.
"""

from __future__ import annotations

import re
import subprocess
from pathlib import Path
from typing import Any

SCHEMA = "walletwall.quantum-lab/verifier-regression/release-observation.v1"
LINE_RE = re.compile(r"^([0-9a-f]{40})[\t ](refs/\S+)$")


def slug(repository: str) -> str:
    """A file name for a repository URL: https://github.com/Owner/Name -> github.com_Owner_Name.ls-remote.txt"""
    m = re.match(r"^https://([a-z0-9.-]+)/([A-Za-z0-9._-]+)/([A-Za-z0-9._-]+?)(\.git)?$", repository)
    if not m:
        raise ValueError(f"not a repository URL this detector reads: {repository}")
    return f"{m.group(1)}_{m.group(2)}_{m.group(3)}.ls-remote.txt"


def parse_ls_remote(text: str) -> dict[str, str]:
    """ref -> commit; peeled tag lines (^{}) are kept as their own refs. Refuses anything that is not ls-remote output."""
    out: dict[str, str] = {}
    for line in text.splitlines():
        if not line.strip():
            continue
        m = LINE_RE.match(line)
        if not m:
            raise ValueError(f"not a git ls-remote line: {line[:80]!r}")
        out[m.group(2)] = m.group(1)
    return out


def detect(watch: list[dict[str, Any]], observed: dict[str, dict[str, str]]) -> dict[str, Any]:
    """Compare each watched ref with the observed refs of its repository."""
    rows = []
    for w in watch:
        refs = observed.get(w["repository"])
        if refs is None:
            rows.append({**w, "observed": "", "status": "not-observed"})
            continue
        now = refs.get(w["ref"], "")
        status = "unchanged" if now == w["pinned"] else ("absent" if not now else "changed")
        rows.append({**w, "observed": now, "status": status})
    changed = [r for r in rows if r["status"] in ("changed", "absent")]
    missing = [r for r in rows if r["status"] == "not-observed"]
    return {
        "schema": SCHEMA,
        "refs": rows,
        "changed": str(len(changed)),
        "notObserved": str(len(missing)),
        "result": "CHANGED" if changed else ("INCOMPLETE" if missing else "UNCHANGED"),
    }


def read_observations(directory: Path, watch: list[dict[str, Any]]) -> dict[str, dict[str, str]]:
    out: dict[str, dict[str, str]] = {}
    for repo in sorted({w["repository"] for w in watch}):
        p = directory / slug(repo)
        if p.is_file():
            out[repo] = parse_ls_remote(p.read_text(encoding="ascii"))
    return out


def fetch_live(watch: list[dict[str, Any]], directory: Path) -> None:
    """Opt-in network step: one `git ls-remote --heads --tags` per repository, saved under `directory`."""
    directory.mkdir(parents=True, exist_ok=True)
    for repo in sorted({w["repository"] for w in watch}):
        text = subprocess.run(
            ["git", "ls-remote", "--heads", "--tags", repo], check=True, capture_output=True, text=True, timeout=120
        ).stdout
        parse_ls_remote(text)
        (directory / slug(repo)).write_text(text.replace("\t", " "), encoding="ascii", newline="\n")
