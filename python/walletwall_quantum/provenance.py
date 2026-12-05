"""Provenance: source revision, interpreter, platform and dependency versions."""

from __future__ import annotations

import datetime as _dt
import importlib.metadata
import os
import platform
import subprocess
import sys
from typing import Any

PYTHON_DEPENDENCIES = ("qiskit", "qiskit-aer", "numpy", "scipy", "jsonschema", "rustworkx")


def _ascii(s: str) -> str:
    return "".join(c if " " <= c <= "~" else "?" for c in s) or "unknown"


def source_revision(repo_dir: str = ".") -> dict[str, Any]:
    """Same rule as the Rust side: dirty covers tracked changes and untracked files outside evidence/."""
    try:
        commit = subprocess.run(
            ["git", "-C", repo_dir, "rev-parse", "HEAD"], capture_output=True, text=True, check=True, timeout=30
        ).stdout.strip()
        status = subprocess.run(
            [
                "git",
                "-C",
                repo_dir,
                "--no-optional-locks",
                "status",
                "--porcelain=v1",
                "--untracked-files=all",
                "--",
                ".",
                ":(exclude)evidence",
            ],
            capture_output=True,
            text=True,
            check=True,
            timeout=30,
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return {"vcs": "git", "commit": "unknown", "dirty": True}
    if len(commit) not in (40, 64) or any(c not in "0123456789abcdef" for c in commit):
        return {"vcs": "git", "commit": "unknown", "dirty": True}
    return {"vcs": "git", "commit": commit, "dirty": bool(status.strip())}


def dependencies() -> list[dict[str, str]]:
    deps = [{"ecosystem": "toolchain", "name": "CPython", "version": platform.python_version()}]
    for name in PYTHON_DEPENDENCIES:
        try:
            version = importlib.metadata.version(name)
        except importlib.metadata.PackageNotFoundError:
            version = "not-installed"
        deps.append({"ecosystem": "PyPI", "name": name, "version": version})
    return deps


def environment() -> dict[str, str]:
    return {
        "os": _ascii(platform.system()),
        "osRelease": _ascii(platform.release()),
        "platform": _ascii(platform.platform()),
        "arch": _ascii(platform.machine()),
        "cpu": _ascii(platform.processor()),
        "logicalCpus": str(os.cpu_count() or "unknown"),
        "python": _ascii(sys.version.split()[0] + " " + platform.python_implementation()),
    }


def utc_now() -> str:
    return _dt.datetime.now(_dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def default_run_id() -> str:
    return "run-" + _dt.datetime.now(_dt.UTC).strftime("%Y%m%dt%H%M%Sz")
