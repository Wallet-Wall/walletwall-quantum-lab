from __future__ import annotations

import os
import shutil

import pytest

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), os.pardir, os.pardir))


def repo_path(*parts: str) -> str:
    return os.path.join(REPO, *parts)


def find_wwql() -> str | None:
    """The Rust CLI binary, if built (release preferred)."""
    exe = "wwql.exe" if os.name == "nt" else "wwql"
    for profile in ("release", "debug"):
        p = repo_path("target", profile, exe)
        if os.path.isfile(p):
            return p
    return shutil.which("wwql")


@pytest.fixture(scope="session")
def wwql() -> str:
    path = find_wwql()
    if path is None:
        if os.environ.get("WWQL_REQUIRED") == "1":
            pytest.fail("wwql binary not built (cargo build -p lab-cli)")
        pytest.skip("wwql binary not built; build it with: cargo build -p lab-cli")
    return path
