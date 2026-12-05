"""The lock audit's advisory exceptions: exact matches only, informational kind enforced, stale entries fail."""

from __future__ import annotations

import importlib.util
import json
from types import ModuleType

from conftest import repo_path


def _lock_audit() -> ModuleType:
    spec = importlib.util.spec_from_file_location("lock_audit", repo_path("tools", "lock_audit.py"))
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


AUDIT = _lock_audit()
EXCEPTION = {
    "advisory": "RUSTSEC-2026-0173",
    "ecosystem": "crates.io",
    "package": "proc-macro-error2",
    "version": "2.0.1",
    "informational": "unmaintained",
}
LABEL = "RUSTSEC-2026-0173 crates.io:proc-macro-error2@2.0.1"


def row(name: str, version: str, *vulns: str) -> dict[str, object]:
    return {"ecosystem": "crates.io", "name": name, "version": version, "osvVulnerabilities": list(vulns)}


def advisory(kind: str | None) -> dict[str, object]:
    specific = {"informational": kind} if kind else {}
    return {"affected": [{"package": {"ecosystem": "crates.io", "name": "proc-macro-error2"}, "database_specific": specific}]}


def test_the_exact_advisory_and_version_is_accepted() -> None:
    rows = [row("proc-macro-error2", "2.0.1", "RUSTSEC-2026-0173"), row("serde", "1.0.0")]
    out = AUDIT.classify(rows, [EXCEPTION], {"RUSTSEC-2026-0173": advisory("unmaintained")})
    assert out == {"acceptedExceptions": [LABEL], "unexcepted": [], "staleExceptions": []}


def test_an_unrelated_advisory_on_the_same_version_still_fails() -> None:
    rows = [row("proc-macro-error2", "2.0.1", "RUSTSEC-2026-0173", "RUSTSEC-2099-0001")]
    out = AUDIT.classify(rows, [EXCEPTION], {"RUSTSEC-2026-0173": advisory("unmaintained")})
    assert out["acceptedExceptions"] == [LABEL]
    assert out["unexcepted"] == ["RUSTSEC-2099-0001 crates.io:proc-macro-error2@2.0.1"]


def test_another_version_is_not_covered_and_the_exception_goes_stale() -> None:
    rows = [row("proc-macro-error2", "2.0.2", "RUSTSEC-2026-0173")]
    out = AUDIT.classify(rows, [EXCEPTION], {"RUSTSEC-2026-0173": advisory("unmaintained")})
    assert out["unexcepted"] == ["RUSTSEC-2026-0173 crates.io:proc-macro-error2@2.0.2"]
    assert out["staleExceptions"] == [LABEL]


def test_an_advisory_no_longer_informational_is_not_accepted() -> None:
    rows = [row("proc-macro-error2", "2.0.1", "RUSTSEC-2026-0173")]
    out = AUDIT.classify(rows, [EXCEPTION], {"RUSTSEC-2026-0173": advisory(None)})
    assert out["acceptedExceptions"] == []
    assert out["unexcepted"] == [LABEL]


def test_missing_advisory_details_fail_closed() -> None:
    out = AUDIT.classify([row("proc-macro-error2", "2.0.1", "RUSTSEC-2026-0173")], [EXCEPTION], {})
    assert out["acceptedExceptions"] == []
    assert out["unexcepted"] == [LABEL]


def test_an_exception_without_a_finding_is_stale() -> None:
    out = AUDIT.classify([row("serde", "1.0.0")], [EXCEPTION], {})
    assert out == {"acceptedExceptions": [], "unexcepted": [], "staleExceptions": [LABEL]}


def test_the_recorded_exception_matches_the_lockfile() -> None:
    with open(repo_path("tools", "advisory-exceptions.json"), encoding="utf-8") as fh:
        exceptions = json.load(fh)["exceptions"]
    locked = {(name, version) for name, version, _registry in AUDIT.cargo_packages(repo_path("Cargo.lock"))}
    assert [(e["advisory"], e["package"], e["version"], e["informational"]) for e in exceptions] == [
        ("RUSTSEC-2026-0173", "proc-macro-error2", "2.0.1", "unmaintained")
    ]
    assert all((e["package"], e["version"]) in locked for e in exceptions)
    assert all(e["scope"] and e["path"] and e["approval"] and e["revisit"] for e in exceptions)
