"""The lock audit's advisory exceptions: exact matches only, informational kind enforced, stale entries fail."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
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


# CV-R01: the OSV batch answer must cover every query with a well-formed entry; anything else fails closed.
QUERIES = [
    {"package": {"name": "proc-macro-error2", "ecosystem": "crates.io"}, "version": "2.0.1"},
    {"package": {"name": "serde", "ecosystem": "crates.io"}, "version": "1.0.0"},
]
WITH_EXCEPTION = {"vulns": [{"id": "RUSTSEC-2026-0173", "modified": "2026-06-07T21:00:04Z"}]}
UNMAINTAINED = advisory("unmaintained")


def test_a_complete_answer_gives_the_ids_of_every_query() -> None:
    assert AUDIT.osv_vulns(QUERIES, 200, {"results": [WITH_EXCEPTION, {}]}) == [["RUSTSEC-2026-0173"], []]


@pytest.mark.parametrize(
    ("status", "body"),
    [
        (200, {"results": [WITH_EXCEPTION]}),  # truncated: the unrelated query's entry is missing, the exception's is present
        (200, {"results": []}),
        (200, {}),
        (200, {"results": [WITH_EXCEPTION, {}, {}]}),
        (200, {"results": "RUSTSEC-2026-0173"}),
        (200, {"results": [WITH_EXCEPTION, None]}),
        (200, {"results": [{"vulns": "RUSTSEC-2026-0173"}, {}]}),
        (200, {"results": [{"vulns": [{"modified": "2026-06-07T21:00:04Z"}]}, {}]}),
        (200, {"results": [{"vulns": [{"id": 173}]}, {}]}),
        (200, {"results": [WITH_EXCEPTION, {"vulns": [], "next_page_token": "more"}]}),
        (503, {}),
        (0, {"error": "timeout"}),
        # INDEPENDENCE-02: a result object that carries an error, alone or beside vulns, is not an empty advisory list.
        (200, {"results": [{"error": "internal error"}, {}]}),
        (200, {"results": [WITH_EXCEPTION, {"error": {"code": 13, "message": "internal error"}}]}),
        (200, {"results": [WITH_EXCEPTION, {"code": 13, "message": "internal error"}]}),
        (200, {"results": [WITH_EXCEPTION, {"vulns": [], "error": "partial"}]}),
        (200, {"results": [WITH_EXCEPTION, {}], "error": "partial"}),
    ],
    ids=[
        "truncated-with-exception",
        "empty",
        "no-results",
        "extra-entry",
        "results-not-a-list",
        "entry-not-an-object",
        "vulns-not-a-list",
        "advisory-without-id",
        "id-not-a-string",
        "further-page",
        "http-error",
        "no-connection",
        "error-only-result",
        "error-only-result-beside-the-exception",
        "status-only-result",
        "error-beside-vulns",
        "error-beside-results",
    ],
)
def test_an_incomplete_or_malformed_answer_is_refused(status: int, body: Any) -> None:
    with pytest.raises(AUDIT.IncompleteOSVResponse):
        AUDIT.osv_vulns(QUERIES, status, body)


def _run_main(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, shape: str) -> int:
    """Run the audit over the real lockfiles with a fake OSV service; `shape` picks the batch answer."""

    def fake_get(url: str, body: dict[str, Any] | None = None) -> tuple[int, dict[str, Any]]:
        if url.endswith("/querybatch"):
            assert body is not None
            results: list[dict[str, Any]] = [
                {"vulns": [{"id": "RUSTSEC-2026-0173"}]} if q["package"]["name"] == "proc-macro-error2" else {} for q in body["queries"]
            ]
            if shape == "unrelated-advisory":
                results[-1] = {"vulns": [{"id": "RUSTSEC-2099-0001"}]}
            if shape == "truncated":
                results = results[:-1]
            if shape == "error-only":
                results[-1] = {"error": {"code": 13, "message": "internal error"}}
            if shape == "zod":
                results = [
                    {"vulns": [{"id": ZOD_ADVISORY}]} if (q["package"]["ecosystem"], q["package"]["name"]) == ("npm", "zod") else r
                    for q, r in zip(body["queries"], results, strict=True)
                ]
            return 200, {"results": results}
        return 200, UNMAINTAINED

    monkeypatch.chdir(repo_path())
    monkeypatch.setattr(AUDIT, "get", fake_get)
    return int(AUDIT.main(["lock_audit.py", "--osv-only", str(tmp_path / "audit.json")]))


def test_the_audit_fails_closed_on_a_truncated_answer_even_with_the_exception_present(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert _run_main(tmp_path, monkeypatch, "truncated") == 2
    record = json.loads((tmp_path / "audit.json").read_text(encoding="utf-8"))
    assert record["osvError"] and record["summary"]["acceptedExceptions"] == []


def test_the_audit_fails_closed_on_an_error_only_result(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert _run_main(tmp_path, monkeypatch, "error-only") == 2
    record = json.loads((tmp_path / "audit.json").read_text(encoding="utf-8"))
    assert "error" in record["osvError"] and record["summary"]["acceptedExceptions"] == []


def test_the_audit_accepts_a_complete_answer_with_only_the_exception(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert _run_main(tmp_path, monkeypatch, "complete") == 0


def test_the_audit_fails_on_an_unrelated_advisory_beside_the_exception(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert _run_main(tmp_path, monkeypatch, "unrelated-advisory") == 1


# VE-R01: the EVM harness's npm closure is part of the fail-closed audit; the harness itself is never installed.
ZOD_ADVISORY = "GHSA-mrhx-c7xc-m3w5"
ZOD_LABEL = f"{ZOD_ADVISORY} npm:zod@3.25.76"


def test_the_npm_lockfile_gives_every_locked_version() -> None:
    packages = AUDIT.npm_packages(repo_path("evm", "package-lock.json"))
    with open(repo_path("evm", "package-lock.json"), encoding="utf-8") as fh:
        entries = {k: e for k, e in json.load(fh)["packages"].items() if k}
    names = {(n, v) for n, v, _lic in packages}
    # 97 entries, 94 distinct versions: @noble/curves 1.4.2 and @noble/hashes 1.4.0 are nested more than once
    assert len(entries) == 97 and len(packages) == len(names) == 94
    assert names == {(k.rsplit("node_modules/", 1)[1], e["version"]) for k, e in entries.items()}
    assert {("zod", "3.25.76"), ("hardhat", "3.14.0"), ("@nomicfoundation/edr", "0.17.0"), ("ethers", "6.17.0")} <= names
    assert ("zod", "3.25.76", "MIT") in packages


def _write_lock(tmp_path: Path, doc: object) -> str:
    path = tmp_path / "package-lock.json"
    path.write_text(doc if isinstance(doc, str) else json.dumps(doc), encoding="utf-8")
    return str(path)


ROOT = {"": {"name": "x", "version": "0.0.0"}}


@pytest.mark.parametrize(
    "doc",
    [
        None,  # no file at all
        "{not json",
        {"lockfileVersion": 2, "packages": {**ROOT, "node_modules/a": {"version": "1.0.0"}}},
        {"lockfileVersion": 3, "packages": {"node_modules/a": {"version": "1.0.0"}}},
        {"lockfileVersion": 3, "packages": {**ROOT, "node_modules/a": {"resolved": "https://example/a.tgz"}}},
        {"lockfileVersion": 3, "packages": {**ROOT, "node_modules/a": {"version": ""}}},
        {"lockfileVersion": 3, "packages": {**ROOT, "node_modules/a": {"version": "1.0.0", "link": True}}},
        {"lockfileVersion": 3, "packages": {**ROOT, "packages/local": {"version": "1.0.0"}}},
        {"lockfileVersion": 3, "packages": []},
    ],
    ids=["missing", "not-json", "lockfile-v2", "no-root", "no-version", "empty-version", "link", "workspace", "packages-not-a-map"],
)
def test_an_unreadable_npm_lockfile_fails_closed(tmp_path: Path, doc: object) -> None:
    path = str(tmp_path / "absent.json") if doc is None else _write_lock(tmp_path, doc)
    with pytest.raises(AUDIT.LockfileError):
        AUDIT.npm_packages(path)


def test_the_audit_exits_3_when_the_npm_lockfile_is_missing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(AUDIT, "NPM_LOCK", str(tmp_path / "absent" / "package-lock.json"))
    assert _run_main(tmp_path, monkeypatch, "complete") == 3


def test_the_audit_queries_the_npm_closure_and_fails_on_the_zod_advisory(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert _run_main(tmp_path, monkeypatch, "zod") == 1
    record = json.loads((tmp_path / "audit.json").read_text(encoding="utf-8"))
    npm_rows = [r for r in record["packages"] if r["ecosystem"] == "npm"]
    assert record["summary"]["npm"] == len(npm_rows) == 94
    assert all(r["osvQueried"] for r in npm_rows)
    assert record["summary"]["unexceptedVulnerabilities"] == [ZOD_LABEL]
    assert record["summary"]["acceptedExceptions"] == [LABEL]


def test_the_informational_exception_mechanism_cannot_accept_the_zod_vulnerability() -> None:
    # An entry shaped like the existing one would still be refused: OSV does not class this advisory as informational.
    entry = {"advisory": ZOD_ADVISORY, "ecosystem": "npm", "package": "zod", "version": "3.25.76", "informational": "unmaintained"}
    vulnerability = {"affected": [{"package": {"ecosystem": "npm", "name": "zod"}, "database_specific": {"source": "github"}}]}
    rows = [{"ecosystem": "npm", "name": "zod", "version": "3.25.76", "osvVulnerabilities": [ZOD_ADVISORY]}]
    out = AUDIT.classify(rows, [entry], {ZOD_ADVISORY: vulnerability})
    assert out == {"acceptedExceptions": [], "unexcepted": [ZOD_LABEL], "staleExceptions": [f"{ZOD_ADVISORY} npm:zod@3.25.76"]}
