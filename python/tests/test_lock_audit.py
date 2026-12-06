"""The lock audit's advisory exceptions: exact matches only, informational kind enforced, stale entries fail.

VE-X1 adds one deliberately narrow vulnerability exception: bound to the full SHA-512 of the EVM harness lockfile,
valid until its expiry, and only while OSV publishes the advisory with the fields it pins.
"""

from __future__ import annotations

import copy
import datetime as dt
import hashlib
import importlib.util
import json
from collections.abc import Sequence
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


def verdict(
    accepted: Sequence[str] = (),
    vulnerabilities: Sequence[str] = (),
    unexcepted: Sequence[str] = (),
    refused: Sequence[str] = (),
    stale: Sequence[str] = (),
) -> dict[str, list[str]]:
    """The whole answer of classify; the lists not given are empty."""
    return {
        "acceptedExceptions": list(accepted),
        "acceptedVulnerabilityExceptions": list(vulnerabilities),
        "unexcepted": list(unexcepted),
        "refusedVulnerabilityExceptions": list(refused),
        "staleExceptions": list(stale),
    }


def row(name: str, version: str, *vulns: str) -> dict[str, object]:
    return {"ecosystem": "crates.io", "name": name, "version": version, "osvVulnerabilities": list(vulns)}


def advisory(kind: str | None) -> dict[str, object]:
    specific = {"informational": kind} if kind else {}
    return {"affected": [{"package": {"ecosystem": "crates.io", "name": "proc-macro-error2"}, "database_specific": specific}]}


def test_the_exact_advisory_and_version_is_accepted() -> None:
    rows = [row("proc-macro-error2", "2.0.1", "RUSTSEC-2026-0173"), row("serde", "1.0.0")]
    out = AUDIT.classify(rows, [EXCEPTION], {"RUSTSEC-2026-0173": advisory("unmaintained")})
    assert out == verdict(accepted=[LABEL])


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
    assert out == verdict(stale=[LABEL])


def test_the_recorded_exception_matches_the_lockfile() -> None:
    with open(repo_path("tools", "advisory-exceptions.json"), encoding="utf-8") as fh:
        exceptions = json.load(fh)["exceptions"]
    informational = [e for e in exceptions if "informational" in e]
    locked = {(name, version) for name, version, _registry in AUDIT.cargo_packages(repo_path("Cargo.lock"))}
    assert [(e["advisory"], e["package"], e["version"], e["informational"]) for e in informational] == [
        ("RUSTSEC-2026-0173", "proc-macro-error2", "2.0.1", "unmaintained")
    ]
    assert all((e["package"], e["version"]) in locked for e in informational)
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


def _run_main(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    shape: str,
    *,
    register: list[dict[str, Any]] | None = None,
    lockfile: bytes | None = None,
    now: dt.datetime | None = None,
    details: tuple[int, dict[str, Any]] | None = None,
) -> int:
    """Run the audit over the real lockfiles with a fake OSV service; `shape` picks the batch answer.

    By default OSV reports what it reports today: RUSTSEC-2026-0173 for proc-macro-error2 2.0.1 and the zod advisory
    for zod 3.25.76. `register` replaces the exception entries (default: the recorded ones, VE-X1's description digests
    taken from ZOD_RECORD's synthetic texts); `lockfile` replaces evm/package-lock.json in a scratch copy of the
    lockfiles; `now` fixes the clock (default NOW); `details` replaces OSV's answer for the zod advisory's details.
    """
    reported: dict[tuple[str, str], list[str]] = {("crates.io", "proc-macro-error2"): ["RUSTSEC-2026-0173"], ("npm", "zod"): [ZOD_ADVISORY]}
    if shape == "without-zod":
        del reported["npm", "zod"]
    if shape == "unrelated-advisory":
        reported["npm", "ethers"] = [UNRELATED]
    if shape == "unrelated-on-zod":
        reported["npm", "zod"] = [ZOD_ADVISORY, UNRELATED]

    def fake_get(url: str, body: dict[str, Any] | None = None) -> tuple[int, dict[str, Any]]:
        if url.endswith("/querybatch"):
            assert body is not None
            results: list[dict[str, Any]] = []
            for q in body["queries"]:
                ids = reported.get((q["package"]["ecosystem"], q["package"]["name"]), [])
                results.append({"vulns": [{"id": i} for i in ids]} if ids else {})
            if shape == "truncated":
                results = results[:-1]
            if shape == "error-only":
                results[-1] = {"error": {"code": 13, "message": "internal error"}}
            return 200, {"results": results}
        if url.endswith("/vulns/RUSTSEC-2026-0173"):
            return 200, UNMAINTAINED
        if url.endswith(f"/vulns/{ZOD_ADVISORY}"):
            return details if details is not None else (200, ZOD_RECORD)
        return 404, {}

    root = Path(repo_path())
    if lockfile is not None:
        root = tmp_path / "root"
        for parts in (("Cargo.lock",), ("python", "requirements-lock.txt"), ("python", "requirements-cv-lock.txt")):
            if Path(repo_path(*parts)).exists():
                (root / Path(*parts)).parent.mkdir(parents=True, exist_ok=True)
                (root / Path(*parts)).write_bytes(Path(repo_path(*parts)).read_bytes())
        (root / "evm").mkdir(parents=True)
        (root / "evm" / "package-lock.json").write_bytes(lockfile)
    register_path = tmp_path / "advisory-exceptions.json"
    entries = [RECORDED_INFORMATIONAL, ve_x1()] if register is None else register
    register_path.write_text(json.dumps({**REGISTER, "exceptions": entries}), encoding="utf-8")
    monkeypatch.chdir(root)
    monkeypatch.setattr(AUDIT, "get", fake_get)
    monkeypatch.setattr(AUDIT, "EXCEPTIONS", str(register_path))
    monkeypatch.setattr(AUDIT, "utc_now", lambda: NOW if now is None else now)
    return int(AUDIT.main(["lock_audit.py", "--osv-only", str(tmp_path / "audit.json")]))


def _summary(tmp_path: Path) -> dict[str, Any]:
    return dict(json.loads((tmp_path / "audit.json").read_text(encoding="utf-8"))["summary"])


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


def test_the_audit_accepts_a_complete_answer_with_only_the_accepted_exceptions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    assert _run_main(tmp_path, monkeypatch, "complete") == 0
    summary = _summary(tmp_path)
    assert summary["acceptedExceptions"] == [LABEL, ZOD_LABEL]
    assert summary["acceptedVulnerabilityExceptions"] == [
        {
            "exception": ZOD_LABEL,
            "lockfile": "evm/package-lock.json",
            "lockfileSha512": LOCK_SHA512,
            "expires": "2027-03-06T00:00:00Z",
            "osvModified": ZOD_RECORD["modified"],
        }
    ]
    assert summary["unexceptedVulnerabilities"] == summary["refusedVulnerabilityExceptions"] == summary["staleExceptions"] == []
    # Every audit that accepts the vulnerability says so explicitly, with its binding and its expiry.
    out = capsys.readouterr().out.splitlines()
    printed = [line for line in out if line.startswith("ACCEPTED VULNERABILITY EXCEPTION")]
    assert len(printed) == 1
    assert "research only" in printed[0] and ZOD_LABEL in printed[0]
    assert f"bound to evm/package-lock.json SHA-512 {LOCK_SHA512}" in printed[0] and "expires 2027-03-06T00:00:00Z" in printed[0]
    assert [line for line in out if line.startswith("accepted exception")] == [f"accepted exception ({AUDIT.EXCEPTIONS}): {LABEL}"]


def test_the_audit_fails_on_an_unrelated_advisory_beside_the_exception(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert _run_main(tmp_path, monkeypatch, "unrelated-advisory") == 1
    summary = _summary(tmp_path)
    assert summary["unexceptedVulnerabilities"] == [f"{UNRELATED} npm:ethers@6.17.0"]
    assert summary["acceptedExceptions"] == [LABEL, ZOD_LABEL] and summary["staleExceptions"] == []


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


def test_the_audit_queries_the_npm_closure_and_fails_on_the_zod_advisory_without_its_exception(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert _run_main(tmp_path, monkeypatch, "complete", register=[RECORDED_INFORMATIONAL]) == 1
    record = json.loads((tmp_path / "audit.json").read_text(encoding="utf-8"))
    npm_rows = [r for r in record["packages"] if r["ecosystem"] == "npm"]
    assert record["summary"]["npm"] == len(npm_rows) == 94
    assert all(r["osvQueried"] for r in npm_rows)
    assert record["summary"]["unexceptedVulnerabilities"] == [ZOD_LABEL]
    assert record["summary"]["acceptedExceptions"] == [LABEL]
    # Only the given register was read: no vulnerability exception was in play.
    assert record["summary"]["refusedVulnerabilityExceptions"] == record["summary"]["staleExceptions"] == []


def test_the_informational_exception_mechanism_cannot_accept_the_zod_vulnerability() -> None:
    # An entry shaped like the existing one would still be refused: OSV does not class this advisory as informational.
    entry = {"advisory": ZOD_ADVISORY, "ecosystem": "npm", "package": "zod", "version": "3.25.76", "informational": "unmaintained"}
    vulnerability = {"affected": [{"package": {"ecosystem": "npm", "name": "zod"}, "database_specific": {"source": "github"}}]}
    rows = [{"ecosystem": "npm", "name": "zod", "version": "3.25.76", "osvVulnerabilities": [ZOD_ADVISORY]}]
    out = AUDIT.classify(rows, [entry], {ZOD_ADVISORY: vulnerability})
    assert out == verdict(unexcepted=[ZOD_LABEL], stale=[f"{ZOD_ADVISORY} npm:zod@3.25.76"])


# VE-X1 (approved 2026-12-06): one vulnerability exception, bound to the full SHA-512 of the EVM harness lockfile,
# valid until 2027-03-06T00:00:00Z, only while OSV publishes the advisory as pinned. Nothing else may pass.
UNRELATED = "GHSA-xxxx-xxxx-xxxx"
REGISTER = json.loads(Path(repo_path("tools", "advisory-exceptions.json")).read_text(encoding="utf-8"))
RECORDED_INFORMATIONAL = next(e for e in REGISTER["exceptions"] if "informational" in e)
VE_X1 = next(e for e in REGISTER["exceptions"] if "vulnerability" in e)
LOCK_BYTES = Path(repo_path("evm", "package-lock.json")).read_bytes()
LOCK_SHA512 = hashlib.sha512(LOCK_BYTES).hexdigest()
EXPIRES = dt.datetime(2027, 3, 6, tzinfo=dt.UTC)
NOW = dt.datetime(2026, 12, 6, 12, 0, tzinfo=dt.UTC)
BOUND = "evm/package-lock.json is not the lockfile the exception is bound to (its SHA-512 differs)"
# The advisory's fields as OSV published them at approval (record modified 2026-10-23T18:30:09Z). Its summary and
# details are pinned by SHA-512 only; the live audit in CI compares them with OSV's current texts.
PINNED = {
    "aliases": ["CVE-2023-54404"],
    "affected": [
        {
            "ecosystem": "npm",
            "name": "zod",
            "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.6.6"}]}],
            "versions": [],
        }
    ],
    "severity": [
        {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"},
        {"type": "CVSS_V4", "score": "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N"},
    ],
    "databaseSeverity": "HIGH",
    "cweIds": ["CWE-770"],
    "summarySha512": "c3519dfca612426b10972c7a3cd59665bba6b4f494e12a300f42b6bcdffcc50ffd6102a8039c9ce4fdfce5b7b9b69102f19d37530e2d6f0b8ce7451c870de744",
    "detailsSha512": "d2734de2578b67ed25c92c5714a1d1710a04548fc49b0f1214591f62e044f6efd29868a6f9fb323701bcd79bf69fabfb595f2ad273b9ed8c876a27fe0e024f86",
}
SYNTHETIC_SUMMARY = "synthetic summary"
SYNTHETIC_DETAILS = "synthetic details"
# OSV's record for the advisory in the form OSV publishes it, its two description texts replaced by synthetic ones.
ZOD_RECORD: dict[str, Any] = {
    "id": ZOD_ADVISORY,
    "summary": SYNTHETIC_SUMMARY,
    "details": SYNTHETIC_DETAILS,
    "aliases": ["CVE-2023-54404"],
    "modified": "2026-10-23T18:30:09.376405885Z",
    "published": "2026-10-01T18:32:46Z",
    "database_specific": {"github_reviewed": True, "cwe_ids": ["CWE-770"], "severity": "HIGH"},
    "references": [{"type": "PACKAGE", "url": "https://github.com/colinhacks/zod"}],
    "affected": [
        {
            "package": {"name": "zod", "ecosystem": "npm", "purl": "pkg:npm/zod"},
            "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.6.6"}]}],
            "database_specific": {"source": "https://github.com/github/advisory-database"},
        }
    ],
    "schema_version": "1.9.0",
    "severity": [
        {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"},
        {"type": "CVSS_V4", "score": "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N"},
    ],
}
ZOD_ROW = {"ecosystem": "npm", "name": "zod", "version": "3.25.76", "osvVulnerabilities": [ZOD_ADVISORY]}


def ve_x1(**vulnerability: Any) -> dict[str, Any]:
    """The recorded VE-X1 entry, its description digests those of ZOD_RECORD's synthetic texts; keywords override fields."""
    entry = copy.deepcopy(VE_X1)
    entry["vulnerability"]["osv"]["summarySha512"] = hashlib.sha512(SYNTHETIC_SUMMARY.encode()).hexdigest()
    entry["vulnerability"]["osv"]["detailsSha512"] = hashlib.sha512(SYNTHETIC_DETAILS.encode()).hexdigest()
    entry["vulnerability"].update(vulnerability)
    return entry


def judge(
    entry: dict[str, Any] | None = None,
    *,
    advisories: dict[str, Any] | None = None,
    rows: list[dict[str, Any]] | None = None,
    lock: str | None = LOCK_SHA512,
    now: dt.datetime = NOW,
) -> dict[str, list[str]]:
    return dict(
        AUDIT.classify(
            [ZOD_ROW] if rows is None else rows,
            [ve_x1() if entry is None else entry],
            {ZOD_ADVISORY: ZOD_RECORD} if advisories is None else advisories,
            lock,
            now,
        )
    )


def refusal(**kwargs: Any) -> str:
    """The reason the exception is refused. A refused exception accepts nothing: zod fails the audit and the entry is stale."""
    out = judge(**kwargs)
    assert out["acceptedExceptions"] == out["acceptedVulnerabilityExceptions"] == []
    assert out["unexcepted"] == out["staleExceptions"] == [ZOD_LABEL]
    [line] = out["refusedVulnerabilityExceptions"]
    assert line.startswith(f"{ZOD_LABEL}: ")
    return line.removeprefix(f"{ZOD_LABEL}: ")


def _changed(**fields: Any) -> dict[str, Any]:
    return {**copy.deepcopy(ZOD_RECORD), **fields}


def test_the_register_holds_exactly_ve_x1_as_approved() -> None:
    assert [e for e in REGISTER["exceptions"] if "vulnerability" in e] == [VE_X1]
    assert all(("informational" in e) != ("vulnerability" in e) for e in REGISTER["exceptions"])
    assert (VE_X1["advisory"], VE_X1["ecosystem"], VE_X1["package"], VE_X1["version"]) == (ZOD_ADVISORY, "npm", "zod", "3.25.76")
    pins = json.loads(Path(repo_path("evm", "lock-source.json")).read_text(encoding="utf-8"))
    v = VE_X1["vulnerability"]
    assert v["lockfile"] == AUDIT.NPM_LOCK == "evm/package-lock.json"
    assert v["lockfileSha512"] == LOCK_SHA512 == pins["derivedLockSha512"]
    assert v["expires"] == "2027-03-06T00:00:00Z"
    assert v["osv"] == PINNED
    assert ("zod", "3.25.76") in {(n, ver) for n, ver, _lic in AUDIT.npm_packages(repo_path("evm", "package-lock.json"))}
    assert VE_X1["scope"] and VE_X1["path"] and VE_X1["approval"] and VE_X1["revisit"]


def test_the_pinned_fields_are_the_ones_the_audit_reads_from_the_advisory() -> None:
    current = AUDIT.material(ZOD_RECORD)
    assert {k: v for k, v in current.items() if not k.endswith("Sha512")} == {k: v for k, v in PINNED.items() if not k.endswith("Sha512")}
    assert current == ve_x1()["vulnerability"]["osv"]


def test_the_vulnerability_exception_accepts_its_exact_advisory() -> None:
    assert judge() == verdict(accepted=[ZOD_LABEL], vulnerabilities=[ZOD_LABEL])


def test_the_exception_holds_until_its_expiry() -> None:
    assert judge(now=EXPIRES - dt.timedelta(microseconds=1)) == verdict(accepted=[ZOD_LABEL], vulnerabilities=[ZOD_LABEL])


@pytest.mark.parametrize(
    "now",
    [EXPIRES, EXPIRES + dt.timedelta(microseconds=1), EXPIRES + dt.timedelta(days=365)],
    ids=["at-expiry", "just-after", "a-year-after"],
)
def test_the_exception_expires_at_2027_03_06_utc(now: dt.datetime) -> None:
    assert refusal(now=now) == "expired at 2027-03-06T00:00:00Z"


@pytest.mark.parametrize(
    "lock",
    [
        hashlib.sha512(LOCK_BYTES + b"\n").hexdigest(),
        LOCK_SHA512[:-1] + ("1" if LOCK_SHA512.endswith("0") else "0"),
        json.loads(Path(repo_path("evm", "lock-source.json")).read_text(encoding="utf-8"))["source"]["packageLock"]["sha512"],
        None,
    ],
    ids=["one-more-byte", "last-digit", "the-source-lockfile", "unknown"],
)
def test_another_lockfile_refuses_the_exception(lock: str | None) -> None:
    assert refusal(lock=lock) == BOUND


@pytest.mark.parametrize(
    "pinned",
    [LOCK_SHA512[:64], LOCK_SHA512.upper(), "", None],
    ids=["half-the-digest", "uppercase", "empty", "none"],
)
def test_the_exception_is_bound_to_the_full_lockfile_digest(pinned: str | None) -> None:
    assert refusal(entry=ve_x1(lockfileSha512=pinned)) == BOUND


@pytest.mark.parametrize(
    ("ecosystem", "name", "version"),
    [
        ("npm", "zod", "3.25.75"),
        ("npm", "zod", "3.25.77"),
        ("npm", "zod", "4.6.5"),
        ("npm", "zod-mini", "3.25.76"),
        ("npm", "@nomicfoundation/hardhat-zod-utils", "3.0.5"),
        ("PyPI", "zod", "3.25.76"),
        ("crates.io", "zod", "3.25.76"),
    ],
    ids=["older", "newer", "zod-4", "another-name", "a-dependent", "pypi", "crates"],
)
def test_another_dependency_identity_is_not_covered(ecosystem: str, name: str, version: str) -> None:
    found = {"ecosystem": ecosystem, "name": name, "version": version, "osvVulnerabilities": [ZOD_ADVISORY]}
    assert judge(rows=[found]) == verdict(unexcepted=[f"{ZOD_ADVISORY} {ecosystem}:{name}@{version}"], stale=[ZOD_LABEL])


@pytest.mark.parametrize(
    ("field", "value"),
    [("version", "3.25.75"), ("package", "zod-mini"), ("advisory", UNRELATED)],
    ids=["version", "package", "advisory"],
)
def test_an_exception_naming_another_identity_does_not_cover_zod(field: str, value: str) -> None:
    entry = {**ve_x1(), field: value}
    assert judge(entry=entry) == verdict(unexcepted=[ZOD_LABEL], stale=[AUDIT.entry_label(entry)])


@pytest.mark.parametrize(
    "advisories",
    [
        {},
        {ZOD_ADVISORY: {}},
        {ZOD_ADVISORY: {"error": "timeout"}},
        {ZOD_ADVISORY: _changed(id=UNRELATED)},
        {ZOD_ADVISORY: {k: v for k, v in ZOD_RECORD.items() if k != "id"}},
    ],
    ids=["not-fetched", "empty", "error", "another-advisory", "no-id"],
)
def test_unavailable_advisory_details_refuse_the_exception(advisories: dict[str, Any]) -> None:
    assert refusal(advisories=advisories) == "the advisory's details could not be retrieved"


def test_a_withdrawn_advisory_refuses_the_exception() -> None:
    record = _changed(withdrawn="2026-12-07T00:00:00Z")
    assert refusal(advisories={ZOD_ADVISORY: record}) == "the advisory was withdrawn (2026-12-07T00:00:00Z)"


def _range(fixed: str) -> list[dict[str, Any]]:
    return [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": fixed}]}]


@pytest.mark.parametrize(
    ("field", "record"),
    [
        ("aliases", _changed(aliases=["CVE-2023-54404", "CVE-2099-0001"])),
        ("affected", _changed(affected=[{"package": {"name": "zod", "ecosystem": "npm"}, "ranges": _range("3.25.77")}])),
        (
            "affected",
            _changed(affected=[*ZOD_RECORD["affected"], {"package": {"name": "hardhat", "ecosystem": "npm"}, "ranges": _range("3.25.0")}]),
        ),
        ("affected", _changed(affected=[{**ZOD_RECORD["affected"][0], "versions": ["3.25.76"]}])),
        (
            "severity",
            _changed(
                severity=[{**ZOD_RECORD["severity"][0], "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L"}, ZOD_RECORD["severity"][1]]
            ),
        ),
        ("severity", _changed(severity=ZOD_RECORD["severity"][:1])),
        ("databaseSeverity", _changed(database_specific={**ZOD_RECORD["database_specific"], "severity": "CRITICAL"})),
        ("cweIds", _changed(database_specific={**ZOD_RECORD["database_specific"], "cwe_ids": ["CWE-400", "CWE-770"]})),
        ("summarySha512", _changed(summary="synthetic summary, revised")),
        ("detailsSha512", _changed(details="synthetic details, revised")),
        ("detailsSha512", {k: v for k, v in ZOD_RECORD.items() if k != "details"}),
    ],
    ids=[
        "alias-added",
        "range-changed",
        "package-added",
        "versions-listed",
        "cvss-3-changed",
        "cvss-4-removed",
        "rating-changed",
        "cwe-added",
        "summary-changed",
        "details-changed",
        "details-removed",
    ],
)
def test_a_material_change_of_the_advisory_refuses_the_exception(field: str, record: dict[str, Any]) -> None:
    assert refusal(advisories={ZOD_ADVISORY: record}) == f"the advisory changed: {field}"


@pytest.mark.parametrize(
    "record",
    [
        _changed(modified="2027-01-01T00:00:00Z"),
        _changed(references=[*ZOD_RECORD["references"], {"type": "WEB", "url": "https://example.org/write-up"}]),
        _changed(database_specific={**ZOD_RECORD["database_specific"], "github_reviewed_at": "2027-01-01T00:00:00Z"}),
    ],
    ids=["modification-time", "reference-added", "review-time"],
)
def test_changes_outside_the_pinned_fields_keep_the_exception(record: dict[str, Any]) -> None:
    assert judge(advisories={ZOD_ADVISORY: record}) == verdict(accepted=[ZOD_LABEL], vulnerabilities=[ZOD_LABEL])


@pytest.mark.parametrize(
    "record",
    [_changed(aliases=["CVE-2023-54404", 7]), _changed(affected="zod"), _changed(severity=[None])],
    ids=["alias-not-text", "affected-not-a-list", "severity-entry-not-an-object"],
)
def test_malformed_advisory_details_refuse_the_exception(record: dict[str, Any]) -> None:
    assert refusal(advisories={ZOD_ADVISORY: record}) == "the advisory's details are malformed"


def test_the_exception_goes_stale_when_osv_no_longer_reports_the_advisory() -> None:
    assert judge(rows=[{**ZOD_ROW, "osvVulnerabilities": []}]) == verdict(stale=[ZOD_LABEL])


def test_unrelated_vulnerabilities_still_fail_beside_the_exception() -> None:
    rows = [
        {**ZOD_ROW, "osvVulnerabilities": [ZOD_ADVISORY, UNRELATED]},
        {"ecosystem": "npm", "name": "hardhat", "version": "3.14.0", "osvVulnerabilities": [ZOD_ADVISORY]},
        {"ecosystem": "npm", "name": "ethers", "version": "6.17.0", "osvVulnerabilities": [UNRELATED]},
        row("serde", "1.0.0", "RUSTSEC-2099-0001"),
    ]
    assert judge(rows=rows) == verdict(
        accepted=[ZOD_LABEL],
        vulnerabilities=[ZOD_LABEL],
        unexcepted=[
            f"{UNRELATED} npm:zod@3.25.76",
            f"{ZOD_ADVISORY} npm:hardhat@3.14.0",
            f"{UNRELATED} npm:ethers@6.17.0",
            "RUSTSEC-2099-0001 crates.io:serde@1.0.0",
        ],
    )


@pytest.mark.parametrize(
    ("entry", "found"),
    [
        (
            {**ve_x1(), "advisory": "RUSTSEC-2099-0001", "ecosystem": "crates.io", "package": "serde", "version": "1.0.0"},
            row("serde", "1.0.0", "RUSTSEC-2099-0001"),
        ),
        (
            {**ve_x1(), "advisory": "PYSEC-2099-1", "ecosystem": "PyPI", "package": "pytest", "version": "9.0.0"},
            {"ecosystem": "PyPI", "name": "pytest", "version": "9.0.0", "osvVulnerabilities": ["PYSEC-2099-1"]},
        ),
        (ve_x1(lockfile="Cargo.lock"), ZOD_ROW),
        (ve_x1(lockfile="evm/other/package-lock.json"), ZOD_ROW),
    ],
    ids=["a-crate", "a-python-distribution", "another-lockfile", "another-npm-lockfile"],
)
def test_a_vulnerability_exception_covers_only_the_evm_harness_lockfile(entry: dict[str, Any], found: dict[str, Any]) -> None:
    vid = entry["advisory"]
    out = AUDIT.classify([found], [entry], {vid: {**ZOD_RECORD, "id": vid}}, LOCK_SHA512, NOW)
    label = AUDIT.entry_label(entry)
    reason = "a vulnerability exception covers only the EVM research harness lockfile evm/package-lock.json"
    assert out == verdict(unexcepted=[label], refused=[f"{label}: {reason}"], stale=[label])


@pytest.mark.parametrize(
    ("entry", "reason"),
    [
        (
            {**ve_x1(), "informational": "unmaintained"},
            "malformed exception: it must name exactly one kind, informational or vulnerability",
        ),
        ({**ve_x1(), "vulnerability": "accepted"}, "malformed exception: it must name exactly one kind, informational or vulnerability"),
        (ve_x1(expires="2027-03-06"), "malformed exception: no expiry of the form YYYY-MM-DDTHH:MM:SSZ"),
        (ve_x1(expires="2027-03-06T00:00:00+00:00"), "malformed exception: no expiry of the form YYYY-MM-DDTHH:MM:SSZ"),
        (ve_x1(expires=None), "malformed exception: no expiry of the form YYYY-MM-DDTHH:MM:SSZ"),
        (ve_x1(osv=None), "malformed exception: no pinned advisory fields"),
        (
            ve_x1(osv={}),
            "the advisory changed: affected, aliases, cweIds, databaseSeverity, detailsSha512, severity, summarySha512",
        ),
    ],
    ids=["both-kinds", "vulnerability-not-an-object", "date-only", "offset-form", "no-expiry", "no-pins", "empty-pins"],
)
def test_a_malformed_vulnerability_exception_refuses(entry: dict[str, Any], reason: str) -> None:
    assert refusal(entry=entry) == reason


def test_the_audit_fails_once_the_exception_has_expired(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    assert _run_main(tmp_path, monkeypatch, "complete", now=EXPIRES) == 1
    summary = _summary(tmp_path)
    assert summary["acceptedExceptions"] == [LABEL] and summary["acceptedVulnerabilityExceptions"] == []
    assert summary["unexceptedVulnerabilities"] == [ZOD_LABEL]
    assert summary["refusedVulnerabilityExceptions"] == [f"{ZOD_LABEL}: expired at 2027-03-06T00:00:00Z"]
    printed = capsys.readouterr()
    assert "ACCEPTED VULNERABILITY EXCEPTION" not in printed.out
    assert f"vulnerability exception refused: {ZOD_LABEL}: expired at 2027-03-06T00:00:00Z" in printed.err


@pytest.mark.parametrize("details", [(404, {}), (500, {}), (0, {"error": "timeout"})], ids=["not-found", "server-error", "no-connection"])
def test_the_audit_fails_when_the_advisory_details_cannot_be_retrieved(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, details: tuple[int, dict[str, Any]]
) -> None:
    assert _run_main(tmp_path, monkeypatch, "complete", details=details) == 1
    summary = _summary(tmp_path)
    assert summary["unexceptedVulnerabilities"] == [ZOD_LABEL]
    assert summary["refusedVulnerabilityExceptions"] == [f"{ZOD_LABEL}: the advisory's details could not be retrieved"]


def test_the_audit_fails_on_a_lockfile_other_than_the_bound_one(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # The same 94 packages, one more byte: the exception is bound to the lockfile, not to the package list.
    assert _run_main(tmp_path, monkeypatch, "complete", lockfile=LOCK_BYTES + b"\n") == 1
    summary = _summary(tmp_path)
    assert summary["npm"] == 94 and summary["unexceptedVulnerabilities"] == [ZOD_LABEL]
    assert summary["refusedVulnerabilityExceptions"] == [f"{ZOD_LABEL}: {BOUND}"]


def test_the_audit_fails_on_a_withdrawn_advisory(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert _run_main(tmp_path, monkeypatch, "complete", details=(200, _changed(withdrawn="2026-12-07T00:00:00Z"))) == 1
    assert _summary(tmp_path)["refusedVulnerabilityExceptions"] == [f"{ZOD_LABEL}: the advisory was withdrawn (2026-12-07T00:00:00Z)"]


def test_the_recorded_exception_refuses_an_advisory_whose_description_changed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # The recorded entry pins the published texts' digests; ZOD_RECORD's synthetic texts are a material change.
    assert _run_main(tmp_path, monkeypatch, "complete", register=REGISTER["exceptions"]) == 1
    summary = _summary(tmp_path)
    assert summary["refusedVulnerabilityExceptions"] == [f"{ZOD_LABEL}: the advisory changed: detailsSha512, summarySha512"]
    assert summary["acceptedExceptions"] == [LABEL]


def test_the_audit_fails_when_the_exception_goes_stale(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert _run_main(tmp_path, monkeypatch, "without-zod") == 1
    summary = _summary(tmp_path)
    assert summary["unexceptedVulnerabilities"] == [] and summary["staleExceptions"] == [ZOD_LABEL]


def test_the_audit_fails_on_an_unrelated_advisory_on_zod_itself(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert _run_main(tmp_path, monkeypatch, "unrelated-on-zod") == 1
    summary = _summary(tmp_path)
    assert summary["unexceptedVulnerabilities"] == [f"{UNRELATED} npm:zod@3.25.76"]
    assert summary["acceptedExceptions"] == [LABEL, ZOD_LABEL]
