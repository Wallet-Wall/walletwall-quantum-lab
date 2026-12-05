"""INDEPENDENCE-02: the pairwise matrix follows the measured dependency graph and environment.

Each relation is labelled with what supports it (measured, documented, or nothing: unknown). The negative controls
change one measured fact of the sealed CV-01 record and check that an outdated conclusion cannot survive the change,
and that a different package name or version is never read as independence.
"""

from __future__ import annotations

import copy
import hashlib
import importlib
import importlib.util
import json
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
from conftest import repo_path

from walletwall_quantum.cv import independence

CVMAIN = importlib.import_module("walletwall_quantum.cv.__main__")
SEALED_REL = "evidence/crypto-validation-01/records/independence.json"
SEALED = Path(repo_path(*SEALED_REL.split("/")))
ANALYSIS = Path(repo_path("research", "independence-02-analysis.json"))
REPORT = Path(repo_path("research", "independence-02-results.md"))
FAMILY_ROOTS = {"rustcrypto": ("ml-dsa", "slh-dsa"), "integritychain": ("fips204", "fips205"), "libcrux": ("libcrux-ml-dsa",)}
RUSTCRYPTO_HASH = {"block-buffer", "crypto-common", "digest", "hmac", "keccak", "sha2", "sha3", "shake", "sponge-cursor"}
FAMILIES = ["rustcrypto", "integritychain", "libcrux", "openssl", "dilithium-py"]
PAIRS = [f"{a} / {b}" for i, a in enumerate(FAMILIES) for b in FAMILIES[i + 1 :]]


def _report_tool() -> ModuleType:
    spec = importlib.util.spec_from_file_location("cv_report", repo_path("tools", "cv_report.py"))
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


REPORT_TOOL = _report_tool()


def measured() -> tuple[dict[str, Any], dict[str, Any]]:
    """The measured graph and environment of the sealed CV-01 record (copies, free to change)."""
    result = json.loads(SEALED.read_text(encoding="ascii"))["result"]
    return copy.deepcopy(result["rustDependencyGraph"]), copy.deepcopy(result["environment"])


def change(graph: dict[str, Any], family: str, drop: set[str] | None = None, add: tuple[str, ...] = ()) -> None:
    """Drop crates (by name) from, and add crates ("name version") to, the resolved closure of every root of a family."""
    for root in FAMILY_ROOTS[family]:
        crate = graph["crates"][root]
        kept = [d for d in crate["dependencies"] if d.split()[0] not in (drop or set())]
        crate["dependencies"] = sorted([*kept, *add])


def pair(a: str, b: str) -> str:
    return f"{a} / {b}" if FAMILIES.index(a) < FAMILIES.index(b) else f"{b} / {a}"


def cell(rows: list[dict[str, Any]], name: str, level: str) -> dict[str, str]:
    return dict(next(r for r in rows if r["pair"] == name)[level])


def relations(rows: list[dict[str, Any]], level: str) -> dict[str, str]:
    return {r["pair"]: r[level]["relation"] for r in rows}


def test_the_sealed_measurements_keep_the_published_conclusions_with_their_basis() -> None:
    rows = independence.matrix(*measured())
    assert [r["pair"] for r in rows] == PAIRS
    shared = {"rustcrypto / integritychain", "openssl / dilithium-py"}
    hashes = {r["pair"]: (r["hashLayer"]["relation"], r["hashLayer"]["basis"]) for r in rows}
    assert {p for p, v in hashes.items() if v == ("shared", "measured")} == shared
    assert all(v == ("separate", "measured and documented") for p, v in hashes.items() if p not in shared)
    for level in ("source", "algorithm", "arithmetic"):
        assert {(r[level]["relation"], r[level]["basis"]) for r in rows} == {("separate", "documented")}


def test_hash_crates_from_another_project_end_a_separate_conclusion() -> None:
    graph, env = measured()
    assert cell(independence.matrix(graph, env), "integritychain / libcrux", "hashLayer")["relation"] == "separate"
    change(graph, "libcrux", drop={"libcrux-sha3"}, add=("keccak 0.1.6", "sha3 0.10.9"))
    rows = independence.matrix(graph, env)
    for other in ("rustcrypto", "integritychain"):
        c = cell(rows, pair(other, "libcrux"), "hashLayer")
        assert c["relation"] == "shared"
        assert "sha3 0.10.9" in c["detail"]


@pytest.mark.parametrize("unlisted", ["tiny-keccak 2.0.2", "sha3-asm 0.1.0", "openssl-sys 0.9.111"])
def test_an_unlisted_hash_crate_makes_the_relation_unknown_not_separate(unlisted: str) -> None:
    graph, env = measured()
    change(graph, "libcrux", add=(unlisted,))
    rows = independence.matrix(graph, env)
    for other in ("rustcrypto", "integritychain", "openssl", "dilithium-py"):
        c = cell(rows, pair(other, "libcrux"), "hashLayer")
        assert (c["relation"], c["basis"]) == ("unknown", "none")
        assert unlisted in c["detail"]


@pytest.mark.parametrize("renamed", ["sha3-fork 0.1.0", "libcrux-sha3-copy 0.0.12"])
def test_a_renamed_hash_crate_is_not_read_as_independent(renamed: str) -> None:
    graph, env = measured()
    change(graph, "libcrux", drop={"libcrux-sha3"}, add=(renamed,))
    assert relations(independence.matrix(graph, env), "hashLayer")["rustcrypto / libcrux"] == "unknown"


def test_a_family_with_no_measured_hash_code_is_unknown() -> None:
    graph, env = measured()
    change(graph, "libcrux", drop={"libcrux-sha3"})
    hashes = relations(independence.matrix(graph, env), "hashLayer")
    assert {hashes[pair(other, "libcrux")] for other in FAMILIES if other != "libcrux"} == {"unknown"}


def test_different_versions_of_one_crate_are_shared_not_separate() -> None:
    c = cell(independence.matrix(*measured()), "rustcrypto / integritychain", "hashLayer")
    assert (c["relation"], c["basis"]) == ("shared", "measured")
    assert "keccak 0.2.2" in c["detail"] and "keccak 0.1.6" in c["detail"]


def test_different_crates_of_one_documented_project_are_shared_not_separate() -> None:
    graph, env = measured()
    change(graph, "rustcrypto", drop=RUSTCRYPTO_HASH, add=("keccak 0.2.2",))
    change(graph, "integritychain", drop=RUSTCRYPTO_HASH, add=("sha3 0.10.9",))
    c = cell(independence.matrix(graph, env), "rustcrypto / integritychain", "hashLayer")
    assert (c["relation"], c["basis"]) == ("shared", "measured and documented")


def test_a_python_built_in_sha3_ends_the_shared_openssl_conclusion() -> None:
    graph, env = measured()
    env["python"]["hashlibShakeType"] = "_sha3.shake_256"
    hashes = relations(independence.matrix(graph, env), "hashLayer")
    assert hashes["openssl / dilithium-py"] == "unknown"
    assert hashes["rustcrypto / dilithium-py"] == "unknown"


def test_another_library_behind_the_openssl_command_is_unknown() -> None:
    graph, env = measured()
    env["opensslCommand"]["version"] = ["LibreSSL 3.9.2"]
    hashes = relations(independence.matrix(graph, env), "hashLayer")
    assert hashes["openssl / dilithium-py"] == "unknown"
    assert hashes["libcrux / openssl"] == "unknown"


def test_an_environment_without_hash_measurements_is_unknown() -> None:
    graph, _ = measured()
    hashes = relations(independence.matrix(graph, {}), "hashLayer")
    assert hashes["openssl / dilithium-py"] == "unknown"
    assert hashes["rustcrypto / integritychain"] == "shared"


def test_a_shared_arithmetic_crate_overrides_the_documented_separation() -> None:
    graph, env = measured()
    change(graph, "libcrux", add=("module-lattice 0.2.4",))
    c = cell(independence.matrix(graph, env), "rustcrypto / libcrux", "arithmetic")
    assert (c["relation"], c["basis"]) == ("shared", "measured")


def test_a_shared_repository_makes_the_source_shared() -> None:
    graph, env = measured()
    graph["crates"]["fips204"]["repository"] = "https://github.com/RustCrypto/signatures"
    c = cell(independence.matrix(graph, env), "rustcrypto / integritychain", "source")
    assert (c["relation"], c["basis"]) == ("shared", "measured")


def test_a_level_without_documentation_is_unknown(monkeypatch: pytest.MonkeyPatch) -> None:
    documented = copy.deepcopy(independence.DOCUMENTED)
    del documented["libcrux"]["basis"]
    monkeypatch.setattr(independence, "DOCUMENTED", documented)
    algorithm = relations(independence.matrix(*measured()), "algorithm")
    assert {p for p, r in algorithm.items() if r == "unknown"} == {p for p in PAIRS if "libcrux" in p}


def test_shared_packages_are_compared_by_name_not_version() -> None:
    rows = {r["pair"]: r for r in independence.matrix(*measured())}
    assert "keccak" in rows["rustcrypto / integritychain"]["measuredSharedPackages"]
    assert rows["openssl / dilithium-py"]["measuredSharedPackages"] is None


def test_the_committed_analysis_is_what_the_sealed_record_gives(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(repo_path())
    out = tmp_path / "analysis.json"
    assert CVMAIN.main(["reanalyze-independence", "--record", SEALED_REL, "--out", str(out)]) == 0
    assert out.read_bytes() == ANALYSIS.read_bytes()
    analysis = json.loads(out.read_text(encoding="ascii"))
    assert analysis["input"]["sha512"] == hashlib.sha512(SEALED.read_bytes()).hexdigest()
    assert analysis["input"]["provenance"]["sourceRevision"]["commit"] == "c201d616eab54dd3c5aadf7db0d8d5673f79cca0"


def test_reanalysis_refuses_a_record_without_a_measured_graph(tmp_path: Path) -> None:
    record = json.loads(SEALED.read_text(encoding="ascii"))
    record["result"]["rustDependencyGraph"] = {"error": "error: failed to download `serde`"}
    src = tmp_path / "independence.json"
    src.write_text(json.dumps(record), encoding="ascii")
    out = tmp_path / "analysis.json"
    assert CVMAIN.main(["reanalyze-independence", "--record", str(src), "--out", str(out)]) == 1
    assert not out.exists()


def test_the_report_renders_the_committed_analysis(tmp_path: Path) -> None:
    out = tmp_path / "results.md"
    assert REPORT_TOOL.main(["cv_report.py", "--independence-analysis", str(ANALYSIS), str(out)]) == 0
    assert out.read_bytes() == REPORT.read_bytes()


def test_the_sealed_package_still_renders_as_published(tmp_path: Path) -> None:
    out = tmp_path / "cv01.md"
    assert REPORT_TOOL.main(["cv_report.py", repo_path("evidence", "crypto-validation-01"), str(out)]) == 0
    assert out.read_bytes() == Path(repo_path("research", "crypto-validation-01-results.md")).read_bytes()
