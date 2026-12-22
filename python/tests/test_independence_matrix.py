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
import tomllib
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
SHARED_HASH = {"rustcrypto / integritychain", "openssl / dilithium-py"}
LEVELS = ("source", "algorithm", "arithmetic", "hashLayer")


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
    hashes = {r["pair"]: (r["hashLayer"]["relation"], r["hashLayer"]["basis"], r["hashLayer"]["claim"]) for r in rows}
    assert {p for p, v in hashes.items() if v == ("shared", "measured", "measured sharing")} == SHARED_HASH
    assert all(
        v == ("separate", "measured and documented", "documented provider separation") for p, v in hashes.items() if p not in SHARED_HASH
    )
    for level in ("source", "algorithm"):
        assert {(r[level]["relation"], r[level]["basis"], r[level]["claim"]) for r in rows} == {
            ("separate", "documented", "documented separation")
        }
    arithmetic = {(r["arithmetic"]["relation"], r["arithmetic"]["basis"], r["arithmetic"]["claim"]) for r in rows}
    assert arithmetic == {("separate", "measured and documented", "documented provider separation")}


def test_every_identity_of_the_sealed_record_is_reviewed() -> None:
    graph, env = measured()
    for family in FAMILIES:
        implementation, dependencies = independence.family_identities(family, graph, env)
        assert implementation, family
        assert [i for i in implementation + dependencies if i not in independence.REVIEWED] == [], family
        assert {independence.REVIEWED[i].get("family") for i in implementation} == {family}


@pytest.mark.parametrize("arbitrary", ["quux 1.0.0", "fast-permutation 0.3.1", "util 2.0.0"])
def test_an_arbitrarily_named_dependency_does_not_preserve_a_separation(arbitrary: str) -> None:
    graph, env = measured()
    change(graph, "libcrux", add=(arbitrary,))
    rows = independence.matrix(graph, env)
    for other in ("rustcrypto", "integritychain", "openssl", "dilithium-py"):
        for level in ("hashLayer", "arithmetic"):
            c = cell(rows, pair(other, "libcrux"), level)
            assert (c["relation"], c["basis"], c["claim"]) == ("unknown", "none", "no conclusion")
            assert arbitrary in c["detail"]


@pytest.mark.parametrize(
    ("family", "old", "new"),
    [
        ("libcrux", "libcrux-sha3", "libcrux-sha3 0.0.13"),
        ("libcrux", "zeroize", "zeroize 1.9.3"),
        ("integritychain", "keccak", "keccak 0.1.7"),
    ],
    ids=["hash-crate", "other-crate", "shared-hash-crate"],
)
def test_a_changed_version_of_a_known_dependency_is_not_reviewed(family: str, old: str, new: str) -> None:
    graph, env = measured()
    change(graph, family, drop={old}, add=(new,))
    rows = independence.matrix(graph, env)
    hashes = relations(rows, "hashLayer")
    separated = [pair(f, family) for f in FAMILIES if f != family and pair(f, family) not in SHARED_HASH]
    assert {hashes[p] for p in separated} == {"unknown"}
    assert {relations(rows, "arithmetic")[pair(f, family)] for f in FAMILIES if f != family} == {"unknown"}
    # the implementation itself did not change, so its documentation still applies
    assert {relations(rows, "algorithm")[pair(f, family)] for f in FAMILIES if f != family} == {"separate"}
    # sharing a crate stays measured whatever its version: a new version of a shared hash crate is still shared
    assert all(hashes[p] == "shared" for p in SHARED_HASH)


def test_the_locked_fips204_is_a_reviewed_release() -> None:
    with open(repo_path("Cargo.lock"), "rb") as fh:
        pins = [p for p in tomllib.load(fh)["package"] if p["name"] == "fips204"]
    assert [p["version"] for p in pins] == ["0.5.2"]
    assert pins[0]["checksum"] == independence.REVIEWED["fips204 0.5.2"]["checksum"]


@pytest.mark.parametrize("patch", ["0.5.1", "0.5.2"])
def test_a_fips204_patch_review_applies_to_exactly_its_release(patch: str) -> None:
    graph, env = measured()
    graph["crates"]["fips204"]["version"] = patch
    analysis = independence.analyse(graph, env)
    identities = analysis["reviewedIdentities"]["identities"]
    assert [i for i in identities if i.startswith("fips204 ")] == [f"fips204 {patch}"]
    assert cell(analysis["pairwise"], "integritychain / libcrux", "arithmetic")["relation"] == "separate"
    for name, version in (("fips204", "0.5.3"), ("fips205", "0.5.1")):
        changed = copy.deepcopy(graph)
        changed["crates"][name]["version"] = version
        for level in LEVELS:
            assert cell(independence.matrix(changed, env), "integritychain / libcrux", level)["relation"] == "unknown"


def test_a_changed_implementation_version_unbinds_its_documentation() -> None:
    graph, env = measured()
    graph["crates"]["ml-dsa"]["version"] = "0.1.3"
    rows = independence.matrix(graph, env)
    for level in LEVELS:
        c = cell(rows, "rustcrypto / libcrux", level)
        assert c["relation"] == "unknown", level
        assert "ml-dsa 0.1.3" in c["detail"], level


def test_a_changed_openssl_version_keeps_the_measured_sharing_but_no_separation() -> None:
    graph, env = measured()
    env["opensslCommand"]["version"] = ["OpenSSL 3.5.7 2 Jun 2026 (Library: OpenSSL 3.5.7 2 Jun 2026)"]
    rows = independence.matrix(graph, env)
    assert cell(rows, "openssl / dilithium-py", "hashLayer")["relation"] == "shared"
    for level in LEVELS:
        assert cell(rows, "rustcrypto / openssl", level)["relation"] == "unknown", level


def test_a_dependency_from_another_source_is_another_identity() -> None:
    graph, env = measured()
    change(graph, "libcrux", drop={"libcrux-sha3"}, add=("libcrux-sha3 0.0.12 (git+https://example.invalid/libcrux#0)",))
    assert relations(independence.matrix(graph, env), "hashLayer")["rustcrypto / libcrux"] == "unknown"


def test_separation_is_documented_never_demonstrated() -> None:
    analysis = independence.analyse(*measured())
    claims = {r[level]["claim"] for r in analysis["pairwise"] for level in LEVELS if r[level]["relation"] == "separate"}
    assert claims == {"documented provider separation", "documented separation"}
    assert {r[level]["claim"] for r in analysis["pairwise"] for level in LEVELS} <= set(analysis["claims"])
    assert analysis["demonstratedIndependence"].startswith("none")


def test_reviewed_crates_are_bound_to_the_lockfile_checksums() -> None:
    with open(repo_path("Cargo.lock"), "rb") as fh:
        lock = {(p["name"], p["version"]): p for p in tomllib.load(fh)["package"]}
    assert independence.checksum_mismatches(independence.REVIEWED, lock) == []
    tampered = copy.deepcopy(independence.REVIEWED)
    tampered["keccak 0.2.2"]["checksum"] = "0" * 64
    assert independence.checksum_mismatches(tampered, lock) == ["keccak 0.2.2"]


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
