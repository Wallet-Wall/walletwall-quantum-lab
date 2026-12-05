"""CV-R02: the independence analysis fails, nonzero, when the Rust dependency graph cannot be measured completely."""

from __future__ import annotations

import importlib
import json
import subprocess
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from walletwall_quantum.cv import independence, oracles

CVMAIN = importlib.import_module("walletwall_quantum.cv.__main__")
ROOTS = [("ml-dsa", "0.1.2"), ("slh-dsa", "0.2.0"), ("fips204", "0.5.0"), ("fips205", "0.5.0"), ("libcrux-ml-dsa", "0.0.12")]
CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index"


def metadata(
    packages: list[tuple[str, str]], deps: dict[str, list[str]] | None = None, sources: dict[str, str | None] | None = None
) -> dict[str, Any]:
    """A minimal `cargo metadata` document: package ids are "name version"; every package is from crates.io unless
    `sources` gives another source (None: a local path)."""
    deps, sources = deps or {}, sources or {}
    return {
        "packages": [
            {"id": f"{n} {v}", "name": n, "version": v, "source": sources.get(f"{n} {v}", CRATES_IO), "repository": "", "license": "MIT"}
            for n, v in packages
        ],
        "resolve": {
            "nodes": [
                {"id": f"{n} {v}", "deps": [{"pkg": d, "dep_kinds": [{"kind": None}]} for d in deps.get(f"{n} {v}", [])]}
                for n, v in packages
            ]
        },
    }


def test_a_complete_graph_lists_every_root_and_its_hash_crates() -> None:
    graph = independence.dependency_graph(metadata([*ROOTS, ("sha3", "0.10.9")], {"fips204 0.5.0": ["sha3 0.10.9"]}))
    assert sorted(graph["crates"]) == sorted(independence.RUST_ROOTS)
    assert graph["crates"]["fips204"]["hashCrates"] == ["sha3 0.10.9"]


def test_a_package_from_another_source_keeps_its_source_in_the_graph() -> None:
    sources: dict[str, str | None] = {"sha3 0.10.9": "git+https://example.invalid/hashes#0", "ml-dsa 0.1.2": None}
    graph = independence.dependency_graph(metadata([*ROOTS, ("sha3", "0.10.9")], {"fips204 0.5.0": ["sha3 0.10.9"]}, sources))
    assert graph["crates"]["fips204"]["dependencies"] == ["sha3 0.10.9 (git+https://example.invalid/hashes#0)"]
    assert graph["crates"]["ml-dsa"]["source"] == "local path"
    assert "source" not in graph["crates"]["fips204"]


def test_a_missing_root_fails() -> None:
    with pytest.raises(independence.IndependenceError, match="fips205"):
        independence.dependency_graph(metadata([p for p in ROOTS if p[0] != "fips205"]))


def test_an_ambiguous_root_fails() -> None:
    with pytest.raises(independence.IndependenceError, match="slh-dsa"):
        independence.dependency_graph(metadata([*ROOTS, ("slh-dsa", "0.3.0")]))


def test_a_graph_without_resolve_nodes_fails() -> None:
    meta = metadata(ROOTS)
    meta["resolve"] = None
    with pytest.raises(independence.IndependenceError):
        independence.dependency_graph(meta)


def test_a_failed_cargo_metadata_call_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    failed = subprocess.CompletedProcess(["cargo"], 101, "", "error: failed to download `aho-corasick v1.1.5`")
    monkeypatch.setattr(independence.subprocess, "run", lambda *args, **kwargs: failed)
    with pytest.raises(independence.IndependenceError, match="aho-corasick"):
        independence.cargo_closure(".")


def test_unreadable_cargo_metadata_output_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    garbled = subprocess.CompletedProcess(["cargo"], 0, "not json", "")
    monkeypatch.setattr(independence.subprocess, "run", lambda *args, **kwargs: garbled)
    with pytest.raises(independence.IndependenceError):
        independence.cargo_closure(".")


def _run_independence_step(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, closure: Callable[[str], dict[str, Any]]) -> tuple[int, Path]:
    """Run `cv run --steps independence` with the graph from `closure`; no oracle, OpenSSL or wwcv is used."""
    fake_wwcv = tmp_path / "wwcv"
    fake_wwcv.write_bytes(b"not a binary; only hashed")
    monkeypatch.setattr(oracles, "make", lambda names, repo, openssl=None: {})
    monkeypatch.setattr(oracles, "find_wwcv", lambda repo: str(fake_wwcv))
    monkeypatch.setattr(independence, "cargo_closure", closure)
    monkeypatch.setattr(independence, "environment", lambda exe: {"openssl": "not run in this test"})
    out = tmp_path / "out"
    return CVMAIN.main(["run", "--vectors", str(tmp_path), "--out", str(out), "--steps", "independence"]), out


def test_the_run_command_stops_without_a_record_when_the_graph_cannot_be_measured(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(repo: str) -> dict[str, Any]:
        raise independence.IndependenceError("cargo metadata failed with exit status 101")

    code, out = _run_independence_step(tmp_path, monkeypatch, refuse)
    assert code == 1
    assert not (out / "independence.json").exists()
    assert not (out / "run-log.json").exists()


def test_the_run_command_records_a_complete_graph(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    graph = independence.dependency_graph(metadata(ROOTS))
    code, out = _run_independence_step(tmp_path, monkeypatch, lambda repo: graph)
    assert code == 0
    result = json.loads((out / "independence.json").read_text(encoding="ascii"))["result"]
    assert result["rustDependencyGraph"] == graph
    # INDEPENDENCE-02: no hash code measured anywhere (bare roots, no environment) leaves every hash relation unknown.
    assert {row["hashLayer"]["relation"] for row in result["pairwise"]} == {"unknown"}
    assert (out / "run-log.json").exists()
