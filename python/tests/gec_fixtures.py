"""Fixtures of the Gen-2 evidence continuity tests: a small upstream repository made with git, and an inventory of
two studies that pin files of it. Nothing here is Vault source; the shapes follow the Vault's (closure directories
with contracts, a configuration file, a README and a measurement record; a verifier directory with vendored sources
reached through a remapping; a directory of documents)."""

from __future__ import annotations

import hashlib
import os
import subprocess
from pathlib import Path
from typing import Any

A_SOL = (
    '// SPDX-License-Identifier: MIT\npragma solidity 0.8.24;\n\nimport {Lib} from "./Lib.sol";\n\n'
    "/// @notice the first closure\ncontract A {\n    uint256 public n; // a counter\n\n"
    '    function f() external returns (string memory) {\n        n += Lib.one();\n        return "// not a comment";\n    }\n}\n'
)
LIB_SOL = "pragma solidity 0.8.24;\n\nlibrary Lib {\n    function one() internal pure returns (uint256) {\n        return 1;\n    }\n}\n"
B_SOL = "pragma solidity 0.8.24;\n\ncontract B {\n    uint256 public m;\n}\n"
V_SOL = 'pragma solidity ^0.8.25;\n\nimport "dep/D.sol";\n\ncontract V {\n    function v() external pure returns (uint256) {\n        return D.two();\n    }\n}\n'
D_SOL = "pragma solidity ^0.8.0;\n\nlibrary D {\n    function two() internal pure returns (uint256) {\n        return 2;\n    }\n}\n"
CONFIG = (
    'export default { solidity: { version: "0.8.24", settings: { optimizer: { enabled: true, runs: 200 }, evmVersion: "cancun" } } };\n'
)

BASE_FILES: dict[str, str] = {
    "kernel/closure-a/contracts/A.sol": A_SOL,
    "kernel/closure-a/contracts/Lib.sol": LIB_SOL,
    "kernel/closure-a/hardhat.config.ts": CONFIG,
    "kernel/closure-a/README.md": "# Closure A\n\nThe counter only ever goes up.\n",
    "kernel/closure-a/MEASUREMENTS.json": '{"limits": {"closureRuntimeBytes": 100}}\n',
    "kernel/closure-a/test/a.test.ts": "// tests of A\n",
    "kernel/closure-b/contracts/B.sol": B_SOL,
    "kernel/closure-b/hardhat.config.ts": CONFIG,
    "kernel/closure-b/README.md": "# Closure B\n\nNothing moves.\n",
    "kernel/verifier/vendor/v/src/V.sol": V_SOL,
    "kernel/verifier/vendor/d/D.sol": D_SOL,
    "kernel/verifier/SOURCE_PINS.json": '{"upstreams": {"d": "0001"}}\n',
    "kernel/docs/NOTES.md": "# Notes\n\nA reappointment is an owner decision.\n",
    "package.json": '{"name": "upstream", "version": "1.0.0"}\n',
    "other/unrelated.txt": "nothing to do with the kernel\n",
}

PATH_RULES = [
    {"pattern": r"/contracts/[^/]+\.sol$", "category": "executable", "kind": "contract-source"},
    {"pattern": r"/vendor/.+\.sol$", "category": "executable", "kind": "contract-source"},
    {"pattern": r"/hardhat\.config\.ts$", "category": "compilation", "kind": "compiler-configuration"},
    {"pattern": r"/SOURCE_PINS\.json$", "category": "compilation", "kind": "dependency-pins"},
    {"pattern": r"/MEASUREMENTS\.json$", "category": "documentary", "kind": "measurement-record"},
    {"pattern": r"\.md$", "category": "documentary", "kind": "document"},
]
CHANGE_RULES = [
    {"pattern": r"(^|/)test/|\.test\.[a-z]+$", "class": "test"},
    {"pattern": r"\.sol$", "class": "contract-source"},
    {"pattern": r"(^|/)(hardhat\.config\.[a-z]+|foundry\.toml|tsconfig\.json)$", "class": "compiler-configuration"},
    {"pattern": r"(^|/)(package\.json|package-lock\.json|SOURCE_PINS\.json)$", "class": "dependency-or-lockfile"},
    {"pattern": r"\.md$", "class": "documentation"},
]
REMAPPINGS = {"dep/": "kernel/verifier/vendor/d/"}
HARNESS = "ab" * 64  # the identity of the set of harness files the fixture inventory lists


def sha512(data: bytes) -> str:
    return hashlib.sha512(data).hexdigest()


class Upstream:
    """A git repository in a temporary directory. Commits are made with fixed names and dates."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.env = {
            **os.environ,
            "GIT_AUTHOR_NAME": "t",
            "GIT_AUTHOR_EMAIL": "t@example.invalid",
            "GIT_COMMITTER_NAME": "t",
            "GIT_COMMITTER_EMAIL": "t@example.invalid",
            "GIT_AUTHOR_DATE": "2026-01-01T00:00:00Z",
            "GIT_COMMITTER_DATE": "2026-01-01T00:00:00Z",
            "GIT_CONFIG_NOSYSTEM": "1",
            "HOME": str(root.parent),
        }
        root.mkdir(parents=True, exist_ok=True)
        self.git("init", "-q", "-b", "main")
        self.git("config", "core.autocrlf", "false")
        self.git("config", "commit.gpgsign", "false")

    def git(self, *args: str) -> str:
        return subprocess.run(["git", "-C", str(self.root), *args], check=True, capture_output=True, env=self.env).stdout.decode()

    def write(self, files: dict[str, str | bytes | None]) -> None:
        for rel, text in files.items():
            p = self.root / rel
            if text is None:
                p.unlink()
                continue
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(text if isinstance(text, bytes) else text.encode("utf-8"))

    def commit(self, message: str, files: dict[str, str | bytes | None] | None = None, allow_empty: bool = False) -> str:
        if files:
            self.write(files)
        self.git("add", "-A")
        self.git("commit", "-q", "-m", message, *(["--allow-empty"] if allow_empty else []))
        return self.git("rev-parse", "HEAD").strip()

    @property
    def git_dir(self) -> Path:
        return self.root / ".git"


def upstream(tmp: Path) -> tuple[Upstream, str]:
    up = Upstream(tmp / "upstream")
    return up, up.commit("base", dict(BASE_FILES))


def entry(commit: str, role: str, unit: str, path: str, rules: list[dict[str, str]] = PATH_RULES) -> dict[str, str]:
    import re

    for r in rules:
        if re.search(r["pattern"], path):
            return {
                "commit": commit,
                "role": role,
                "unit": unit,
                "path": path,
                "sha512": sha512(BASE_FILES[path].encode("utf-8")),
                "category": r["category"],
                "kind": r["kind"],
            }
    raise AssertionError(path)


UNIT_DIRS = {"closure-a": "kernel/closure-a", "closure-b": "kernel/closure-b", "verifier": "kernel/verifier", "docs": "kernel/docs"}
UNIT_PATHS = {
    "closure-a": [
        "kernel/closure-a/contracts/A.sol",
        "kernel/closure-a/contracts/Lib.sol",
        "kernel/closure-a/hardhat.config.ts",
        "kernel/closure-a/README.md",
        "kernel/closure-a/MEASUREMENTS.json",
    ],
    "closure-b": ["kernel/closure-b/contracts/B.sol", "kernel/closure-b/hardhat.config.ts", "kernel/closure-b/README.md"],
    "verifier": ["kernel/verifier/vendor/v/src/V.sol", "kernel/verifier/vendor/d/D.sol", "kernel/verifier/SOURCE_PINS.json"],
    "docs": ["kernel/docs/NOTES.md"],
}


def study(
    sid: str, commit: str, units: list[str], follows: str | None = None, statements: list[dict[str, Any]] | None = None
) -> dict[str, Any]:
    """One study of the fixture inventory: it pins every file of the named units at one commit."""
    kinds = {"closure-a": "closure", "closure-b": "closure", "verifier": "verifier", "docs": "documents"}
    return {
        "id": sid,
        "pullRequest": "1",
        "roadmap": "R-0",
        "package": {"path": f"evidence/{sid}", "identity": "0" * 128},
        "upstream": {
            "repository": "https://example.invalid/upstream",
            "commits": {"only": commit},
            "units": [
                {
                    "id": u,
                    "kind": kinds[u],
                    "directory": UNIT_DIRS[u],
                    "dependsOn": ["verifier"] if kinds[u] == "closure" and "verifier" in units else [],
                }
                for u in units
            ],
            "entries": [entry(commit, "only", u, p) for u in units for p in UNIT_PATHS[u]],
        },
        "historical": {
            "follows": follows,
            "reproductions": [
                {
                    "kind": "two-runs-at-sealing",
                    "package": f"evidence/{sid}",
                    "labCommit": "c" * 40,
                    "allIdentical": True,
                    "namesThisPackage": True,
                    "records": "7",
                }
            ],
        },
        "statements": statements or [],
    }


def inventory(*studies: dict[str, Any]) -> dict[str, Any]:
    return {
        "schema": "walletwall.quantum-lab/gen2-evidence-continuity/inventory.v1",
        "inventoryVersion": "1",
        "upstream": {"repository": "https://example.invalid/upstream"},
        "studies": list(studies),
        "pathRules": PATH_RULES,
        "changeRules": CHANGE_RULES,
        "importRemappings": REMAPPINGS,
        "harness": {"setSha512": HARNESS},
        "runRecords": ["records/world.json"],
        "recordsAffectedBy": {
            "executable": ["records/world.json", "records/analysis.json"],
            "compilation": ["records/world.json"],
            "documentary": ["records/analysis.json"],
        },
    }


def verified(inv: dict[str, Any]) -> dict[str, Any]:
    """Integrity results in which every study's sealed package verifies."""
    return {
        s["id"]: {"status": "VERIFIED", "checks": [{"id": "the-package-is-consistent-with-its-manifest", "holds": True, "detail": ""}]}
        for s in inv["studies"]
    }
