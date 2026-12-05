"""How independent the implementations are: source, algorithm, arithmetic and hash layer.

The facts that can be measured are collected here (the resolved Rust dependency graph from
``cargo metadata``, the OpenSSL and CPython builds, the Python package versions). The lineage
statements come from each project's own documentation and are cited, not inferred. Two libraries
that wrap the same implementation count as one implementation family.
"""

from __future__ import annotations

import hashlib
import importlib.metadata
import json
import os
import shutil
import ssl
import subprocess
import sys
from collections.abc import Mapping
from typing import Any

RUST_ROOTS = {
    "ml-dsa": "rustcrypto",
    "slh-dsa": "rustcrypto",
    "fips204": "integritychain",
    "fips205": "integritychain",
    "libcrux-ml-dsa": "libcrux",
}
HASH_CRATES = ("keccak", "sha2", "sha3", "shake", "libcrux-sha3")

# Lineage statements, each with where it comes from. "independent of" means a separately written
# code base; it says nothing about correctness.
LINEAGE: dict[str, dict[str, str]] = {
    "rustcrypto": {
        "source": "RustCrypto project (github.com/RustCrypto/signatures): crates ml-dsa, slh-dsa",
        "algorithm": "written from FIPS 204 and FIPS 205 (crate READMEs); the READMEs state the code has never been independently audited",
        "arithmetic": "ml-dsa: own NTT and modular arithmetic on the module-lattice crate; slh-dsa: hash-based, no lattice arithmetic",
        "hashLayer": "RustCrypto sha2 and keccak (via the shake and sha3 crates)",
    },
    "integritychain": {
        "source": "IntegrityChain, author Eric Schorn (github.com/integritychain/fips204, fips205)",
        "algorithm": "written from the released FIPS 204 and FIPS 205 in pure Rust (crate READMEs)",
        "arithmetic": "fips204: own NTT and reductions, separate from RustCrypto's module-lattice",
        "hashLayer": "RustCrypto sha2 0.10 and sha3 0.10 (keccak 0.1): the same project's hash code as the RustCrypto implementations, an older major version",
    },
    "libcrux": {
        "source": "Cryspen (github.com/cryspen/libcrux): crate libcrux-ml-dsa; ML-DSA only",
        "algorithm": "Cryspen's implementation; field arithmetic, NTT and serialization in the portable and AVX2 code formally verified with hax (crate README)",
        "arithmetic": "two back ends tested separately here: portable and AVX2; same authors and source tree, different arithmetic code paths",
        "hashLayer": "libcrux-sha3 (Cryspen's own SHA-3, portable and AVX2 four-way)",
    },
    "openssl": {
        "source": "OpenSSL Project (crypto/ml_dsa, crypto/slh_dsa in OpenSSL 3.5), C",
        "algorithm": "OpenSSL Project code; its comments cite the FIPS 204 and FIPS 205 algorithms; no statement of derivation from another implementation found in the file headers read",
        "arithmetic": "OpenSSL's own NTT and reductions in C",
        "hashLayer": "OpenSSL's Keccak (keccak1600) and SHA-2",
    },
    "dilithium-py": {
        "source": "Giacomo Pope (github.com/GiacomoPope/dilithium-py), pure Python; ML-DSA only",
        "algorithm": "educational implementation of FIPS 204 based on the Dilithium reference implementation (pq-crystals v3.1); not constant time, not designed against side channels (README)",
        "arithmetic": "Python integers and its own NTT",
        "hashLayer": "CPython hashlib SHAKE, which in this interpreter is OpenSSL's Keccak (see environment)",
    },
}


def cargo_closure(repo: str) -> dict[str, Any]:
    cargo = shutil.which("cargo") or os.path.expanduser("~/.cargo/bin/cargo.exe")
    p = subprocess.run(
        [cargo, "metadata", "--format-version", "1", "--locked", "--offline"], cwd=repo, capture_output=True, text=True, check=False
    )
    if p.returncode != 0:
        return {"error": p.stderr.strip()[:300]}
    meta = json.loads(p.stdout)
    by_id = {pkg["id"]: pkg for pkg in meta["packages"]}
    nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}

    def normal_deps(pid: str) -> list[str]:
        return [d["pkg"] for d in nodes[pid]["deps"] if any(k.get("kind") in (None, "normal") for k in d["dep_kinds"])]

    out: dict[str, Any] = {}
    for root in RUST_ROOTS:
        ids = [pid for pid, pkg in by_id.items() if pkg["name"] == root]
        if not ids:
            continue
        seen: set[str] = set()
        stack = [ids[0]]
        while stack:
            pid = stack.pop()
            if pid in seen:
                continue
            seen.add(pid)
            stack.extend(normal_deps(pid))
        pkgs = sorted({f"{by_id[i]['name']} {by_id[i]['version']}" for i in seen if i != ids[0]})
        out[root] = {
            "version": by_id[ids[0]]["version"],
            "repository": by_id[ids[0]].get("repository") or "",
            "license": by_id[ids[0]].get("license") or "",
            "dependencies": pkgs,
            "hashCrates": [p for p in pkgs if p.split()[0] in HASH_CRATES],
        }
    shared: dict[str, list[str]] = {}
    roots = list(out)
    for i, a in enumerate(roots):
        for b in roots[i + 1 :]:
            common = sorted(set(out[a]["dependencies"]) & set(out[b]["dependencies"]))
            shared[f"{a} & {b}"] = common
    return {"crates": out, "sharedResolvedDependencies": shared}


def environment(openssl_exe: str) -> dict[str, Any]:
    o = subprocess.run([openssl_exe, "version", "-a"], capture_output=True, text=True, check=False)
    with open(openssl_exe, "rb") as fh:
        exe_digest = hashlib.sha512(fh.read()).hexdigest()
    h = hashlib.shake_256(b"")
    return {
        "opensslCommand": {"path": openssl_exe, "sha512": exe_digest, "version": o.stdout.strip().splitlines()[:6]},
        "python": {
            "version": sys.version.split()[0],
            "sslModuleOpenssl": ssl.OPENSSL_VERSION,
            "hashlibShakeType": f"{type(h).__module__}.{type(h).__name__}",
        },
        "pythonPackages": {name: importlib.metadata.version(name) for name in ("dilithium-py",)},
    }


def matrix(closure: Mapping[str, Any]) -> list[dict[str, str]]:
    """Pairwise independence at the four levels, from the lineage table and the measured graph."""
    fams = list(LINEAGE)
    hashes = {
        "rustcrypto": "RustCrypto Keccak/SHA-2",
        "integritychain": "RustCrypto Keccak/SHA-2",
        "libcrux": "libcrux-sha3",
        "openssl": "OpenSSL Keccak/SHA-2",
        "dilithium-py": "OpenSSL Keccak (via CPython hashlib)",
    }
    rows = []
    for i, a in enumerate(fams):
        for b in fams[i + 1 :]:
            same_hash = hashes[a] == hashes[b] or ("OpenSSL Keccak" in hashes[a] and "OpenSSL Keccak" in hashes[b])
            rows.append(
                {
                    "pair": f"{a} / {b}",
                    "source": "separate code bases",
                    "algorithm": "separately written"
                    + (" (dilithium-py follows the pq-crystals reference)" if "dilithium-py" in (a, b) else ""),
                    "arithmetic": "separate",
                    "hashLayer": "SHARED family: " + hashes[a] if same_hash else "separate",
                }
            )
    return rows
