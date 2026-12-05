"""How independent the implementations are: source, algorithm, arithmetic and hash layer.

The facts that can be measured are collected here (the resolved Rust dependency graph from
``cargo metadata``, the OpenSSL and CPython builds, the Python package versions). The lineage
statements come from each project's own documentation and are cited, not inferred. Two libraries
that wrap the same implementation count as one implementation family.

The pairwise matrix (INDEPENDENCE-02) reads the measurements: each relation is shared, separate or
unknown, labelled with what supports it. Measurement can show sharing; a relation is separate only
when documentation covers every component involved; a different package name or version alone is
never taken as separation.
"""

from __future__ import annotations

import hashlib
import importlib.metadata
import json
import os
import re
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


class IndependenceError(RuntimeError):
    """The Rust dependency graph could not be measured completely, so no independence record is made."""


def cargo_closure(repo: str) -> dict[str, Any]:
    """Each Rust root's resolved dependency closure, from ``cargo metadata`` (locked, offline)."""
    cargo = shutil.which("cargo") or os.path.expanduser("~/.cargo/bin/cargo.exe")
    p = subprocess.run(
        [cargo, "metadata", "--format-version", "1", "--locked", "--offline"], cwd=repo, capture_output=True, text=True, check=False
    )
    if p.returncode != 0:
        raise IndependenceError(f"cargo metadata failed with exit status {p.returncode}: {p.stderr.strip()[:300]}")
    try:
        meta = json.loads(p.stdout)
    except json.JSONDecodeError as exc:
        raise IndependenceError(f"cargo metadata did not print JSON: {exc}") from exc
    return dependency_graph(meta)


def dependency_graph(meta: Mapping[str, Any]) -> dict[str, Any]:
    """Each Rust root's normal-dependency closure in one ``cargo metadata`` document.

    Every root must resolve to exactly one package: a missing root would drop an implementation from
    the record without a trace, and with two versions of one the closure would depend on which came first.
    """
    try:
        by_id = {pkg["id"]: pkg for pkg in meta["packages"]}
        nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
    except (KeyError, TypeError) as exc:
        raise IndependenceError(f"cargo metadata has no resolved dependency graph ({exc!r})") from exc

    def normal_deps(pid: str) -> list[str]:
        if pid not in nodes or pid not in by_id:
            raise IndependenceError(f"cargo metadata does not describe package {pid}")
        return [d["pkg"] for d in nodes[pid]["deps"] if any(k.get("kind") in (None, "normal") for k in d["dep_kinds"])]

    out: dict[str, Any] = {}
    for root in RUST_ROOTS:
        ids = [pid for pid, pkg in by_id.items() if pkg["name"] == root]
        if len(ids) != 1:
            found = ", ".join(sorted(f"{by_id[i]['name']} {by_id[i]['version']}" for i in ids)) or "none"
            raise IndependenceError(f"Rust root {root}: expected exactly one resolved package, found {found}")
        root_id = ids[0]
        seen: set[str] = set()
        stack = [root_id]
        while stack:
            pid = stack.pop()
            if pid in seen:
                continue
            seen.add(pid)
            stack.extend(normal_deps(pid))
        pkgs = sorted({f"{by_id[i]['name']} {by_id[i]['version']}" for i in seen if i != root_id})
        out[root] = {
            "version": by_id[root_id]["version"],
            "repository": by_id[root_id].get("repository") or "",
            "license": by_id[root_id].get("license") or "",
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


# What the lineage statements above establish, as data the matrix reads: "project" is who wrote the family's
# code; "basis" is what its documentation says the implementation was written from (a standard, or another
# implementation it follows); "arithmetic" is whose arithmetic code it runs. A field the documentation does not
# support is left out, and a relation that needs it is unknown.
DOCUMENTED: dict[str, dict[str, Any]] = {
    "rustcrypto": {
        "project": "RustCrypto",
        "basis": {
            "kind": "standard",
            "name": "FIPS 204 and FIPS 205",
            "source": "ml-dsa README: ML-DSA as described in FIPS 204; slh-dsa README: implemented based on the FIPS 205 standard",
        },
        "arithmetic": {
            "code": "own",
            "source": "ml-dsa: the module-lattice crate (RustCrypto); slh-dsa: hash-based, no lattice arithmetic",
        },
    },
    "integritychain": {
        "project": "IntegrityChain",
        "basis": {
            "kind": "standard",
            "name": "FIPS 204 and FIPS 205",
            "source": "fips204 and fips205 READMEs: implement the released FIPS 204 and FIPS 205 standards in pure Rust",
        },
        "arithmetic": {"code": "own", "source": "fips204: its own NTT and reductions"},
    },
    "libcrux": {
        "project": "Cryspen",
        "basis": {
            "kind": "standard",
            "name": "FIPS 204",
            "source": "libcrux-ml-dsa README: implements the three ML-DSA variants of FIPS 204",
        },
        "arithmetic": {"code": "own", "source": "libcrux-ml-dsa: portable and AVX2 field arithmetic and NTT, verified with hax (README)"},
    },
    "openssl": {
        "project": "OpenSSL Project",
        "basis": {
            "kind": "standard",
            "name": "FIPS 204 and FIPS 205",
            "source": "crypto/ml_dsa and crypto/slh_dsa comments cite the FIPS algorithms; no statement of derivation from another implementation in the file headers read",
        },
        "arithmetic": {"code": "own", "source": "OpenSSL's own NTT and reductions in C"},
    },
    "dilithium-py": {
        "project": "Giacomo Pope",
        "basis": {
            "kind": "implementation",
            "name": "the Dilithium reference implementation (pq-crystals, v3.1)",
            "source": "README: an educational implementation of FIPS 204 based on the Dilithium reference implementation",
        },
        "arithmetic": {"code": "own", "source": "Python integers and its own NTT"},
    },
}

# Documented providers of hash and arithmetic code: the project that wrote each crate or library, as the crate's
# own manifest names it (repository and authors in `cargo metadata` of the locked graph, read 2026-12-05). A
# relation is separate only between components listed here under different projects; a component not listed has no
# documented provider, so it can make a relation unknown but never separate.
HASH_PROVIDERS: dict[str, dict[str, Any]] = {
    "RustCrypto": {
        "crates": ["block-buffer", "crypto-common", "digest", "hmac", "keccak", "sha2", "sha3", "shake", "sponge-cursor"],
        "source": "crate manifests: github.com/RustCrypto (hashes, sponges, XOFs, MACs, traits, utils), RustCrypto Developers",
    },
    "Cryspen": {
        "crates": ["libcrux-sha3"],
        "source": "crate manifest: github.com/cryspen/libcrux, Cryspen; README: SHA-3 (FIPS 202), portable and AVX2",
    },
    "OpenSSL Project": {"libraries": ["OpenSSL"], "source": "OpenSSL crypto/sha: keccak1600.c and the SHA-2 code"},
}
ARITHMETIC_PROVIDERS: dict[str, dict[str, Any]] = {
    "RustCrypto": {"crates": ["module-lattice"], "source": "crate manifest: github.com/RustCrypto/KEMs"},
}

# Safety net for hash code the providers table does not list: a crate whose name has one of these parts (split at
# "-" and "_") is taken to carry hash code, so an unlisted one makes its family's hash layer unknown.
HASH_NAME_PART = re.compile(
    r"sha\d*|keccak\w*|shake\w*|sponge\w*|digest|hmac|blake\d*\w*|md\d+|ripemd\d*|sm3|k12|kangarootwelve|turboshake\w*"
    r"|cshake\w*|kmac\w*|hacl\w*|openssl\w*|boringssl|boring|ring|aws|nettle\w*|botan\w*|wolfssl\w*|mbedtls\w*",
    re.ASCII,
)

# A measured component: kind ("crate", "library" or "module"), name, and the text the record shows.
Component = tuple[str, str, str]


def looks_like_hash_code(crate: str) -> bool:
    return any(HASH_NAME_PART.fullmatch(part) for part in re.split(r"[-_]", crate))


def _rel(relation: str, basis: str, detail: str) -> dict[str, str]:
    return {"relation": relation, "basis": basis, "detail": detail}


def _roots(family: str) -> list[str]:
    return [root for root, fam in RUST_ROOTS.items() if fam == family]


def _closure(family: str, graph: Mapping[str, Any]) -> list[str] | None:
    """The resolved closure ("name version") of a Rust family's roots; None when nothing was measured for it."""
    roots, crates = _roots(family), graph.get("crates") or {}
    if not roots or any(r not in crates for r in roots):
        return None
    return sorted({d for r in roots for d in crates[r].get("dependencies", [])})


def _provider(table: Mapping[str, Mapping[str, Any]], kind: str, name: str) -> str | None:
    key = {"crate": "crates", "library": "libraries"}.get(kind)
    return next((project for project, entry in table.items() if key and name in entry.get(key, ())), None)


def _projects(table: Mapping[str, Mapping[str, Any]], comps: list[Component]) -> set[str]:
    return {p for kind, name, _ in comps if (p := _provider(table, kind, name)) is not None}


def _texts(comps: list[Component]) -> str:
    return ", ".join(text for _, _, text in comps)


def _openssl_command(env: Mapping[str, Any]) -> list[Component]:
    """The library the openssl command reports: the "Library:" part of its version line, else the line itself."""
    first = str(((env.get("opensslCommand") or {}).get("version") or [""])[0])
    lib = (first.split("(Library: ", 1)[1].rstrip(")") if "(Library: " in first else first).strip()
    return [("library", lib.split()[0], f"{lib} (library of the openssl command)")] if lib else []


def _python_hashlib(env: Mapping[str, Any]) -> list[Component]:
    """What CPython's hashlib SHAKE runs: for the _hashlib module, the library the ssl module reports."""
    py = env.get("python") or {}
    shake = str(py.get("hashlibShakeType") or "")
    if not shake:
        return []
    lib = str(py.get("sslModuleOpenssl") or "").strip()
    if shake.split(".", 1)[0] == "_hashlib" and lib:
        return [("library", lib.split()[0], f"{lib} (CPython hashlib {shake}, as the ssl module reports it)")]
    return [("module", shake.split(".", 1)[0], f"CPython hashlib {shake} (no library measured behind it)")]


def _hash_components(family: str, graph: Mapping[str, Any], env: Mapping[str, Any]) -> list[Component]:
    if _roots(family):
        deps = _closure(family, graph) or []
        return [
            ("crate", d.split()[0], d)
            for d in deps
            if _provider(HASH_PROVIDERS, "crate", d.split()[0]) or looks_like_hash_code(d.split()[0])
        ]
    if family == "openssl":
        return _openssl_command(env)
    if family == "dilithium-py":
        return _python_hashlib(env)
    return []


def _arithmetic_components(family: str, graph: Mapping[str, Any]) -> list[Component]:
    deps = _closure(family, graph) or []
    return [("crate", d.split()[0], d) for d in deps if _provider(ARITHMETIC_PROVIDERS, "crate", d.split()[0])]


def _hash_gap(family: str, comps: list[Component]) -> str:
    if not comps:
        return f"{family}: no hash code measured"
    unlisted = [text for kind, name, text in comps if _provider(HASH_PROVIDERS, kind, name) is None]
    return f"{family}: no documented provider for {', '.join(unlisted)}" if unlisted else ""


def _hash_relation(a: str, b: str, ca: list[Component], cb: list[Component]) -> dict[str, str]:
    pa, pb = _projects(HASH_PROVIDERS, ca), _projects(HASH_PROVIDERS, cb)
    common = sorted(pa & pb)
    if common:
        same = {(k, n) for k, n, _ in ca} & {(k, n) for k, n, _ in cb}
        detail = f"both run {', '.join(common)} hash code; {a}: {_texts(ca)}; {b}: {_texts(cb)}"
        return _rel("shared", "measured" if same else "measured and documented", detail)
    gaps = [g for g in (_hash_gap(a, ca), _hash_gap(b, cb)) if g]
    if gaps:
        return _rel("unknown", "none", "; ".join(gaps))
    detail = f"no hash code in common; {a}: {', '.join(sorted(pa))} ({_texts(ca)}); {b}: {', '.join(sorted(pb))} ({_texts(cb)})"
    return _rel("separate", "measured and documented", detail)


def _missing(a: str, b: str, field: str) -> list[str]:
    return [f for f in (a, b) if not (DOCUMENTED.get(f, {}).get(field) and DOCUMENTED.get(f, {}).get("project"))]


def _arithmetic_relation(a: str, b: str, ca: list[Component], cb: list[Component]) -> dict[str, str]:
    common = sorted(_projects(ARITHMETIC_PROVIDERS, ca) & _projects(ARITHMETIC_PROVIDERS, cb))
    if common:
        same = {(k, n) for k, n, _ in ca} & {(k, n) for k, n, _ in cb}
        detail = f"both resolve {', '.join(common)} arithmetic code; {a}: {_texts(ca)}; {b}: {_texts(cb)}"
        return _rel("shared", "measured" if same else "measured and documented", detail)
    missing = _missing(a, b, "arithmetic")
    if missing:
        return _rel("unknown", "none", f"no documented arithmetic for {', '.join(missing)}")
    da, db = DOCUMENTED[a], DOCUMENTED[b]
    detail = f"{a}: {da['arithmetic']['source']}; {b}: {db['arithmetic']['source']}"
    if da["project"] == db["project"]:
        return _rel("shared", "documented", f"one project: {da['project']}")
    if da["arithmetic"]["code"] == db["arithmetic"]["code"] == "own":
        return _rel("separate", "documented", f"each runs its own; {detail}")
    return _rel("unknown", "none", detail)


def _basis_text(basis: Mapping[str, str]) -> str:
    return f"from {basis['name']}" if basis["kind"] == "standard" else f"follows {basis['name']}"


def _algorithm_relation(a: str, b: str) -> dict[str, str]:
    missing = _missing(a, b, "basis")
    if missing:
        return _rel("unknown", "none", f"no documented basis for {', '.join(missing)}")
    da, db = DOCUMENTED[a], DOCUMENTED[b]
    ba, bb = da["basis"], db["basis"]
    if ba["kind"] == bb["kind"] == "implementation" and ba["name"] == bb["name"]:
        return _rel("shared", "documented", f"both follow {ba['name']}")
    if da["project"] == db["project"]:
        return _rel("shared", "documented", f"one project: {da['project']}")
    detail = f"different projects ({da['project']}, {db['project']}); {a}: {_basis_text(ba)}; {b}: {_basis_text(bb)}"
    return _rel("separate", "documented", detail)


def _repositories(family: str, graph: Mapping[str, Any]) -> set[str]:
    crates = graph.get("crates") or {}
    urls = {str(crates[r].get("repository") or "").strip().lower().rstrip("/").removesuffix(".git") for r in _roots(family) if r in crates}
    return urls - {""}


def _source_relation(a: str, b: str, graph: Mapping[str, Any]) -> dict[str, str]:
    ra, rb = _repositories(a, graph), _repositories(b, graph)
    common = sorted(ra & rb)
    if common:
        return _rel("shared", "measured", f"both have roots from {', '.join(common)}")
    missing = _missing(a, b, "project")
    if missing:
        return _rel("unknown", "none", f"no documented project for {', '.join(missing)}")
    pa, pb = DOCUMENTED[a]["project"], DOCUMENTED[b]["project"]
    if pa == pb:
        return _rel("shared", "documented", f"one project: {pa}")
    detail = f"projects {pa} and {pb}"
    if ra and rb:
        detail += f"; their roots' repositories differ ({', '.join(sorted(ra))} / {', '.join(sorted(rb))}), which alone would not show separate code"
    return _rel("separate", "documented", detail)


def hash_layer(graph: Mapping[str, Any], env: Mapping[str, Any]) -> dict[str, dict[str, list[str]]]:
    """Each family's hash code as measured, with the documented project of each component."""
    out: dict[str, dict[str, list[str]]] = {}
    for family in LINEAGE:
        comps = _hash_components(family, graph, env)
        out[family] = {
            "components": [text for _, _, text in comps],
            "projects": sorted(_projects(HASH_PROVIDERS, comps)),
            "unclassified": [text for kind, name, text in comps if _provider(HASH_PROVIDERS, kind, name) is None],
        }
    return out


def matrix(graph: Mapping[str, Any], env: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Pairwise independence at the four levels, from the measured graph and environment and the documented lineage.

    Each relation is shared, separate or unknown, with its basis: measured (the dependency graph or the environment
    shows it), documented (the tables above), both, or none. Measurement can show sharing. A relation is separate
    only when documentation covers every component involved, and unknown when it does not; a different package name
    or version is never taken as separation.
    """
    fams = list(LINEAGE)
    hashes = {f: _hash_components(f, graph, env) for f in fams}
    arith = {f: _arithmetic_components(f, graph) for f in fams}
    names = {f: (None if (c := _closure(f, graph)) is None else {d.split()[0] for d in c}) for f in fams}
    rows: list[dict[str, Any]] = []
    for i, a in enumerate(fams):
        for b in fams[i + 1 :]:
            na, nb = names[a], names[b]
            rows.append(
                {
                    "pair": f"{a} / {b}",
                    "source": _source_relation(a, b, graph),
                    "algorithm": _algorithm_relation(a, b),
                    "arithmetic": _arithmetic_relation(a, b, arith[a], arith[b]),
                    "hashLayer": _hash_relation(a, b, hashes[a], hashes[b]),
                    "measuredSharedPackages": sorted(na & nb) if na is not None and nb is not None else None,
                }
            )
    return rows


def analyse(graph: Mapping[str, Any], env: Mapping[str, Any]) -> dict[str, Any]:
    """The matrix of one measurement, with the documented tables it was computed from."""
    return {
        "documented": DOCUMENTED,
        "hashProviders": HASH_PROVIDERS,
        "arithmeticProviders": ARITHMETIC_PROVIDERS,
        "hashLayerByFamily": hash_layer(graph, env),
        "pairwise": matrix(graph, env),
    }
