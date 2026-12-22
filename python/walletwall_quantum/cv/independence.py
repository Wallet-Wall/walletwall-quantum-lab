"""How independent the implementations are: source, algorithm, arithmetic and hash layer.

The facts that can be measured are collected here (the resolved Rust dependency graph from
``cargo metadata``, the OpenSSL and CPython builds, the Python package versions). The lineage
statements come from each project's own documentation and are cited, not inferred. Two libraries
that wrap the same implementation count as one implementation family.

The pairwise matrix (INDEPENDENCE-02) reads the measurements: each relation is shared, separate or
unknown, labelled with what supports it. Measurement can show sharing. A relation is separate only
when every measured identity of both families has been reviewed by name and version; an unreviewed
identity, whatever its name, and a new version of a reviewed one leave it unknown. A separate
relation is documented separation, never demonstrated implementation independence.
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
CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index"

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


def _package_identity(pkg: Mapping[str, Any]) -> str:
    """ "name version", followed by the package's source unless that is crates.io: a patched, vendored or local copy is
    another identity than the crates.io release of the same name and version."""
    base = f"{pkg['name']} {pkg['version']}"
    return base if pkg.get("source") == CRATES_IO else f"{base} ({pkg.get('source') or 'local path'})"


def dependency_graph(meta: Mapping[str, Any]) -> dict[str, Any]:
    """Each Rust root's normal-dependency closure in one ``cargo metadata`` document.

    Every root must resolve to exactly one package: a missing root would drop an implementation from
    the record without a trace, and with two versions of one the closure would depend on which came first.
    A package not from crates.io keeps its source in the record (dependencies and a root's "source").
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
        pkgs = sorted({_package_identity(by_id[i]) for i in seen if i != root_id})
        out[root] = {
            "version": by_id[root_id]["version"],
            "repository": by_id[root_id].get("repository") or "",
            "license": by_id[root_id].get("license") or "",
            "dependencies": pkgs,
            "hashCrates": [p for p in pkgs if p.split()[0] in HASH_CRATES],
        }
        if by_id[root_id].get("source") != CRATES_IO:
            out[root]["source"] = by_id[root_id].get("source") or "local path"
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
# support is left out, and a relation that needs it is unknown. The statements were reviewed for the implementation
# versions REVIEWED names for each family (below) and apply to no other version.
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

# The reviewed identities (reviewed-identities.json, beside this module): every crate, library, package and
# interpreter the crypto validation 01 measurement found, each bound to its name and version (a crate also to its
# crates.io checksum) and reviewed from its manifest or release metadata for the code it carries: "hash code",
# "lattice arithmetic", or neither. No source code was read. An identity that is not listed, a new version of a listed
# one included, has not been reviewed: it can make a relation unknown, never separate. An implementation's entry
# names its family, and that family's documentation above applies only to exactly those implementation identities.
with open(os.path.join(os.path.dirname(__file__), "reviewed-identities.json"), encoding="ascii") as _fh:
    _INVENTORY = json.load(_fh)
# Preserve the exact inventory exported by the sealed INDEPENDENCE-02 analysis.
ORIGINAL: dict[str, dict[str, Any]] = _INVENTORY["identities"]
# Patch releases, each reviewed on its own. One takes the place of the original entry of its name in a measurement of
# exactly that release, and in no other measurement.
UPDATES: dict[str, dict[str, Any]] = _INVENTORY["securityUpdate"]
REVIEWED: dict[str, dict[str, Any]] = ORIGINAL | UPDATES
REVIEW_METHOD: str = _INVENTORY["method"]
HASH_CODE, LATTICE_ARITHMETIC = "hash code", "lattice arithmetic"

# What each claim in the matrix means. A separate relation is documented separation: no relation here is demonstrated
# implementation independence.
CLAIMS: dict[str, str] = {
    "measured sharing": "the same package or library, in any version, is in both families' measured code",
    "measured sharing within one documented project": "the two families' measured code holds different packages or libraries that the review attributes to one project",
    "documented sharing": "the documentation, reviewed for the measured implementation versions, says the two families share this level",
    "documented provider separation": "every identity in both families' measured code is reviewed and the providers of this code differ; documented, not demonstrated implementation independence",
    "documented separation": "the documentation, reviewed for the measured implementation versions, separates the two families; documented, not demonstrated implementation independence",
    "no conclusion": "measurement and documentation do not settle the relation, so it is unknown",
}
DEMONSTRATED_INDEPENDENCE = (
    "none: showing that two implementations are independent would need their code compared, which this analysis does not do"
)

# A family's measured identities: its implementation, and the code that implementation runs on.
Measured = tuple[list[str], list[str]]


def _rel(relation: str, basis: str, claim: str, detail: str) -> dict[str, str]:
    return {"relation": relation, "basis": basis, "claim": claim, "detail": detail}


def _unknown(detail: str) -> dict[str, str]:
    return _rel("unknown", "none", "no conclusion", detail)


def _name(identity: str) -> str:
    return identity.split(" ", 1)[0]


def _roots(family: str) -> list[str]:
    return [root for root, fam in RUST_ROOTS.items() if fam == family]


def _closure(family: str, graph: Mapping[str, Any]) -> list[str] | None:
    """The resolved closure of a Rust family's roots; None when nothing was measured for it."""
    roots, crates = _roots(family), graph.get("crates") or {}
    if not roots or any(r not in crates for r in roots):
        return None
    return sorted({d for r in roots for d in crates[r].get("dependencies", [])})


def _openssl_library(env: Mapping[str, Any]) -> str:
    """ "name version" of the library the openssl command reports: the "Library:" part of its version line, else the line."""
    first = str(((env.get("opensslCommand") or {}).get("version") or [""])[0])
    words = (first.split("(Library: ", 1)[1].rstrip(")") if "(Library: " in first else first).split()
    return " ".join(words[:2]) if len(words) >= 2 else ""


def _hashlib_backend(env: Mapping[str, Any]) -> str:
    """What CPython's hashlib SHAKE runs: for the _hashlib module, "name version" of the library the ssl module reports."""
    py = env.get("python") or {}
    shake = str(py.get("hashlibShakeType") or "")
    if not shake:
        return ""
    words = str(py.get("sslModuleOpenssl") or "").split()
    if shake.split(".", 1)[0] == "_hashlib" and len(words) >= 2:
        return " ".join(words[:2])
    return f"CPython-hashlib {shake}"


def family_identities(family: str, graph: Mapping[str, Any], env: Mapping[str, Any]) -> Measured:
    """The identities measured for one family: its implementation, and the code that implementation runs on."""
    crates = graph.get("crates") or {}
    if _roots(family):
        impl = [
            f"{r} {crates[r].get('version')}" + (f" ({crates[r]['source']})" if crates[r].get("source") else "")
            for r in _roots(family)
            if r in crates
        ]
        return impl, _closure(family, graph) or []
    if family == "openssl":
        lib = _openssl_library(env)
        return ([lib] if lib else []), []
    if family == "dilithium-py":
        version = (env.get("pythonPackages") or {}).get("dilithium-py")
        interpreter = (env.get("python") or {}).get("version")
        deps = [f"CPython {interpreter}"] if interpreter else []
        backend = _hashlib_backend(env)
        return ([f"dilithium-py {version}"] if version else []), deps + ([backend] if backend else [])
    return [], []


def _inventory(impl: list[str]) -> dict[str, dict[str, Any]]:
    """Use the original review for historical measurements and a patch review only for its exact identity."""
    updates = {i: UPDATES[i] for i in impl if i in UPDATES}
    patched = {_name(i) for i in updates}
    return {i: entry for i, entry in ORIGINAL.items() if _name(i) not in patched} | updates


def _binding_gap(family: str, impl: list[str]) -> str:
    """Empty when the measured implementation is exactly the reviewed one, else why the documentation does not apply."""
    reviewed = sorted(i for i, entry in _inventory(impl).items() if entry.get("family") == family)
    if impl and sorted(impl) == reviewed:
        return ""
    return f"{family}: documentation reviewed for {', '.join(reviewed) or 'nothing'}, measured {', '.join(sorted(impl)) or 'nothing'}"


def _carriers(identities: list[str], code: str) -> dict[str, set[str]]:
    """The measured identities that carry `code`, with their projects: those reviewed as carrying it, and an unreviewed
    version of a name reviewed as carrying it in some version (so sharing by name survives a version change)."""
    by_name: dict[str, set[str]] = {}
    for identity, entry in REVIEWED.items():
        if code in entry.get("carries", []):
            by_name.setdefault(_name(identity), set()).add(entry["project"])
    out: dict[str, set[str]] = {}
    for identity in identities:
        reviewed = REVIEWED.get(identity)
        if reviewed is not None:
            if code in reviewed.get("carries", []):
                out[identity] = {reviewed["project"]}
        elif _name(identity) in by_name:
            out[identity] = by_name[_name(identity)]
    return out


def _review_gap(family: str, measured: Measured, carriers: dict[str, set[str]], code: str) -> str:
    impl, deps = measured
    unreviewed = [i for i in impl + deps if i not in REVIEWED]
    if unreviewed:
        return f"{family}: not reviewed: {', '.join(unreviewed)}"
    if _binding_gap(family, impl):
        return _binding_gap(family, impl)
    return "" if carriers else f"{family}: no {code} measured"


def _projects(carriers: dict[str, set[str]]) -> set[str]:
    return {p for projects in carriers.values() for p in projects}


def _code_relation(a: str, b: str, ma: Measured, mb: Measured, code: str) -> dict[str, str]:
    """Hash code or lattice arithmetic: shared when measured, separate only when every identity of both is reviewed."""
    ca, cb = _carriers(ma[0] + ma[1], code), _carriers(mb[0] + mb[1], code)
    listed = f"{a}: {', '.join(sorted(ca)) or 'none'}; {b}: {', '.join(sorted(cb)) or 'none'}"
    same = sorted({_name(i) for i in ca} & {_name(i) for i in cb})
    if same:
        return _rel("shared", "measured", "measured sharing", f"both run {', '.join(same)}; {listed}")
    projects = sorted(_projects(ca) & _projects(cb))
    if projects:
        return _rel(
            "shared",
            "measured and documented",
            "measured sharing within one documented project",
            f"both run {', '.join(projects)} {code}; {listed}",
        )
    gaps = [g for g in (_review_gap(a, ma, ca, code), _review_gap(b, mb, cb, code)) if g]
    if gaps:
        return _unknown("; ".join(gaps))
    detail = f"every identity reviewed, no {code} in common: {a} runs {', '.join(sorted(_projects(ca)))} code, {b} runs {', '.join(sorted(_projects(cb)))} code; {listed}"
    return _rel("separate", "measured and documented", "documented provider separation", detail)


def _missing(a: str, b: str, field: str) -> list[str]:
    return [f for f in (a, b) if not (DOCUMENTED.get(f, {}).get(field) and DOCUMENTED.get(f, {}).get("project"))]


def _documentation_gaps(a: str, b: str, measures: Mapping[str, Measured]) -> list[str]:
    return [g for g in (_binding_gap(a, measures[a][0]), _binding_gap(b, measures[b][0])) if g]


def _basis_text(basis: Mapping[str, str]) -> str:
    return f"from {basis['name']}" if basis["kind"] == "standard" else f"follows {basis['name']}"


def _algorithm_relation(a: str, b: str, measures: Mapping[str, Measured]) -> dict[str, str]:
    gaps = _documentation_gaps(a, b, measures)
    if gaps:
        return _unknown("; ".join(gaps))
    missing = _missing(a, b, "basis")
    if missing:
        return _unknown(f"no documented basis for {', '.join(missing)}")
    da, db = DOCUMENTED[a], DOCUMENTED[b]
    ba, bb = da["basis"], db["basis"]
    if ba["kind"] == bb["kind"] == "implementation" and ba["name"] == bb["name"]:
        return _rel("shared", "documented", "documented sharing", f"both follow {ba['name']}")
    if da["project"] == db["project"]:
        return _rel("shared", "documented", "documented sharing", f"one project: {da['project']}")
    detail = f"different projects ({da['project']}, {db['project']}); {a}: {_basis_text(ba)}; {b}: {_basis_text(bb)}"
    return _rel("separate", "documented", "documented separation", detail)


def _repositories(family: str, graph: Mapping[str, Any]) -> set[str]:
    crates = graph.get("crates") or {}
    urls = {str(crates[r].get("repository") or "").strip().lower().rstrip("/").removesuffix(".git") for r in _roots(family) if r in crates}
    return urls - {""}


def _source_relation(a: str, b: str, graph: Mapping[str, Any], measures: Mapping[str, Measured]) -> dict[str, str]:
    ra, rb = _repositories(a, graph), _repositories(b, graph)
    common = sorted(ra & rb)
    if common:
        return _rel("shared", "measured", "measured sharing", f"both have roots from {', '.join(common)}")
    gaps = _documentation_gaps(a, b, measures)
    if gaps:
        return _unknown("; ".join(gaps))
    missing = _missing(a, b, "project")
    if missing:
        return _unknown(f"no documented project for {', '.join(missing)}")
    pa, pb = DOCUMENTED[a]["project"], DOCUMENTED[b]["project"]
    if pa == pb:
        return _rel("shared", "documented", "documented sharing", f"one project: {pa}")
    detail = f"projects {pa} and {pb}"
    if ra and rb:
        detail += f"; their roots' repositories differ ({', '.join(sorted(ra))} / {', '.join(sorted(rb))}), which alone would not show separate code"
    return _rel("separate", "documented", "documented separation", detail)


def families(graph: Mapping[str, Any], env: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    """Each family's measured identities: the implementation, whether its documentation applies, what carries hash code
    or lattice arithmetic, and what has not been reviewed."""
    out: dict[str, dict[str, Any]] = {}
    for family in LINEAGE:
        impl, deps = family_identities(family, graph, env)
        examined = impl + deps
        out[family] = {
            "implementation": impl,
            "documentationApplies": not _binding_gap(family, impl),
            "identities": len(examined),
            "hashCode": sorted(_carriers(examined, HASH_CODE)),
            "latticeArithmetic": sorted(_carriers(examined, LATTICE_ARITHMETIC)),
            "notReviewed": [i for i in examined if i not in REVIEWED],
        }
    return out


def matrix(graph: Mapping[str, Any], env: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Pairwise independence at the four levels, from the measured graph and environment and the reviewed documentation.

    Each relation is shared, separate or unknown, with its basis (measured, documented, both, or none) and its claim
    (CLAIMS). Measurement can show sharing. A relation is separate only when every measured identity of both families
    is reviewed by name and version and the documentation applies to the measured implementation versions; anything
    else is unknown. A different package name or version is never taken as separation, and separation is documented,
    never demonstrated implementation independence.
    """
    fams = list(LINEAGE)
    measures = {f: family_identities(f, graph, env) for f in fams}
    names = {f: (None if (c := _closure(f, graph)) is None else {_name(d) for d in c}) for f in fams}
    rows: list[dict[str, Any]] = []
    for i, a in enumerate(fams):
        for b in fams[i + 1 :]:
            na, nb = names[a], names[b]
            rows.append(
                {
                    "pair": f"{a} / {b}",
                    "source": _source_relation(a, b, graph, measures),
                    "algorithm": _algorithm_relation(a, b, measures),
                    "arithmetic": _code_relation(a, b, measures[a], measures[b], LATTICE_ARITHMETIC),
                    "hashLayer": _code_relation(a, b, measures[a], measures[b], HASH_CODE),
                    "measuredSharedPackages": sorted(na & nb) if na is not None and nb is not None else None,
                }
            )
    return rows


def checksum_mismatches(reviewed: Mapping[str, Mapping[str, Any]], lock: Mapping[tuple[str, str], Mapping[str, Any]]) -> list[str]:
    """Reviewed crates that the lockfile pins, by name and version, to another source or checksum."""
    bad = []
    for identity, entry in reviewed.items():
        if entry.get("kind") != "crate":
            continue
        name, version = identity.split(" ", 1)
        locked = lock.get((name, version))
        if locked is not None and (locked.get("source") != CRATES_IO or locked.get("checksum") != entry.get("checksum")):
            bad.append(identity)
    return sorted(bad)


def analyse(graph: Mapping[str, Any], env: Mapping[str, Any]) -> dict[str, Any]:
    """The matrix of one measurement, with the reviewed and documented inputs it was computed from."""
    impl, _ = family_identities("integritychain", graph, env)
    inventory = _inventory(impl)
    return {
        "claims": CLAIMS,
        "demonstratedIndependence": DEMONSTRATED_INDEPENDENCE,
        "documented": DOCUMENTED,
        "reviewedIdentities": {"method": REVIEW_METHOD, "identities": inventory},
        "families": families(graph, env),
        "pairwise": matrix(graph, env),
    }
