"""The dependency inventory of the Gen-2 conformance studies, derived from what the repository already records.

Each study's upstream inputs are read from the pin lock and the plan *inside its sealed package* (the inputs the
measurement was made under), its toolchain from the package's environment record, its reproductions from its own
package and from the later packages that ran it again. What no record states (which pull request, which roadmap
item, what kind of file a path is) comes from a small hand-written definitions file, and a path no rule classifies
stops the build. The harness is one program for all the studies: its first-party files are found by following the
imports of its entry points, not by listing a directory. ``integrity`` then asks, study by study, whether the sealed
package still verifies against the identities recorded for it.
"""

from __future__ import annotations

import ast
import hashlib
import json
import posixpath
import re
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import Any

from walletwall_quantum import evidence
from walletwall_quantum.vreg.records import record_text

from . import SCHEMA

VERSION = "1"
TOOLCHAIN_KEYS = (
    "node",
    "python",
    "pythonHashlibOpenssl",
    "rustc",
    "solc",
    "opensslCommandLine",
    "distribution",
    "kernel",
    "machine",
    "platform",
    "evmPackages",
    "implementations",
)
RECORDED_DIGESTS = (
    "vaultLockSha512",
    "zknoxUpstreamLockSha512",
    "evmPackageLockSha512",
    "cargoLockSha512",
    "pythonPackagesSha512",
    "opensslCommandLineSha512",
    "wwcvSha512",
    "wwqlSha512",
)
_JS_IMPORT = re.compile(r"""(?:\bfrom\s*|\bimport\s*\(?\s*)(['"])([^'"\n]+)\1""")


class InventoryError(Exception):
    pass


class Repo:
    """The laboratory repository as files under a root. ``mounts`` serves a path (or everything under it) from
    another place, which is how the tests alter one file without copying the repository."""

    def __init__(self, root: Path | str, mounts: Mapping[str, Path] | None = None) -> None:
        self.root = Path(root)
        self.mounts = dict(mounts or {})

    def path(self, rel: str) -> Path:
        for prefix in sorted(self.mounts, key=len, reverse=True):
            if rel == prefix or rel.startswith(prefix + "/"):
                return Path(self.mounts[prefix], *rel[len(prefix) :].strip("/").split("/")) if rel != prefix else Path(self.mounts[prefix])
        return self.root.joinpath(*rel.split("/"))

    def exists(self, rel: str) -> bool:
        return self.path(rel).exists()

    def read(self, rel: str) -> bytes:
        return self.path(rel).read_bytes()

    def json(self, rel: str) -> Any:
        return json.loads(self.read(rel).decode("utf-8"))

    def sha512(self, rel: str) -> str:
        return hashlib.sha512(self.read(rel)).hexdigest()

    def glob(self, pattern: str) -> list[str]:
        """Repository paths matching a pattern such as ``crates/**/*.rs``, sorted."""
        return sorted(p.relative_to(self.root).as_posix() for p in self.root.glob(pattern) if p.is_file())


def _identity(repo: Repo, package: str) -> str:
    return repo.read(f"{package}/{evidence.IDENTITY_FILE}").decode("ascii").split()[0]


def _sums(repo: Repo, package: str) -> dict[str, str]:
    out = {}
    for ln in repo.read(f"{package}/{evidence.SUMS_FILE}").decode("ascii").splitlines():
        if ln.strip():
            digest, _, name = ln.partition(" ")
            out[name.strip().lstrip("*")] = digest
    return out


def _lock_name(repo: Repo, package: str) -> str:
    names = [n for n in _sums(repo, package) if re.fullmatch(r"inputs/[a-z0-9-]*vault\.lock\.json", n)]
    if len(names) != 1:
        raise InventoryError(f"{package}: expected one Vault pin lock among its inputs, found {len(names)}")
    return names[0]


def _plan_directories(plan: Mapping[str, Any]) -> tuple[dict[str, str], list[str]]:
    """The closure directories (directory -> kind) and the verifier directories a plan names, whatever its format."""
    vault = plan["vault"]
    closures: dict[str, str] = {}
    verifiers: list[str] = []
    for value in vault.values():
        if isinstance(value, Mapping):
            if "closure" in value:
                closures[value["closure"]] = "closure"
            if "spike" in value:
                verifiers.append(value["spike"])
    if "spike" in vault:
        verifiers.append(vault["spike"])
    for c in plan.get("closures", []) if isinstance(plan.get("closures"), list) else []:
        closures[c["dir"]] = "closure"
    return closures, sorted(set(verifiers))


def _classify(path: str, rules: list[tuple[re.Pattern[str], str, str]]) -> tuple[str, str]:
    for rx, category, kind in rules:
        if rx.search(path):
            return category, kind
    raise InventoryError(f"no rule says what kind of input {path} is")


def _upstream(plan: Mapping[str, Any], lock: Mapping[str, Any], rules: list[tuple[re.Pattern[str], str, str]]) -> dict[str, Any]:
    closures, verifiers = _plan_directories(plan)
    known = {**closures, **{v: "verifier" for v in verifiers}}
    roles = {commit: role for role, commit in sorted(lock["commits"].items(), reverse=True)}
    entries = []
    directories: dict[str, str] = {}
    for key, digest in sorted(lock["files"].items()):
        commit, path = key.split("/", 1)
        if commit not in roles:
            raise InventoryError(f"the pin lock holds a file under {commit}, a commit it does not name")
        home = next((d for d in sorted(known, key=len, reverse=True) if path.startswith(d + "/")), None)
        category, kind = _classify(path, rules)
        if home is None:
            if category != "documentary":
                raise InventoryError(f"{path} is outside every directory the plan names and is not a document")
            home = posixpath.dirname(path)
            directories.setdefault(home, "documents")
        else:
            directories[home] = known[home]
        unit = posixpath.basename(home)
        entries.append(
            {"commit": commit, "role": roles[commit], "unit": unit, "path": path, "sha512": digest, "category": category, "kind": kind}
        )
    verifier_units = sorted(posixpath.basename(d) for d, k in directories.items() if k == "verifier")
    units = [
        {"id": posixpath.basename(d), "kind": k, "directory": d, "dependsOn": verifier_units if k == "closure" else []}
        for d, k in sorted(directories.items())
    ]
    if len({u["id"] for u in units}) != len(units):
        raise InventoryError("two directories of one study have the same name")
    return {"repository": lock["repository"], "commits": dict(sorted(lock["commits"].items())), "units": units, "entries": entries}


def _statements(plan: Mapping[str, Any], package: str, upstream: Mapping[str, Any]) -> list[dict[str, Any]]:
    """The sentences a study quotes. Each must be from a file the study pins: a quotation from anywhere else could
    change with nothing to show it."""
    pinned = {e["path"] for e in upstream["entries"]}
    out = []
    for q in plan.get("statements", []):
        if q["file"] not in pinned:
            raise InventoryError(f"{package}: quotation {q['id']} is from a file the study does not pin")
        out.append({"id": q["id"], "path": q["file"], "text": q["text"], "absent": q.get("absent") is True})
    return out


def _code_hashes(world: Mapping[str, Any]) -> dict[str, list[str]]:
    found: dict[str, set[str]] = {"closureCodeHash": set(), "verifierCodeHash": set()}
    for m in world.get("messages", []):
        for name, value in m.get("fields", []):
            if name in found:
                found[name].add(value)
    return {k: sorted(v) for k, v in found.items()}


def _reproductions(repo: Repo, studies: list[Mapping[str, Any]], sid: str, identity: str) -> list[dict[str, Any]]:
    """Every sealed reproduction of a study: its own two runs at sealing, and each run of it inside a later study's
    package. A later run is found by the study it names, and whether it names this package's identity is recorded:
    a run of some other package is not a reproduction of this one."""
    out = []
    own = repo.json(f"evidence/{sid}/verification/reproduction.json")
    out.append(
        {
            "kind": "two-runs-at-sealing",
            "package": f"evidence/{sid}",
            "labCommit": own["commit"],
            "allIdentical": own["allIdentical"] is True,
            "namesThisPackage": True,
            "records": str(len(own["records"])),
        }
    )
    for other in studies:
        package = f"evidence/{other['id']}"
        try:
            names = sorted(n for n in _sums(repo, package) if n.startswith("verification/replay-of-"))
            docs = [repo.json(f"{package}/{name}") for name in names]
        except (OSError, ValueError):
            continue  # a package that cannot be read holds no reproduction that can be counted
        for doc in docs:
            # the first such record is of one study and does not name it: it is of the first study declared
            runs = doc["studies"] if "studies" in doc else {studies[0]["id"]: doc}
            run = runs.get(sid)
            if run is not None:
                out.append(
                    {
                        "kind": "replay-in-a-later-study",
                        "package": package,
                        "labCommit": doc["commit"],
                        "allIdentical": run["allIdentical"] is True,
                        "namesThisPackage": run.get("sealedPackageIdentity") == identity,
                        "records": str(len(run["records"])),
                    }
                )
    return out


def _js_closure(repo: Repo, entry: str) -> tuple[set[str], set[str]]:
    seen: set[str] = set()
    external: set[str] = set()
    todo = [entry]
    while todo:
        path = todo.pop()
        if path in seen:
            continue
        seen.add(path)
        for m in _JS_IMPORT.finditer(repo.read(path).decode("utf-8")):
            spec = m.group(2)
            if spec.startswith("."):
                todo.append(posixpath.normpath(posixpath.join(posixpath.dirname(path), spec)))
            else:
                external.add(spec)
    return seen, external


def _py_module(repo: Repo, base: str, dotted: str) -> str | None:
    stem = posixpath.join(base, *dotted.split("."))
    for candidate in (stem + ".py", posixpath.join(stem, "__init__.py")):
        if repo.exists(candidate):
            return candidate
    return None


def _py_imports(tree: ast.AST) -> Iterator[tuple[int, str, list[str]]]:
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                yield 0, alias.name, []
        elif isinstance(node, ast.ImportFrom):
            yield node.level, node.module or "", [a.name for a in node.names]


def _py_closure(repo: Repo, base: str, entry: str) -> tuple[set[str], set[str]]:
    """The first-party modules a module reaches through import statements, and the top-level names of the rest. The
    packages a module lies in are imported before it, so they are part of what it reaches."""
    seen: set[str] = set()
    external: set[str] = set()
    todo = []
    dotted = entry.split(".")
    top = dotted[0]
    for i in range(len(dotted)):
        name = ".".join(dotted[: i + 1])
        found = _py_module(repo, base, name)
        if found is None:
            raise InventoryError(f"no module {name}")
        todo.append((found, name if found.endswith("__init__.py") else name.rpartition(".")[0]))
    while todo:
        path, package = todo.pop()
        if path in seen:
            continue
        seen.add(path)
        for level, named, names in _py_imports(ast.parse(repo.read(path).decode("utf-8"))):
            module = named
            if level:
                parts = package.split(".")
                module = ".".join([*parts[: len(parts) - (level - 1)], *([named] if named else [])])
            if module.split(".")[0] != top:
                external.add(module.split(".")[0])
                continue
            # every package on the way is imported too, and a name may be a submodule
            inner = module.split(".")
            for candidate in [".".join(inner[: i + 1]) for i in range(len(inner))] + [f"{module}.{n}" for n in names]:
                found = _py_module(repo, base, candidate)
                if found is not None:
                    todo.append((found, candidate if found.endswith("__init__.py") else candidate.rpartition(".")[0]))
    return seen, external


def _harness(repo: Repo, definition: Mapping[str, Any]) -> dict[str, Any]:
    files: set[str] = set()
    external: dict[str, set[str]] = {"node": set(), "python": set()}
    for entry in definition["nodeEntryPoints"]:
        found, other = _js_closure(repo, entry)
        files |= found
        external["node"] |= other
    for entry in definition["pythonEntryPoints"]:
        found, other = _py_closure(repo, definition["pythonRoot"], entry)
        files |= found
        external["python"] |= other
    files |= set(definition["files"])
    for pattern in definition["patterns"]:
        files |= set(repo.glob(pattern))
    listed = [{"path": p, "sha512": repo.sha512(p)} for p in sorted(files)]
    return {
        "nodeEntryPoints": list(definition["nodeEntryPoints"]),
        "pythonEntryPoints": list(definition["pythonEntryPoints"]),
        "files": listed,
        "setSha512": hashlib.sha512(record_text(listed).encode("ascii")).hexdigest(),
        "modulesNotInTheRepository": {k: sorted(v) for k, v in external.items()},
        "note": definition["note"],
    }


def build(repo: Repo, definitions: Mapping[str, Any]) -> dict[str, Any]:
    """The inventory, from the repository's files alone. The same files give the same inventory."""
    rules = [(re.compile(r["pattern"]), r["category"], r["kind"]) for r in definitions["pathRules"]]
    declared = definitions["studies"]
    studies = []
    for d in declared:
        sid = d["id"]
        package = f"evidence/{sid}"
        sums = _sums(repo, package)
        lock_name = _lock_name(repo, package)
        plan = repo.json(f"{package}/inputs/plan.json")
        lock = repo.json(f"{package}/{lock_name}")
        env = repo.json(f"{package}/inputs/environment.json")
        world = repo.json(f"{package}/records/world.json")
        identity = _identity(repo, package)
        upstream = _upstream(plan, lock, rules)
        if plan.get("evidenceId", sid) != sid:
            raise InventoryError(f"{package}: its plan is of {plan.get('evidenceId')}")
        studies.append(
            {
                "id": sid,
                "name": d["name"],
                "title": d["title"],
                "pullRequest": d["pullRequest"],
                "roadmap": d["roadmap"],
                "package": {
                    "path": package,
                    "identity": identity,
                    "identityScheme": "WWIP 0.1 manifest identity (SHA-512), as recorded in the package",
                    "sumsSha512": repo.sha512(f"{package}/{evidence.SUMS_FILE}"),
                    "files": [{"path": name, "sha512": digest} for name, digest in sorted(sums.items())],
                },
                "research": {
                    "producingCommit": env["gitHead"],
                    "producingTree": env["gitTree"],
                    "pullRequestHead": d["headCommit"],
                    "mergeCommit": d["mergeCommit"],
                    "recordedAt": env["recordedAt"],
                },
                "plan": {
                    "committed": d["plan"],
                    "sealed": f"{package}/inputs/plan.json",
                    "sha512": sums["inputs/plan.json"],
                    "schema": plan["schema"],
                    "id": plan["id"],
                },
                "lock": {"committed": d["lock"], "sealed": f"{package}/{lock_name}", "sha512": sums[lock_name]},
                "upstream": upstream,
                "compilation": {
                    "closures": {"compiler": plan["vault"]["compiler"], "settings": plan["vault"]["settings"]},
                    "verifier": {
                        "compiler": world["identity"]["compiler"],
                        "upstream": plan["verifier"]["repository"],
                        "upstreamCommit": plan["verifier"]["commit"],
                    },
                    "compilerRecords": [{"path": n, "sha512": sums[n]} for n in sorted(sums) if n.startswith("inputs/solc-record-")],
                    "upstreamLock": {"sealed": f"{package}/inputs/upstream.lock.json", "sha512": sums["inputs/upstream.lock.json"]},
                },
                "toolchain": {k: env[k] for k in TOOLCHAIN_KEYS if k in env},
                "recordedDigests": {k: env[k] for k in RECORDED_DIGESTS if k in env},
                "artifacts": {
                    "verifierBuild": dict(world["identity"]["vaultBuild"]),
                    "verifierBuildScheme": "SHA-256 of the creation and runtime code, as the package records them",
                    "codeHashes": _code_hashes(world),
                    "codeHashScheme": "Keccak-256 of deployed code, as the closures' messages carry it",
                },
                "historical": {
                    "follows": plan.get("previous", {}).get("evidence"),
                    "followsIdentity": plan.get("previous", {}).get("identity"),
                    "baseline": {"package": plan["battery"]["baseline"], "identity": plan["battery"]["baselineIdentity"]},
                    "reproductions": _reproductions(repo, declared, sid, identity),
                },
                "documents": {k: {"path": d[k], "sha512": repo.sha512(d[k])} for k in ("record", "handoff", "results") if d.get(k)},
                "statements": _statements(plan, package, upstream),
            }
        )
    return {
        "schema": f"{SCHEMA}/inventory.v1",
        "inventoryVersion": VERSION,
        "id": definitions["id"],
        "upstream": dict(definitions["upstream"]),
        "digest": {
            "algorithm": "SHA-512",
            "of": "a file's bytes exactly as stored: no line-ending, encoding or key-order conversion",
            "recordedAsIs": "manifest identities, SHA-256 build digests, Keccak-256 code hashes and Git object identifiers are copied as the packages record them and are never converted",
        },
        "studies": studies,
        "harness": _harness(repo, definitions["harness"]),
        "toolchainLineage": _lineage(repo, definitions),
        "pathRules": list(definitions["pathRules"]),
        "changeRules": list(definitions["changeRules"]),
        "importRemappings": dict(definitions["importRemappings"]),
        "recordsAffectedBy": dict(definitions["recordsAffectedBy"]),
        "runRecords": list(RUN_RECORDS.values()),
    }


def _lineage(repo: Repo, definitions: Mapping[str, Any]) -> dict[str, Any]:
    src = repo.json(definitions["toolchainLineage"])
    return {
        "recordedIn": definitions["toolchainLineage"],
        "repository": src["source"]["repository"],
        "commit": src["source"]["commit"],
        "packageLock": dict(src["source"]["packageLock"]),
        "packageJson": dict(src["source"]["packageJson"]),
        "derivedLockSha512": src["derivedLockSha512"],
        "note": "the harness's npm lockfile was derived from this Vault commit's lockfile; it is the laboratory's own toolchain, not an input read from a pinned Vault commit",
    }


# what one run of the harness writes, and the sealed record each file is compared with
RUN_RECORDS = {
    "world/world.json": "records/world.json",
    "native.json": "records/native.json",
    "cases-index.json": "records/cases-index.json",
    "analysis.json": "records/analysis.json",
    "evm/verdicts.json": "records/evm/verdicts.json",
    "evm/battery.json": "records/evm/battery.json",
    "evm/environment.json": "records/evm/environment.json",
}


def execution_record(repo: Repo, inventory: Mapping[str, Any], runs: Mapping[str, Path], lab_commit: str) -> dict[str, Any]:
    """Compare the records a fresh run of each study wrote with the sealed ones, byte for byte. The record names
    the harness set the repository holds now, so an evaluation can tell whose run it is given."""
    by_id = {s["id"]: s for s in inventory["studies"]}
    studies: dict[str, Any] = {}
    for sid, directory in runs.items():
        if sid not in by_id:
            raise InventoryError(f"no study {sid} in the inventory")
        records = []
        for written, sealed in RUN_RECORDS.items():
            path = Path(directory, *written.split("/"))
            data = path.read_bytes() if path.is_file() else None
            same = data is not None and data == repo.read(f"{by_id[sid]['package']['path']}/{sealed}")
            records.append({"record": sealed, "identical": same, "sha512": None if data is None else hashlib.sha512(data).hexdigest()})
        studies[sid] = {"sealedPackageIdentity": _identity(repo, by_id[sid]["package"]["path"]), "records": records}
    return {
        "schema": f"{SCHEMA}/execution.v1",
        "labCommit": lab_commit,
        "harnessSetSha512": _harness_set(repo, inventory),
        "compared": "each record the run wrote with the sealed record of the same name, byte for byte",
        "studies": studies,
    }


def _harness_set(repo: Repo, inventory: Mapping[str, Any]) -> str:
    """The digest of the harness set as the repository holds it now, over the files the inventory lists."""
    listed = [{"path": f["path"], "sha512": repo.sha512(f["path"])} for f in inventory["harness"]["files"]]
    return hashlib.sha512(record_text(listed).encode("ascii")).hexdigest()


def difference(a: Any, b: Any, at: str = "") -> Iterator[str]:
    """Where two documents differ, as paths into them."""
    if isinstance(a, Mapping) and isinstance(b, Mapping):
        for k in sorted(set(a) | set(b)):
            if k not in a or k not in b:
                yield f"{at}/{k}"
            else:
                yield from difference(a[k], b[k], f"{at}/{k}")
    elif isinstance(a, list) and isinstance(b, list):
        if len(a) != len(b):
            yield f"{at} (length)"
        for i, (x, y) in enumerate(zip(a, b, strict=False)):
            label = x.get("path") or x.get("id") if isinstance(x, Mapping) else None
            yield from difference(x, y, f"{at}/{label if label else i}")
    elif a != b:
        yield at


def check(repo: Repo, definitions: Mapping[str, Any], committed: Mapping[str, Any]) -> list[str]:
    """Why the committed inventory is not the one the repository gives now (an empty list: it is)."""
    return list(difference(committed, build(repo, definitions)))


def _check(checks: list[dict[str, Any]], name: str, holds: bool, detail: str = "") -> None:
    checks.append({"id": name, "holds": bool(holds), "detail": detail})


def integrity(repo: Repo, inventory: Mapping[str, Any]) -> dict[str, Any]:
    """For each study: does the sealed package still verify against the identities recorded for it (``status``), and
    are the laboratory-side inputs it records the files the repository holds now (``harness``)? The first is about the
    evidence; the second is about the tools, and a later change to a shared lock file, or a harness file that is gone,
    is not a fault of the evidence. What the inventory says of other packages is read again from those packages."""
    out: dict[str, Any] = {}
    studies = list(inventory["studies"])
    by_id = {s["id"]: s for s in studies}
    for s in studies:
        package = s["package"]["path"]
        checks: list[dict[str, Any]] = []
        harness: list[dict[str, Any]] = []
        env: Mapping[str, Any] = {}
        try:
            report = evidence.check(str(repo.path(package)))
            _check(
                checks,
                "the-package-is-consistent-with-its-manifest",
                evidence.passed(report),
                "; ".join(f"{c} {p}" for c, p in report["findings"][:5]),
            )
            identity = _identity(repo, package)
            _check(checks, "the-identity-is-the-one-the-inventory-records", identity == s["package"]["identity"])
            _check(
                checks,
                "the-research-record-quotes-the-identity",
                s["package"]["identity"] in repo.read(s["documents"]["record"]["path"]).decode("utf-8", "replace"),
            )
            sums = _sums(repo, package)
            env = repo.json(f"{package}/inputs/environment.json")
            lock_name = _lock_name(repo, package)
            _check(
                checks,
                "the-sealed-pin-lock-is-the-one-the-measurement-recorded",
                repo.sha512(f"{package}/{lock_name}") == env["vaultLockSha512"],
            )
            _check(
                checks,
                "the-sealed-upstream-lock-is-the-one-the-measurement-recorded",
                repo.sha512(f"{package}/inputs/upstream.lock.json") == env["zknoxUpstreamLockSha512"],
            )
            lock = repo.json(f"{package}/{lock_name}")
            pinned = {(e["commit"], e["path"]): e["sha512"] for e in s["upstream"]["entries"]}
            sealed = {tuple(k.split("/", 1)): v for k, v in lock["files"].items()}
            _check(checks, "the-inventory-pins-what-the-sealed-pin-lock-pins", pinned == sealed)
            _check(
                checks, "the-inventory-lists-the-files-the-package-lists", {f["path"]: f["sha512"] for f in s["package"]["files"]} == sums
            )
            own = repo.json(f"{package}/verification/reproduction.json")
            _check(
                checks,
                "the-two-sealing-runs-were-of-the-producing-commit-and-identical",
                own["commit"] == env["gitHead"] == s["research"]["producingCommit"] and own["allIdentical"] is True,
            )
            base = s["historical"]["baseline"]
            _check(checks, "the-baseline-package-has-the-identity-the-plan-names", _identity(repo, base["package"]) == base["identity"])
            earlier = s["historical"]["follows"]
            if earlier is not None:
                named = repo.json(f"{package}/inputs/plan.json").get("previous", {})
                held = _identity(repo, by_id[earlier]["package"]["path"]) if earlier in by_id else None
                _check(
                    checks,
                    "the-study-it-follows-has-the-identity-the-plan-names",
                    named.get("evidence") == earlier
                    and held is not None
                    and held == named.get("identity") == s["historical"]["followsIdentity"],
                )
            again = _reproductions(repo, studies, s["id"], identity)
            _check(checks, "the-reproductions-on-record-are-the-ones-the-packages-hold", again == s["historical"]["reproductions"])
            for r in again:
                _check(
                    checks,
                    f"reproduced-identically-and-of-this-package:{r['kind']}:{r['package']}",
                    r["allIdentical"] is True and r["namesThisPackage"] is True,
                )
            status = "VERIFIED" if all(c["holds"] for c in checks) else "FAILED"
        except (OSError, KeyError, ValueError, evidence.EvidenceError) as exc:
            _check(checks, "the-package-and-its-records-can-be-read", False, type(exc).__name__)
            status = "UNAVAILABLE"
        try:
            if status == "UNAVAILABLE":
                raise ValueError("the package's own record of its inputs cannot be read")
            _check(harness, "the-committed-plan-is-the-sealed-plan", repo.sha512(s["plan"]["committed"]) == s["plan"]["sha512"])
            _check(harness, "the-committed-pin-lock-is-the-sealed-pin-lock", repo.sha512(s["lock"]["committed"]) == s["lock"]["sha512"])
            _check(
                harness,
                "the-committed-upstream-lock-is-the-sealed-one",
                repo.sha512("evm/upstream.lock.json") == env["zknoxUpstreamLockSha512"],
            )
            _check(harness, "the-harness-lockfile-is-the-one-recorded", repo.sha512("evm/package-lock.json") == env["evmPackageLockSha512"])
            _check(harness, "the-cargo-lockfile-is-the-one-recorded", repo.sha512("Cargo.lock") == env["cargoLockSha512"])
            for f in inventory["harness"]["files"]:
                if not repo.exists(f["path"]) or repo.sha512(f["path"]) != f["sha512"]:
                    _check(harness, f"harness-file-as-inventoried:{f['path']}", False)
            state = "SAME" if all(c["holds"] for c in harness) else "CHANGED"
        except (OSError, KeyError, ValueError) as exc:
            _check(harness, "the-laboratory-inputs-can-be-read", False, type(exc).__name__)
            state = "INDETERMINATE"
        out[s["id"]] = {"status": status, "checks": checks, "harness": {"status": state, "checks": harness}}
    return out
