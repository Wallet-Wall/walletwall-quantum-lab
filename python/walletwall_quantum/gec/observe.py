"""What a revision holds at the paths the studies pin: the facts an evaluation is made from.

An observation names the commit a revision resolved to (before reading and again after), and records, for every path
of the inventory, the object and the SHA-512 of the bytes at the target; for every pinned commit the store holds, the
same for the pinned files, the list of paths that differ between that commit and the target, and how the two commits
are related. It holds no date, no host name and no file-system path, so the same store and inventory give the same
bytes anywhere. A SHA-512 here is always of a file's bytes exactly as Git stores them.
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from typing import Any

from . import SCHEMA, sol
from .store import GitStore, StoreError


def _sha512(data: bytes) -> str:
    return hashlib.sha512(data).hexdigest()


def _file(store: GitStore, listing: Mapping[str, Mapping[str, str]], path: str, sources: dict[str, Any]) -> dict[str, Any]:
    rec = listing.get(path)
    if rec is None:
        return {"present": False}
    if rec["type"] != "blob":
        return {"present": True, "type": rec["type"], "mode": rec["mode"], "gitObject": rec["id"], "sha512": None, "bytes": None}
    try:
        data = store.blob(rec["id"])
    except StoreError:
        # the store names the object and does not hold it (a partial or damaged store): not readable, never assumed
        return {"present": True, "type": "blob", "mode": rec["mode"], "gitObject": rec["id"], "sha512": None, "bytes": None}
    digest = _sha512(data)
    if path.endswith(".sol") and digest not in sources:
        text = data.decode("latin-1")  # one character for each byte: texts that differ in any byte differ as text
        sources[digest] = {"imports": sol.imports(text), "codeSha512": _sha512(sol.code_text(text).encode("utf-8"))}
    return {"present": True, "type": "blob", "mode": rec["mode"], "gitObject": rec["id"], "sha512": digest, "bytes": str(len(data))}


def _changes(old: Mapping[str, Mapping[str, str]], new: Mapping[str, Mapping[str, str]]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for path in sorted(set(old) | set(new)):
        a, b = old.get(path), new.get(path)
        if a == b:
            continue
        # T: the same object under another mode (an executable bit, say); the bytes are the same
        status = "A" if a is None else "D" if b is None else "T" if a["id"] == b["id"] else "M"
        out.append({"path": path, "status": status, "old": a and a["id"], "new": b and b["id"]})
    return out


def _relation(store: GitStore, pinned: str, target: str) -> str:
    if pinned == target:
        return "same-commit"
    forward = store.is_ancestor(pinned, target)
    if forward:
        return "target-descends-from-pinned"
    back = store.is_ancestor(target, pinned)
    if back:
        return "pinned-descends-from-target"
    # an answer git could not give is not a divergence
    return "unknown" if forward is None or back is None else "diverged"


def _resolved(store: GitStore, revision: str) -> str | None:
    try:
        return store.resolve(revision)
    except StoreError:
        return None


def _commit(store: GitStore, commit: str) -> tuple[dict[str, Any], dict[str, dict[str, str]]] | None:
    """A commit's tree and parents and the listing of its tree, or None when the store does not hold them all."""
    try:
        return store.commit_info(commit), store.ls_tree(commit)
    except StoreError:
        return None


def _tree(store: GitStore, commit: str, directory: str) -> str | None:
    try:
        return store.tree_id(commit, directory)
    except StoreError:
        return None


def observe(inventory: Mapping[str, Any], store: GitStore, revision: str) -> dict[str, Any]:
    """Read the target revision and the pinned commits from the store. Reads objects only."""
    studies = inventory["studies"]
    entries = [e for s in studies for e in s["upstream"]["entries"]]
    paths = sorted({e["path"] for e in entries})
    directories = sorted({u["directory"] for s in studies for u in s["upstream"]["units"]})
    obs: dict[str, Any] = {
        "schema": f"{SCHEMA}/observation.v1",
        "repository": inventory["upstream"]["repository"],
        "digest": "SHA-512 of each file's bytes as Git stores them; object identifiers are Git's own",
        "entries": {},
        "pinned": {},
        "trees": {},
        "sources": {},
        "statements": {},
    }
    commit = _resolved(store, revision)
    read = None if commit is None else _commit(store, commit)
    if commit is None or read is None:
        # no such commit, or a commit whose tree the store does not hold: nothing is observed and nothing is assumed
        obs["target"] = {
            "requested": revision,
            "commit": commit,
            "tree": None,
            "parents": [],
            "available": False,
            "resolvedAgain": None,
            "moved": False,
        }
        return obs
    info, listing = read
    sources: dict[str, Any] = obs["sources"]
    for path in paths:
        obs["entries"][path] = _file(store, listing, path, sources)
    obs["trees"] = {d: _tree(store, commit, d) for d in directories}
    for pinned in sorted({e["commit"] for e in entries}):
        there = _commit(store, pinned) if store.has(pinned) else None
        if there is None:
            obs["pinned"][pinned] = {"available": False}
            continue
        then = there[1]
        files = {e["path"]: _file(store, then, e["path"], sources) for e in entries if e["commit"] == pinned}
        tree = there[0]["tree"]
        obs["pinned"][pinned] = {
            "available": True,
            "tree": tree,
            "sameTree": tree == info["tree"],
            "relation": _relation(store, pinned, commit),
            "files": files,
            "trees": {d: _tree(store, pinned, d) for d in directories},
            "changes": [] if tree == info["tree"] else _changes(then, listing),
        }
        for path, rec in files.items():
            here = obs["entries"][path]
            if here["present"] or not rec["present"]:
                continue
            # the same object at a path that did not hold it at the pinned commit: the file moved
            moved = sorted(p for p, r in listing.items() if r["id"] == rec["gitObject"] and then.get(p, {}).get("id") != rec["gitObject"])
            here["movedTo"] = sorted(set(here.get("movedTo", [])) | set(moved))
    for s in studies:
        for q in s.get("statements", []):
            try:
                data = store.read(commit, q["path"])
            except StoreError:
                data = None
            # as bytes, on one line: nothing is decoded, so no byte is read as another
            needle = q["text"].encode("utf-8")
            found = None if data is None else any(needle in ln for ln in data.splitlines())
            obs["statements"].setdefault(q["path"], {})[q["text"]] = found
    again = _resolved(store, revision)
    obs["target"] = {
        "requested": revision,
        "commit": commit,
        "tree": info["tree"],
        "parents": info["parents"],
        "available": True,
        "resolvedAgain": again,
        "moved": again != commit,
    }
    return obs
