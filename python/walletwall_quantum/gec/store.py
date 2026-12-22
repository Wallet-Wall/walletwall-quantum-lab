"""A Git object store, read and never written.

Every read is git plumbing on objects (rev-parse, cat-file, ls-tree, merge-base): no checkout, no index, no hooks, no
replacement objects, no transport, and nothing from the working tree, so line-ending conversion cannot change the
bytes read. An object a partial or shallow store lacks is reported as missing; it is never fetched: every read runs
with an empty list of allowed transports, which no configuration of the store can widen. Nothing read is executed. Accepting a checkout as a source runs one ``git status`` in it, with optional locks and its file-system
monitor off. ``acquire`` is the one function that uses the network, and only when it is called.
"""

from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

_HEX40 = re.compile(r"[0-9a-f]{40}\Z")


class StoreError(Exception):
    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


# variables that would point git at another repository, object store or configuration than the one named
_REDIRECTS = (
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_COMMON_DIR",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_INDEX_FILE",
    "GIT_NAMESPACE",
    "GIT_GRAFT_FILE",
    "GIT_SHALLOW_FILE",
    "GIT_REPLACE_REF_BASE",
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_COUNT",
)


def _env(offline: bool = True) -> dict[str, str]:
    """The caller's environment without the variables that redirect git, and with: no optional locks (a checkout's
    index is not refreshed), no replacement objects, no prompt, and no fetching of an object a partial store lacks.
    Offline, which every read is, the list of transports git may use is empty as well: that holds whatever the
    store's own configuration allows, and on versions of git that do not know the variable against fetching."""
    kept = {k: v for k, v in os.environ.items() if k not in _REDIRECTS and not k.startswith(("GIT_CONFIG_KEY_", "GIT_CONFIG_VALUE_"))}
    fixed = {"GIT_OPTIONAL_LOCKS": "0", "GIT_NO_REPLACE_OBJECTS": "1", "GIT_TERMINAL_PROMPT": "0", "GIT_NO_LAZY_FETCH": "1"}
    return {**kept, **fixed, "GIT_ALLOW_PROTOCOL": ""} if offline else {**kept, **fixed}


def _git(code: str, cmd: list[str], name: str, check: bool = True, offline: bool = True) -> tuple[int, bytes]:
    """Run git and return its exit status and what it printed."""
    p = subprocess.run(cmd, capture_output=True, env=_env(offline), check=False)
    if check and p.returncode != 0:
        raise StoreError(code, f"git {name} failed")
    return p.returncode, p.stdout


class GitStore:
    def __init__(self, git_dir: Path | str, git: str = "git") -> None:
        self.git_dir = Path(git_dir)
        self.git = git
        self._trees: dict[str, dict[str, dict[str, str]]] = {}
        if not self.git_dir.is_dir():
            raise StoreError("store-not-found", "not a directory")
        status, _ = self._run("rev-parse", "--git-dir", check=False)
        if status:
            raise StoreError("store-not-readable", "not a Git directory")

    def _run(self, *args: str, check: bool = True) -> tuple[int, bytes]:
        # no transport is allowed on the read path: an object the store lacks is missing, it is not fetched
        cmd = [
            self.git,
            "--git-dir",
            str(self.git_dir),
            "-c",
            "safe.directory=*",
            "-c",
            "protocol.allow=never",
            "-c",
            "core.quotepath=off",
            *args,
        ]
        return _git("git-failed", cmd, args[0], check)

    @classmethod
    def from_checkout(cls, path: Path | str, git: str = "git") -> GitStore:
        """The object store of a checkout, accepted only when the checkout has no change of any kind. The working
        files are not what is read afterwards: the objects are."""
        # git's own ownership check is left on here, and no file-system monitor named by the checkout is started
        base = [git, "-C", str(path), "-c", "core.fsmonitor=false", "-c", "protocol.allow=never"]
        _, git_dir = _git("checkout-not-readable", [*base, "rev-parse", "--absolute-git-dir"], "rev-parse")
        _, status = _git(
            "checkout-not-readable", [*base, "status", "--porcelain", "--untracked-files=all", "--ignore-submodules=none"], "status"
        )
        if status.strip():
            raise StoreError("checkout-not-clean", "the checkout has changes or untracked files")
        return cls(git_dir.decode("utf-8").strip(), git)

    def resolve(self, rev: str) -> str:
        """The full identifier of the commit a name denotes."""
        _, out = self._run("rev-parse", "--verify", "--quiet", "--end-of-options", f"{rev}^{{commit}}", check=False)
        commit = out.decode("ascii", "replace").strip()
        if not _HEX40.match(commit):
            raise StoreError("unknown-revision", "no such commit in the store")
        return commit

    def has(self, commit: str) -> bool:
        """Whether the store holds this commit. Only a full identifier is a commit here."""
        if not _HEX40.match(commit):
            return False
        status, _ = self._run("cat-file", "-e", f"{commit}^{{commit}}", check=False)
        return not status

    def commit_info(self, commit: str) -> dict[str, object]:
        _, out = self._run("cat-file", "commit", commit)
        head = out.partition(b"\n\n")[0].decode("utf-8", "replace").splitlines()
        return {
            "tree": [ln.split()[1] for ln in head if ln.startswith("tree ")][0],
            "parents": [ln.split()[1] for ln in head if ln.startswith("parent ")],
        }

    def ls_tree(self, commit: str) -> dict[str, dict[str, str]]:
        """Every path of a commit's tree: its mode, its object type and its object identifier."""
        if commit not in self._trees:
            _, out = self._run("ls-tree", "-r", "-z", "--full-tree", commit)
            listing: dict[str, dict[str, str]] = {}
            for row in out.split(b"\0"):
                if row:
                    meta, _, path = row.partition(b"\t")
                    mode, kind, oid = meta.decode("ascii").split()
                    listing[path.decode("utf-8", "surrogateescape")] = {"mode": mode, "type": kind, "id": oid}
            self._trees[commit] = listing
        return self._trees[commit]

    def tree_id(self, commit: str, directory: str) -> str | None:
        """The tree object of a directory at a commit, or None when the commit has no directory of that name."""
        _, out = self._run("rev-parse", "--verify", "--quiet", "--end-of-options", f"{commit}:{directory}", check=False)
        oid = out.decode("ascii", "replace").strip()
        if not _HEX40.match(oid):
            return None
        return oid if self._run("cat-file", "-t", oid)[1].strip() == b"tree" else None

    def blob(self, oid: str) -> bytes:
        return self._run("cat-file", "blob", oid)[1]

    def read(self, commit: str, path: str) -> bytes | None:
        """The bytes of a file as stored, or None when the commit has no file at that path."""
        rec = self.ls_tree(commit).get(path)
        return self.blob(rec["id"]) if rec is not None and rec["type"] == "blob" else None

    def is_ancestor(self, older: str, newer: str) -> bool | None:
        """Whether one commit is an ancestor of another, or None when git could not say (a commit or a part of the
        history between them that the store does not hold)."""
        status, _ = self._run("merge-base", "--is-ancestor", older, newer, check=False)
        return {0: True, 1: False}.get(status)


def acquire(store_dir: Path | str, url: str, revision: str, git: str = "git") -> str:
    """Fetch one public revision into a bare store this function may create. The only network use in the package, and
    only on an explicit request. A name is resolved at the remote first, and the commit is then fetched by its
    identifier, so what is stored is the commit named in the result and nothing is checked out or run."""
    store = Path(store_dir)
    if not store.is_dir():
        _git("acquisition-failed", [git, "init", "--quiet", "--bare", str(store)], "init", offline=False)
    commit = revision
    if not _HEX40.match(revision):
        _, listed = _git("acquisition-failed", [git, "ls-remote", "--end-of-options", url, revision], "ls-remote", offline=False)
        rows = [ln.split() for ln in listed.decode("utf-8", "replace").splitlines() if ln.strip()]
        exact = {oid for oid, name in rows if name in (revision, f"refs/heads/{revision}", f"refs/tags/{revision}")}
        if len(exact) != 1:
            raise StoreError("unknown-revision", "the remote has no single reference of that name")
        commit = exact.pop()
    fetch = [git, "--git-dir", str(store), "fetch", "--quiet", "--no-tags", "--no-write-fetch-head", "--end-of-options", url, commit]
    _git("acquisition-failed", fetch, "fetch", offline=False)
    return GitStore(store, git).resolve(commit)
