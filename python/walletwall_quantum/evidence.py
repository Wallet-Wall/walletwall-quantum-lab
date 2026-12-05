"""WWIP 0.1 format evidence packages (mirror of crates/lab-evidence/src/lib.rs).

Producer and the lab's consistency check only; not a WWIP verifier (see the Rust module docs).
"""

from __future__ import annotations

import os
from typing import Any

from . import artifact
from .digest import TAG_WWIP_MANIFEST, is_hex512, l1_digest, sha512_hex
from .jcs import canonicalize
from .jsonstrict import AdmissionError, admit

MANIFEST_FILE = "MANIFEST.wwip.json"
SUMS_FILE = "SHA512SUMS"
IDENTITY_FILE = "MANIFEST.wwip.identity.txt"
MANIFEST_TYPE = "walletwall.integrity.manifest"
MANIFEST_VERSION = "0.1"
SUBJECT_KINDS = ("RELEASE", "EVIDENCE_PACKAGE", "DATASET_EXPORT", "PUBLICATION", "ASSURANCE_ARTIFACT")
MAX_FILES = 10_000
_PACKAGE_FILES = {MANIFEST_FILE, SUMS_FILE, IDENTITY_FILE}
_RESERVED = {"CON", "PRN", "AUX", "NUL"}


class EvidenceError(Exception):
    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code


def check_rel_path(p: str) -> str | None:
    """None if `p` is a WWIP 0.1 RelPath, else the failed rule (same order as Rust)."""
    if len(p.encode("utf-8")) > 240:
        return "PATH_TOO_LONG"
    segments = p.split("/")
    if len(segments) > 16:
        return "TOO_MANY_SEGMENTS"
    for s in segments:
        if not s:
            return "EMPTY_SEGMENT"
        if s in (".", ".."):
            return "DOT_SEGMENT"
        if len(s.encode("utf-8")) > 64:
            return "SEGMENT_TOO_LONG"
        if not all(c.isascii() and (c.isalnum() or c in "._-") for c in s):
            return "CHARACTER"
        if s.startswith("-"):
            return "LEADING_HYPHEN"
        if s.endswith("."):
            return "TRAILING_DOT"
        stem = s.split(".")[0].upper()
        numbered = len(stem) == 4 and stem[:3] in ("COM", "LPT") and stem[3].isdigit()
        if stem in _RESERVED or numbered:
            return "RESERVED_NAME"
    return None


def check_path_set(files: list[str], extra: list[str]) -> None:
    for a, b in zip(files, files[1:], strict=False):
        if a.encode() >= b.encode():
            raise EvidenceError("NOT_SORTED", b)
    everything = files + extra
    if len(set(everything)) != len(everything):
        raise EvidenceError("DUPLICATE_PATH")
    for i, a in enumerate(everything):
        for b in everything[i + 1 :]:
            sa, sb = a.split("/"), b.split("/")
            for x, y in zip(sa, sb, strict=False):
                if x != y:
                    if x.lower() == y.lower():
                        raise EvidenceError("CASE_FOLD_COLLISION", f"{a} / {b}")
                    break
            n = min(len(sa), len(sb))
            if sa[:n] == sb[:n] and len(sa) != len(sb):
                raise EvidenceError("PATH_PREFIX_CONFLICT", f"{a} / {b}")


def enumerate_files(root: str) -> list[str]:
    out: list[str] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        for name in dirnames + filenames:
            full = os.path.join(dirpath, name)
            if os.path.islink(full) or (hasattr(os.path, "isjunction") and os.path.isjunction(full)):
                raise EvidenceError("LINK_NOT_ALLOWED", full)
        for name in filenames:
            rel = os.path.relpath(os.path.join(dirpath, name), root).replace(os.sep, "/")
            if rel not in _PACKAGE_FILES:
                out.append(rel)
    out.sort(key=lambda s: s.encode("utf-8"))
    for p in out:
        reason = check_rel_path(p)
        if reason:
            raise EvidenceError("INVALID_PATH", f"{p} ({reason})")
    if not out:
        raise EvidenceError("FILES_EMPTY", root)
    if len(out) > MAX_FILES:
        raise EvidenceError("TOO_MANY_FILES", str(len(out)))
    return out


def _read(root: str, rel: str) -> bytes:
    with open(os.path.join(root, *rel.split("/")), "rb") as fh:
        return fh.read()


def build(root: str, kind: str, subject_id: str) -> dict[str, Any]:
    if kind not in SUBJECT_KINDS:
        raise EvidenceError("INVALID_KIND", kind)
    if not artifact.is_id(subject_id):
        raise EvidenceError("INVALID_ID", subject_id)
    files = enumerate_files(root)
    sidecars = [IDENTITY_FILE, SUMS_FILE]
    check_path_set(files, [MANIFEST_FILE, *sidecars])
    entries, sums = [], []
    for rel in files:
        data = _read(root, rel)
        digest = sha512_hex(data)
        sums.append(f"{digest}  {rel}\n")
        entries.append({"path": rel, "bytes": str(len(data)), "sha512": digest})
    manifest = {
        "type": MANIFEST_TYPE,
        "manifestVersion": MANIFEST_VERSION,
        "subject": {"kind": kind, "id": subject_id},
        "files": entries,
        "selfPath": MANIFEST_FILE,
        "sidecarPaths": sidecars,
    }
    identity = l1_digest(TAG_WWIP_MANIFEST, manifest)
    return {
        "manifest": manifest,
        "identity": identity,
        "manifestText": canonicalize(manifest) + "\n",
        "sumsText": "".join(sums),
        "identityText": f"{identity}  {MANIFEST_FILE}\n",
    }


def write(root: str, pkg: dict[str, Any]) -> None:
    for name, key in ((MANIFEST_FILE, "manifestText"), (SUMS_FILE, "sumsText"), (IDENTITY_FILE, "identityText")):
        with open(os.path.join(root, name), "wb") as fh:
            fh.write(pkg[key].encode("utf-8"))


def _closed(v: Any, allowed: tuple[str, ...], required: tuple[str, ...]) -> bool:
    return isinstance(v, dict) and all(k in allowed for k in v) and all(r in v for r in required)


def _read_manifest(v: Any) -> list[tuple[str, int, str]]:
    root_keys = ("type", "manifestVersion", "subject", "files", "selfPath", "sidecarPaths")
    if not _closed(v, root_keys, root_keys[:4]):
        raise EvidenceError("MANIFEST_SHAPE")
    if v["type"] != MANIFEST_TYPE or v["manifestVersion"] != MANIFEST_VERSION:
        raise EvidenceError("MANIFEST_TYPE_OR_VERSION")
    subject = v["subject"]
    if not (_closed(subject, ("kind", "id"), ("kind", "id")) and subject["kind"] in SUBJECT_KINDS and artifact.is_id(subject["id"])):
        raise EvidenceError("MANIFEST_SUBJECT")
    files = v["files"]
    if not isinstance(files, list) or not files or len(files) > MAX_FILES:
        raise EvidenceError("MANIFEST_FILES")
    out = []
    for entry in files:
        if not _closed(entry, ("path", "bytes", "sha512", "sha256"), ("path", "bytes", "sha512")):
            raise EvidenceError("MANIFEST_ENTRY")
        path, size, sha = entry["path"], entry["bytes"], entry["sha512"]
        if not isinstance(path, str) or check_rel_path(path):
            raise EvidenceError("MANIFEST_PATH")
        if not (isinstance(size, str) and (size == "0" or (size[:1] != "0" and size.isascii() and size.isdigit()))):
            raise EvidenceError("MANIFEST_BYTES")
        if not is_hex512(sha):
            raise EvidenceError("MANIFEST_SHA512")
        out.append((path, int(size), sha))
    return out


def check(root: str) -> dict[str, Any]:
    """The lab's consistency check; returns identity, artifacts and findings."""
    findings: list[tuple[str, str]] = []
    report: dict[str, Any] = {"identity": None, "filesChecked": 0, "artifacts": [], "findings": findings}
    with open(os.path.join(root, MANIFEST_FILE), "rb") as fh:
        raw = fh.read()
    try:
        manifest = admit(raw)
    except AdmissionError:
        findings.append(("MANIFEST_NOT_ADMITTED", MANIFEST_FILE))
        return report
    try:
        declared = _read_manifest(manifest)
    except EvidenceError as exc:
        findings.append((exc.code, MANIFEST_FILE))
        return report
    identity = l1_digest(TAG_WWIP_MANIFEST, manifest)
    report["identity"] = identity
    try:
        if _read(root, IDENTITY_FILE) != f"{identity}  {MANIFEST_FILE}\n".encode():
            findings.append(("IDENTITY_MISMATCH", IDENTITY_FILE))
    except OSError:
        findings.append(("IDENTITY_FILE_MISSING", IDENTITY_FILE))
    try:
        check_path_set([d[0] for d in declared], [MANIFEST_FILE, IDENTITY_FILE, SUMS_FILE])
    except EvidenceError as exc:
        findings.append((exc.code, MANIFEST_FILE))
    expected_sums = []
    for path, size, sha in declared:
        expected_sums.append(f"{sha}  {path}\n")
        full = os.path.join(root, *path.split("/"))
        if os.path.islink(full):
            findings.append(("LINK_NOT_ALLOWED", path))
            continue
        if not os.path.isfile(full):
            findings.append(("MISSING_FILE", path))
            continue
        data = _read(root, path)
        if len(data) != size:
            findings.append(("SIZE_MISMATCH", path))
        if sha512_hex(data) != sha:
            findings.append(("DIGEST_MISMATCH", path))
        if path.endswith(".json"):
            try:
                value = admit(data)
            except AdmissionError:
                continue
            if isinstance(value, dict) and value.get("type") == artifact.ARTIFACT_TYPE:
                try:
                    report["artifacts"].append((path, artifact.verify(value)["identity"]))
                except artifact.ArtifactError:
                    findings.append(("ARTIFACT_NOT_VERIFIED", path))
    try:
        if _read(root, SUMS_FILE) != "".join(expected_sums).encode():
            findings.append(("SUMS_MISMATCH", SUMS_FILE))
    except OSError:
        findings.append(("SUMS_FILE_MISSING", SUMS_FILE))
    try:
        present = enumerate_files(root)
    except EvidenceError:
        present = []
    declared_set = {d[0] for d in declared}
    for p in present:
        if p not in declared_set:
            findings.append(("EXTRA_FILE", p))
    report["filesChecked"] = len(declared)
    return report


def passed(report: dict[str, Any]) -> bool:
    return report["identity"] is not None and not report["findings"]
