"""Pinned external test batteries: which upstream revision, which files, and their SHA-512.

The lab does not carry the batteries; it carries their identity (``experiments/cr01/external-batteries.json``). A
battery directory is used only after every pinned file in it has been read and matched, so a run cannot silently use
other bytes. The pin also records each file's git blob identifier, which ties the bytes to the upstream tree.
"""

from __future__ import annotations

import hashlib
import json
import os
from collections.abc import Mapping
from typing import Any

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), os.pardir, os.pardir, os.pardir))
DEFAULT = os.path.join(REPO, "experiments", "cr01", "external-batteries.json")


class PinError(ValueError):
    """A battery directory does not hold exactly the pinned bytes."""


def sha512_file(path: str) -> str:
    h = hashlib.sha512()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def git_blob_id(data: bytes) -> str:
    """The identifier git gives these bytes as a blob (SHA-1 object naming, as the upstream repositories use)."""
    return hashlib.sha1(b"blob " + str(len(data)).encode() + b"\x00" + data, usedforsecurity=False).hexdigest()


def load(path: str | None = None) -> dict[str, Any]:
    with open(path or DEFAULT, encoding="ascii") as fh:
        pins: dict[str, Any] = json.load(fh)
    return pins


def verify(root: str, pin: Mapping[str, Any]) -> list[dict[str, str]]:
    """Check every pinned file under ``root``; returns what was checked. Raises ``PinError`` on the first difference."""
    files: Mapping[str, Mapping[str, str]] = pin["files"]
    if not files:
        raise PinError("the pin lists no file")
    checked: list[dict[str, str]] = []
    for rel in sorted(files):
        want = files[rel]
        path = os.path.join(root, *rel.split("/"))
        if not os.path.isfile(path):
            raise PinError(f"{rel}: missing")
        with open(path, "rb") as fh:
            data = fh.read()
        got = {"bytes": str(len(data)), "sha512": hashlib.sha512(data).hexdigest(), "gitBlob": git_blob_id(data)}
        for key in ("bytes", "sha512", "gitBlob"):
            if got[key] != want[key]:
                raise PinError(f"{rel}: {key} is {got[key]}, the pin says {want[key]}")
        checked.append({"path": rel, **got})
    return checked


def summary(name: str, pin: Mapping[str, Any], checked: list[dict[str, str]]) -> dict[str, Any]:
    """What a record states about a battery it used."""
    return {
        "name": name,
        "repository": pin["repository"],
        "revision": pin["revision"],
        "revisionDate": pin["revisionDate"],
        "tree": pin["tree"],
        "licence": pin["licence"],
        "filesVerified": str(len(checked)),
        "everyPinnedFileMatched": True,
    }
