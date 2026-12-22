"""Solidity source text, read without compiling or running it: comments, import statements, import paths.

A comment is not always inert: one can carry an instruction to the compiler (a memory-safety annotation before an
assembly block, say). Nothing here says that two texts compile to the same code.

Used for two questions only. Whether two versions of a file differ in comments and spacing alone (which still changes
the compiler's metadata, and so the deployed code's hash: such an edit is reported, never excused). And which files a
pinned source imports, so that an inventory that omits one can be called incomplete.
"""

from __future__ import annotations

import posixpath
import re
from collections.abc import Mapping

_IMPORT = re.compile(r"\bimport\b\s*(?:[^\"';]*?\bfrom\b\s*)?([\"'])([^\"'\n]+)\1")
_SPACE = re.compile(r"\s+")


def _segments(text: str) -> list[tuple[str, str]]:
    """The text as ("code", ...) and ("string", ...) pieces, comments left out. A block comment leaves one space, so
    the tokens on either side of it stay apart; a line comment leaves its line break."""
    out: list[tuple[str, str]] = []
    code: list[str] = []
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if c == "/" and nxt == "/":
            # a line comment ends at a line feed or a carriage return, whichever comes first
            ends = [e for e in (text.find("\n", i), text.find("\r", i)) if e != -1]
            i = min(ends) if ends else n
        elif c == "/" and nxt == "*":
            end = text.find("*/", i + 2)
            i = n if end == -1 else end + 2
            code.append(" ")
        elif c in "\"'":
            j = i + 1
            while j < n and text[j] != c and text[j] not in "\n\r":
                j += 2 if text[j] == "\\" else 1
            j = min(j + 1, n)
            out.append(("code", "".join(code)))
            out.append(("string", text[i:j]))
            code = []
            i = j
        else:
            code.append(c)
            i += 1
    out.append(("code", "".join(code)))
    return out


def strip_comments(text: str) -> str:
    """The source with its comments removed; string literals are kept as written."""
    return "".join(piece for _, piece in _segments(text))


def code_text(text: str) -> str:
    """The source with comments removed and every run of spacing outside a string literal read as one space. Two
    texts with the same code text have the same tokens; the converse is not claimed (spacing between two operators is
    kept as a difference)."""
    return "".join(piece if kind == "string" else _SPACE.sub(" ", piece) for kind, piece in _segments(text)).strip()


def imports(text: str) -> list[str]:
    """The path of every import statement, in order. Comments are not read."""
    return [m.group(2) for m in _IMPORT.finditer(strip_comments(text))]


def resolve(importer: str, spec: str, remappings: Mapping[str, str]) -> str | None:
    """Where an import leads: beside the importer for a relative path, or through the longest remapping prefix. None
    when neither applies or the path leaves the repository."""
    if spec.startswith(("./", "../")):
        path = posixpath.normpath(posixpath.join(posixpath.dirname(importer), spec))
        return None if path.startswith("..") or path == "." else path
    for prefix in sorted(remappings, key=len, reverse=True):
        if spec.startswith(prefix):
            return posixpath.normpath(remappings[prefix] + spec[len(prefix) :])
    return None
