"""Strict JSON admission into a number-free value model (mirror of crates/lab-core/src/json.rs).

Admitted values use plain Python types: None, bool, str, list and dict (member order kept).
Codes: TOO_LARGE, BOM_NOT_ALLOWED, INVALID_UTF8, JSON_SYNTAX, LONE_SURROGATE, NESTING_TOO_DEEP,
DUPLICATE_MEMBER, NUMBER_NOT_ALLOWED. A document with exactly one violation gets the same code
as in Rust; documents with several syntax-level violations are refused by both, possibly with
different codes (docs/ARTIFACT-CONTRACT.md).
"""

from __future__ import annotations

import json
from typing import Any

MAX_DEPTH = 64
DEFAULT_MAX_BYTES = 8 * 1024 * 1024


class AdmissionError(Exception):
    """A document was not admitted."""

    def __init__(self, code: str, pointer: str | None = None) -> None:
        super().__init__(code if pointer is None else f"{code} at {pointer!r}")
        self.code = code
        self.pointer = pointer


class _Number:
    __slots__ = ()


_NUMBER = _Number()


class _Obj(list):  # type: ignore[type-arg]
    """An object as parsed: a list of (name, value) pairs, duplicates included."""


def _reject_constant(_name: str) -> Any:
    raise ValueError("NaN and Infinity are not JSON")


def push_token(pointer: str, token: str) -> str:
    """Append one RFC 6901 reference token."""
    return pointer + "/" + token.replace("~", "~0").replace("/", "~1")


def _has_lone_surrogate(s: str) -> bool:
    return any(0xD800 <= ord(c) <= 0xDFFF for c in s)


def _check_surrogates(raw: Any, pointer: str) -> None:
    # An explicit stack, not recursion: this pass runs before the depth check, so it must handle any
    # nesting the parser accepted. Same order as a recursive walk: document order, each member name
    # before its value, so the first violation keeps the same pointer.
    stack: list[tuple[bool, Any, str]] = [(False, raw, pointer)]
    while stack:
        is_name, node, p = stack.pop()
        if is_name or isinstance(node, str):
            if _has_lone_surrogate(node):
                raise AdmissionError("LONE_SURROGATE", p)
        elif isinstance(node, _Obj):
            for k, v in reversed(node):
                q = push_token(p, k)
                stack.append((False, v, q))
                stack.append((True, k, q))
        elif isinstance(node, list):
            for i in range(len(node) - 1, -1, -1):
                stack.append((False, node[i], push_token(p, str(i))))


def _check_depth(raw: Any, depth: int, pointer: str) -> None:
    if depth > MAX_DEPTH:
        raise AdmissionError("NESTING_TOO_DEEP", pointer)
    if isinstance(raw, _Obj):
        for k, v in raw:
            _check_depth(v, depth + 1, push_token(pointer, k))
    elif isinstance(raw, list):
        for i, v in enumerate(raw):
            _check_depth(v, depth + 1, push_token(pointer, str(i)))


def _convert(raw: Any, pointer: str) -> Any:
    if raw is _NUMBER:
        raise AdmissionError("NUMBER_NOT_ALLOWED", pointer)
    if isinstance(raw, _Obj):
        out: dict[str, Any] = {}
        for k, v in raw:
            p = push_token(pointer, k)
            if k in out:
                raise AdmissionError("DUPLICATE_MEMBER", p)
            out[k] = _convert(v, p)
        return out
    if isinstance(raw, list):
        return [_convert(v, push_token(pointer, str(i))) for i, v in enumerate(raw)]
    return raw


def admit(data: bytes, max_bytes: int = DEFAULT_MAX_BYTES) -> Any:
    """Admit a document under the rules of the module documentation."""
    if len(data) > max_bytes:
        raise AdmissionError("TOO_LARGE")
    if data.startswith(b"\xef\xbb\xbf"):
        raise AdmissionError("BOM_NOT_ALLOWED")
    try:
        text = data.decode("utf-8", "strict")
    except UnicodeDecodeError:
        raise AdmissionError("INVALID_UTF8") from None
    try:
        raw = json.loads(
            text,
            object_pairs_hook=_Obj,
            parse_int=lambda _s: _NUMBER,
            parse_float=lambda _s: _NUMBER,
            parse_constant=_reject_constant,
        )
    except RecursionError:
        raise AdmissionError("NESTING_TOO_DEEP") from None
    except ValueError:
        raise AdmissionError("JSON_SYNTAX") from None
    _check_surrogates(raw, "")
    _check_depth(raw, 0, "")
    return _convert(raw, "")


def admit_file(path: str, max_bytes: int = DEFAULT_MAX_BYTES) -> Any:
    # At most one byte past the limit is read, so an oversized file is refused without being read whole.
    with open(path, "rb") as fh:
        data = fh.read(max_bytes + 1)
    return admit(data, max_bytes)
