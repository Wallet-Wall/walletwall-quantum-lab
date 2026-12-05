"""JCS-WW canonical text (mirror of crates/lab-core/src/jcs.rs).

RFC 8785 with every JSON number refused (WWIP 0.1 section 3.4): strings escaped exactly as
ECMAScript JSON.stringify escapes them, members ordered by UTF-16 code units, nesting at most 64,
unpaired surrogates refused.
"""

from __future__ import annotations

import json
from typing import Any

MAX_DEPTH = 64


class CanonError(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def _has_lone_surrogate(s: str) -> bool:
    return any(0xD800 <= ord(c) <= 0xDFFF for c in s)


def _string(s: str) -> str:
    if _has_lone_surrogate(s):
        raise CanonError("LONE_SURROGATE")
    # Python's encoder escapes '"', '\\', \b \f \n \r \t and other C0 controls as lower-case
    # \u00xx, and nothing else when ensure_ascii is False: the QuoteJSONString rules.
    return json.dumps(s, ensure_ascii=False)


def _utf16_key(s: str) -> bytes:
    return s.encode("utf-16-be")


def _ser(v: Any, depth: int, out: list[str]) -> None:
    if depth > MAX_DEPTH:
        raise CanonError("TOO_DEEP")
    if v is None:
        out.append("null")
    elif v is True:
        out.append("true")
    elif v is False:
        out.append("false")
    elif isinstance(v, str):
        out.append(_string(v))
    elif isinstance(v, (list, tuple)):
        out.append("[")
        for i, item in enumerate(v):
            if i:
                out.append(",")
            _ser(item, depth + 1, out)
        out.append("]")
    elif isinstance(v, dict):
        keys = list(v.keys())
        for k in keys:
            if not isinstance(k, str):
                raise CanonError("NON_STRING_KEY")
            if _has_lone_surrogate(k):
                raise CanonError("LONE_SURROGATE")
        out.append("{")
        for i, k in enumerate(sorted(keys, key=_utf16_key)):
            if i:
                out.append(",")
            out.append(_string(k))
            out.append(":")
            _ser(v[k], depth + 1, out)
        out.append("}")
    elif isinstance(v, (int, float)):
        raise CanonError("NUMBER")
    else:
        raise CanonError("TYPE")


def canonicalize(value: Any) -> str:
    out: list[str] = []
    _ser(value, 0, out)
    return "".join(out)
