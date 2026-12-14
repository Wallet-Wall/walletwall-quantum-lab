"""The laboratory's record convention (the same as evm/src/lib.mjs writeRecord and emc.analysis.record_text), kept here
so that the regression framework imports nothing that needs the crypto-validation oracles."""

from __future__ import annotations

import json
from typing import Any


def number_free(value: Any) -> Any:
    """Every whole number as its decimal string; anything else unchanged. Floating-point numbers are refused."""
    if isinstance(value, bool) or value is None:
        return value
    if isinstance(value, int):
        return str(value)
    if isinstance(value, list | tuple):
        return [number_free(v) for v in value]
    if isinstance(value, dict):
        return {str(k): number_free(v) for k, v in value.items()}
    if isinstance(value, float):
        raise ValueError("no floating-point number may enter a record")
    return value


def record_text(obj: Any) -> str:
    """Number-free, keys sorted, compact, ASCII only, LF-terminated."""
    return json.dumps(number_free(obj), sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n"
