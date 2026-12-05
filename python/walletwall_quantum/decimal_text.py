"""Decimal strings (mirror of crates/lab-core/src/decimal.rs): how quantities are written."""

from __future__ import annotations

import math
import re

_DECIMAL = re.compile(r"-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?")


def fmt(x: float) -> str:
    """Shortest round-trip text of a finite float (Python repr); refuses NaN and infinity."""
    x = float(x)
    if not math.isfinite(x):
        raise ValueError("non-finite values are not recorded")
    if x == 0.0:
        return "0"
    return repr(x)


def fmt_int(n: int) -> str:
    if n < 0:
        raise ValueError("counts are non-negative")
    return str(int(n))


def is_decimal(s: str) -> bool:
    return _DECIMAL.fullmatch(s) is not None


def parse(s: str) -> float:
    if not is_decimal(s):
        raise ValueError("not a decimal string")
    x = float(s)
    if not math.isfinite(x):
        raise ValueError("non-finite")
    return x
