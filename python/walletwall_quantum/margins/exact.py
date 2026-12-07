"""Exact arithmetic for cost exponents.

A cost is written as a base-2 exponent ("bits"): cost = 2^bits. Exponents are exact rationals
(`fractions.Fraction`) wherever the underlying formula is rational (n/2, n/3, 2n/5, s - L).
The few irrational constants (log2 of pi/4 and of three square roots) are computed with the
`decimal` module at 50 significant digits and then fixed to 12 decimal places, so every host
gets the same rational value: nothing depends on a platform's floating-point library.
"""

from __future__ import annotations

import re
from decimal import Decimal, localcontext
from fractions import Fraction

# pi to 50 significant digits (the tests compare it with math.pi).
PI_50 = "3.1415926535897932384626433832795028841971693993751"
CONSTANT_DIGITS = 12

_RATIONAL = re.compile(r"-?(0|[1-9][0-9]*)(/[1-9][0-9]*)?")
_DECIMAL = re.compile(r"-?(0|[1-9][0-9]*)(\.[0-9]+)?")


class ExactError(ValueError):
    pass


def parse(text: str) -> Fraction:
    """Parse "p", "p/q" or a plain decimal; anything else is refused (no exponents, no spaces)."""
    if not isinstance(text, str) or not (_RATIONAL.fullmatch(text) or _DECIMAL.fullmatch(text)):
        raise ExactError(f"NOT_EXACT_NUMBER:{text!r}")
    return Fraction(text)


def _log2_decimal(x: Decimal) -> Fraction:
    with localcontext() as ctx:
        ctx.prec = 50
        value = x.ln() / Decimal(2).ln()
        fixed = value.quantize(Decimal(1).scaleb(-CONSTANT_DIGITS))
    return Fraction(str(fixed))


def _half_log2(numerator: int, denominator: int) -> Fraction:
    """log2(sqrt(numerator/denominator)), fixed to CONSTANT_DIGITS places."""
    with localcontext() as ctx:
        ctx.prec = 50
        value = (Decimal(numerator) / Decimal(denominator)).ln() / Decimal(2).ln() / 2
        fixed = value.quantize(Decimal(1).scaleb(-CONSTANT_DIGITS))
    return Fraction(str(fixed))


# log2(pi/4): Grover's iteration count for one marked item among N is about (pi/4) sqrt(N).
LOG2_PI_OVER_4 = _log2_decimal(Decimal(PI_50) / 4)
# Exponent constants of the Core-SVP methodology (cost of one SVP call in block size b is 2^(c b)):
# classical sieving, quantum sieving, and the geometric floor the designers call "paranoid".
CORE_SVP_CLASSICAL = _half_log2(3, 2)
CORE_SVP_QUANTUM = _half_log2(13, 9)
CORE_SVP_FLOOR = _half_log2(4, 3)


def fmt(x: Fraction | int, digits: int = 4) -> str:
    """Decimal text of an exact rational, rounded half to even at `digits` places, zeros trimmed."""
    q = Fraction(x)
    scaled = round(q * 10**digits)  # Fraction.__round__ rounds half to even and returns an int
    sign = "-" if scaled < 0 else ""
    whole, frac = divmod(abs(scaled), 10**digits)
    if digits == 0 or frac == 0:
        return f"{sign}{whole}"
    return f"{sign}{whole}.{str(frac).rjust(digits, '0').rstrip('0')}"


def ratio(x: Fraction) -> str:
    """The exact value as "p" or "p/q" (lowest terms)."""
    return str(x.numerator) if x.denominator == 1 else f"{x.numerator}/{x.denominator}"
