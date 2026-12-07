"""Exact arithmetic for cost exponents.

A cost is written as a base-2 exponent ("bits"): cost = 2^bits. Exponents are exact rationals
(`fractions.Fraction`) wherever the underlying formula is rational (n/2, n/3, 2n/5, s - L).
The few irrational constants (log2 of pi/4 and of three square roots) are computed with the
`decimal` module at 50 significant digits and then fixed to 12 decimal places, so every host
gets the same rational value: nothing depends on a platform's floating-point library.
"""

from __future__ import annotations

import re
from decimal import ROUND_HALF_EVEN, Context, Decimal, localcontext
from fractions import Fraction

# pi to 50 significant digits (the tests compare it with math.pi).
PI_50 = "3.1415926535897932384626433832795028841971693993751"
CONSTANT_DIGITS = 12

_RATIONAL = re.compile(r"-?(0|[1-9][0-9]*)(/[1-9][0-9]*)?")
_DECIMAL = re.compile(r"-?(0|[1-9][0-9]*)(\.[0-9]+)?")
_COUNT = re.compile(r"0|[1-9][0-9]{0,8}")


class ExactError(ValueError):
    pass


def parse(text: object) -> Fraction:
    """Parse "p", "p/q" or a plain decimal; anything else is refused (no exponents, no spaces)."""
    if not isinstance(text, str) or len(text) > 64 or not (_RATIONAL.fullmatch(text) or _DECIMAL.fullmatch(text)):
        raise ExactError(f"NOT_EXACT_NUMBER:{str(text)[:80]!r}")
    return Fraction(text)


def count(text: object, low: int = 0, high: int = 1 << 20) -> int:
    """Parse a count: a string of plain decimal digits within [low, high]; nothing else is a count.

    `int()` is deliberately not used on parameters: it accepts booleans, signs, spaces and
    underscores, none of which a parameter file may contain.
    """
    if not isinstance(text, str) or _COUNT.fullmatch(text) is None:
        raise ExactError(f"NOT_A_COUNT:{str(text)[:80]!r}")
    value = int(text)
    if not low <= value <= high:
        raise ExactError(f"COUNT_OUT_OF_RANGE:{text}")
    return value


def _log2_ratio(numerator: Decimal, denominator: Decimal, halve: bool) -> Fraction:
    """log2(numerator/denominator), optionally halved, fixed to CONSTANT_DIGITS places.

    Everything, the division included, runs in an explicit 50-digit context with a fixed
    rounding mode, so the value does not depend on the decimal context of the caller.
    """
    with localcontext(Context(prec=50, rounding=ROUND_HALF_EVEN)):
        value = (numerator / denominator).ln() / Decimal(2).ln()
        if halve:
            value = value / 2
        fixed = value.quantize(Decimal(1).scaleb(-CONSTANT_DIGITS))
    return Fraction(str(fixed))


def _half_log2(numerator: int, denominator: int) -> Fraction:
    """log2(sqrt(numerator/denominator)), fixed to CONSTANT_DIGITS places."""
    return _log2_ratio(Decimal(numerator), Decimal(denominator), halve=True)


# log2(pi/4): Grover's iteration count for one marked item among N is about (pi/4) sqrt(N).
LOG2_PI_OVER_4 = _log2_ratio(Decimal(PI_50), Decimal(4), halve=False)
# Exponent constants of the Core-SVP methodology (cost of one SVP call in block size b is 2^(c b)):
# classical sieving, quantum sieving, and the geometric floor the designers call "paranoid".
CORE_SVP_CLASSICAL = _half_log2(3, 2)
CORE_SVP_QUANTUM = _half_log2(13, 9)
CORE_SVP_FLOOR = _half_log2(4, 3)


def _split_repeat_crossover() -> Fraction:
    """1 - exp(-pi^2 / 4), fixed to 6 places.

    Repeating a run of 2^D iterations over the whole space R times succeeds with probability
    about 1 - exp(-4 R 2^(2D) / 2^n). Spending the work of the split strategy,
    R 2^D = (pi/4)^2 2^n / 2^D, makes the exponent pi^2 / 4: below this success probability
    repeating is the cheaper strategy, above it splitting is.
    """
    with localcontext(Context(prec=50, rounding=ROUND_HALF_EVEN)):
        pi = Decimal(PI_50)
        fixed = (1 - (-(pi * pi) / 4).exp()).quantize(Decimal(1).scaleb(-6))
    return Fraction(str(fixed))


SPLIT_REPEAT_EQUAL_WORK_PROBABILITY = _split_repeat_crossover()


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
