"""Key admission 01: ML-DSA public-key encodings and the exact cost, on honest keys, of the published
coefficient-count admission rule.

Encodings use dilithium-py's own packing (FIPS 204 Algorithms 22 and 23). Nothing here generates, signs or
verifies; the analysis is exact rational arithmetic under a stated model. The rule is taken as published; whether
it is sufficient is not evaluated here.
"""

from __future__ import annotations

import math
from collections.abc import Sequence
from dataclasses import dataclass
from fractions import Fraction
from math import comb
from typing import Any

Q = 8380417
D = 13
N = 256
HALF = (Q - 1) // 2


@dataclass(frozen=True)
class Param:
    """FIPS 204 Table 1 and the byte sizes of Table 2."""

    name: str
    k: int
    ell: int
    eta: int
    tau: int
    gamma1: int
    gamma2: int
    omega: int
    ctilde_bytes: int
    pk_bytes: int
    sk_bytes: int
    sig_bytes: int


PARAMS = {
    "ML-DSA-44": Param("ML-DSA-44", 4, 4, 2, 39, 1 << 17, (Q - 1) // 88, 80, 32, 1312, 2560, 2420),
    "ML-DSA-65": Param("ML-DSA-65", 6, 5, 4, 49, 1 << 19, (Q - 1) // 32, 55, 48, 1952, 4032, 3309),
    "ML-DSA-87": Param("ML-DSA-87", 8, 7, 2, 60, 1 << 19, (Q - 1) // 32, 75, 64, 2592, 4896, 4627),
}

Rows = list[list[int]]


def _ml_dsa(param: str) -> Any:
    from dilithium_py.ml_dsa import ML_DSA_44, ML_DSA_65, ML_DSA_87

    return {"ML-DSA-44": ML_DSA_44, "ML-DSA-65": ML_DSA_65, "ML-DSA-87": ML_DSA_87}[param]


def centred(v: int) -> int:
    """The centred representative of v * 2^d mod q, in (-(q-1)/2, (q-1)/2]."""
    x = (v << D) % Q
    return x - Q if x > HALF else x


def public_key(param: str, rho: bytes, rows: Sequence[Sequence[int]]) -> bytes:
    """pkEncode(rho, t1) (FIPS 204 Algorithm 22)."""
    p, o = PARAMS[param], _ml_dsa(param)
    if len(rho) != 32:
        raise ValueError("rho must be 32 bytes")
    if len(rows) != p.k or any(len(r) != N or any(not 0 <= c <= 1023 for c in r) for r in rows):
        raise ValueError(f"t1 must be {p.k} rows of {N} integers in [0, 1023]")
    return bytes(o._pack_pk(bytes(rho), o.M.vector([o.R(list(r)) for r in rows])))


def t1_rows(param: str, pk: bytes) -> Rows:
    """pkDecode's t1 (FIPS 204 Algorithm 23), one list of 256 coefficients per polynomial."""
    if len(pk) != PARAMS[param].pk_bytes:
        raise ValueError(f"an {param} public key is {PARAMS[param].pk_bytes} bytes")
    _, t1 = _ml_dsa(param)._unpack_pk(bytes(pk))
    return [list(p.coeffs) for row in t1._data for p in row]


# ---------------------------------------------------------------- coefficient statistics and the published count rule


def window_counts(rows: Sequence[Sequence[int]], low: int, high: int) -> list[int]:
    """Per polynomial, how many t1 coefficients lie in [low, high]."""
    return [sum(1 for c in r if low <= c <= high) for r in rows]


@dataclass(frozen=True)
class CountRule:
    """Admit a key when at least ``total_min`` of its t1 coefficients lie in [low, high]. A documented
    degenerate-class filter, not a validity test."""

    low: int
    high: int
    total_min: int

    def admits(self, rows: Sequence[Sequence[int]]) -> bool:
        return sum(window_counts(rows, self.low, self.high)) >= self.total_min


def t1_mass(v: int) -> int:
    """How many t in [0, q-1] Power2Round maps to high part v: 4097 for 0 (t in [0, 4096]), 4096 for 1023
    (t in [q - 4096, q - 1]) and 8192 for every other value (t in [8192 v - 4095, 8192 v + 4096])."""
    if not 0 <= v <= 1023:
        raise ValueError("t1 coefficients lie in [0, 1023]")
    return 4097 if v == 0 else 4096 if v == 1023 else 8192


def window_probability(low: int, high: int) -> Fraction:
    """P(low <= t1 <= high) when t is uniform modulo q (the model under which honest keys are analysed)."""
    return Fraction(sum(t1_mass(v) for v in range(low, high + 1)), Q)


def large_window(param: str) -> tuple[int, int]:
    """The t1 values v with abs(centred(v)) > gamma2, which form one interval [low, high]: the coefficients a
    count filter of the documented form "abs(2^d t1 mod+- q) > gamma2" counts."""
    g = PARAMS[param].gamma2
    large = [v for v in range(1024) if abs(centred(v)) > g]
    low, high = large[0], large[-1]
    if large != list(range(low, high + 1)):
        raise AssertionError("the large values do not form one interval")
    return low, high


def published_count_rule(param: str) -> CountRule:
    """The rule a public report proposes: at least K*N/4 coefficients whose centred value abs(2^d t1 mod+- q)
    exceeds gamma2 (sources: research/SOURCES.md, key admission 01)."""
    low, high = large_window(param)
    return CountRule(low, high, PARAMS[param].k * N // 4)


def binomial_below(n: int, p: Fraction, k: int) -> Fraction:
    """P(X < k) for X ~ Binomial(n, p), exactly: the sum of comb(n, c) a^c (b - a)^(n - c) over c < k, for p = a/b,
    divided by b^n."""
    a, b = p.numerator, p.denominator
    if not 0 <= a <= b:
        raise ValueError("a probability lies in [0, 1]")
    return Fraction(sum(comb(n, c) * a**c * (b - a) ** (n - c) for c in range(max(0, min(k, n + 1)))), b**n)


def count_rule_refusal(param: str) -> Fraction:
    """Exact probability that the published rule refuses a key whose t coefficients are independent and uniform
    modulo q: the model under which honest keys are analysed (an assumption, stated with every result)."""
    rule = published_count_rule(param)
    return binomial_below(PARAMS[param].k * N, window_probability(rule.low, rule.high), rule.total_min)


def _log2_int(x: int) -> float:
    shift = max(x.bit_length() - 64, 0)
    return math.log2(x >> shift) + shift


def log2_text(f: Fraction) -> str:
    """log2 of a non-negative rational with three decimals, computed without overflowing a float."""
    if f < 0:
        raise ValueError("a probability is not negative")
    if f == 0:
        return "-inf"
    return f"{_log2_int(f.numerator) - _log2_int(f.denominator):.3f}"
