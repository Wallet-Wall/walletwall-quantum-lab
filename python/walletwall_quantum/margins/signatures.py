"""How the few-time component of SLH-DSA depends on the number of signatures a key has issued.

An SLH-DSA signature signs k values of a bits each with one of 2^h few-time (FORS) keys, chosen
by the message digest. Each signature reveals one secret value in each of the k sets of that key.
A digest whose key and whose k values have all been revealed by earlier signatures can be signed
by anyone who saw them. In the model used by published parameter-search tools (a digest that
behaves like a random function) the probability that one fresh digest is of that kind, after q
signatures, is

    epsilon(q) = sum over g of P(G = g) * (1 - (1 - 2^-a)^g)^k

where G is the number of earlier signatures that used the same few-time key. Two readings of G
are computed here:

- `binomial`: G is Binomial(q, 2^-h), which is exact for the model at an integer q;
- `poisson`: G is Poisson with mean 2^x / 2^h, which is what the published tools compute and is
  defined at a fractional x = log2(q).

Arithmetic is done with the `decimal` module in one explicit context, so every host computes the
same digits; no platform floating point is involved. Sums run outward from the largest weight and
stop when a geometric bound on the remaining weights is below 10^-40 of the partial sum of
terms, not of the weights, which can be far larger (`_TAIL`), and the weights
are normalized by their own sum, so no factorial, exponential or logarithm of a large number is
ever formed. The exact rational versions (`exact_binomial`, `enumerate_exact`, `conditional`) are
for sizes small enough to check the decimal code against.
"""

from __future__ import annotations

import hashlib
from decimal import ROUND_HALF_EVEN, Context, Decimal
from fractions import Fraction
from itertools import product
from typing import Any

PRECISION = 60
CTX = Context(prec=PRECISION, rounding=ROUND_HALF_EVEN, Emin=-999999999, Emax=999999999)
_TAIL = Decimal(1).scaleb(-40)
_ONE = Decimal(1)
_LN2 = CTX.ln(Decimal(2))
# The largest mean number of signatures per few-time key the sums accept. Beyond it the window of
# terms grows past what a bounded run should spend; such a count is refused, never approximated.
MAX_LOG2_MEAN = 26
BITS_DIGITS = 4
LABEL = b"walletwall.quantum-lab/ql04/few-time-validation/"


class SignatureModelError(ValueError):
    pass


def _check(h: int, a: int, k: int) -> None:
    # 1 - 2^-a must be exact in the context: 2^-a has a significant digits, far inside 60 for a <= 48.
    if not (0 <= h <= 128 and 1 <= a <= 48 and 1 <= k <= 256):
        raise SignatureModelError(f"PARAMETERS_OUT_OF_RANGE:h={h},a={a},k={k}")


def _tail(weight: Decimal, ratio: Decimal) -> Decimal:
    """A bound on the weights beyond `weight` when each next ratio is at most `ratio` < 1."""
    return CTX.divide(CTX.multiply(weight, ratio), CTX.subtract(_ONE, ratio))


def _expectation(start: int, up_ratio: Any, last: int | None, a: int, k: int) -> Decimal:
    """E[(1 - u^G)^k] for weights given by their ratio w(g+1)/w(g) = up_ratio(g), from the mode.

    `start` is a point of largest weight and `last` the largest value G can take (None: no bound).
    The weights are relative (w(start) = 1) and the result divides by their sum.
    """
    c = CTX
    u = c.subtract(Decimal(1), c.power(Decimal(2), -a))

    def covered(power: Decimal) -> Decimal:
        return c.power(c.subtract(Decimal(1), power), k)

    u_start = c.power(u, start)
    weight_sum = Decimal(1)
    numerator = covered(u_start)
    # Upward from the mode.
    w, power, g = Decimal(1), u_start, start
    while last is None or g < last:
        ratio = up_ratio(g)
        w = c.multiply(w, ratio)
        power = c.multiply(power, u)
        g += 1
        weight_sum = c.add(weight_sum, w)
        numerator = c.add(numerator, c.multiply(w, covered(power)))
        # Past the mode the ratio only falls, so what is left is below w * ratio / (1 - ratio).
        if ratio < _ONE and _tail(w, ratio) <= c.multiply(_TAIL, numerator):
            break
    # Downward from the mode; the coverage factor falls as well, so the same bound holds.
    w, power, g = Decimal(1), u_start, start
    while g > 0:
        ratio = c.divide(Decimal(1), up_ratio(g - 1))
        w = c.multiply(w, ratio)
        power = c.divide(power, u)
        g -= 1
        weight_sum = c.add(weight_sum, w)
        numerator = c.add(numerator, c.multiply(w, covered(power)))
        if ratio < _ONE and _tail(w, ratio) <= c.multiply(_TAIL, numerator):
            break
    return c.divide(numerator, weight_sum)


def binomial(h: int, a: int, k: int, q: int) -> Decimal:
    """epsilon(q) with G ~ Binomial(q, 2^-h); q is an exact count of signatures."""
    _check(h, a, k)
    if q < 0:
        raise SignatureModelError("NEGATIVE_SIGNATURE_COUNT")
    if q == 0:
        return Decimal(0)
    if q.bit_length() - 1 - h > MAX_LOG2_MEAN:
        raise SignatureModelError(f"MEAN_OUT_OF_RANGE:q=2^{q.bit_length() - 1},h={h}")
    odds = Decimal((1 << h) - 1) if h > 0 else None
    if odds is None:
        # One few-time key: every signature lands on it.
        u = CTX.subtract(Decimal(1), CTX.power(Decimal(2), -a))
        return CTX.power(CTX.subtract(Decimal(1), CTX.power(u, q)), k)
    mode = min(q, (q + 1) >> h)

    def up(g: int) -> Decimal:
        return CTX.divide(Decimal(q - g), CTX.multiply(Decimal(g + 1), odds))

    return _expectation(mode, up, q, a, k)


def poisson(h: int, a: int, k: int, log2_q_hundredths: int) -> Decimal:
    """epsilon with G ~ Poisson(2^(x - h)), x = log2_q_hundredths / 100 (the published tools' form)."""
    _check(h, a, k)
    exponent = log2_q_hundredths - 100 * h
    if exponent > 100 * MAX_LOG2_MEAN:
        raise SignatureModelError(f"MEAN_OUT_OF_RANGE:x={log2_q_hundredths}/100,h={h}")
    mean = CTX.power(Decimal(2), CTX.divide(Decimal(exponent), Decimal(100)))
    mode = int(mean.to_integral_value(rounding="ROUND_FLOOR"))

    def up(g: int) -> Decimal:
        return CTX.divide(mean, Decimal(g + 1))

    return _expectation(mode, up, None, a, k)


def bits(epsilon: Decimal) -> Decimal:
    """-log2(epsilon), unrounded; epsilon must be positive."""
    if epsilon <= 0:
        raise SignatureModelError("NO_EXPONENT_FOR_ZERO")
    return CTX.minus(CTX.divide(CTX.ln(epsilon), _LN2))


def fixed(value: Decimal, digits: int = BITS_DIGITS) -> str:
    """Plain decimal text at `digits` places, half to even, zeros trimmed (never an exponent)."""
    q = value.quantize(Decimal(1).scaleb(-digits), rounding=ROUND_HALF_EVEN, context=CTX)
    text = format(q, "f")
    if "." in text:
        text = text.rstrip("0").rstrip(".")
    return "0" if text in ("-0", "") else text


def threshold_hundredths(h: int, a: int, k: int, level: int) -> int | None:
    """The largest x, in hundredths, with -log2(epsilon_poisson(x)) >= level; None if x = 0 fails.

    The exponent falls as x grows, so the scan climbs by whole units and then by halving. The
    answer is exact for the 60-digit arithmetic: every candidate is evaluated, none interpolated.
    """
    target = Decimal(level)

    def holds(x: int) -> bool:
        return bits(poisson(h, a, k, x)) >= target

    if not holds(0):
        return None
    low = 0
    limit = 100 * (h + MAX_LOG2_MEAN)
    while low + 100 <= limit and holds(low + 100):
        low += 100
    if low + 100 > limit:
        raise SignatureModelError(f"THRESHOLD_OUT_OF_RANGE:level={level}")
    high = low + 100  # holds(low) and not holds(high)
    while high - low > 1:
        mid = (low + high) // 2
        if holds(mid):
            low = mid
        else:
            high = mid
    return low


def published_rounding(h: int, a: int, k: int, level: int) -> int:
    """The value the cited tool prints for `sigs at level`, in hundredths, for a level it can reach.

    Three conditions bound the equivalence. The tool prints 0 when the level fails at one
    signature, and so does this function. The tool caps its level at the set's target, so a
    level above the target prints 0 there and is not comparable. The tool works in binary
    floating point and stops its sum at 2^-20 of it, so a point within that of a rounding
    boundary could print the neighbouring hundredth.

    The tool counts whole units while the level holds, then hundredths f while it holds at
    units + f/100 + 0.005. With a falling exponent that is the number of half-hundredth points
    passed, so it is evaluated here on a grid of thousandths: 2^(x/1000) needs its own entry.
    """
    target = Decimal(level)

    def holds_thousandths(x: int) -> bool:
        exponent = x - 1000 * h
        mean = CTX.power(Decimal(2), CTX.divide(Decimal(exponent), Decimal(1000)))
        mode = int(mean.to_integral_value(rounding="ROUND_FLOOR"))
        eps = _expectation(mode, lambda g: CTX.divide(mean, Decimal(g + 1)), None, a, k)
        return bits(eps) >= target

    base = threshold_hundredths(h, a, k, level)
    if base is None:
        return 0
    # The exponent falls as x grows, so every half-hundredth point below `base` holds and every
    # one above base + 1/2 fails: only the point at base + 1/2 hundredth is left to evaluate.
    return base + 1 if holds_thousandths(10 * base + 5) else base


# ---- exact rational versions, for sizes small enough to enumerate ---------------------------


def exact_binomial(h: int, a: int, k: int, q: int) -> Fraction:
    """The same expectation in exact rational arithmetic (small q only)."""
    _check(h, a, k)
    if q > 4096:
        raise SignatureModelError("EXACT_FORM_IS_FOR_SMALL_COUNTS")
    p = Fraction(1, 1 << h)
    u = 1 - Fraction(1, 1 << a)
    if h == 0:
        return Fraction((1 - u**q) ** k)
    total = Fraction(0)
    weight = (1 - p) ** q
    for g in range(q + 1):
        total += weight * (1 - u**g) ** k
        if g < q:
            weight = weight * (q - g) / (g + 1) * p / (1 - p)
    return total


def conditional(h: int, a: int, k: int, signatures: list[tuple[int, tuple[int, ...]]]) -> Fraction:
    """P(a fresh uniform digest is covered | these signatures): mean over keys of prod |revealed|/t."""
    t = 1 << a
    revealed: dict[int, list[set[int]]] = {}
    for leaf, values in signatures:
        sets = revealed.setdefault(leaf, [set() for _ in range(k)])
        for j, v in enumerate(values):
            sets[j].add(v)
    total = Fraction(0)
    for sets in revealed.values():
        term = Fraction(1)
        for s in sets:
            term *= Fraction(len(s), t)
        total += term
    return total / (1 << h)


def enumerate_exact(h: int, a: int, k: int, q: int) -> Fraction:
    """epsilon(q) by listing every possible sequence of q digests (tiny sizes only)."""
    space = (1 << h) * (1 << (a * k))
    if space**q > 1 << 22:
        raise SignatureModelError("ENUMERATION_TOO_LARGE")
    digests = [(leaf, values) for leaf in range(1 << h) for values in product(range(1 << a), repeat=k)]
    total = Fraction(0)
    for sequence in product(digests, repeat=q):
        total += conditional(h, a, k, list(sequence))
    return Fraction(total, space**q)


def _stream(h: int, a: int, k: int, q: int, trial: int) -> bytes:
    """SHAKE256(label || parameters): four bytes for every key index and value of q digests."""
    text = LABEL + f"h={h}/a={a}/k={k}/q={q}/trial={trial}/".encode("ascii")
    return hashlib.shake_256(text).digest(q * 4 * (1 + k))


def sample(h: int, a: int, k: int, q: int, trial: int) -> Fraction:
    """One trial: q synthetic digests from a labelled SHAKE256 stream, then the exact conditional."""
    if h > 30 or a > 30:
        raise SignatureModelError("SAMPLE_SIZES_ARE_TOY_SIZES")
    data = _stream(h, a, k, q, trial)
    words = [int.from_bytes(data[i : i + 4], "big") for i in range(0, len(data), 4)]
    signatures = []
    for i in range(q):
        row = words[i * (1 + k) : (i + 1) * (1 + k)]
        # Sizes are powers of two, so the top bits of a 32-bit word are uniform without rejection.
        leaf = row[0] >> (32 - h) if h else 0
        signatures.append((leaf, tuple(w >> (32 - a) for w in row[1:])))
    return conditional(h, a, k, signatures)
