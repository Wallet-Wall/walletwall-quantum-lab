"""Grover search: exact success probability, and what a depth limit does to its cost.

Two layers are kept apart:

- small search spaces, where the closed form sin^2((2k+1) theta) is compared with an explicit
  simulation of the amplitudes (a check of the formula, nothing more);
- symbolic exponents for cryptographic sizes, where only the formula is evaluated. The second
  layer never simulates anything and is never an extrapolation of the first: it is arithmetic
  on the query-complexity formula.

"Depth" below is counted in Grover iterations (one evaluation of the searched function each).
A real iteration is a deep circuit, so a limit on gate depth allows fewer iterations than the
same number read as an iteration limit. Reading a gate-depth limit as an iteration limit
therefore favours the attacker.
"""

from __future__ import annotations

import math
from fractions import Fraction

from .exact import LOG2_PI_OVER_4

MAX_SIMULATED_SPACE = 1 << 14


class GroverError(ValueError):
    pass


def _theta(space: int, marked: int) -> float:
    if space < 1 or marked < 1 or marked > space:
        raise GroverError("BAD_SEARCH_PROBLEM")
    return math.asin(math.sqrt(marked / space))


def success_probability(space: int, marked: int, iterations: int) -> float:
    """Probability of measuring a marked item after `iterations` Grover iterations (closed form)."""
    if iterations < 0:
        raise GroverError("NEGATIVE_ITERATIONS")
    return math.sin((2 * iterations + 1) * _theta(space, marked)) ** 2


def optimal_iterations(space: int, marked: int = 1) -> int:
    """floor(pi / (4 theta)): the iteration count of Boyer, Brassard, Hoyer and Tapp."""
    return math.floor(math.pi / (4 * _theta(space, marked)))


def simulate(space: int, marked: int, iterations: int) -> float:
    """The same probability from the amplitudes themselves: one real amplitude per item.

    Each iteration flips the sign of the marked amplitudes and then reflects every amplitude
    about the mean. Marked items are the first `marked` indices (the choice does not matter).
    """
    if space > MAX_SIMULATED_SPACE:
        raise GroverError("SPACE_TOO_LARGE_TO_SIMULATE")
    _theta(space, marked)
    if iterations < 0:
        raise GroverError("NEGATIVE_ITERATIONS")
    amplitudes = [1.0 / math.sqrt(space)] * space
    for _ in range(iterations):
        for i in range(marked):
            amplitudes[i] = -amplitudes[i]
        twice_mean = 2.0 * math.fsum(amplitudes) / space
        amplitudes = [twice_mean - a for a in amplitudes]
    return math.fsum(a * a for a in amplitudes[:marked])


def partition_plan(space: int, max_iterations: int) -> dict[str, int | float]:
    """Smallest number of equal parts such that each part's full search fits the iteration limit.

    Each part is searched independently with its optimal iteration count; exactly one part holds
    the single marked item. Returns the plan and its totals for a small, concrete space.
    """
    if space < 1 or max_iterations < 1:
        raise GroverError("BAD_PARTITION_PROBLEM")
    parts = 1
    while True:
        part_size = math.ceil(space / parts)
        k = optimal_iterations(part_size) if part_size > 1 else 0
        if k <= max_iterations:
            break
        parts += 1
    return {
        "parts": parts,
        "partSize": part_size,
        "iterationsPerPart": k,
        "totalIterations": parts * k,
        "successProbability": success_probability(part_size, 1, k) if part_size > 1 else 1.0,
    }


def sequential_log2(n_bits: Fraction | int) -> Fraction:
    """log2 of the iteration count for one marked item among 2^n: n/2 + log2(pi/4)."""
    return Fraction(n_bits) / 2 + LOG2_PI_OVER_4


def repeat_expected_total(space: int, iterations: int) -> float:
    """Expected total iterations when runs of `iterations` over the WHOLE space are repeated.

    Each run finds the single marked item with probability sin^2((2k+1) theta); the expected
    number of runs is its inverse. For k far below the optimum this is about N k / (2k+1)^2,
    that is N / (4k) for large k.
    """
    if iterations < 1:
        raise GroverError("BAD_REPEAT_PROBLEM")
    return iterations / success_probability(space, 1, iterations)


def depth_limited(n_bits: Fraction | int, max_depth_log2: Fraction | int) -> dict[str, Fraction | bool | None]:
    """Cost exponents of searching 2^n items when no machine may run more than 2^D iterations.

    If the unrestricted search fits, one machine runs it. Otherwise two strategies are given:

    - partition: split the space into S parts with (pi/4) sqrt(2^n / S) = 2^D and search every
      part fully. S = (pi/4)^2 2^n / 2^(2D) runs, (pi/4)^2 2^n / 2^D iterations in total, and
      the item is found almost surely.
    - repeat: run 2^D iterations over the whole space and start again until the item is found.
      Each run succeeds with probability about 4 2^(2D) / 2^n, so about 2^n / 2^(2D+2) runs and
      2^n / 2^(D+2) iterations are expected. The small-angle approximation behind this needs the
      limit to be well below the unrestricted depth; it is given when D is at least 2 below it.

    The strategies differ by a constant (about 1.3 bits). What they share is the law: total work
    times allowed depth is about 2^n, so every halving of the depth doubles the work, and the
    advantage over classical search (2^n) is the allowed depth and nothing more. No strategy
    does better than this law by more than a constant (Zalka 1999).
    """
    n = Fraction(n_bits)
    depth = Fraction(max_depth_log2)
    unrestricted = sequential_log2(n)
    if depth >= unrestricted:
        return {
            "fitsOneMachine": True,
            "depthLog2": unrestricted,
            "partitionRunsLog2": Fraction(0),
            "partitionTotalLog2": unrestricted,
            "repeatExpectedRunsLog2": None,
            "repeatExpectedTotalLog2": None,
        }
    small_angle = depth <= unrestricted - 2
    return {
        "fitsOneMachine": False,
        "depthLog2": depth,
        "partitionRunsLog2": n - 2 * depth + 2 * LOG2_PI_OVER_4,
        "partitionTotalLog2": n - depth + 2 * LOG2_PI_OVER_4,
        "repeatExpectedRunsLog2": n - 2 * depth - 2 if small_angle else None,
        "repeatExpectedTotalLog2": n - depth - 2 if small_angle else None,
    }
