"""Small computational checks of the generic-attack formulas the model uses.

Three checks, all on synthetic strings and toy sizes:

- birthday collisions on a hash truncated to n bits: the number of evaluations until the first
  repeated value, compared with the exact expectation for a random function;
- preimages on a hash truncated to n bits: the number of evaluations until a target value is
  met, compared with the geometric expectation 2^n;
- Grover's closed-form success probability, compared with an explicit amplitude simulation.

The first two check that the hash behaves like the random function the formulas assume, at
sizes where that can be observed (8 to 32 bits); they are not attacks on the full function and
say nothing about sizes that cannot be searched. Inputs are counters under a fixed label, so the
whole experiment is a deterministic function of its parameters.
"""

from __future__ import annotations

import hashlib
import math
from typing import Any

from . import grover

MAX_COLLISION_BITS = 32
MAX_PREIMAGE_BITS = 16
MAX_TRIALS = 512
HARD_MAX_COLLISION_BITS = 40
HARD_MAX_PREIMAGE_BITS = 24
LABEL = b"walletwall.quantum-lab/ql04/validation/"
SUPPORTED = ("sha-512", "shake256")


class ValidationError(ValueError):
    pass


def _base(function: str, experiment: str, n_bits: int, trial: int) -> Any:
    text = LABEL + f"{experiment}/{function}/n={n_bits}/trial={trial}/".encode("ascii")
    if function == "sha-512":
        return hashlib.sha512(text)
    if function == "shake256":
        return hashlib.shake_256(text)
    raise ValidationError(f"UNSUPPORTED_FUNCTION:{function}")


def _truncated(state: Any, function: str, counter: int, n_bits: int) -> int:
    """The first n bits of the hash of label || counter (8 bytes, big-endian)."""
    h = state.copy()
    h.update(counter.to_bytes(8, "big"))
    n_bytes = (n_bits + 7) // 8
    digest = h.digest(n_bytes) if function == "shake256" else h.digest()[:n_bytes]
    return int.from_bytes(digest, "big") >> (8 * n_bytes - n_bits)


def collision_trial(function: str, n_bits: int, trial: int) -> int:
    """Evaluations until the first repeated n-bit value (the repeating evaluation included)."""
    state = _base(function, "collision", n_bits, trial)
    seen: set[int] = set()
    counter = 0
    while True:
        value = _truncated(state, function, counter, n_bits)
        counter += 1
        if value in seen:
            return counter
        seen.add(value)


def preimage_trial(function: str, n_bits: int, trial: int) -> int:
    """Evaluations until an n-bit target is met; the target is the hash of a separate string."""
    target = _truncated(_base(function, "preimage-target", n_bits, trial), function, 0, n_bits)
    state = _base(function, "preimage", n_bits, trial)
    counter = 0
    while True:
        value = _truncated(state, function, counter, n_bits)
        counter += 1
        if value == target:
            return counter


def birthday_moments(space: int) -> tuple[float, float]:
    """Mean and variance of the first-repeat time for uniform draws from `space` values.

    With S(k) = P(no repeat among the first k draws) = prod_{i<k} (1 - i/space):
    E[T] = sum_{k>=0} S(k) and E[T^2] = sum_{k>=0} (2k + 1) S(k). The sums are finite (S vanishes
    beyond `space` draws) and are cut when the terms no longer change the result.
    """
    if space < 1:
        raise ValidationError("BAD_SPACE")
    survive, mean, second = 1.0, 0.0, 0.0
    k = 0
    while survive > 1e-18 and k <= space:
        mean += survive
        second += (2 * k + 1) * survive
        survive *= 1.0 - k / space
        k += 1
    return mean, second - mean * mean


def _summary(samples: list[int], mean: float, variance: float) -> dict[str, float]:
    trials = len(samples)
    observed = math.fsum(samples) / trials
    standard_error = math.sqrt(variance / trials)
    return {"observedMean": observed, "expectedMean": mean, "standardError": standard_error, "z": (observed - mean) / standard_error}


def run_collisions(function: str, n_bits: int, trials: int) -> dict[str, Any]:
    samples = [collision_trial(function, n_bits, t) for t in range(trials)]
    mean, variance = birthday_moments(1 << n_bits)
    return {"samples": samples, **_summary(samples, mean, variance)}


def run_preimages(function: str, n_bits: int, trials: int) -> dict[str, Any]:
    samples = [preimage_trial(function, n_bits, t) for t in range(trials)]
    space = float(1 << n_bits)
    return {"samples": samples, **_summary(samples, space, space * (space - 1.0))}


def grover_agreement(space_bits: list[int], marked_counts: list[int]) -> list[dict[str, Any]]:
    """Closed form against simulation at every iteration count up to the optimum plus two."""
    rows = []
    for bits in space_bits:
        space = 1 << bits
        for marked in marked_counts:
            if marked > space // 4:
                continue
            best = grover.optimal_iterations(space, marked)
            worst = 0.0
            for k in range(best + 3):
                worst = max(worst, abs(grover.success_probability(space, marked, k) - grover.simulate(space, marked, k)))
            rows.append(
                {
                    "spaceBits": bits,
                    "marked": marked,
                    "optimalIterations": best,
                    "successAtOptimum": grover.success_probability(space, marked, best),
                    "largestDifference": worst,
                }
            )
    return rows


def check_bounds(kind: str, n_bits: int, trials: int, allow_large: bool) -> None:
    limit, hard = (MAX_COLLISION_BITS, HARD_MAX_COLLISION_BITS) if kind == "collision" else (MAX_PREIMAGE_BITS, HARD_MAX_PREIMAGE_BITS)
    if n_bits < 4 or n_bits > hard or (n_bits > limit and not allow_large):
        raise ValidationError(f"{kind.upper()}_BITS_OUT_OF_BOUNDS:{n_bits}")
    if trials < 2 or trials > MAX_TRIALS:
        raise ValidationError(f"TRIALS_OUT_OF_BOUNDS:{trials}")
