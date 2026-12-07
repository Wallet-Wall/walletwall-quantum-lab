"""Generic attack costs of hash functions, by security property.

Classical strengths follow two formulas that together reproduce every row of FIPS 202 Table 4
and of SP 800-107 Rev. 1 Table 1 (the tests and the model's `standardsAgreement` rows check this
cell by cell), with one exception that the model flags and does not hide: for SHA-1 the standards
state a collision strength below the generic 80 bits, because collisions have been published:

- Merkle-Damgard functions (SHA-1, SHA-2) with output n, chaining value s and a message of 2^L
  blocks: collision n/2, preimage n, second preimage min(n, s - L). The s - L term is the
  long-message attack of Kelsey and Schneier; it never binds when s is much larger than n.
- Sponge functions (SHA-3, SHAKE, Keccak) with output n and capacity c: collision min(n/2, c/2),
  preimage and second preimage min(n, c/2).

Quantum costs are stated in the query model only (how many evaluations of the function a quantum
algorithm needs), which is a different quantity from circuit size, from logical resources and
from physical resources. Each quantum row names its model and what it leaves out.
"""

from __future__ import annotations

from dataclasses import dataclass
from fractions import Fraction

from .exact import LOG2_PI_OVER_4

PROPERTIES = ("collision", "preimage", "second-preimage")


class HashModelError(ValueError):
    pass


@dataclass(frozen=True)
class HashFunction:
    name: str
    construction: str  # "merkle-damgard" or "sponge"
    family: str  # the assumption family: "sha-1", "sha-2" or "keccak"
    output_bits: int | None  # None for an extendable-output function (the caller gives d)
    state_bits: int | None  # Merkle-Damgard chaining value
    block_bits: int | None  # Merkle-Damgard message block
    max_blocks_log2: int | None  # Merkle-Damgard length limit, as log2 of the block count (rounded up)
    capacity_bits: int | None  # sponge capacity
    standard: str  # where the function is specified
    collision_note: str | None = None  # set when cryptanalysis is below the generic bound


def _md(name: str, n: int, s: int, b: int, limit: int, family: str = "sha-2", note: str | None = None) -> HashFunction:
    # Length limit: 2^limit bits of message, that is 2^(limit - log2 b) blocks.
    return HashFunction(name, "merkle-damgard", family, n, s, b, limit - (b.bit_length() - 1), None, "FIPS 180-4", note)


def _sponge(name: str, n: int | None, c: int, standard: str = "FIPS 202") -> HashFunction:
    return HashFunction(name, "sponge", "keccak", n, None, None, None, c, standard)


FUNCTIONS: dict[str, HashFunction] = {
    f.name: f
    for f in (
        _md("sha-1", 160, 160, 512, 64, family="sha-1", note="FIPS 202 Table 4 states less than 80 bits (published collisions)"),
        _md("sha-224", 224, 256, 512, 64),
        _md("sha-256", 256, 256, 512, 64),
        _md("sha-384", 384, 512, 1024, 128),
        _md("sha-512", 512, 512, 1024, 128),
        _md("sha-512/224", 224, 512, 1024, 128),
        _md("sha-512/256", 256, 512, 1024, 128),
        _sponge("sha3-224", 224, 448),
        _sponge("sha3-256", 256, 512),
        _sponge("sha3-384", 384, 768),
        _sponge("sha3-512", 512, 1024),
        _sponge("shake128", None, 256),
        _sponge("shake256", None, 512),
        # Keccak-256 as the EVM uses it: the SHA3-256 parameters (capacity 512, output 256) with the
        # padding of the original Keccak submission. It is not a FIPS 202 function and appears in no
        # NIST strength table; the model gives it the generic sponge strengths of its parameters.
        _sponge("keccak-256", 256, 512, standard="Keccak submission padding (EVM KECCAK256); not FIPS 202"),
    )
}


def function(name: str) -> HashFunction:
    try:
        return FUNCTIONS[name]
    except KeyError:
        raise HashModelError(f"UNKNOWN_HASH_FUNCTION:{name}") from None


def output_bits(fn: HashFunction, d: int | None = None) -> int:
    """The digest length in bits: fixed, or the requested length d of an extendable-output function."""
    if fn.output_bits is None:
        if d is None or d <= 0:
            raise HashModelError(f"OUTPUT_LENGTH_REQUIRED:{fn.name}")
        return d
    if d is not None and d != fn.output_bits:
        if d <= 0 or d > fn.output_bits:
            raise HashModelError(f"BAD_TRUNCATION:{fn.name}:{d}")
        return d  # a truncated digest (SP 800-107 Rev. 1 section 5.1)
    return fn.output_bits


def classical_strength(fn: HashFunction, prop: str, d: int | None = None, blocks_log2: Fraction | int = 0) -> Fraction:
    """Generic classical strength in bits of one property.

    `d` is the output length for an extendable-output function, or a truncation length.
    `blocks_log2` is L, the base-2 logarithm of the target message's length in blocks; it only
    matters for the second-preimage strength of a Merkle-Damgard function.
    """
    if prop not in PROPERTIES:
        raise HashModelError(f"UNKNOWN_PROPERTY:{prop}")
    n = Fraction(output_bits(fn, d))
    length = Fraction(blocks_log2)
    if length < 0:
        raise HashModelError("NEGATIVE_MESSAGE_LENGTH")
    if fn.construction == "sponge":
        half_capacity = Fraction(fn.capacity_bits or 0, 2)
        return min(n / 2, half_capacity) if prop == "collision" else min(n, half_capacity)
    assert fn.state_bits is not None and fn.max_blocks_log2 is not None
    if length > fn.max_blocks_log2:
        raise HashModelError(f"MESSAGE_LONGER_THAN_LIMIT:{fn.name}")
    if prop == "collision":
        return n / 2
    if prop == "preimage":
        return n
    return min(n, fn.state_bits - length)


def capacity_limited(fn: HashFunction, prop: str, d: int | None = None) -> bool:
    """True when a sponge's strength for this property is set by its capacity, not its output length.

    For a preimage the attack that reaches the capacity bound is a collision search on the inner
    state, so it is classed with collision attacks when a strength is mapped to a NIST category.
    For a collision the flag only says which term of min(n/2, c/2) is the smaller one.
    """
    if fn.construction != "sponge":
        return False
    half_capacity = Fraction(fn.capacity_bits or 0, 2)
    n = Fraction(output_bits(fn, d))
    return half_capacity < (n / 2 if prop == "collision" else n)


def quantum_query_models(n: Fraction | int) -> list[dict[str, object]]:
    """Query-model costs of generic quantum attacks on an n-bit function, one row per model.

    Exponents are base-2 logarithms of the number of function evaluations. None of these rows is
    a circuit size, a qubit count or a running time, and the collision rows disagree with each
    other on purpose: which of them describes a realistic attacker is an open modelling question.

    Every row is DERIVED. The sources state asymptotic orders (N^(1/3), 2^(2n/5), 2^(n/2)), not
    these numbers: a collision row is the published exponent evaluated at n, with the constant
    and any polylogarithmic factor dropped, so it is the leading term only.
    """
    n = Fraction(n)
    return [
        {
            "attack": "preimage or second preimage by Grover search",
            "queriesLog2": n / 2 + LOG2_PI_OVER_4,
            "kind": "DERIVED",
            "model": "about (pi/4) 2^(n/2) sequential evaluations in superposition for one expected target; optimal up to a constant in the query model",
            "omits": "the circuit that evaluates the function, error correction, and the fact that the evaluations cannot be run in parallel without losing most of the speed-up",
        },
        {
            "attack": "collision, Brassard-Hoyer-Tapp",
            "queriesLog2": n / 3,
            "kind": "DERIVED",
            "model": "the leading term of the published order 2^(n/3) evaluations, with a table of order 2^(n/3) entries that must be read in superposition",
            "omits": "the constant factor and the cost of the superposition-readable table, which dominates in cost models that charge for memory",
        },
        {
            "attack": "collision, Chailloux-Naya-Plasencia-Schrottenloher",
            "queriesLog2": 2 * n / 5,
            "kind": "DERIVED",
            "model": "the leading term of the published order 2^(2n/5) time, with order n qubits and order 2^(n/5) classical memory",
            "omits": "polylogarithmic factors and the function-evaluation circuit",
        },
        {
            "attack": "collision, classical search (no quantum computer)",
            "queriesLog2": n / 2,
            "kind": "DERIVED",
            "model": "the leading term of the birthday bound, order 2^(n/2) evaluations, which the sources read give as the classical cost",
            "omits": "the constant factor (the validation run measures it at small sizes) and how the search is parallelized",
        },
        {
            "attack": "collision, quantum query lower bound",
            "queriesLog2": n / 3,
            "kind": "DERIVED",
            "model": "the leading term of the published lower bound: no quantum algorithm finds a collision of a random function with fewer than order 2^(n/3) evaluations",
            "omits": "nothing about cost: a query lower bound, not an attack",
        },
    ]
