"""Parameter sets and the hash calls of one SLH-DSA verification (FIPS 205 Algorithms 5, 8, 11, 13, 17 and 20).

A parameter set is read from a table, never chosen here. `load` refuses a file whose stated signature size, public
key size or digest length does not follow from its other values by the formulas of FIPS 205 section 11: that check is
what ties a transcribed row to the published table.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from fractions import Fraction
from typing import Any

from . import PARAMS_SCHEMA

FIELDS = ("n", "h", "d", "hp", "a", "k", "lgw", "m", "category", "pkBytes", "sigBytes")


class ParameterError(ValueError):
    """A parameter file that cannot be used."""


@dataclass(frozen=True)
class ParameterSet:
    name: str
    source: str
    n: int
    h: int
    d: int
    hp: int
    a: int
    k: int
    lgw: int
    m: int
    category: int
    pk_bytes: int
    sig_bytes: int

    @property
    def wide(self) -> bool:
        """Whether H, T and H_msg use SHA-512 (FIPS 205 section 11.2.2: n = 24 and n = 32)."""
        return self.n > 16

    @property
    def w(self) -> int:
        return 1 << self.lgw

    @property
    def len1(self) -> int:
        return -(-8 * self.n // self.lgw)

    @property
    def len2(self) -> int:
        """floor(log2(len1 * (w - 1)) / lg_w) + 1, by integer arithmetic."""
        return ((self.len1 * (self.w - 1)).bit_length() - 1) // self.lgw + 1

    @property
    def len(self) -> int:
        return self.len1 + self.len2


def ceil_div(a: int, b: int) -> int:
    return -(-a // b)


def stated_sizes(p: ParameterSet) -> dict[str, int]:
    """Signature bytes, public key bytes and digest bytes m, from the other values (FIPS 205 section 11)."""
    return {
        "sigBytes": p.n * (1 + p.k * (1 + p.a) + p.h + p.d * p.len),
        "pkBytes": 2 * p.n,
        "m": ceil_div(p.k * p.a, 8) + ceil_div(p.h - p.hp, 8) + ceil_div(p.hp, 8),
    }


def load(path: str) -> tuple[dict[str, Any], list[ParameterSet]]:
    """The sources and the parameter sets of a parameter file. Raises ParameterError on anything inconsistent."""
    with open(path, encoding="ascii") as fh:
        doc = json.load(fh)
    if doc.get("schema") != PARAMS_SCHEMA:
        raise ParameterError(f"schema {doc.get('schema')!r}")
    sources = doc["sources"]
    out: list[ParameterSet] = []
    for row in doc["sets"]:
        if set(row) != {"name", "source", *FIELDS}:
            raise ParameterError(f"{row.get('name')}: fields {sorted(row)}")
        if row["source"] not in sources:
            raise ParameterError(f"{row['name']}: unknown source {row['source']!r}")
        v = {}
        for f in FIELDS:
            if not (isinstance(row[f], str) and row[f].isdigit()):
                raise ParameterError(f"{row['name']}: {f} is not a decimal string")
            v[f] = int(row[f])
        p = ParameterSet(
            row["name"],
            row["source"],
            v["n"],
            v["h"],
            v["d"],
            v["hp"],
            v["a"],
            v["k"],
            v["lgw"],
            v["m"],
            v["category"],
            v["pkBytes"],
            v["sigBytes"],
        )
        if p.n not in (16, 24, 32) or p.lgw < 1 or p.d < 1 or p.h != p.d * p.hp:
            raise ParameterError(f"{p.name}: values outside the scheme (n, lg_w, d, h = d * h')")
        for key, value in stated_sizes(p).items():
            if value != v[key]:
                raise ParameterError(f"{p.name}: {key} is stated as {v[key]} and follows as {value}")
        out.append(p)
    if len({p.name for p in out}) != len(out):
        raise ParameterError("duplicate parameter set name")
    return sources, out


def sha512_blocks(length: int) -> int:
    """FIPS 180-4 section 5.1.2: 128-byte blocks compressed for `length` message bytes."""
    if length < 0:
        raise ValueError("negative length")
    return (length + 17 + 127) // 128


def step_bounds(lgw: int, len1: int, len2: int) -> tuple[int, int, Fraction]:
    """Applications of F in one wots_pkFromSig (Algorithm 8): the minimum, the maximum and the expectation.

    A chain signed at digit b is completed with w - 1 - b applications. The message digits sum to S, the checksum is
    csum = len1 * (w - 1) - S, written as len2 base-w digits, and each of those is completed the same way. The
    expectation is over message digits that are independent and uniform, computed exactly.
    """
    w = 1 << lgw
    dist: dict[int, int] = {0: 1}  # number of digit strings with each sum
    for _ in range(len1):
        nxt: dict[int, int] = {}
        for s, c in dist.items():
            for b in range(w):
                nxt[s + b] = nxt.get(s + b, 0) + c
        dist = nxt
    low: int | None = None
    high: int | None = None
    weighted = 0
    for s, c in dist.items():
        csum = len1 * (w - 1) - s
        if csum >> (lgw * len2):
            raise ParameterError("the checksum does not fit len2 digits")
        steps = csum + sum(w - 1 - ((csum >> (lgw * j)) & (w - 1)) for j in range(len2))
        weighted += c * steps
        low = steps if low is None else min(low, steps)
        high = steps if high is None else max(high, steps)
    if low is None or high is None:
        raise ParameterError("no digit string")
    return low, high, Fraction(weighted, w**len1)


def chain_steps(p: ParameterSet) -> tuple[int, int, Fraction]:
    """`step_bounds` for the Winternitz lengths of a parameter set."""
    return step_bounds(p.lgw, p.len1, p.len2)


def verification_counts(p: ParameterSet, m_prime_bytes: int) -> dict[str, Any]:
    """Hash calls of slh_verify_internal for a message M' of `m_prime_bytes` bytes.

    `sha512` counts 128-byte compressions in two ways for the wide sets: `resumed`, where the state after the block
    PK.seed || toByte(0, 128 - n) is computed once and every H and T starts from it, and `fromScratch`, where every
    H and T hashes its whole input. Both are zero for n = 16, whose functions are all SHA-256.
    """
    low, high, expected = chain_steps(p)
    n, k, a, d = p.n, p.k, p.a, p.d
    h_calls = k * a + p.h
    tk_bytes, tlen_bytes = k * n, p.len * n
    digest_len = 64 if p.wide else 32
    mgf_calls = ceil_div(p.m, digest_len)
    inner_bytes = 3 * n + m_prime_bytes
    mgf_bytes = 2 * n + digest_len + 4
    out: dict[str, Any] = {
        "f": {"fors": k, "chainsPerLayer": p.len, "min": k + d * low, "max": k + d * high, "expected": k + d * expected},
        "h": h_calls,
        "t": {"tkBytes": tk_bytes, "tlenBytes": tlen_bytes, "tlenCalls": d},
        "hmsg": {"innerBytes": inner_bytes, "mgfCalls": mgf_calls, "mgfBytes": mgf_bytes},
    }
    if p.wide:
        msg_blocks = sha512_blocks(inner_bytes) + mgf_calls * sha512_blocks(mgf_bytes)
        t_resumed = sha512_blocks(22 + tk_bytes) + d * sha512_blocks(22 + tlen_bytes)
        t_scratch = sha512_blocks(150 + tk_bytes) + d * sha512_blocks(150 + tlen_bytes)
        out["sha512"] = {
            "hBlocksResumed": h_calls * sha512_blocks(22 + 2 * n),
            "tBlocksResumed": t_resumed,
            "messageBlocks": msg_blocks,
            "resumed": 1 + h_calls * sha512_blocks(22 + 2 * n) + t_resumed + msg_blocks,
            "fromScratch": h_calls * sha512_blocks(150 + 2 * n) + t_scratch + msg_blocks,
        }
    else:
        out["sha512"] = {"hBlocksResumed": 0, "tBlocksResumed": 0, "messageBlocks": 0, "resumed": 0, "fromScratch": 0}
    return out
