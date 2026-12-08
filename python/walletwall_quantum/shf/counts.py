"""Shapes, sizes and step counts of LM-OTS, LMS, HSS, XMSS and XMSS^MT, from the formulas of their specifications.

A parameter file is refused unless every size it states follows from the formulas (RFC 8554 Appendix B and sections
4.1, 5.1, 5.4 and 6.2; RFC 8391 sections 3.1.1, 4.1.8 and 4.2.3), so that a typing slip cannot become a result.
The step counts are exact: for a digest drawn uniformly at random, the number of hash-chain steps a verification
walks has the distribution computed here by convolution, not sampled.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from fractions import Fraction
from typing import Any

from . import PARAMS_SCHEMA


class ParameterError(ValueError):
    """A parameter file states something its own formulas contradict."""


def ceil_div(a: int, b: int) -> int:
    return -(-a // b)


@dataclass(frozen=True)
class OtsShape:
    """RFC 8554 Appendix B: u message digits, v checksum digits, p chains, the checksum's shift ls."""

    n: int
    w: int
    u: int
    v: int
    p: int
    ls: int

    @property
    def top(self) -> int:
        """The last position of a chain: 2^w - 1."""
        return (1 << self.w) - 1

    @property
    def max_sum(self) -> int:
        return self.top * self.u


def ots_shape(n: int, w: int) -> OtsShape:
    if n not in (24, 32) or w not in (1, 2, 4, 8):
        raise ParameterError(f"no LM-OTS shape for n={n}, w={w}")
    u = ceil_div(8 * n, w)
    max_sum = ((1 << w) - 1) * u
    v = ceil_div(max_sum.bit_length(), w)  # floor(lg(max_sum)) + 1 bits, in w-bit digits
    return OtsShape(n=n, w=w, u=u, v=v, p=u + v, ls=16 - v * w)


def checksum_steps(shape: OtsShape, total: int) -> int:
    """Steps on the checksum chains when the message digits' complements sum to `total`."""
    shifted = total << shape.ls
    return sum(shape.top - ((shifted >> (16 - shape.w * (j + 1))) & shape.top) for j in range(shape.v))


def digits_of(digest: bytes, shape: OtsShape) -> list[int]:
    """RFC 8554 section 4.4: the p digits of Q || Cksm(Q)."""
    if len(digest) != shape.n:
        raise ParameterError("a digest has n bytes")
    value = int.from_bytes(digest, "big")
    bits = 8 * shape.n
    if shape.w * shape.u != bits:
        raise ParameterError("the digits do not cover the digest")
    message = [(value >> (bits - shape.w * (i + 1))) & shape.top for i in range(shape.u)]
    shifted = sum(shape.top - d for d in message) << shape.ls
    return message + [(shifted >> (16 - shape.w * (j + 1))) & shape.top for j in range(shape.v)]


def steps_of(digest: bytes, shape: OtsShape) -> int:
    """The hash-chain steps Algorithm 4b walks for one digest."""
    return sum(shape.top - d for d in digits_of(digest, shape))


def _window(counts: list[int], width: int) -> list[int]:
    """Convolution with `width` ones: out[t] = counts[t] + counts[t - 1] + ... + counts[t - width + 1]."""
    out = [0] * (len(counts) + width - 1)
    running = 0
    for t in range(len(out)):
        if t < len(counts):
            running += counts[t]
        if t - width >= 0:
            running -= counts[t - width]
        out[t] = running
    return out


def sum_distribution(shape: OtsShape) -> list[int]:
    """How many of the (2^w)^u digit strings have each complement sum 0..max_sum: u-fold convolution of one digit."""
    counts = [1]
    for _ in range(shape.u):
        counts = _window(counts, shape.top + 1)
    return counts


@dataclass(frozen=True)
class StepStats:
    minimum: int
    maximum: int
    mean: Fraction
    """Exact expectation over a uniformly random digest."""
    upper_tail: dict[str, int]
    """For each named probability, the least step count that a uniformly random digest exceeds with at most that probability."""
    achievable: frozenset[int]
    """Every step count some digest produces. For w = 4 these are multiples of 15, and not every multiple is one."""


TAIL_BITS = (32, 64)


def step_stats(n: int, w: int) -> StepStats:
    """The chain steps of one verification under a published LM-OTS shape, over a uniformly random digest."""
    return stats_of(ots_shape(n, w))


def stats_of(shape: OtsShape) -> StepStats:
    counts = sum_distribution(shape)
    total = sum(counts)
    if total != 1 << (shape.w * shape.u):
        raise ParameterError("the digit strings do not add up")
    by_steps: dict[int, int] = {}
    for s, c in enumerate(counts):
        if c:
            k = s + checksum_steps(shape, s)
            by_steps[k] = by_steps.get(k, 0) + c
    mean = Fraction(sum(k * c for k, c in by_steps.items()), total)
    tail: dict[str, int] = {}
    for bits in TAIL_BITS:
        limit = total >> bits
        above = 0  # digests with strictly more steps than the count under test
        answer = max(by_steps)
        for k in sorted(by_steps, reverse=True):
            if above > limit:
                break
            answer = k
            above += by_steps[k]
        tail[f"2^-{bits}"] = answer
    return StepStats(minimum=min(by_steps), maximum=max(by_steps), mean=mean, upper_tail=tail, achievable=frozenset(by_steps))


def forward_fraction(revealed: list[list[int]], shape: OtsShape) -> Fraction:
    """The share of all n-byte digests whose every digit, checksum digits included, is at least the smallest digit
    revealed for its chain by the signatures in `revealed`.

    A verifier's chains run forward only: from a revealed value at position a of a chain, every later position can be
    computed and no earlier one. A digest counted here is one whose signature could be assembled from the revealed
    values alone. Nothing is assembled here; this is a count of digests.
    """
    if not revealed or any(len(d) != shape.p for d in revealed):
        raise ParameterError("each signature reveals one digit per chain")
    floor = [min(d[i] for d in revealed) for i in range(shape.p)]
    counts = [1]
    for i in range(shape.u):
        # a digit from floor[i] to 2^w - 1 adds a complement from 0 to 2^w - 1 - floor[i]
        counts = _window(counts, shape.top - floor[i] + 1)
    good = 0
    for total, c in enumerate(counts):
        if c:
            shifted = total << shape.ls
            check = [(shifted >> (16 - shape.w * (j + 1))) & shape.top for j in range(shape.v)]
            if all(check[j] >= floor[shape.u + j] for j in range(shape.v)):
                good += c
    return Fraction(good, 1 << (shape.w * shape.u))


LMOTS_TYPES = {1: (32, 1), 2: (32, 2), 3: (32, 4), 4: (32, 8), 5: (24, 1), 6: (24, 2), 7: (24, 4), 8: (24, 8)}
"""LM-OTS type code -> (n, w): RFC 8554 section 4.1 and RFC 9858, the SHA-256 types."""
LMS_TYPES = {
    5: (32, 5),
    6: (32, 10),
    7: (32, 15),
    8: (32, 20),
    9: (32, 25),
    10: (24, 5),
    11: (24, 10),
    12: (24, 15),
    13: (24, 20),
    14: (24, 25),
}
"""LMS type code -> (m, h): RFC 8554 section 5.1 and RFC 9858, the SHA-256 types."""


def lms_levels(kind: str, public_key: bytes, signature: bytes, message: bytes) -> list[tuple[bytes, bytes, bytes]]:
    """The LMS verifications an input consists of, top first, each as (public key, signature, message): one for an LMS
    input; for an HSS input (RFC 8554 section 6.2) one per level, an upper level's message being the next public key."""
    if kind == "lms":
        return [(public_key, signature, message)]
    if kind != "hss":
        raise ParameterError(f"unknown kind {kind}")
    upper = int.from_bytes(signature[0:4], "big")
    if int.from_bytes(public_key[0:4], "big") != upper + 1:
        raise ParameterError("the signature and the key state different numbers of levels")
    key, at, out = public_key[4:], 4, []
    for _ in range(upper):
        n, w = LMOTS_TYPES[int.from_bytes(signature[at + 4 : at + 8], "big")]
        p = ots_shape(n, w).p
        _, h = LMS_TYPES[int.from_bytes(signature[at + 8 + n + p * n : at + 12 + n + p * n], "big")]
        end = at + lms_signature_bytes(n, p, h)
        child_m, _ = LMS_TYPES[int.from_bytes(signature[end : end + 4], "big")]
        child = signature[end : end + lms_public_key_bytes(child_m)]
        out.append((key, signature[at:end], child))
        key, at = child, end + len(child)
    out.append((key, signature[at:], message))
    return out


def lms_digest(public_key: bytes, signature: bytes, message: bytes) -> tuple[bytes, OtsShape]:
    """RFC 8554 Algorithm 4b step 3: Q = H(I || u32str(q) || u16str(D_MESG) || C || message), cut to n bytes."""
    import hashlib

    n, w = LMOTS_TYPES[int.from_bytes(signature[4:8], "big")]
    q = hashlib.sha256(public_key[8:24] + signature[0:4] + bytes((0x81, 0x81)) + signature[8 : 8 + n] + message).digest()[:n]
    return q, ots_shape(n, w)


def lms_public_key_bytes(n: int) -> int:
    return 24 + n


def lms_signature_bytes(n: int, p: int, h: int) -> int:
    return 12 + n * (p + 1) + n * h


def hss_signature_bytes(n: int, p: int, heights: list[int]) -> int:
    """RFC 8554 section 6.2: u32(L-1), then for each upper level its signature and the next public key, then the last signature."""
    if not heights:
        raise ParameterError("an HSS key has at least one level")
    return 4 + sum(lms_signature_bytes(n, p, h) + lms_public_key_bytes(n) for h in heights[:-1]) + lms_signature_bytes(n, p, heights[-1])


@dataclass(frozen=True)
class LmsSet:
    name: str
    n: int
    w: int
    h: int
    lms_type: int
    ots_type: int
    category: int
    hash: str
    pk_bytes: int
    sig_bytes: int

    @property
    def shape(self) -> OtsShape:
        return ots_shape(self.n, self.w)

    @property
    def signatures(self) -> int:
        return 1 << self.h


@dataclass(frozen=True)
class XmssSet:
    name: str
    n: int
    h: int
    d: int
    category: int
    hash: str
    pk_bytes: int
    sig_bytes: int

    @property
    def length(self) -> int:
        """RFC 8391 section 3.1.1 with w = 16: len = len_1 + len_2 chains."""
        len_1 = ceil_div(8 * self.n, 4)
        len_2 = ((len_1 * 15).bit_length() - 1) // 4 + 1
        return len_1 + len_2


def xmss_signature_bytes(n: int, h: int, d: int, length: int) -> int:
    """RFC 8391 section 4.1.8 (d = 1: 4 + n + (len + h) n) and section 4.2.3 (ceil(h / 8) + n + (h + d len) n)."""
    if d == 1:
        return 4 + n + (length + h) * n
    return ceil_div(h, 8) + n + (h + d * length) * n


def xmss_verification_calls(p: XmssSet, steps: int) -> dict[str, int]:
    """The hash calls of one XMSS or XMSS^MT verification that walks `steps` chain steps in each of its d trees'
    one-time signatures taken together (RFC 8391 Algorithms 2, 6, 8, 13, 14 and 17): a chain step is two PRF calls and
    one F call; every node of an L-tree or of an authentication path is three PRF calls and one H call.
    """
    nodes = p.d * (p.length - 1) + p.h
    return {"hMsg": 1, "prf": 2 * steps + 3 * nodes, "f": steps, "h": nodes, "total": 1 + 3 * steps + 4 * nodes}


def lms_verification_calls(p: LmsSet, steps: int) -> int:
    """The SHA-256 calls of one LMS verification (RFC 8554 Algorithms 4b and 6a): the message digest, one call per
    chain step, the one-time public key, the leaf, and one per level of the authentication path."""
    return 1 + steps + 1 + 1 + p.h


def load(path: str) -> tuple[dict[str, Any], list[LmsSet], list[XmssSet]]:
    """Read a parameter file; refuse it unless its stated shapes and sizes follow from the formulas."""
    with open(path, encoding="ascii") as fh:
        doc = json.load(fh)
    if doc.get("schema") != PARAMS_SCHEMA:
        raise ParameterError(f"{path}: schema {doc.get('schema')!r}")
    lms: list[LmsSet] = []
    for row in doc["lms"]:
        shape = ots_shape(int(row["n"]), int(row["w"]))
        if (shape.p, shape.ls) != (int(row["p"]), int(row["ls"])):
            raise ParameterError(f"{row['name']}: p and ls stated as {row['p']}, {row['ls']}; the formulas give {shape.p}, {shape.ls}")
        item = LmsSet(
            name=row["name"], n=shape.n, w=shape.w, h=int(row["h"]), lms_type=int(row["lmsType"]), ots_type=int(row["otsType"]),
            category=int(row["category"]), hash=row["hash"], pk_bytes=int(row["pkBytes"]), sig_bytes=int(row["sigBytes"]),
        )  # fmt: skip
        if item.h not in (5, 10, 15, 20, 25):
            raise ParameterError(f"{item.name}: height {item.h}")
        if item.pk_bytes != lms_public_key_bytes(item.n) or item.sig_bytes != lms_signature_bytes(item.n, shape.p, item.h):
            raise ParameterError(f"{item.name}: stated sizes do not follow from RFC 8554")
        if item.category != {24: 3, 32: 5}[item.n]:
            raise ParameterError(f"{item.name}: category {item.category} for n = {item.n}")
        lms.append(item)
    if len({x.name for x in lms}) != len(lms) or len({(x.lms_type, x.ots_type) for x in lms}) != len(lms):
        raise ParameterError("LMS parameter sets are listed twice")
    xmss: list[XmssSet] = []
    for row in doc["xmss"]:
        x = XmssSet(
            name=row["name"], n=int(row["n"]), h=int(row["h"]), d=int(row["d"]), category=int(row["category"]), hash=row["hash"],
            pk_bytes=int(row["pkBytes"]), sig_bytes=int(row["sigBytes"]),
        )  # fmt: skip
        if x.n not in (24, 32) or x.h % x.d:
            raise ParameterError(f"{x.name}: n = {x.n}, h = {x.h}, d = {x.d}")
        if x.length != int(row["len"]):
            raise ParameterError(f"{x.name}: len stated as {row['len']}; the formula gives {x.length}")
        if x.sig_bytes != xmss_signature_bytes(x.n, x.h, x.d, x.length) or x.pk_bytes != 4 + 2 * x.n:
            raise ParameterError(f"{x.name}: stated sizes do not follow from RFC 8391")
        if x.category != {24: 3, 32: 5}[x.n]:
            raise ParameterError(f"{x.name}: category {x.category} for n = {x.n}")
        xmss.append(x)
    if len({x.name for x in xmss}) != len(xmss):
        raise ParameterError("XMSS parameter sets are listed twice")
    return doc, lms, xmss
