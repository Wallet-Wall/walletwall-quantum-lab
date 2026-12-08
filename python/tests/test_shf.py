"""Stateful hash feasibility 01: the counting rules and the analysis, tested without any measurement.

The shapes and sizes are checked against the published tables, the step statistics and the count of digests that two
signatures reveal against enumeration on a shape small enough to enumerate, and the analysis against a synthetic
world built from costs chosen here: what goes in must come out.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
from fractions import Fraction
from pathlib import Path
from typing import Any

import pytest

from walletwall_quantum.jcs import canonicalize
from walletwall_quantum.shf import PARAMS_SCHEMA, SCHEMA, TX_GAS_CAP, VECTORS_SCHEMA, WARM_DISCOUNT, analysis, counts
from walletwall_quantum.shf.__main__ import main

REPO = Path(__file__).resolve().parents[2]
PARAMS = REPO / "experiments" / "shf01" / "parameter-sets.json"
CLAIMS = REPO / "experiments" / "shf01" / "published-claims.json"
PLAN = REPO / "experiments" / "shf01" / "vector-plan.json"
TOY = counts.OtsShape(n=1, w=4, u=2, v=2, p=4, ls=8)
"""One byte read as two 4-bit digits: small enough to enumerate every digest."""


# ---------------------------------------------------------------------------------------------- parameter sets


def test_the_parameter_file_holds_the_sha256_sets_and_a_selection_of_xmss_sets() -> None:
    doc, lms, xmss = counts.load(str(PARAMS))
    assert doc["schema"] == PARAMS_SCHEMA
    assert len(lms) == 40 and len(xmss) == 8
    assert {p.n for p in lms} == {24, 32} and {p.w for p in lms} == {1, 2, 4, 8} and {p.h for p in lms} == {5, 10, 15, 20, 25}
    assert all(p.category == (5 if p.n == 32 else 3) for p in lms)
    assert {x.name for x in xmss} >= {"XMSS-SHA2_10_256", "XMSS-SHA2_10_192", "XMSSMT-SHA2_20/2_256"}


def test_the_shapes_follow_from_the_formulas_and_equal_the_published_tables() -> None:
    # RFC 8554 Table 1 (n = 32) and RFC 9858 Table 1 (n = 24): w, p, ls
    table = {32: [(1, 265, 7), (2, 133, 6), (4, 67, 4), (8, 34, 0)], 24: [(1, 200, 8), (2, 101, 6), (4, 51, 4), (8, 26, 0)]}
    for n, rows in table.items():
        for w, p, ls in rows:
            shape = counts.ots_shape(n, w)
            assert (shape.p, shape.ls, shape.u) == (p, ls, 8 * n // w)
            assert shape.v * w + shape.ls == 16
    with pytest.raises(counts.ParameterError):
        counts.ots_shape(16, 4)
    with pytest.raises(counts.ParameterError):
        counts.ots_shape(32, 3)


def test_sizes_against_figures_published_elsewhere() -> None:
    assert counts.lms_public_key_bytes(32) == 56 and counts.lms_public_key_bytes(24) == 48
    # the measured verifier's authors: 2,508 bytes (H10, w = 4, n = 32), 5,076 bytes for two such levels
    assert counts.lms_signature_bytes(32, 67, 10) == 2508
    assert counts.hss_signature_bytes(32, 67, [10, 10]) == 5076
    # RFC 9858 Table 3, w = 8: 1616 and 1024 bytes for one tree of height 15; 3124 and 1972 for heights 15 and 10
    assert [counts.hss_signature_bytes(n, p, [15]) for n, p in ((32, 34), (24, 26))] == [1616, 1024]
    assert [counts.hss_signature_bytes(n, p, [15, 10]) for n, p in ((32, 34), (24, 26))] == [3124, 1972]
    # RFC 8391 Table 3 and Table 5
    assert counts.xmss_signature_bytes(32, 10, 1, 67) == 2500
    assert counts.xmss_signature_bytes(32, 20, 1, 67) == 2820
    assert counts.xmss_signature_bytes(32, 20, 2, 67) == 4963
    assert counts.xmss_signature_bytes(32, 60, 12, 67) == 27688
    with pytest.raises(counts.ParameterError):
        counts.hss_signature_bytes(32, 67, [])


def _write(tmp_path: Path, doc: dict[str, Any]) -> str:
    path = tmp_path / "params.json"
    path.write_text(json.dumps(doc), encoding="ascii")
    return str(path)


@pytest.mark.parametrize(
    ("section", "index", "field", "value", "message"),
    [
        ("lms", 0, "p", 264, "p and ls"),
        ("lms", 0, "ls", 6, "p and ls"),
        ("lms", 0, "sigBytes", 8685, "sizes"),
        ("lms", 0, "pkBytes", 57, "sizes"),
        ("lms", 0, "h", 12, "height"),
        ("lms", 0, "category", 3, "category"),
        ("lms", 25, "category", 5, "category"),
        ("xmss", 0, "len", 66, "len"),
        ("xmss", 0, "sigBytes", 2501, "sizes"),
        ("xmss", 0, "pkBytes", 64, "sizes"),
        ("xmss", 3, "category", 5, "category"),
        ("xmss", 6, "d", 3, "d = 3"),
    ],
)
def test_a_row_that_does_not_follow_from_its_formulas_is_refused(
    tmp_path: Path, section: str, index: int, field: str, value: int, message: str
) -> None:
    doc = json.loads(PARAMS.read_text(encoding="ascii"))
    doc[section][index][field] = value
    with pytest.raises(counts.ParameterError, match=message):
        counts.load(_write(tmp_path, doc))


def test_other_malformed_parameter_files_are_refused(tmp_path: Path) -> None:
    good = json.loads(PARAMS.read_text(encoding="ascii"))
    doc = copy.deepcopy(good)
    doc["schema"] = "something else"
    with pytest.raises(counts.ParameterError, match="schema"):
        counts.load(_write(tmp_path, doc))
    doc = copy.deepcopy(good)
    doc["lms"].append(copy.deepcopy(doc["lms"][0]))
    with pytest.raises(counts.ParameterError, match="twice"):
        counts.load(_write(tmp_path, doc))
    doc = copy.deepcopy(good)
    doc["xmss"].append(copy.deepcopy(doc["xmss"][0]))
    with pytest.raises(counts.ParameterError, match="twice"):
        counts.load(_write(tmp_path, doc))
    doc = copy.deepcopy(good)
    doc["lms"][0]["n"] = 16
    with pytest.raises(counts.ParameterError):
        counts.load(_write(tmp_path, doc))


def test_the_committed_inputs_are_ascii_with_unix_line_ends() -> None:
    for path in (PARAMS, CLAIMS, PLAN):
        raw = path.read_bytes()
        assert raw.endswith(b"\n") and b"\r" not in raw
        raw.decode("ascii")


# ---------------------------------------------------------------------------------------------- digits and steps


def test_digits_and_steps_of_two_digests_worked_by_hand() -> None:
    shape = counts.ots_shape(32, 4)
    # every digit 0: the complements sum to 64 * 15 = 960 = 0x3c0, shifted left 4: checksum digits 3, 12, 0
    assert counts.digits_of(bytes(32), shape) == [0] * 64 + [3, 12, 0]
    assert counts.steps_of(bytes(32), shape) == 960 + 12 + 3 + 15  # 990: the worst case the verifier's authors derive
    assert counts.digits_of(b"\xff" * 32, shape) == [15] * 64 + [0, 0, 0]
    assert counts.steps_of(b"\xff" * 32, shape) == 45
    assert counts.digits_of(b"\xab", TOY) == [10, 11, 0, 9]
    with pytest.raises(counts.ParameterError):
        counts.digits_of(bytes(31), shape)


def _toy_steps() -> list[int]:
    return [counts.steps_of(bytes([value]), TOY) for value in range(256)]


def test_step_statistics_equal_enumeration_on_a_shape_small_enough_to_enumerate() -> None:
    steps = _toy_steps()
    stats = counts.stats_of(TOY)
    assert (stats.minimum, stats.maximum) == (min(steps), max(steps))
    assert stats.mean == Fraction(sum(steps), 256)
    # 256 digests cannot show a probability of 2^-32: the bound is the maximum
    assert stats.upper_tail == {"2^-32": max(steps), "2^-64": max(steps)}
    distribution = counts.sum_distribution(TOY)
    assert sum(distribution) == 256 and len(distribution) == 31
    assert distribution[0] == 1 and distribution[30] == 1 and distribution[15] == 16


def test_the_possible_step_counts_are_those_some_digit_sum_gives() -> None:
    for n, w in ((32, 4), (24, 4), (32, 1), (24, 8)):
        shape = counts.ots_shape(n, w)
        direct = {total + counts.checksum_steps(shape, total) for total in range(shape.max_sum + 1)}
        assert counts.step_stats(n, w).achievable == direct
    four = counts.step_stats(32, 4).achievable
    assert len(four) == 61 and all(steps % 15 == 0 for steps in four)
    assert sorted(set(range(45, 991, 15)) - four) == [285, 540, 795]
    assert sorted(set(range(45, 751, 15)) - counts.step_stats(24, 4).achievable) == [285, 540]
    assert analysis.step_gaps(four) == (15, [285, 540, 795])
    assert analysis.step_gaps(counts.step_stats(24, 4).achievable) == (15, [285, 540])
    assert analysis.step_gaps(frozenset({7})) == (1, [])
    assert counts.stats_of(TOY).achievable == set(_toy_steps())


def test_step_statistics_of_the_published_shapes() -> None:
    s = counts.step_stats(32, 4)
    assert (s.minimum, s.maximum) == (45, 990)
    assert Fraction(505) < s.mean < Fraction(515)
    assert s.mean < s.upper_tail["2^-32"] <= s.upper_tail["2^-64"] < s.maximum
    # w = 1, n = 32: S + 9 - (set bits of S) for S from 0 to 256
    assert (counts.step_stats(32, 1).minimum, counts.step_stats(32, 1).maximum) == (9, 264)
    for n in (24, 32):
        for w in (1, 2, 4, 8):
            shape = counts.ots_shape(n, w)
            st = counts.step_stats(n, w)
            assert 0 < st.minimum < st.mean < st.maximum < shape.p * shape.top


def test_the_tail_bound_is_the_least_count_exceeded_with_at_most_the_stated_probability() -> None:
    shape = counts.ots_shape(24, 4)
    distribution = counts.sum_distribution(shape)
    total = 1 << 192
    by_steps: dict[int, int] = {}
    for s, c in enumerate(distribution):
        k = s + counts.checksum_steps(shape, s)
        by_steps[k] = by_steps.get(k, 0) + c
    bound = counts.step_stats(24, 4).upper_tail["2^-32"]
    above = sum(c for k, c in by_steps.items() if k > bound)
    at_or_above = sum(c for k, c in by_steps.items() if k >= bound)
    assert above * (1 << 32) <= total < at_or_above * (1 << 32)


def test_the_digests_two_signatures_reveal_equal_enumeration_on_the_small_shape() -> None:
    for a, b in ((0x00, 0xFF), (0x3C, 0xC3), (0x81, 0x18), (0x77, 0x77), (0x0F, 0xF0)):
        da, db = counts.digits_of(bytes([a]), TOY), counts.digits_of(bytes([b]), TOY)
        floor = [min(x, y) for x, y in zip(da, db, strict=True)]
        expected = sum(1 for value in range(256) if all(d >= f for d, f in zip(counts.digits_of(bytes([value]), TOY), floor, strict=True)))
        assert counts.forward_fraction([da, db], TOY) == Fraction(expected, 256)
        assert expected >= (1 if a == b else 2)


def test_one_signature_alone_reveals_exactly_its_own_digest() -> None:
    for value in range(256):
        assert counts.forward_fraction([counts.digits_of(bytes([value]), TOY)], TOY) == Fraction(1, 256)
    for n, w in ((32, 4), (24, 4), (32, 8), (24, 1)):
        shape = counts.ots_shape(n, w)
        digest = hashlib.sha512(f"digest {n} {w}".encode()).digest()[:n]
        assert counts.forward_fraction([counts.digits_of(digest, shape)], shape) == Fraction(1, 1 << (8 * n))
    with pytest.raises(counts.ParameterError):
        counts.forward_fraction([], TOY)
    with pytest.raises(counts.ParameterError):
        counts.forward_fraction([[0, 0, 0]], TOY)


def test_hash_calls_of_one_verification_worked_by_hand() -> None:
    _, lms, xmss = counts.load(str(PARAMS))
    x = next(p for p in xmss if p.name == "XMSS-SHA2_10_256")
    # 66 nodes of the L-tree and 10 of the authentication path, four calls each; three calls per chain step
    assert counts.xmss_verification_calls(x, 0) == {"hMsg": 1, "prf": 228, "f": 0, "h": 76, "total": 305}
    assert counts.xmss_verification_calls(x, 510) == {"hMsg": 1, "prf": 1248, "f": 510, "h": 76, "total": 1835}
    mt = next(p for p in xmss if p.name == "XMSSMT-SHA2_20/2_256")
    assert counts.xmss_verification_calls(mt, 0)["h"] == 2 * 66 + 20
    p = next(s for s in lms if s.name == "LMS_SHA256_M32_H10/LMOTS_SHA256_N32_W4")
    assert counts.lms_verification_calls(p, 510) == 523


# ---------------------------------------------------------------------------------------------- arithmetic helpers


def test_rounding_decimals_and_percentages() -> None:
    assert [analysis.rnd(Fraction(x, 2)) for x in (1, 3, 5)] == [1, 2, 3]
    assert analysis.decimal(Fraction(1, 8), 2) == "0.13"
    assert analysis.decimal(Fraction(-1, 8), 2) == "-0.13"
    assert analysis.decimal(Fraction(7, 2), 0) == "4"
    assert analysis.decimal(510, 1) == "510.0"
    assert analysis.percent(1, 3) == "33.3"
    assert analysis.percent(-993, 428907, 2) == "-0.23"


def test_the_price_of_the_sha256_precompile() -> None:
    assert [analysis.sha256_gas(n) for n in (0, 1, 32, 33, 55, 96, 128)] == [60, 72, 72, 84, 84, 96, 108]


def test_a_record_holds_whole_numbers_and_strings_only() -> None:
    assert analysis.number_free({"a": [1, True, "x", {"b": 2}]}) == {"a": ["1", True, "x", {"b": "2"}]}
    with pytest.raises(analysis.AnalysisError):
        analysis.number_free({"a": 1.5})
    with pytest.raises(analysis.AnalysisError):
        analysis.number_free([Fraction(1, 2)])


def test_least_squares_is_exact_and_knows_when_the_readings_leave_it_open() -> None:
    rows = [([1, x, t], 1000 + 315 * x - 10 * t) for x, t in ((420, 4), (465, 2), (480, 0), (495, 1), (555, 2))]
    assert analysis.solve_least_squares(rows) == [1000, 315, -10]
    # every reading with the same number of turns: the turn's part cannot be told from the fixed part
    assert analysis.solve_least_squares([([1, x, 3], 5 + 2 * x) for x in (1, 2, 3, 4)]) is None


def test_a_relation_is_fitted_only_with_a_reading_to_spare_and_exact_only_to_the_gas_unit() -> None:
    names = ["fixed", "perStep", "perRightTurn"]
    points = [(420, 4), (465, 2), (480, 0), (495, 1), (555, 2)]
    rows = [([1, x, t], 117057 + 315 * x - 10 * t) for x, t in points]
    exact = analysis.Relation(names, rows)
    assert exact.fitted and exact.exact and exact.readings == 5
    assert exact.describe() == {
        "readings": 5,
        "unknowns": 3,
        "fitted": True,
        "exact": True,
        "maxResidual": "0",
        "coefficients": {"fixed": 117057, "perStep": 315, "perRightTurn": -10},
    }
    # as many readings as unknowns: any three points lie on a relation, so none is claimed
    bare = analysis.Relation(names, rows[:3])
    assert not bare.fitted and not bare.exact and bare.describe() == {"readings": 3, "unknowns": 3, "fitted": False}
    with pytest.raises(analysis.AnalysisError):
        bare.coefficient("perStep")
    # one reading off by a single unit of gas: fitted, and not exact
    off = analysis.Relation(names, [*rows[:-1], (rows[-1][0], rows[-1][1] + 1)])
    assert off.fitted and not off.exact and off.max_residual > 0
    assert off.describe()["exact"] is False


def test_whole_solutions_count_only_step_counts_some_digest_produces() -> None:
    readings = [
        {"h": 10, "steps": s, "rightTurns": t, "gas": 117057 + 315 * s - 10 * t}
        for s, t in ((420, 4), (465, 2), (480, 0), (495, 1), (555, 2), (510, 3))
    ]
    rel = analysis.lms_relation(readings)
    assert rel.exact and rel.names == ["fixedH10", "perStep", "perRightTurn"]
    achievable = counts.step_stats(32, 4).achievable
    target = 117057 + 315 * 420 - 10 * 4
    assert analysis.whole_solutions(rel, 10, target, achievable) == [{"steps": 420, "rightTurns": 4}]
    # read as a warm reading the same figure would need 412 steps, which no digest produces (w = 4: multiples of 15)
    assert analysis.whole_solutions(rel, 10, target - WARM_DISCOUNT, frozenset(range(45, 991))) == [{"steps": 412, "rightTurns": 2}]
    assert analysis.whole_solutions(rel, 10, target - WARM_DISCOUNT, achievable) == []
    # 285 steps is a multiple of 15 that no digest produces either
    assert 285 not in achievable and 300 in achievable
    assert analysis.whole_solutions(rel, 10, 117057 + 315 * 285, achievable) == []
    assert analysis.whole_solutions(rel, 10, target + 1, achievable) == []
    # 61 step counts, 11 right-turn counts, cold or warm: 1,342 possible readings, all different, between the least
    # (45 steps, 10 right turns, warm) and the most (990 steps, no right turn, cold)
    values = analysis.possible_readings(rel, 10, achievable)
    assert len(values) == 61 * 11 * 2 == 1342
    assert (min(values), max(values)) == (117057 + 315 * 45 - 100 - WARM_DISCOUNT, 117057 + 315 * 990)
    assert analysis.chance_of_a_whole_solution(rel, 10, achievable) == Fraction(1342, 315 * 945 + 100 + WARM_DISCOUNT + 1)


# ---------------------------------------------------------------------------------------------- a synthetic world

TRUTH: dict[tuple[str, int, int], dict[str, Any]] = {
    ("v3", 32, 4): {"fixed": {5: 150_000, 10: 155_000, 15: 160_300}, "perStep": 339, "perRightTurn": -15},
    ("v3", 32, 8): {"fixed": {5: 80_000, 10: 85_000}, "perStep": 339, "perRightTurn": -15},
    ("v3", 32, 2): {"fixed": {5: 280_000, 10: 285_001}, "perStep": 339, "perRightTurn": -15},
    ("v2", 32, 4): {"fixed": {5: 111_465, 10: 117_057}, "perStep": 315, "perRightTurn": -10},
}
TRUTH_HSS = {"fixed": 315_909, "perTopStep": 330, "perBottomStep": 324, "perTopRightTurn": -15, "perBottomRightTurn": -16}
"""Two trees of height 10 (n = 32, w = 4) on v3: one fixed part, and a part per step and per right turn at each level."""
FUNCTION_BELOW_ENTRY = 4_893
FUNCTION_PER_STEP = 324
PER_HASHED_WORD = 7
METER_OVER_TRANSACTION = 2_838
LEAVES = {5: (0, 1, 7, 30), 10: (0, 1, 3, 341, 1023), 15: (0, 5, 32767)}
HSS_LEAVES = ((0, 0), (1, 341), (3, 1023), (341, 1), (1023, 7), (64, 100), (96, 682), (853, 5))
TYPES = {(32, 1): 1, (32, 2): 2, (32, 4): 3, (32, 8): 4}
HEIGHT_TYPES = {5: 5, 10: 6, 15: 7}


def _bytes(label: str, length: int) -> bytes:
    out = b""
    counter = 0
    while len(out) < length:
        out += hashlib.sha512(f"{label}/{counter}".encode()).digest()
        counter += 1
    return out[:length]


def _key_bytes(key: str, n: int, w: int, h: int) -> bytes:
    return (HEIGHT_TYPES[h]).to_bytes(4, "big") + TYPES[(n, w)].to_bytes(4, "big") + _bytes(f"I/{key}", 16) + _bytes(f"T/{key}", n)


def _signature_bytes(n: int, w: int, h: int, q: int, label: str) -> bytes:
    """A byte string with the layout of an LMS signature. It is not a signature of anything."""
    shape = counts.ots_shape(n, w)
    return (
        q.to_bytes(4, "big")
        + TYPES[(n, w)].to_bytes(4, "big")
        + _bytes(f"sig/{label}", n * (shape.p + 1))
        + (HEIGHT_TYPES[h]).to_bytes(4, "big")
        + _bytes(f"path/{label}", n * h)
    )


def _level(pk: bytes, sig: bytes, message: bytes, n: int, w: int, h: int, q: int) -> dict[str, Any]:
    shape = counts.ots_shape(n, w)
    digest = hashlib.sha256(pk[8:24] + sig[0:4] + b"\x81\x81" + sig[8 : 8 + n] + message).digest()[:n]
    return {
        "n": n,
        "w": w,
        "p": shape.p,
        "h": h,
        "q": q,
        "steps": counts.steps_of(digest, shape),
        "rightTurns": bin(q).count("1"),
        "digest": digest.hex(),
    }


def _vector(
    key: str, n: int, w: int, h: int, q: int, vid: str, role: str, group: str, message_bytes: int = 32
) -> tuple[dict[str, Any], dict[str, Any]]:
    """An LMS-shaped input and the facts a verification of it would walk."""
    pk, sig, message = _key_bytes(key, n, w, h), _signature_bytes(n, w, h, q, vid), _bytes(f"msg/{vid}", message_bytes)
    level = _level(pk, sig, message, n, w, h, q)
    vector = {
        "id": vid,
        "kind": "lms",
        "role": role,
        "key": key,
        "group": group,
        "publicKey": pk.hex(),
        "signature": sig.hex(),
        "message": message.hex(),
    }
    facts = {
        "id": vid, "kind": "lms", "role": role, "key": key, "group": group, "expected": "ACCEPT", "opinions": {"hsslms": "ACCEPT", "pyhsslms": "ACCEPT"},
        "publicKeyBytes": len(pk), "signatureBytes": len(sig), "messageBytes": message_bytes, "readable": True, "levels": [level], "steps": level["steps"],
    }  # fmt: skip
    return vector, facts


def _hss_vector(index: int, top_leaf: int, bottom_leaf: int) -> tuple[dict[str, Any], dict[str, Any]]:
    """An HSS-shaped input of two levels of height 10 (RFC 8554 section 6.2), and the facts of both levels."""
    vid = f"hss-series/{index}/0"
    top_pk, child_pk = _key_bytes("hss-top", 32, 4, 10), _key_bytes(f"hss-child-{index}", 32, 4, 10)
    top_sig, bottom_sig = _signature_bytes(32, 4, 10, top_leaf, f"{vid}/top"), _signature_bytes(32, 4, 10, bottom_leaf, f"{vid}/bottom")
    message = _bytes(f"msg/{vid}", 32)
    pk, sig = (2).to_bytes(4, "big") + top_pk, (1).to_bytes(4, "big") + top_sig + child_pk + bottom_sig
    levels = [_level(top_pk, top_sig, child_pk, 32, 4, 10, top_leaf), _level(child_pk, bottom_sig, message, 32, 4, 10, bottom_leaf)]
    vector = {
        "id": vid,
        "kind": "hss",
        "role": "valid",
        "key": "hss-top",
        "group": "hss-series",
        "publicKey": pk.hex(),
        "signature": sig.hex(),
        "message": message.hex(),
    }
    facts = {
        "id": vid, "kind": "hss", "role": "valid", "key": "hss-top", "group": "hss-series", "child": f"hss-child-{index}", "expected": "ACCEPT",
        "opinions": {"hsslms": "ACCEPT", "pyhsslms": "ACCEPT"}, "publicKeyBytes": len(pk), "signatureBytes": len(sig), "messageBytes": 32, "readable": True,
        "levels": levels, "steps": levels[0]["steps"] + levels[1]["steps"],
    }  # fmt: skip
    return vector, facts


def _entry_gas(contract: str, level: dict[str, Any]) -> int:
    t = TRUTH[(contract, level["n"], level["w"])]
    return int(t["fixed"][level["h"]] + t["perStep"] * level["steps"] + t["perRightTurn"] * level["rightTurns"])


def _hss_gas(levels: list[dict[str, Any]]) -> int:
    t = TRUTH_HSS
    return (
        t["fixed"]
        + t["perTopStep"] * levels[0]["steps"]
        + t["perBottomStep"] * levels[1]["steps"]
        + t["perTopRightTurn"] * levels[0]["rightTurns"]
        + t["perBottomRightTurn"] * levels[1]["rightTurns"]
    )


def _synthetic(tmp_path: Path) -> dict[str, Any]:
    """Records, vectors and claims of a world whose costs are TRUTH; returns the paths and what was built."""
    tmp_path.mkdir(parents=True, exist_ok=True)
    profiles = ["published", "lab"]
    keys: list[dict[str, Any]] = [{"id": "hss-top", "kind": "lms", "n": 32, "w": 4}]
    vectors, inputs = [], []
    for (contract, n, w), truth in TRUTH.items():
        if contract != "v3":
            continue
        for h in truth["fixed"]:
            key = f"n{n}-w{w}-h{h}"
            keys.append({"id": key, "kind": "lms", "n": n, "w": w})
            for index, q in enumerate(LEAVES[h]):
                v, f = _vector(key, n, w, h, q, f"{key}/grid/{index}", "valid", "grid")
                vectors.append(v)
                inputs.append(f)
    for index, length in enumerate((0, 64, 371)):
        v, f = _vector("n32-w4-h10", 32, 4, 10, 40 + index, f"n32-w4-h10/length/{index}", "valid", "length", length)
        vectors.append(v)
        inputs.append(f)
    for index in range(2):
        v, f = _vector("n32-w4-h5", 32, 4, 5, 9, f"reuse-n32/{index}", "reuse", "reuse-n32")
        vectors.append(v)
        inputs.append(f)
    for index, (top_leaf, bottom_leaf) in enumerate(HSS_LEAVES):
        v, f = _hss_vector(index, top_leaf, bottom_leaf)
        vectors.append(v)
        inputs.append(f)
    negative = {"id": "n32-w4-h5/grid/0!msg-bit", "kind": "lms", "role": "negative", "key": "n32-w4-h5", "group": "negative", "base": "n32-w4-h5/grid/0", "mutation": "msg-bit",
                "expected": "NOT_ACCEPT", "opinions": {"hsslms": "INVALID", "pyhsslms": "INVALID"}, "publicKeyBytes": 56, "signatureBytes": 2348, "messageBytes": 32, "readable": True,
                "levels": inputs[0]["levels"], "steps": inputs[0]["steps"]}  # fmt: skip
    vectors.append(
        {
            "id": negative["id"],
            "kind": "lms",
            "role": "negative",
            "key": "n32-w4-h5",
            "base": negative["base"],
            "mutation": "msg-bit",
            "patch": {},
            "sha512": {},
        }
    )
    inputs.append(negative)
    nist_rows = [
        {"id": "nist/1.0/1", "kind": "lms", "role": "nist", "key": "LMS_SHA256_M24_H5/LMOTS_SHA256_N24_W1", "group": "nist-1.0", "expected": "ACCEPT", "mutation": "no modification", "opinions": {}, "messageBytes": 64, "readable": True},
        {"id": "nist/1.0/2", "kind": "lms", "role": "nist", "key": "LMS_SHA256_M24_H5/LMOTS_SHA256_N24_W1", "group": "nist-1.0", "expected": "NOT_ACCEPT", "mutation": "modify signature header", "opinions": {}, "messageBytes": 64, "readable": False},
    ]  # fmt: skip
    inputs.extend(nist_rows)

    entry, probe, transactions, forms, limits = [], [], [], [], []
    for profile in profiles:
        for f in inputs:
            if f["role"] not in ("valid", "reuse"):
                continue
            if f["kind"] == "hss":
                gas = _hss_gas(f["levels"])
                entry.append({"vector": f["id"], "contract": "v3", "profile": profile, "inputBytes": f["publicKeyBytes"] + f["signatureBytes"] + 32, "outcome": "ACCEPT",
                              "detail": "returned 1", "consistent": True, "gas": gas, "warmGas": gas - WARM_DISCOUNT})  # fmt: skip
                continue
            level = f["levels"][0]
            if f["messageBytes"] == 32:
                for contract in ("v2", "v3"):
                    if (contract, level["n"], level["w"]) not in TRUTH or level["h"] not in TRUTH[(contract, level["n"], level["w"])][
                        "fixed"
                    ]:
                        continue
                    gas = _entry_gas(contract, level)
                    entry.append({"vector": f["id"], "contract": contract, "profile": profile, "inputBytes": f["publicKeyBytes"] + f["signatureBytes"] + 32, "outcome": "ACCEPT",
                                  "detail": "returned 1", "consistent": True, "gas": gas, "warmGas": gas - WARM_DISCOUNT})  # fmt: skip
                    if f["id"].endswith("/grid/0"):
                        bytes_in = f["publicKeyBytes"] + f["signatureBytes"] + 32
                        standard = 21_000 + 16 * bytes_in
                        transactions.append({"vector": f["id"], "contract": contract, "profile": profile, "gasUsed": standard + gas - METER_OVER_TRANSACTION, "executionGas": gas - METER_OVER_TRANSACTION,
                                             "floorBinds": False, "calldata": {"bytes": bytes_in, "standard": standard}})  # fmt: skip
            words = -(-(22 + level["n"] + f["messageBytes"]) // 32) - -(-(22 + level["n"] + 32) // 32)
            function = (
                TRUTH[("v3", level["n"], level["w"])]["fixed"][level["h"]]
                - FUNCTION_BELOW_ENTRY
                + FUNCTION_PER_STEP * level["steps"]
                - 15 * level["rightTurns"]
                + PER_HASHED_WORD * words
            )
            probe.append(
                {
                    "vector": f["id"],
                    "profile": profile,
                    "messageBytes": f["messageBytes"],
                    "outcome": "ACCEPT",
                    "detail": "returned true",
                    "consistent": True,
                    "gas": function,
                    "callGas": function + 900,
                }
            )
        for contract in ("v2", "v3"):
            entry.append(
                {
                    "vector": negative["id"],
                    "contract": contract,
                    "profile": profile,
                    "inputBytes": 2436,
                    "outcome": "REJECT",
                    "detail": "sig",
                    "consistent": True,
                }
            )
            forms.append(
                {
                    "form": "empty",
                    "contract": contract,
                    "profile": profile,
                    "inputBytes": 0,
                    "outcome": "NO_VERDICT",
                    "detail": "panic 0x11",
                    "meterOk": False,
                    "consistent": True,
                }
            )
            forms.append(
                {
                    "form": "valid",
                    "contract": contract,
                    "profile": profile,
                    "inputBytes": 2596,
                    "outcome": "ACCEPT",
                    "detail": "returned 1",
                    "meterOk": True,
                    "consistent": True,
                }
            )
            limits.append({"input": "valid", "vector": "n32-w4-h10/grid/0", "reference": "n32-w4-h10/grid/0", "contract": contract, "profile": profile, "referenceGas": 320_000, "share": "1/2", "gasLimit": 160_000,
                           "callOk": False, "outcome": "NO_VERDICT", "detail": "no return data", "consistent": True})  # fmt: skip
        probe.append(
            {
                "vector": negative["id"],
                "profile": profile,
                "messageBytes": 32,
                "outcome": "REJECT",
                "detail": "returned false",
                "consistent": True,
            }
        )
        probe.append(
            {
                "vector": "nist/1.0/1",
                "profile": profile,
                "messageBytes": 64,
                "outcome": "ACCEPT",
                "detail": "returned true",
                "consistent": True,
                "gas": 400_000,
                "callGas": 401_000,
            }
        )
        probe.append(
            {"vector": "nist/1.0/2", "profile": profile, "messageBytes": 64, "outcome": "REFUSE", "detail": "hdr", "consistent": True}
        )

    deployments = []
    for profile in profiles:
        for contract, size in (("v2", 5808), ("v3", 7265)):
            deployments.append({"contract": contract, "name": contract.upper(), "origin": "published", "profile": profile, "compiler": "0.8.28" if profile == "published" else "0.8.37", "compiled": True,
                                "runtimeBytes": size, "eip170Headroom": 24_576 - size, "creationBytes": size + 30, "networks": {"capped": {"deployGas": 200 * size}}, "runtimeSansCborSha256": f"code-{contract}"})  # fmt: skip
    deployments.append(
        {
            "contract": "v3",
            "name": "V3",
            "origin": "published",
            "profile": "legacy",
            "compiler": "0.8.37",
            "compiled": False,
            "compileError": "CompilerError: Stack too deep.",
        }
    )

    vectors_doc = {"schema": VECTORS_SCHEMA, "keys": keys, "vectors": vectors}
    vectors_path = tmp_path / "vectors.json"
    vectors_path.write_text(json.dumps(analysis.number_free(vectors_doc), sort_keys=True), encoding="ascii")
    environment = {
        "profiles": [{"id": p} for p in [*profiles, "legacy"]],
        "contracts": [
            {"id": "v2", "entry": True, "n": [32], "hss": False},
            {"id": "v3", "entry": True, "n": [24, 32], "hss": True},
            {"id": "meter", "entry": False},
        ],
        "vectors": {"sha512": hashlib.sha512(vectors_path.read_bytes()).hexdigest()},
    }
    evm = tmp_path / "evm"
    evm.mkdir()
    records = {"environment": environment, "deployments": {"rows": deployments}, "inputs": {"keys": keys, "rows": inputs}, "entry": {"rows": entry}, "probe": {"rows": probe},
               "transactions": {"rows": transactions}, "interface": {"rows": forms}, "gaslimits": {"rows": limits}}  # fmt: skip
    for name, record in records.items():
        (evm / f"{name}.json").write_text(
            json.dumps(analysis.number_free({"schema": f"{SCHEMA}{name}.v1", **record}), sort_keys=True), encoding="ascii"
        )

    v2 = TRUTH[("v2", 32, 4)]
    hss_gas = sorted(_hss_gas(f["levels"]) for f in inputs if f["kind"] == "hss")
    claims = {
        "schema": analysis.CLAIMS_SCHEMA,
        "regressions": [{"id": "fit", "source": "test", "contract": "v2", "set": "LMS_SHA256_M32_H10/LMOTS_SHA256_N32_W4", "samples": 40, "stepsMin": 420, "stepsMax": 570, "perStep": "321.803",
                         "intercept": "111314.667", "rSquared": "0.9956", "worstSteps": 990, "worstGas": 429900, "meanGas": 268677}],
        "readings": [
            {"id": "with-a-range", "source": "test", "contract": "v2", "set": "LMS_SHA256_M32_H10/LMOTS_SHA256_N32_W4", "statistic": "smallest", "gas": v2["fixed"][10] + 315 * 420 - 40 - WARM_DISCOUNT, "stepsWithin": [420, 570]},
            {"id": "warm-only", "source": "test", "contract": "v2", "set": "LMS_SHA256_M32_H10/LMOTS_SHA256_N32_W4", "statistic": "median", "gas": v2["fixed"][10] + 315 * 495 - 60 - WARM_DISCOUNT},
            {"id": "cold-only", "source": "test", "contract": "v2", "set": "LMS_SHA256_M32_H10/LMOTS_SHA256_N32_W4", "statistic": "largest", "gas": v2["fixed"][10] + 315 * 480 - 30},
            {"id": "at-a-gap", "source": "test", "contract": "v2", "set": "LMS_SHA256_M32_H10/LMOTS_SHA256_N32_W4", "statistic": "made up", "gas": v2["fixed"][10] + 315 * 285 - 20},
            {"id": "outside-range", "source": "test", "contract": "v2", "set": "LMS_SHA256_M32_H10/LMOTS_SHA256_N32_W4", "statistic": "made up", "gas": v2["fixed"][10] + 315 * 600 - 20 - WARM_DISCOUNT, "stepsWithin": [420, 570]},
            {"id": "neither", "source": "test", "contract": "v2", "set": "LMS_SHA256_M32_H10/LMOTS_SHA256_N32_W4", "statistic": "made up", "gas": v2["fixed"][10] + 315 * 495 - 61},
        ],
        "hss": [{"id": "hss", "source": "test", "contract": "v3", "min": hss_gas[0] - WARM_DISCOUNT, "median": hss_gas[3] - WARM_DISCOUNT, "max": hss_gas[-1] + 1}],
        "laterRegression": {"id": "later", "source": "test", "set": "LMS_SHA256_M32_H10/LMOTS_SHA256_N32_W4", "setAsStated": "LMS-H10", "perStep": "315", "residualMin": 12, "residualMax": 18, "meanSteps": "505.9"},
    }  # fmt: skip
    claims_path = tmp_path / "claims.json"
    claims_path.write_text(json.dumps(claims), encoding="ascii")
    return {
        "evm": evm,
        "vectors": vectors_path,
        "claims": claims_path,
        "inputs": {f["id"]: f for f in inputs},
        "records": records,
        "hssGas": hss_gas,
    }


def _run(world: dict[str, Any]) -> dict[str, Any]:
    return analysis.analyze(str(world["evm"]), str(world["vectors"]), str(PARAMS), str(world["claims"]))


def _rewrite(world: dict[str, Any], name: str, change: Any) -> None:
    path = world["evm"] / f"{name}.json"
    doc = json.loads(path.read_text(encoding="ascii"))
    change(doc)
    path.write_text(json.dumps(doc, sort_keys=True), encoding="ascii")


def test_the_analysis_gives_back_the_costs_a_synthetic_world_was_built_from(tmp_path: Path) -> None:
    world = _synthetic(tmp_path)
    out = _run(world)
    json.dumps(out)
    assert out["referenceBuild"] == "published" and out["limits"] == {"txGasCap": str(TX_GAS_CAP), "warmDiscount": str(WARM_DISCOUNT)}
    relations = {(r["contract"], r["profile"], r["n"], r["w"]): r for r in out["relations"]}
    for (contract, n, w), truth in TRUTH.items():
        for profile in ("published", "lab"):
            r = relations[(contract, profile, str(n), str(w))]
            assert r["exact"] is True and r["maxResidual"] == "0" and int(r["readings"]) > int(r["unknowns"]) == len(truth["fixed"]) + 2
            expected = {f"fixedH{h}": str(v) for h, v in truth["fixed"].items()} | {
                "perStep": str(truth["perStep"]),
                "perRightTurn": str(truth["perRightTurn"]),
            }
            assert r["coefficients"] == expected
    # the right turns the readings covered are reported per height
    assert relations[("v3", "published", "32", "4")]["rightTurnsMeasured"] == {"5": ["0", "4"], "10": ["0", "10"], "15": ["0", "15"]}
    c = out["consistency"]
    zero = (
        "entryInconsistent",
        "functionInconsistent",
        "negativeAcceptedAnywhere",
        "negativeWithoutAVerdict",
        "nistDisagreements",
        "nistWithoutAVerdict",
        "formsInconsistent",
        "gasLimitInconsistent",
    )
    assert all(c[k] == "0" for k in zero)
    assert c["negativeCases"] == "1" and c["nistCases"] == "2" and c["levelsRecounted"] == "43" and c["hssComposedFromLmsSignatures"] == "8"
    assert c["buildsCompared"] == ["lab", "published"]
    # every accepted entry reading, the HSS ones included, was checked against its warm reading
    assert int(c["acceptedReadingsWithAWarmReading"]) == sum(1 for r in world["records"]["entry"]["rows"] if "gas" in r)
    overhead = {(o["contract"], o["profile"]): o for o in out["callOverhead"]}[("v3", "published")]
    assert overhead["distinct"] == [str(METER_OVER_TRANSACTION)] and overhead["explainedByOneWordOfMemory"] is False
    builds = {(b["contract"], b["profile"]): b for b in out["builds"]}
    assert builds[("v3", "lab")]["sameCodeAsReferenceBuild"] is True and builds[("v3", "published")]["eip170Headroom"] == str(24_576 - 7265)
    assert builds[("v3", "legacy")] == {
        "contract": "v3",
        "name": "V3",
        "origin": "published",
        "profile": "legacy",
        "compiler": "0.8.37",
        "compiled": False,
        "compileError": "CompilerError: Stack too deep.",
    }


def test_a_measured_height_is_repeated_and_an_unmeasured_one_is_derived_and_labelled(tmp_path: Path) -> None:
    world = _synthetic(tmp_path)
    sets = {(s["set"], s["contract"], s["profile"]): s for s in _run(world)["sets"]}
    measured = sets[("LMS_SHA256_M32_H10/LMOTS_SHA256_N32_W4", "v3", "published")]
    st = counts.step_stats(32, 4)
    assert measured["height"] == "measured" and measured["signatures"] == "1024" and measured["signatureBytes"] == "2508"
    assert measured["steps"] == {"min": "45", "mean": analysis.decimal(st.mean, 1), "tail32": str(st.upper_tail["2^-32"]), "max": "990"}
    assert measured["relationGas"]["max"] == str(155_000 + 339 * 990)
    assert measured["relationGas"]["min"] == str(155_000 + 339 * 45 - 15 * 10)
    assert measured["relationGas"]["mean"] == str(analysis.rnd(155_000 + 339 * st.mean - 15 * 5))
    # beside what the relation gives, the readings themselves: five signatures of this key, each of them a reading
    own = [world["inputs"][f"n32-w4-h10/grid/{i}"]["levels"][0] for i in range(5)]
    gases = [_entry_gas("v3", level) for level in own]
    assert measured["measured"] == {
        "readings": "5",
        "gasMin": str(min(gases)),
        "gasMax": str(max(gases)),
        "stepsMin": str(min(x["steps"] for x in own)),
        "stepsMax": str(max(x["steps"] for x in own)),
    }
    first = own[0]
    tx = measured["transaction"]
    assert tx["vector"] == "n32-w4-h10/grid/0" and tx["executionGas"] == str(_entry_gas("v3", first) - METER_OVER_TRANSACTION)
    assert tx["atMaxSteps"] == str(int(tx["gasUsed"]) + 339 * (990 - first["steps"]) - 15 * (0 - first["rightTurns"]))
    assert tx["atMaxStepsShareOfCap"] == analysis.percent(int(tx["atMaxSteps"]), TX_GAS_CAP)
    # heights 20 and 25 follow the measured increments of w = 4: 5,000 then 5,300, growing by 300 each time
    h20, h25 = (
        sets[("LMS_SHA256_M32_H20/LMOTS_SHA256_N32_W4", "v3", "published")],
        sets[("LMS_SHA256_M32_H25/LMOTS_SHA256_N32_W4", "v3", "published")],
    )
    assert (h20["height"], h25["height"]) == ("derived", "derived") and "transaction" not in h20 and "measured" not in h20
    assert h20["relationGas"]["max"] == str(155_000 + 5_300 + 5_600 + 339 * 990)
    assert h25["relationGas"]["max"] == str(155_000 + 5_300 + 5_600 + 5_900 + 339 * 990)
    # w = 8 was measured at two heights and its five levels cost what those of w = 4 cost: height 15 is derived
    w8 = sets[("LMS_SHA256_M32_H15/LMOTS_SHA256_N32_W8", "v3", "published")]
    assert w8["height"] == "derived" and w8["relationGas"]["max"] == str(85_000 + 5_300 + 339 * counts.step_stats(32, 8).maximum)
    # w = 2 costs one unit more over the same five levels: nothing is extrapolated for it
    assert ("LMS_SHA256_M32_H10/LMOTS_SHA256_N32_W2", "v3", "published") in sets
    assert ("LMS_SHA256_M32_H15/LMOTS_SHA256_N32_W2", "v3", "published") not in sets
    # v2 was measured at heights 5 and 10 only, and has no third height to bend the increments with
    assert ("LMS_SHA256_M32_H15/LMOTS_SHA256_N32_W4", "v2", "published") not in sets
    # nothing at all for a digest length that was not measured
    assert not [s for s in sets if "N24" in s[0]]


def test_published_readings_are_solved_for_whole_steps_never_fitted(tmp_path: Path) -> None:
    world = _synthetic(tmp_path)
    rep = _run(world)["reproduction"]
    readings = {r["id"]: r for r in rep["readings"]}
    # every possible reading it equals is listed; the authors' own step range marks the ones inside it and removes none
    assert readings["with-a-range"]["solutions"] == [{"access": "warm", "steps": "420", "rightTurns": "4", "insidePublishedSteps": True}]
    assert readings["with-a-range"]["achievableSteps"] == {
        "count": "61",
        "min": "45",
        "max": "990",
        "spacing": "15",
        "missing": ["285", "540", "795"],
    }
    assert readings["with-a-range"]["publishedSteps"] == ["420", "570"]
    assert readings["outside-range"]["solutions"] == [{"access": "warm", "steps": "600", "rightTurns": "2", "insidePublishedSteps": False}]
    assert readings["warm-only"]["solutions"] == [{"access": "warm", "steps": "495", "rightTurns": "6"}]
    assert readings["cold-only"]["solutions"] == [{"access": "cold", "steps": "480", "rightTurns": "3"}]
    assert "publishedSteps" not in readings["warm-only"]
    # 285 steps is a multiple of 15 that no digest produces: a figure there is no possible reading
    assert readings["at-a-gap"]["solutions"] == [] and readings["neither"]["solutions"] == []
    # 1,342 possible readings over a range of 300,276 whole numbers
    assert readings["neither"]["chanceForAnArbitraryFigure"] == "671/150138" and readings["neither"]["chanceAboutOneIn"] == "224"
    later = rep["later"]
    # no contract is named: every exact relation of the same n and w is listed, and only v2's part per step equals it
    assert later["measuredPerStep"] == {"v2": "315", "v3": "339"} and later["published"]["perStep"] == "315"
    assert "contract" not in later and later["setAsStated"] == "LMS-H10"
    assert later["exactMeanSteps"] == later["published"]["meanSteps"] == analysis.decimal(counts.step_stats(32, 4).mean, 1)
    fit = rep["regressions"][0]
    assert fit["measured"] == {
        "fixedCold": "117057",
        "fixedWarm": "114557",
        "perStep": "315",
        "perRightTurn": "-10",
        "exact": True,
        "readings": "11",
    }
    worst = fit["points"][-1]
    assert (worst["steps"], worst["relationColdHigh"], worst["relationColdLow"], worst["relationWarmHigh"]) == (
        "990",
        "428907",
        "428807",
        "426407",
    )
    assert worst["published"] == str(analysis.rnd(Fraction("111314.667") + Fraction("321.803") * 990))
    assert worst["publishedOverColdHighPercent"] == analysis.percent(Fraction("111314.667") + Fraction("321.803") * 990 - 428907, 428907, 2)


def test_two_level_readings_give_back_their_parts_and_published_figures_are_placed_among_readings(tmp_path: Path) -> None:
    world = _synthetic(tmp_path)
    out = _run(world)
    row = next(h for h in out["hss"] if (h["contract"], h["profile"], h["n"], h["heights"]) == ("v3", "published", "32", ["10", "10"]))
    assert row["readings"] == "8" and row["signatureBytes"] == "5076" and row["publicKeyBytes"] == "60"
    assert row["relation"]["exact"] is True and row["relation"]["coefficients"] == {k: str(v) for k, v in TRUTH_HSS.items()}
    gas = world["hssGas"]
    assert (row["measured"]["gasMin"], row["measured"]["gasMax"]) == (str(gas[0]), str(gas[-1]))
    st = counts.step_stats(32, 4)
    t = TRUTH_HSS
    # what the relation gives at the fewest and the most steps is kept apart from what was read
    assert row["relationGas"]["max"] == str(t["fixed"] + (t["perTopStep"] + t["perBottomStep"]) * st.maximum)
    assert row["relationGas"]["min"] == str(
        t["fixed"] + (t["perTopStep"] + t["perBottomStep"]) * st.minimum + 10 * (t["perTopRightTurn"] + t["perBottomRightTurn"])
    )
    item = out["reproduction"]["hss"][0]
    assert item["measuredReadings"] == {
        "readings": "8",
        "coldMin": str(gas[0]),
        "coldMax": str(gas[-1]),
        "warmMin": str(gas[0] - WARM_DISCOUNT),
        "warmMax": str(gas[-1] - WARM_DISCOUNT),
    }
    # the published figures are placed among the readings taken, one by one; the one above them all is said to be outside
    assert item["publishedInsideMeasuredWarmReadings"] == {"min": True, "median": True, "max": False}
    assert item["relationCold"] == row["relationGas"]
    # with fewer readings than unknowns plus one there is no relation, and nothing derived
    _rewrite(
        world,
        "entry",
        lambda d: d.update(
            {"rows": [r for r in d["rows"] if not (r["vector"].startswith("hss-series/") and int(r["vector"].split("/")[1]) >= 5)]}
        ),
    )
    short = next(h for h in _run(world)["hss"] if (h["contract"], h["profile"]) == ("v3", "published"))
    assert (
        short["readings"] == "5" and short["relation"] == {"readings": "5", "unknowns": "5", "fitted": False} and "relationGas" not in short
    )


def test_whole_messages_cost_what_the_extra_hashed_words_cost(tmp_path: Path) -> None:
    world = _synthetic(tmp_path)
    whole = _run(world)["wholeMessage"]
    rel = next(r for r in whole["relations"] if (r["profile"], r["n"], r["w"]) == ("published", "32", "4"))
    assert rel["exact"] is True and rel["coefficients"]["perStep"] == str(FUNCTION_PER_STEP)
    # the same source in two contracts: what differs between them is reported, part by part
    assert rel["entryPointOverProbe"] == {
        "fixed": {"5": str(FUNCTION_BELOW_ENTRY), "10": str(FUNCTION_BELOW_ENTRY), "15": str(FUNCTION_BELOW_ENTRY)},
        "perStep": str(339 - FUNCTION_PER_STEP),
        "perRightTurn": "0",
    }
    lengths = {r["messageBytes"]: r for r in whole["lengths"] if r["profile"] == "published"}
    assert {k: v["overA32ByteMessage"] for k, v in lengths.items()} == {
        "0": str(-PER_HASHED_WORD),
        "64": str(PER_HASHED_WORD),
        "371": str(PER_HASHED_WORD * 11),
    }
    assert lengths["371"]["hashedBytes"] == str(22 + 32 + 371) and lengths["371"]["hashedWords"] == "14"


def test_two_signatures_under_one_leaf_are_counted_and_one_alone_reveals_one_digest(tmp_path: Path) -> None:
    world = _synthetic(tmp_path)
    reuse = _run(world)["reuse"]
    assert [r["group"] for r in reuse] == ["reuse-n32"]
    item = reuse[0]
    assert item["sameLeafAtLevel"] == "0" and [v["leaves"] for v in item["vectors"]] == [["9"], ["9"]]
    assert item["vectors"][0]["onChain"] == {"v2": "ACCEPT (returned 1)", "v3": "ACCEPT (returned 1)", "function": "ACCEPT (returned true)"}
    shape = counts.ots_shape(32, 4)
    digits = [counts.digits_of(bytes.fromhex(world["inputs"][f"reuse-n32/{i}"]["levels"][0]["digest"]), shape) for i in range(2)]
    share = counts.forward_fraction(digits, shape)
    assert share > Fraction(2, 1 << 256)
    revealed = item["revealed"]
    assert revealed["digestBits"] == "256" and revealed["oneSignatureAloneDigests"] == "1"
    assert abs(float(revealed["shareOfAllDigestsIsOneIn2ToThe"]) - (256 - (share.numerator.bit_length() - 1))) < 1.1
    assert abs(float(revealed["twoSignaturesDigestsLog2"]) + float(revealed["shareOfAllDigestsIsOneIn2ToThe"]) - 256) < 0.05


def test_the_sample_of_digest_pairs_is_reproducible_and_ordered() -> None:
    sample = analysis.exposure_sample(24, 4, 7)
    assert sample == analysis.exposure_sample(24, 4, 7)
    assert (sample["n"], sample["w"], sample["pairs"]) == (24, 4, 7)
    assert Fraction(sample["least"]) <= Fraction(sample["median"]) <= Fraction(sample["most"]) < 192
    shape = counts.ots_shape(24, 4)
    values = []
    for i in range(7):
        a, b = (hashlib.sha512(f"{analysis.SAMPLE_LABEL}24/4/{i}/{side}".encode("ascii")).digest()[:24] for side in ("a", "b"))
        values.append(analysis.exposure_bits([counts.digits_of(a, shape), counts.digits_of(b, shape)], shape))
    # the median of an odd number of values is the middle one
    assert Fraction(sample["median"]) == sorted(values)[3] and Fraction(sample["least"]) == min(values)
    with pytest.raises(analysis.AnalysisError):
        analysis.exposure_sample(24, 4, 6)
    # one digest twice reveals one digest: all 192 bits
    a = hashlib.sha512(b"one digest").digest()[:24]
    assert analysis.exposure_bits([counts.digits_of(a, shape), counts.digits_of(a, shape)], shape) == 192


def test_a_difference_of_one_unit_is_explained_only_by_one_rule_that_fits_every_length() -> None:
    def quadratic(length: int, offset: int) -> int:
        a = -(-length // 32) + offset
        return (a + 1) ** 2 // 512 - a**2 // 512

    lengths = (860, 980, 1380, 1460, 1540, 1580, 1700, 2436, 2596, 2660, 2756, 2780, 4548, 4708, 4848, 5036, 5156, 8772, 8932)
    points = [(length, 2838 + quadratic(length, 6)) for length in lengths]
    fit = analysis.memory_word_fit(points)
    assert fit == {
        "inputLengths": len(lengths),
        "distinct": [2838, 2839],
        "explainedByOneWordOfMemory": True,
        "wordsInUseBeforeTheInput": 6,
        "constant": 2838,
    }
    # a spread that follows no such rule is reported as not explained
    odd = [(length, 2838 + (i % 2)) for i, length in enumerate(lengths)]
    assert analysis.memory_word_fit(odd)["explainedByOneWordOfMemory"] is False
    # a difference that does not vary needs no explanation and gets none, even where one rule happens to fit it: at
    # these three lengths only one count of words already in use gives the same memory step for all three
    assert analysis.memory_word_fit([(length, 2838) for length in lengths]) == {
        "inputLengths": len(lengths),
        "distinct": [2838],
        "explainedByOneWordOfMemory": False,
    }
    three = (860, 1380, 8772)
    assert [o for o in range(33) if len({quadratic(length, o) for length in three}) == 1] == [23]
    assert analysis.memory_word_fit([(length, 2838) for length in three]) == {
        "inputLengths": 3,
        "distinct": [2838],
        "explainedByOneWordOfMemory": False,
    }


def test_the_precompile_floors_are_each_call_at_its_own_input_length(tmp_path: Path) -> None:
    world = _synthetic(tmp_path)
    x = _run(world)["xmss"]
    xmss = {s["set"]: s for s in x["sets"]}
    ten = xmss["XMSS-SHA2_10_256"]
    assert ten["inputBytes"] == {"f": "96", "prf": "96", "h": "128", "hMsg": "160"}
    # 45 steps: one H_msg of 160 bytes; per step one F and two PRF of 96 bytes; 76 nodes of one H of 128 bytes and three PRF
    assert ten["min"] == {
        "steps": "45",
        "sha256Calls": str(1 + 3 * 45 + 4 * 76),
        "precompileGasFloor": str(220 + 45 * 3 * 196 + 76 * (208 + 3 * 196)),
    }
    short = xmss["XMSS-SHA2_10_192"]
    assert short["inputBytes"] == {"f": "52", "prf": "60", "h": "76", "hMsg": "108"} and short["len"] == "51"
    lms = {s["set"]: s for s in x["lmsForComparison"]}
    row = lms["LMS_SHA256_M32_H10/LMOTS_SHA256_N32_W4"]
    mean = counts.step_stats(32, 4).mean
    # the digest of an 86-byte input, one 55-byte call per step, the 2,166-byte one-time key, the 54-byte leaf, ten 86-byte nodes
    floor = (100 + 96) + mean * (100 + 84) + (100 + 60 + 12 * 68) + (100 + 84) + 10 * (100 + 96)
    assert row["precompileGasFloorAtMean"] == str(analysis.rnd(floor)) and row["meanSha256Calls"] == str(analysis.rnd(13 + mean))
    assert row["height"] == "measured" and row["relationGasAtMean"] == str(analysis.rnd(155_000 + 339 * mean - 15 * 5))
    assert row["relationOverFloor"] == analysis.decimal(Fraction(int(row["relationGasAtMean"]), int(row["precompileGasFloorAtMean"])), 2)


def test_negative_cases_and_nist_vectors_are_reported_as_they_were_read(tmp_path: Path) -> None:
    world = _synthetic(tmp_path)
    out = _run(world)
    assert out["negatives"] == [
        {"vector": "n32-w4-h5/grid/0!msg-bit", "kind": "lms", "base": "n32-w4-h5/grid/0", "mutation": "msg-bit", "readable": True, "offChain": {"hsslms": "INVALID", "pyhsslms": "INVALID"},
         "onChain": {"v2": "REJECT (sig)", "v3": "REJECT (sig)", "function": "REJECT (returned false)"}, "sameInEveryBuild": True}
    ]  # fmt: skip
    assert [(n["vector"], n["function"], n["agrees"]) for n in out["nist"]] == [
        ("nist/1.0/1", "ACCEPT (returned true)", "yes"),
        ("nist/1.0/2", "REFUSE (hdr)", "yes"),
    ]
    assert (
        out["forms"]["sameInEveryBuild"] is True
        and out["gasLimits"]["sameInEveryBuild"] is True
        and out["gasLimits"]["sameForEveryContract"] is True
    )
    assert {(r["form"], r["outcome"]) for r in out["forms"]["rows"]} == {("empty", "NO_VERDICT"), ("valid", "ACCEPT")}
    assert out["gasLimits"]["rows"][0]["reference"] == "n32-w4-h10/grid/0"

    # an accepted negative case is counted, wherever it was accepted
    def accept(d: dict[str, Any]) -> None:
        for r in d["rows"]:
            if r["vector"].endswith("!msg-bit") and r["contract"] == "v3" and r["profile"] == "lab":
                r.update(
                    {
                        "outcome": "ACCEPT",
                        "detail": "returned 1",
                        "consistent": False,
                        "gas": "300000",
                        "warmGas": str(300000 - WARM_DISCOUNT),
                    }
                )

    _rewrite(world, "entry", accept)
    bad = _run(world)
    assert bad["consistency"]["negativeAcceptedAnywhere"] == "1" and bad["consistency"]["entryInconsistent"] == "1"
    assert bad["negatives"][0]["sameInEveryBuild"] is False


def test_a_case_without_a_verdict_is_neither_agreement_nor_disagreement(tmp_path: Path) -> None:
    world = _synthetic(tmp_path)

    def starve(d: dict[str, Any]) -> None:
        for r in d["rows"]:
            if r["vector"] == "nist/1.0/2":
                r.update({"outcome": "NO_VERDICT", "detail": "no return data"})
            if r["vector"].endswith("!msg-bit"):
                r.update({"outcome": "NO_VERDICT", "detail": "panic 0x11"})

    _rewrite(world, "probe", starve)
    out = _run(world)
    # NIST expects no acceptance and the function gave no verdict: that is not agreement
    assert [(n["vector"], n["agrees"]) for n in out["nist"]] == [("nist/1.0/1", "yes"), ("nist/1.0/2", "no verdict")]
    c = out["consistency"]
    assert (c["nistDisagreements"], c["nistWithoutAVerdict"], c["negativeWithoutAVerdict"], c["negativeAcceptedAnywhere"]) == (
        "0",
        "1",
        "1",
        "0",
    )

    # a NIST vector the function answers the other way is a disagreement
    def reject(d: dict[str, Any]) -> None:
        for r in d["rows"]:
            if r["vector"] == "nist/1.0/1":
                r.update({"outcome": "REJECT", "detail": "returned false"})
                del r["gas"], r["callGas"]

    _rewrite(world, "probe", reject)
    assert _run(world)["consistency"]["nistDisagreements"] == "1"
    # a form or a starved call recorded as contradicting its expectation is counted
    world = _synthetic(tmp_path / "b")
    _rewrite(world, "interface", lambda d: d["rows"][0].update({"consistent": False}))
    _rewrite(world, "gaslimits", lambda d: d["rows"][0].update({"consistent": False}))
    c = _run(world)["consistency"]
    assert (c["formsInconsistent"], c["gasLimitInconsistent"]) == ("1", "1")


def test_one_reading_off_by_a_unit_of_gas_ends_every_figure_that_leaned_on_it(tmp_path: Path) -> None:
    world = _synthetic(tmp_path)

    def nudge(doc: dict[str, Any]) -> None:
        row = next(r for r in doc["rows"] if r["contract"] == "v3" and r["profile"] == "published" and r["vector"] == "n32-w8-h5/grid/1")
        row["gas"] = str(int(row["gas"]) + 1)
        row["warmGas"] = str(int(row["warmGas"]) + 1)

    _rewrite(world, "entry", nudge)
    out = _run(world)
    relation = next(r for r in out["relations"] if (r["contract"], r["profile"], r["n"], r["w"]) == ("v3", "published", "32", "8"))
    assert relation["fitted"] is True and relation["exact"] is False and relation["maxResidual"] != "0"
    assert not [s for s in out["sets"] if s["contract"] == "v3" and s["profile"] == "published" and s["w"] == "8"]
    assert [s for s in out["sets"] if s["contract"] == "v3" and s["profile"] == "lab" and s["w"] == "8"]
    assert [s for s in out["sets"] if s["contract"] == "v3" and s["profile"] == "published" and s["w"] == "4"]


def test_an_analysis_is_refused_when_its_inputs_do_not_belong_together(tmp_path: Path) -> None:
    world = _synthetic(tmp_path)
    world["vectors"].write_bytes(world["vectors"].read_bytes() + b" ")
    with pytest.raises(analysis.AnalysisError, match="not the ones"):
        _run(world)
    world = _synthetic(tmp_path / "b")
    _rewrite(world, "entry", lambda d: d["rows"][0].update({"warmGas": str(int(d["rows"][0]["warmGas"]) + 1)}))
    with pytest.raises(analysis.AnalysisError, match="warm reading"):
        _run(world)
    # the warm reading of an HSS signature is checked like any other
    world = _synthetic(tmp_path / "b2")
    _rewrite(
        world, "entry", lambda d: [r.update({"warmGas": str(int(r["warmGas"]) + 1)}) for r in d["rows"] if r["vector"] == "hss-series/0/0"]
    )
    with pytest.raises(analysis.AnalysisError, match="warm reading"):
        _run(world)
    world = _synthetic(tmp_path / "c")
    _rewrite(world, "inputs", lambda d: d["rows"][0]["levels"][0].update({"steps": str(int(d["rows"][0]["levels"][0]["steps"]) + 1)}))
    with pytest.raises(analysis.AnalysisError, match="steps counted here"):
        _run(world)
    # the right turns drive the relation: they are read again from the bytes too
    world = _synthetic(tmp_path / "c2")
    _rewrite(world, "inputs", lambda d: d["rows"][1]["levels"][0].update({"rightTurns": "0"}))
    with pytest.raises(analysis.AnalysisError, match="steps counted here"):
        _run(world)
    world = _synthetic(tmp_path / "d")
    _rewrite(world, "probe", lambda d: d.update({"schema": "something else"}))
    with pytest.raises(analysis.AnalysisError, match="schema"):
        _run(world)
    world = _synthetic(tmp_path / "e")
    _rewrite(world, "interface", lambda d: d["rows"][0].update({"meterOk": True}))
    with pytest.raises(analysis.AnalysisError, match="Meter"):
        _run(world)
    world = _synthetic(tmp_path / "f")
    # a published reading for a height with no exact relation cannot be compared, and is not skipped
    doc = json.loads(world["claims"].read_text(encoding="ascii"))
    doc["readings"][0]["set"] = "LMS_SHA256_M32_H15/LMOTS_SHA256_N32_W4"
    world["claims"].write_text(json.dumps(doc), encoding="ascii")
    with pytest.raises(analysis.AnalysisError, match="no exact relation"):
        _run(world)
    # a gas figure beside anything but an accepted signature, in either record, is refused
    world = _synthetic(tmp_path / "g")
    _rewrite(world, "entry", lambda d: [r.update({"gas": "1", "warmGas": "1"}) for r in d["rows"] if r["outcome"] == "REJECT"])
    with pytest.raises(analysis.AnalysisError, match="without an accepted signature"):
        _run(world)
    world = _synthetic(tmp_path / "h")
    _rewrite(world, "probe", lambda d: [r.update({"gas": "1"}) for r in d["rows"] if r["outcome"] == "REFUSE"])
    with pytest.raises(analysis.AnalysisError, match="without an accepted signature"):
        _run(world)
    # a transaction on the calldata floor has no execution gas to read off its receipt
    world = _synthetic(tmp_path / "i")
    _rewrite(world, "transactions", lambda d: d["rows"][0].update({"floorBinds": True}))
    with pytest.raises(analysis.AnalysisError, match="calldata floor"):
        _run(world)
    # a negative case with no reading on a contract that takes it is an error, not an empty cell
    world = _synthetic(tmp_path / "j")
    _rewrite(
        world,
        "entry",
        lambda d: d.update({"rows": [r for r in d["rows"] if not (r["vector"].endswith("!msg-bit") and r["contract"] == "v2")]}),
    )
    with pytest.raises(analysis.AnalysisError, match="no reading on v2"):
        _run(world)


def test_the_command_line_writes_a_canonical_record_and_reports_what_it_cannot_analyse(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    world = _synthetic(tmp_path)
    out = tmp_path / "out"
    assert (
        main(
            [
                "analyze",
                "--evm",
                str(world["evm"]),
                "--vectors",
                str(world["vectors"]),
                "--params",
                str(PARAMS),
                "--claims",
                str(world["claims"]),
                "--out",
                str(out),
            ]
        )
        == 0
    )
    raw = (out / "analysis.json").read_bytes()
    assert raw == (canonicalize(json.loads(raw)) + "\n").encode("ascii")
    assert json.loads(raw)["schema"] == SCHEMA + "analysis.v1"
    os.remove(world["evm"] / "entry.json")
    assert (
        main(
            [
                "analyze",
                "--evm",
                str(world["evm"]),
                "--vectors",
                str(world["vectors"]),
                "--params",
                str(PARAMS),
                "--claims",
                str(world["claims"]),
                "--out",
                str(out),
            ]
        )
        == 1
    )
    assert "cannot analyse" in capsys.readouterr().err
    assert main(["counts", "--params", str(PARAMS)]) == 0
    printed = capsys.readouterr().out
    assert printed.count("\n") == 40 and "LMS_SHA256_M32_H10/LMOTS_SHA256_N32_W4: key 56 B, signature 2508 B, steps 45..990" in printed
    assert main(["analyze"]) == 64
