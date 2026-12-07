"""QL-04 security margins: formulas against typed standards tables, hand-worked answers, and
independent recomputation of every measured or simulated quantity."""

from __future__ import annotations

import copy
import decimal
import hashlib
import json
import math
import re
from fractions import Fraction
from typing import Any

import pytest
from conftest import repo_path

from walletwall_quantum import artifact
from walletwall_quantum.jcs import canonicalize
from walletwall_quantum.jsonstrict import admit
from walletwall_quantum.margins import KINDS, MODEL_ID, categories, composition, exact, grover, hashes, model, validation
from walletwall_quantum.margins import __main__ as cli

PARAMS_PATH = repo_path("experiments", "ql04", "security-margins-01.params.json")
VALIDATION_PATH = repo_path("experiments", "ql04", "generic-attack-validation.params.json")


def load(path: str) -> Any:
    with open(path, "rb") as fh:
        return admit(fh.read())


@pytest.fixture(scope="module")
def params() -> Any:
    return load(PARAMS_PATH)


@pytest.fixture(scope="module")
def results(params: Any) -> Any:
    return model.run_model(params)


# ---------------------------------------------------------------- exact arithmetic


def test_constants_match_floating_point() -> None:
    assert abs(float(exact.PI_50) - math.pi) < 1e-15
    assert abs(float(exact.LOG2_PI_OVER_4) - math.log2(math.pi / 4)) < 1e-11
    assert abs(float(exact.CORE_SVP_CLASSICAL) - math.log2(math.sqrt(3 / 2))) < 1e-11
    assert abs(float(exact.CORE_SVP_QUANTUM) - math.log2(math.sqrt(13 / 9))) < 1e-11
    assert abs(float(exact.CORE_SVP_FLOOR) - math.log2(math.sqrt(4 / 3))) < 1e-11
    assert abs(float(exact.SPLIT_REPEAT_EQUAL_WORK_PROBABILITY) - (1 - math.exp(-(math.pi**2) / 4))) < 1e-6
    assert exact.fmt(exact.SPLIT_REPEAT_EQUAL_WORK_PROBABILITY, 3) == "0.915"


def test_constants_do_not_depend_on_the_callers_decimal_context() -> None:
    # Recompute every constant under a hostile ambient context (9 digits, truncation): same values.
    with decimal.localcontext() as ctx:
        ctx.prec = 9
        ctx.rounding = decimal.ROUND_DOWN
        assert exact._log2_ratio(decimal.Decimal(exact.PI_50), decimal.Decimal(4), halve=False) == exact.LOG2_PI_OVER_4
        assert exact._half_log2(3, 2) == exact.CORE_SVP_CLASSICAL
        assert exact._half_log2(13, 9) == exact.CORE_SVP_QUANTUM
        assert exact._half_log2(4, 3) == exact.CORE_SVP_FLOOR
        assert exact._split_repeat_crossover() == exact.SPLIT_REPEAT_EQUAL_WORK_PROBABILITY
    assert exact.fmt(exact.LOG2_PI_OVER_4, 9) == "-0.348503871"


def test_constants_round_to_the_published_three() -> None:
    # The designers print 0.292, 0.265 and 0.2075.
    assert exact.fmt(exact.CORE_SVP_CLASSICAL, 3) == "0.292"
    assert exact.fmt(exact.CORE_SVP_QUANTUM, 3) == "0.265"
    assert exact.fmt(exact.CORE_SVP_FLOOR, 4) == "0.2075"


@pytest.mark.parametrize(
    ("value", "digits", "text"),
    [
        (Fraction(1, 2), 0, "0"),  # half to even
        (Fraction(3, 2), 0, "2"),
        (Fraction(5, 2), 0, "2"),
        (Fraction(-1, 3), 4, "-0.3333"),
        (Fraction(256), 4, "256"),
        (Fraction(1279, 10), 4, "127.9"),
        (Fraction(1, 8), 2, "0.12"),  # 0.125 -> 0.12 (half to even)
        (Fraction(3, 8), 2, "0.38"),  # 0.375 -> 0.38
        (Fraction(-1, 100000), 4, "0"),
    ],
)
def test_fmt_is_exact_half_even(value: Fraction, digits: int, text: str) -> None:
    assert exact.fmt(value, digits) == text


@pytest.mark.parametrize("bad", ["1e3", " 1", "1.", ".5", "1/0", "+1", "0x10", "", "1/2/3", "01", True, 5, None, "9" * 65])
def test_parse_refuses_anything_but_plain_numbers(bad: Any) -> None:
    with pytest.raises(exact.ExactError):
        exact.parse(bad)


def test_parse_accepts_rationals_and_decimals() -> None:
    assert exact.parse("158.6") == Fraction(1586, 10)
    assert exact.parse("3/2") == Fraction(3, 2)
    assert exact.parse("-7") == -7
    assert exact.ratio(Fraction(512, 3)) == "512/3"


@pytest.mark.parametrize("bad", ["1_0", " 1", "+1", "-1", "01", "1.0", "", True, 1, None, "1e2", "1234567890"])
def test_count_refuses_everything_int_would_tolerate(bad: Any) -> None:
    with pytest.raises(exact.ExactError, match="NOT_A_COUNT"):
        exact.count(bad)


def test_count_range() -> None:
    assert exact.count("0") == 0 and exact.count("512", 1, 4096) == 512
    with pytest.raises(exact.ExactError, match="COUNT_OUT_OF_RANGE"):
        exact.count("6", 0, 5)
    with pytest.raises(exact.ExactError, match="COUNT_OUT_OF_RANGE"):
        exact.count("0", 1, 5)


# ---------------------------------------------------------------- hash strengths


def test_every_typed_standards_cell_is_reproduced(results: Any) -> None:
    agreement = results["standardsAgreement"]
    disagreeing = [c for c in agreement["cells"] if not c["agrees"]]
    assert disagreeing == []
    assert agreement["allAgree"] is True
    assert int(agreement["cellsChecked"]) == len(agreement["cells"]) == 96
    # 94 cells are reproduced; the other two are SHA-1's collision strength in two tables, where
    # the standard states LESS than the generic 80 bits and the model only flags the break.
    assert (agreement["cellsReproduced"], agreement["cellsWhereTheStandardStatesLess"]) == ("94", "2")
    less = [c for c in agreement["cells"] if c["relation"] == "standard-states-less"]
    assert {(c["function"], c["property"]) for c in less} == {("sha-1", "collision")}
    assert {t["id"] for t in agreement["tables"]} == {"fips202-table4", "sp800-107r1-table1", "ir8547-table8"}


@pytest.mark.parametrize(
    ("name", "prop", "d", "length", "bits"),
    [
        # Typed here a second time, by hand, so that a slip in the parameter file cannot hide.
        ("sha-512", "collision", None, 0, 256),
        ("sha-512", "preimage", None, 0, 512),
        ("sha-512", "second-preimage", None, 118, 394),  # SP 800-107r1 Table 1: 394-512
        ("sha-512", "second-preimage", None, 16, 496),
        ("sha-256", "second-preimage", None, 24, 232),  # SP 800-107r1 Appendix A example
        ("sha-224", "second-preimage", None, 55, 201),  # FIPS 202 Table 4: min(224, 256 - L)
        ("sha-384", "second-preimage", None, 118, 384),  # the long-message term never binds
        ("sha-512/256", "second-preimage", None, 118, 256),
        ("sha-1", "second-preimage", None, 55, 105),
        ("sha3-256", "preimage", None, 0, 256),
        ("shake128", "preimage", 224, 0, 128),  # FIPS 202 text below Table 4
        ("shake256", "preimage", 224, 0, 224),
        ("shake256", "collision", 224, 0, 112),
        ("shake256", "collision", 512, 0, 256),
        ("shake256", "collision", 384, 0, 192),
        ("keccak-256", "collision", None, 0, 128),
        ("keccak-256", "collision", 160, 0, 80),
        ("sha-256", "second-preimage", 130, 0, 130),  # SP 800-107r1 section 5.1
    ],
)
def test_hand_typed_strengths(name: str, prop: str, d: int | None, length: int, bits: int) -> None:
    assert hashes.classical_strength(hashes.function(name), prop, d, length) == bits


def test_hash_model_refusals() -> None:
    sha512 = hashes.function("sha-512")
    with pytest.raises(hashes.HashModelError, match="MESSAGE_LONGER_THAN_LIMIT"):
        hashes.classical_strength(sha512, "second-preimage", None, 119)
    with pytest.raises(hashes.HashModelError, match="BAD_TRUNCATION"):
        hashes.classical_strength(sha512, "collision", 513)
    with pytest.raises(hashes.HashModelError, match="OUTPUT_LENGTH_REQUIRED"):
        hashes.classical_strength(hashes.function("shake256"), "collision")
    with pytest.raises(hashes.HashModelError, match="UNKNOWN_PROPERTY"):
        hashes.classical_strength(sha512, "multicollision")
    with pytest.raises(hashes.HashModelError, match="UNKNOWN_HASH_FUNCTION"):
        hashes.function("md5")
    with pytest.raises(hashes.HashModelError, match="NEGATIVE_MESSAGE_LENGTH"):
        hashes.classical_strength(sha512, "second-preimage", None, -1)


def test_length_limits_are_the_standards_limits() -> None:
    # 2^64 bits in 512-bit blocks and 2^128 bits in 1024-bit blocks.
    assert hashes.function("sha-256").max_blocks_log2 == 55
    assert hashes.function("sha-512").max_blocks_log2 == 118


def test_capacity_limited_says_which_term_is_the_smaller() -> None:
    assert hashes.capacity_limited(hashes.function("shake128"), "preimage", 512)
    assert hashes.capacity_limited(hashes.function("shake256"), "second-preimage", 1024)
    assert not hashes.capacity_limited(hashes.function("shake256"), "preimage", 256)
    assert not hashes.capacity_limited(hashes.function("sha3-256"), "preimage")  # c/2 = n: the output binds
    # Collisions: min(n/2, c/2). SHAKE128 at 512 bits is set by its capacity (128 < 256).
    assert hashes.capacity_limited(hashes.function("shake128"), "collision", 512)
    assert not hashes.capacity_limited(hashes.function("shake128"), "collision", 256)
    assert not hashes.capacity_limited(hashes.function("sha3-512"), "collision")
    assert not hashes.capacity_limited(hashes.function("sha-512"), "preimage")


def test_quantum_query_rows_for_256_bits() -> None:
    rows = {r["attack"]: r for r in hashes.quantum_query_models(256)}
    assert rows["preimage or second preimage by Grover search"]["queriesLog2"] == 128 + exact.LOG2_PI_OVER_4
    assert rows["collision, Brassard-Hoyer-Tapp"]["queriesLog2"] == Fraction(256, 3)
    assert rows["collision, Chailloux-Naya-Plasencia-Schrottenloher"]["queriesLog2"] == Fraction(512, 5)
    assert rows["collision, classical search (no quantum computer)"]["queriesLog2"] == 128
    assert rows["collision, quantum query lower bound"]["queriesLog2"] == Fraction(256, 3)
    # No source states these numbers: they are published exponents evaluated at n.
    assert {r["kind"] for r in rows.values()} == {"DERIVED"}


def test_hash_rows_say_where_their_category_floors_come_from(results: Any) -> None:
    rows = {r["id"]: r for r in results["hashStrengths"]}
    table_rows = {k for k, r in rows.items() if r["categoryBasis"] == "a row of NIST IR 8547 Table 8"}
    assert table_rows == {"sha-512-short", "sha-512-8mib", "sha-512-limit", "sha-384", "sha-256"}
    assert rows["keccak-256"]["kind"] == "CONDITIONAL_MODEL_OUTPUT" and rows["sha-512-192"]["kind"] == "DERIVED"
    assert rows["sha-512-limit"]["secondPreimage"] == {"classicalBits": "394", "categoryFloor": "5", "capacityLimited": False}
    assert rows["keccak-256-160"]["collision"]["classicalBits"] == "80" and rows["keccak-256-160"]["collision"]["categoryFloor"] == "<1"
    assert rows["shake256-512"]["preimage"] == {"classicalBits": "256", "categoryFloor": "5", "capacityLimited": True}


# ---------------------------------------------------------------- categories


@pytest.mark.parametrize(
    ("prop", "bits", "collision_like", "category"),
    [
        # NIST IR 8547 Table 8, typed by hand.
        ("collision", 80, False, 0),  # SHA-1: <1
        ("collision", 112, False, 0),  # SHA-224: <1
        ("collision", 128, False, 2),  # SHA-256
        ("collision", 192, False, 4),  # SHA-384
        ("collision", 256, False, 5),  # SHA-512
        ("preimage", 160, False, 1),  # SHA-1
        ("preimage", 224, False, 3),  # SHA-224
        ("preimage", 256, False, 5),  # SHA-256
        ("preimage", 512, False, 5),  # SHA-512
        ("preimage", 128, True, 2),  # SHAKE128: limited by the capacity
        ("preimage", 256, True, 5),  # SHAKE256
        # The steps at and just below each threshold.
        ("second-preimage", 127, False, 0),
        ("preimage", 128, False, 1),
        ("preimage", 191, False, 1),
        ("preimage", 192, False, 3),
        ("preimage", 255, False, 3),
        ("collision", 127, False, 0),
        ("collision", 191, False, 2),
        ("collision", 255, False, 4),
        ("preimage", 192, True, 4),
    ],
)
def test_hash_category_steps(prop: str, bits: int, collision_like: bool, category: int) -> None:
    assert categories.hash_category_floor(prop, Fraction(bits), collision_like) == category


def test_category_reference_table(results: Any) -> None:
    table = {r["category"]: r for r in results["categoryReferences"]["categories"]}
    assert [table[c]["classicalGatesLog2"] for c in "12345"] == ["143", "146", "207", "210", "272"]
    # 2^170 / MAXDEPTH and so on, at MAXDEPTH 2^40, 2^64, 2^96.
    assert [q["quantumGatesLog2"] for q in table["1"]["quantumGatesLog2AtMaxDepth"]] == ["130", "106", "74"]
    assert [q["quantumGatesLog2"] for q in table["5"]["quantumGatesLog2AtMaxDepth"]] == ["258", "234", "202"]
    assert table["2"]["quantumGatesLog2AtMaxDepth"] is None and table["4"]["quantumGatesLog2AtMaxDepth"] is None
    assert all(r["kind"] == "GUIDANCE" for r in table.values())


def test_lattice_rows_are_the_published_figures_and_their_arithmetic(results: Any) -> None:
    rows = {r["parameterSet"]: r for r in results["latticeEstimates"]}
    names = ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87")
    assert [rows[n]["marginToReference"]["marginBits"] for n in names] == ["12.6", "9.7", "13.4"]
    assert rows["ML-DSA-44"]["marginToReference"]["withinStatedUncertainty"] is True
    assert rows["ML-DSA-65"]["marginToReference"]["withinStatedUncertainty"] is None
    assert rows["ML-DSA-87"]["marginToReference"]["withinStatedUncertainty"] is None
    # c x b, by hand: 0.292481 x 423 = 123.7, 0.265257 x 423 = 112.2, 0.207519 x 423 = 87.8, ...
    assert rows["ML-DSA-44"]["coreSvpByExponentConstant"]["lwe"] == {
        "blockSize": "423",
        "classicalSieving": "123.7",
        "quantumSieving": "112.2",
        "geometricFloor": "87.8",
    }
    assert rows["ML-DSA-65"]["coreSvpByExponentConstant"]["lwe"]["classicalSieving"] == "182.5"
    assert rows["ML-DSA-65"]["coreSvpByExponentConstant"]["lwe"]["geometricFloor"] == "129.5"
    assert rows["ML-DSA-87"]["coreSvpByExponentConstant"]["lwe"] == {
        "blockSize": "863",
        "classicalSieving": "252.4",
        "quantumSieving": "228.9",
        "geometricFloor": "179.1",
    }
    assert rows["ML-DSA-87"]["coreSvpByExponentConstant"]["sis"]["classicalSieving"] == "265.9"
    # The figures for strong unforgeability (the parenthesized ones in the designers' Table 1) are the lowest
    # at ML-DSA-44 and ML-DSA-65: 121 and 176, not 123 and 182.
    assert [rows[n]["published"]["sisStrongBlockSize"] for n in names] == ["417", "602", "868"]
    assert [rows[n]["lowestPublishedCoreSvp"]["classical"] for n in names] == ["121", "176", "252"]
    assert [rows[n]["lowestPublishedCoreSvp"]["quantum"] for n in names] == ["110", "159", "229"]
    for name, row in rows.items():
        published = row["published"]
        derived = row["coreSvpByExponentConstant"]
        # Every published classical integer is the integer part of c x b for the published block size
        # (floored exactly: 0.292481 x 417 = 121.96 prints as 122 at one decimal and floors to 121).
        for problem, key in (("lwe", "lweCoreSvpClassical"), ("sis", "sisCoreSvpClassical"), ("sisStrong", "sisStrongCoreSvpClassical")):
            block = int(derived[problem]["blockSize"])
            assert int(published[key]) == math.floor(exact.CORE_SVP_CLASSICAL * block), (name, problem)
        assert rows["ML-DSA-44"]["coreSvpByExponentConstant"]["sisStrong"]["classicalSieving"] == "122"
        assert published["kind"] == "PUBLISHED_ESTIMATE" and derived["kind"] == "DERIVED"


def test_a_negative_margin_is_not_within_the_uncertainty_by_default(params: Any) -> None:
    changed = copy.deepcopy(params)
    changed["latticePublished"]["parameterSets"][0]["lweRefinedGatesLog2"] = "120"
    row = model.run_model(changed)["latticeEstimates"][0]["marginToReference"]
    assert row["marginBits"] == "-26" and row["withinStatedUncertainty"] is False


def test_lattice_scaling_ratios(results: Any) -> None:
    rows = {(r["from"], r["to"], r["problem"]): r for r in results["latticeScaling"]}
    assert len(rows) == 6
    assert rows[("ML-DSA-65", "ML-DSA-87", "LWE")]["blockSizeRatio"] == "1.383"
    assert rows[("ML-DSA-65", "ML-DSA-87", "LWE")]["blockSizeDifference"] == "239"
    assert rows[("ML-DSA-65", "ML-DSA-87", "LWE")]["exponentGainClassicalSieving"] == "69.9"
    assert rows[("ML-DSA-44", "ML-DSA-65", "LWE")]["blockSizeRatio"] == "1.4752"
    assert rows[("ML-DSA-65", "ML-DSA-87", "SIS")]["blockSizeRatio"] == "1.4248"
    assert rows[("ML-DSA-65", "ML-DSA-87", "SIS, strong unforgeability")]["blockSizeRatio"] == "1.4419"  # 868 / 602


def test_lattice_parameters_of_the_two_documents_are_identical(results: Any, params: Any) -> None:
    assert [(r["parameterSet"], r["identical"]) for r in results["latticeParameterIdentity"]] == [
        ("ML-DSA-44", True),
        ("ML-DSA-65", True),
        ("ML-DSA-87", True),
    ]
    changed = copy.deepcopy(params)
    changed["latticePublished"]["latticeParameters"]["fips204Table1"]["ML-DSA-65"]["eta"] = "2"
    rows = {r["parameterSet"]: r for r in model.run_model(changed)["latticeParameterIdentity"]}
    assert rows["ML-DSA-65"]["identical"] is False and rows["ML-DSA-65"]["differing"] == ["eta"]
    # A set with estimates but missing from a table is reported, never skipped.
    for table in ("designerTable2", "fips204Table1"):
        missing = copy.deepcopy(params)
        del missing["latticePublished"]["latticeParameters"][table]["ML-DSA-87"]
        rows = {r["parameterSet"]: r for r in model.run_model(missing)["latticeParameterIdentity"]}
        assert rows["ML-DSA-87"]["identical"] is False and rows["ML-DSA-44"]["identical"] is True
    empty = copy.deepcopy(params)
    empty["latticePublished"]["latticeParameters"]["designerTable2"] = {}
    assert not any(r["identical"] for r in model.run_model(empty)["latticeParameterIdentity"])


def test_digest_rule_matrix(results: Any) -> None:
    sets = {s["name"]: s for s in results["parameterSets"]}
    assert [sets[n]["digestRule"]["minimumDigestBits"] for n in ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87")] == ["256", "384", "512"]

    def strong(name: str) -> dict[str, bool]:
        return {d["function"]: d["strongEnough"] for d in sets[name]["digestRule"]["digests"]}

    assert strong("ML-DSA-44") == {
        "sha-256": True,
        "keccak-256": True,
        "sha3-256": True,
        "sha-384": True,
        "sha-512": True,
        "shake256": True,
    }
    assert strong("ML-DSA-65") == {
        "sha-256": False,
        "keccak-256": False,
        "sha3-256": False,
        "sha-384": True,
        "sha-512": True,
        "shake256": True,
    }
    assert strong("ML-DSA-87") == {
        "sha-256": False,
        "keccak-256": False,
        "sha3-256": False,
        "sha-384": False,
        "sha-512": True,
        "shake256": True,
    }
    assert strong("SLH-DSA-SHA2-192s") == strong("ML-DSA-65")
    keccak = next(d for d in sets["ML-DSA-65"]["digestRule"]["digests"] if d["function"] == "keccak-256")
    assert keccak["approvedFunction"] is False and keccak["collisionBits"] == "128"
    # What a standard states and what guidance or arithmetic adds are labelled apart.
    assert sets["ML-DSA-87"]["kind"] == "NORMATIVE"
    assert sets["ML-DSA-87"]["cnsa20"]["kind"] == "GUIDANCE" and sets["ML-DSA-87"]["cnsa20"]["membership"] == "in the suite"
    assert sets["ML-DSA-87"]["digestRule"]["kind"] == "DERIVED"


# ---------------------------------------------------------------- Grover


def test_grover_closed_form_matches_simulation() -> None:
    for bits in range(2, 9):
        space = 1 << bits
        for marked in (1, 2, 3):
            if marked > space // 4:
                continue
            for k in range(grover.optimal_iterations(space, marked) + 3):
                assert abs(grover.success_probability(space, marked, k) - grover.simulate(space, marked, k)) < 1e-9


def test_grover_known_answers_and_the_sealed_ql01_values() -> None:
    assert grover.optimal_iterations(4) == 1 and abs(grover.success_probability(4, 1, 1) - 1.0) < 1e-12
    assert grover.optimal_iterations(16) == 3
    # sin^2(5 asin(1/sqrt 8)) = 121/128 and sin^2(7 asin(1/4)) = 0.96131896...
    assert abs(grover.success_probability(8, 1, 2) - 121 / 128) < 1e-12
    with open(repo_path("evidence", "ql-foundation-01", "ql01", "ql01-entanglement-grover.json"), encoding="ascii") as fh:
        sealed = [float(x) for x in re.findall(r'"theoreticalSuccess":"([0-9.]+)"', fh.read())]
    ours = [grover.success_probability(1 << n, 1, grover.optimal_iterations(1 << n)) for n in (2, 3, 4)]
    assert len(sealed) == 3 and all(abs(a - b) < 1e-12 for a, b in zip(sealed, ours, strict=True))


def test_grover_refusals() -> None:
    with pytest.raises(grover.GroverError):
        grover.success_probability(8, 9, 1)
    with pytest.raises(grover.GroverError):
        grover.success_probability(8, 1, -1)
    with pytest.raises(grover.GroverError, match="SPACE_TOO_LARGE"):
        grover.simulate(1 << 15, 1, 1)
    with pytest.raises(grover.GroverError):
        grover.partition_plan(16, 0)


def test_depth_limited_exponents() -> None:
    c = exact.LOG2_PI_OVER_4
    assert grover.sequential_log2(256) == 128 + c
    plan = grover.depth_limited(256, 96)
    assert plan == {
        "fitsOneMachine": False,
        "depthLog2": Fraction(96),
        "partitionRunsLog2": 64 + 2 * c,
        "partitionTotalLog2": 160 + 2 * c,
        "repeatExpectedRunsLog2": Fraction(62),
        "repeatExpectedTotalLog2": Fraction(158),
    }
    assert exact.fmt(plan["partitionTotalLog2"]) == "159.303" and exact.fmt(plan["partitionRunsLog2"]) == "63.303"  # type: ignore[arg-type]
    # The two strategies differ by the constant 2 + 2 log2(pi/4) = 1.303 bits.
    assert exact.fmt(plan["partitionTotalLog2"] - plan["repeatExpectedTotalLog2"]) == "1.303"  # type: ignore[operator]
    # A 128-bit space fits MAXDEPTH 2^64 in one run (63.65 < 64); a 192-bit space does not.
    one = grover.depth_limited(128, 64)
    assert one["fitsOneMachine"] is True and one["partitionTotalLog2"] == 64 + c and one["repeatExpectedTotalLog2"] is None
    assert grover.depth_limited(192, 64)["fitsOneMachine"] is False
    # Total work times allowed depth is constant below the unrestricted depth: NIST's "/MAXDEPTH" form.
    for key in ("partitionTotalLog2", "repeatExpectedTotalLog2"):
        totals = [grover.depth_limited(256, d)[key] + d for d in (40, 64, 96)]  # type: ignore[operator]
        assert len(set(totals)) == 1
    # Exactly at the unrestricted depth one run suffices; just below it the space must be split.
    boundary = grover.sequential_log2(256)
    at = grover.depth_limited(256, boundary)
    assert at["fitsOneMachine"] is True and at["partitionRunsLog2"] == 0 and at["partitionTotalLog2"] == boundary
    below = grover.depth_limited(256, boundary - Fraction(1, 1000))
    assert below["fitsOneMachine"] is False and below["partitionRunsLog2"] == Fraction(2, 1000)
    # The repeat strategy is given only where its small-angle approximation holds (2 bits below).
    assert grover.depth_limited(256, boundary - 1)["repeatExpectedTotalLog2"] is None
    assert grover.depth_limited(256, boundary - 2)["repeatExpectedTotalLog2"] == 256 - (boundary - 2) - 2


def test_repeat_strategy_matches_its_formula_at_small_sizes() -> None:
    space, limit = 1 << 14, 8
    exact_total = grover.repeat_expected_total(space, limit)
    assert abs(exact_total - limit / math.sin(17 * math.asin(1 / 128)) ** 2) < 1e-9
    # N D / (2D + 1)^2 within 1 percent here, and N / (4D) within 12 percent (it needs large D).
    assert abs(exact_total / (space * limit / (2 * limit + 1) ** 2) - 1) < 0.01
    assert abs(exact_total / (space / (4 * limit)) - 1) < 0.12
    # It is cheaper in expectation than splitting, by about the constant (pi/4)^2 / (1/4) = 2.47.
    split = grover.partition_plan(space, limit)
    assert 1.5 < split["totalIterations"] / exact_total < 2.6
    with pytest.raises(grover.GroverError):
        grover.repeat_expected_total(space, 0)


def test_repeating_reaches_the_crossover_probability_at_the_work_of_splitting() -> None:
    # R runs of 2^D iterations succeed with probability 1 - (1 - p)^R. With the work of the split
    # strategy, R = (pi/4)^2 N / D^2 runs, that is 1 - exp(-pi^2 / 4) = 0.915 for large N.
    space, limit = 1 << 14, 4
    p = grover.success_probability(space, 1, limit)
    runs = (math.pi / 4) ** 2 * space / limit**2
    assert abs((1 - (1 - p) ** runs) - float(exact.SPLIT_REPEAT_EQUAL_WORK_PROBABILITY)) < 0.06


def test_partition_plan_is_minimal_and_matches_the_formula() -> None:
    space, limit = 1 << 12, 8
    plan = grover.partition_plan(space, limit)
    parts = int(plan["parts"])
    assert grover.optimal_iterations(math.ceil(space / parts)) <= limit
    assert grover.optimal_iterations(math.ceil(space / (parts - 1))) > limit
    assert plan["totalIterations"] == parts * plan["iterationsPerPart"]
    assert float(plan["successProbability"]) > 0.95
    formula = (math.pi / 4) ** 2 * space / limit
    assert 0.8 < plan["totalIterations"] / formula < 1.2
    # Halving the allowed depth roughly doubles the total work.
    half = grover.partition_plan(space, limit // 2)
    assert 1.6 < half["totalIterations"] / plan["totalIterations"] < 2.4


def test_published_search_circuit_rows(results: Any) -> None:
    rows = {r["function"]: r for r in results["publishedSearchCircuits"]["rows"]}
    sha256 = rows["sha-256"]
    assert sha256["published"] == {
        "kind": "PUBLISHED_ESTIMATE",
        "depthSurfaceCodeCyclesLog2": "153.8",
        "logicalQubitsLog2": "12.6",
        "logicalQubitCyclesLog2": "166.4",
    }
    # 153.8 - (128 + log2(pi/4)) = 153.8 - 127.65 = 26.1, to one place because both inputs are approximate.
    assert sha256["derived"]["queryModelIterationsLog2"] == "127.6515"
    assert sha256["derived"]["cyclesPerIterationLog2"] == "26.1"
    assert rows["sha3-256"]["derived"]["cyclesPerIterationLog2"] == "18.8"
    # Surface-code cycles are not compared with depth limits given in logical gates.
    assert set(sha256["derived"]) == {"kind", "queryModelIterationsLog2", "cyclesPerIterationLog2", "note"}
    # The authors' "275 billion times" is the published cost over the query count: about 2^38.
    assert abs(math.log2(275e9) - (166.4 - 128)) < 0.5


# ---------------------------------------------------------------- composition


def profile(results: Any, ident: str) -> Any:
    return next(p for p in results["profiles"] if p["profile"] == ident)


def summary(p: Any, setting: str) -> Any:
    return next(s for s in p["summary"] if s["setting"] == setting)


def goal(p: Any, ident: str, setting: str) -> Any:
    return next(g for g in p["goals"] if g["goal"] == ident and g["setting"] == setting)


def test_digest_then_sign_is_bound_by_the_digest(results: Any) -> None:
    p = profile(results, "digest-then-sign-hybrid")
    chosen = goal(p, "authorization-integrity", "chosen-content")
    # min(collision of a 256-bit digest = 128, max(ECDSA 128, ML-DSA-65 192)) = 128; categories min(2, max(0, 3)) = 2.
    assert (chosen["classicalBits"], chosen["categoryFloor"]) == ("128", "2")
    assert chosen["bindingForBits"] == ["signing-digest"] and chosen["bindingForCategory"] == ["signing-digest"]
    assert chosen["singleUpgrades"] == [{"component": "signing-digest", "classicalBits": "192", "categoryFloor": "3"}]
    fixed = goal(p, "authorization-integrity", "fixed-content")
    # min(second preimage 256, 192) = 192; categories min(5, 3) = 3; the post-quantum signature binds.
    assert (fixed["classicalBits"], fixed["categoryFloor"]) == ("192", "3")
    assert fixed["bindingForBits"] == ["pq-signature"] and fixed["bindingForCategory"] == ["pq-signature"]
    # Either signature made arbitrarily strong lifts the hybrid, and then the digest's second preimage binds.
    assert fixed["singleUpgrades"] == [
        {"component": "classical-signature", "classicalBits": "256", "categoryFloor": "5"},
        {"component": "pq-signature", "classicalBits": "256", "categoryFloor": "5"},
    ]
    assert summary(p, "chosen-content")["categoryShortfall"] == "1"
    assert summary(p, "fixed-content")["categoryShortfall"] == "0"
    assert chosen["hybridNodes"] == [
        {
            "node": "dual-signature",
            "sharedAssumptions": [],
            "diverse": True,
            "basis": "documented assumption families of the components; a classification, not a measurement of independence",
        }
    ]


def test_raising_the_parameter_set_alone_changes_nothing_under_a_256_bit_digest(results: Any) -> None:
    p = profile(results, "digest-then-sign-ml-dsa-87")
    chosen = summary(p, "chosen-content")
    assert (chosen["classicalBits"], chosen["categoryFloor"], chosen["categoryShortfall"]) == ("128", "2", "3")
    g = goal(p, "authorization-integrity", "chosen-content")
    assert g["bindingForBits"] == ["signing-digest"]
    assert g["singleUpgrades"] == [{"component": "signing-digest", "classicalBits": "256", "categoryFloor": "5"}]


def test_full_message_signing_reaches_the_parameter_set(results: Any) -> None:
    p = profile(results, "authorization-message-1")
    for setting in composition.SETTINGS:
        g = goal(p, "authorization-integrity", setting)
        assert (g["classicalBits"], g["categoryFloor"]) == ("192", "3")
        assert g["bindingForBits"] == ["message-signature"]
        # The only component: made arbitrarily strong, nothing in this model bounds the goal any more.
        assert g["singleUpgrades"] == [{"component": "message-signature", "classicalBits": None, "categoryFloor": "5"}]
        for other in ("policy-binding", "key-identity"):
            o = goal(p, other, setting)
            assert (o["classicalBits"], o["categoryFloor"]) == ("192", "3"), other
            assert o["bindingForBits"] == ["message-signature"], other
    dest = goal(p, "destination-code-identity", "chosen-content")
    assert (dest["classicalBits"], dest["categoryFloor"]) == ("128", "2")
    assert dest["bindingForBits"] == ["destination-code-hash"]
    chosen = summary(p, "chosen-content")
    assert (chosen["classicalBits"], chosen["categoryFloor"]) == ("128", "2")
    assert chosen["goalsSettingTheBits"] == ["destination-code-identity"] == chosen["goalsSettingTheCategory"]
    fixed = summary(p, "fixed-content")
    assert (fixed["classicalBits"], fixed["categoryFloor"], fixed["categoryShortfall"]) == ("192", "3", "0")


def test_ml_dsa_87_variant(results: Any) -> None:
    p = profile(results, "authorization-message-1-ml-dsa-87")
    g = goal(p, "authorization-integrity", "chosen-content")
    assert (g["classicalBits"], g["categoryFloor"]) == ("256", "5")
    policy = goal(p, "policy-binding", "chosen-content")
    # SHA-512 collision strength 256 equals the parameter set's 256: both bind.
    assert (policy["classicalBits"], policy["categoryFloor"]) == ("256", "5")
    assert policy["bindingForBits"] == ["message-signature", "policy-commitment"]
    assert policy["singleUpgrades"] == []  # no single component raises it
    assert summary(p, "chosen-content")["goalsSettingTheBits"] == ["destination-code-identity"]


def test_hybrids_and_alternatives(results: Any) -> None:
    diverse = goal(profile(results, "dual-signature-lattice-and-hash"), "authorization-integrity", "chosen-content")
    assert (diverse["classicalBits"], diverse["categoryFloor"]) == ("192", "3")
    assert diverse["hybridNodes"][0]["diverse"] is True and diverse["hybridNodes"][0]["sharedAssumptions"] == []
    assert diverse["bindingForBits"] == ["hash-based-signature", "lattice-signature"]
    same = goal(profile(results, "dual-signature-same-family"), "authorization-integrity", "chosen-content")
    assert (same["classicalBits"], same["categoryFloor"]) == ("256", "5")
    assert same["hybridNodes"][0]["diverse"] is False
    assert same["hybridNodes"][0]["sharedAssumptions"] == ["keccak", "module-lattice"]
    window = goal(profile(results, "migration-window"), "authorization-integrity", "chosen-content")
    # Accepting the older version keeps the floor at the older version.
    assert (window["classicalBits"], window["categoryFloor"]) == ("192", "3")
    assert window["bindingForBits"] == ["version-1-signature"]
    fallback = goal(profile(results, "hybrid-with-classical-fallback"), "authorization-integrity", "chosen-content")
    # min(max(ECDSA, ML-DSA-65), ECDSA): the fallback path decides; no post-quantum floor at all.
    assert (fallback["classicalBits"], fallback["categoryFloor"]) == ("128", "0")
    assert fallback["bindingForCategory"] == ["fallback-classical-signature"]


SCHEMES = {
    "a": {"classicalBits": "100", "category": "1", "assumptions": ["x"], "source": "test"},
    "b": {"classicalBits": "200", "category": "3", "assumptions": ["x", "y"], "source": "test"},
    "c": {"classicalBits": "150", "category": "2", "assumptions": ["y"], "source": "test"},
}


def sig(ident: str, scheme: str) -> dict[str, Any]:
    return {"id": ident, "component": "signature", "scheme": scheme}


def evaluate(tree: Any, setting: str = "chosen-content", schemes: Any = None) -> Any:
    return composition.evaluate_goal({"id": "g", "statement": "t", "tree": tree}, setting, SCHEMES if schemes is None else schemes)


def test_composition_operators_on_a_synthetic_tree() -> None:
    tree = {
        "op": "series",
        "children": [
            sig("s1", "b"),
            {"op": "hybrid", "id": "h", "children": [sig("s2", "a"), sig("s3", "b")]},
            {"op": "alternatives", "children": [sig("s4", "a"), sig("s5", "b")]},
        ],
    }
    g = evaluate(tree)
    assert (g["classicalBits"], g["categoryFloor"]) == ("100", "1")
    assert g["bindingForBits"] == ["s4"]
    assert g["singleUpgrades"] == [{"component": "s4", "classicalBits": "200", "categoryFloor": "3"}]
    assert g["hybridNodes"][0]["sharedAssumptions"] == ["x"] and g["hybridNodes"][0]["diverse"] is False


def test_nested_hybrids_share_only_what_every_leg_shares() -> None:
    # hybrid[hybrid[a{x}, c{y}], a{x}]: the inner hybrid shares nothing, so no single family defeats it,
    # and therefore none defeats the outer one either. The flat hybrid of the same leaves agrees.
    inner = {"op": "hybrid", "id": "inner", "children": [sig("s1", "a"), sig("s2", "c")]}
    nested = evaluate({"op": "hybrid", "id": "outer", "children": [inner, sig("s3", "a")]})
    by_node = {h["node"]: h for h in nested["hybridNodes"]}
    assert by_node["inner"]["sharedAssumptions"] == [] and by_node["inner"]["diverse"] is True
    assert by_node["outer"]["sharedAssumptions"] == [] and by_node["outer"]["diverse"] is True
    flat = evaluate({"op": "hybrid", "id": "flat", "children": [sig("s1", "a"), sig("s2", "c"), sig("s3", "a")]})
    assert flat["hybridNodes"][0]["sharedAssumptions"] == []
    # A series inside a hybrid is defeated by any of its families: hybrid[series[a{x}, c{y}], b{x, y}] shares both.
    mixed = evaluate(
        {"op": "hybrid", "id": "m", "children": [{"op": "series", "children": [sig("s1", "a"), sig("s2", "c")]}, sig("s3", "b")]}
    )
    assert mixed["hybridNodes"][0]["sharedAssumptions"] == ["x", "y"]


def test_a_hash_leaf_honours_its_message_length() -> None:
    leaf = {"id": "h", "component": "hash", "function": "sha-512", "property": "second-preimage", "blocksLog2": "118"}
    assert evaluate(leaf)["classicalBits"] == "394"
    assert evaluate({**leaf, "blocksLog2": "0"})["classicalBits"] == "512"
    truncated = {"id": "h", "component": "hash", "function": "sha-512", "property": "collision", "outputBits": "192"}
    assert (evaluate(truncated)["classicalBits"], evaluate(truncated)["categoryFloor"]) == ("96", "0")


@pytest.mark.parametrize(
    ("tree", "code"),
    [
        ({"op": "xor", "children": [sig("s", "a")]}, "UNKNOWN_OPERATOR"),
        ({"op": "series", "children": []}, "EMPTY_NODE"),
        ({"op": "series", "children": [sig("s", "a"), sig("s", "b")]}, "DUPLICATE_COMPONENT_ID"),
        ({"op": "hybrid", "children": [sig("s", "a")]}, "HYBRID_NEEDS_TWO_CHILDREN"),
        ({"op": "series", "children": [sig("s", "a")], "weight": "2"}, "UNKNOWN_MEMBER:node:weight"),
        (sig("s", "zzz"), "UNKNOWN_SCHEME"),
        ({"id": "s", "component": "cipher"}, "UNKNOWN_COMPONENT"),
        ({"id": "s"}, "NODE_WITHOUT_OPERATOR_OR_COMPONENT"),
        ("x", "NODE_WITHOUT_OPERATOR_OR_COMPONENT"),
        # A misspelt member must not be ignored: this one would silently drop the message length.
        (
            {"id": "h", "component": "hash", "function": "sha-512", "property": "collision", "messageBlocksLog2": "118"},
            "UNKNOWN_MEMBER:hash",
        ),
        ({"id": "h", "component": "hash", "function": "sha-512", "property": "collision", "outputBits": True}, "NOT_A_COUNT"),
        ({"id": "h", "component": "hash", "function": "sha-512", "property": {"chosen-content": "collision"}}, "MISSING_MEMBER:property"),
        ({**sig("s", "a"), "strength": "9"}, "UNKNOWN_MEMBER:signature"),
    ],
)
def test_composition_refusals(tree: Any, code: str) -> None:
    with pytest.raises((composition.CompositionError, exact.ExactError), match=code):
        evaluate(tree)


@pytest.mark.parametrize("category", ["1_0", "6", "-1", " 2", True, 2])
def test_a_scheme_category_must_be_a_plain_count_from_0_to_5(category: Any) -> None:
    schemes = {"a": {**SCHEMES["a"], "category": category}}
    with pytest.raises(exact.ExactError):
        evaluate(sig("s", "a"), schemes=schemes)


def test_composition_depth_and_setting_limits() -> None:
    tree: dict[str, Any] = sig("s", "a")
    for _ in range(composition.MAX_DEPTH + 1):
        tree = {"op": "series", "children": [tree]}
    with pytest.raises(composition.CompositionError, match="TREE_TOO_DEEP"):
        evaluate(tree)
    with pytest.raises(composition.CompositionError, match="UNKNOWN_SETTING"):
        evaluate(sig("s", "a"), setting="any")


def test_profile_floors_are_compared_exactly() -> None:
    # Two goals whose strengths differ beyond the printed precision: only the lower one sets the floor.
    schemes = {
        "low": {"classicalBits": "192", "category": "3", "assumptions": ["x"], "source": "t"},
        "high": {"classicalBits": "192.00001", "category": "3", "assumptions": ["x"], "source": "t"},
    }
    p = {
        "id": "p",
        "title": "t",
        "status": "s",
        "source": "t",
        "nominalCategory": "3",
        "goals": [{"id": "g1", "statement": "t", "tree": sig("s", "low")}, {"id": "g2", "statement": "t", "tree": sig("s", "high")}],
    }
    out = composition.evaluate_profile(p, schemes)
    assert summary(out, "chosen-content")["goalsSettingTheBits"] == ["g1"]
    assert summary(out, "chosen-content")["goalsSettingTheCategory"] == ["g1", "g2"]
    for change, code in (
        ({"title": None}, "NOT_TEXT:profile:title"),
        ({"goals": []}, "PROFILE_WITHOUT_GOALS"),
        ({"nominalCategory": "9"}, "COUNT_OUT_OF_RANGE"),
        ({"extra": "x"}, "UNKNOWN_MEMBER:profile"),
        ({"goals": [p["goals"][0], p["goals"][0]]}, "DUPLICATE_GOAL_ID"),
    ):
        with pytest.raises((composition.CompositionError, exact.ExactError), match=code):
            composition.evaluate_profile({**p, **change}, schemes)
    with pytest.raises(composition.CompositionError, match="NOT_AN_OBJECT"):
        composition.evaluate_profile("x", schemes)


# ---------------------------------------------------------------- validation experiments


def test_birthday_moments_exact_small_case_and_asymptotics() -> None:
    mean, variance = validation.birthday_moments(2)
    assert mean == 2.5 and variance == 0.25  # T is 2 or 3, each with probability 1/2
    mean, _ = validation.birthday_moments(1 << 16)
    assert abs(mean - (math.sqrt(math.pi * (1 << 16) / 2) + 2 / 3)) < 0.01


def _slow_truncated(function: str, experiment: str, n_bits: int, trial: int, counter: int) -> int:
    text = (
        b"walletwall.quantum-lab/ql04/validation/"
        + f"{experiment}/{function}/n={n_bits}/trial={trial}/".encode()
        + counter.to_bytes(8, "big")
    )
    digest = hashlib.sha512(text).digest() if function == "sha-512" else hashlib.shake_256(text).digest(64)
    return int(digest.hex(), 16) >> (512 - n_bits)


@pytest.mark.parametrize("function", ["sha-512", "shake256"])
def test_collision_and_preimage_trials_against_a_direct_computation(function: str) -> None:
    for n_bits in (9, 12, 16):
        seen: set[int] = set()
        counter = 0
        while True:
            value = _slow_truncated(function, "collision", n_bits, 3, counter)
            counter += 1
            if value in seen:
                break
            seen.add(value)
        assert validation.collision_trial(function, n_bits, 3) == counter
    target = _slow_truncated(function, "preimage-target", 10, 5, 0)
    counter = 0
    while _slow_truncated(function, "preimage", 10, 5, counter) != target:
        counter += 1
    assert validation.preimage_trial(function, 10, 5) == counter + 1


SMALL_VALIDATION: dict[str, Any] = {
    "experiment": "ql04-generic-attack-validation/0.1",
    "purpose": "test",
    "collisions": [{"function": "sha-512", "bits": ["10", "12"], "trials": "64"}, {"function": "shake256", "bits": ["8"], "trials": "64"}],
    "preimages": [{"function": "sha-512", "bits": ["6"], "trials": "64"}],
    "grover": {"spaceBits": ["2", "5"], "marked": ["1", "2"], "partitions": [{"spaceBits": "8", "maxIterations": "3"}]},
    "tolerance": {"zMax": "4", "groverAbsolute": "0.000000001"},
}


def test_validation_run_is_deterministic_and_within_tolerance() -> None:
    first = model.run_validation(SMALL_VALIDATION)
    assert first == model.run_validation(copy.deepcopy(SMALL_VALIDATION))
    assert first["summary"]["statisticalRows"] == first["summary"]["statisticalRowsWithinTolerance"] == "4"
    # Three closed-form rows and one depth-limit row, each checked against the amplitude simulation.
    assert first["summary"]["groverRows"] == first["summary"]["groverRowsMatching"] == "4"
    row = first["collisions"][0]
    samples = [int(s) for s in row["evaluationsPerTrial"]]
    assert len(samples) == 64 and min(samples) >= 2
    mean, variance = validation.birthday_moments(1 << 10)
    assert abs(float(row["observedMean"]) - sum(samples) / 64) < 1e-3
    assert abs(float(row["z"]) - (sum(samples) / 64 - mean) / math.sqrt(variance / 64)) < 2e-3
    part = first["groverPartitions"][0]
    assert part["totalIterations"] == str(int(part["parts"]) * int(part["iterationsPerPart"]))
    assert part["closedFormMatchesSimulation"] is True and part["kind"] == "DERIVED"
    # 256 items, 3 iterations per run over the whole space: 3 / sin^2(7 asin(1/16)) = 3 / 0.17972 = 16.7 by hand;
    # the formula N D / (2D + 1)^2 = 768 / 49 = 15.7.
    assert part["repeatExpectedTotalIterations"] == "16.7" and part["repeatFormulaTotalIterations"] == "15.7"


def test_validation_bounds() -> None:
    def refused(path: tuple[str, ...], value: Any, code: str) -> None:
        bad = copy.deepcopy(SMALL_VALIDATION)
        node = bad
        for key in path[:-1]:
            node = node[key] if isinstance(key, str) else node[int(key)]
        node[path[-1]] = value
        with pytest.raises(model.ParamError, match=code):
            model.run_validation(bad)

    for path, value, code in (
        (("collisions", 0, "bits"), ["33"], "COLLISION_BITS_OUT_OF_BOUNDS"),
        (("preimages", 0, "trials"), "513", "TRIALS_OUT_OF_BOUNDS"),
        (("preimages", 0, "function"), "sha-256", "UNSUPPORTED_FUNCTION"),
        (("preimages", 0, "trials"), "6_4", "NOT_A_COUNT"),
        (("collisions",), [], "PARAM_EMPTY_OR_NOT_A_LIST"),
        (("grover", "marked"), ["0"], "GROVER_COUNT_OUT_OF_BOUNDS"),
        (("grover", "marked"), [], "PARAM_EMPTY_OR_NOT_A_LIST"),
        (("grover", "spaceBits"), ["15"], "GROVER_SPACE_OUT_OF_BOUNDS"),
        (("grover", "partitions"), [{"spaceBits": "8", "maxIterations": "0"}], "GROVER_COUNT_OUT_OF_BOUNDS"),
        (("tolerance", "zMax"), "four", "NOT_EXACT_NUMBER"),
        (("tolerance", "zMax"), "0", "TOLERANCE_OUT_OF_BOUNDS"),
        (("tolerance", "groverAbsolute"), "1e-9", "NOT_EXACT_NUMBER"),
        (("tolerance", "groverAbsolute"), True, "NOT_EXACT_NUMBER"),
        (("tolerance", "zMax"), "9" * 401, "NOT_EXACT_NUMBER"),
        (("surprise",), "x", "PARAM_UNKNOWN_MEMBER"),
        (("purpose",), "caf" + chr(233), "PARAM_NOT_PRINTABLE_ASCII"),
    ):
        refused(path, value, code)
    with pytest.raises(model.ParamError, match="PARAM_UNKNOWN_EXPERIMENT"):
        model.run_validation({"experiment": "other"})


def test_committed_validation_parameters_are_within_the_default_bounds() -> None:
    p = load(VALIDATION_PATH)
    for item in p["collisions"]:
        for bits in item["bits"]:
            validation.check_bounds("collision", int(bits), int(item["trials"]), allow_large=False)
    for item in p["preimages"]:
        for bits in item["bits"]:
            validation.check_bounds("preimage", int(bits), int(item["trials"]), allow_large=False)


# ---------------------------------------------------------------- the artifacts


def _walk_kinds(node: Any, found: list[str]) -> None:
    if isinstance(node, dict):
        for key, value in node.items():
            if key in ("kind", "sourceKind"):
                found.append(value)
            _walk_kinds(value, found)
    elif isinstance(node, list):
        for item in node:
            _walk_kinds(item, found)


def test_model_artifact_verifies_and_is_deterministic(params: Any, results: Any) -> None:
    a = model.build_model_artifact(params, "run-test", repo_path())
    b = model.build_model_artifact(copy.deepcopy(params), "run-test-2", repo_path())
    report = artifact.verify(a)
    assert artifact.schema_valid(a)
    assert a["kind"] == "RESOURCE_ESTIMATE" and a["experiment"]["capability"] == "QL-04"
    assert a["commitments"]["results"] == b["commitments"]["results"] == report["resultsCommitment"]
    assert a["results"] == results
    # Number-free and canonical: the canonical text is admitted again and gives the same value.
    assert admit(canonicalize(a).encode("ascii")) == a
    kinds: list[str] = []
    _walk_kinds(a["results"], kinds)
    assert kinds and set(kinds) <= set(KINDS)
    assert {"NORMATIVE", "GUIDANCE", "PUBLISHED_ESTIMATE", "DERIVED", "CONDITIONAL_MODEL_OUTPUT", "UNRESOLVED"} <= set(kinds)
    assert "MEASURED" not in kinds  # the model measures nothing
    assert [u["id"] for u in a["results"]["unresolved"]] == [f"U-{i}" for i in range(1, 10)]


def _refused(params: Any, change: Any, code: str) -> None:
    bad = copy.deepcopy(params)
    change(bad)
    with pytest.raises(model.ParamError, match=code):
        model.run_model(bad)


def test_model_refuses_bad_parameters(params: Any) -> None:
    with pytest.raises(model.ParamError, match="PARAM_UNKNOWN_MODEL"):
        model.run_model({"model": "other"})
    cells = lambda p: p["standardsTables"][0]["cells"]  # noqa: E731
    for change, code in (
        (lambda p: p.pop("guidance"), "PARAM_MISSING_MEMBER:parameters:guidance"),
        (lambda p: p.update(extra="x"), "PARAM_UNKNOWN_MEMBER:parameters:extra"),
        (lambda p: p["latticePublished"]["parameterSets"][0].update(lweBlockSize="4e2"), "NOT_EXACT_NUMBER"),
        (lambda p: p["latticePublished"]["parameterSets"][0].update(lweBlockSize="0"), "BLOCK_SIZE_NOT_POSITIVE"),
        (lambda p: p.update(profiles=["x"]), "NOT_AN_OBJECT:profile"),
        (lambda p: p.update(profiles=[]), "PARAM_EMPTY_OR_NOT_A_LIST:profiles"),
        (lambda p: p["profiles"][0].update(title=None), "NOT_TEXT:profile:title"),
        (lambda p: p.update(scope="caf" + chr(233)), "PARAM_NOT_PRINTABLE_ASCII:/scope"),
        (lambda p: p["hashRows"][0].update(outputBits=True), "NOT_A_COUNT"),
        (lambda p: p["hashRows"][0].update(messageBlocksLog2="3"), "PARAM_UNKNOWN_MEMBER:hash row"),
        (lambda p: p["parameterSets"][0].update(claimedCategory="1_0"), "NOT_A_COUNT"),
        (lambda p: p["searchSpacesBits"].append("x"), "NOT_A_COUNT"),
        # Tables and rows that are empty would pass every check vacuously.
        (lambda p: p.update(standardsTables=[]), "PARAM_EMPTY_OR_NOT_A_LIST:standardsTables"),
        (lambda p: p["standardsTables"][0].update(cells=[]), "PARAM_EMPTY_OR_NOT_A_LIST:cells"),
        (lambda p: p.update(hashRows=[]), "PARAM_EMPTY_OR_NOT_A_LIST:hashRows"),
        # The relation of a cell is a closed set and must fit the cell.
        (lambda p: cells(p)[0].update(relation="standard-states-les"), "PARAM_UNKNOWN_RELATION"),
        (lambda p: cells(p)[0].pop("relation"), "PARAM_RELATION_DOES_NOT_FIT:sha-1:collision"),
        (lambda p: cells(p)[1].update(relation="standard-states-less"), "PARAM_RELATION_DOES_NOT_FIT:sha-1:preimage"),
        (lambda p: cells(p)[1].update(note="x"), "PARAM_UNKNOWN_MEMBER:cell:note"),
        (lambda p: p["standardsTables"][2]["cells"][0].update(category="0"), "PARAM_BAD_CATEGORY"),
        (lambda p: p["standardsTables"][0].update(kind="DERIVED"), "PARAM_BAD_TABLE_KIND"),
    ):
        _refused(params, change, code)


def test_a_wrong_table_cell_is_reported_not_hidden(params: Any) -> None:
    wrong = copy.deepcopy(params)
    cell = next(c for c in wrong["standardsTables"][0]["cells"] if c["function"] == "sha-512" and c["property"] == "collision")
    cell["bits"] = "255"
    agreement = model.run_model(wrong)["standardsAgreement"]
    assert agreement["allAgree"] is False
    assert int(agreement["cellsChecked"]) - int(agreement["cellsAgreeing"]) == 1
    assert agreement["cellsReproduced"] == "93"
    category_wrong = copy.deepcopy(params)
    cell = next(c for c in category_wrong["standardsTables"][2]["cells"] if c["function"] == "shake128" and c["property"] == "preimage")
    cell["category"] = "1"
    assert model.run_model(category_wrong)["standardsAgreement"]["allAgree"] is False
    # The generic bound of a flagged cell is still checked: SHA-1's is 80, not 79.
    flagged = copy.deepcopy(params)
    flagged["standardsTables"][0]["cells"][0]["bits"] = "79"
    agreement = model.run_model(flagged)["standardsAgreement"]
    assert agreement["allAgree"] is False and agreement["cellsWhereTheStandardStatesLess"] == "1"


def _write(path: Any, value: Any) -> str:
    path.write_text(canonicalize(value) + "\n", encoding="ascii")
    return str(path)


def test_cli_model_and_check(tmp_path: Any, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], params: Any) -> None:
    monkeypatch.chdir(repo_path())
    out = tmp_path / "model.json"
    assert cli.main(["model", "--params", PARAMS_PATH, "--out", str(out), "--run-id", "run-cli"]) == 0
    assert cli.main(["check", str(out)]) == 0
    assert "recomputed results IDENTICAL" in capsys.readouterr().out
    value = json.loads(out.read_text(encoding="ascii"))
    assert value["inputs"]["model"] == MODEL_ID
    # An artifact whose results were edited no longer verifies.
    value["results"]["profiles"][0]["summary"][0]["classicalBits"] = "192"
    assert cli.main(["check", _write(tmp_path / "edited.json", value)]) == 1
    assert "NOT VERIFIED" in capsys.readouterr().out
    # A parameter file with a wrong table cell is written but the command fails.
    wrong = copy.deepcopy(params)
    wrong["standardsTables"][0]["cells"][0]["bits"] = "79"
    assert cli.main(["model", "--params", _write(tmp_path / "wrong.params.json", wrong), "--out", str(tmp_path / "wrong.json")]) == 1
    # Parameters the model refuses: exit 65 and nothing written.
    refused = copy.deepcopy(params)
    refused["profiles"] = ["x"]
    target = tmp_path / "refused.json"
    assert cli.main(["model", "--params", _write(tmp_path / "refused.params.json", refused), "--out", str(target)]) == 65
    assert not target.exists()
    with pytest.raises(SystemExit) as unreadable:
        cli.main(["model", "--params", str(tmp_path / "absent.json")])
    assert unreadable.value.code == 66
    assert cli.main(["model", "--params", PARAMS_PATH, "--run-id", "X"]) == 64
    # An artifact of another experiment verifies as an artifact but is not one this command can recompute.
    foreign = repo_path("evidence", "ql-foundation-01-r1", "ql02", "ql02-surface-code-ecdlp-256.v0.2.json")
    assert cli.main(["check", foreign]) == 1
    assert "NOT A QL-04 ARTIFACT" in capsys.readouterr().out


def test_cli_validate_small(tmp_path: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(repo_path())
    out = tmp_path / "validation.json"
    assert (
        cli.main(
            ["validate", "--params", _write(tmp_path / "small.params.json", SMALL_VALIDATION), "--out", str(out), "--run-id", "run-cli"]
        )
        == 0
    )
    value = json.loads(out.read_text(encoding="ascii"))
    assert value["kind"] == "SIMULATION_RESULT" and artifact.schema_valid(value)
    kinds: list[str] = []
    _walk_kinds(value["results"], kinds)
    assert set(kinds) == {"MEASURED", "DERIVED"}
    assert {r["kind"] for r in value["results"]["groverPartitions"]} == {"DERIVED"}
    assert cli.main(["check", str(out)]) == 0
    # A tolerance no row can meet: the artifact is written and the command fails.
    strict = copy.deepcopy(SMALL_VALIDATION)
    strict["tolerance"]["zMax"] = "0.0001"
    failing = tmp_path / "failing.json"
    assert cli.main(["validate", "--params", _write(tmp_path / "strict.params.json", strict), "--out", str(failing)]) == 1
    assert failing.exists()
    # Sizes above the default bound need the explicit flag.
    large = copy.deepcopy(SMALL_VALIDATION)
    large["collisions"] = [{"function": "sha-512", "bits": ["33"], "trials": "2"}]
    large_path = _write(tmp_path / "large.params.json", large)
    assert cli.main(["validate", "--params", large_path, "--out", str(tmp_path / "large.json")]) == 65
    assert not (tmp_path / "large.json").exists()
    assert cli.main(["validate", "--params", large_path, "--out", str(tmp_path / "large.json"), "--allow-large"]) in (0, 1)
    assert (tmp_path / "large.json").exists()
