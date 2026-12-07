"""QL-04 security margins: formulas against typed standards tables, hand-worked answers, and
independent recomputation of every measured or simulated quantity."""

from __future__ import annotations

import copy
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


@pytest.mark.parametrize("bad", ["1e3", " 1", "1.", ".5", "1/0", "+1", "0x10", "", "1/2/3", "01"])
def test_parse_refuses_anything_but_plain_numbers(bad: str) -> None:
    with pytest.raises(exact.ExactError):
        exact.parse(bad)


def test_parse_accepts_rationals_and_decimals() -> None:
    assert exact.parse("158.6") == Fraction(1586, 10)
    assert exact.parse("3/2") == Fraction(3, 2)
    assert exact.parse("-7") == -7
    assert exact.ratio(Fraction(512, 3)) == "512/3"


# ---------------------------------------------------------------- hash strengths


def test_every_typed_standards_cell_is_reproduced(results: Any) -> None:
    agreement = results["standardsAgreement"]
    disagreeing = [c for c in agreement["cells"] if not c["agrees"]]
    assert disagreeing == []
    assert agreement["allAgree"] is True
    assert int(agreement["cellsChecked"]) == len(agreement["cells"]) >= 90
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


def test_capacity_limited_only_for_sponge_preimages() -> None:
    assert hashes.capacity_limited(hashes.function("shake128"), "preimage", 512)
    assert hashes.capacity_limited(hashes.function("shake256"), "second-preimage", 1024)
    assert not hashes.capacity_limited(hashes.function("shake256"), "preimage", 256)
    assert not hashes.capacity_limited(hashes.function("sha3-256"), "preimage")
    assert not hashes.capacity_limited(hashes.function("shake128"), "collision", 512)
    assert not hashes.capacity_limited(hashes.function("sha-512"), "preimage")


def test_quantum_query_rows_for_256_bits() -> None:
    rows = {r["attack"]: r for r in hashes.quantum_query_models(256)}
    grover_row = rows["preimage or second preimage by Grover search"]
    assert grover_row["queriesLog2"] == 128 + exact.LOG2_PI_OVER_4
    assert grover_row["kind"] == "DERIVED"
    assert rows["collision, Brassard-Hoyer-Tapp"]["queriesLog2"] == Fraction(256, 3)
    assert rows["collision, Chailloux-Naya-Plasencia-Schrottenloher"]["queriesLog2"] == Fraction(512, 5)
    assert rows["collision, classical parallel search (no quantum computer)"]["queriesLog2"] == 128
    assert all(r["kind"] in KINDS for r in rows.values())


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
        ("second-preimage", 127, False, 0),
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
    assert [rows[n]["marginToReference"]["marginBits"] for n in ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87")] == ["12.6", "9.7", "13.4"]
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
    for name, row in rows.items():
        published = row["published"]
        derived = row["coreSvpByExponentConstant"]
        # The published classical integers are the floor of c x b for the published block size.
        assert int(published["lweCoreSvpClassical"]) == math.floor(float(derived["lwe"]["classicalSieving"])), name
        assert int(published["sisCoreSvpClassical"]) == math.floor(float(derived["sis"]["classicalSieving"])), name
        assert row["published"]["kind"] == "PUBLISHED_ESTIMATE" and derived["kind"] == "DERIVED"


def test_lattice_scaling_ratios(results: Any) -> None:
    rows = {(r["from"], r["to"], r["problem"]): r for r in results["latticeScaling"]}
    assert rows[("ML-DSA-65", "ML-DSA-87", "LWE")]["blockSizeRatio"] == "1.383"
    assert rows[("ML-DSA-65", "ML-DSA-87", "LWE")]["blockSizeDifference"] == "239"
    assert rows[("ML-DSA-65", "ML-DSA-87", "LWE")]["exponentGainClassicalSieving"] == "69.9"
    assert rows[("ML-DSA-44", "ML-DSA-65", "LWE")]["blockSizeRatio"] == "1.4752"
    assert rows[("ML-DSA-65", "ML-DSA-87", "SIS")]["blockSizeRatio"] == "1.4248"


def test_lattice_parameters_of_the_two_documents_are_identical(results: Any, params: Any) -> None:
    assert [r["identical"] for r in results["latticeParameterIdentity"]] == [True, True, True]
    changed = copy.deepcopy(params)
    changed["latticePublished"]["latticeParameters"]["fips204Table1"]["ML-DSA-65"]["eta"] = "2"
    rows = {r["parameterSet"]: r for r in model.run_model(changed)["latticeParameterIdentity"]}
    assert rows["ML-DSA-65"]["identical"] is False and rows["ML-DSA-65"]["differing"] == ["eta"]


def test_digest_rule_matrix(results: Any) -> None:
    sets = {s["name"]: s for s in results["parameterSets"]}
    assert [sets[n]["minimumDigestBits"] for n in ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87")] == ["256", "384", "512"]

    def meets(name: str) -> dict[str, bool]:
        return {d["function"]: d["meetsRule"] for d in sets[name]["digestRule"]["digests"]}

    assert meets("ML-DSA-44") == {"sha-256": True, "keccak-256": True, "sha3-256": True, "sha-384": True, "sha-512": True, "shake256": True}
    assert meets("ML-DSA-65") == {
        "sha-256": False,
        "keccak-256": False,
        "sha3-256": False,
        "sha-384": True,
        "sha-512": True,
        "shake256": True,
    }
    assert meets("ML-DSA-87") == {
        "sha-256": False,
        "keccak-256": False,
        "sha3-256": False,
        "sha-384": False,
        "sha-512": True,
        "shake256": True,
    }
    assert meets("SLH-DSA-SHA2-192s") == meets("ML-DSA-65")
    keccak = next(d for d in sets["ML-DSA-65"]["digestRule"]["digests"] if d["function"] == "keccak-256")
    assert keccak["nistFunction"] is False and keccak["collisionBits"] == "128"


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
    # A 128-bit space fits MAXDEPTH 2^64 in one run (63.65 < 64); a 192-bit space does not.
    one = grover.depth_limited(128, 64)
    assert one["fitsOneMachine"] is True and one["partitionTotalLog2"] == 64 + c and one["repeatExpectedTotalLog2"] is None
    assert grover.depth_limited(192, 64)["fitsOneMachine"] is False
    # Total work times allowed depth is constant below the unrestricted depth: NIST's "/MAXDEPTH" form.
    for key in ("partitionTotalLog2", "repeatExpectedTotalLog2"):
        totals = [grover.depth_limited(256, d)[key] + d for d in (40, 64, 96)]  # type: ignore[operator]
        assert len(set(totals)) == 1
    # At the boundary the two branches agree.
    boundary = grover.sequential_log2(256)
    assert grover.depth_limited(256, boundary)["partitionTotalLog2"] == boundary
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
    # It is cheaper than splitting, by about the constant the model states: (pi/4)^2 / (1/4) = 2.47.
    split = grover.partition_plan(space, limit)
    assert 1.5 < split["totalIterations"] / exact_total < 2.6
    with pytest.raises(grover.GroverError):
        grover.repeat_expected_total(space, 0)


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
    # 153.8 - (128 + log2(pi/4)) = 153.8 - 127.6515 = 26.1485; against 2^96: 153.8 - 96 = 57.8.
    assert sha256["derived"]["queryModelIterationsLog2"] == "127.6515"
    assert sha256["derived"]["cyclesPerIterationLog2"] == "26.1485"
    assert [d["excessLog2"] for d in sha256["derived"]["depthAboveLimitLog2"]] == ["113.8", "89.8", "57.8"]
    assert rows["sha3-256"]["derived"]["cyclesPerIterationLog2"] == "18.8485"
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
        assert g["bindingForBits"] == ["message-signature"] and g["singleUpgrades"] != []
        for other in ("policy-binding", "key-identity"):
            o = goal(p, other, setting)
            assert (o["classicalBits"], o["categoryFloor"]) == ("192", "3"), other
            assert o["bindingForBits"] == ["message-signature"], other
    dest = goal(p, "destination-code-identity", "chosen-content")
    assert (dest["classicalBits"], dest["categoryFloor"]) == ("128", "2")
    assert dest["bindingForBits"] == ["destination-code-hash"]
    chosen = summary(p, "chosen-content")
    assert (chosen["classicalBits"], chosen["categoryFloor"]) == ("128", "2")
    assert chosen["goalsSettingTheBits"] == ["destination-code-identity"]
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
}


def sig(ident: str, scheme: str) -> dict[str, Any]:
    return {"id": ident, "component": "signature", "scheme": scheme}


def test_composition_operators_on_a_synthetic_tree() -> None:
    tree = {
        "op": "series",
        "children": [
            sig("s1", "b"),
            {"op": "hybrid", "id": "h", "children": [sig("s2", "a"), sig("s3", "b")]},
            {"op": "alternatives", "children": [sig("s4", "a"), sig("s5", "b")]},
        ],
    }
    g = composition.evaluate_goal({"id": "g", "statement": "t", "tree": tree}, "chosen-content", SCHEMES)
    assert (g["classicalBits"], g["categoryFloor"]) == ("100", "1")
    assert g["bindingForBits"] == ["s4"]
    assert g["singleUpgrades"] == [{"component": "s4", "classicalBits": "200", "categoryFloor": "3"}]
    assert g["hybridNodes"][0]["sharedAssumptions"] == ["x"] and g["hybridNodes"][0]["diverse"] is False


@pytest.mark.parametrize(
    ("tree", "code"),
    [
        ({"op": "xor", "children": [sig("s", "a")]}, "UNKNOWN_OPERATOR"),
        ({"op": "series", "children": []}, "EMPTY_NODE"),
        ({"op": "series", "children": [sig("s", "a"), sig("s", "b")]}, "DUPLICATE_COMPONENT_ID"),
        (sig("s", "zzz"), "UNKNOWN_SCHEME"),
        ({"id": "s", "component": "cipher"}, "UNKNOWN_COMPONENT"),
    ],
)
def test_composition_refusals(tree: dict[str, Any], code: str) -> None:
    with pytest.raises(composition.CompositionError, match=code):
        composition.evaluate_goal({"id": "g", "statement": "t", "tree": tree}, "chosen-content", SCHEMES)


def test_composition_depth_and_setting_limits() -> None:
    tree: dict[str, Any] = sig("s", "a")
    for _ in range(composition.MAX_DEPTH + 1):
        tree = {"op": "series", "children": [tree]}
    with pytest.raises(composition.CompositionError, match="TREE_TOO_DEEP"):
        composition.evaluate_goal({"id": "g", "statement": "t", "tree": tree}, "chosen-content", SCHEMES)
    with pytest.raises(composition.CompositionError, match="UNKNOWN_SETTING"):
        composition.evaluate_goal({"id": "g", "statement": "t", "tree": sig("s", "a")}, "any", SCHEMES)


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


SMALL_VALIDATION = {
    "experiment": "ql04-generic-attack-validation/0.1",
    "collisions": [{"function": "sha-512", "bits": ["10", "12"], "trials": "64"}, {"function": "shake256", "bits": ["8"], "trials": "64"}],
    "preimages": [{"function": "sha-512", "bits": ["6"], "trials": "64"}],
    "grover": {"spaceBits": ["2", "5"], "marked": ["1", "2"], "partitions": [{"spaceBits": "8", "maxIterations": "3"}]},
    "tolerance": {"zMax": "4", "groverAbsolute": "1e-9"},
}


def test_validation_run_is_deterministic_and_within_tolerance() -> None:
    first = model.run_validation(SMALL_VALIDATION)
    assert first == model.run_validation(copy.deepcopy(SMALL_VALIDATION))
    assert first["summary"]["statisticalRows"] == first["summary"]["statisticalRowsWithinTolerance"] == "4"
    assert first["summary"]["groverRows"] == first["summary"]["groverRowsMatching"] == "3"
    row = first["collisions"][0]
    samples = [int(s) for s in row["evaluationsPerTrial"]]
    assert len(samples) == 64 and min(samples) >= 2
    mean, variance = validation.birthday_moments(1 << 10)
    assert abs(float(row["observedMean"]) - sum(samples) / 64) < 1e-3
    assert abs(float(row["z"]) - (sum(samples) / 64 - mean) / math.sqrt(variance / 64)) < 2e-3
    assert first["groverPartitions"][0]["totalIterations"] == str(
        int(first["groverPartitions"][0]["parts"]) * int(first["groverPartitions"][0]["iterationsPerPart"])
    )


def test_validation_bounds() -> None:
    too_big = copy.deepcopy(SMALL_VALIDATION)
    too_big["collisions"][0]["bits"] = ["33"]
    with pytest.raises(model.ParamError, match="COLLISION_BITS_OUT_OF_BOUNDS"):
        model.run_validation(too_big)
    too_many = copy.deepcopy(SMALL_VALIDATION)
    too_many["preimages"][0]["trials"] = "513"
    with pytest.raises(model.ParamError, match="TRIALS_OUT_OF_BOUNDS"):
        model.run_validation(too_many)
    wrong = copy.deepcopy(SMALL_VALIDATION)
    wrong["preimages"][0]["function"] = "sha-256"
    with pytest.raises(model.ParamError, match="UNSUPPORTED_FUNCTION"):
        model.run_validation(wrong)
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


def test_model_refuses_bad_parameters(params: Any) -> None:
    with pytest.raises(model.ParamError, match="PARAM_UNKNOWN_MODEL"):
        model.run_model({"model": "other"})
    missing = copy.deepcopy(params)
    del missing["guidance"]
    with pytest.raises(model.ParamError, match="PARAM_MISSING_OR_MALFORMED"):
        model.run_model(missing)
    bad = copy.deepcopy(params)
    bad["latticePublished"]["parameterSets"][0]["lweBlockSize"] = "4e2"
    with pytest.raises(model.ParamError, match="NOT_EXACT_NUMBER"):
        model.run_model(bad)


def test_a_wrong_table_cell_is_reported_not_hidden(params: Any) -> None:
    wrong = copy.deepcopy(params)
    cell = next(c for c in wrong["standardsTables"][0]["cells"] if c["function"] == "sha-512" and c["property"] == "collision")
    cell["bits"] = "255"
    agreement = model.run_model(wrong)["standardsAgreement"]
    assert agreement["allAgree"] is False
    assert int(agreement["cellsChecked"]) - int(agreement["cellsAgreeing"]) == 1
    category_wrong = copy.deepcopy(params)
    cell = next(c for c in category_wrong["standardsTables"][2]["cells"] if c["function"] == "shake128" and c["property"] == "preimage")
    cell["category"] = "1"
    assert model.run_model(category_wrong)["standardsAgreement"]["allAgree"] is False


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
    edited = tmp_path / "edited.json"
    edited.write_text(canonicalize(value) + "\n", encoding="ascii")
    assert cli.main(["check", str(edited)]) == 1
    # A parameter file with a wrong table cell is written but the command fails.
    wrong = copy.deepcopy(params)
    wrong["standardsTables"][0]["cells"][0]["bits"] = "79"
    wrong_path = tmp_path / "wrong.params.json"
    wrong_path.write_text(canonicalize(wrong) + "\n", encoding="ascii")
    assert cli.main(["model", "--params", str(wrong_path), "--out", str(tmp_path / "wrong.json")]) == 1
    with pytest.raises(SystemExit) as unreadable:
        cli.main(["model", "--params", str(tmp_path / "absent.json")])
    assert unreadable.value.code == 66
    assert cli.main(["model", "--params", PARAMS_PATH, "--run-id", "X"]) == 64


def test_cli_validate_small(tmp_path: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(repo_path())
    small = tmp_path / "small.params.json"
    small.write_text(canonicalize(SMALL_VALIDATION) + "\n", encoding="ascii")
    out = tmp_path / "validation.json"
    assert cli.main(["validate", "--params", str(small), "--out", str(out), "--run-id", "run-cli"]) == 0
    value = json.loads(out.read_text(encoding="ascii"))
    assert value["kind"] == "SIMULATION_RESULT" and artifact.schema_valid(value)
    kinds: list[str] = []
    _walk_kinds(value["results"], kinds)
    assert set(kinds) == {"MEASURED"}
    assert cli.main(["check", str(out)]) == 0
