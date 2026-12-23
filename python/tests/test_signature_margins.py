"""Signature margins 01: the few-time coverage formula against hand-worked answers, exhaustive
enumeration, exact rational arithmetic, published figures and an independent recount."""

from __future__ import annotations

import copy
import json
import math
import os
import shutil
import subprocess
import sys
from decimal import Decimal
from fractions import Fraction
from typing import Any

import pytest
from conftest import repo_path

from walletwall_quantum import artifact
from walletwall_quantum.jcs import canonicalize
from walletwall_quantum.jsonstrict import admit
from walletwall_quantum.margins import FEW_TIME_ID, KINDS, SIGNATURE_MODEL_ID, sigmodel, signatures
from walletwall_quantum.margins import __main__ as cli

PARAMS_PATH = repo_path("experiments", "ql04", "signature-margins-01.params.json")
FEW_TIME_PATH = repo_path("experiments", "ql04", "few-time-validation.params.json")
HBF_SETS_PATH = repo_path("experiments", "hbf01", "parameter-sets.json")
RECOUNT = repo_path("tools", "sigm_recount.mjs")

# (h, a, k) of the nine SHA2 sets, typed here by hand from FIPS 205 Table 2 and SP 800-230 (draft) Table 1.
TYPED = {
    "SLH-DSA-SHA2-128s": (63, 12, 14),
    "SLH-DSA-SHA2-128f": (66, 6, 33),
    "SLH-DSA-SHA2-192s": (63, 14, 17),
    "SLH-DSA-SHA2-192f": (66, 8, 33),
    "SLH-DSA-SHA2-256s": (64, 14, 22),
    "SLH-DSA-SHA2-256f": (68, 9, 35),
    "SLH-DSA-SHA2-128-24": (22, 24, 6),
    "SLH-DSA-SHA2-192-24": (21, 25, 9),
    "SLH-DSA-SHA2-256-24": (21, 25, 12),
}


def load(path: str) -> Any:
    with open(path, "rb") as fh:
        return admit(fh.read())


@pytest.fixture(scope="module")
def params() -> Any:
    return load(PARAMS_PATH)


def small(params: Any, published: int = 6) -> Any:
    """The parameter file with fewer counts and published rows, so a test runs in a moment."""
    p = copy.deepcopy(params)
    p["signatureCountsLog2"] = ["0", "10", "24", "30", "64", "70", "96"]
    rows = p["publishedThresholds"]["rows"]
    p["publishedThresholds"]["rows"] = rows[:published] + rows[-published:]
    return p


@pytest.fixture(scope="module")
def results(params: Any) -> Any:
    return sigmodel.run_signature_model(small(params))


# ---------------------------------------------------------------- the formula


@pytest.mark.parametrize("name", sorted(TYPED))
def test_one_signature_is_worked_by_hand(name: str) -> None:
    # After one signature a fresh digest is covered only if it picks the same key and the same k
    # values: 2^-h * 2^-(a k), so the exponent is exactly h + a k.
    h, a, k = TYPED[name]
    assert abs(signatures.bits(signatures.binomial(h, a, k, 1)) - Decimal(h + a * k)) < Decimal("1e-40")


def test_one_key_and_two_signatures_by_hand() -> None:
    # h = 0, a = 1, k = 1: each signature reveals one of two values; after two signatures both
    # are revealed with probability 1/2, so coverage is 1/2 * 1 + 1/2 * 1/2 = 3/4.
    assert signatures.exact_binomial(0, 1, 1, 2) == Fraction(3, 4)
    assert signatures.enumerate_exact(0, 1, 1, 2) == Fraction(3, 4)
    assert signatures.binomial(0, 1, 1, 2) == Decimal("0.75")


def test_two_keys_two_signatures_by_hand() -> None:
    # h = 1, a = 1, k = 1, q = 2. A probe's key holds G ~ Binomial(2, 1/2) signatures:
    # P(0) = 1/4 covers 0; P(1) = 1/2 covers 1/2; P(2) = 1/4 covers 3/4. Total 1/4 + 3/16 = 7/16.
    assert signatures.exact_binomial(1, 1, 1, 2) == Fraction(7, 16)
    assert signatures.enumerate_exact(1, 1, 1, 2) == Fraction(7, 16)


@pytest.mark.parametrize("case", [(0, 1, 1, 3), (1, 1, 2, 3), (2, 1, 2, 3), (1, 2, 2, 2), (0, 2, 3, 2)])
def test_formula_equals_listing_every_case(case: tuple[int, int, int, int]) -> None:
    assert signatures.exact_binomial(*case) == signatures.enumerate_exact(*case)


@pytest.mark.parametrize("case", [(3, 3, 3, 64), (6, 4, 5, 500), (63, 12, 14, 200), (21, 25, 12, 300), (0, 3, 2, 40)])
def test_decimal_sum_matches_exact_rational(case: tuple[int, int, int, int]) -> None:
    rational = signatures.exact_binomial(*case)
    difference = abs(Fraction(str(signatures.binomial(*case))) - rational) / rational
    assert difference < Fraction(1, 10**36)


def test_exponent_falls_as_signatures_are_issued() -> None:
    for h, a, k in TYPED.values():
        values = [signatures.bits(signatures.binomial(h, a, k, 1 << x)) for x in range(0, h + 8, 4)]
        assert all(later < earlier for earlier, later in zip(values, values[1:], strict=False))


def test_poisson_form_is_the_binomial_form_at_cryptographic_sizes() -> None:
    for h, a, k in TYPED.values():
        for x in (h - 6, h, h + 4):
            b = signatures.bits(signatures.binomial(h, a, k, 1 << x))
            p = signatures.bits(signatures.poisson(h, a, k, 100 * x))
            assert abs(b - p) < Decimal("1e-4")


def test_zero_signatures_cover_nothing_and_bad_inputs_are_refused() -> None:
    assert signatures.binomial(5, 3, 2, 0) == 0
    for bad in ((200, 3, 2, 1), (5, 0, 2, 1), (5, 3, 0, 1), (5, 3, 2, -1)):
        with pytest.raises(signatures.SignatureModelError):
            signatures.binomial(*bad)
    with pytest.raises(signatures.SignatureModelError, match="MEAN_OUT_OF_RANGE"):
        signatures.binomial(10, 3, 2, 1 << 40)
    with pytest.raises(signatures.SignatureModelError):
        signatures.bits(Decimal(0))


def test_fixed_text_is_plain_decimal() -> None:
    assert signatures.fixed(Decimal("128.629650")) == "128.6296"
    assert signatures.fixed(Decimal("231")) == "231"
    assert signatures.fixed(Decimal("-0.00001")) == "0"
    assert signatures.fixed(Decimal("1E-7")) == "0"
    assert signatures.fixed(Decimal("0.16000")) == "0.16"


def test_threshold_is_the_last_hundredth_that_holds() -> None:
    for (h, a, k), level in (((22, 24, 6), 112), ((63, 12, 14), 128), ((21, 25, 12), 192)):
        x = signatures.threshold_hundredths(h, a, k, level)
        assert x is not None
        assert signatures.bits(signatures.poisson(h, a, k, x)) >= level
        assert signatures.bits(signatures.poisson(h, a, k, x + 1)) < level
    # A level the set never reaches has no threshold, and the cited tool prints 0 for it.
    assert signatures.threshold_hundredths(2, 2, 2, 64) is None
    assert signatures.published_rounding(2, 2, 2, 64) == 0
    with pytest.raises(signatures.SignatureModelError, match="THRESHOLD_OUT_OF_RANGE"):
        signatures.threshold_hundredths(60, 40, 200, 1)


def test_sum_matches_the_closed_form_at_full_size() -> None:
    # Inclusion and exclusion gives the same probability without any sum over G:
    # sum_j (-1)^j C(k, j) (1 - 2^-h (1 - u^j))^q. Evaluated here at 700 digits, at the counts the
    # exact rational form cannot reach, including means far above one signature per few-time key.
    import decimal
    from math import comb

    ctx = decimal.Context(prec=700, Emin=-999999999, Emax=999999999)
    for (h, a, k), x in (
        ((63, 12, 14), 64),
        ((68, 9, 35), 70),
        ((22, 24, 6), 24),
        ((22, 24, 6), 44),
        ((21, 25, 12), 30),
        ((64, 14, 22), 80),
    ):
        u = ctx.subtract(Decimal(1), ctx.power(Decimal(2), -a))
        total, uj = Decimal(0), Decimal(1)
        for j in range(k + 1):
            base = ctx.subtract(Decimal(1), ctx.multiply(ctx.power(Decimal(2), -h), ctx.subtract(Decimal(1), uj)))
            term = ctx.multiply(Decimal(comb(k, j)), ctx.power(base, 1 << x))
            total = ctx.add(total, term) if j % 2 == 0 else ctx.subtract(total, term)
            uj = ctx.multiply(uj, u)
        ours = signatures.binomial(h, a, k, 1 << x)
        assert abs(ctx.divide(ctx.subtract(ours, total), total)) < Decimal("1e-36"), (h, a, k, x)


@pytest.mark.parametrize(
    ("case", "level", "published"),
    [((22, 24, 6), 112, 2725), ((21, 25, 9), 128, 3177), ((21, 25, 12), 192, 2998), ((20, 8, 23), 128, 2014), ((50, 12, 20), 128, 5534)],
)
def test_published_figures_typed_by_hand(case: tuple[int, int, int], level: int, published: int) -> None:
    # The first three are the rows of chrisfenner/slh-dsa-rls whose parameters are the three SHA2 sets
    # of the SP 800-230 draft; the last two are figures of Fluhrer and Dang's paper as that repository tests them.
    assert signatures.published_rounding(*case, level) == published


def test_sampling_is_deterministic_and_bounded() -> None:
    first = [signatures.sample(3, 3, 3, 16, t) for t in range(5)]
    assert first == [signatures.sample(3, 3, 3, 16, t) for t in range(5)]
    assert len(set(first)) > 1
    assert all(0 <= v <= 1 for v in first)
    with pytest.raises(signatures.SignatureModelError):
        signatures.sample(40, 3, 3, 4, 0)
    with pytest.raises(signatures.SignatureModelError):
        signatures.enumerate_exact(8, 8, 8, 8)


# ---------------------------------------------------------------- the parameter file


def test_parameter_sets_are_the_committed_tables(params: Any) -> None:
    with open(HBF_SETS_PATH, encoding="ascii") as fh:
        committed = json.load(fh)
    limits = {key: value["signatureLimitLog2"] for key, value in committed["sources"].items()}
    by_name = {s["name"]: s for s in committed["sets"]}
    assert [s["name"] for s in params["parameterSets"]] == [s["name"] for s in committed["sets"]]
    for s in params["parameterSets"]:
        source = by_name[s["name"]]
        assert s["limitLog2"] == limits[s["source"]]
        for key in ("source", "category", "n", "h", "d", "hp", "a", "k", "m"):
            assert s[key] == source[key]
        assert (int(s["h"]), int(s["a"]), int(s["k"])) == TYPED[s["name"]]


def test_published_rows_are_complete_and_well_formed(params: Any) -> None:
    doc = params["publishedThresholds"]
    assert len(doc["commit"]) == 40
    assert [f["path"] for f in doc["files"]] == ["README.md", "pkg/slhdsa/param.go", "pkg/slhdsa/param_test.go"]
    assert all(len(f["sha512"]) == 128 for f in doc["files"])
    rows = doc["rows"]
    assert len(rows) == 132
    assert len({r["id"] for r in rows}) == 132
    assert sum(1 for r in rows if r["origin"] == "README.md") == 120


def test_known_answer_extractor_reads_figures_strictly() -> None:
    sys.path.insert(0, repo_path("tools"))
    try:
        import sigm_known_answers as tool
    finally:
        sys.path.pop(0)
    assert [tool.hundredths(t) for t in ("27.25", "44", "31.2", "0.5")] == ["2725", "4400", "3120", "50"]
    for bad in ("", "1e3", "27.255", "-1", "1,5", " 27"):
        with pytest.raises(ValueError, match="NOT_A_FIGURE"):
            tool.hundredths(bad)
    assert tool.PINS.keys() == {"README.md", "pkg/slhdsa/param_test.go", "pkg/slhdsa/param.go"}


# ---------------------------------------------------------------- the model


def test_results_have_one_row_per_set_and_count(results: Any, params: Any) -> None:
    assert [s["name"] for s in results["parameterSets"]] == [s["name"] for s in params["parameterSets"]]
    for s in results["parameterSets"]:
        assert [r["signaturesLog2"] for r in s["bySignatureCount"]] == ["0", "10", "24", "30", "64", "70", "96"]
        assert len(s["thresholds"]) == 2


def test_every_value_carries_a_known_kind(results: Any) -> None:
    def walk(node: Any) -> None:
        if isinstance(node, dict):
            for key, value in node.items():
                if key in ("kind", "groverKind"):
                    assert value in KINDS
                walk(value)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    walk(results)


def test_a_row_that_was_not_computed_carries_no_figure(results: Any) -> None:
    seen = 0
    for s in results["parameterSets"]:
        for r in s["bySignatureCount"]:
            if r["status"] == "NOT_COMPUTED":
                seen += 1
                assert r["kind"] == "UNRESOLVED"
                assert "MEAN_OUT_OF_RANGE" in r["reason"]
                assert not any(
                    key in r for key in ("fewTimeExponentBits", "exponentMinusHashBits", "idealGroverIterationsLog2", "groverStatus")
                )
            else:
                assert r["status"] == "COMPUTED"
    assert seen >= 3  # the draft sets at 2^64 and beyond, and every set at 2^96


def test_no_grover_figure_where_the_formula_does_not_describe_a_search(params: Any) -> None:
    p = small(params, published=1)
    p["signatureCountsLog2"] = ["24", "44", "48", "72", "80"]
    withheld = given = 0
    for s in sigmodel.run_signature_model(p)["parameterSets"]:
        for r in s["bySignatureCount"]:
            if r["status"] != "COMPUTED":
                continue
            if Decimal(r["fewTimeExponentBits"]) < 2:
                withheld += 1
                assert (r["groverStatus"], r["idealGroverIterationsLog2"], r["groverKind"]) == ("NOT_APPLICABLE", None, "UNRESOLVED")
            else:
                given += 1
                assert r["groverStatus"] == "COMPUTED" and Decimal(r["idealGroverIterationsLog2"]) > 0.6
    assert withheld >= 5 and given >= 20


def test_rows_agree_with_direct_evaluation(results: Any) -> None:
    by_name = {s["name"]: s for s in results["parameterSets"]}
    row = next(r for r in by_name["SLH-DSA-SHA2-128-24"]["bySignatureCount"] if r["signaturesLog2"] == "24")
    exponent = signatures.bits(signatures.binomial(22, 24, 6, 1 << 24))
    assert row["fewTimeExponentBits"] == signatures.fixed(exponent)
    assert row["withinLimit"] is True
    assert row["meanPerFewTimeKeyLog2"] == "2"
    assert Decimal(row["exponentMinusHashBits"]) == Decimal(row["fewTimeExponentBits"]) - 128
    # Ideal Grover iterations: half the exponent plus log2(pi/4) = -0.348503870528 (math.log2(math.pi / 4)).
    assert abs(math.log2(math.pi / 4) + 0.348503870528) < 1e-12
    assert abs(Decimal(row["idealGroverIterationsLog2"]) - (exponent / 2 - Decimal("0.348503870528"))) < Decimal("6e-5")
    beyond = next(r for r in by_name["SLH-DSA-SHA2-128-24"]["bySignatureCount"] if r["signaturesLog2"] == "30")
    assert beyond["withinLimit"] is False
    assert beyond["fewTimeComponentBelowHashBits"] is True
    first = next(r for r in by_name["SLH-DSA-SHA2-256s"]["bySignatureCount"] if r["signaturesLog2"] == "0")
    assert first["fewTimeExponentBits"] == "372"
    assert first["fewTimeComponentBelowHashBits"] is False


def test_thresholds_report_headroom_over_the_stated_limit(results: Any) -> None:
    by_name = {s["name"]: s for s in results["parameterSets"]}
    for name, limit in (("SLH-DSA-SHA2-128-24", 24), ("SLH-DSA-SHA2-192s", 64)):
        for t in by_name[name]["thresholds"]:
            assert t["status"] == "COMPUTED"
            assert t["holdsAtOneSignature"] is True
            assert Fraction(t["minusStatedLimitLog2"]) == Fraction(t["largestSignaturesLog2"]) - limit
    full, reduced = by_name["SLH-DSA-SHA2-128-24"]["thresholds"]
    assert (full["levelBits"], reduced["levelBits"]) == ("128", "112")
    assert Fraction(full["largestSignaturesLog2"]) < Fraction(reduced["largestSignaturesLog2"])


def test_message_binding_rows_by_hand(results: Any) -> None:
    by_name = {s["name"]: s["messageBinding"] for s in results["parameterSets"]}
    # 128s: m = 30 bytes, k a + h = 14 * 12 + 63 = 231 bits.
    assert by_name["SLH-DSA-SHA2-128s"] == {
        "digestBytesStated": "30",
        "digestBytesByFormula": "30",
        "digestBitsUsedBySigning": "231",
        "collisionExponentOnDigestLength": "120",
        "collisionExponentOnBitsUsed": "115.5",
        "hashBits": "128",
        "digestLengthCollisionBelowHashBits": True,
        "bitsUsedCollisionBelowHashBits": True,
        "kind": "DERIVED",
    }
    # 128f is the set FIPS 205 names as the exception: 34 bytes, 33 * 6 + 66 = 264 bits.
    assert by_name["SLH-DSA-SHA2-128f"]["collisionExponentOnDigestLength"] == "136"
    assert by_name["SLH-DSA-SHA2-128f"]["digestLengthCollisionBelowHashBits"] is False
    assert by_name["SLH-DSA-SHA2-128f"]["bitsUsedCollisionBelowHashBits"] is False
    assert by_name["SLH-DSA-SHA2-128-24"]["collisionExponentOnBitsUsed"] == "83"
    assert sigmodel.digest_bytes(63, 9, 12, 14) == 30
    assert sigmodel.digest_bytes(21, 21, 25, 12) == 41


def test_standards_and_published_agreement(results: Any) -> None:
    agreement = results["standardsAgreement"]
    assert agreement["allAgree"] is True
    assert agreement["everyStatedDigestLengthFollowsTheFormula"] is True
    assert [c["name"] for c in agreement["cells"] if not c["standardSaysBelow"]] == ["SLH-DSA-SHA2-128f"]
    assert len(agreement["cells"]) == 6
    published = results["publishedAgreement"]
    assert published["allAgree"] is True
    assert published["rowsCompared"] == published["rowsAgreeing"] == "12"
    assert sigmodel.signature_model_ok(results)


def test_a_wrong_published_figure_is_reported_not_hidden(params: Any) -> None:
    p = small(params, published=2)
    p["publishedThresholds"]["rows"][0]["publishedHundredths"] = "2726"
    r = sigmodel.run_signature_model(p)
    assert r["publishedAgreement"]["allAgree"] is False
    assert r["publishedAgreement"]["rowsAgreeing"] == "3"
    assert r["publishedAgreement"]["rows"][0]["agrees"] is False
    assert not sigmodel.signature_model_ok(r)


def test_a_wrong_normative_list_or_digest_length_is_reported(params: Any) -> None:
    p = small(params, published=1)
    p["normative"]["setsNotBelow"] = ["SLH-DSA-SHA2-128s"]
    r = sigmodel.run_signature_model(p)
    assert r["standardsAgreement"]["allAgree"] is False
    assert not sigmodel.signature_model_ok(r)
    p = small(params, published=1)
    p["parameterSets"][6]["m"] = "22"  # a draft set: outside the normative cells, still checked
    r = sigmodel.run_signature_model(p)
    assert r["standardsAgreement"]["allAgree"] is True
    assert r["standardsAgreement"]["everyStatedDigestLengthFollowsTheFormula"] is False
    assert not sigmodel.signature_model_ok(r)


@pytest.mark.parametrize(
    ("edit", "code"),
    [
        (lambda p: p.update(model="ql04-signature-margins/9.9"), "PARAM_UNKNOWN_MODEL"),
        (lambda p: p.update(extra="x"), "PARAM_UNKNOWN_MEMBER"),
        (lambda p: p.pop("levels"), "PARAM_MISSING_MEMBER"),
        (lambda p: p["parameterSets"][0].update(h="64"), "PARAM_HEIGHT_IS_NOT_LAYERS_TIMES_TREE_HEIGHT"),
        (lambda p: p["parameterSets"][0].update(k=14), "NOT_A_COUNT"),
        (lambda p: p["parameterSets"][0].update(k="+14"), "NOT_A_COUNT"),
        (lambda p: p["parameterSets"].append(copy.deepcopy(p["parameterSets"][0])), "PARAM_DUPLICATE_SET_NAME"),
        (lambda p: p.update(signatureCountsLog2=["10", "0"]), "PARAM_COUNTS_NOT_STRICTLY_INCREASING"),
        (lambda p: p.update(signatureCountsLog2=[]), "PARAM_EMPTY_OR_NOT_A_LIST"),
        (lambda p: p["normative"].update(source="nowhere"), "PARAM_NO_SET_OF_THE_NORMATIVE_SOURCE"),
        (lambda p: p["levels"].pop("24"), "PARAM_MISSING_OR_MALFORMED"),
        (lambda p: p["publishedThresholds"]["rows"][0].pop("level"), "PARAM_MISSING_MEMBER"),
    ],
)
def test_malformed_parameters_are_refused(params: Any, edit: Any, code: str) -> None:
    p = small(params, published=1)
    edit(p)
    with pytest.raises(sigmodel.ParamError, match=code):
        sigmodel.run_signature_model(p)


# ---------------------------------------------------------------- the formula check


def few_time_small() -> Any:
    p = load(FEW_TIME_PATH)
    p["enumeration"] = p["enumeration"][:3]
    p["exact"] = [p["exact"][0], p["exact"][4]]
    p["sampling"] = [{**p["sampling"][0], "trials": "200"}, {**p["sampling"][2], "trials": "100"}]
    return p


def test_few_time_validation_rows() -> None:
    r = sigmodel.run_few_time_validation(few_time_small())
    assert sigmodel.few_time_ok(r)
    assert r["summary"]["rows"] == "7"
    assert all(row["formulaEqualsEnumeration"] for row in r["enumeration"])
    assert r["enumeration"][1]["sequencesListed"] == "256"  # (2 keys * 2 values)^4
    assert r["exact"][1]["exponentBits"] == "231"
    for row in r["sampling"]:
        assert row["withinTolerance"] is True
        assert Fraction(row["zSquared"]) <= 16


def test_few_time_validation_fails_when_the_formula_is_not_the_model(monkeypatch: pytest.MonkeyPatch) -> None:
    # A formula with one set too few must be caught by all three checks.
    true_formula = signatures.exact_binomial
    monkeypatch.setattr(signatures, "exact_binomial", lambda h, a, k, q: true_formula(h, a, max(1, k - 1), q))
    p = few_time_small()
    p["enumeration"] = [{"h": "1", "a": "1", "k": "2", "q": "3"}]
    p["exact"] = [{"h": "3", "a": "3", "k": "3", "q": "64"}]
    r = sigmodel.run_few_time_validation(p)
    assert r["summary"]["enumerationRowsEqual"] == "0"
    assert r["summary"]["exactRowsMatching"] == "0"
    assert r["summary"]["samplingRowsWithinTolerance"] == "0"
    assert not sigmodel.few_time_ok(r)


def test_few_time_parameters_are_bounded() -> None:
    for edit, code in (
        (lambda p: p.update(experiment="other"), "PARAM_UNKNOWN_EXPERIMENT"),
        (lambda p: p["enumeration"][0].update(q="7"), "COUNT_OUT_OF_RANGE"),
        (lambda p: p["sampling"][0].update(h="20"), "COUNT_OUT_OF_RANGE"),
        (lambda p: p["sampling"][0].update(trials="1"), "COUNT_OUT_OF_RANGE"),
        (lambda p: p["tolerance"].update(extra="1"), "PARAM_UNKNOWN_MEMBER"),
    ):
        p = few_time_small()
        edit(p)
        with pytest.raises(sigmodel.ParamError, match=code):
            sigmodel.run_few_time_validation(p)


# ---------------------------------------------------------------- artifacts and the command line


def _write(path: Any, value: Any) -> None:
    path.write_bytes((canonicalize(value) + "\n").encode("utf-8"))


def test_cli_signatures_few_time_and_check(
    tmp_path: Any, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], params: Any
) -> None:
    monkeypatch.chdir(repo_path())
    p_file, f_file = tmp_path / "p.json", tmp_path / "f.json"
    _write(p_file, small(params, published=2))
    _write(f_file, few_time_small())
    out, out_f = tmp_path / "sig.json", tmp_path / "ft.json"
    assert cli.main(["signatures", "--params", str(p_file), "--out", str(out), "--run-id", "test-run-1"]) == 0
    assert cli.main(["few-time", "--params", str(f_file), "--out", str(out_f), "--run-id", "test-run-1"]) == 0
    value = load(str(out))
    assert value["inputs"]["model"] == SIGNATURE_MODEL_ID
    assert load(str(out_f))["inputs"]["experiment"] == FEW_TIME_ID
    assert value["kind"] == "RESOURCE_ESTIMATE"
    assert value["experiment"]["capability"] == "QL-04"
    assert artifact.schema_valid(value)
    artifact.verify(value)
    capsys.readouterr()
    assert cli.main(["check", str(out), str(out_f)]) == 0
    assert capsys.readouterr().out.count("recomputed results IDENTICAL") == 2
    # An edited figure with commitments rebuilt still fails the recomputation.
    row = value["results"]["parameterSets"][0]["bySignatureCount"][2]
    row["fewTimeExponentBits"] = "250"
    from walletwall_quantum.digest import TAG_LAB_RESULTS, l1_digest

    value["commitments"]["results"] = l1_digest(TAG_LAB_RESULTS, value["results"])
    _write(out, value)
    assert cli.main(["check", str(out)]) == 1
    assert "DIFFERENT" in capsys.readouterr().out
    # A disagreeing published figure makes the run itself fail.
    bad = small(params, published=2)
    bad["publishedThresholds"]["rows"][0]["publishedHundredths"] = "1"
    _write(p_file, bad)
    assert cli.main(["signatures", "--params", str(p_file), "--out", str(out), "--run-id", "test-run-2"]) == 1
    bad["model"] = "nope"
    _write(p_file, bad)
    assert cli.main(["signatures", "--params", str(p_file), "--out", str(out), "--run-id", "test-run-3"]) == 65


def _node() -> str:
    exe = os.environ.get("WWQL_NODE") or shutil.which("node")
    if not exe:
        if os.environ.get("WWQL_REQUIRED") == "1":
            pytest.fail("Node.js not found (set WWQL_NODE): the independent recount cannot run")
        pytest.skip("Node.js not found (set WWQL_NODE): the independent recount needs it")
    return exe


def _recount(node: str, path: Any) -> tuple[int, dict[str, Any], str]:
    p = subprocess.run([node, RECOUNT, str(path)], capture_output=True, text=True, timeout=600, check=False)
    lines = [line for line in p.stdout.splitlines() if line.startswith("recount ")]
    assert len(lines) == 1, p.stdout + p.stderr
    return p.returncode, json.loads(lines[0][len("recount ") :]), p.stdout


def test_both_implementations_agree_and_the_recount_sees_a_changed_value(
    tmp_path: Any, monkeypatch: pytest.MonkeyPatch, params: Any
) -> None:
    node = _node()
    monkeypatch.chdir(repo_path())
    value = sigmodel.build_signature_artifact(small(params, published=2), "test-run-1")
    path = tmp_path / "sig.json"
    _write(path, value)
    code, tally, _ = _recount(node, path)
    assert code == 0
    assert tally["differences"] == 0
    assert tally["rowsRecounted"] + tally["rowsNotComputed"] == 9 * 7
    assert tally["rowsRecounted"] > 40
    assert tally["publishedRows"] == tally["publishedAgreeing"] == tally["publishedConfirmed"] == 4
    assert tally["thresholdsConfirmed"] == 18
    assert tally["figuresRecomputed"] == 3 * tally["rowsRecounted"] - tally["groverFiguresWithheld"]
    assert tally["bindingRows"] == 9
    assert tally["standardsCells"] == 6
    # Positive controls: one changed value of each recounted kind must be reported.
    edits = [
        lambda r: r["parameterSets"][0]["bySignatureCount"][1].update(fewTimeExponentBits="221.0001"),
        lambda r: r["parameterSets"][2]["bySignatureCount"][4].update(idealGroverIterationsLog2="96.6042"),
        lambda r: r["parameterSets"][5]["bySignatureCount"][4].update(fewTimeComponentBelowHashBits=False),
        lambda r: r["parameterSets"][6]["bySignatureCount"][3].update(withinLimit=True),
        lambda r: r["parameterSets"][6]["bySignatureCount"][4].update(status="COMPUTED", fewTimeExponentBits="1"),
        lambda r: r["parameterSets"][1]["messageBinding"].update(collisionExponentOnBitsUsed="133"),
        lambda r: r["standardsAgreement"].update(allAgree=False),
        lambda r: r["publishedAgreement"].update(rowsAgreeing="3"),
        lambda r: r["publishedAgreement"]["rows"][0].update(computed="27.26", agrees=False),
        lambda r: r["parameterSets"][6]["thresholds"][1].update(largestSignaturesLog2="27.25", minusStatedLimitLog2="3.25"),
        lambda r: r["parameterSets"][0]["thresholds"][0].update(largestSignaturesLog2="64.73", minusStatedLimitLog2="0.73"),
        lambda r: r["parameterSets"][0]["bySignatureCount"][5].update(groverStatus="NOT_APPLICABLE", idealGroverIterationsLog2=None),
        lambda r: r["constants"].update(log2PiOver4="-0.348503890725"),
        lambda r: r["standardsAgreement"].update(everyStatedDigestLengthFollowsTheFormula=False),
        lambda r: r["standardsAgreement"]["cells"][0].update(digestBytesFollowFormula=False),
        lambda r: r["parameterSets"].pop(),
    ]
    for index, edit in enumerate(edits):
        altered = copy.deepcopy(value)
        edit(altered["results"])
        _write(path, altered)
        code, tally, text = _recount(node, path)
        assert code == 1, f"edit {index} was not seen"
        assert tally["differences"] >= 1, text
