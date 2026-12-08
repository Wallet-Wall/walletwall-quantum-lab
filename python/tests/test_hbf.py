"""Hash-based feasibility 01: parameter sets, hash-call counts and the analysis arithmetic.

No simulated EVM and no network here. The parameter file is checked against the formulas of FIPS 205 section 11, the
counts against values worked by hand, and the analysis against small synthetic records whose answer is known.
"""

from __future__ import annotations

import copy
import json
import os
from fractions import Fraction
from pathlib import Path
from typing import Any

import pytest

from walletwall_quantum.hbf import PARAMS_SCHEMA, TX_GAS_CAP, analysis, counts
from walletwall_quantum.hbf.__main__ import main

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), os.pardir, os.pardir))
PARAMS = os.path.join(REPO, "experiments", "hbf01", "parameter-sets.json")


def sets() -> dict[str, counts.ParameterSet]:
    return {p.name: p for p in counts.load(PARAMS)[1]}


def test_the_parameter_file_holds_the_six_standard_sets_and_the_three_draft_sets() -> None:
    sources, rows = counts.load(PARAMS)
    assert [p.name for p in rows if p.source == "fips205"] == [
        f"SLH-DSA-SHA2-{x}" for x in ("128s", "128f", "192s", "192f", "256s", "256f")
    ]
    assert [p.name for p in rows if p.source == "sp800-230-ipd"] == [f"SLH-DSA-SHA2-{x}-24" for x in ("128", "192", "256")]
    assert "draft" in sources["sp800-230-ipd"]["status"] and "final standard" in sources["fips205"]["status"]
    assert "assumed" in sources["sp800-230-ipd"]["instantiation"]
    assert sources["sp800-230-ipd"]["signatureLimitLog2"] == "24" and sources["fips205"]["signatureLimitLog2"] == "64"


def test_every_stated_size_follows_from_the_other_values() -> None:
    s = sets()
    # the sizes the two documents print
    assert {n: p.sig_bytes for n, p in s.items()} == {
        "SLH-DSA-SHA2-128s": 7856, "SLH-DSA-SHA2-128f": 17088, "SLH-DSA-SHA2-192s": 16224, "SLH-DSA-SHA2-192f": 35664,
        "SLH-DSA-SHA2-256s": 29792, "SLH-DSA-SHA2-256f": 49856, "SLH-DSA-SHA2-128-24": 3856, "SLH-DSA-SHA2-192-24": 7752,
        "SLH-DSA-SHA2-256-24": 14944,
    }  # fmt: skip
    for p in s.values():
        assert counts.stated_sizes(p) == {"sigBytes": p.sig_bytes, "pkBytes": p.pk_bytes, "m": p.m}
    # the Winternitz lengths: lg_w = 4 gives 2n + 3; the draft's lg_w = 2 and 3 give other lengths
    assert [(s[n].len1, s[n].len2) for n in ("SLH-DSA-SHA2-192s", "SLH-DSA-SHA2-128-24", "SLH-DSA-SHA2-192-24", "SLH-DSA-SHA2-256-24")] == [
        (48, 3),
        (64, 4),
        (64, 3),
        (128, 5),
    ]
    assert all(p.d == 1 for p in s.values() if p.source == "sp800-230-ipd")


@pytest.mark.parametrize(
    ("field", "value", "message"),
    [
        ("sigBytes", "7857", "sigBytes"),
        ("m", "31", "m is stated"),
        ("pkBytes", "33", "pkBytes"),
        ("h", "64", "h = d"),
        ("n", "20", "outside"),
        ("k", "x", "decimal"),
        ("source", "nowhere", "unknown source"),
    ],
)
def test_a_row_that_does_not_follow_from_its_table_is_refused(tmp_path: Path, field: str, value: str, message: str) -> None:
    doc = json.loads(Path(PARAMS).read_text(encoding="ascii"))
    doc["sets"][0][field] = value
    bad = tmp_path / "p.json"
    bad.write_text(json.dumps(doc), encoding="ascii")
    with pytest.raises(counts.ParameterError, match=message):
        counts.load(str(bad))


def test_other_malformed_parameter_files_are_refused(tmp_path: Path) -> None:
    doc = json.loads(Path(PARAMS).read_text(encoding="ascii"))
    for mutate, message in (
        (lambda d: d.update(schema="other"), "schema"),
        (lambda d: d["sets"][0].update(extra="1"), "fields"),
        (lambda d: d["sets"].append(copy.deepcopy(d["sets"][0])), "duplicate"),
    ):
        d = copy.deepcopy(doc)
        mutate(d)
        bad = tmp_path / "p.json"
        bad.write_text(json.dumps(d), encoding="ascii")
        with pytest.raises(counts.ParameterError, match=message):
            counts.load(str(bad))
    assert doc["schema"] == PARAMS_SCHEMA


def test_sha512_block_counts_at_the_padding_boundaries() -> None:
    assert [counts.sha512_blocks(x) for x in (0, 111, 112, 128, 239, 240, 8303)] == [1, 1, 2, 2, 2, 3, 65]
    with pytest.raises(ValueError, match="negative"):
        counts.sha512_blocks(-1)


def test_chain_steps_by_enumeration_on_a_small_alphabet() -> None:
    # a toy shape, never a parameter set of anything: 3 message digits in base 4 and 2 checksum digits
    w, len1, len2 = 4, 3, 2
    steps = []
    for digits in ((b0, b1, b2) for b0 in range(w) for b1 in range(w) for b2 in range(w)):
        csum = sum(w - 1 - b for b in digits)
        steps.append(csum + sum(w - 1 - ((csum >> (2 * j)) & 3) for j in range(len2)))
    assert counts.step_bounds(2, len1, len2) == (min(steps), max(steps), Fraction(sum(steps), len(steps)))
    # one checksum digit cannot hold a checksum of up to 9
    with pytest.raises(counts.ParameterError, match="does not fit"):
        counts.step_bounds(2, len1, 1)


def test_chain_step_bounds_of_the_published_sets() -> None:
    s = sets()
    # no steps on the message digits forces a zero checksum, whose len2 digits then take w - 1 steps each
    for p in s.values():
        low, high, expected = counts.chain_steps(p)
        assert low == p.len2 * (p.w - 1)
        assert low < expected < high <= p.len * (p.w - 1)
    # lg_w = 4: about half of 15 steps on each of 2n message digits, and a few on the checksum
    _, _, e = counts.chain_steps(s["SLH-DSA-SHA2-192s"])
    assert 48 * Fraction(15, 2) < e < 48 * Fraction(15, 2) + 3 * 15


def test_hash_calls_of_one_verification_worked_by_hand() -> None:
    s = sets()
    c = counts.verification_counts(s["SLH-DSA-SHA2-192s"], 417)
    # H: 17 FORS trees of height 14, and 63 levels of the hypertree
    assert c["h"] == 17 * 14 + 63 == 301
    assert c["t"] == {"tkBytes": 17 * 24, "tlenBytes": 51 * 24, "tlenCalls": 7}
    assert c["hmsg"] == {"innerBytes": 72 + 417, "mgfCalls": 1, "mgfBytes": 48 + 64 + 4}
    # SHA-512 compressions with the seed block computed once: 1 + 301 + T_k (430 bytes: 4) + 7 T_len (1246 bytes: 10)
    # + message hash (489 bytes: 4) + one MGF1 block (116 bytes: 2)
    assert c["sha512"] == {
        "hBlocksResumed": 301,
        "tBlocksResumed": 4 + 70,
        "messageBlocks": 6,
        "resumed": 382,
        "fromScratch": 2 * 301 + 5 + 7 * 11 + 6,
    }
    assert c["f"]["fors"] == 17 and c["f"]["chainsPerLayer"] == 51
    # category 1 uses SHA-256 throughout
    assert counts.verification_counts(s["SLH-DSA-SHA2-128s"], 417)["sha512"]["resumed"] == 0
    # the draft's category 3 set: one tree of height 21 under 9 FORS trees of height 25
    d = counts.verification_counts(s["SLH-DSA-SHA2-192-24"], 417)
    assert d["h"] == 9 * 25 + 21 == 246 and d["t"]["tlenCalls"] == 1
    assert d["sha512"]["resumed"] == 1 + 246 + 2 + 13 + 6 == 268
    assert 9 + 3 * 7 == d["f"]["min"] < d["f"]["expected"] < d["f"]["max"] <= 9 + 67 * 7


def test_the_draft_halves_the_signature_and_keeps_most_of_the_sha512_work() -> None:
    s = sets()
    std, draft = s["SLH-DSA-SHA2-192s"], s["SLH-DSA-SHA2-192-24"]
    assert draft.sig_bytes * 2 < std.sig_bytes
    a, b = counts.verification_counts(std, 417), counts.verification_counts(draft, 417)
    assert Fraction(b["sha512"]["resumed"], a["sha512"]["resumed"]) > Fraction(2, 3)
    assert b["f"]["expected"] * 10 < a["f"]["expected"]


# ---------------------------------------------------------------------------------------------- analysis arithmetic


def test_rounding_and_tenths() -> None:
    assert [analysis.rnd(Fraction(x, 2)) for x in (1, 2, 3, 5)] == [1, 1, 2, 3]
    assert (
        analysis.tenths(Fraction(1, 20)) == "0.1" and analysis.tenths(Fraction(902, 10)) == "90.2" and analysis.tenths(Fraction(0)) == "0.0"
    )


def test_verdict_names_what_the_range_settles() -> None:
    cap = Fraction(TX_GAS_CAP)
    assert analysis.verdict(cap - 2, cap) == "below the cap"
    assert analysis.verdict(cap + 1, cap + 2) == "above the cap"
    assert analysis.verdict(cap, cap + 1) == "not settled by the model"


def _digest_row(impl: str, profile: str, per_block: int, *, wrong: bool = False, deployable: bool = True) -> dict[str, Any]:
    readings = []
    for blocks in (1, 2, 3, 5):
        r: dict[str, Any] = {
            "bytes": str(111 + 128 * (blocks - 1)),
            "blocks": str(blocks),
            "ladder": True,
            "outcome": "CORRECT",
            "cappedOutcome": "CORRECT",
            "gas": str(2000 + per_block * blocks),
        }
        readings.append(r)
    if wrong:
        readings[2]["outcome"] = "WRONG_DIGEST"
        del readings[2]["gas"]
    return {"implementation": impl, "profile": profile, "measured": True, "deployable": deployable, "readings": readings}


def _deploy_row(impl: str, profile: str, runtime: int = 3000) -> dict[str, Any]:
    return {
        "probe": impl,
        "profile": profile,
        "compiled": True,
        "runtimeBytes": str(runtime),
        "eip170Headroom": str(24576 - runtime),
        "eip3860Headroom": str(49152 - runtime),
    }


def test_a_per_block_cost_needs_every_digest_correct() -> None:
    digests = {"rows": [_digest_row("a", "ir", 60000), _digest_row("b", "ir", 40000, wrong=True)]}
    deployments = {"rows": [_deploy_row("a", "ir"), _deploy_row("b", "ir")]}
    a, b = analysis.implementations(digests, deployments)
    assert a["perBlock"] == {"first": 60000, "min": 60000, "max": 60000} and a["oneBlockGas"] == 62000 and a["allCorrect"]
    assert b["perBlock"] is None and b["allCorrect"] is False and "oneBlockGas" not in b
    # gas beside a digest that is not correct is refused outright
    bad = copy.deepcopy(digests)
    bad["rows"][1]["readings"][2]["gas"] = "1"
    with pytest.raises(analysis.AnalysisError, match="without a correct digest"):
        analysis.implementations(bad, deployments)


def test_an_implementation_over_the_size_limit_is_reported_and_never_the_cheapest() -> None:
    digests = {"rows": [_digest_row("a", "ir", 60000), _digest_row("big", "ir", 10, deployable=False)]}
    deployments = {"rows": [_deploy_row("a", "ir"), _deploy_row("big", "ir", runtime=37004)]}
    a, big = analysis.implementations(digests, deployments)
    assert big["deployable"] is False and big["eip170Headroom"] == 24576 - 37004 and big["perBlock"]["first"] == 10
    costed = [i for i in (a, big) if i.get("perBlock") and i["deployable"]]
    assert [i["implementation"] for i in costed] == ["a"]
    with pytest.raises(analysis.AnalysisError, match="disagree"):
        analysis.implementations(
            {"rows": [_digest_row("big", "ir", 10, deployable=True)]}, {"rows": [_deploy_row("big", "ir", runtime=37004)]}
        )


def test_a_probe_that_does_not_compile_has_no_figure() -> None:
    digests = {"rows": [{"implementation": "x", "profile": "ir", "measured": False, "readings": []}]}
    deployments = {"rows": [{"probe": "x", "profile": "ir", "compiled": False, "compileError": "YulException: too deep"}]}
    (x,) = analysis.implementations(digests, deployments)
    assert x == {
        "implementation": "x",
        "profile": "ir",
        "compiled": False,
        "resumable": False,
        "measured": False,
        "compileError": "YulException: too deep",
    }


def test_message_slope_recovers_a_known_cost_per_block() -> None:
    n = 24
    cases = []
    ctx = {}
    for i, msg in enumerate((32, 371, 762, 1576, 7472)):
        external = i % 2 == 0
        m_prime = msg + (2 + 40 if external else 0)
        blocks = counts.sha512_blocks(3 * n + m_prime)
        cases.append(
            {
                "id": f"c{i}",
                "wellFormed": True,
                "interface": "external" if external else "internal",
                "messageBytes": str(msg),
                "uncapped": {"outcome": "ACCEPT" if i else "REJECT", "gas": str(1_000_000 + 61_000 * blocks)},
            }
        )
        ctx[f"c{i}"] = 40
    # a malformed case and a case without a verdict must not enter the fit
    cases.append(
        {"id": "bad", "wellFormed": False, "interface": "internal", "messageBytes": "9999", "uncapped": {"outcome": "REJECT", "gas": "5"}}
    )
    cases.append(
        {"id": "nv", "wellFormed": True, "interface": "internal", "messageBytes": "9999", "uncapped": {"outcome": "FAILED", "gas": "7"}}
    )
    ctx.update(bad=0, nv=0)
    assert analysis.message_slope(n, cases, ctx) == (5, Fraction(61_000))
    with pytest.raises(analysis.AnalysisError, match="too few"):
        analysis.message_slope(n, cases[:2], ctx)


def test_least_squares_is_exact() -> None:
    assert analysis.least_squares([(1, 62300), (4, 245300), (10, 611300)]) == (Fraction(1300), Fraction(61000))
    intercept, slope = analysis.least_squares([(0, 0), (1, 1), (2, 1)])
    assert (intercept, slope) == (Fraction(1, 6), Fraction(1, 2))
    for bad in ([(1, 5)], [(2, 5), (2, 7)]):
        with pytest.raises(analysis.AnalysisError, match="too few points"):
            analysis.least_squares(bad)


def _wide_primitive(name: str, n: int, k: int, length: int, fixed: int, per_block: int) -> dict[str, Any]:
    def call(blocks: int, value_bytes: int) -> dict[str, Any]:
        return {
            "gas": str(fixed + per_block * blocks),
            "linear": True,
            "knownAnswer": True,
            "sha512Blocks": str(blocks),
            "valueBytes": str(value_bytes),
        }

    return {
        "parameterSet": name, "n": str(n), "k": str(k), "len": str(length), "wide": True,
        "F": {"gas": "460", "linear": True, "knownAnswer": True},
        "H": call(1, 2 * n), "Tk": call(counts.sha512_blocks(22 + k * n), k * n), "Tlen": call(counts.sha512_blocks(22 + length * n), length * n),
    }  # fmt: skip


def test_the_call_fit_recovers_a_fixed_part_and_a_cost_per_block() -> None:
    rows = [_wide_primitive("a", 24, 17, 51, 1300, 61000), _wide_primitive("b", 32, 22, 67, 1300, 61000)]
    assert analysis.call_fit(rows) == (Fraction(1300), Fraction(61000), Fraction(0))
    # one reading 90 gas off the line: the fit reports how far the worst reading lies
    rows[1]["Tk"]["gas"] = str(int(rows[1]["Tk"]["gas"]) + 90)
    fixed, per_block, worst = analysis.call_fit(rows)
    assert 0 < worst < 90 and abs(per_block - 61000) < 20 and abs(fixed - 1300) < 60
    # a reading that is not an exact per-call figure with a checked output is refused
    rows[0]["H"]["knownAnswer"] = False
    with pytest.raises(analysis.AnalysisError, match="checked output"):
        analysis.call_fit(rows)


def test_narrow_t_is_the_line_through_the_two_measured_sizes() -> None:
    line = ((224, 874), (560, 1039))
    assert analysis.narrow_t(line, 224) == 874 and analysis.narrow_t(line, 560) == 1039
    assert analysis.narrow_t(line, 392) == Fraction(874 + 1039, 2)


# A synthetic world whose answer is known: every cost is a round number chosen here, the sealed transactions are built
# from the counts and those costs, and the analysis must give them back.
GAS_F, H_NARROW, FIXED, IN_CONTEXT, ISOLATED, CHEAP = 460, 742, 1300, 61000, 59000, 40000
PER_BYTE, VECTOR_MESSAGE, VECTOR_CONTEXT = 15, 371, 44
REMAINDER = {
    "SLH-DSA-SHA2-128s": 480,
    "SLH-DSA-SHA2-128f": 470,
    "SLH-DSA-SHA2-192s": 490,
    "SLH-DSA-SHA2-192f": 460,
    "SLH-DSA-SHA2-256s": 700,
    "SLH-DSA-SHA2-256f": 475,
}


def _narrow_t(value_bytes: int) -> int:
    return 700 + value_bytes


def _synthetic(tmp_path: Path) -> tuple[Path, Path, dict[str, dict[str, Any]]]:
    """A package directory, an EVM record directory, and what each set was built from."""
    s = {p.name: p for p in counts.load(PARAMS)[1] if p.source == "fips205"}
    m_prime = 2 + VECTOR_CONTEXT + VECTOR_MESSAGE
    truth: dict[str, dict[str, Any]] = {}
    set_rows, input_rows, prim_rows = [], [], []
    for name, p in s.items():
        c = counts.verification_counts(p, m_prime)
        if p.wide:
            prim = _wide_primitive(name, p.n, p.k, p.len, FIXED, IN_CONTEXT)
            calls = c["h"] + 1 + p.d
            hashes = (
                calls * FIXED
                + (c["sha512"]["resumed"] - 1 - c["sha512"]["messageBlocks"]) * IN_CONTEXT
                + (1 + c["sha512"]["messageBlocks"]) * IN_CONTEXT
            )
        else:
            prim = {
                "parameterSet": name, "n": str(p.n), "k": str(p.k), "len": str(p.len), "wide": False,
                "F": {"gas": str(GAS_F), "linear": True, "knownAnswer": True},
                "H": {"gas": str(H_NARROW), "linear": True, "knownAnswer": True, "sha512Blocks": "0", "valueBytes": str(2 * p.n)},
                "Tk": {"gas": str(_narrow_t(p.k * p.n)), "linear": True, "knownAnswer": True, "sha512Blocks": "0", "valueBytes": str(p.k * p.n)},
                "Tlen": {"gas": str(_narrow_t(p.len * p.n)), "linear": True, "knownAnswer": True, "sha512Blocks": "0", "valueBytes": str(p.len * p.n)},
            }  # fmt: skip
            hashes = c["h"] * H_NARROW + _narrow_t(p.k * p.n) + p.d * _narrow_t(p.len * p.n)
        prim_rows.append(prim)
        f_part = c["f"]["expected"] * GAS_F
        call = int(f_part + hashes + c["f"]["expected"] * REMAINDER[name])  # a whole number of gas, as a measurement is
        payload = p.sig_bytes + p.pk_bytes + VECTOR_CONTEXT + VECTOR_MESSAGE
        tx = call + 21000 + PER_BYTE * payload
        truth[name] = {"p": p, "c": c, "call": call, "tx": tx, "hashes": hashes, "other": call - f_part - hashes, "payload": payload}
        cases = []
        for i, message in enumerate((32, 371, 1576, 7472)):
            blocks = counts.sha512_blocks(3 * p.n + message)
            cases.append(
                {
                    "id": f"c{i}",
                    "wellFormed": True,
                    "interface": "internal",
                    "messageBytes": str(message),
                    "uncapped": {"outcome": "ACCEPT", "gas": str(5_000_000 + 61_500 * blocks)},
                }
            )
            input_rows.append({"parameterSet": name, "id": f"c{i}", "contextBytes": "0"})
        set_rows.append({
            "parameterSet": name, "category": str(p.category), "cases": cases,
            "positives": [{"id": analysis.VECTOR, "contextBytes": str(VECTOR_CONTEXT), "messageBytes": str(VECTOR_MESSAGE), "forwardedCallGas": str(call), "uncappedTx": {"gasUsed": str(tx)}}],
        })  # fmt: skip
    package, evm = tmp_path / "package", tmp_path / "evm"
    (package / "records" / "evm").mkdir(parents=True)
    evm.mkdir()
    (package / "MANIFEST.wwip.identity.txt").write_text("f" * 128 + "  MANIFEST.wwip.json\n", encoding="ascii")
    (package / "records" / "evm" / "verification.json").write_text(
        json.dumps({"txGasCap": str(TX_GAS_CAP), "sets": set_rows}), encoding="ascii"
    )
    (package / "records" / "evm" / "inputs.json").write_text(json.dumps({"rows": input_rows}), encoding="ascii")
    digests = {
        "rows": [_digest_row("skale", "ir", ISOLATED), _digest_row("scl", "legacy", CHEAP), _digest_row("scl", "ir", 10, deployable=False)]
    }
    deployments = {"rows": [_deploy_row("skale", "ir"), _deploy_row("scl", "legacy"), _deploy_row("scl", "ir", runtime=37004)]}
    for name, doc in (
        ("digests", digests),
        ("deployments", deployments),
        ("primitives", {"rows": prim_rows}),
        ("environment", {"limits": {"eip7825TxGasCap": str(TX_GAS_CAP)}}),
    ):
        (evm / f"{name}.json").write_text(json.dumps(doc), encoding="ascii")
    return package, evm, truth


def test_the_analysis_gives_back_the_costs_a_synthetic_world_was_built_from(tmp_path: Path) -> None:
    package, evm, truth = _synthetic(tmp_path)
    a = analysis.analyze(str(package), str(evm), PARAMS)
    m = a["model"]
    assert m["callFit"] == {"fixed": str(FIXED), "perBlockInContext": str(IN_CONTEXT), "largestDistance": "0"}
    assert (m["perBlockIsolated"], m["contextPenalty"], m["gasOfF"], m["gasOfHNarrow"]) == (
        str(ISOLATED),
        str(IN_CONTEXT - ISOLATED),
        str(GAS_F),
        str(H_NARROW),
    )
    # the cheapest is the cheapest deployable one, and it is priced from its probe figure to that plus the penalty
    assert a["cheapest"] == {
        "implementation": "scl",
        "profile": "legacy",
        "perBlock": str(CHEAP),
        "resumable": False,
        "perBlockInContextHigh": str(CHEAP + IN_CONTEXT - ISOLATED),
    }
    for row in a["decomposition"]:
        t = truth[row["parameterSet"]]
        parts = row["parts"]
        compressions = t["c"]["sha512"]["resumed"] * IN_CONTEXT
        assert int(parts["sha512Compressions"]) == compressions
        assert int(parts["other"]) == analysis.rnd(t["other"])
        assert row["remainderPerExpectedF"] == analysis.tenths(t["other"] / t["c"]["f"]["expected"])
        assert row["sha512SharePercent"] == analysis.tenths(Fraction(compressions * 100, t["call"]))
        # the parts are the whole measured call, to within the rounding of each part
        total = sum(int(parts[k]) for k in ("sha256F", "sha512Compressions", "sha512AroundCompressions", "sha256HT", "other"))
        assert abs(total - t["call"]) <= 2
        if t["p"].wide:
            assert int(parts["sha512AroundCompressions"]) == (t["c"]["h"] + 1 + t["p"].d) * FIXED and parts["sha256HT"] == "0"
            assert row["messageSlope"] == {"cases": "4", "gasPerBlock": "61500"}
        else:
            assert parts["sha512Compressions"] == "0" and "messageSlope" not in row


def test_a_measured_set_is_never_modelled_only_its_compressions_are_exchanged(tmp_path: Path) -> None:
    package, evm, truth = _synthetic(tmp_path)
    a = analysis.analyze(str(package), str(evm), PARAMS)
    low_block, high_block = CHEAP, CHEAP + IN_CONTEXT - ISOLATED
    for row in a["projections"]:
        if not row["measuredHere"]:
            continue
        t = truth[row["parameterSet"]]
        sc = {s["id"]: s for s in row["scenarios"]}
        assert sc["verifier-as-measured"]["isMeasurement"] is True
        assert sc["verifier-as-measured"]["transactionGasLow"] == sc["verifier-as-measured"]["transactionGasHigh"] == str(t["tx"])
        if not t["p"].wide:
            assert list(sc) == ["verifier-as-measured"] and row["breakEvenGasPerCompression"] is None
            continue
        resumed, scratch = t["c"]["sha512"]["resumed"], t["c"]["sha512"]["fromScratch"]
        without = t["tx"] - resumed * IN_CONTEXT
        assert (int(sc["cheapest-measured-resumed"]["transactionGasLow"]), int(sc["cheapest-measured-resumed"]["transactionGasHigh"])) == (
            without + resumed * low_block,
            without + resumed * high_block,
        )
        assert (
            int(sc["cheapest-measured-from-scratch"]["transactionGasLow"]),
            int(sc["cheapest-measured-from-scratch"]["transactionGasHigh"]),
        ) == (without + scratch * low_block, without + scratch * high_block)
        assert not any(s["isMeasurement"] for k, s in sc.items() if k != "verifier-as-measured")
        # at the break-even cost the exchanged transaction meets the cap, and one gas more per compression exceeds it
        even = int(row["breakEvenGasPerCompression"]["low"])
        assert row["breakEvenGasPerCompression"]["high"] == str(even)
        assert without + resumed * even <= TX_GAS_CAP < without + resumed * (even + 1)


def test_a_draft_set_is_priced_from_its_counts_between_two_stated_bounds(tmp_path: Path) -> None:
    package, evm, truth = _synthetic(tmp_path)
    a = analysis.analyze(str(package), str(evm), PARAMS)
    steps = [t["other"] / t["c"]["f"]["expected"] for t in truth.values()]
    by_name = {r["parameterSet"]: r for r in a["projections"]}
    drafts = {p.name: p for p in counts.load(PARAMS)[1] if p.source != "fips205"}
    m_prime = 2 + VECTOR_CONTEXT + VECTOR_MESSAGE
    for name, sibling in (("SLH-DSA-SHA2-192-24", "SLH-DSA-SHA2-192s"), ("SLH-DSA-SHA2-256-24", "SLH-DSA-SHA2-256s")):
        row, p = by_name[name], drafts[name]
        assert row["measuredHere"] is False and row["remainderBoundedBy"] == sibling
        assert not any(s["isMeasurement"] for s in row["scenarios"])
        c = counts.verification_counts(p, m_prime)
        payload = p.sig_bytes + p.pk_bytes + VECTOR_CONTEXT + VECTOR_MESSAGE
        hashes = (c["h"] + 1 + p.d) * FIXED + c["sha512"]["resumed"] * IN_CONTEXT
        common = c["f"]["expected"] * GAS_F + 21000 + PER_BYTE * payload + hashes
        low = common + c["f"]["expected"] * min(steps)
        high = common + max(truth[sibling]["other"], c["f"]["expected"] * max(steps))
        sc = {s["id"]: s for s in row["scenarios"]}
        assert (int(sc["verifier-as-measured"]["transactionGasLow"]), int(sc["verifier-as-measured"]["transactionGasHigh"])) == (
            analysis.rnd(low),
            analysis.rnd(high),
        )
        assert low < high
        # the cheaper compression moves both ends, the upper end by less because of the context penalty
        cheap = sc["cheapest-measured-resumed"]
        assert int(cheap["transactionGasLow"]) == analysis.rnd(low - c["sha512"]["resumed"] * (IN_CONTEXT - CHEAP))
        assert int(cheap["transactionGasHigh"]) == analysis.rnd(high - c["sha512"]["resumed"] * (ISOLATED - CHEAP))
        even = row["breakEvenGasPerCompression"]
        assert int(even["low"]) <= int(even["high"])
    narrow = by_name["SLH-DSA-SHA2-128-24"]
    assert narrow["remainderBoundedBy"] == "SLH-DSA-SHA2-128s" and narrow["breakEvenGasPerCompression"] is None
    assert [s["id"] for s in narrow["scenarios"]] == ["verifier-as-measured"]


def test_the_out_of_sample_check_leaves_the_predicted_set_out(tmp_path: Path) -> None:
    package, evm, truth = _synthetic(tmp_path)
    a = analysis.analyze(str(package), str(evm), PARAMS)
    by_name = {r["parameterSet"]: r for r in a["outOfSample"]}
    # 256s was built with a remainder far above every other set's: predicted from the others it must fall outside,
    # and the other five must not be rescued by its remainder being in their own range only
    outlier = by_name["SLH-DSA-SHA2-256s"]
    assert outlier["inside"] is False and int(outlier["measured"]) > int(outlier["predictedHigh"]) and outlier["missPercent"] != "0.0"
    steps = {n: t["other"] / t["c"]["f"]["expected"] for n, t in truth.items()}
    for name, t in truth.items():
        others = [v for n, v in steps.items() if n != name]
        base = t["hashes"] + t["c"]["f"]["expected"] * GAS_F + 21000 + PER_BYTE * t["payload"]
        assert int(by_name[name]["predictedLow"]) == analysis.rnd(base + t["c"]["f"]["expected"] * min(others))
        assert int(by_name[name]["predictedHigh"]) == analysis.rnd(base + t["c"]["f"]["expected"] * max(others))
        assert by_name[name]["inside"] is (min(others) <= steps[name] <= max(others))


def test_an_analysis_is_refused_when_its_inputs_do_not_belong_together(tmp_path: Path) -> None:
    package, evm, _ = _synthetic(tmp_path)
    env = evm / "environment.json"
    env.write_text(json.dumps({"limits": {"eip7825TxGasCap": "30000000"}}), encoding="ascii")
    with pytest.raises(analysis.AnalysisError, match="another gas cap"):
        analysis.analyze(str(package), str(evm), PARAMS)
    env.write_text(json.dumps({"limits": {"eip7825TxGasCap": str(TX_GAS_CAP)}}), encoding="ascii")
    prim = json.loads((evm / "primitives.json").read_text(encoding="ascii"))
    prim["rows"] = prim["rows"][:-1]
    (evm / "primitives.json").write_text(json.dumps(prim), encoding="ascii")
    with pytest.raises((analysis.AnalysisError, KeyError)):
        analysis.analyze(str(package), str(evm), PARAMS)


def test_the_counts_command_prints_every_set(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["counts", "--params", PARAMS]) == 0
    out = capsys.readouterr().out.splitlines()
    assert len(out) == 9 and out[2].startswith("SLH-DSA-SHA2-192s: F ") and out[2].endswith("H 301, SHA-512 blocks 382")
    assert main(["analyze", "--package", "nowhere", "--evm", "nowhere", "--params", PARAMS, "--out", "nowhere"]) == 1
    assert main(["nothing"]) == 64


def test_the_parameter_file_is_ascii_with_unix_line_ends() -> None:
    raw = Path(PARAMS).read_bytes()
    raw.decode("ascii")
    assert b"\r" not in raw and raw.endswith(b"}\n")
    assert json.loads(raw)["schema"] == PARAMS_SCHEMA
