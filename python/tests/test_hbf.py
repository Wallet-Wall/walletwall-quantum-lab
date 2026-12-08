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
    return {"probe": impl, "profile": profile, "compiled": True, "runtimeBytes": str(runtime), "eip170Headroom": str(24576 - runtime)}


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
    assert x == {"implementation": "x", "profile": "ir", "compiled": False, "measured": False, "compileError": "YulException: too deep"}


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


def _model() -> analysis.Model:
    m = analysis.Model(460, {"h": 742, "t": ((224, 874), (560, 1039))}, 3000, Fraction(60000))
    m.step = (Fraction(450), Fraction(500))
    m.t_overhead = (Fraction(1900), Fraction(2200))
    m.per_byte = (Fraction(15), Fraction(16))
    return m


def test_the_model_prices_each_scenario_from_its_counts() -> None:
    m = _model()
    p = sets()["SLH-DSA-SHA2-192-24"]
    c = counts.verification_counts(p, 417)
    f = c["f"]["expected"]
    resumed = {"kind": "sha512", "perBlock": Fraction(60000), "resumed": True}
    low, high = m.execution(p, c, resumed)
    assert low == f * (460 + 450) + 246 * 63000 + 7 * 60000 + 15 * 61900
    assert high == f * (460 + 500) + 246 * 63000 + 7 * 60000 + 15 * 62200
    # without the saved state every H is two blocks, every T one more, and no seed block is computed apart
    scratch = {"kind": "sha512", "perBlock": Fraction(60000), "resumed": False}
    low2, _ = m.execution(p, c, scratch)
    assert low2 - low == 246 * 60000 + 2 * 61900 - 60000
    # SHA-512 at the price measured for the SHA-256 path
    low3, _ = m.execution(p, c, {"kind": "sha256-price"})
    assert low3 == f * 910 + 246 * 742 + m.narrow_t(9 * 24) + m.narrow_t(67 * 24)
    assert m.narrow_t(224) == 874 and m.narrow_t(560) == 1039
    tx_low, tx_high = m.transaction(p, c, resumed, 8000)
    assert (tx_low - low, tx_high - high) == (21000 + 8000 * 15, 21000 + 8000 * 16)


def test_break_even_is_where_a_resumed_verification_meets_the_cap() -> None:
    m = _model()
    p = sets()["SLH-DSA-SHA2-192-24"]
    c = counts.verification_counts(p, 417)
    be = m.break_even(p, c, 8000)
    assert be is not None
    pessimistic, optimistic = be
    assert pessimistic <= optimistic
    for x, bound in ((pessimistic, 1), (optimistic, 0)):
        at = m.transaction(p, c, {"kind": "sha512", "perBlock": Fraction(x), "resumed": True}, 8000)[bound]
        above = m.transaction(p, c, {"kind": "sha512", "perBlock": Fraction(x + 1), "resumed": True}, 8000)[bound]
        assert at <= TX_GAS_CAP < above
    assert m.break_even(sets()["SLH-DSA-SHA2-128-24"], counts.verification_counts(sets()["SLH-DSA-SHA2-128-24"], 417), 4000) is None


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
