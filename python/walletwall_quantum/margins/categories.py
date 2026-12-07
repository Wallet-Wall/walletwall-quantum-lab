"""NIST security categories, and published lattice estimates read against them.

A NIST category is not a number of bits. It is the statement that every attack must cost at
least as much as a reference attack (key search on AES-128/192/256, or collision search on a
256-bit or 384-bit hash), in every cost metric NIST considers relevant. NIST published reference
gate counts for those attacks in its 2016 call for proposals; this module reads published
estimates against those figures and never turns a category into a precise attack cost.

All figures come from the parameter file, each with the place it was read from; this module adds
only arithmetic (differences, products with the three Core-SVP exponent constants).
"""

from __future__ import annotations

from fractions import Fraction
from typing import Any

from .exact import CORE_SVP_CLASSICAL, CORE_SVP_FLOOR, CORE_SVP_QUANTUM, fmt, parse

CATEGORY_MIN = 0  # "below category 1", or not post-quantum at all
CATEGORY_MAX = 5


class CategoryError(ValueError):
    pass


def hash_category_floor(prop: str, classical_bits: Fraction, collision_like: bool = False) -> int:
    """The highest category whose reference attack a generic attack on this hash property matches.

    Collision search on a 256-bit hash IS the reference attack of category 2, and on a 384-bit
    hash that of category 4, so a hash relied on for collision resistance supports category 2
    from 128 bits of collision strength and category 4 from 192 bits; at 256 bits (a 512-bit
    hash) NIST's reference figures put collision search above AES-256 key search, so the floor
    is category 5. Generic preimage search limited by the output length is a search like key
    search: categories 1, 3 and 5 from 128, 192 and 256 bits. A preimage attack limited by a
    sponge's capacity instead (`collision_like`) is a collision search on the inner state and
    follows the collision steps.

    These steps reproduce every row of NIST IR 8547 Table 8 (the parameter file carries the
    table and the model checks itself against it); for functions and lengths outside that
    table, the same steps are the model's reading of the definitions, not a NIST statement.
    """
    if prop not in ("collision", "preimage", "second-preimage"):
        raise CategoryError(f"UNKNOWN_PROPERTY:{prop}")
    if prop == "collision" or collision_like:
        steps = ((256, 5), (192, 4), (128, 2))
    else:
        steps = ((256, 5), (192, 3), (128, 1))
    for bits, category in steps:
        if classical_bits >= bits:
            return category
    return CATEGORY_MIN


def reference_table(guidance: dict[str, Any]) -> list[dict[str, Any]]:
    """The category definitions with NIST's 2016 reference gate counts, as given in the parameters."""
    rows = []
    for c in guidance["categories"]:
        row: dict[str, Any] = {
            "category": c["category"],
            "referenceAttack": c["referenceAttack"],
            "classicalGatesLog2": c["classicalGatesLog2"],
            "quantumGatesLog2AtMaxDepth": None,
            "kind": "GUIDANCE",
            "source": guidance["source"],
        }
        if c.get("quantumGatesTimesMaxDepthLog2") is not None:
            total = parse(c["quantumGatesTimesMaxDepthLog2"])
            row["quantumGatesLog2AtMaxDepth"] = [
                {"maxDepthLog2": d, "quantumGatesLog2": fmt(total - parse(d))} for d in guidance["maxDepthsLog2"]
            ]
        rows.append(row)
    return rows


def _reference(guidance: dict[str, Any], category: str) -> dict[str, Any]:
    for c in guidance["categories"]:
        if c["category"] == category:
            return c  # type: ignore[no-any-return]
    raise CategoryError(f"UNKNOWN_CATEGORY:{category}")


def lattice_rows(published: dict[str, Any], guidance: dict[str, Any]) -> list[dict[str, Any]]:
    """Published estimates for each parameter set, and what follows from them by arithmetic.

    Three kinds of row are produced per parameter set and kept apart by their `kind`:
    the published figures as stated; the product c x b of each published block size with the
    three exponent constants (derived, and not the designers' optimizer, so it can differ from
    the published integer by a rounding step); and the difference between the published gate
    estimate and NIST's reference figure for the claimed category.
    """
    rows = []
    for s in published["parameterSets"]:
        ref = _reference(guidance, s["claimedCategory"])
        b_lwe = _block_size(s["lweBlockSize"])
        b_sis = _block_size(s["sisBlockSize"])
        b_sis_strong = _block_size(s["sisStrongBlockSize"])
        gates = parse(s["lweRefinedGatesLog2"])
        ref_gates = parse(ref["classicalGatesLog2"])
        margin = gates - ref_gates
        uncertainty = s.get("statedUncertaintyBits")
        classical = [parse(s[k]) for k in ("lweCoreSvpClassical", "sisCoreSvpClassical", "sisStrongCoreSvpClassical")]
        quantum = [parse(s[k]) for k in ("lweCoreSvpQuantum", "sisCoreSvpQuantum", "sisStrongCoreSvpQuantum")]
        rows.append(
            {
                "parameterSet": s["name"],
                "claimedCategory": s["claimedCategory"],
                "published": {
                    "kind": "PUBLISHED_ESTIMATE",
                    "source": published["source"],
                    "lweBlockSize": s["lweBlockSize"],
                    "lweCoreSvpClassical": s["lweCoreSvpClassical"],
                    "lweCoreSvpQuantum": s["lweCoreSvpQuantum"],
                    "lweRefinedBlockSize": s["lweRefinedBlockSize"],
                    "lweRefinedGatesLog2": s["lweRefinedGatesLog2"],
                    "lweRefinedMemoryBitsLog2": s["lweRefinedMemoryBitsLog2"],
                    "sisBlockSize": s["sisBlockSize"],
                    "sisCoreSvpClassical": s["sisCoreSvpClassical"],
                    "sisCoreSvpQuantum": s["sisCoreSvpQuantum"],
                    "sisStrongBlockSize": s["sisStrongBlockSize"],
                    "sisStrongCoreSvpClassical": s["sisStrongCoreSvpClassical"],
                    "sisStrongCoreSvpQuantum": s["sisStrongCoreSvpQuantum"],
                    "statedUncertaintyBits": uncertainty,
                },
                "lowestPublishedCoreSvp": {
                    "kind": "DERIVED",
                    "note": "the smallest of the three published Core-SVP figures (LWE, SIS, and SIS for strong unforgeability, which is the property ML-DSA is designed to have)",
                    "classical": fmt(min(classical)),
                    "quantum": fmt(min(quantum)),
                },
                "coreSvpByExponentConstant": {
                    "kind": "DERIVED",
                    "note": "c x b for the published block sizes. The designers' script searches for the block size under each cost constant and prints the integer part of the cost; every published classical figure equals the integer part of c x b, and one published quantum figure (229 for ML-DSA-87) is one above it (228.9), a difference this model does not resolve because the script was read, not run",
                    "lwe": _core_svp(b_lwe),
                    "sis": _core_svp(b_sis),
                    "sisStrong": _core_svp(b_sis_strong),
                },
                "marginToReference": {
                    "kind": "DERIVED",
                    "note": "published refined classical gate estimate for the LWE problem minus NIST's 2016 reference gate count for the claimed category; two published figures in log2 classical gates, not a prediction. The designers give no refined estimate for the SIS problem, and their memory estimate is not part of this difference",
                    "referenceAttack": ref["referenceAttack"],
                    "referenceClassicalGatesLog2": ref["classicalGatesLog2"],
                    "marginBits": fmt(margin),
                    "withinStatedUncertainty": None if uncertainty is None else bool(abs(margin) <= parse(uncertainty)),
                },
            }
        )
    return rows


def _block_size(text: Any) -> Fraction:
    b = parse(text)
    if b <= 0:
        raise CategoryError(f"BLOCK_SIZE_NOT_POSITIVE:{text}")
    return b


def _core_svp(b: Fraction) -> dict[str, str]:
    return {
        "blockSize": fmt(b),
        "classicalSieving": fmt(CORE_SVP_CLASSICAL * b, 1),
        "quantumSieving": fmt(CORE_SVP_QUANTUM * b, 1),
        "geometricFloor": fmt(CORE_SVP_FLOOR * b, 1),
    }


def lattice_scaling(published: dict[str, Any]) -> list[dict[str, str]]:
    """What a larger parameter set buys under any exponential model 2^(c b): ratios of block sizes.

    The ratio is independent of the constant c, so it holds for the classical, quantum and floor
    constants alike, as long as the published block sizes stand. It says nothing about an attack
    whose cost is not exponential in b.
    """
    sets = published["parameterSets"]
    rows = []
    for small, large in zip(sets, sets[1:], strict=False):
        for problem, key in (("LWE", "lweBlockSize"), ("SIS", "sisBlockSize"), ("SIS, strong unforgeability", "sisStrongBlockSize")):
            a, b = _block_size(small[key]), _block_size(large[key])
            rows.append(
                {
                    "from": small["name"],
                    "to": large["name"],
                    "problem": problem,
                    "blockSizeRatio": fmt(b / a, 4),
                    "blockSizeDifference": fmt(b - a),
                    "exponentGainClassicalSieving": fmt(CORE_SVP_CLASSICAL * (b - a), 1),
                    "exponentGainQuantumSieving": fmt(CORE_SVP_QUANTUM * (b - a), 1),
                    "exponentGainGeometricFloor": fmt(CORE_SVP_FLOOR * (b - a), 1),
                    "kind": "DERIVED",
                }
            )
    return rows
