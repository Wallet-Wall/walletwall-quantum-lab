"""The two artifacts of signature margins 01.

`build_signature_artifact` evaluates, for each SLH-DSA parameter set in the parameter file, how
the few-time component's forgery exponent depends on the number of signatures a key has issued,
where that exponent crosses stated levels, how it compares with figures published for the same
formula, and the collision exponents behind the message-bound property FIPS 205 discusses.
`build_few_time_artifact` checks the formula itself where it can be checked: by listing every
case at tiny sizes, in exact rational arithmetic at small sizes, and by sampling at toy sizes.

Both are deterministic functions of their parameter files.
"""

from __future__ import annotations

from decimal import Decimal
from fractions import Fraction
from typing import Any

from .. import __version__
from ..artifact import build
from ..provenance import dependencies, environment, source_revision
from . import FEW_TIME_ID, SIGNATURE_MODEL_ID, signatures
from .exact import LOG2_PI_OVER_4, ExactError, count, fmt

SIGNATURE_EXPERIMENT_ID = "ql04-signature-margins-01"
FEW_TIME_EXPERIMENT_ID = "ql04-few-time-validation-01"
# Below this exponent no Grover figure is given: the search formula assumes a small marked fraction.
GROVER_MIN_EXPONENT = Decimal(2)


class ParamError(ValueError):
    """A parameter file the model refuses."""


_MODEL_MEMBERS = ("model", "purpose", "parameterSets", "signatureCountsLog2", "levels", "publishedThresholds", "normative")
_SET_MEMBERS = ("name", "source", "limitLog2", "category", "n", "h", "d", "hp", "a", "k", "m")
_PUBLISHED_MEMBERS = ("repository", "commit", "licence", "files", "rows")
_PUBLISHED_ROW = ("id", "origin", "h", "a", "k", "level", "publishedHundredths")
_VALIDATION_MEMBERS = ("experiment", "purpose", "enumeration", "exact", "sampling", "tolerance")


def _strict(node: Any, members: tuple[str, ...], what: str) -> dict[str, Any]:
    if not isinstance(node, dict):
        raise ParamError(f"PARAM_NOT_AN_OBJECT:{what}")
    for key in node:
        if key not in members:
            raise ParamError(f"PARAM_UNKNOWN_MEMBER:{what}.{key}")
    for key in members:
        if key not in node:
            raise ParamError(f"PARAM_MISSING_MEMBER:{what}.{key}")
    return node


def _rows(value: Any, what: str) -> list[Any]:
    if not isinstance(value, list) or not value:
        raise ParamError(f"PARAM_EMPTY_OR_NOT_A_LIST:{what}")
    return value


def _text(value: Any, what: str) -> str:
    if not isinstance(value, str) or not value or len(value) > 4096 or any(not " " <= c <= "~" for c in value):
        raise ParamError(f"PARAM_NOT_TEXT:{what}")
    return value


def _hundredths(value: int | None) -> str | None:
    return None if value is None else fmt(Fraction(value, 100), 2)


def _read_set(node: Any) -> dict[str, Any]:
    s = _strict(node, _SET_MEMBERS, "parameterSets")
    out: dict[str, Any] = {"name": _text(s["name"], "name"), "source": _text(s["source"], "source")}
    for key, low, high in (
        ("limitLog2", 1, 128),
        ("category", 1, 5),
        ("n", 16, 32),
        ("h", 1, 128),
        ("d", 1, 64),
        ("hp", 1, 64),
        ("a", 1, 64),
        ("k", 1, 256),
        ("m", 1, 256),
    ):
        out[key] = count(s[key], low, high)
    if out["hp"] * out["d"] != out["h"]:
        raise ParamError(f"PARAM_HEIGHT_IS_NOT_LAYERS_TIMES_TREE_HEIGHT:{out['name']}")
    return out


def digest_bytes(h: int, hp: int, a: int, k: int) -> int:
    """FIPS 205 section 11: m = ceil((h - h')/8) + ceil(h'/8) + ceil(k a / 8)."""
    return -(-(h - hp) // 8) + -(-hp // 8) + -(-(k * a) // 8)


def count_rows(s: dict[str, Any], counts: list[int]) -> list[dict[str, Any]]:
    rows = []
    hash_bits = 8 * s["n"]
    for x in counts:
        row: dict[str, Any] = {"signaturesLog2": str(x), "meanPerFewTimeKeyLog2": str(x - s["h"]), "withinLimit": x <= s["limitLog2"]}
        try:
            exponent = signatures.bits(signatures.binomial(s["h"], s["a"], s["k"], 1 << x))
        except signatures.SignatureModelError as exc:
            # Not computed is not a result: the row says so and carries no figure.
            rows.append({**row, "status": "NOT_COMPUTED", "reason": str(exc), "kind": "UNRESOLVED"})
            continue
        c = signatures.CTX
        grover = c.add(c.divide(exponent, Decimal(2)), Decimal(fmt(LOG2_PI_OVER_4, 12)))
        # An iteration count means nothing when a fresh digest is covered with probability above 1/4.
        applicable = exponent >= GROVER_MIN_EXPONENT
        rows.append(
            {
                **row,
                "status": "COMPUTED",
                "fewTimeExponentBits": signatures.fixed(exponent),
                "exponentMinusHashBits": signatures.fixed(c.subtract(exponent, Decimal(hash_bits))),
                "fewTimeComponentBelowHashBits": bool(exponent < Decimal(hash_bits)),
                "groverStatus": "COMPUTED" if applicable else "NOT_APPLICABLE",
                "idealGroverIterationsLog2": signatures.fixed(grover) if applicable else None,
                "kind": "DERIVED",
                "groverKind": "CONDITIONAL_MODEL_OUTPUT" if applicable else "UNRESOLVED",
            }
        )
    return rows


def threshold_rows(s: dict[str, Any], levels: list[int]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for level in levels:
        try:
            x = signatures.threshold_hundredths(s["h"], s["a"], s["k"], level)
        except signatures.SignatureModelError as exc:
            rows.append({"levelBits": str(level), "status": "NOT_COMPUTED", "reason": str(exc), "kind": "UNRESOLVED"})
            continue
        computed: dict[str, Any] = {"levelBits": str(level), "status": "COMPUTED"}
        rows.append(
            {
                **computed,
                "holdsAtOneSignature": x is not None,
                "largestSignaturesLog2": _hundredths(x),
                "minusStatedLimitLog2": None if x is None else fmt(Fraction(x, 100) - s["limitLog2"], 2),
                "kind": "DERIVED",
            }
        )
    return rows


def binding_row(s: dict[str, Any]) -> dict[str, Any]:
    used = s["k"] * s["a"] + s["h"]
    hash_bits = 8 * s["n"]
    return {
        "digestBytesStated": str(s["m"]),
        "digestBytesByFormula": str(digest_bytes(s["h"], s["hp"], s["a"], s["k"])),
        "digestBitsUsedBySigning": str(used),
        "collisionExponentOnDigestLength": fmt(Fraction(8 * s["m"], 2), 1),
        "collisionExponentOnBitsUsed": fmt(Fraction(used, 2), 1),
        "hashBits": str(hash_bits),
        "digestLengthCollisionBelowHashBits": 4 * s["m"] < hash_bits,
        "bitsUsedCollisionBelowHashBits": used < 2 * hash_bits,
        "kind": "DERIVED",
    }


def published_agreement(published: Any) -> dict[str, Any]:
    doc = _strict(published, _PUBLISHED_MEMBERS, "publishedThresholds")
    rows = []
    for node in _rows(doc["rows"], "publishedThresholds.rows"):
        r = _strict(node, _PUBLISHED_ROW, "publishedThresholds.rows")
        h, a, k = count(r["h"], 1, 128), count(r["a"], 1, 64), count(r["k"], 1, 256)
        level, stated = count(r["level"], 1, 512), count(r["publishedHundredths"], 0, 100000)
        computed = signatures.published_rounding(h, a, k, level)
        rows.append(
            {
                "id": _text(r["id"], "id"),
                "origin": _text(r["origin"], "origin"),
                "levelBits": str(level),
                "published": _hundredths(stated),
                "computed": _hundredths(computed),
                "agrees": computed == stated,
                "kind": "PUBLISHED_ESTIMATE",
            }
        )
    return {
        "source": f"{_text(doc['repository'], 'repository')} at {_text(doc['commit'], 'commit')} ({_text(doc['licence'], 'licence')})",
        "rows": rows,
        "rowsCompared": str(len(rows)),
        "rowsAgreeing": str(sum(1 for r in rows if r["agrees"])),
        "allAgree": all(r["agrees"] for r in rows),
    }


def run_signature_model(params: Any) -> dict[str, Any]:
    if not isinstance(params, dict) or params.get("model") != SIGNATURE_MODEL_ID:
        raise ParamError("PARAM_UNKNOWN_MODEL")
    _strict(params, _MODEL_MEMBERS, "parameters")
    try:
        sets = [_read_set(s) for s in _rows(params["parameterSets"], "parameterSets")]
        if len({s["name"] for s in sets}) != len(sets):
            raise ParamError("PARAM_DUPLICATE_SET_NAME")
        counts = [count(x, 0, 128) for x in _rows(params["signatureCountsLog2"], "signatureCountsLog2")]
        if counts != sorted(set(counts)):
            raise ParamError("PARAM_COUNTS_NOT_STRICTLY_INCREASING")
        levels = params["levels"]
        normative = _strict(params["normative"], ("source", "statement", "setsNotBelow"), "normative")
        not_below = set(_rows(normative["setsNotBelow"], "normative.setsNotBelow"))
        out_sets = []
        cells = []
        for s in sets:
            per_n = [count(x, 1, 512) for x in _rows(levels[str(s["n"])], "levels")]
            binding = binding_row(s)
            row = {
                "name": s["name"],
                "source": s["source"],
                "category": str(s["category"]),
                "statedLimitLog2": str(s["limitLog2"]),
                "hashBits": str(8 * s["n"]),
                "fewTimeKeysLog2": str(s["h"]),
                "valuesPerSetLog2": str(s["a"]),
                "setsPerFewTimeKey": str(s["k"]),
                "bySignatureCount": count_rows(s, counts),
                "thresholds": threshold_rows(s, per_n),
                "messageBinding": binding,
            }
            out_sets.append(row)
            if s["source"] == normative["source"]:
                # FIPS 205 section 11 names the sets for which a collision on the digest is not
                # cheaper than the category: both readings of the digest must reproduce that list.
                expected_below = s["name"] not in not_below
                cells.append(
                    {
                        "name": s["name"],
                        "standardSaysBelow": expected_below,
                        "digestLengthReadingAgrees": binding["digestLengthCollisionBelowHashBits"] == expected_below,
                        "bitsUsedReadingAgrees": binding["bitsUsedCollisionBelowHashBits"] == expected_below,
                        "digestBytesFollowFormula": binding["digestBytesStated"] == binding["digestBytesByFormula"],
                        "kind": "NORMATIVE",
                    }
                )
        if not cells:
            raise ParamError("PARAM_NO_SET_OF_THE_NORMATIVE_SOURCE")
        return {
            "constants": {"kind": "DERIVED", "log2PiOver4": fmt(LOG2_PI_OVER_4, 12), "decimalPrecision": str(signatures.PRECISION)},
            "parameterSets": out_sets,
            "standardsAgreement": {
                "statement": _text(normative["statement"], "normative.statement"),
                "cells": cells,
                "allAgree": all(
                    c["digestLengthReadingAgrees"] and c["bitsUsedReadingAgrees"] and c["digestBytesFollowFormula"] for c in cells
                ),
                "everyStatedDigestLengthFollowsTheFormula": all(
                    o["messageBinding"]["digestBytesStated"] == o["messageBinding"]["digestBytesByFormula"] for o in out_sets
                ),
            },
            "publishedAgreement": published_agreement(params["publishedThresholds"]),
        }
    except ParamError:
        raise
    except (ExactError, signatures.SignatureModelError) as exc:
        raise ParamError(str(exc)) from None
    except (KeyError, TypeError, AttributeError, IndexError, ArithmeticError, ValueError) as exc:
        raise ParamError(f"PARAM_MISSING_OR_MALFORMED:{type(exc).__name__}:{str(exc)[:120]}") from None


def signature_model_ok(results: dict[str, Any]) -> bool:
    agreement = results["standardsAgreement"]
    return bool(
        agreement["allAgree"] and agreement["everyStatedDigestLengthFollowsTheFormula"] and results["publishedAgreement"]["allAgree"]
    )


MODEL_ASSUMPTIONS = [
    {
        "id": "SIG-1",
        "statement": "The message digest behaves like a random function: each signature and each forgery attempt selects one of the 2^h few-time keys and k values of a bits uniformly and independently. Under that model the probability that one fresh digest is covered by q earlier signatures is the sum over g of Binomial(q, 2^-h)(g) (1 - (1 - 2^-a)^g)^k.",
        "source": "The few-time (FORS) construction of NIST FIPS 205 section 8; the formula as computed by the parameter-search tool that NIST SP 800-230 (initial public draft) cites as reference 5.",
    },
    {
        "id": "SIG-2",
        "statement": "fewTimeExponentBits is -log2 of that probability, which is the chance that one fresh digest is covered, averaged over the signatures issued. Its inverse is the scale of the number of digests a classical forger evaluates before one is covered; it is a count of hash evaluations in a model, not a cost in time, money or hardware.",
        "source": "Geometric distribution; this laboratory's reading.",
    },
    {
        "id": "SIG-3",
        "statement": "idealGroverIterationsLog2 is half the exponent plus log2(pi/4): the iteration count of an ideal, unbounded-depth Grover search over digests of which that fraction is covered. It assumes the search applies as stated, counts iterations only, and is never turned into qubits, gates, time or hardware. No figure is given where the exponent is below 2 (a covered fraction above 1/4), where the formula does not describe a search.",
        "source": "Boyer, Brassard, Hoyer, Tapp 1998 (arXiv:quant-ph/9605034); a modelling choice of this laboratory, not a statement of FIPS 205.",
    },
    {
        "id": "SIG-4",
        "statement": "hashBits is 8n, the length of the scheme's hash values. It is shown beside the exponent as the scale the parameter set was designed to; it is not an attack cost, it is not the claimed security category, and a NIST category is never written as a cost.",
        "source": "NIST FIPS 205 section 11 and Table 2.",
    },
    {
        "id": "SIG-5",
        "statement": "Thresholds and the comparison with published figures use the Poisson form of the same sum, which is defined at a fractional log2 of the signature count and is what the cited tool computes. A threshold is the last hundredth at which the level holds; the comparison rounds to the nearest hundredth as that tool does, so the two can differ by one hundredth for the same set. The tool works in binary floating point, caps its level at the target and prints 0 where a level fails at one signature.",
        "source": "chrisfenner/slh-dsa-rls (Apache-2.0), pkg/slhdsa/param.go at the pinned commit.",
    },
    {
        "id": "SIG-6",
        "statement": "The collision exponents are half the digest length in bits and half the number of digest bits signing uses (k a + h): classical generic collision counts. FIPS 205 states its comparison against the claimed security category, by digest length. This model compares with 8n as a stand-in threshold of its own; with it both readings reproduce the list of sets FIPS 205 names, a check on six cells that constrains little. For the draft sets the comparison is this model's, not a statement of the draft.",
        "source": "NIST FIPS 205 section 11 (message-bound signatures) and section 9 (the bits of the digest that are used).",
    },
]

MODEL_LIMITATIONS = [
    "Every figure follows from one published formula under the random-function model of SIG-1. It covers the few-time component only: attacks on the hash functions, on the one-time signatures or on an implementation are outside it, and so is any multi-key setting.",
    "The exponent is not the security of SLH-DSA. Where it exceeds 8n, something else is the weaker component and the row says nothing about how strong that is. Where it is below 8n, it bounds that parameter set from above in this model only.",
    "Quantum rows are ideal query counts. Nothing here estimates a circuit, logical or physical qubits, error correction, depth limits or run time, and none is a statement about any machine that exists.",
    "The parameter sets of NIST SP 800-230 are those of its initial public draft (April 2026) and may change before a final publication; figures for them are figures for the draft.",
    "The comparison with published figures shows that this implementation computes what the cited tool computes at those points. It is agreement between two implementations of one formula, not independent evidence that the formula is the right model.",
    "A count of signatures is whatever a key holder actually issued across every copy of the key. The model cannot see how a limit is enforced; it only shows what exceeding one would cost.",
    "Rows marked NOT_COMPUTED lie outside the range the bounded sums accept; they carry no figure and are not results.",
]

MODEL_NON_CLAIMS = [
    "No prediction of when, or whether, any cryptographic system will be broken, and no date for any quantum computer.",
    "No claim that a NIST category equals an attack cost, and no claim that any parameter set is or is not secure in use.",
    "No statement about any deployed WalletWall system: no parameter set, signature limit or profile is selected or recommended.",
    "No real wallet, key, signature or person is an input; nothing here attacks anything.",
    "Model outputs are not independent verification of FIPS 205, of SP 800-230 or of the cited tool.",
]


def _provenance(repo_dir: str) -> dict[str, Any]:
    return {
        "producer": {"name": "walletwall-quantum", "version": __version__, "language": "python"},
        "sourceRevision": source_revision(repo_dir),
        "dependencies": dependencies(),
        "environment": environment(),
        "recordedAt": None,
    }


def build_signature_artifact(param_value: dict[str, Any], run_id: str, repo_dir: str = ".") -> dict[str, Any]:
    return build(
        kind="RESOURCE_ESTIMATE",
        experiment={
            "id": SIGNATURE_EXPERIMENT_ID,
            "capability": "QL-04",
            "title": "Signature margins 01: the few-time forgery exponent of SLH-DSA parameter sets against the number of signatures issued, with published figures and message-binding collision exponents (conditional outputs)",
            "runId": run_id,
        },
        provenance=_provenance(repo_dir),
        inputs=param_value,
        assumptions=MODEL_ASSUMPTIONS,
        results=run_signature_model(param_value),
        verification={
            "deterministic": True,
            "procedure": "Re-run the model on the same parameter file; the results commitment must be identical on any host (decimal arithmetic in one fixed context). standardsAgreement and publishedAgreement must report every row agreeing. A second implementation in Node.js recomputes every bySignatureCount row by a different method (a closed form in integer arithmetic) and confirms every threshold and published-figure row.",
            "reproduce": "python -m walletwall_quantum.margins signatures --params experiments/ql04/signature-margins-01.params.json",
        },
        limitations=MODEL_LIMITATIONS,
        non_claims=MODEL_NON_CLAIMS,
    )


# ---- the formula checked at sizes where it can be checked --------------------------------------


def _quad(node: Any, what: str, limits: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    r = _strict(node, ("h", "a", "k", "q") if "trials" not in node else ("h", "a", "k", "q", "trials"), what)
    return count(r["h"], 0, limits[0]), count(r["a"], 1, limits[1]), count(r["k"], 1, limits[2]), count(r["q"], 1, limits[3])


def run_few_time_validation(params: Any) -> dict[str, Any]:
    if not isinstance(params, dict) or params.get("experiment") != FEW_TIME_ID:
        raise ParamError("PARAM_UNKNOWN_EXPERIMENT")
    _strict(params, _VALIDATION_MEMBERS, "parameters")
    try:
        tolerance = _strict(params["tolerance"], ("zMax", "decimalDigits"), "tolerance")
        z_max = Fraction(_text(tolerance["zMax"], "zMax"))
        digits = count(tolerance["decimalDigits"], 1, 50)
        enumeration = []
        for node in _rows(params["enumeration"], "enumeration"):
            h, a, k, q = _quad(node, "enumeration", (4, 4, 4, 6))
            listed, formula = signatures.enumerate_exact(h, a, k, q), signatures.exact_binomial(h, a, k, q)
            enumeration.append(
                {
                    "h": str(h),
                    "a": str(a),
                    "k": str(k),
                    "signatures": str(q),
                    "sequencesListed": str(((1 << h) * (1 << (a * k))) ** q),
                    "probability": f"{listed.numerator}/{listed.denominator}",
                    "formulaEqualsEnumeration": listed == formula,
                    "kind": "MEASURED",
                }
            )
        exact = []
        scale = Decimal(10) ** digits
        for node in _rows(params["exact"], "exact"):
            h, a, k, q = _quad(node, "exact", (128, 64, 256, 4096))
            rational = signatures.exact_binomial(h, a, k, q)
            decimal_value = signatures.binomial(h, a, k, q)
            # Relative difference, as an exact rational, against 10^-digits.
            difference = abs(Fraction(str(decimal_value)) - rational) / rational
            exact.append(
                {
                    "h": str(h),
                    "a": str(a),
                    "k": str(k),
                    "signatures": str(q),
                    "exponentBits": signatures.fixed(signatures.bits(decimal_value)),
                    "decimalMatchesExactRational": bool(difference * Fraction(str(scale)) <= 1),
                    "kind": "DERIVED",
                }
            )
        sampling = []
        for node in _rows(params["sampling"], "sampling"):
            h, a, k, q = _quad(node, "sampling", (12, 12, 8, 4096))
            trials = count(node["trials"], 2, 4096)
            values = [signatures.sample(h, a, k, q, t) for t in range(trials)]
            mean = sum(values, Fraction(0)) / trials
            variance = sum(((v - mean) ** 2 for v in values), Fraction(0)) / (trials - 1)
            expected = signatures.exact_binomial(h, a, k, q)
            # |z| <= zMax without a square root: (mean - expected)^2 <= zMax^2 variance / trials.
            within = variance > 0 and (mean - expected) ** 2 * trials <= z_max * z_max * variance
            sampling.append(
                {
                    "h": str(h),
                    "a": str(a),
                    "k": str(k),
                    "signatures": str(q),
                    "trials": str(trials),
                    "observedMean": fmt(mean, 9),
                    "expected": fmt(expected, 9),
                    "zSquared": fmt((mean - expected) ** 2 * trials / variance, 3) if variance > 0 else None,
                    "withinTolerance": bool(within),
                    "kind": "MEASURED",
                }
            )
        every = enumeration + exact + sampling
        return {
            "enumeration": enumeration,
            "exact": exact,
            "sampling": sampling,
            "summary": {
                "kind": "MEASURED",
                "enumerationRows": str(len(enumeration)),
                "enumerationRowsEqual": str(sum(1 for r in enumeration if r["formulaEqualsEnumeration"])),
                "exactRows": str(len(exact)),
                "exactRowsMatching": str(sum(1 for r in exact if r["decimalMatchesExactRational"])),
                "samplingRows": str(len(sampling)),
                "samplingRowsWithinTolerance": str(sum(1 for r in sampling if r["withinTolerance"])),
                "rows": str(len(every)),
                "zMax": tolerance["zMax"],
            },
        }
    except ParamError:
        raise
    except (ExactError, signatures.SignatureModelError) as exc:
        raise ParamError(str(exc)) from None
    except (KeyError, TypeError, AttributeError, IndexError, ArithmeticError, ValueError) as exc:
        raise ParamError(f"PARAM_MISSING_OR_MALFORMED:{type(exc).__name__}:{str(exc)[:120]}") from None


def few_time_ok(results: dict[str, Any]) -> bool:
    s = results["summary"]
    return bool(
        s["enumerationRows"] == s["enumerationRowsEqual"]
        and s["exactRows"] == s["exactRowsMatching"]
        and s["samplingRows"] == s["samplingRowsWithinTolerance"]
    )


VALIDATION_ASSUMPTIONS = [
    {
        "id": "FTV-1",
        "statement": "Enumeration lists every sequence of q digests (a key index and k values each) at sizes of a few bits and averages the exact probability that one more uniform digest is covered. The formula must equal it as a rational number.",
        "source": "python/walletwall_quantum/margins/signatures.py",
    },
    {
        "id": "FTV-2",
        "statement": "Sampling draws q digests from SHAKE256 of the label walletwall.quantum-lab/ql04/few-time-validation/ followed by the sizes and the trial number, computes the exact conditional probability for that draw, and compares the mean over the trials with the formula in units of its standard error.",
        "source": "python/walletwall_quantum/margins/signatures.py; NIST FIPS 202 for SHAKE256.",
    },
    {
        "id": "FTV-3",
        "statement": "The decimal implementation used at cryptographic sizes is compared with exact rational arithmetic at every size where the latter finishes, including full-size parameter sets at small signature counts.",
        "source": "python/walletwall_quantum/margins/signatures.py",
    },
]

VALIDATION_LIMITATIONS = [
    "Enumeration and sampling run at toy sizes. They check that the formula describes the counting model; they cannot show that a real hash function behaves like that model at cryptographic sizes, and nothing here may be extrapolated.",
    "A z value is one sample of a random quantity; the inputs are fixed, so a re-run reproduces the same values and does not sample again.",
    "No signature scheme is run: digests are synthetic bit strings, and no key, signature or forgery of any kind is made.",
]

VALIDATION_NON_CLAIMS = [
    "No forgery of any signature is sought or found.",
    "No claim about breaking, weakening or timelines of any cryptographic system.",
    "No real wallet, key, person or system is targeted; every input is a synthetic string.",
]


def build_few_time_artifact(param_value: dict[str, Any], run_id: str, repo_dir: str = ".") -> dict[str, Any]:
    return build(
        kind="SIMULATION_RESULT",
        experiment={
            "id": FEW_TIME_EXPERIMENT_ID,
            "capability": "QL-04",
            "title": "The few-time coverage formula checked at small sizes: exhaustive enumeration, exact rational arithmetic and sampling on synthetic digests",
            "runId": run_id,
        },
        provenance=_provenance(repo_dir),
        inputs=param_value,
        assumptions=VALIDATION_ASSUMPTIONS,
        results=run_few_time_validation(param_value),
        verification={
            "deterministic": True,
            "procedure": "Re-run with the same parameter file; every value is exact rational or fixed-context decimal arithmetic on SHAKE256 output, so the results commitment must be identical on any host.",
            "reproduce": "python -m walletwall_quantum.margins few-time --params experiments/ql04/few-time-validation.params.json",
        },
        limitations=VALIDATION_LIMITATIONS,
        non_claims=VALIDATION_NON_CLAIMS,
    )
