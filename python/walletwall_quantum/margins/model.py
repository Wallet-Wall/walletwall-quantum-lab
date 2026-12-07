"""The two QL-04 artifacts: the margin model (deterministic arithmetic) and its validation run.

`build_model_artifact` turns the model parameter file into a RESOURCE_ESTIMATE artifact whose
results are a pure function of the parameters. `build_validation_artifact` runs the bounded
computational checks and writes a SIMULATION_RESULT artifact; its inputs are counters under a
fixed label, so it is deterministic as well.
"""

from __future__ import annotations

import math
from fractions import Fraction
from typing import Any

from .. import __version__
from ..artifact import build
from ..provenance import dependencies, environment, source_revision
from . import MODEL_ID, VALIDATION_ID, categories, composition, grover, hashes, validation
from .exact import (
    CORE_SVP_CLASSICAL,
    CORE_SVP_FLOOR,
    CORE_SVP_QUANTUM,
    LOG2_PI_OVER_4,
    SPLIT_REPEAT_EQUAL_WORK_PROBABILITY,
    ExactError,
    count,
    fmt,
    parse,
)

MODEL_EXPERIMENT_ID = "ql04-security-margins-01"
VALIDATION_EXPERIMENT_ID = "ql04-generic-attack-validation-01"


class ParamError(ValueError):
    pass


def _category_text(category: int) -> str:
    return "<1" if category == 0 else str(category)


RELATIONS = ("equal", "standard-states-less")
_CELL_MEMBERS = ("function", "property", "bits", "stated", "outputBits", "blocksLog2", "relation", "category")
_TABLE_KINDS = ("NORMATIVE", "GUIDANCE")
_CELL_CATEGORIES = ("<1", "1", "2", "3", "4", "5")


def _strict(node: Any, allowed: tuple[str, ...], required: tuple[str, ...], what: str) -> dict[str, Any]:
    """An object with only known members and every required one; anything else is refused."""
    if not isinstance(node, dict):
        raise ParamError(f"PARAM_NOT_AN_OBJECT:{what}")
    for key in node:
        if key not in allowed:
            raise ParamError(f"PARAM_UNKNOWN_MEMBER:{what}:{key}")
    for key in required:
        if key not in node:
            raise ParamError(f"PARAM_MISSING_MEMBER:{what}:{key}")
    return node


def _text(node: dict[str, Any], key: str, what: str) -> str:
    value = node[key]
    if not isinstance(value, str) or not value:
        raise ParamError(f"PARAM_NOT_TEXT:{what}:{key}")
    return value


def _rows(value: Any, what: str) -> list[Any]:
    """A non-empty list: a table or a plan without rows would pass every check vacuously."""
    if not isinstance(value, list) or not value:
        raise ParamError(f"PARAM_EMPTY_OR_NOT_A_LIST:{what}")
    return value


def _require_ascii(value: Any, pointer: str = "") -> None:
    """Refuse non-ASCII text before any work is done (an artifact may hold printable ASCII only)."""
    if isinstance(value, str):
        if not value.isascii() or not value.isprintable():
            raise ParamError(f"PARAM_NOT_PRINTABLE_ASCII:{pointer}")
    elif isinstance(value, list):
        for i, item in enumerate(value):
            _require_ascii(item, f"{pointer}/{i}")
    elif isinstance(value, dict):
        for key, item in value.items():
            _require_ascii(key, f"{pointer}/{key}")
            _require_ascii(item, f"{pointer}/{key}")


def standards_agreement(tables: Any) -> dict[str, Any]:
    """Every typed cell of the standards tables against the model's formulas.

    A cell either equals the model's value, or is one of the cells where the standard states LESS
    than the generic bound because cryptanalysis has gone below it (SHA-1 collisions). That
    second relation must be declared on exactly those cells and is counted apart: it is the
    model flagging a known break, not the model reproducing the standard.
    """
    rows = []
    summaries = []
    for table in _rows(tables, "standardsTables"):
        _strict(table, ("id", "source", "kind", "cells"), ("id", "source", "kind", "cells"), "standards table")
        if table["kind"] not in _TABLE_KINDS:
            raise ParamError(f"PARAM_BAD_TABLE_KIND:{table['id']}")
        cells = _rows(table["cells"], f"cells of {table['id']}")
        for cell in cells:
            _strict(cell, _CELL_MEMBERS, ("function", "property", "bits", "stated"), "cell")
            fn = hashes.function(_text(cell, "function", "cell"))
            d = count(cell["outputBits"], 1, 4096) if "outputBits" in cell else None
            length = parse(cell.get("blocksLog2", "0"))
            prop = _text(cell, "property", "cell")
            model_bits = hashes.classical_strength(fn, prop, d, length)
            relation = cell.get("relation", "equal")
            if relation not in RELATIONS:
                raise ParamError(f"PARAM_UNKNOWN_RELATION:{str(relation)[:40]}")
            broken = prop == "collision" and fn.collision_note is not None
            if (relation == "standard-states-less") != broken:
                # Declared where no break is recorded, or missing where one is: either way the
                # cell would be compared under the wrong rule.
                raise ParamError(f"PARAM_RELATION_DOES_NOT_FIT:{fn.name}:{prop}")
            agrees = model_bits == parse(cell["bits"])
            row: dict[str, Any] = {
                "table": _text(table, "id", "standards table"),
                "function": fn.name,
                "outputBits": cell.get("outputBits"),
                "blocksLog2": cell.get("blocksLog2"),
                "property": prop,
                "stated": _text(cell, "stated", "cell"),
                "expectedBits": cell["bits"],
                "modelBits": fmt(model_bits),
                "relation": relation,
            }
            if "category" in cell:
                if cell["category"] not in _CELL_CATEGORIES:
                    raise ParamError(f"PARAM_BAD_CATEGORY:{str(cell['category'])[:40]}")
                model_category = categories.hash_category_floor(prop, model_bits, hashes.capacity_limited(fn, prop, d))
                row["expectedCategory"] = cell["category"]
                row["modelCategory"] = _category_text(model_category)
                agrees = agrees and row["modelCategory"] == cell["category"]
            row["agrees"] = agrees
            rows.append(row)
        summaries.append(
            {"id": table["id"], "source": _text(table, "source", "standards table"), "sourceKind": table["kind"], "cells": str(len(cells))}
        )
    equal = [r for r in rows if r["relation"] == "equal"]
    less = [r for r in rows if r["relation"] == "standard-states-less"]
    return {
        "kind": "DERIVED",
        "statement": "Each cell typed from a standard is recomputed from the model's two formulas and, where the standard gives one, from its category steps. Cells where the standard states less than the generic bound are counted apart.",
        "tables": summaries,
        "cellsChecked": str(len(rows)),
        "cellsReproduced": str(sum(1 for r in equal if r["agrees"])),
        "cellsWhereTheStandardStatesLess": str(sum(1 for r in less if r["agrees"])),
        "cellsAgreeing": str(sum(1 for r in rows if r["agrees"])),
        "allAgree": all(r["agrees"] for r in rows),
        "cells": rows,
    }


def hash_rows(spec: Any) -> list[dict[str, Any]]:
    rows = []
    for item in _rows(spec, "hashRows"):
        _strict(item, ("id", "function", "outputBits", "blocksLog2", "use"), ("id", "function", "use"), "hash row")
        fn = hashes.function(_text(item, "function", "hash row"))
        d = count(item["outputBits"], 1, 4096) if "outputBits" in item else None
        length = parse(item.get("blocksLog2", "0"))
        n = hashes.output_bits(fn, d)
        nist_function = fn.standard.startswith("FIPS")
        # NIST IR 8547 Table 8 lists the fixed-length functions at their full length. Truncations,
        # chosen output lengths of an extendable-output function and Keccak-256 are not its rows.
        table_row = nist_function and fn.output_bits is not None and n == fn.output_bits
        strengths = {}
        for prop in hashes.PROPERTIES:
            bits = hashes.classical_strength(fn, prop, d, length)
            limited = hashes.capacity_limited(fn, prop, d)
            strengths[prop] = {
                "classicalBits": fmt(bits),
                "categoryFloor": _category_text(categories.hash_category_floor(prop, bits, limited)),
                "capacityLimited": limited,
            }
        rows.append(
            {
                "id": _text(item, "id", "hash row"),
                "function": fn.name,
                "standard": fn.standard,
                "outputBits": str(n),
                "messageBlocksLog2": fmt(length),
                "use": _text(item, "use", "hash row"),
                "collision": strengths["collision"],
                "preimage": strengths["preimage"],
                "secondPreimage": strengths["second-preimage"],
                "collisionNote": fn.collision_note,
                "kind": "DERIVED" if nist_function else "CONDITIONAL_MODEL_OUTPUT",
                "basis": "the formulas that reproduce the standards tables"
                if nist_function
                else "the generic sponge strengths of the function's parameters; the function is in no NIST strength table",
                "categoryBasis": "a row of NIST IR 8547 Table 8"
                if table_row
                else "the model's steps, which reproduce that table; not a NIST row",
            }
        )
    return rows


def quantum_rows(output_lengths: list[int]) -> list[dict[str, Any]]:
    rows = []
    for n in output_lengths:
        for model in hashes.quantum_query_models(n):
            q = model["queriesLog2"]
            assert isinstance(q, Fraction)
            rows.append(
                {
                    "outputBits": str(n),
                    "attack": model["attack"],
                    "queriesLog2": fmt(q),
                    "kind": model["kind"],
                    "model": model["model"],
                    "omits": model["omits"],
                }
            )
    return rows


def _opt(value: Fraction | bool | None) -> str | None:
    return None if value is None else fmt(Fraction(value))


def search_rows(spaces: list[str], depths: list[str]) -> list[dict[str, Any]]:
    rows = []
    for space in spaces:
        n = parse(space)
        rows.append(
            {
                "searchSpaceBits": space,
                "maxDepthLog2": None,
                "fitsOneMachine": True,
                "iterationsPerRunLog2": fmt(grover.sequential_log2(n)),
                "partitionRunsLog2": "0",
                "partitionTotalIterationsLog2": fmt(grover.sequential_log2(n)),
                "repeatExpectedTotalIterationsLog2": None,
                "classicalEvaluationsLog2": fmt(n),
                "kind": "DERIVED",
            }
        )
        for depth in depths:
            plan = grover.depth_limited(n, parse(depth))
            rows.append(
                {
                    "searchSpaceBits": space,
                    "maxDepthLog2": depth,
                    "fitsOneMachine": bool(plan["fitsOneMachine"]),
                    "iterationsPerRunLog2": _opt(plan["depthLog2"]),
                    "partitionRunsLog2": _opt(plan["partitionRunsLog2"]),
                    "partitionTotalIterationsLog2": _opt(plan["partitionTotalLog2"]),
                    "repeatExpectedTotalIterationsLog2": _opt(plan["repeatExpectedTotalLog2"]),
                    "classicalEvaluationsLog2": fmt(n),
                    "kind": "DERIVED",
                }
            )
    return rows


def published_search_rows(spec: Any) -> dict[str, Any]:
    """A published fault-tolerant search estimate beside the query count it implements.

    The published figures are restated. One difference is added: the published depth over the
    query-model iteration count, in surface-code cycles per iteration, to one decimal place
    because both inputs are approximate. The published depth is in surface-code cycles and is
    not compared with NIST's depth limits, which are in logical gates.
    """
    _strict(spec, ("source", "statement", "rows"), ("source", "statement", "rows"), "publishedSearchCircuits")
    rows = []
    members = ("function", "outputBits", "depthSurfaceCodeCyclesLog2", "logicalQubitsLog2", "logicalQubitCyclesLog2")
    for item in _rows(spec["rows"], "publishedSearchCircuits rows"):
        _strict(item, members, members, "published search circuit")
        depth = parse(item["depthSurfaceCodeCyclesLog2"])
        iterations = grover.sequential_log2(count(item["outputBits"], 1, 4096))
        rows.append(
            {
                "function": hashes.function(_text(item, "function", "published search circuit")).name,
                "outputBits": item["outputBits"],
                "published": {
                    "kind": "PUBLISHED_ESTIMATE",
                    "depthSurfaceCodeCyclesLog2": fmt(depth),
                    "logicalQubitsLog2": fmt(parse(item["logicalQubitsLog2"])),
                    "logicalQubitCyclesLog2": fmt(parse(item["logicalQubitCyclesLog2"])),
                },
                "derived": {
                    "kind": "DERIVED",
                    "queryModelIterationsLog2": fmt(iterations),
                    "cyclesPerIterationLog2": fmt(depth - iterations, 1),
                    "note": "published depth minus the iteration count; approximate, as both inputs are",
                },
            }
        )
    return {
        "source": _text(spec, "source", "publishedSearchCircuits"),
        "statement": _text(spec, "statement", "publishedSearchCircuits"),
        "rows": rows,
    }


def parameter_set_rows(params: dict[str, Any]) -> list[dict[str, Any]]:
    rule = _strict(params["digestRule"], ("source", "statement", "digests"), ("source", "statement", "digests"), "digestRule")
    digest_spec = _rows(rule["digests"], "digestRule digests")
    members = ("name", "standard", "strengthBits", "claimedCategory", "cnsa20", "note")
    rows = []
    for s in _rows(params["parameterSets"], "parameterSets"):
        _strict(s, members, members, "parameter set")
        strength = Fraction(count(s["strengthBits"], 1, 4096))
        digests = []
        for item in digest_spec:
            _strict(item, ("function", "outputBits"), ("function",), "digest")
            fn = hashes.function(_text(item, "function", "digest"))
            d = count(item["outputBits"], 1, 4096) if "outputBits" in item else None
            collision = hashes.classical_strength(fn, "collision", d)
            second = hashes.classical_strength(fn, "second-preimage", d)
            digests.append(
                {
                    "function": fn.name,
                    "digestBits": str(hashes.output_bits(fn, d)),
                    "collisionBits": fmt(collision),
                    "secondPreimageBits": fmt(second),
                    "strongEnough": bool(collision >= strength and second >= strength),
                    "approvedFunction": fn.standard.startswith("FIPS"),
                }
            )
        rows.append(
            {
                "name": _text(s, "name", "parameter set"),
                "standard": _text(s, "standard", "parameter set"),
                "strengthBits": s["strengthBits"],
                "claimedCategory": str(count(s["claimedCategory"], 1, categories.CATEGORY_MAX)),
                "note": _text(s, "note", "parameter set"),
                "kind": "NORMATIVE",
                "source": _text(params, "parameterSetSources", "parameters"),
                "cnsa20": {
                    "kind": "GUIDANCE",
                    "membership": _text(s, "cnsa20", "parameter set"),
                    "source": _text(params, "cnsaSource", "parameters"),
                },
                "digestRule": {
                    "kind": "DERIVED",
                    "source": _text(rule, "source", "digestRule"),
                    "statement": _text(rule, "statement", "digestRule"),
                    "minimumDigestBits": fmt(2 * strength),
                    "note": "strongEnough compares generic strengths only; the standards also require an approved hash function or extendable-output function (approvedFunction)",
                    "digests": digests,
                },
            }
        )
    return rows


def lattice_parameter_identity(published: dict[str, Any]) -> list[dict[str, Any]]:
    """Whether the designers' parameters and the standard's are the same, for every set with estimates.

    Driven by the sets that carry published estimates: a set missing from either table is
    reported as not identical, never skipped.
    """
    tables = _strict(
        published["latticeParameters"],
        ("note", "designerTable2", "fips204Table1"),
        ("designerTable2", "fips204Table1"),
        "latticeParameters",
    )
    rows = []
    for s in _rows(published["parameterSets"], "latticePublished parameterSets"):
        name = _text(s, "name", "lattice parameter set")
        designer, standard = tables["designerTable2"].get(name), tables["fips204Table1"].get(name)
        if not isinstance(designer, dict) or not isinstance(standard, dict) or not designer:
            rows.append({"parameterSet": name, "identical": False, "differing": ["missing from a table"], "kind": "DERIVED"})
            continue
        differing = sorted(k for k in set(designer) | set(standard) if designer.get(k) != standard.get(k))
        rows.append({"parameterSet": name, "identical": not differing, "differing": differing, "kind": "DERIVED"})
    return rows


_MODEL_MEMBERS = (
    "model",
    "scope",
    "standardsTables",
    "hashRows",
    "searchSpacesBits",
    "publishedSearchCircuits",
    "guidance",
    "parameterSets",
    "parameterSetSources",
    "cnsaSource",
    "digestRule",
    "latticePublished",
    "signatureSchemes",
    "profiles",
    "unresolved",
)


def run_model(params: Any) -> dict[str, Any]:
    """The model's results for a parameter file.

    The parameter file is read strictly (known members only, counts as plain digit strings,
    non-empty tables). Whatever still goes wrong while reading it is reported as a parameter
    error with the exception's type, so a malformed file never ends in a traceback.
    """
    if not isinstance(params, dict) or params.get("model") != MODEL_ID:
        raise ParamError("PARAM_UNKNOWN_MODEL")
    _strict(params, _MODEL_MEMBERS, _MODEL_MEMBERS, "parameters")
    _require_ascii(params)
    try:
        lengths = sorted(
            {
                hashes.output_bits(hashes.function(i["function"]), count(i["outputBits"], 1, 4096) if "outputBits" in i else None)
                for i in _rows(params["hashRows"], "hashRows")
            }
        )
        guidance = params["guidance"]
        published = params["latticePublished"]
        spaces = _rows(params["searchSpacesBits"], "searchSpacesBits")
        depths = _rows(guidance["maxDepthsLog2"], "maxDepthsLog2")
        for value in spaces + depths:
            count(value, 1, 4096)
        return {
            "constants": {
                "kind": "DERIVED",
                "log2PiOver4": fmt(LOG2_PI_OVER_4, 12),
                "coreSvpClassicalSieving": fmt(CORE_SVP_CLASSICAL, 12),
                "coreSvpQuantumSieving": fmt(CORE_SVP_QUANTUM, 12),
                "coreSvpGeometricFloor": fmt(CORE_SVP_FLOOR, 12),
                "splitRepeatEqualWorkSuccessProbability": fmt(SPLIT_REPEAT_EQUAL_WORK_PROBABILITY, 6),
                "note": "log2(pi/4) and log2 of sqrt(3/2), sqrt(13/9), sqrt(4/3), fixed at 12 decimal places; 1 - exp(-pi^2/4), the success probability at which repeating a depth-limited search costs what splitting it costs, fixed at 6",
            },
            "standardsAgreement": standards_agreement(params["standardsTables"]),
            "hashStrengths": hash_rows(params["hashRows"]),
            "quantumQueryModels": quantum_rows(lengths),
            "depthLimitedSearch": search_rows(spaces, depths),
            "publishedSearchCircuits": published_search_rows(params["publishedSearchCircuits"]),
            "categoryReferences": {
                "maxDepthMeaning": _text(guidance, "maxDepthMeaning", "guidance"),
                "categories": categories.reference_table(guidance),
                "additionalReference": {**guidance["additionalReference"], "kind": "GUIDANCE", "source": guidance["source"]},
            },
            "parameterSets": parameter_set_rows(params),
            "latticeParameterIdentity": lattice_parameter_identity(published),
            "latticeEstimates": categories.lattice_rows(published, guidance),
            "latticeScaling": categories.lattice_scaling(published),
            "latticeStatements": {
                "kind": "PUBLISHED_ESTIMATE",
                "source": _text(published, "source", "latticePublished"),
                "uncertainty": _text(published, "uncertaintyStatement", "latticePublished"),
                "scope": _text(published, "scopeStatement", "latticePublished"),
            },
            "profiles": [composition.evaluate_profile(p, params["signatureSchemes"]) for p in _rows(params["profiles"], "profiles")],
            "unresolved": [
                {"id": _text(u, "id", "unresolved"), "statement": _text(u, "statement", "unresolved"), "kind": "UNRESOLVED"}
                for u in _rows(params["unresolved"], "unresolved")
            ],
        }
    except ParamError:
        raise
    except (ExactError, hashes.HashModelError, categories.CategoryError, composition.CompositionError) as exc:
        raise ParamError(str(exc)) from None
    except (KeyError, TypeError, AttributeError, IndexError, ArithmeticError, ValueError) as exc:
        raise ParamError(f"PARAM_MISSING_OR_MALFORMED:{type(exc).__name__}:{str(exc)[:120]}") from None


MODEL_ASSUMPTIONS = [
    {
        "id": "HM-1",
        "statement": "Classical hash strengths are the generic ones: for a Merkle-Damgard function with output n, chaining value s and a message of 2^L blocks, collision n/2, preimage n, second preimage min(n, s - L); for a sponge with output n and capacity c, collision min(n/2, c/2), preimage and second preimage min(n, c/2).",
        "source": "FIPS 202 Table 4; SP 800-107 Rev. 1 Table 1 and Appendix A; Kelsey and Schneier, IACR ePrint 2004/304. The model checks itself against the typed tables (standardsAgreement).",
    },
    {
        "id": "HM-2",
        "statement": "Keccak-256 with the original padding (the EVM's hash) is given the generic sponge strengths of its parameters, capacity 512 and output 256. It is not a FIPS 202 function and no NIST table lists it.",
        "source": "Modelling choice; FIPS 202 section 6 and Appendix A for the sponge parameters of SHA3-256.",
    },
    {
        "id": "QM-1",
        "statement": "Quantum costs are query counts: about (pi/4) 2^(n/2) Grover iterations for one target among 2^n; of order 2^(n/3) or 2^(2n/5) evaluations for collisions depending on the memory model. They are not circuit sizes, logical resources or physical resources.",
        "source": "Grover 1996; Boyer, Brassard, Hoyer, Tapp 1998; Zalka 1999; Brassard, Hoyer, Tapp 1997; Chailloux, Naya-Plasencia, Schrottenloher 2017; Zhandry 2013 for the collision lower bound on random functions (research/SOURCES.md).",
    },
    {
        "id": "QM-2",
        "statement": "A depth limit is read as a limit on Grover iterations per run, each iteration counted as depth one, which favours the attacker because a real iteration is a deep circuit. Two strategies are given: splitting the space so that each part's full search fits, (pi/4)^2 2^n / 2^D iterations in total; and repeating a run of 2^D iterations over the whole space, about 2^n / 2^(D+2) expected iterations. They differ by a constant; both follow the law that total work times allowed depth is about 2^n, which no strategy beats by more than a constant.",
        "source": "Derivation from the iteration count and the success probability; Zalka 1999 for the optimality of the law; the depth values 2^40, 2^64, 2^96 are NIST's MAXDEPTH examples (2016 call for proposals, section 4.A.5).",
    },
    {
        "id": "CAT-1",
        "statement": "A NIST category is a floor defined by a reference attack, in every cost metric NIST considers relevant, and not a number of bits. The reference gate counts are NIST's 2016 figures and are used only for comparison in the same unit.",
        "source": "NIST 2016 call for proposals, section 4.A.5; FIPS 204 section 4; NIST IR 8547 (October 2026) section 4.1 and Table 1.",
    },
    {
        "id": "CAT-2",
        "statement": "A hash property is mapped to a category by steps: collision strength of 128, 192, 256 bits gives 2, 4, 5; output-limited preimage strength of 128, 192, 256 bits gives 1, 3, 5; a capacity-limited preimage follows the collision steps. The steps reproduce NIST IR 8547 Table 8; outside that table they are the model's reading.",
        "source": "NIST IR 8547 (October 2026) Table 8 (checked cell by cell in standardsAgreement).",
    },
    {
        "id": "LAT-1",
        "statement": "Lattice figures are the designers' published estimates for Dilithium 3.1, taken as stated. They are applied to ML-DSA because the lattice parameters of the two tables are identical (latticeParameterIdentity).",
        "source": "CRYSTALS-Dilithium specification version 3.1 (8 February 2021), Tables 1, 2 and 4; FIPS 204 Table 1 and Appendix D.",
    },
    {
        "id": "LAT-2",
        "statement": "Sensitivity rows multiply a published block size b by an exponent constant c: 2^(c b) with c for classical sieving, quantum sieving and the geometric floor. This describes attacks whose cost is exponential in b and no others.",
        "source": "CRYSTALS-Dilithium specification version 3.1, appendix C.1.",
    },
    {
        "id": "CMP-1",
        "statement": "Composition rules: components a goal depends on jointly take the minimum; signatures that are all required take the maximum, assuming the combination is sound and the legs share no failure; alternatives a verifier accepts take the minimum.",
        "source": "Modelling choice; the minimum for a digest signed in place of a message follows FIPS 204 section 5.4 and FIPS 205 section 10.2.",
    },
    {
        "id": "CMP-2",
        "statement": "Signature components carry the classical security strength and category NIST states for the parameter set (128, 192, 256 bits and categories 2, 3, 5 for ML-DSA-44, 65, 87; 192 bits and category 3 for SLH-DSA-SHA2-192s). ECDSA on a 256-bit curve carries 128 bits and category 0 because it is quantum-vulnerable.",
        "source": "NIST IR 8547 (October 2026) Tables 2 and 3; SP 800-57 Part 1 Rev. 5 Table 2.",
    },
    {
        "id": "CMP-3",
        "statement": "Two settings: chosen-content, where the attacker can influence what is signed, so a digest computed before signing must resist collisions; fixed-content, where it cannot, so only second preimages matter.",
        "source": "Modelling choice; FIPS 205 section 10.2 states that collisions on a signed digest can result in forged messages.",
    },
]

MODEL_LIMITATIONS = [
    "Every figure is a generic or published cost. No row is the cost of any attack that anyone can run, and none is a prediction of when any system could be broken.",
    "Kinds must not be mixed: NORMATIVE and GUIDANCE rows restate their source; PUBLISHED_ESTIMATE rows restate a publication; DERIVED rows are arithmetic; CONDITIONAL_MODEL_OUTPUT rows depend on the modelling choices named in the assumptions; UNRESOLVED rows are open.",
    "Quantum rows are query counts. The step from a query count to a circuit, to logical qubits and to physical resources is not taken here; one published fault-tolerant estimate for two 256-bit functions is quoted for scale, and none was verified for SHA-512 or Keccak-256.",
    "Published lattice estimates are the designers' own for Dilithium 3.1 and were not recomputed. Later cryptanalysis may revise them; the model reads them as published on the stated date.",
    "The composition rules assume sound combination and correct implementations. Implementation errors, side channels, key generation and operational failures are outside the model and can remove any margin it shows.",
    "Category floors for hash functions outside NIST IR 8547 Table 8 (Keccak-256, truncations) use the model's steps and are not NIST statements.",
]

MODEL_NON_CLAIMS = [
    "No prediction of when, or whether, any cryptographic system will be broken, and no date for any quantum computer.",
    "No claim that a NIST category equals a precise attack cost.",
    "No statement about any deployed WalletWall system, and none about the present protection of any repository: the profiles are the interface of a published research prototype with a verifier assumed behind it, a published research proposal and hypothetical variants.",
    "No real wallet, key, signature or person is an input; nothing here attacks anything.",
    "Model outputs are not independent verification of the cited standards, estimates or papers.",
]


def _provenance(repo_dir: str) -> dict[str, Any]:
    return {
        "producer": {"name": "walletwall-quantum", "version": __version__, "language": "python"},
        "sourceRevision": source_revision(repo_dir),
        "dependencies": dependencies(),
        "environment": environment(),
        "recordedAt": None,
    }


def build_model_artifact(param_value: dict[str, Any], run_id: str, repo_dir: str = ".") -> dict[str, Any]:
    results = run_model(param_value)
    return build(
        kind="RESOURCE_ESTIMATE",
        experiment={
            "id": MODEL_EXPERIMENT_ID,
            "capability": "QL-04",
            "title": "Security margins 01: generic attack costs, NIST category references, published lattice estimates and weakest-link composition (conditional outputs)",
            "runId": run_id,
        },
        provenance=_provenance(repo_dir),
        inputs=param_value,
        assumptions=MODEL_ASSUMPTIONS,
        results=results,
        verification={
            "deterministic": True,
            "procedure": "Re-run the model on the same parameter file with any build of model 0.1; the results commitment must be identical. standardsAgreement must report every cell agreeing. The tests recompute profile results by hand and compare the constants with a floating-point evaluation.",
            "reproduce": "python -m walletwall_quantum.margins model --params experiments/ql04/security-margins-01.params.json",
        },
        limitations=MODEL_LIMITATIONS,
        non_claims=MODEL_NON_CLAIMS,
    )


def _f(x: float, digits: int) -> str:
    text = f"{x:.{digits}f}"
    if "." in text:
        text = text.rstrip("0").rstrip(".")
    return "0" if text in ("-0", "") else text


def _counts(spec: dict[str, Any], key: str) -> list[tuple[str, list[int], int]]:
    out = []
    for item in _rows(spec[key], key):
        _strict(item, ("function", "bits", "trials"), ("function", "bits", "trials"), key)
        bits = [count(b, 1, 64) for b in _rows(item["bits"], f"{key} bits")]
        out.append((_text(item, "function", key), bits, count(item["trials"], 1, 4096)))
    return out


_VALIDATION_MEMBERS = ("experiment", "purpose", "collisions", "preimages", "grover", "tolerance")


def _validation_plan(params: dict[str, Any], allow_large: bool) -> dict[str, Any]:
    """Read the validation parameters strictly and check every bound before any work is done."""
    _strict(params, _VALIDATION_MEMBERS, _VALIDATION_MEMBERS, "parameters")
    _require_ascii(params)
    tolerance = _strict(params["tolerance"], ("zMax", "groverAbsolute"), ("zMax", "groverAbsolute"), "tolerance")
    z_max, grover_tolerance = parse(tolerance["zMax"]), parse(tolerance["groverAbsolute"])
    if not 0 < z_max <= 10 or not 0 < grover_tolerance <= Fraction(1, 1000):
        raise ParamError("TOLERANCE_OUT_OF_BOUNDS")
    collisions, preimages = _counts(params, "collisions"), _counts(params, "preimages")
    for kind, plan in (("collision", collisions), ("preimage", preimages)):
        for function, bit_list, trials in plan:
            if function not in validation.SUPPORTED:
                raise ParamError(f"UNSUPPORTED_FUNCTION:{function}")
            for bits in bit_list:
                validation.check_bounds(kind, bits, trials, allow_large)
    spec = _strict(params["grover"], ("spaceBits", "marked", "partitions"), ("spaceBits", "marked", "partitions"), "grover")

    def bounded(value: Any, low: int, high: int, code: str) -> int:
        try:
            return count(value, low, high)
        except ExactError as exc:
            raise ParamError(f"{code}:{exc}") from None

    space_bits = [bounded(b, 2, 14, "GROVER_SPACE_OUT_OF_BOUNDS") for b in _rows(spec["spaceBits"], "grover spaceBits")]
    marked = [bounded(m, 1, 1 << 12, "GROVER_COUNT_OUT_OF_BOUNDS") for m in _rows(spec["marked"], "grover marked")]
    partitions = []
    for p in _rows(spec["partitions"], "grover partitions"):
        _strict(p, ("spaceBits", "maxIterations"), ("spaceBits", "maxIterations"), "grover partition")
        partitions.append(
            (
                bounded(p["spaceBits"], 2, 14, "GROVER_SPACE_OUT_OF_BOUNDS"),
                bounded(p["maxIterations"], 1, 1 << 14, "GROVER_COUNT_OUT_OF_BOUNDS"),
            )
        )
    return {
        "zMax": float(z_max),
        "groverTolerance": float(grover_tolerance),
        "collisions": collisions,
        "preimages": preimages,
        "spaceBits": space_bits,
        "marked": marked,
        "partitions": partitions,
    }


def run_validation(params: Any, allow_large: bool = False) -> dict[str, Any]:
    if not isinstance(params, dict) or params.get("experiment") != VALIDATION_ID:
        raise ParamError("PARAM_UNKNOWN_EXPERIMENT")
    try:
        plan_spec = _validation_plan(params, allow_large)
    except ParamError:
        raise
    except (ExactError, validation.ValidationError) as exc:
        raise ParamError(str(exc)) from None
    except (KeyError, TypeError, AttributeError, IndexError, ArithmeticError, ValueError) as exc:
        raise ParamError(f"PARAM_MISSING_OR_MALFORMED:{type(exc).__name__}:{str(exc)[:120]}") from None
    z_max, grover_tolerance = plan_spec["zMax"], plan_spec["groverTolerance"]
    collisions, preimages = plan_spec["collisions"], plan_spec["preimages"]
    space_bits, marked, partition = plan_spec["spaceBits"], plan_spec["marked"], plan_spec["partitions"]

    def measured(kind: str, plan: list[tuple[str, list[int], int]]) -> list[dict[str, Any]]:
        rows = []
        for function, bit_list, trials in plan:
            for bits in bit_list:
                r = (
                    validation.run_collisions(function, bits, trials)
                    if kind == "collision"
                    else validation.run_preimages(function, bits, trials)
                )
                rows.append(
                    {
                        "function": function,
                        "truncatedBits": str(bits),
                        "trials": str(trials),
                        "evaluationsPerTrial": [str(s) for s in r["samples"]],
                        "observedMean": _f(r["observedMean"], 4),
                        "expectedMean": _f(r["expectedMean"], 4),
                        "standardError": _f(r["standardError"], 4),
                        "z": _f(r["z"], 3),
                        "withinTolerance": bool(abs(r["z"]) <= z_max),
                        "kind": "MEASURED",
                    }
                )
        return rows

    grover_rows = []
    for r in validation.grover_agreement(space_bits, marked):
        grover_rows.append(
            {
                "spaceBits": str(r["spaceBits"]),
                "marked": str(r["marked"]),
                "optimalIterations": str(r["optimalIterations"]),
                "successAtOptimum": _f(r["successAtOptimum"], 6),
                "closedFormMatchesSimulation": bool(r["largestDifference"] <= grover_tolerance),
                "kind": "MEASURED",
            }
        )
    partition_rows = []
    for bits, limit in partition:
        space = 1 << bits
        split = grover.partition_plan(space, limit)
        part_size, per_part = int(split["partSize"]), int(split["iterationsPerPart"])
        # The exact formulas at a size small enough to evaluate, beside the two continuous
        # formulas the model uses at large sizes, and both success probabilities checked against
        # the amplitude simulation: one part of the split plan, and one run over the whole space.
        quarter_pi = math.pi / 4
        split_simulated = grover.simulate(part_size, 1, per_part) if part_size > 1 else 1.0
        repeat_closed = grover.success_probability(space, 1, limit)
        matches = (
            abs(float(split["successProbability"]) - split_simulated) <= grover_tolerance
            and abs(repeat_closed - grover.simulate(space, 1, limit)) <= grover_tolerance
        )
        partition_rows.append(
            {
                "spaceBits": str(bits),
                "maxIterations": str(limit),
                "parts": str(split["parts"]),
                "iterationsPerPart": str(per_part),
                "totalIterations": str(split["totalIterations"]),
                "formulaTotalIterations": _f(quarter_pi * quarter_pi * space / limit, 1),
                "successProbabilityInTheRightPart": _f(float(split["successProbability"]), 6),
                "repeatExpectedTotalIterations": _f(grover.repeat_expected_total(space, limit), 1),
                "repeatFormulaTotalIterations": _f(space * limit / ((2 * limit + 1) * (2 * limit + 1)), 1),
                "closedFormMatchesSimulation": bool(matches),
                "kind": "DERIVED",
            }
        )
    collision_rows = measured("collision", collisions)
    preimage_rows = measured("preimage", preimages)
    every = collision_rows + preimage_rows
    simulated = grover_rows + partition_rows
    return {
        "collisions": collision_rows,
        "preimages": preimage_rows,
        "grover": grover_rows,
        "groverPartitions": partition_rows,
        "summary": {
            "kind": "MEASURED",
            "statisticalRows": str(len(every)),
            "statisticalRowsWithinTolerance": str(sum(1 for r in every if r["withinTolerance"])),
            "groverRows": str(len(simulated)),
            "groverRowsMatching": str(sum(1 for r in simulated if r["closedFormMatchesSimulation"])),
            "zMax": params["tolerance"]["zMax"],
        },
    }


VALIDATION_ASSUMPTIONS = [
    {
        "id": "VAL-1",
        "statement": "Inputs are the label walletwall.quantum-lab/ql04/validation/ followed by the experiment, function, size and trial, then an 8-byte counter. Nothing else is hashed; no target comes from outside the experiment.",
        "source": "python/walletwall_quantum/margins/validation.py",
    },
    {
        "id": "VAL-2",
        "statement": "For a random function with 2^n outputs the number of evaluations until the first repeated value has mean and variance given by the exact sums of the birthday distribution, and the number until a fixed target is met is geometric with mean 2^n. The observed mean over the trials is compared with the expectation in units of its standard error.",
        "source": "Standard probability; the mean of the first-repeat time is about sqrt(pi 2^n / 2) + 2/3.",
    },
    {
        "id": "VAL-3",
        "statement": "Grover's success probability after k iterations with M marked items among N is sin^2((2k+1) asin(sqrt(M/N))); the simulation applies the two reflections to N real amplitudes.",
        "source": "Boyer, Brassard, Hoyer, Tapp 1998 (arXiv:quant-ph/9605034).",
    },
]

VALIDATION_LIMITATIONS = [
    "Truncations of a few bits to a few tens of bits (the parameter file states them) are toy sizes chosen so that the search finishes in seconds. The run checks that the formulas describe these functions where that can be observed; it does not test, and cannot support any statement about, the full-length functions.",
    "A z value is one sample of a random quantity: about 1 run in 16,000 lies beyond 4 standard errors by chance. The inputs are fixed, so a re-run reproduces the same values and does not sample again.",
    "The Grover rows are a classical computation with at most 2^14 real amplitudes. They check a formula; they are not quantum computation and say nothing about hardware. The groverPartitions rows are the exact formulas evaluated at small sizes (kind DERIVED), with their success probabilities checked against that simulation.",
    "Evaluation counts and the statistics computed from them are identical on any host. The Grover probabilities use the platform's sine and arcsine and are recorded to six decimal places; a host whose mathematical library differs in the last bits could in principle round one of them differently.",
    "Nothing here may be extrapolated to cryptographic sizes: the model's large-size rows are arithmetic on the formulas, never a scaling of these runs.",
]

VALIDATION_NON_CLAIMS = [
    "No collision or preimage of any full-length hash function is sought or found.",
    "No claim about breaking, weakening or timelines of any cryptographic system.",
    "No real wallet, key, person or system is targeted; every input is a synthetic string.",
]


def build_validation_artifact(param_value: dict[str, Any], run_id: str, allow_large: bool = False, repo_dir: str = ".") -> dict[str, Any]:
    results = run_validation(param_value, allow_large)
    return build(
        kind="SIMULATION_RESULT",
        experiment={
            "id": VALIDATION_EXPERIMENT_ID,
            "capability": "QL-04",
            "title": "Generic attack formulas checked at toy sizes: birthday collisions and preimages on truncated SHA-512 and SHAKE256, and Grover's closed form against simulation",
            "runId": run_id,
        },
        provenance=_provenance(repo_dir),
        inputs=param_value,
        assumptions=VALIDATION_ASSUMPTIONS,
        results=results,
        verification={
            "deterministic": True,
            "procedure": "Re-run with the same parameter file; every evaluation count must be identical on any host, and the results commitment identical on hosts whose sine and arcsine agree to six decimal places at the recorded points. The tests rerun small sizes and compare the birthday sums with their closed-form approximation.",
            "reproduce": "python -m walletwall_quantum.margins validate --params experiments/ql04/generic-attack-validation.params.json",
        },
        limitations=VALIDATION_LIMITATIONS,
        non_claims=VALIDATION_NON_CLAIMS,
    )
