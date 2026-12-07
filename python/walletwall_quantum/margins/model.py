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
from .exact import CORE_SVP_CLASSICAL, CORE_SVP_FLOOR, CORE_SVP_QUANTUM, LOG2_PI_OVER_4, ExactError, fmt, parse

MODEL_EXPERIMENT_ID = "ql04-security-margins-01"
VALIDATION_EXPERIMENT_ID = "ql04-generic-attack-validation-01"


class ParamError(ValueError):
    pass


def _category_text(category: int) -> str:
    return "<1" if category == 0 else str(category)


def standards_agreement(tables: list[dict[str, Any]]) -> dict[str, Any]:
    """Every typed cell of the standards tables against the model's formulas."""
    rows = []
    for table in tables:
        for cell in table["cells"]:
            fn = hashes.function(cell["function"])
            d = int(cell["outputBits"]) if "outputBits" in cell else None
            length = parse(cell.get("blocksLog2", "0"))
            prop = cell["property"]
            model_bits = hashes.classical_strength(fn, prop, d, length)
            relation = cell.get("relation", "equal")
            agrees = model_bits == parse(cell["bits"])
            if relation == "standard-states-less":
                # The standard reports cryptanalysis below the generic bound; the model's value is
                # the generic bound and the function must carry the note.
                agrees = agrees and fn.collision_note is not None
            row: dict[str, Any] = {
                "table": table["id"],
                "function": fn.name,
                "outputBits": cell.get("outputBits"),
                "blocksLog2": cell.get("blocksLog2"),
                "property": prop,
                "stated": cell["stated"],
                "expectedBits": cell["bits"],
                "modelBits": fmt(model_bits),
                "relation": relation,
            }
            if "category" in cell:
                model_category = categories.hash_category_floor(prop, model_bits, hashes.capacity_limited(fn, prop, d))
                row["expectedCategory"] = cell["category"]
                row["modelCategory"] = _category_text(model_category)
                agrees = agrees and row["modelCategory"] == cell["category"]
            row["agrees"] = agrees
            rows.append(row)
    return {
        "kind": "DERIVED",
        "statement": "Each cell typed from a standard is recomputed from the model's two formulas and, where the standard gives one, from its category steps.",
        "tables": [{"id": t["id"], "source": t["source"], "sourceKind": t["kind"], "cells": str(len(t["cells"]))} for t in tables],
        "cellsChecked": str(len(rows)),
        "cellsAgreeing": str(sum(1 for r in rows if r["agrees"])),
        "allAgree": all(r["agrees"] for r in rows),
        "cells": rows,
    }


def hash_rows(spec: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rows = []
    for item in spec:
        fn = hashes.function(item["function"])
        d = int(item["outputBits"]) if "outputBits" in item else None
        length = parse(item.get("blocksLog2", "0"))
        n = hashes.output_bits(fn, d)
        in_nist_tables = fn.standard.startswith("FIPS")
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
                "id": item["id"],
                "function": fn.name,
                "standard": fn.standard,
                "outputBits": str(n),
                "messageBlocksLog2": fmt(length),
                "use": item["use"],
                "collision": strengths["collision"],
                "preimage": strengths["preimage"],
                "secondPreimage": strengths["second-preimage"],
                "collisionNote": fn.collision_note,
                "kind": "DERIVED" if in_nist_tables else "CONDITIONAL_MODEL_OUTPUT",
                "basis": "the formulas that reproduce the standards tables"
                if in_nist_tables
                else "the generic sponge strengths of the function's parameters; the function is in no NIST strength table",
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


def published_search_rows(spec: dict[str, Any], depths: list[str]) -> dict[str, Any]:
    """A published fault-tolerant search estimate beside the query count it implements.

    The published figures are restated; the differences are arithmetic: how many surface-code
    cycles the published circuit spends per Grover iteration, and by how much its depth exceeds
    each of NIST's example depth limits.
    """
    rows = []
    for item in spec["rows"]:
        depth = parse(item["depthSurfaceCodeCyclesLog2"])
        iterations = grover.sequential_log2(parse(item["outputBits"]))
        rows.append(
            {
                "function": item["function"],
                "outputBits": item["outputBits"],
                "published": {
                    "kind": "PUBLISHED_ESTIMATE",
                    "depthSurfaceCodeCyclesLog2": item["depthSurfaceCodeCyclesLog2"],
                    "logicalQubitsLog2": item["logicalQubitsLog2"],
                    "logicalQubitCyclesLog2": item["logicalQubitCyclesLog2"],
                },
                "derived": {
                    "kind": "DERIVED",
                    "queryModelIterationsLog2": fmt(iterations),
                    "cyclesPerIterationLog2": fmt(depth - iterations),
                    "depthAboveLimitLog2": [{"maxDepthLog2": d, "excessLog2": fmt(depth - parse(d))} for d in depths],
                },
            }
        )
    return {"source": spec["source"], "statement": spec["statement"], "rows": rows}


def parameter_set_rows(params: dict[str, Any]) -> list[dict[str, Any]]:
    rule = params["digestRule"]
    rows = []
    for s in params["parameterSets"]:
        strength = parse(s["strengthBits"])
        digests = []
        for item in rule["digests"]:
            fn = hashes.function(item["function"])
            d = int(item["outputBits"]) if "outputBits" in item else None
            collision = hashes.classical_strength(fn, "collision", d)
            second = hashes.classical_strength(fn, "second-preimage", d)
            digests.append(
                {
                    "function": fn.name,
                    "digestBits": str(hashes.output_bits(fn, d)),
                    "collisionBits": fmt(collision),
                    "secondPreimageBits": fmt(second),
                    "meetsRule": bool(collision >= strength and second >= strength),
                    "nistFunction": fn.standard.startswith("FIPS"),
                }
            )
        rows.append(
            {
                "name": s["name"],
                "standard": s["standard"],
                "strengthBits": s["strengthBits"],
                "claimedCategory": s["claimedCategory"],
                "cnsa20": s["cnsa20"],
                "note": s["note"],
                "kind": "NORMATIVE",
                "source": params["parameterSetSources"],
                "minimumDigestBits": fmt(2 * strength),
                "digestRule": {"kind": "DERIVED", "source": rule["source"], "digests": digests},
            }
        )
    return rows


def lattice_parameter_identity(published: dict[str, Any]) -> list[dict[str, Any]]:
    tables = published["latticeParameters"]
    rows = []
    for name, designer in tables["designerTable2"].items():
        standard = tables["fips204Table1"].get(name)
        differing = sorted(k for k in set(designer) | set(standard or {}) if standard is None or designer.get(k) != standard.get(k))
        rows.append({"parameterSet": name, "identical": not differing, "differing": differing, "kind": "DERIVED"})
    return rows


def run_model(params: Any) -> dict[str, Any]:
    if not isinstance(params, dict) or params.get("model") != MODEL_ID:
        raise ParamError("PARAM_UNKNOWN_MODEL")
    try:
        lengths = sorted(
            {
                hashes.output_bits(hashes.function(i["function"]), int(i["outputBits"]) if "outputBits" in i else None)
                for i in params["hashRows"]
            }
        )
        guidance = params["guidance"]
        published = params["latticePublished"]
        return {
            "constants": {
                "kind": "DERIVED",
                "log2PiOver4": fmt(LOG2_PI_OVER_4, 12),
                "coreSvpClassicalSieving": fmt(CORE_SVP_CLASSICAL, 12),
                "coreSvpQuantumSieving": fmt(CORE_SVP_QUANTUM, 12),
                "coreSvpGeometricFloor": fmt(CORE_SVP_FLOOR, 12),
                "note": "log2(pi/4) and log2 of sqrt(3/2), sqrt(13/9), sqrt(4/3), fixed at 12 decimal places",
            },
            "standardsAgreement": standards_agreement(params["standardsTables"]),
            "hashStrengths": hash_rows(params["hashRows"]),
            "quantumQueryModels": quantum_rows(lengths),
            "depthLimitedSearch": search_rows(params["searchSpacesBits"], guidance["maxDepthsLog2"]),
            "publishedSearchCircuits": published_search_rows(params["publishedSearchCircuits"], guidance["maxDepthsLog2"]),
            "categoryReferences": {
                "maxDepthMeaning": guidance["maxDepthMeaning"],
                "categories": categories.reference_table(guidance),
                "additionalReference": {**guidance["additionalReference"], "kind": "GUIDANCE", "source": guidance["source"]},
            },
            "parameterSets": parameter_set_rows(params),
            "latticeParameterIdentity": lattice_parameter_identity(published),
            "latticeEstimates": categories.lattice_rows(published, guidance),
            "latticeScaling": categories.lattice_scaling(published),
            "latticeUncertaintyStatement": {
                "kind": "PUBLISHED_ESTIMATE",
                "source": published["source"],
                "statement": published["uncertaintyStatement"],
            },
            "profiles": [composition.evaluate_profile(p, params["signatureSchemes"]) for p in params["profiles"]],
            "unresolved": [{"id": u["id"], "statement": u["statement"], "kind": "UNRESOLVED"} for u in params["unresolved"]],
        }
    except (KeyError, TypeError) as exc:
        raise ParamError(f"PARAM_MISSING_OR_MALFORMED:{exc}") from None
    except (ExactError, hashes.HashModelError, categories.CategoryError, composition.CompositionError, ValueError) as exc:
        raise ParamError(str(exc)) from None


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
    "No statement about any deployed WalletWall system: the profiles are a published research prototype's shape, a published research proposal and hypothetical variants.",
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


def _counts(spec: Any, key: str) -> list[tuple[str, list[int], int]]:
    out = []
    for item in spec[key]:
        out.append((item["function"], [int(b) for b in item["bits"]], int(item["trials"])))
    return out


def run_validation(params: Any, allow_large: bool = False) -> dict[str, Any]:
    if not isinstance(params, dict) or params.get("experiment") != VALIDATION_ID:
        raise ParamError("PARAM_UNKNOWN_EXPERIMENT")
    try:
        z_max = float(parse(params["tolerance"]["zMax"]))
        grover_tolerance = float(Fraction(params["tolerance"]["groverAbsolute"]))
        collisions, preimages = _counts(params, "collisions"), _counts(params, "preimages")
        for kind, plan in (("collision", collisions), ("preimage", preimages)):
            for function, bit_list, trials in plan:
                if function not in validation.SUPPORTED:
                    raise ParamError(f"UNSUPPORTED_FUNCTION:{function}")
                for bits in bit_list:
                    validation.check_bounds(kind, bits, trials, allow_large)
        space_bits = [int(b) for b in params["grover"]["spaceBits"]]
        marked = [int(m) for m in params["grover"]["marked"]]
        partition = [(int(p["spaceBits"]), int(p["maxIterations"])) for p in params["grover"]["partitions"]]
        if max(space_bits + [p[0] for p in partition]) > 14 or min(space_bits + [p[0] for p in partition]) < 2:
            raise ParamError("GROVER_SPACE_OUT_OF_BOUNDS")
    except (KeyError, TypeError) as exc:
        raise ParamError(f"PARAM_MISSING_OR_MALFORMED:{exc}") from None
    except (ExactError, validation.ValidationError, ValueError) as exc:
        raise ParamError(str(exc)) from None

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
                "successAtOptimum": _f(r["successAtOptimum"], 9),
                "closedFormMatchesSimulation": bool(r["largestDifference"] <= grover_tolerance),
                "kind": "MEASURED",
            }
        )
    partition_rows = []
    for bits, limit in partition:
        split = grover.partition_plan(1 << bits, limit)
        # The model's large-size rows use (pi/4)^2 N / D for the total; here it is a plain number
        # beside the plan found by search, to show how close the continuous formula is.
        formula_total = (math.pi / 4) ** 2 * (1 << bits) / limit
        partition_rows.append(
            {
                "spaceBits": str(bits),
                "maxIterations": str(limit),
                "parts": str(split["parts"]),
                "iterationsPerPart": str(split["iterationsPerPart"]),
                "totalIterations": str(split["totalIterations"]),
                "formulaTotalIterations": _f(formula_total, 1),
                "successProbabilityInTheRightPart": _f(float(split["successProbability"]), 6),
                "repeatExpectedTotalIterations": _f(grover.repeat_expected_total(1 << bits, limit), 1),
                "repeatFormulaTotalIterations": _f((1 << bits) * limit / (2 * limit + 1) ** 2, 1),
                "kind": "MEASURED",
            }
        )
    collision_rows = measured("collision", collisions)
    preimage_rows = measured("preimage", preimages)
    every = collision_rows + preimage_rows
    return {
        "collisions": collision_rows,
        "preimages": preimage_rows,
        "grover": grover_rows,
        "groverPartitions": partition_rows,
        "summary": {
            "kind": "MEASURED",
            "statisticalRows": str(len(every)),
            "statisticalRowsWithinTolerance": str(sum(1 for r in every if r["withinTolerance"])),
            "groverRows": str(len(grover_rows)),
            "groverRowsMatching": str(sum(1 for r in grover_rows if r["closedFormMatchesSimulation"])),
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
    "Truncations of 8 to 32 bits are toy sizes chosen so that the search finishes in seconds. The run checks that the formulas describe these functions where that can be observed; it does not test, and cannot support any statement about, the full-length functions.",
    "A z value is one sample of a random quantity: about 1 run in 16,000 lies beyond 4 standard errors by chance. The inputs are fixed, so a re-run reproduces the same values and does not sample again.",
    "The Grover rows are a classical computation with at most 2^14 amplitudes. They check a formula; they are not quantum computation and say nothing about hardware.",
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
            "procedure": "Re-run with the same parameter file; every evaluation count, and so the results commitment, must be identical on any host. The tests rerun small sizes and compare the birthday sums with their closed-form approximation.",
            "reproduce": "python -m walletwall_quantum.margins validate --params experiments/ql04/generic-attack-validation.params.json",
        },
        limitations=VALIDATION_LIMITATIONS,
        non_claims=VALIDATION_NON_CLAIMS,
    )
