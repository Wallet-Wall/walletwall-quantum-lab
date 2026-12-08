"""Stateful hash conformance 01: every answer of the published verifier, read against what it states it implements.

Each reading of ``evm/src/shc.mjs`` has an outcome (ACCEPT, REJECT for a stated failed signature check, REFUSE for
a stated unreadable or unimplemented form, NO_VERDICT for a call that ended without a stated reason). Here each one is
placed in a category by three facts: what the case is (a valid signature, or one changed by a stated rule), whether
the target states that it implements the case's form and parameter sets, and the outcome:

    valid, within the stated scope:   accepted | wrongly rejected | wrongly refused | no verdict
    valid, outside the stated scope:  unsupported, refused | unsupported, reported as rejected |
                                      accepted beyond its stated scope | no verdict
    changed (not valid):              rejected | refused | wrongly accepted | no verdict

and what was not run is listed with the reason (unexecuted). The stated scope is what each contract's own header says
it implements (read in the pinned source). Nothing is fitted, nothing is estimated, and no figure is kept beside an
answer other than an acceptance.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from typing import Any

from . import ANALYSIS_SCHEMA, PLAN_SCHEMA, SCHEMA, VECTORS_SCHEMA

ENTRY = ("v1", "v2", "v3")
EVM_RECORDS = ("environment", "deployments", "cases", "entry", "function", "gaslimits", "replay")
CONTRACT_NAMES = {"v1": "LMSVerifier", "v2": "LMSVerifier2", "v3": "LMSVerifier3", "function": "the verification function"}
HEIGHTS = (5, 10, 15, 20, 25)
WINTERNITZ = (1, 2, 4, 8)
STATED_SCOPE: dict[str, dict[str, Any]] = {
    # each contract's header in the pinned source: the key forms, digest lengths, levels and message it takes
    "v1": {"keys": ("lms",), "n": (32,), "levels": (), "messageBytes": 32},
    "v2": {"keys": ("lms", "hss"), "n": (32,), "levels": (1, 2), "messageBytes": 32},
    "v3": {"keys": ("lms", "hss"), "n": (24, 32), "levels": (1, 2), "messageBytes": 32},
    # RFC 8554 Algorithm 6a in LMSVerifier3, which the probe exposes: one LMS signature on a message of any length
    "function": {"keys": ("lms",), "n": (24, 32), "levels": (), "messageBytes": None},
}
OUTCOMES = ("ACCEPT", "REJECT", "REFUSE", "NO_VERDICT")
UNEXECUTED_WHOLE_HSS = "the published code verifies HSS only inside its entry points, with a 32-byte value as the message; no published function verifies HSS on a whole message, and none was composed"
UNEXECUTED_FUNCTION = (
    "LMSVerifier has no function that verifies a whole message (it verifies only inside its entry point, on a 32-byte "
    "value), and LMSVerifier2 has one, internal like LMSVerifier3's, which was not probed"
)

LMS_NAME = re.compile(r"^LMS_(SHA256|SHAKE)_M(24|32)_H(\d+)$")
OTS_NAME = re.compile(r"^LMOTS_(SHA256|SHAKE)_N(24|32)_W(\d)$")


class AnalysisError(RuntimeError):
    """The inputs cannot be analysed truthfully."""


def _load(*parts: str) -> Any:
    with open(os.path.join(*parts), encoding="ascii") as fh:
        return json.load(fh)


def _sha512(path: str) -> str:
    with open(path, "rb") as fh:
        return hashlib.sha512(fh.read()).hexdigest()


def number_free(value: Any) -> Any:
    """The laboratory's record convention: every whole number as its decimal string; anything else unchanged."""
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return str(value)
    if isinstance(value, list | tuple):
        return [number_free(v) for v in value]
    if isinstance(value, dict):
        return {k: number_free(v) for k, v in value.items()}
    if isinstance(value, float):
        raise AnalysisError("no floating-point number may enter a record")
    return value


def parameter_set(lms: str, ots: str) -> dict[str, Any]:
    """The hash function, digest length, height and Winternitz parameter a pair of type names denotes."""
    a, b = LMS_NAME.match(lms), OTS_NAME.match(ots)
    if not a or not b:
        raise AnalysisError(f"not a registered parameter set: {lms} / {ots}")
    if a.group(1) != b.group(1) or a.group(2) != b.group(2):
        raise AnalysisError(f"an LMS type and an LM-OTS type of different hash functions or lengths: {lms} / {ots}")
    return {"hash": a.group(1), "n": int(a.group(2)), "h": int(a.group(3)), "w": int(b.group(3))}


def in_stated_scope(case: dict[str, Any], target: str) -> tuple[bool, str]:
    """Whether `target` states that it implements the form and every parameter set of a valid `case`, and if not, why.

    An entry point reads key || signature || a 32-byte value; every entry case here carries an HSS public key (the
    form both RFC appendices publish), with as many levels as parameter sets. The function takes one LMS signature
    and a message of any length."""
    scope = STATED_SCOPE[target]
    for lms, ots in case["parameterSets"]:
        ps = parameter_set(lms, ots)
        if ps["hash"] != "SHA256":
            return False, "a SHAKE256 parameter set, which it does not implement"
        if ps["n"] not in scope["n"]:
            return False, f"a digest length of {ps['n']} bytes, which it does not implement"
        if ps["h"] not in HEIGHTS or ps["w"] not in WINTERNITZ:
            return False, "a height or Winternitz parameter it does not implement"
    if target == "function":
        return True, ""
    if "hss" not in scope["keys"]:
        return False, "an HSS public key; it takes LMS public keys only"
    if len(case["parameterSets"]) not in scope["levels"]:
        return False, f"{len(case['parameterSets'])} levels; it takes 1 or 2"
    if int(case["messageBytes"]) != scope["messageBytes"]:
        return False, f"a message of {case['messageBytes']} bytes; it reads the last 32 bytes of its input as the message"
    return True, ""


def levels_facts(parameter_sets: list[list[str]]) -> dict[str, Any]:
    """Per level, the security category NIST IR 8547 states for its hash function (5 for a 32-byte digest, 3 for a
    24-byte one, SHA-256 or SHAKE256 alike), the lowest of them, and whether every level uses one hash function, as
    NIST SP 800-208 requires of the parameter sets of one HSS key (SHA-256 and SHA-256/192 are two functions)."""
    sets = [parameter_set(lms, ots) for lms, ots in parameter_sets]
    categories = [5 if s["n"] == 32 else 3 for s in sets]
    return {
        "levelCategories": categories,
        "categoryFloor": min(categories),
        "oneHashFunction": len({(s["hash"], s["n"]) for s in sets}) == 1,
    }


def category(expected: str, in_scope: bool, outcome: str) -> str:
    if outcome not in OUTCOMES:
        raise AnalysisError(f"unknown outcome {outcome}")
    if expected == "NOT_ACCEPT":
        return {"ACCEPT": "wrongly accepted", "REJECT": "rejected", "REFUSE": "refused", "NO_VERDICT": "no verdict"}[outcome]
    if expected != "ACCEPT":
        raise AnalysisError(f"unknown expectation {expected}")
    if in_scope:
        return {"ACCEPT": "accepted", "REJECT": "wrongly rejected", "REFUSE": "wrongly refused", "NO_VERDICT": "no verdict"}[outcome]
    return {
        "ACCEPT": "accepted beyond its stated scope",
        "REJECT": "unsupported, reported as rejected",
        "REFUSE": "unsupported, refused",
        "NO_VERDICT": "no verdict",
    }[outcome]


def _cell(row: dict[str, Any]) -> dict[str, Any]:
    out = {"outcome": row["outcome"], "detail": row["detail"], "category": row["category"]}
    if "gas" in row:
        out["gas"] = int(row["gas"])
    return out


def analyze(evm: str, vectors_path: str, plan_path: str) -> dict[str, Any]:
    env = _load(evm, "environment.json")
    cases_rec = _load(evm, "cases.json")
    entry = _load(evm, "entry.json")["rows"]
    function = _load(evm, "function.json")["rows"]
    gaslimits = _load(evm, "gaslimits.json")["rows"]
    replay = _load(evm, "replay.json")["rows"]
    deployments = _load(evm, "deployments.json")["rows"]
    vectors = _load(vectors_path)
    plan = _load(plan_path)

    # ------------------------------------------------------------------ the inputs belong together
    if env["schema"] != SCHEMA + "environment.v1" or vectors["schema"] != VECTORS_SCHEMA or plan["schema"] != PLAN_SCHEMA:
        raise AnalysisError("a record of another kind")
    if env["vectors"]["sha512"] != _sha512(vectors_path) or env["plan"]["sha512"] != _sha512(plan_path):
        raise AnalysisError("the measurement was not run on these vectors or this plan")
    if vectors["planSha512"] != _sha512(plan_path):
        raise AnalysisError("the vectors were not made from this plan")
    rows = {r["id"]: r for r in cases_rec["rows"]}
    made = {c["id"] for c in vectors["cases"]}
    nist = [r for r in cases_rec["rows"] if r["family"] == "nist"]
    if set(rows) != made | {r["id"] for r in nist} or len(rows) != len(cases_rec["rows"]):
        raise AnalysisError("the cases measured are not the cases made")
    if cases_rec["knownAnswers"] != vectors["knownAnswers"]:
        raise AnalysisError("the known answers measured are not the ones made")
    profiles = list(env["profilesRun"])
    if len(profiles) < 2:
        raise AnalysisError("fewer than two builds were run")

    # ------------------------------------------------------------------ every reading, placed in its category
    def place(row: dict[str, Any], target: str) -> dict[str, Any]:
        case = rows.get(row["case"])
        if case is None:
            raise AnalysisError(f"a reading of an unknown case {row['case']}")
        if ("gas" in row) != (row["outcome"] == "ACCEPT"):
            raise AnalysisError(f"{row['case']} on {target}: a gas figure without an acceptance, or the reverse")
        scope, why = in_stated_scope(case, target) if case["expected"] == "ACCEPT" else (False, "")
        return {
            **row,
            "target": target,
            "inScope": scope,
            "outsideScopeBecause": why,
            "category": category(case["expected"], scope, row["outcome"]),
        }

    entry_rows = [place(r, r["contract"]) for r in entry]
    function_rows = [place(r, "function") for r in function]
    want_entry = {(c, t, p) for c in made if rows[c]["target"] == "entry" for t in ENTRY for p in profiles}
    want_function = {(c, "function", p) for c in rows if rows[c]["target"] == "function" for p in profiles}
    got_entry = [(r["case"], r["target"], r["profile"]) for r in entry_rows]
    got_function = [(r["case"], r["target"], r["profile"]) for r in function_rows]
    if (
        set(got_entry) != want_entry
        or len(got_entry) != len(want_entry)
        or set(got_function) != want_function
        or len(got_function) != len(want_function)
    ):
        raise AnalysisError("a case was not run on every target and build it belongs to, or twice")
    every = entry_rows + function_rows
    reference = profiles[0]

    def by(target: str, case_id: str, profile: str = reference) -> dict[str, Any]:
        return next(r for r in every if r["target"] == target and r["case"] == case_id and r["profile"] == profile)

    # the builds answer alike: the same outcome and detail for every case on every target
    disagree = 0
    for r in every:
        if r["profile"] == reference:
            continue
        a = by(r["target"], r["case"])
        if (a["outcome"], a["detail"]) != (r["outcome"], r["detail"]):
            disagree += 1

    # ------------------------------------------------------------------ the known answers
    answers = []
    for ka in vectors["knownAnswers"]:
        levels = []
        for lv in ka["levels"]:
            item = f"{ka['id']}/level-{lv['level']}"
            levels.append(
                {
                    "level": lv["level"], "lms": lv["lms"], "ots": lv["ots"], "h": lv["h"], "n": lv["n"], "w": lv["w"], "q": lv["q"],
                    "signsWhat": lv["signsWhat"], "messageBytes": rows[item]["messageBytes"], "function": _cell(by("function", item)),
                    "opinions": rows[item]["opinions"],
                }
            )  # fmt: skip
        forms = {}
        for form in plan["entryForms"]:
            cid = f"{ka['id']}/{form['id']}"
            forms[form["id"]] = {t: _cell(by(t, cid)) for t in ENTRY}
        # the levels whose parameter set the function states it implements, whatever their answer (no verdict included)
        supported = [lv for lv in levels if by("function", f"{ka['id']}/level-{lv['level']}")["inScope"]]
        answers.append(
            {
                "id": ka["id"], "source": ka["source"], "where": ka["where"], "title": ka["title"],
                **({"figuresFor": ka["figuresFor"]} if "figuresFor" in ka else {}),
                "messageBytes": ka["messageBytes"], "publicKeyBytes": ka["publicKeyBytes"], "signatureBytes": ka["signatureBytes"],
                "levels": levels, "entry": forms, "wholeMessageHss": {"result": "UNEXECUTED", "reason": UNEXECUTED_WHOLE_HSS},
                "functionOfOtherContracts": {"result": "UNEXECUTED", "reason": UNEXECUTED_FUNCTION},
                "opinions": ka["opinions"], "signers": ka["signers"], **levels_facts([[lv["lms"], lv["ots"]] for lv in levels]),
                "everyImplementedLevelAccepted": bool(supported) and all(lv["function"]["category"] == "accepted" for lv in supported),
                "unsupportedLevels": sum(1 for lv in levels if lv["function"]["category"] == "unsupported, refused"),
            }
        )  # fmt: skip

    # ------------------------------------------------------------------ NIST's cases
    nist_out = []
    for r in nist:
        c = by("function", r["id"])
        nist_out.append(
            {
                "case": r["id"], "parameterSets": r["parameterSets"], "messageBytes": r["messageBytes"], "change": r.get("change", ""),
                "expected": r["expected"], "function": _cell(c), "agrees": (c["outcome"] == "ACCEPT") == (r["expected"] == "ACCEPT"),
            }
        )  # fmt: skip

    # ------------------------------------------------------------------ the changed signatures
    changes = []
    for change in plan["derivedNegatives"]:
        ids = [cid for cid, r in rows.items() if r["family"] == "derived-negative" and r.get("change") == change["id"]]
        if not ids:
            raise AnalysisError(f"no case made by the change {change['id']}")
        outcomes: dict[str, int] = {}
        details: dict[str, int] = {}
        libraries: dict[str, dict[str, int]] = {"hsslms": {}, "pyhsslms": {}}
        for cid in ids:
            c = by("function", cid)
            outcomes[c["outcome"]] = outcomes.get(c["outcome"], 0) + 1
            details[c["detail"]] = details.get(c["detail"], 0) + 1
            for lib, said in rows[cid]["opinions"].items():
                libraries[lib][said.split(":")[0]] = libraries[lib].get(said.split(":")[0], 0) + 1
        changes.append(
            {
                "change": change["id"],
                "description": change["change"],
                "cases": len(ids),
                "outcomes": outcomes,
                "details": details,
                "libraries": libraries,
            }
        )

    # ------------------------------------------------------------------ the other entry cases
    def entry_case(cid: str) -> dict[str, Any]:
        r = rows[cid]
        out: dict[str, Any] = {
            "case": cid, "family": r["family"], "form": r.get("form", ""), "parameterSets": r["parameterSets"], "expected": r["expected"],
            **levels_facts(r["parameterSets"]),
        }  # fmt: skip
        if "note" in r:
            out["note"] = r["note"]
        out["opinions"] = r["opinions"]
        out["contracts"] = {}
        for t in ENTRY:
            row = by(t, cid)
            out["contracts"][t] = {
                **_cell(row),
                "inScope": row["inScope"],
                **({"outsideScopeBecause": row["outsideScopeBecause"]} if row["outsideScopeBecause"] else {}),
            }
        return out

    levels_field = [entry_case(cid) for cid in rows if rows[cid]["family"] == "entry-form" and "levels-" in cid]
    synthetic = [entry_case(cid) for cid in rows if rows[cid]["family"] == "synthetic"]

    # ------------------------------------------------------------------ gas limits and replay
    ladder = [
        {k: r[k] for k in ("item", "input", "case", "profile", "share", "referenceGas", "gasLimit", "outcome", "detail", "consistent")}
        for r in gaslimits
    ]
    if {r["item"] for r in ladder} != set(plan["gasLadder"]["items"]):
        raise AnalysisError("the gas limits were not run on the items the plan names")
    # the builds answer alike under less gas too
    ladder_reference = {(r["case"], r["share"]): (r["outcome"], r["detail"]) for r in ladder if r["profile"] == reference}
    disagree += sum(
        1 for r in ladder if r["profile"] != reference and ladder_reference.get((r["case"], r["share"])) != (r["outcome"], r["detail"])
    )
    replays = [{k: r[k] for k in ("case", "contract", "profile", "transaction", "status", "accepted", "gasUsed")} for r in replay]

    # ------------------------------------------------------------------ consistency
    # counted once per case and target: the second build answers alike (buildsDisagree) and adds no case
    count = {name: sum(1 for r in every if r["profile"] == reference and r["category"] == name) for name in (
        "wrongly accepted", "wrongly rejected", "wrongly refused", "unsupported, reported as rejected", "accepted beyond its stated scope", "no verdict",
    )}  # fmt: skip
    disagreeing_libraries = 0
    beyond_the_function = set()
    for r in function_rows:
        if r["profile"] != reference or rows[r["case"]]["family"] == "nist":
            continue  # once per case; the libraries were not asked about NIST's cases, whose expected results stand
        # a library's verdict on the same key, signature and message (ACCEPT or INVALID; UNSUPPORTED and a raised
        # exception say nothing either way)
        said = set(rows[r["case"]]["opinions"].values()) & {"ACCEPT", "INVALID"}
        if r["category"] == "unsupported, refused":
            # a parameter set the function does not implement: a library that implements it and accepts is not a
            # disagreement about the signature
            if "ACCEPT" in said:
                beyond_the_function.add(r["case"])
            continue
        if any((s == "ACCEPT") != (r["outcome"] == "ACCEPT") for s in said):
            disagreeing_libraries += 1
    negatives_accepted_by_a_library = sum(
        1 for cid, r in rows.items() if r["expected"] == "NOT_ACCEPT" and "ACCEPT" in r["opinions"].values()
    )
    signers: dict[str, dict[str, int]] = {"hsslms": {}, "pyhsslms": {}}
    for ka in vectors["knownAnswers"]:
        for lib, res in ka["signers"].items():
            signers[lib][res["result"]] = signers[lib].get(res["result"], 0) + 1
    kat_levels = [lv for a in answers for lv in a["levels"]]
    consistency = {
        "wronglyAccepted": count["wrongly accepted"],
        "wronglyRejected": count["wrongly rejected"],
        "wronglyRefused": count["wrongly refused"],
        "unsupportedReportedAsRejected": count["unsupported, reported as rejected"],
        "acceptedBeyondStatedScope": count["accepted beyond its stated scope"],
        "noVerdictWithAmpleGas": count["no verdict"],
        "buildsDisagree": disagree,
        "librariesDisagreeWithTheFunction": disagreeing_libraries,
        "acceptedByALibraryThatImplementsWhatTheFunctionDoesNot": sorted(beyond_the_function),
        "changedCasesAcceptedByALibrary": negatives_accepted_by_a_library,
        "nistDisagreements": sum(1 for r in nist_out if not r["agrees"]),
        "knownAnswerLevels": len(kat_levels),
        "knownAnswerLevelsAccepted": sum(1 for lv in kat_levels if lv["function"]["category"] == "accepted"),
        "knownAnswerLevelsUnsupported": sum(1 for lv in kat_levels if lv["function"]["category"] == "unsupported, refused"),
        "knownAnswersTheEntryPointsAccept": sum(
            1 for a in answers for f in a["entry"].values() for c in f.values() if c["outcome"] == "ACCEPT"
        ),
        "signers": signers,
        "gasLadderInconsistent": sum(1 for r in ladder if not r["consistent"]),
        "replayAcceptedEveryTime": all(r["accepted"] for r in replays),
        "caseTargetPairs": sum(1 for r in every if r["profile"] == reference),
        "readings": len(every),
    }

    builds = [
        {k: d[k] for k in ("contract", "profile", "compiled", "runtimeBytes", "compiler") if k in d}
        for d in deployments
        if d["contract"] in (*ENTRY, "probe")
    ]
    result: dict[str, Any] = number_free(
        {
            "schema": ANALYSIS_SCHEMA,
            "inputs": {
                "vectorsSha512": env["vectors"]["sha512"],
                "planSha512": env["plan"]["sha512"],
                "knownAnswersSha512": vectors["knownAnswersSha512"],
                **{f"{name}Sha512": _sha512(os.path.join(evm, f"{name}.json")) for name in EVM_RECORDS},
            },  # fmt: skip
            "statedScope": {
                t: {**s, "keys": list(s["keys"]), "n": list(s["n"]), "levels": list(s["levels"])} for t, s in STATED_SCOPE.items()
            },
            "profiles": profiles,
            "builds": builds,
            "knownAnswers": answers,
            "nist": nist_out,
            "changes": changes,
            "levelsField": levels_field,
            "synthetic": synthetic,
            "gasLadder": ladder,
            "replay": replays,
            "consistency": consistency,
        }
    )
    return result
