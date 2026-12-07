"""How component strengths compose in an authorization profile: the weakest-link model.

A profile is a set of security goals. Each goal is a small tree whose leaves are components
(a signature scheme at a parameter set, or one security property of a hash function at one
output length) and whose inner nodes say how the goal depends on them:

- "series": the goal fails if ANY child fails (a signature over a digest fails if the digest
  collides OR the signature is forged). Strength: the minimum.
- "hybrid": independent protections that must ALL be broken (two signatures that are both
  required). Strength: the maximum, on the assumptions that the combination is sound and that
  the children share no failure. Children that share a component are not independent in that
  component: model it once, in series, outside the hybrid.
- "alternatives": the verifier accepts ANY child (two profile versions accepted at the same
  time, or a fallback path). Strength: the minimum. This is the downgrade rule.

Two measures are composed, each on its own, and never converted into one another:

- classical security strength in bits, as NIST guidance states it for signature parameter sets
  and as the hash model gives it for hash properties;
- the NIST category floor (0 to 5; 0 means below category 1 or not quantum-resistant).

Two attack settings are evaluated: "chosen-content", where the attacker can influence what the
signer signs (so a digest computed before signing must resist collisions), and "fixed-content",
where the attacker cannot (so only second preimages matter). Every composite row is a
conditional model output: it inherits each component's claim and adds the composition rule.
"""

from __future__ import annotations

from dataclasses import dataclass
from fractions import Fraction
from typing import Any

from . import hashes
from .categories import CATEGORY_MAX, hash_category_floor
from .exact import fmt, parse

SETTINGS = ("chosen-content", "fixed-content")
OPERATORS = {"series": min, "hybrid": max, "alternatives": min}
MAX_DEPTH = 8
MAX_LEAVES = 32
_UNBOUNDED = Fraction(10**9)  # stands for "no bound from this component" inside min/max


class CompositionError(ValueError):
    pass


@dataclass(frozen=True)
class Leaf:
    ident: str
    description: str
    bits: Fraction
    category: int
    assumptions: tuple[str, ...]
    basis: str


def _leaf(node: dict[str, Any], setting: str, schemes: dict[str, Any]) -> Leaf:
    ident = node["id"]
    if node["component"] == "signature":
        try:
            s = schemes[node["scheme"]]
        except KeyError:
            raise CompositionError(f"UNKNOWN_SCHEME:{node['scheme']}") from None
        return Leaf(
            ident,
            f"{node['scheme']} signature ({node.get('mode', 'pure')})",
            parse(s["classicalBits"]),
            int(s["category"]),
            tuple(s["assumptions"]),
            s["source"],
        )
    if node["component"] == "hash":
        fn = hashes.function(node["function"])
        prop = node["property"]
        if isinstance(prop, dict):
            prop = prop[setting]
        d = int(node["outputBits"]) if "outputBits" in node else None
        bits = hashes.classical_strength(fn, prop, d, parse(node.get("messageBlocksLog2", "0")))
        n = hashes.output_bits(fn, d)
        return Leaf(
            ident,
            f"{fn.name} at {n} bits, {prop} resistance",
            bits,
            hash_category_floor(prop, bits, hashes.capacity_limited(fn, prop, d)),
            (fn.family,),
            "generic strength of the hash model; category floor by the steps that reproduce NIST IR 8547 Table 8",
        )
    raise CompositionError(f"UNKNOWN_COMPONENT:{node['component']}")


def _walk(node: dict[str, Any], setting: str, schemes: dict[str, Any], depth: int, leaves: dict[str, Leaf]) -> None:
    if depth > MAX_DEPTH:
        raise CompositionError("TREE_TOO_DEEP")
    if "op" in node:
        if node["op"] not in OPERATORS:
            raise CompositionError(f"UNKNOWN_OPERATOR:{node['op']}")
        if not node.get("children"):
            raise CompositionError("EMPTY_NODE")
        for child in node["children"]:
            _walk(child, setting, schemes, depth + 1, leaves)
        return
    leaf = _leaf(node, setting, schemes)
    if leaf.ident in leaves:
        raise CompositionError(f"DUPLICATE_COMPONENT_ID:{leaf.ident}")
    if len(leaves) >= MAX_LEAVES:
        raise CompositionError("TOO_MANY_COMPONENTS")
    leaves[leaf.ident] = leaf


def _evaluate(node: dict[str, Any], values: dict[str, Fraction]) -> tuple[Fraction, frozenset[str]]:
    """Value of a subtree and the leaves that determine it (the binding components)."""
    if "op" not in node:
        return values[node["id"]], frozenset([node["id"]])
    results = [_evaluate(child, values) for child in node["children"]]
    value = OPERATORS[node["op"]](v for v, _ in results)
    binding: frozenset[str] = frozenset().union(*(b for v, b in results if v == value))
    return value, binding


def _hybrids(node: dict[str, Any], leaves: dict[str, Leaf], out: list[dict[str, Any]]) -> set[str]:
    """Assumption families under a subtree; records what the children of each hybrid share."""
    if "op" not in node:
        return set(leaves[node["id"]].assumptions)
    child_sets = [_hybrids(child, leaves, out) for child in node["children"]]
    if node["op"] == "hybrid":
        shared = set.intersection(*child_sets)
        out.append(
            {
                "node": node.get("id", "hybrid"),
                "sharedAssumptions": sorted(shared),
                "diverse": not shared,
                "basis": "documented assumption families of the components; a classification, not a measurement of independence",
            }
        )
    return set().union(*child_sets)


def _bits_text(x: Fraction) -> str | None:
    return None if x >= _UNBOUNDED else fmt(x)


def evaluate_goal(goal: dict[str, Any], setting: str, schemes: dict[str, Any]) -> dict[str, Any]:
    if setting not in SETTINGS:
        raise CompositionError(f"UNKNOWN_SETTING:{setting}")
    leaves: dict[str, Leaf] = {}
    tree = goal["tree"]
    _walk(tree, setting, schemes, 0, leaves)
    bits = {k: leaf.bits for k, leaf in leaves.items()}
    cats = {k: Fraction(leaf.category) for k, leaf in leaves.items()}
    goal_bits, bind_bits = _evaluate(tree, bits)
    goal_cat, bind_cat = _evaluate(tree, cats)
    upgrades = []
    for ident in sorted(leaves):
        new_bits, _ = _evaluate(tree, {**bits, ident: _UNBOUNDED})
        new_cat, _ = _evaluate(tree, {**cats, ident: Fraction(CATEGORY_MAX)})
        if new_bits != goal_bits or new_cat != goal_cat:
            upgrades.append({"component": ident, "classicalBits": _bits_text(new_bits), "categoryFloor": str(int(new_cat))})
    hybrid_nodes: list[dict[str, Any]] = []
    _hybrids(tree, leaves, hybrid_nodes)
    return {
        "goal": goal["id"],
        "statement": goal["statement"],
        "setting": setting,
        "classicalBits": _bits_text(goal_bits),
        "categoryFloor": str(int(goal_cat)),
        "bindingForBits": sorted(bind_bits),
        "bindingForCategory": sorted(bind_cat),
        "components": [
            {
                "id": leaf.ident,
                "description": leaf.description,
                "classicalBits": fmt(leaf.bits),
                "categoryFloor": str(leaf.category),
                "assumptions": list(leaf.assumptions),
                "basis": leaf.basis,
            }
            for leaf in leaves.values()
        ],
        "singleUpgrades": upgrades,
        "hybridNodes": hybrid_nodes,
        "kind": "CONDITIONAL_MODEL_OUTPUT",
    }


def evaluate_profile(profile: dict[str, Any], schemes: dict[str, Any]) -> dict[str, Any]:
    """Every goal in both settings, and the profile's floor per setting with the goals that set it."""
    if not profile.get("goals"):
        raise CompositionError("PROFILE_WITHOUT_GOALS")
    goals = [evaluate_goal(g, s, schemes) for s in SETTINGS for g in profile["goals"]]
    summary = []
    nominal = int(profile["nominalCategory"])
    for setting in SETTINGS:
        rows = [g for g in goals if g["setting"] == setting]
        bit_values = [parse(g["classicalBits"]) if g["classicalBits"] is not None else _UNBOUNDED for g in rows]
        cat_values = [int(g["categoryFloor"]) for g in rows]
        floor_bits, floor_cat = min(bit_values), min(cat_values)
        summary.append(
            {
                "setting": setting,
                "classicalBits": _bits_text(floor_bits),
                "categoryFloor": str(floor_cat),
                "goalsSettingTheBits": [g["goal"] for g, v in zip(rows, bit_values, strict=True) if v == floor_bits],
                "goalsSettingTheCategory": [g["goal"] for g, v in zip(rows, cat_values, strict=True) if v == floor_cat],
                "nominalCategory": str(nominal),
                "categoryShortfall": str(max(0, nominal - floor_cat)),
                "kind": "CONDITIONAL_MODEL_OUTPUT",
            }
        )
    return {
        "profile": profile["id"],
        "title": profile["title"],
        "status": profile["status"],
        "source": profile["source"],
        "summary": summary,
        "goals": goals,
    }
