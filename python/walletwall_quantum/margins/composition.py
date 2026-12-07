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

A tree is read strictly: a node with a member this module does not know is refused, so that a
misspelt member cannot be silently ignored.
"""

from __future__ import annotations

from dataclasses import dataclass
from fractions import Fraction
from typing import Any

from . import hashes
from .categories import CATEGORY_MAX, CATEGORY_MIN, hash_category_floor
from .exact import count, fmt, parse

SETTINGS = ("chosen-content", "fixed-content")
OPERATORS = {"series": min, "hybrid": max, "alternatives": min}
MAX_DEPTH = 8
MAX_LEAVES = 32
_UNBOUNDED = Fraction(10**9)  # stands for "no bound from this component" inside min/max

_NODE_MEMBERS = ("op", "id", "children")
_SIGNATURE_MEMBERS = ("id", "component", "scheme", "mode")
_HASH_MEMBERS = ("id", "component", "function", "property", "outputBits", "blocksLog2")
_SCHEME_MEMBERS = ("classicalBits", "category", "assumptions", "source")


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


def _members(node: Any, allowed: tuple[str, ...], required: tuple[str, ...], what: str) -> dict[str, Any]:
    if not isinstance(node, dict):
        raise CompositionError(f"NOT_AN_OBJECT:{what}")
    for key in node:
        if key not in allowed:
            raise CompositionError(f"UNKNOWN_MEMBER:{what}:{key}")
    for key in required:
        if key not in node:
            raise CompositionError(f"MISSING_MEMBER:{what}:{key}")
    return node


def _text(node: dict[str, Any], key: str, what: str) -> str:
    value = node[key]
    if not isinstance(value, str) or not value:
        raise CompositionError(f"NOT_TEXT:{what}:{key}")
    return value


def _leaf(node: dict[str, Any], setting: str, schemes: dict[str, Any]) -> Leaf:
    if not isinstance(node, dict) or "component" not in node:
        raise CompositionError("NODE_WITHOUT_OPERATOR_OR_COMPONENT")
    if node["component"] == "signature":
        _members(node, _SIGNATURE_MEMBERS, ("id", "component", "scheme"), "signature")
        ident, scheme = _text(node, "id", "signature"), _text(node, "scheme", "signature")
        if not isinstance(schemes, dict) or scheme not in schemes:
            raise CompositionError(f"UNKNOWN_SCHEME:{scheme}")
        s = _members(schemes[scheme], _SCHEME_MEMBERS, _SCHEME_MEMBERS, f"scheme {scheme}")
        assumptions = s["assumptions"]
        if not isinstance(assumptions, list) or not assumptions or not all(isinstance(a, str) and a for a in assumptions):
            raise CompositionError(f"BAD_ASSUMPTIONS:{scheme}")
        mode = _text(node, "mode", "signature") if "mode" in node else "pure"
        return Leaf(
            ident,
            f"{scheme} signature ({mode})",
            parse(s["classicalBits"]),
            count(s["category"], CATEGORY_MIN, CATEGORY_MAX),
            tuple(assumptions),
            _text(s, "source", f"scheme {scheme}"),
        )
    if node["component"] == "hash":
        _members(node, _HASH_MEMBERS, ("id", "component", "function", "property"), "hash")
        ident = _text(node, "id", "hash")
        fn = hashes.function(_text(node, "function", "hash"))
        prop = node["property"]
        if isinstance(prop, dict):
            _members(prop, SETTINGS, SETTINGS, "property")
            prop = prop[setting]
        if not isinstance(prop, str):
            raise CompositionError("NOT_TEXT:hash:property")
        d = count(node["outputBits"], 1, 4096) if "outputBits" in node else None
        bits = hashes.classical_strength(fn, prop, d, parse(node.get("blocksLog2", "0")))
        n = hashes.output_bits(fn, d)
        return Leaf(
            ident,
            f"{fn.name} at {n} bits, {prop} resistance",
            bits,
            hash_category_floor(prop, bits, hashes.capacity_limited(fn, prop, d)),
            (fn.family,),
            "generic strength of the hash model; category floor by the steps that reproduce NIST IR 8547 Table 8",
        )
    raise CompositionError(f"UNKNOWN_COMPONENT:{str(node['component'])[:40]}")


def _walk(node: Any, setting: str, schemes: dict[str, Any], depth: int, leaves: dict[str, Leaf]) -> None:
    if depth > MAX_DEPTH:
        raise CompositionError("TREE_TOO_DEEP")
    if isinstance(node, dict) and "op" in node:
        _members(node, _NODE_MEMBERS, ("op", "children"), "node")
        if node["op"] not in OPERATORS:
            raise CompositionError(f"UNKNOWN_OPERATOR:{str(node['op'])[:40]}")
        children = node["children"]
        if not isinstance(children, list) or not children:
            raise CompositionError("EMPTY_NODE")
        if node["op"] == "hybrid" and len(children) < 2:
            raise CompositionError("HYBRID_NEEDS_TWO_CHILDREN")
        if "id" in node:
            _text(node, "id", "node")
        for child in children:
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
    """The assumption families whose failure alone defeats a subtree.

    A leaf is defeated by any of its own families. A series or an alternatives node is defeated
    when any child is, so it takes the union. A hybrid is defeated by one family only if every
    child is, so it takes the intersection: what its children share. That intersection is what
    each hybrid node records, and what an enclosing node sees of it.
    """
    if "op" not in node:
        return set(leaves[node["id"]].assumptions)
    child_sets = [_hybrids(child, leaves, out) for child in node["children"]]
    if node["op"] != "hybrid":
        return set().union(*child_sets)
    shared = set.intersection(*child_sets)
    out.append(
        {
            "node": node.get("id", "hybrid"),
            "sharedAssumptions": sorted(shared),
            "diverse": not shared,
            "basis": "documented assumption families of the components; a classification, not a measurement of independence",
        }
    )
    return shared


def _bits_text(x: Fraction) -> str | None:
    return None if x >= _UNBOUNDED else fmt(x)


def _goal(goal: Any, setting: str, schemes: dict[str, Any]) -> tuple[dict[str, Any], Fraction, int]:
    """One goal in one setting: its row, and its exact floors for the profile summary."""
    if setting not in SETTINGS:
        raise CompositionError(f"UNKNOWN_SETTING:{setting}")
    _members(goal, ("id", "statement", "tree"), ("id", "statement", "tree"), "goal")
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
    row = {
        "goal": _text(goal, "id", "goal"),
        "statement": _text(goal, "statement", "goal"),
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
    return row, goal_bits, int(goal_cat)


def evaluate_goal(goal: Any, setting: str, schemes: dict[str, Any]) -> dict[str, Any]:
    return _goal(goal, setting, schemes)[0]


def evaluate_profile(profile: Any, schemes: dict[str, Any]) -> dict[str, Any]:
    """Every goal in both settings, and the profile's floor per setting with the goals that set it."""
    members = ("id", "title", "status", "source", "nominalCategory", "goals")
    _members(profile, members, members, "profile")
    goals = profile["goals"]
    if not isinstance(goals, list) or not goals:
        raise CompositionError("PROFILE_WITHOUT_GOALS")
    nominal = count(profile["nominalCategory"], CATEGORY_MIN, CATEGORY_MAX)
    rows: list[dict[str, Any]] = []
    summary = []
    for setting in SETTINGS:
        evaluated = [_goal(g, setting, schemes) for g in goals]
        names = [row["goal"] for row, _, _ in evaluated]
        if len(set(names)) != len(names):
            raise CompositionError("DUPLICATE_GOAL_ID")
        floor_bits = min(b for _, b, _ in evaluated)
        floor_cat = min(c for _, _, c in evaluated)
        summary.append(
            {
                "setting": setting,
                "classicalBits": _bits_text(floor_bits),
                "categoryFloor": str(floor_cat),
                "goalsSettingTheBits": [row["goal"] for row, b, _ in evaluated if b == floor_bits],
                "goalsSettingTheCategory": [row["goal"] for row, _, c in evaluated if c == floor_cat],
                "nominalCategory": str(nominal),
                "categoryShortfall": str(max(0, nominal - floor_cat)),
                "kind": "CONDITIONAL_MODEL_OUTPUT",
            }
        )
        rows.extend(row for row, _, _ in evaluated)
    return {
        "profile": _text(profile, "id", "profile"),
        "title": _text(profile, "title", "profile"),
        "status": _text(profile, "status", "profile"),
        "source": _text(profile, "source", "profile"),
        "summary": summary,
        "goals": rows,
    }
