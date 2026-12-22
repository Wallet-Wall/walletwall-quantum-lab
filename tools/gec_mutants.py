#!/usr/bin/env python3
"""Mutation testing of the Gen-2 evidence continuity checker: every small wrong version of the code must fail a test.

The mutants are made from the syntax tree of each target module, one change each: a comparison reversed, ``and`` and
``or`` exchanged, a ``not`` dropped, a condition negated, ``any`` and ``all`` exchanged, a truth value flipped, a small
integer shifted, a value or reason code misspelled, a statement that records or refuses something removed. Each
mutant replaces its module in a scratch copy of the package and the tests that should notice are run against it; the
repository itself is never modified. A mutant the tests do not fail is a survivor: it is reported, and it must be
matched by an entry of the justifications file (same file, function, statement, operator and texts) or the run fails.

Usage: python -I tools/gec_mutants.py OUT.json [--jobs N] [--only SUBSTRING] [--list]
Standard library only. Runs for several minutes.
"""

from __future__ import annotations

import ast
import concurrent.futures
import hashlib
import json
import os
import queue
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, os.pardir))
PACKAGE = "python/walletwall_quantum"
JUSTIFICATIONS = "experiments/gec01/mutation-justifications.json"
FIXTURES = ["python/tests/test_gec.py"]
REPOSITORY = ["python/tests/test_gec_repo.py"]
# target module -> the test files that must notice a wrong version of it
TARGETS = {
    f"{PACKAGE}/gec/sol.py": FIXTURES,
    f"{PACKAGE}/gec/store.py": FIXTURES + REPOSITORY,
    f"{PACKAGE}/gec/observe.py": FIXTURES,
    f"{PACKAGE}/gec/evaluate.py": FIXTURES,
    f"{PACKAGE}/gec/cases.py": FIXTURES,
    f"{PACKAGE}/gec/inventory.py": REPOSITORY,
}
NOT_MUTATED = {
    f"{PACKAGE}/gec/summary.py": "presentation only: it renders a report that already exists and decides nothing",
    f"{PACKAGE}/gec/__main__.py": "argument parsing and printing; the commands' results are tested through the functions mutated here and by the command tests",
}
COMPARE = {
    ast.Eq: ast.NotEq,
    ast.NotEq: ast.Eq,
    ast.Lt: ast.GtE,
    ast.GtE: ast.Lt,
    ast.Gt: ast.LtE,
    ast.LtE: ast.Gt,
    ast.In: ast.NotIn,
    ast.NotIn: ast.In,
    ast.Is: ast.IsNot,
    ast.IsNot: ast.Is,
}
VALUE = re.compile(r"[A-Z][A-Z_]{3,}\Z")
CODE = re.compile(r"[a-z][a-z0-9]*(-[a-z0-9:]+)+\Z")
TIMEOUT = 120


def _record_text(obj: object) -> str:
    def number_free(v: object) -> object:
        if isinstance(v, bool) or v is None:
            return v
        if isinstance(v, int):
            return str(v)
        if isinstance(v, list | tuple):
            return [number_free(x) for x in v]
        if isinstance(v, dict):
            return {str(k): number_free(x) for k, x in v.items()}
        return v

    return json.dumps(number_free(obj), sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n"


def _prepared(source: str) -> tuple[ast.Module, list[ast.AST], dict[int, ast.AST], dict[int, str]]:
    tree = ast.parse(source)
    nodes = list(ast.walk(tree))
    parents: dict[int, ast.AST] = {}
    functions: dict[int, str] = {}

    def visit(node: ast.AST, function: str) -> None:
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            function = node.name
        functions[id(node)] = function
        for child in ast.iter_child_nodes(node):
            parents[id(child)] = node
            visit(child, function)

    visit(tree, "<module>")
    return tree, nodes, parents, functions


def _replace_statement(parent: ast.AST, node: ast.AST) -> None:
    for _, value in ast.iter_fields(parent):
        if isinstance(value, list):
            for i, item in enumerate(value):
                if item is node:
                    value[i] = ast.copy_location(ast.Pass(), node)
                    return
    raise RuntimeError("statement not found in its parent")


def _variants(node: ast.AST, parent: ast.AST | None) -> list[str]:
    """The names of the mutations that apply to a node."""
    out: list[str] = []
    if isinstance(node, ast.Compare):
        out += [f"compare-{i}" for i, op in enumerate(node.ops) if type(op) in COMPARE]
    elif isinstance(node, ast.BoolOp):
        out.append("and-or")
    elif isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        out.append("drop-not")
    elif isinstance(node, ast.Constant) and not isinstance(parent, ast.Expr | ast.JoinedStr):
        if isinstance(node.value, bool):
            out.append("flip-boolean")
        elif isinstance(node.value, int):
            out.append("shift-integer")
        elif isinstance(node.value, str) and (VALUE.match(node.value) or CODE.match(node.value)):
            out.append("misspell")
    elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in ("any", "all"):
        out.append("any-all")
    if isinstance(node, ast.If | ast.IfExp | ast.While) and not isinstance(node.test, ast.Compare | ast.UnaryOp | ast.Constant):
        out.append("negate-condition")
    if isinstance(node, ast.comprehension):
        out += [f"negate-filter-{i}" for i, test in enumerate(node.ifs) if not isinstance(test, ast.Compare | ast.UnaryOp)]
    if isinstance(node, ast.Continue | ast.Break | ast.Raise | ast.AugAssign) or (
        isinstance(node, ast.Expr) and isinstance(node.value, ast.Call)
    ):
        out.append("remove-statement")
    return out


def _apply(node: ast.AST, variant: str, parent: ast.AST | None) -> None:
    if variant.startswith("compare-") and isinstance(node, ast.Compare):
        i = int(variant.rsplit("-", 1)[1])
        node.ops[i] = COMPARE[type(node.ops[i])]()
    elif variant == "and-or" and isinstance(node, ast.BoolOp):
        node.op = ast.Or() if isinstance(node.op, ast.And) else ast.And()
    elif variant == "drop-not" and isinstance(node, ast.UnaryOp) and parent is not None:
        for field, value in ast.iter_fields(parent):
            if value is node:
                setattr(parent, field, node.operand)
            elif isinstance(value, list):
                for i, item in enumerate(value):
                    if item is node:
                        value[i] = node.operand
    elif variant == "flip-boolean" and isinstance(node, ast.Constant):
        node.value = not node.value
    elif variant == "shift-integer" and isinstance(node, ast.Constant) and isinstance(node.value, int):
        node.value = node.value + 1
    elif variant == "misspell" and isinstance(node, ast.Constant) and isinstance(node.value, str):
        node.value = node.value + ("_X" if VALUE.match(node.value) else "-x")
    elif variant == "any-all" and isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
        node.func.id = "all" if node.func.id == "any" else "any"
    elif variant == "negate-condition" and isinstance(node, ast.If | ast.IfExp | ast.While):
        node.test = ast.UnaryOp(op=ast.Not(), operand=node.test)
    elif variant.startswith("negate-filter-") and isinstance(node, ast.comprehension):
        i = int(variant.rsplit("-", 1)[1])
        node.ifs[i] = ast.UnaryOp(op=ast.Not(), operand=node.ifs[i])
    elif variant == "remove-statement" and parent is not None:
        _replace_statement(parent, node)
    else:
        raise RuntimeError(f"cannot apply {variant}")


def _statement(node: ast.AST, parents: dict[int, ast.AST]) -> ast.AST:
    """The statement a node is part of."""
    while not isinstance(node, ast.stmt) and id(node) in parents:
        node = parents[id(node)]
    return node


def _text(node: ast.AST) -> str:
    return " ".join(ast.unparse(node).split())[:160]


def mutants_of(path: str, source: str) -> list[dict[str, object]]:
    """Every mutant of a module, in a fixed order, each with the whole mutated source."""
    _, nodes, parents, functions = _prepared(source)
    out: list[dict[str, object]] = []
    for index, node in enumerate(nodes):
        for variant in _variants(node, parents.get(id(node))):
            tree, fresh, fresh_parents, _ = _prepared(source)
            target = fresh[index]
            holder = fresh_parents.get(id(target))
            shown = holder if variant == "drop-not" and holder is not None else target
            before = _text(shown)
            context = _text(_statement(target, fresh_parents))
            _apply(target, variant, holder)
            after = "pass" if variant == "remove-statement" else _text(shown)
            ast.fix_missing_locations(tree)
            operator = re.sub(r"-\d+$", "", variant)
            out.append(
                {
                    "file": path,
                    "function": functions[id(node)],
                    "line": getattr(node, "lineno", 0) or getattr(parents.get(id(node)), "lineno", 0),
                    "operator": operator,
                    "context": context,
                    "before": before,
                    "after": after,
                    "source": ast.unparse(tree) + "\n",
                }
            )
    return out


def _pytest(worker: str, tests: list[str]) -> tuple[int, str]:
    cmd = [
        sys.executable,
        "-m",
        "pytest",
        "-x",
        "-q",
        "-p",
        "no:cacheprovider",
        "-o",
        f"pythonpath={worker} {os.path.join(REPO, 'python', 'tests')}",
        *tests,
    ]
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONHASHSEED": "0"}
    env.pop("PYTHONPATH", None)
    try:
        p = subprocess.run(cmd, cwd=REPO, capture_output=True, env=env, timeout=TIMEOUT, check=False)
    except subprocess.TimeoutExpired:
        return -1, "timeout"
    return p.returncode, p.stdout.decode("utf-8", "replace")[-600:]


def _outcome(code: int) -> str:
    # pytest: 0 all passed, 1 a test failed, 2 collection or usage error, -1 the time limit here
    return {0: "survived", 1: "killed", 2: "killed-at-import", -1: "killed-by-time-limit"}.get(code, "void")


def main(argv: list[str]) -> int:
    args = [a for a in argv if not a.startswith("--")]
    jobs = int(next((a.split("=", 1)[1] for a in argv if a.startswith("--jobs=")), "8"))
    only = next((a.split("=", 1)[1] for a in argv if a.startswith("--only=")), "")
    if len(args) != 1 and "--list" not in argv:
        print(__doc__, file=sys.stderr)
        return 64
    work: list[dict[str, object]] = []
    targets = []
    for path, tests in TARGETS.items():
        with open(os.path.join(REPO, path), encoding="utf-8") as fh:
            source = fh.read()
        found = [m for m in mutants_of(path, source) if only in f"{m['file']}:{m['function']}:{m['operator']}"]
        for m in found:
            m["tests"] = tests
        targets.append({"file": path, "sha512": hashlib.sha512(source.encode("utf-8")).hexdigest(), "tests": tests, "mutants": len(found)})
        work += found
    if "--list" in argv:
        for m in work:
            print(f"{m['file']}:{m['line']} {m['function']} {m['operator']}: {m['before']}  ->  {m['after']}")
        print(f"{len(work)} mutants")
        return 0
    with open(os.path.join(REPO, JUSTIFICATIONS), encoding="utf-8") as fh:
        justified = json.load(fh)["survivors"]
    scratch = tempfile.mkdtemp(prefix="gec-mutants-")
    workers: queue.Queue[str] = queue.Queue()
    for i in range(jobs):
        w = os.path.join(scratch, f"w{i}")
        shutil.copytree(os.path.join(REPO, PACKAGE), os.path.join(w, "walletwall_quantum"), ignore=shutil.ignore_patterns("__pycache__"))
        workers.put(w)

    def run(m: dict[str, object]) -> str:
        w = workers.get()
        rel = str(m["file"])[len("python/") :]
        target = os.path.join(w, *rel.split("/"))
        with open(os.path.join(REPO, str(m["file"])), encoding="utf-8") as fh:
            original = fh.read()
        try:
            with open(target, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(str(m["source"]))
            code, tail = _pytest(w, list(m["tests"]))  # type: ignore[call-overload]
        finally:
            with open(target, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(original)
            workers.put(w)
        m["tail"] = tail
        return _outcome(code)

    try:
        first = workers.get()
        baseline = {tuple(t): _pytest(first, t)[0] for t in (FIXTURES, REPOSITORY, FIXTURES + REPOSITORY)}
        workers.put(first)
        if any(code != 0 for code in baseline.values()):
            print("the tests do not pass on the unmutated code: nothing can be concluded", file=sys.stderr)
            return 1
        with concurrent.futures.ThreadPoolExecutor(max_workers=jobs) as pool:
            outcomes = list(pool.map(run, work))
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
    counts: dict[str, dict[str, int]] = {t["file"]: {} for t in targets}  # type: ignore[misc]
    survivors = []
    void = []
    for m, outcome in zip(work, outcomes, strict=True):
        per = counts[str(m["file"])]
        per[outcome] = per.get(outcome, 0) + 1
        row = {k: m[k] for k in ("file", "function", "operator", "context", "before", "after")}
        if outcome == "void":
            void.append({**row, "tail": m["tail"]})
        if outcome == "survived":
            reason = next((j["reason"] for j in justified if all(j.get(k) == row[k] for k in row)), None)
            survivors.append({**row, "justification": reason})
    for t in targets:
        t["outcomes"] = dict(sorted(counts[str(t["file"])].items()))
    result = {
        "schema": "walletwall.quantum-lab/gen2-evidence-continuity/mutation.v1",
        "operators": [
            "compare",
            "and-or",
            "drop-not",
            "negate-condition",
            "negate-filter",
            "any-all",
            "flip-boolean",
            "shift-integer",
            "misspell",
            "remove-statement",
        ],
        "baseline": "the tests pass on the unmutated modules",
        "targets": targets,
        "notMutated": NOT_MUTATED,
        "mutants": len(work),
        "killed": sum(1 for o in outcomes if o.startswith("killed")),
        "survived": len(survivors),
        "survivorsJustified": sum(1 for s in survivors if s["justification"]),
        "survivorsNotJustified": sum(1 for s in survivors if not s["justification"]),
        "void": void,
        "survivors": survivors,
    }
    with open(args[0], "w", encoding="ascii", newline="\n") as fh:
        fh.write(_record_text(result))
    print(
        f"{result['mutants']} mutants: {result['killed']} killed, {result['survived']} survived ({result['survivorsNotJustified']} not justified), {len(void)} void"
    )
    for s in survivors:
        if not s["justification"]:
            print(f"SURVIVED {s['file']} {s['function']} {s['operator']}: {s['before']}  ->  {s['after']}")
    return 0 if not result["survivorsNotJustified"] and not void else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
