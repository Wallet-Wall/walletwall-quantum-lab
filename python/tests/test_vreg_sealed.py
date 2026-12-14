"""Verifier regression 01: the sealed evidence package.

These tests read the committed package (evidence/verifier-regression-01). The package must pass the lab's evidence
check; its inputs must be the committed suite, register, controls, classifications and pin lock; the comparison must
be exactly what the committed code computes again from the sealed records and the sealed baseline; the harness must
have reproduced the baseline; every defective control must have been detected against its own base build; the tables
must be the rendering of the package; the record must quote the identity and the producing commit; a later run must be
comparable with this package as its baseline; its records, altered, must fail the replay gates in the Python
comparison and in the Node.js recount alike; and a fixture added after the run must be evaluated against it without
changing it. Kept apart from test_vreg.py because the mutation controls copy the repository without this package.
"""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
from collections.abc import Callable
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from walletwall_quantum import evidence
from walletwall_quantum.vreg import __main__ as vreg_cli
from walletwall_quantum.vreg import baseline, compare, register
from walletwall_quantum.vreg.records import record_text

REPO = Path(os.path.abspath(os.path.join(os.path.dirname(__file__), os.pardir, os.pardir)))
SEALED = REPO / "evidence" / "verifier-regression-01"
RESULTS = REPO / "research" / "verifier-regression-01-results.md"
RECORD = REPO / "research" / "VERIFIER-REGRESSION-01.md"
VR = REPO / "experiments" / "vr01"
EVM_RECORDS = ("environment", "observations", "keys", "binding", "boundary", "controls")


def load(*parts: str) -> Any:
    return json.loads(Path(SEALED, *parts).read_text(encoding="ascii"))


def sha512(path: Path) -> str:
    return hashlib.sha512(path.read_bytes()).hexdigest()


def report_tool() -> ModuleType:
    spec = importlib.util.spec_from_file_location("vreg_report", REPO / "tools" / "vreg_report.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_package_passes_its_check_and_its_inputs_are_the_committed_files() -> None:
    rep = evidence.check(str(SEALED))
    assert evidence.passed(rep), rep["findings"]
    for name in ("suite.json", "fixtures-v1.json", "controls.json", "diversity.json"):
        assert (SEALED / "inputs" / name).read_bytes() == (VR / name).read_bytes(), name
    assert (SEALED / "inputs" / "vreg-upstream.lock.json").read_bytes() == (REPO / "evm" / "vreg-upstream.lock.json").read_bytes()
    env = load("records", "evm", "environment.json")
    assert env["suiteSha512"] == sha512(VR / "suite.json")
    assert env["controlsSha512"] == sha512(VR / "controls.json")
    assert env["pins"]["lockSha512"] == sha512(REPO / "evm" / "vreg-upstream.lock.json")


def test_the_comparison_is_recomputed_exactly_from_the_sealed_records() -> None:
    suite = load("inputs", "suite.json")
    base = baseline.load(REPO, suite)
    run = {name: load("records", "evm", f"{name}.json") for name in EVM_RECORDS}
    digests = {"suite": sha512(SEALED / "inputs" / "suite.json")}
    for name in EVM_RECORDS:
        digests[f"{name}Sha512"] = sha512(SEALED / "records" / "evm" / f"{name}.json")
    digests["casesSha512"] = run["environment"]["casesSha512"]
    digests["controls"] = sha512(SEALED / "inputs" / "controls.json")
    digests["lock"] = sha512(REPO / "evm" / "vreg-upstream.lock.json")
    reg_path = SEALED / "inputs" / "fixtures-v1.json"
    again = compare.compare_run(suite, base, run, register.load(reg_path), sha512(reg_path), digests, load("inputs", "controls.json"))
    assert record_text(again) == (SEALED / "records" / "comparison.json").read_text(encoding="ascii")
    # the register the comparison names is the committed version 1, byte for byte
    assert again["register"]["sha512"] == sha512(VR / "fixtures-v1.json")


def test_the_harness_reproduced_the_baseline_and_every_control_was_detected() -> None:
    cmp = load("records", "comparison.json")
    assert cmp["summary"]["replayExact"] is True
    assert cmp["harness"]["forwarderRuntimeEqual"] is True
    assert cmp["missingPhases"] == []
    for sid, r in cmp["replay"].items():
        assert r["exact"] and r["runtimeEqual"] and r["forwarderEqual"] and not r["caseMismatches"] and not r["bindingMismatches"], sid
        assert r["keysExpected"] == r["keys"] != "0", sid
        assert not r["keysMissing"] and not r["keysUnexpected"] and not r["keysDuplicate"] and not r["keyMismatches"], sid
    assert cmp["controls"] and all(c["executed"] and c["ok"] for c in cmp["controls"].values())
    assert {c["targets"] for c in cmp["controls"].values()} == {
        "FALSE_ACCEPTANCE",
        "FALSE_REJECTION",
        "INTERFACE_REFUSAL",
        "UNSUPPORTED_INPUT",
        "NO_VERDICT",
        "HARNESS_INDUCED_FAILURE",
        "RESOURCE_COST_REGRESSION",
        "KEY_BINDING_CHANGE",
    }
    for sid, c in cmp["candidates"].items():
        flagged = any(c["regressions"].values()) or any(c.get("againstPrevious", {}).get("regressions", {}).values())
        assert c["verdict"] == ("REGRESSION_DETECTED" if flagged else "NO_REGRESSION_DETECTED"), sid
        assert c["referenceReproduced"] is True
        assert c["boundary"]["cases"] and all(int(x["stipends"]) > 0 for x in c["boundary"]["cases"]), sid
        assert all(f["status"] in register.STATUSES for f in c["fixtures"].values()), sid


def test_the_tables_are_the_rendering_of_the_package() -> None:
    assert report_tool().render(SEALED) == RESULTS.read_text(encoding="ascii")


def test_the_record_quotes_the_identity_and_the_producing_commit() -> None:
    ident = (SEALED / "MANIFEST.wwip.identity.txt").read_text(encoding="ascii").split()[0]
    text = RECORD.read_text(encoding="ascii")
    assert ident in text
    assert load("verification", "reproduction.json")["producedFrom"] in text


def test_the_sealed_package_can_be_the_next_runs_baseline() -> None:
    ident = (SEALED / "MANIFEST.wwip.identity.txt").read_text(encoding="ascii").split()[0]
    inner = load("inputs", "suite.json")
    nxt = {"baseline": {"package": "evidence/verifier-regression-01", "identity": ident}}
    b = baseline.load(REPO, nxt)
    first = baseline.load(REPO, inner)
    assert len(b.cases) == len(first.cases)
    for s in inner["subjects"]:
        served = [c for c in b.cases.values() if c["parameterSet"] == s["parameterSet"]]
        assert all(b.outcome(c["id"], s["id"]) is not None for c in served), s["id"]
        assert b.derived_row("BX-VALID", s["parameterSet"], s["id"]) is not None, s["id"]
    # the earlier sealed answers and the off-chain opinions stay beside the regression run's
    for cid, row in first.verdicts.items():
        assert b.verdicts[cid].get("noble") == row.get("noble"), cid
        for e, o in row["entries"].items():
            assert b.verdicts[cid]["entries"][e] == o, (cid, e)


def test_a_later_run_is_compared_with_this_package_as_its_baseline() -> None:
    """The newest builds of this run, run again (here: their sealed records relabelled), as the next suite's baseline
    replay and candidate: the replay rule holds through the chain and nothing is flagged."""
    ident = (SEALED / "MANIFEST.wwip.identity.txt").read_text(encoding="ascii").split()[0]
    inner = load("inputs", "suite.json")
    newest = [s for s in inner["subjects"] if s.get("previous")]
    assert newest
    subjects: list[dict[str, Any]] = []
    rename: dict[str, list[str]] = {}
    for s in newest:
        rep = {k: v for k, v in s.items() if k != "previous"} | {"id": s["id"] + "/replay", "role": "baseline-replay", "lineage": s["id"]}
        cand = {k: v for k, v in s.items() if k != "previous"} | {"id": s["id"] + "/again", "role": "candidate", "lineage": s["id"]}
        subjects += [rep, cand]
        rename[s["id"]] = [rep["id"], cand["id"]]
    suite = {
        **{k: inner[k] for k in ("schema", "family", "comparison", "boundary")},
        "id": "chain-test",
        "baseline": {"package": "evidence/verifier-regression-01", "identity": ident, "lineages": [s["id"] for s in newest]},
        "subjects": subjects,
    }
    env = load("records", "evm", "environment.json")
    deps = {d["id"]: d for d in env["deployments"]}
    obs = load("records", "evm", "observations.json")["subjects"]
    run_env = {
        **env,
        "suiteSha512": "chain",
        "deployments": [deps["harness-forward"], *({**deps[old], "id": new} for old, news in rename.items() for new in news)],
    }
    run = {
        "environment": run_env,
        "observations": {"subjects": {new: obs[old] for old, news in rename.items() for new in news}},
        "binding": {
            "rows": [
                {**r, "subject": new}
                for r in load("records", "evm", "binding.json")["rows"]
                if r["subject"] in rename
                for new in rename[r["subject"]]
            ]
        },
        "keys": load("records", "evm", "keys.json"),
        "boundary": {
            "sweeps": [
                {**w, "subject": new}
                for w in load("records", "evm", "boundary.json")["sweeps"]
                if w["subject"] in rename
                for new in rename[w["subject"]]
            ]
        },
        "controls": {"controls": []},
    }
    base = baseline.load(REPO, suite)
    reg_path = SEALED / "inputs" / "fixtures-v1.json"
    out = compare.compare_run(
        suite, base, run, register.load(reg_path), sha512(reg_path), {"suite": "chain", "casesSha512": env["casesSha512"]}
    )
    assert out["summary"]["replayExact"] is True, {
        k: (len(v["caseMismatches"]), v["bindingMismatches"], v["keyMismatches"]) for k, v in out["replay"].items()
    }
    for sid, c in out["candidates"].items():
        assert c["verdict"] == "NO_REGRESSION_DETECTED", (sid, c["detected"])
        assert c["cost"]["valid"]["ratio"]["median"] == "1.0000"
        assert all(f["status"] in ("held", "not-applicable") for f in c["fixtures"].values()), sid
        assert "noble" in c["differential"]


def _sealed_digests() -> dict[str, str]:
    run_env = load("records", "evm", "environment.json")
    digests = {"suite": sha512(SEALED / "inputs" / "suite.json"), "casesSha512": run_env["casesSha512"]}
    for name in EVM_RECORDS:
        digests[f"{name}Sha512"] = sha512(SEALED / "records" / "evm" / f"{name}.json")
    digests["controls"] = sha512(SEALED / "inputs" / "controls.json")
    digests["lock"] = sha512(REPO / "evm" / "vreg-upstream.lock.json")
    return digests


def test_a_chained_baseline_whose_own_replay_was_not_exact_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    copy = tmp_path / "evidence" / "verifier-regression-01"
    shutil.copytree(SEALED, copy)
    cmp = json.loads((copy / "records" / "comparison.json").read_text(encoding="ascii"))
    cmp["summary"]["replayExact"] = False
    (copy / "records" / "comparison.json").write_text(json.dumps(cmp), encoding="ascii")
    shutil.copytree(REPO / "evidence" / "evm-mldsa-conformance-01", tmp_path / "evidence" / "evm-mldsa-conformance-01")
    ident = (SEALED / "MANIFEST.wwip.identity.txt").read_text(encoding="ascii").split()[0]
    passed = evidence.check(str(SEALED))
    real_check = evidence.check
    # the file check would fail first; pretend it passed for the altered copy, to reach the rule under test
    monkeypatch.setattr(baseline.evidence, "check", lambda root: passed if root.endswith("verifier-regression-01") else real_check(root))
    with pytest.raises(baseline.BaselineError, match="did not reproduce its own baseline"):
        baseline.load(tmp_path, {"baseline": {"package": "evidence/verifier-regression-01", "identity": ident}})


def test_a_chained_baseline_that_records_a_key_twice_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    chained = tmp_path / "evidence" / "verifier-regression-01"
    shutil.copytree(SEALED, chained)
    keys = json.loads((chained / "records" / "evm" / "keys.json").read_text(encoding="ascii"))
    keys["keys"].append(dict(keys["keys"][0]))
    (chained / "records" / "evm" / "keys.json").write_text(json.dumps(keys), encoding="ascii")
    shutil.copytree(REPO / "evidence" / "evm-mldsa-conformance-01", tmp_path / "evidence" / "evm-mldsa-conformance-01")
    ident = (SEALED / "MANIFEST.wwip.identity.txt").read_text(encoding="ascii").split()[0]
    passed = evidence.check(str(SEALED))
    real_check = evidence.check
    # the file check would fail first; pretend it passed for the altered copy, to reach the rule under test
    monkeypatch.setattr(baseline.evidence, "check", lambda root: passed if root.endswith("verifier-regression-01") else real_check(root))
    with pytest.raises(baseline.BaselineError, match="two key records"):
        baseline.load(tmp_path, {"baseline": {"package": "evidence/verifier-regression-01", "identity": ident}})


def test_a_later_run_with_an_incomplete_inventory_of_this_package_is_not_exact() -> None:
    """The replay gates through a chained baseline: this package as the baseline, its newest builds replayed with one key
    record missing, another runtime, or another forwarding probe."""
    ident = (SEALED / "MANIFEST.wwip.identity.txt").read_text(encoding="ascii").split()[0]
    inner = load("inputs", "suite.json")
    newest = [s for s in inner["subjects"] if s.get("previous")]
    subjects = []
    for s in newest:
        plain = {k: v for k, v in s.items() if k != "previous"}
        subjects += [
            plain | {"id": s["id"] + "/replay", "role": "baseline-replay", "lineage": s["id"]},
            plain | {"id": s["id"] + "/again", "role": "candidate", "lineage": s["id"]},
        ]
    suite = {
        **{k: inner[k] for k in ("schema", "family", "comparison", "boundary")},
        "id": "chain-test",
        "baseline": {"package": "evidence/verifier-regression-01", "identity": ident, "lineages": [s["id"] for s in newest]},
        "subjects": subjects,
    }
    env = load("records", "evm", "environment.json")
    deps = {d["id"]: d for d in env["deployments"]}
    names = {s["id"]: [s["id"] + "/replay", s["id"] + "/again"] for s in newest}
    first = newest[0]

    def run_with(change: Callable[[dict[str, Any]], None]) -> dict[str, Any]:
        run = {
            "environment": {
                **env,
                "suiteSha512": "chain",
                "deployments": [dict(deps["harness-forward"]), *({**deps[o], "id": n} for o, ns in names.items() for n in ns)],
            },
            "observations": {
                "subjects": {n: load("records", "evm", "observations.json")["subjects"][o] for o, ns in names.items() for n in ns}
            },
            "binding": {
                "rows": [
                    {**r, "subject": n}
                    for r in load("records", "evm", "binding.json")["rows"]
                    if r["subject"] in names
                    for n in names[r["subject"]]
                ]
            },
            "keys": copy.deepcopy(load("records", "evm", "keys.json")),
            "boundary": {
                "sweeps": [
                    {**w, "subject": n}
                    for w in load("records", "evm", "boundary.json")["sweeps"]
                    if w["subject"] in names
                    for n in names[w["subject"]]
                ]
            },
            "controls": {"controls": []},
        }
        change(run)
        return run

    def missing_key(run: dict[str, Any]) -> None:
        run["keys"]["keys"].remove(next(k for k in run["keys"]["keys"] if k["commit"] == first["commit"] and k["js"] == first["js"]))

    def other_runtime(run: dict[str, Any]) -> None:
        next(d for d in run["environment"]["deployments"] if d["id"] == first["id"] + "/replay")["runtimeSha512"] = "0" * 128

    def other_forwarder(run: dict[str, Any]) -> None:
        next(d for d in run["environment"]["deployments"] if d["id"] == "harness-forward")["runtimeSha512"] = "0" * 128

    base = baseline.load(REPO, suite)
    reg_path = SEALED / "inputs" / "fixtures-v1.json"
    for change, all_lineages in ((missing_key, False), (other_runtime, False), (other_forwarder, True)):
        out = compare.compare_run(
            suite, base, run_with(change), register.load(reg_path), sha512(reg_path), {"suite": "chain", "casesSha512": env["casesSha512"]}
        )
        for s in newest:
            hit = all_lineages or s["id"] == first["id"]
            assert out["replay"][s["id"] + "/replay"]["exact"] is (not hit), (change.__name__, s["id"])
            assert out["candidates"][s["id"] + "/again"]["verdict"] == ("REGRESSION_DETECTED" if hit else "NO_REGRESSION_DETECTED"), (
                change.__name__,
                s["id"],
            )


# ----- the sealed run's own records, altered, through both implementations


@pytest.fixture(scope="module")
def node() -> str:
    exe = os.environ.get("WWQL_NODE") or shutil.which("node")
    if exe is None:
        if os.environ.get("WWQL_REQUIRED") == "1":
            pytest.fail("Node.js not found (set WWQL_NODE): the independent recount cannot run")
        pytest.skip("Node.js not found (set WWQL_NODE): the independent recount needs it")
    return exe


def _alter_record(pkg: Path, name: str, change: Callable[[dict[str, Any]], None]) -> None:
    path = pkg / "records" / "evm" / f"{name}.json"
    record = json.loads(path.read_text(encoding="ascii"))
    change(record)
    path.write_text(record_text(record), encoding="ascii", newline="\n")


REPLAY_65 = "zknox-65-calldata@d46aa700"


def _sealed_alterations() -> list[tuple[str, str, Callable[[dict[str, Any]], None], bool]]:
    rep = next(s for s in load("inputs", "suite.json")["subjects"] if s["id"] == REPLAY_65)

    def own(record: dict[str, Any]) -> list[dict[str, Any]]:
        return [k for k in record["keys"] if k["commit"] == rep["commit"] and k["js"] == rep["js"]]

    def deployment(record: dict[str, Any], sid: str) -> dict[str, Any]:
        return next(d for d in record["deployments"] if d["id"] == sid)  # type: ignore[no-any-return]

    return [
        (
            "the runtime bytes of the replayed build are not the sealed ones",
            "environment",
            lambda e: deployment(e, REPLAY_65).update(runtimeSha512="0" * 128),
            False,
        ),
        (
            "the forwarding probe is not the sealed one",
            "environment",
            lambda e: deployment(e, "harness-forward").update(runtimeSha512="0" * 128),
            True,
        ),
        ("a key of the baseline is missing", "keys", lambda k: k["keys"].remove(own(k)[0]), False),
        (
            "a key the baseline does not hold is recorded",
            "keys",
            lambda k: k["keys"].append({"commit": rep["commit"], "js": rep["js"], "pkSha512": "f" * 128, "prepared": False}),
            False,
        ),
        ("a key is recorded twice", "keys", lambda k: k["keys"].append(dict(own(k)[0])), False),
    ]


@pytest.mark.parametrize("index", range(5), ids=["runtime", "forwarding-probe", "key-missing", "key-unexpected", "key-twice"])
def test_the_sealed_records_altered_fail_the_replay_gates_in_both_implementations(node: str, tmp_path: Path, index: int) -> None:
    """The sealed run's records are altered in a copy; the Python comparison is computed again from the altered records
    with the command the pipeline uses, and the Node.js recount reads the same altered records: each concludes that the
    replay is not exact and that no candidate of the lineage passes, and they agree on every field."""
    what, name, change, every_lineage = _sealed_alterations()[index]
    pkg = tmp_path / "pkg"
    shutil.copytree(SEALED, pkg)
    (pkg / "SHA512SUMS").unlink()
    _alter_record(pkg, name, change)
    assert (
        vreg_cli.main(
            [
                "compare",
                "--suite",
                str(VR / "suite.json"),
                "--run",
                str(pkg / "records" / "evm"),
                "--out",
                str(pkg / "records" / "comparison.json"),
            ]
        )
        == 0
    )
    cmp = json.loads((pkg / "records" / "comparison.json").read_text(encoding="ascii"))
    p = subprocess.run(
        [node, str(REPO / "evm" / "tools" / "vreg_verify.mjs"), str(pkg), str(REPO / "evidence" / "evm-mldsa-conformance-01")],
        capture_output=True,
        text=True,
        timeout=600,
        check=False,
    )
    lines = p.stdout.strip().splitlines()
    own = json.loads(next(line for line in lines if line.startswith("recount ")).removeprefix("recount "))
    assert p.returncode == 0 and lines[-1].endswith(" checks, 0 mismatches"), (what, lines[-1], p.stderr[:2000])
    suite = load("inputs", "suite.json")
    for s in suite["subjects"]:
        hit = every_lineage or s["parameterSet"] == "ML-DSA-65"
        if s["role"] == "baseline-replay":
            assert cmp["replay"][s["id"]]["exact"] is (not hit) and own["replayExact"][s["id"]] is (not hit), (what, s["id"])
        else:
            verdict = "REGRESSION_DETECTED" if hit else "NO_REGRESSION_DETECTED"
            assert cmp["candidates"][s["id"]]["verdict"] == own["verdicts"][s["id"]] == verdict, (what, s["id"])


def test_a_fixture_added_later_is_evaluated_against_the_sealed_run_without_changing_it(tmp_path: Path) -> None:
    before = evidence.check(str(SEALED))
    v1 = tmp_path / "fixtures-v1.json"
    shutil.copy(VR / "fixtures-v1.json", v1)
    doc = json.loads(v1.read_text(encoding="ascii"))
    doc["version"] = "2"
    doc["previous"] = {"file": "experiments/vr01/fixtures-v1.json", "sha512": sha512(v1)}
    new_battery = {
        "id": "VRF-0014",
        "addedIn": "2",
        "family": "ML-DSA",
        "class": "hints in reverse order (an example of a fixture added after a run)",
        "basis": "normative: FIPS 204 Algorithm 21",
        "source": {"kind": "lab", "ref": "test", "url": "https://example.invalid/"},
        "select": {"battery": "wycheproof", "labelIn": ["signature with hints in reverse order"]},
        "expect": "not-accepted",
    }
    new_binding = {
        **new_battery,
        "id": "VRF-0015",
        "select": {"binding": ["BX-NOT-RUN"]},
        "class": "an input the sealed run did not execute",
    }
    doc["fixtures"] += [new_battery, new_binding]
    v2 = tmp_path / "fixtures-v2.json"
    v2.write_text(json.dumps(doc, indent=1) + "\n", encoding="ascii")
    assert len(register.verify_chain([v1, v2])) == 2
    suite = load("inputs", "suite.json")
    base = baseline.load(REPO, suite)
    obs = load("records", "evm", "observations.json")["subjects"]
    for s in suite["subjects"]:
        if s["role"] != "candidate":
            continue
        rows = {r["id"]: r["outcome"] for r in obs[s["id"]]}
        ids = [c for c in register.select_cases(new_battery, base.cases) if base.cases[c]["parameterSet"] == s["parameterSet"]]
        assert register.evaluate(new_battery, rows, {i: base.cases[i]["expected"] for i in ids})["status"] == "held"
    # the whole comparison of the sealed run, with version 2: the battery fixture is held on the sealed records, the
    # binding input no build ran is not-executed (and a harness-induced failure), and a fixture whose cases a later
    # battery adds names nothing in this run: not-applicable, never held
    absent = {**new_battery, "id": "VRF-0016", "select": {"battery": "wycheproof", "labelIn": ["a label no sealed case has"]}}
    doc["fixtures"] = [*doc["fixtures"], absent]
    v2.write_text(json.dumps(doc, indent=1) + "\n", encoding="ascii")
    assert len(register.verify_chain([v1, v2])) == 2
    run = {name: load("records", "evm", f"{name}.json") for name in EVM_RECORDS}
    out = compare.compare_run(suite, base, run, register.load(v2), sha512(v2), _sealed_digests(), load("inputs", "controls.json"))
    for sid, c in out["candidates"].items():
        assert c["fixtures"]["VRF-0014"]["status"] == "held", sid
        assert (
            c["fixtures"]["VRF-0015"]["status"] == "not-executed" and "fixture:VRF-0015" in c["regressions"]["HARNESS_INDUCED_FAILURE"]
        ), sid
        assert c["fixtures"]["VRF-0016"]["status"] == "not-applicable", sid
        assert c["verdict"] == "REGRESSION_DETECTED", sid
    after = evidence.check(str(SEALED))
    assert after["identity"] == before["identity"] and evidence.passed(after)


# ------------------------------------------------------------------------------------------------ the record in context


def _n(value: int | str) -> str:
    return f"{int(value):,}"


def _record_text() -> str:
    return " ".join(RECORD.read_text(encoding="ascii").split())


def _invalid_groups(sid: str, lineage: str) -> dict[str, list[tuple[str, str, str]]]:
    """The invalid inputs of one candidate against the sealed baseline: dearer, equal, cheaper (same outcome, both measured)
    and unmeasured, each with the candidate's outcome and detail."""
    base = baseline.load(REPO, load("inputs", "suite.json"))
    groups: dict[str, list[tuple[str, str, str]]] = {"dearer": [], "equal": [], "cheaper": [], "unmeasured": [], "other": []}
    for r in load("records", "evm", "observations.json")["subjects"][sid]:
        if base.cases[r["id"]]["expected"] != "invalid":
            continue
        ref = base.outcome(r["id"], lineage)
        assert ref is not None
        if r["outcome"] == "KEY_REFUSED" and ref["outcome"] == "KEY_REFUSED":
            groups["unmeasured"].append((r["id"], r["outcome"], r.get("detail", "")))
        elif r["outcome"] != ref["outcome"] or r["outcome"] not in compare.MEASURED:
            groups["other"].append((r["id"], r["outcome"], r.get("detail", "")))
        else:
            d = int(r["gas"]) - int(ref["gas"])
            groups["dearer" if d > 0 else "equal" if d == 0 else "cheaper"].append((r["id"], r["outcome"], r.get("detail", "")))
    return groups


def _control_deltas(cid: str) -> dict[int, int]:
    """Gas of a control minus gas of its base build, per battery case with the same measured outcome: difference -> cases."""
    ctl = next(c for c in load("records", "evm", "controls.json")["controls"] if c["id"] == cid)
    base = {r["id"]: r for r in load("records", "evm", "observations.json")["subjects"][ctl["base"]]}
    out: dict[int, int] = {}
    for r in ctl["observations"]:
        b = base[r["id"]]
        if r["outcome"] == b["outcome"] and r["outcome"] in compare.MEASURED:
            d = int(r["gas"]) - int(b["gas"])
            out[d] = out.get(d, 0) + 1
    return out


def test_the_record_states_each_package_figure_in_its_context() -> None:
    """Each figure the record takes from this package is rebuilt here from the sealed records, inside the sentence that
    gives it its meaning, and that sentence must be in the record; the claims the sentence makes about every build are
    checked on every build. Figures read from cited sources are not in the package and are not checked here."""
    text = _record_text()
    cmp = load("records", "comparison.json")
    cand, rep, ctl = cmp["candidates"], cmp["replay"], cmp["controls"]
    a65, b65, a87, b87 = "zknox-dot-65@54903085", "zknox-dot-65@3c8a728c", "zknox-dot-87@54903085", "zknox-dot-87@3c8a728c"
    r65, r87 = rep["zknox-65-calldata@d46aa700"], rep["zknox-87-calldata@d46aa700"]
    phrases: list[str] = []

    # 4.1 the replay
    sealed_base = baseline.load(REPO, load("inputs", "suite.json"))
    prepared: dict[str, int] = {}
    refused: dict[str, int] = {}
    for r in (r65, r87):
        assert r["exact"] and r["runtimeEqual"] and r["forwarderEqual"] and not r["caseMismatches"] and not r["bindingMismatches"]
        assert not r["keysMissing"] and not r["keysUnexpected"] and not r["keysDuplicate"] and not r["keyMismatches"]
        inventory = sealed_base.key_inventory(r["lineage"])
        assert r["keysExpected"] == r["keys"] == str(len(inventory))
        prepared[r["lineage"]] = sum(1 for is_prepared, _ in inventory.values() if is_prepared)
        refused[r["lineage"]] = len(inventory) - prepared[r["lineage"]]
    assert cmp["harness"]["forwarderRuntimeEqual"] is True
    assert refused[r65["lineage"]] == refused[r87["lineage"]]
    phrases += [
        f"the sealed outcome and gas on all {r65['cases']} ML-DSA-65 and {r87['cases']} ML-DSA-87 cases and on the eight binding inputs the baseline holds",
        f"the baseline's complete key inventory, {r65['keysExpected']} and {r87['keysExpected']} keys ({prepared[r65['lineage']]} and "
        f"{prepared[r87['lineage']]} prepared with the sealed key argument bytes, {refused[r65['lineage']]} each refused by the vendor's key "
        "preparation as in the baseline), with none missing, unexpected or recorded twice",
        "deployed the sealed runtime bytes; and were read through a forwarding probe whose runtime bytes are the sealed ones",
    ]
    assert len(compare.BINDING_IDS_SEALED) == 8

    # 4.2 classes, verdicts, fixtures, differential
    for sid in (a65, b65):
        assert cand[sid]["classes"] == cand[a65]["classes"]
    for sid in (a87, b87):
        assert cand[sid]["classes"] == cand[a87]["classes"]
    k65, k87 = cand[a65]["classes"], cand[a87]["classes"]
    phrases += [
        f"Each ML-DSA-65 build accepted the {k65['accepted-valid']} valid cases and rejected {k65['rejected-invalid']} and refused {k65['refused-invalid']} invalid ones",
        f"each ML-DSA-87 build accepted {k87['accepted-valid']} and rejected {k87['rejected-invalid']} and refused {k87['refused-invalid']}",
    ]
    for sid, c in cand.items():
        assert c["verdict"] == "NO_REGRESSION_DETECTED" and not c["detected"] and not c["levelChanges"], sid
        assert not c.get("againstPrevious", {}).get("detected", []), sid
        assert {f["status"] for f in c["fixtures"].values()} == {"held"}, sid
        assert all(d["disagree"] == "0" for d in c["differential"].values()), sid
    skale = {sid: {k: d["agree"] for k, d in c["differential"].items() if k.startswith("sealed:skale")} for sid, c in cand.items()}
    assert skale[a65]["sealed:skale-verifier-full"] == skale[a65]["sealed:skale-verifier-registered"]
    assert skale[a87]["sealed:skale-verifier-full"] == skale[a87]["sealed:skale-verifier-registered"]
    # the cases a comparator did not answer or refuse are, by the sealed baseline, inputs it cannot take or out of gas
    base = baseline.load(REPO, load("inputs", "suite.json"))
    left: dict[tuple[str, str], set[str]] = {}
    for cid, row in base.verdicts.items():
        for e in ("skale-verifier-full", "skale-verifier-registered", "skale-library-full"):
            o = row["entries"].get(e)
            if o is not None and o["outcome"] not in ("ACCEPT", "REJECT", "REVERT", "KEY_REFUSED"):
                left.setdefault((e, base.cases[cid]["parameterSet"]), set()).add(o["outcome"])
                if o["outcome"] == "NOT_EXPRESSIBLE":
                    assert int(base.cases[cid]["ctxBytes"]) > 0, cid  # an input with a context
    assert left[("skale-verifier-full", "ML-DSA-65")] == {"NOT_EXPRESSIBLE"} and left[("skale-verifier-full", "ML-DSA-87")] == {
        "NOT_EXPRESSIBLE"
    }
    assert left[("skale-verifier-registered", "ML-DSA-65")] == {"NOT_EXPRESSIBLE"} and left[("skale-library-full", "ML-DSA-87")] == {
        "NO_VERDICT"
    }
    assert ("skale-library-full", "ML-DSA-65") not in left
    phrases += [
        f"two SKALE entries did so on {skale[a65]['sealed:skale-verifier-full']} of the {r65['cases']} ML-DSA-65 cases and "
        f"{skale[a87]['sealed:skale-verifier-full']} of the {r87['cases']} ML-DSA-87 cases, the rest being inputs with a context they cannot take",
        f"a third on {skale[a87]['sealed:skale-library-full']} of the ML-DSA-87 cases, running out of gas on the other "
        f"{int(r87['cases']) - int(skale[a87]['sealed:skale-library-full'])}",
    ]

    # 4.3 cost
    v = {sid: cand[sid]["cost"]["valid"] for sid in cand}
    assert v[a65]["referenceGas"] == v[b65]["referenceGas"] and v[a87]["referenceGas"] == v[b87]["referenceGas"]
    phrases += [
        f"the ML-DSA-65 builds used a median of {v[a65]['ratio']['median']} (54903085) and {v[b65]['ratio']['median']} (3c8a728c) of the baseline's gas",
        f"the ML-DSA-87 builds {v[a87]['ratio']['median']} and {v[b87]['ratio']['median']}",
        f"fell from {_n(v[a65]['referenceGas']['mean'])} to {_n(v[a65]['candidateGas']['mean'])} and {_n(v[b65]['candidateGas']['mean'])}",
        f"from {_n(v[a87]['referenceGas']['mean'])} to {_n(v[a87]['candidateGas']['mean'])} and {_n(v[b87]['candidateGas']['mean'])}",
        f"3c8a728c used a median of {cand[b65]['againstPrevious']['cost']['valid']['ratio']['median']} (ML-DSA-65) and "
        f"{cand[b87]['againstPrevious']['cost']['valid']['ratio']['median']} (ML-DSA-87)",
    ]
    p65, p87 = cand[b65]["againstPrevious"]["cost"]["invalid"], cand[b87]["againstPrevious"]["cost"]["invalid"]
    assert p65["increased"] == "0"
    phrases.append(f"no ML-DSA-65 input and {p87['increased']} ML-DSA-87 inputs cost more, by at most {p87['largestIncrease']} gas")
    groups = {sid: _invalid_groups(sid, cand[sid]["lineage"]) for sid in cand}
    for sid, g in groups.items():
        assert not g["other"], sid
        assert {o for _, o, _ in g["dearer"]} == {"REJECT"}, sid
        assert {o for _, o, _ in g["equal"]} == {"REVERT"} and {d for _, _, d in g["equal"]} <= {
            "InvalidSignatureLength",
            "ContextTooLong",
        }, sid
        inv = cand[sid]["cost"]["invalid"]
        assert len(g["dearer"]) == int(inv["increased"]) and len(g["equal"]) == int(inv["unchanged"]), sid
    for key in ("dearer", "equal", "unmeasured"):
        assert len({len(g[key]) for g in groups.values()}) == 1, key
    largest = sorted(int(cand[sid]["cost"]["invalid"]["largestIncrease"]) for sid in cand)
    phrases.append(
        f"{len(groups[a65]['dearer'])} rejections cost up to {largest[0]} to {largest[-1]} gas more, {len(groups[a65]['equal'])} inputs refused at the "
        f"signature-length or context-length check cost exactly the same, {len(groups[a65]['cheaper'])} (ML-DSA-65) or "
        f"{len(groups[a87]['cheaper'])} (ML-DSA-87) cost less, and {len(groups[a65]['unmeasured'])} are keys the vendor's key preparation refused"
    )
    sizes = sorted(int(c["build"]["runtimeBytes"]) for c in cand.values())
    phrases.append(f"The deployed builds are {_n(sizes[0])} to {_n(sizes[-1])} bytes")
    assert all(c["keyArgument"]["equalToReplay"] for c in cand.values())

    # 4.5 the gas sweep
    sweeps = load("records", "evm", "boundary.json")["sweeps"]
    per = sorted(len(s["probes"]) for s in sweeps)
    reverts = [p for s in sweeps for p in s["probes"] if p["outcome"] == "REVERT"]
    assert {p["detail"] for p in reverts} == {"0x914d75c0"}
    builds = {s["subject"] for s in sweeps}
    assert len(builds) == 6 and all(sum(1 for s in sweeps if s["subject"] == b) == 4 for b in builds)
    phrases += [
        f"The {len(sweeps)} sweeps (four cases on each of six builds) tried {_n(sum(per))} stipends in all, {per[0]} to {per[-1]} per sweep",
        f"All {len(reverts)} reverts carry the vendor's `HelperCallFailed()` error",
    ]
    allb = {**cmp["replayBoundary"], **{sid: c["boundary"] for sid, c in cand.items()}}
    assert all(not b["wrong"] and not b["unreadable"] for b in allb.values())
    broken = {sid: b["nonMonotone"] for sid, b in allb.items() if b["nonMonotone"]}
    assert broken == {sid: ["W65-1", "W65-8"] for sid in ("zknox-65-calldata@d46aa700", a65, b65)}
    assert all(int(x["orderBreaks"]) <= 1 for b in allb.values() for x in b["cases"])
    phrases.append("On two ML-DSA-65 cases (W65-1 and W65-8), in each of the three ML-DSA-65 builds, the baseline's own included")

    # 5 the controls
    assert all(c["ok"] for c in ctl.values()) and cmp["summary"]["controlsDetected"] == f"{len(ctl)} of {len(ctl)}"
    cnt = {cid: c["counts"] for cid, c in ctl.items()}
    obs65 = {r["id"]: r for r in load("records", "evm", "observations.json")["subjects"][a65]}
    dc01 = next(c for c in load("records", "evm", "controls.json")["controls"] if c["id"] == "DC-01")
    dc01_obs = {r["id"]: r for r in dc01["observations"]}
    assert ctl["DC-01"]["examples"]["FALSE_ACCEPTANCE"] == ["W65-139"] and dc01_obs["W65-139"]["outcome"] == "ACCEPT"
    assert dc01_obs["W65-138"]["outcome"] == "REJECT" and int(dc01_obs["W65-138"]["gas"]) > int(obs65["W65-138"]["gas"])
    phrases.append(
        f"on {ctl['DC-01']['changedInputs']} changed inputs: Wycheproof's case with a coefficient exactly at the negative bound (W65-139)"
    )
    assert cnt["DC-01"] == {"FALSE_ACCEPTANCE": "1", "RESOURCE_COST_REGRESSION": "1"}
    d02, d05, d07, d08 = (_control_deltas(c) for c in ("DC-02", "DC-05", "DC-07", "DC-08"))
    assert set(d02) == {0, 1} and set(d05) == {0, 25} and set(d07) == {0, 162045} and set(d08) == {0, 839526}
    phrases += [
        f"{cnt['DC-02']['FALSE_REJECTION']} false rejections (the {k65['accepted-valid']} valid cases and the honest binding input) and {cnt['DC-02']['KEY_BINDING_CHANGE']} key-binding changes",
        f"the {d02[1]} other measured cases cost 1 gas more",
        f"{cnt['DC-03']['INTERFACE_REFUSAL']} interface refusals",
        f"the {cnt['DC-04']['UNSUPPORTED_INPUT']} inputs with a context",
        f"no verdict on those {cnt['DC-05']['NO_VERDICT']} cases; the {d05[25]} other measured cases that reach its check cost 25 gas more",
        f"harness-induced failure on all {cnt['DC-06']['HARNESS_INDUCED_FAILURE']} inputs",
        f"{_n(162045)} gas more on each of the {d07[162045]} cases that reach it and none on the {d07[0]} refused before it, a resource-cost regression on {cnt['DC-07']['RESOURCE_COST_REGRESSION']} inputs",
        f"only {ctl['DC-07']['countsAgainstBaseline']['RESOURCE_COST_REGRESSION']} inputs cross the tolerance",
        f"the {cnt['DC-08']['KEY_BINDING_CHANGE']} c + q binding inputs change from acceptance to refusal",
        f"the check adds {_n(839526)} gas to each of the {d08[839526]} cases that reach it (a collateral resource-cost regression on {cnt['DC-08']['RESOURCE_COST_REGRESSION']} inputs)",
    ]
    nc = load("verification", "negative-controls.json")
    assert nc["killedByIntendedTest"] == nc["mutants"]
    phrases.append(f"The framework's code has {nc['mutants']} mutation controls")

    # 7 and 9 the verification records
    independent = load("verification", "independent-verification.json")["result"]
    checks = independent.split(" checks")[0]
    assert independent == f"{checks} checks, 0 mismatches"
    runs = load("verification", "test-runs.json")
    skipped = sum(int(s["tests"]) for s in runs["skipped"])
    assert runs["summary"].startswith(f"{runs['passed']} passed, {skipped} skipped")
    timing = {s["step"]: int(s["milliseconds"]) for s in load("verification", "timings.json")["steps"]}
    phrases += [
        f"agreed on all {checks} of its checks",
        f"{runs['passed']} Python tests passed and {skipped} were skipped, each with its reason, and {runs['nodeSummary'].removesuffix(' passed')} Node.js tests passed",
        f"The two evidence runs of the runner took {_n(timing['evm-1'])} and {_n(timing['evm-2'])} ms",
        f"the steps of the pipeline before the package was built {_n(sum(timing.values()))} ms in all",
        f"the recount took {_n(timing['independent'])} ms",
        f"{_n(timing['compare-1'])} and {_n(timing['compare-2'])} ms in the two evidence runs",
    ]
    first = sum(len(p.read_bytes()) for p in (SEALED / "inputs" / "release-observation" / "first").glob("*.ls-remote.txt"))
    phrases.append(f"the output of its first live run is {_n(first)} bytes")

    missing = [p for p in phrases if p not in text]
    assert not missing, missing
