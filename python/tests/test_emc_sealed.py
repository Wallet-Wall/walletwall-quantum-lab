"""EVM ML-DSA conformance 01: the sealed evidence package.

These tests read the committed package (evidence/evm-mldsa-conformance-01). No executed case may have a wrong answer on
any verifier; the per-verifier table must be the one the verdicts give when it is computed again; the derived controls
must hold; the package's inputs must be the committed pin locks; the analysis must have read exactly the records beside
it; the generated tables must be the rendering of the package; and the research record must quote the package's
identity and its producing commit. Kept apart from test_emc.py because the mutation controls copy the repository
without this package.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
from collections import Counter
from pathlib import Path
from types import ModuleType
from typing import Any

from walletwall_quantum.emc import analysis

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), os.pardir, os.pardir))
SEALED = Path(REPO, "evidence", "evm-mldsa-conformance-01")
RESULTS = Path(REPO, "research", "evm-mldsa-conformance-01-results.md")
RECORD = Path(REPO, "research", "EVM-MLDSA-CONFORMANCE-01.md")


def load(*parts: str) -> Any:
    return json.loads(Path(SEALED, *parts).read_text(encoding="ascii"))


def sha512(path: Path) -> str:
    return hashlib.sha512(path.read_bytes()).hexdigest()


def report_tool() -> ModuleType:
    spec = importlib.util.spec_from_file_location("emc_report", os.path.join(REPO, "tools", "emc_report.py"))
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_inputs_are_the_committed_pins_and_the_analysis_read_the_records_beside_it() -> None:
    for name in ("emc-upstream.lock.json", "upstream.lock.json"):
        assert (SEALED / "inputs" / name).read_bytes() == Path(REPO, "evm", name).read_bytes()
    env = load("records", "evm", "environment.json")
    index = load("inputs", "cases-index.json")
    assert env["casesSha512"] == index["fullCasesSha512"]
    assert env["skalePins"]["lockSha512"] == sha512(Path(REPO, "evm", "emc-upstream.lock.json"))
    assert env["zknoxPins"]["lockSha512"] == sha512(Path(REPO, "evm", "upstream.lock.json"))
    a = load("records", "analysis.json")
    assert a["inputs"]["casesSha512"] == index["fullCasesSha512"]
    for name in ("environment", "keys", "verdicts", "derived"):
        assert a["inputs"][f"{name}Sha512"] == sha512(SEALED / "records" / "evm" / f"{name}.json")
    assert a["inputs"]["nativeRecordSha512"] == sha512(Path(REPO, "evidence", "crypto-resilience-01", "records", "wycheproof.json"))


def test_no_executed_case_has_a_wrong_answer_and_the_table_is_what_the_verdicts_give() -> None:
    a = load("records", "analysis.json")
    assert set(a["consistency"].values()) == {"0"}
    assert a["failures"] == []
    expected = {c["id"]: c["expected"] for c in load("inputs", "cases-index.json")["cases"]}
    verdicts = load("records", "evm", "verdicts.json")["verdicts"]
    assert sorted(v["id"] for v in verdicts) == sorted(expected)
    table: dict[str, Counter[str]] = {}
    for v in verdicts:
        for e, o in v["entries"].items():
            table.setdefault(e, Counter())[analysis.classify(expected[v["id"]], o["outcome"])] += 1
    for e, counts in table.items():
        assert {k: str(n) for k, n in counts.items()} == a["table"][e], e
        assert "false-accept" not in counts and "false-reject" not in counts


def test_the_derived_controls_hold_and_the_binding_properties_are_as_recorded() -> None:
    derived = load("records", "evm", "derived.json")["derived"]
    assert analysis._derived_controls(derived) == 0  # noqa: SLF001
    by = {(d["parameterSet"], d["entry"], d["id"]): d["outcome"] for d in derived}
    for ps, z in (("ML-DSA-65", "zknox-65-calldata"), ("ML-DSA-87", "zknox-87-calldata")):
        for entry in (z, "skale-library-precomputed"):
            # recorded properties of the interfaces: non-canonical key data and a substituted tr are accepted
            assert by[(ps, entry, "BX-A-PLUS-Q")] == by[(ps, entry, "BX-T1-PLUS-Q")] == by[(ps, entry, "BX-TR-SUBST")] == "ACCEPT"
        assert by[(ps, "skale-factory-ctx", "BX-PUBLISHED-A-SUBST")] == "REJECT"


def test_the_key_data_of_both_verifiers_equals_the_independent_expansion() -> None:
    s = load("records", "analysis.json")["keyData"]["summary"]
    assert s["computed"] == s["zknoxEqual"] == s["skaleEqual"] == s["skaleFactoryEqualsLibrary"]
    assert int(s["computed"]) > 0 and s["outOfRangeCoefficients"] == "0"
    assert s["wrongLengthRefusedByAll"] == s["refusedWrongLength"]


def test_the_reproduction_and_controls_are_complete() -> None:
    rep = load("verification", "reproduction.json")
    assert rep["allIdentical"] is True and len(rep["records"]) == 6
    nc = load("verification", "negative-controls.json")
    assert nc["mutants"] == nc["killedByIntendedTest"] and int(nc["mutants"]) >= 12
    assert all(r["verdict"] == "KILLED" for r in nc["results"])


def test_the_tables_are_the_rendering_of_the_package_and_the_record_names_it() -> None:
    assert RESULTS.read_text(encoding="ascii") == report_tool().render(str(SEALED))
    record = RECORD.read_text(encoding="ascii")
    identity = (SEALED / "MANIFEST.wwip.identity.txt").read_text(encoding="ascii").split()[0]
    assert identity in record and load("verification", "reproduction.json")["commit"] in record
    assert "MANIFEST_IDENTITY" not in record and "PRODUCING_COMMIT" not in record
