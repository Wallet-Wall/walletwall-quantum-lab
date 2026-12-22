"""Gen-2 guardian conformance 01: the sealed evidence package.

These tests read the committed package (evidence/gen2-guardian-conformance-01). The analysis must be what the current
code computes from the package's own records and the sealed baseline, and must hold in every respect; the cases must
be exactly the ones the plan calls for; the request must be as pinned; the first study must have been reproduced; the
generated tables must be the rendering of the package; the record must quote the identity and the producing commit;
and every figure in the record and the handoff must be a figure of the tables. Kept apart from test_g2v.py because the
mutation controls copy the repository without this package.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import re
import shutil
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from walletwall_quantum.g2v import analysis as an
from walletwall_quantum.g2v import cases as cs

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), os.pardir, os.pardir))
SEALED = Path(REPO, "evidence", "gen2-guardian-conformance-01")
FIRST = Path(REPO, "evidence", "gen2-verifier-conformance-01")
BASELINE = Path(REPO, "evidence", "evm-mldsa-conformance-01")
RESULTS = Path(REPO, "research", "gen2-guardian-conformance-01-results.md")
RECORD = Path(REPO, "research", "GEN2-GUARDIAN-CONFORMANCE-01.md")
HANDOFF = Path(REPO, "research", "gen2-guardian-conformance-01-handoff.md")


def load(*parts: str) -> Any:
    return json.loads(Path(SEALED, *parts).read_text(encoding="ascii"))


def sha512(path: Path) -> str:
    return hashlib.sha512(path.read_bytes()).hexdigest()


def report_tool() -> ModuleType:
    spec = importlib.util.spec_from_file_location("g2v_report", os.path.join(REPO, "tools", "g2v_report.py"))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def recomputed() -> dict[str, Any]:
    evm = {n: load("records", "evm", f"{n}.json") for n in ("environment", "verdicts", "battery")}
    base = {
        "verdicts": json.loads(Path(BASELINE, "records", "evm", "verdicts.json").read_text(encoding="ascii"))["verdicts"],
        "environment": json.loads(Path(BASELINE, "records", "evm", "environment.json").read_text(encoding="ascii")),
    }
    emc_cases = json.loads(Path(BASELINE, "inputs", "cases-index.json").read_text(encoding="ascii"))
    return an.analyze(
        load("inputs", "plan.json"),
        load("records", "world.json"),
        load("records", "cases-index.json"),
        load("records", "native.json"),
        evm,
        emc_cases,
        base,
    )


def test_the_sealed_analysis_is_what_the_code_computes_and_it_holds() -> None:
    sealed = load("records", "analysis.json")
    again = json.loads(an.record_text(recomputed()))
    assert {k: v for k, v in sealed.items() if k != "inputs"} == again
    assert sealed["id"] == "gen2-guardian-conformance-01"
    assert sealed["ok"]["all"] is True and all(v is True for v in sealed["ok"].values()) and len(sealed["ok"]) == 13
    s = sealed["conformance"]["summary"]
    assert (s["cases"], s["positives"], s["negatives"]) == ("2282", "146", "2136")
    assert (s["falseAccepts"], s["falseRejects"], s["anomalies"]) == ("0", "0", "0")
    assert s["positivesAcceptedByEveryParty"] == "146" and s["negativesAcceptedByNoParty"] == "2136"
    assert sealed["conformance"]["verdictDisagreements"] == [] and sealed["conformance"]["anomalies"] == []
    b = sealed["battery"]
    assert (b["cases"], b["putToTheVerifier"], b["sameOutcome"], b["sameDetail"], b["sameGas"], b["differences"]) == (
        "225",
        "221",
        "225",
        "225",
        "225",
        [],
    )


def test_the_cases_are_exactly_the_ones_the_plan_calls_for_and_every_party_answered_each() -> None:
    plan = load("inputs", "plan.json")
    index = load("records", "cases-index.json")
    ids = [c["id"] for c in index["cases"]]
    assert set(ids) == cs.expected_case_ids(plan) and len(ids) == len(set(ids))
    table = {t["id"]: t for t in load("records", "analysis.json")["conformance"]["table"]}
    assert set(table) == set(ids)
    for t in table.values():
        assert set(t["classes"]) == set(an.PARTIES)
        assert set(t["classes"].values()) <= ({"accepted"} if t["family"] == "positive" else {"rejected", "refused"})
    for c in index["cases"]:
        assert not {"message", "context", "signature", "rnd"} & set(c)
    # every profile has its valid cases and, as invalid ones, every other profile's signature
    profiles = [p["id"] for p in plan["profiles"]]
    assert len(profiles) == 25
    for pid in profiles:
        assert sum(1 for i in ids if i.startswith(f"N/{pid}/SIGNATURE-OF-")) == 24
        assert any(i.startswith(f"P/{pid}/") for i in ids)


def test_every_message_is_its_layout_and_no_two_are_the_same_bytes() -> None:
    plan = load("inputs", "plan.json")
    world = load("records", "world.json")
    cs.check_messages(plan, world)
    assert len(world["messages"]) == 73
    # a valid signature of one profile offered for another is a real case only if the messages differ
    assert len({m["message"] for m in world["messages"]}) == 73
    # and no key signs under one context in two profiles
    pairs = [(p["signer"], p["context"]) for p in plan["profiles"]]
    assert len(set(pairs)) == len(pairs)
    # the same parties serve both closures: the same key and role, another closure, another context
    by_role: dict[tuple[str, str], set[str]] = {}
    for p in plan["profiles"]:
        by_role.setdefault((p["signer"], p["roleString"]), set()).add(p["contract"])
    assert all(len(v) == 2 for v in by_role.values())


def test_the_request_was_made_at_the_pinned_time_and_its_window_is_in_the_possession_message() -> None:
    plan = load("inputs", "plan.json")
    world = load("records", "world.json")
    request = next(c for c in plan["closures"] if "request" in c)
    made = world["requests"][request["id"]]
    at = int(request["request"]["blockTimestamp"])
    assert (int(made["minedAt"]), int(made["blockTimestamp"])) == (at, at) == (2100000000, 2100000000)
    executable = at + int(request["parameters"]["recoveryDelay"]["value"])
    expires = executable + int(request["parameters"]["recoveryExpiry"]["value"])
    possession = [m for m in world["messages"] if m["profile"] == "recovery/recover-possession"]
    assert len(possession) == 1
    fields = dict(possession[0]["fields"])
    assert (int(fields["executableAt"], 16), int(fields["expiresAt"], 16), int(fields["requestNonce"], 16)) == (
        executable,
        expires,
        int(request["request"]["nonce"]),
    )
    rows = load("records", "analysis.json")["requests"]
    assert rows["everyRequestHolds"] is True and [r["closure"] for r in rows["requests"]] == [request["id"]]
    # the message carrying block times is bound to them: a bit changed in either time is refused by every party
    table = {t["id"]: t for t in load("records", "analysis.json")["conformance"]["table"]}
    for name in ("executableAt", "expiresAt", "requestNonce", "boundGuardianGeneration"):
        t = table[f"N/recovery/recover-possession/FIELD-{name}"]
        assert not t["falseAccept"] and set(t["classes"].values()) == {"rejected"}
    # no secret-shaped value is in the world record: a party is a key id and an address
    assert all(set(v) == {"key", "ecdsaSigner"} for v in world["principals"].values())


def test_the_first_study_was_reproduced_by_this_code() -> None:
    replay = load("verification", "replay-of-the-first-study.json")
    assert replay["allIdentical"] is True and len(replay["records"]) == 7 and all(r["identical"] for r in replay["records"])
    assert replay["sealedPackageIdentity"] == (FIRST / "MANIFEST.wwip.identity.txt").read_text(encoding="ascii").split()[0]
    assert replay["commit"] == load("verification", "reproduction.json")["commit"]


def test_the_inputs_are_the_committed_plan_and_locks_and_the_records_belong_together() -> None:
    assert sha512(SEALED / "inputs" / "plan.json") == sha512(Path(REPO, "experiments", "g2g01", "plan.json"))
    for name in ("g2g-vault.lock.json", "upstream.lock.json"):
        assert sha512(SEALED / "inputs" / name) == sha512(Path(REPO, "evm", name))
    env = load("records", "evm", "environment.json")
    a = load("records", "analysis.json")
    assert env["planSha512"] == a["inputs"]["planSha512"] == sha512(SEALED / "inputs" / "plan.json")
    assert env["vaultPins"]["lockSha512"] == sha512(SEALED / "inputs" / "g2g-vault.lock.json")
    assert env["worldSha512"] == a["inputs"]["worldSha512"] == sha512(SEALED / "records" / "world.json")
    assert env["casesSha512"] == a["inputs"]["casesSha512"] == load("records", "cases-index.json")["fullCasesSha512"]
    for name, rel in (
        ("native", "native.json"),
        ("environment", "evm/environment.json"),
        ("verdicts", "evm/verdicts.json"),
        ("battery", "evm/battery.json"),
    ):
        assert a["inputs"][f"{name}Sha512"] == sha512(SEALED / "records" / rel)
    lock = load("inputs", "g2g-vault.lock.json")
    plan = load("inputs", "plan.json")
    assert lock["commits"] == {n: c["commit"] for n, c in plan["vault"]["commits"].items()}
    assert env["vaultPins"]["commits"] == lock["commits"]


def test_the_verification_records_are_consistent() -> None:
    rep = load("verification", "reproduction.json")
    assert rep["allIdentical"] is True and len(rep["records"]) == 10
    assert all(r["identical"] and r["fileSha512Run1"] == r["fileSha512Run2"] for r in rep["records"])
    nc = load("verification", "negative-controls.json")
    assert nc["mutants"] == nc["killedByIntendedTest"] == "47" == str(len(nc["results"]))
    assert all(r["verdict"] == "KILLED" and r["intendedTest"] in r["failedTests"] for r in nc["results"])
    tests = load("verification", "test-runs.json")
    assert rep["commit"] == nc["commit"] == tests["commit"] and re.fullmatch(r"[0-9a-f]{40}", rep["commit"])
    assert int(tests["passed"]) > 1000 and "failed" not in tests["summary"]


def test_the_tables_are_the_rendering_of_the_package_and_are_refused_when_it_does_not_hold(tmp_path: Path) -> None:
    tool = report_tool()
    assert tool.render(str(SEALED)) == RESULTS.read_text(encoding="ascii")
    for name, key in (("not-pinned", "everyRequestIsAsPinned"), ("accepted", "noNegativeAccepted")):
        dst = tmp_path / name
        shutil.copytree(SEALED, dst)
        doc = json.loads((dst / "records" / "analysis.json").read_text(encoding="ascii"))
        doc["ok"][key] = False
        (dst / "records" / "analysis.json").write_text(an.record_text(doc), encoding="ascii", newline="\n")
        with pytest.raises(SystemExit, match="does not hold"):
            tool.render(str(dst))
    dst = tmp_path / "altered"
    shutil.copytree(SEALED, dst)
    doc = json.loads((dst / "records" / "world.json").read_text(encoding="ascii"))
    doc["requests"]["recovery"]["minedAt"] = "2100000001"
    (dst / "records" / "world.json").write_text(an.record_text(doc), encoding="ascii", newline="\n")
    with pytest.raises(SystemExit, match="not the record the analysis read"):
        tool.render(str(dst))


def test_the_record_quotes_the_identity_and_the_producing_commit() -> None:
    record = RECORD.read_text(encoding="ascii")
    identity = (SEALED / "MANIFEST.wwip.identity.txt").read_text(encoding="ascii").split()[0]
    commit = load("verification", "reproduction.json")["commit"]
    assert record.count(identity) == 2 and record.count(commit) == 2
    assert "MANIFEST_IDENTITY" not in record and "PRODUCING_COMMIT" not in record


TOKEN = re.compile(r"(?<![A-Za-z0-9_.,-])(?:\d{1,3}(?:,\d{3})+|\d{3,})(?![0-9A-Za-z])")
ALLOWED = {
    "204": "FIPS 204",
    "2026": "year",
    "2036": "the year in which the pinned block time, 2,100,000,000, is reached",
}


def test_every_figure_in_the_record_and_the_handoff_is_a_figure_of_the_tables() -> None:
    tables = set(TOKEN.findall(RESULTS.read_text(encoding="ascii")))
    assert len(tables) > 150  # the parser sees the tables' figures
    for path, least in ((RECORD, 30), (HANDOFF, 6)):
        text = re.sub(r"\b[0-9a-f]{40,128}\b", "", path.read_text(encoding="ascii"))
        found = TOKEN.findall(text)
        assert len(found) >= least, path.name
        unbacked = sorted({t for t in found if t not in tables and t not in ALLOWED})
        assert unbacked == [], f"{path.name}: {unbacked}"


def test_the_handoff_keeps_verifier_conformance_apart_from_authorization_assurance() -> None:
    handoff = HANDOFF.read_text(encoding="ascii")
    plan = load("inputs", "plan.json")
    for c in plan["vault"]["commits"].values():
        assert c["commit"] in handoff
    assert "Information only" in handoff and "What must not be said" in handoff
    assert "not end-to-end authorization assurance" in handoff
    for word in ("recommend", "must adopt", "is secure", "is safe to"):
        assert word not in handoff.lower()
