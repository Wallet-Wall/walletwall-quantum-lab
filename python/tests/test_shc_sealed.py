"""Stateful hash conformance 01: the sealed evidence package.

These tests read the committed package (evidence/stateful-hash-conformance-01). Every published known answer of an
implemented parameter set must be accepted by the verification function and none by an entry point; no changed
signature may be accepted anywhere, on chain or off; a call that ended without a stated reason must never appear as a
rejection; the published signers must have reproduced the published signatures where they ran; the analysis must be
the one its inputs give when it is computed again; the generated tables must be the rendering of the package; and the
research record must quote the package's identity, its producing commit and its headline figures. Kept apart from
test_shc.py because the mutation controls copy the repository without this package.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
from pathlib import Path
from types import ModuleType
from typing import Any

from walletwall_quantum.jcs import canonicalize
from walletwall_quantum.shc import analysis

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), os.pardir, os.pardir))
SEALED = Path(REPO, "evidence", "stateful-hash-conformance-01")
RESULTS = Path(REPO, "research", "stateful-hash-conformance-01-results.md")
RECORD = Path(REPO, "research", "STATEFUL-HASH-CONFORMANCE-01.md")
EXPERIMENT = Path(REPO, "experiments", "shc01")
OUTCOMES = {"ACCEPT", "REJECT", "REFUSE", "NO_VERDICT"}


def load(*parts: str) -> Any:
    return json.loads(Path(SEALED, *parts).read_text(encoding="ascii"))


def sha512(path: Path) -> str:
    return hashlib.sha512(path.read_bytes()).hexdigest()


def report_tool() -> ModuleType:
    spec = importlib.util.spec_from_file_location("shc_report", os.path.join(REPO, "tools", "shc_report.py"))
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_inputs_in_the_package_are_the_committed_ones() -> None:
    for name in ("case-plan.json", "known-answers.json"):
        assert (SEALED / "inputs" / name).read_bytes() == (EXPERIMENT / name).read_bytes()
    assert (SEALED / "inputs" / "lms-upstream.lock.json").read_bytes() == Path(REPO, "evm", "lms-upstream.lock.json").read_bytes()
    env = load("records", "evm", "environment.json")
    assert env["plan"]["sha512"] == sha512(EXPERIMENT / "case-plan.json")
    assert env["vectors"]["sha512"] == sha512(SEALED / "inputs" / "vectors.json")
    assert env["vectors"]["knownAnswersSha512"] == sha512(EXPERIMENT / "known-answers.json")
    assert env["probes"]["probe/LmsProbe.sol"] == sha512(Path(REPO, "evm", "probe", "LmsProbe.sol"))
    assert env["profilesRun"] == ["published", "lab"]
    # the RFC copies the known answers were extracted from are the ones the plan pins
    plan, known = load("inputs", "case-plan.json"), load("inputs", "known-answers.json")
    assert [s["sha512"] for s in known["sources"]] == [s["sha512"] for s in plan["rfcSources"]]
    assert [c["id"] for c in known["cases"]] == ["rfc8554/tc1", "rfc8554/tc2", "rfc9858/a1", "rfc9858/a2", "rfc9858/a3", "rfc9858/a4"]


def test_no_gas_figure_stands_without_an_acceptance() -> None:
    entry, function = load("records", "evm", "entry.json")["rows"], load("records", "evm", "function.json")["rows"]
    for row in (*entry, *function):
        assert row["outcome"] in OUTCOMES and ("gas" in row) == (row["outcome"] == "ACCEPT")
    for row in function:
        assert ("callGas" in row) == (row["outcome"] == "ACCEPT")


def test_every_implemented_published_signature_is_accepted_by_the_function_and_none_by_an_entry_point() -> None:
    a = load("records", "analysis.json")
    c = a["consistency"]
    assert (c["knownAnswerLevels"], c["knownAnswerLevelsAccepted"], c["knownAnswerLevelsUnsupported"]) == ("8", "6", "2")
    for k in a["knownAnswers"]:
        for lv in k["levels"]:
            shake = "SHAKE" in lv["lms"]
            assert lv["function"]["category"] == ("unsupported, refused" if shake else "accepted")
            assert lv["function"]["detail"] == ("lms type" if shake else "returned true")
            # both libraries that implement the parameter set accept the signature
            assert lv["opinions"] == {"hsslms": "UNSUPPORTED" if shake else "ACCEPT", "pyhsslms": "ACCEPT"}
        assert k["wholeMessageHss"]["result"] == k["functionOfOtherContracts"]["result"] == "UNEXECUTED"
        # the entry points: as published the message is not 32 bytes long; with its digest, what is checked fails
        for target, cell in k["entry"]["standard"].items():
            assert cell["outcome"] == "REFUSE" and cell["category"] == "unsupported, refused", (k["id"], target)
        for target, cell in k["entry"]["stand-in"].items():
            assert cell["outcome"] in ("REFUSE", "REJECT"), (k["id"], target)
        if k["id"].startswith("rfc8554/"):
            # two levels: the top level's signature on the lower key was checked and passed inside the HSS code
            assert {t: k["entry"]["stand-in"][t]["detail"] for t in ("v2", "v3")} == {"v2": "sig", "v3": "sig"}
    assert c["knownAnswersTheEntryPointsAccept"] == "0"


def test_no_changed_signature_is_accepted_anywhere() -> None:
    a = load("records", "analysis.json")
    c = a["consistency"]
    assert (c["wronglyAccepted"], c["wronglyRejected"], c["wronglyRefused"], c["changedCasesAcceptedByALibrary"]) == ("0", "0", "0", "0")
    assert (c["noVerdictWithAmpleGas"], c["buildsDisagree"], c["librariesDisagreeWithTheFunction"], c["nistDisagreements"]) == (
        "0",
        "0",
        "0",
        "0",
    )
    changes = {ch["change"]: ch for ch in a["changes"]}
    assert len(changes) == 13 and all(ch["cases"] == "6" for ch in changes.values())
    assert "ACCEPT" not in {o for ch in changes.values() for o in ch["outcomes"]}
    # a value changed fails the signature check; a type or a length changed is refused for its form
    for name in ("message-bit", "C-byte", "y0-byte", "path-last-byte", "q-plus-one", "key-root-byte", "key-I-byte"):
        assert changes[name]["details"] == {"returned false": "6"}, name
    for name, detail in (
        ("q-out-of-range", "hdr"),
        ("sig-ots-type", "hdr"),
        ("sig-lms-type", "hdr"),
        ("key-shake-type", "lms type"),
        ("sig-truncated", "len"),
        ("sig-extended", "len"),
    ):
        assert changes[name]["details"] == {detail: "6"}, name
    assert sum(1 for r in a["nist"] if r["expected"] == "ACCEPT") == 4 and all(r["agrees"] for r in a["nist"])


def test_the_verifier_does_not_enforce_one_hash_function_or_report_every_unsupported_form_as_such() -> None:
    a = load("records", "analysis.json")
    syn = {s["case"].split("/")[1]: s for s in a["synthetic"]}
    # LMSVerifier3 accepts both mixtures of SHA-256 and SHA-256/192, which SP 800-208 does not allow in one key
    for name in ("hss2-n32-over-n24", "hss2-n24-over-n32"):
        assert syn[name]["oneHashFunction"] is False and syn[name]["contracts"]["v3"]["category"] == "accepted"
    # LMSVerifier2, which implements n = 32 only, states a failed top-level check for a lower level it cannot read
    assert syn["hss2-n32-over-n24"]["contracts"]["v2"]["outcome"] == "REJECT"
    assert syn["hss2-n32-over-n24"]["contracts"]["v2"]["detail"] == "hss top"
    assert a["consistency"]["unsupportedReportedAsRejected"] == "1"
    # three levels, which RFC 8554 allows, are refused; the positive controls are accepted
    assert {t: c["category"] for t, c in syn["hss3-n32-w8"]["contracts"].items()} == {t: "unsupported, refused" for t in ("v1", "v2", "v3")}
    assert syn["hss1-n32-w8"]["contracts"]["v2"]["category"] == syn["hss1-n32-w8"]["contracts"]["v3"]["category"] == "accepted"


def test_a_call_that_ended_without_a_stated_reason_is_never_a_rejection() -> None:
    ladder = load("records", "evm", "gaslimits.json")["rows"]
    assert all(r["consistent"] for r in ladder)
    for r in ladder:
        if r["share"] in ("3/4", "1/2", "1/4"):
            assert (r["outcome"], r["detail"]) == ("NO_VERDICT", "no return data")
        if r["share"] == "2/1":
            assert r["outcome"] == ("ACCEPT" if r["input"] == "valid" else "REJECT")
    # a changed input can need more gas than the valid one it came from: at the valid one's own gas it has no verdict yet
    assert any(r["input"] == "negative" and r["share"] == "1/1" and r["outcome"] == "NO_VERDICT" for r in ladder)


def test_the_signers_reproduced_the_published_signatures_where_they_ran() -> None:
    known = {k["id"]: k["signers"] for k in load("records", "analysis.json")["knownAnswers"]}
    assert {k: (s["hsslms"]["result"], s["pyhsslms"]["result"]) for k, s in known.items()} == {
        "rfc8554/tc1": ("UNEXECUTED", "UNEXECUTED"),
        "rfc8554/tc2": ("MATCH", "MATCH"),
        "rfc9858/a1": ("MATCH", "MATCH"),
        "rfc9858/a2": ("UNEXECUTED", "MATCH"),
        "rfc9858/a3": ("UNEXECUTED", "MATCH"),
        "rfc9858/a4": ("UNEXECUTED", "UNEXECUTED"),
    }
    for s in known.values():
        for lib in s.values():
            assert lib["result"] != "MISMATCH" and (lib["result"] != "MATCH" or (lib["publicKeyMatches"] and lib["signatureMatches"]))


def test_the_same_input_is_accepted_every_time_it_is_sent() -> None:
    rows = load("records", "evm", "replay.json")["rows"]
    assert len(rows) == 2 and all(r["accepted"] and r["status"] == "0x1" for r in rows)
    assert rows[0]["gasUsed"] == rows[1]["gasUsed"]


def test_the_analysis_is_what_its_inputs_give_when_computed_again() -> None:
    again = analysis.analyze(
        str(SEALED / "records" / "evm"), str(SEALED / "inputs" / "vectors.json"), str(SEALED / "inputs" / "case-plan.json")
    )
    assert (canonicalize(again) + "\n").encode("ascii") == (SEALED / "records" / "analysis.json").read_bytes()


def test_the_generated_tables_are_the_rendering_of_the_package() -> None:
    assert report_tool().render(str(SEALED)) == RESULTS.read_text(encoding="ascii")


def test_the_two_runs_were_identical_and_every_control_was_caught() -> None:
    rep = load("verification", "reproduction.json")
    assert rep["allIdentical"] is True
    assert all(r["identical"] and r["fileSha512Run1"] == r["fileSha512Run2"] for r in rep["records"])
    for r in rep["records"]:
        assert r["fileSha512Run1"] == sha512(SEALED / r["record"])
    nc = load("verification", "negative-controls.json")
    assert nc["killedByIntendedTest"] == nc["mutants"] and int(nc["mutants"]) >= 15
    assert all(r["verdict"] == "KILLED" for r in nc["results"])
    assert nc["baselineBefore"] == nc["baselineAfter"] == "pass"


def test_the_record_quotes_the_package_and_its_headline_figures() -> None:
    record = RECORD.read_text(encoding="ascii")
    identity = (SEALED / "MANIFEST.wwip.identity.txt").read_text(encoding="ascii").split()[0]
    assert identity in record and load("verification", "reproduction.json")["commit"] in record
    assert "MANIFEST_IDENTITY" not in record and "PRODUCING_COMMIT" not in record
    a = load("records", "analysis.json")
    for k in a["knownAnswers"]:
        for lv in k["levels"]:
            if "gas" in lv["function"]:
                assert f"{int(lv['function']['gas']):,}" in record


def test_no_other_evidence_package_is_part_of_this_one() -> None:
    files = sorted(str(p.relative_to(SEALED)).replace(os.sep, "/") for p in SEALED.rglob("*") if p.is_file())
    assert files == sorted(
        [
            "MANIFEST.wwip.identity.txt", "MANIFEST.wwip.json", "SHA512SUMS",
            *(f"inputs/{n}" for n in ("case-plan.json", "environment.json", "known-answers.json", "lms-upstream.lock.json", "solc-record.json", "sources.json", "tools-record.json", "vectors.json")),
            "records/analysis.json", *(f"records/evm/{n}.json" for n in analysis.EVM_RECORDS),
            *(f"verification/{n}.json" for n in ("negative-controls", "reproduction", "test-runs")),
        ]
    )  # fmt: skip
    sources = load("inputs", "sources.json")["sources"]
    assert all(s["sha512"] for s in sources)
