"""Gen-2 evidence continuity 01: the applicability checker, on fixtures.

A small upstream repository is made with git and an inventory pins files of it. Each control changes one thing and
names the check that must notice: identical content under another commit must stay applicable; an unrelated edit
must not disturb a study; one changed byte, a comment-only edit, a changed compiler setting, a changed import, a
changed document, a missing file, a missing commit, a wrong recorded digest, an incomplete inventory, a rename, a
moving revision and a stale report must each be reported for what they are.
"""

from __future__ import annotations

import copy
import json
import os
from pathlib import Path
from typing import Any

import gec_fixtures as fx
import pytest

from walletwall_quantum.gec import cases as cs
from walletwall_quantum.gec import evaluate as ev
from walletwall_quantum.gec import observe as ob
from walletwall_quantum.gec import sol
from walletwall_quantum.gec.store import GitStore, StoreError

A, B, C, D, E = (
    "historicalEvidenceIntegrity",
    "upstreamSourceApplicability",
    "documentationCorrespondence",
    "reproductionStatus",
    "recommendedDisposition",
)


def dims(report: dict[str, Any], sid: str) -> tuple[str, ...]:
    d = ev.study(report, sid)["dimensions"]
    return tuple(d[k]["value"] for k in (A, B, C, D, E))


def reasons(report: dict[str, Any], sid: str, dim: str) -> list[str]:
    return list(ev.study(report, sid)["dimensions"][dim]["reasons"])


def run(inv: dict[str, Any], up: fx.Upstream, revision: str, **kw: Any) -> dict[str, Any]:
    obs = ob.observe(inv, GitStore(up.git_dir), revision)
    return ev.evaluate(inv, obs, kw.pop("integrity", fx.verified(inv)), **kw)


@pytest.fixture
def world(tmp_path: Path) -> tuple[fx.Upstream, str, dict[str, Any]]:
    """Study one pins both closures, the verifier and the documents; study two pins closure B and the verifier."""
    up, base = fx.upstream(tmp_path)
    inv = fx.inventory(
        fx.study("one", base, ["closure-a", "closure-b", "verifier", "docs"]), fx.study("two", base, ["closure-b", "verifier"])
    )
    return up, base, inv


# --- reading Solidity without running anything ---------------------------------------------------------------------


def test_a_comment_marker_inside_a_string_is_code() -> None:
    assert '"// not a comment"' in sol.strip_comments(fx.A_SOL)
    assert "a counter" not in sol.strip_comments(fx.A_SOL) and "the first closure" not in sol.strip_comments(fx.A_SOL)


def test_block_comments_and_escaped_quotes() -> None:
    src = 'a /* x "y" */ b "q\\"/*z*/" c // tail\nd'
    assert sol.strip_comments(src).split() == ["a", "b", '"q\\"/*z*/"', "c", "d"]


def test_code_text_is_the_same_when_only_comments_and_spacing_differ() -> None:
    edited = fx.A_SOL.replace("// a counter", "// counts the calls").replace("    uint256 public n;", "\tuint256  public n;")
    assert edited != fx.A_SOL and sol.code_text(edited) == sol.code_text(fx.A_SOL)
    assert sol.code_text(fx.A_SOL.replace("n += Lib.one()", "n += 2")) != sol.code_text(fx.A_SOL)
    assert sol.code_text(fx.A_SOL.replace('"// not a comment"', '"// not  a comment"')) != sol.code_text(fx.A_SOL)


def test_imports_are_read_from_code_only() -> None:
    assert sol.imports(fx.A_SOL) == ["./Lib.sol"] and sol.imports(fx.V_SOL) == ["dep/D.sol"]
    assert sol.imports('// import "x.sol";\n/* import "y.sol"; */\nimport * as Z from "z.sol";\nimport "w.sol" as W;') == ["z.sol", "w.sol"]


def test_an_import_resolves_beside_the_importer_or_through_a_remapping() -> None:
    assert sol.resolve("kernel/closure-a/contracts/A.sol", "./Lib.sol", {}) == "kernel/closure-a/contracts/Lib.sol"
    assert sol.resolve("a/b/c/X.sol", "../Y.sol", {}) == "a/b/Y.sol"
    assert sol.resolve("kernel/verifier/vendor/v/src/V.sol", "dep/D.sol", fx.REMAPPINGS) == "kernel/verifier/vendor/d/D.sol"
    assert sol.resolve("a/X.sol", "unknown/Z.sol", fx.REMAPPINGS) is None
    assert sol.resolve("X.sol", "../../escape.sol", {}) is None


# --- the object store ----------------------------------------------------------------------------------------------


def test_a_name_resolves_to_a_commit_and_an_unknown_one_is_refused(world: Any) -> None:
    up, base, _ = world
    st = GitStore(up.git_dir)
    assert st.resolve("main") == base and st.resolve(base[:10]) == base
    with pytest.raises(StoreError) as e:
        st.resolve("no-such-branch")
    assert e.value.code == "unknown-revision"
    with pytest.raises(StoreError):
        st.resolve("f" * 40)


def test_bytes_are_read_as_stored(world: Any) -> None:
    up, _, _ = world
    c = up.commit("crlf", {"kernel/crlf.txt": b"one\r\ntwo\r\n"})
    st = GitStore(up.git_dir)
    assert st.read(c, "kernel/crlf.txt") == b"one\r\ntwo\r\n"
    assert st.read(c, "kernel/absent.txt") is None
    assert st.ls_tree(c)["kernel/crlf.txt"]["type"] == "blob"


def test_a_checkout_with_changes_is_not_a_source(world: Any) -> None:
    up, base, _ = world
    assert GitStore.from_checkout(up.root).resolve("HEAD") == base
    up.write({"kernel/closure-a/contracts/A.sol": fx.A_SOL + "// edited in place\n"})
    with pytest.raises(StoreError) as e:
        GitStore.from_checkout(up.root)
    assert e.value.code == "checkout-not-clean"


def test_reading_writes_nothing_into_the_store(world: Any) -> None:
    up, base, inv = world

    def listing() -> list[tuple[str, int]]:
        return sorted((str(p.relative_to(up.git_dir)), p.stat().st_size) for p in up.git_dir.rglob("*") if p.is_file())

    before = listing()
    run(inv, up, "main")
    assert listing() == before


# --- observation ---------------------------------------------------------------------------------------------------


def test_an_observation_names_the_commit_and_holds_no_host_detail(world: Any, tmp_path: Path) -> None:
    up, base, inv = world
    obs = ob.observe(inv, GitStore(up.git_dir), "main")
    assert obs["target"] == {
        "requested": "main",
        "commit": base,
        "tree": up.git("rev-parse", "main^{tree}").strip(),
        "parents": [],
        "available": True,
        "resolvedAgain": base,
        "moved": False,
    }
    text = json.dumps(obs)
    assert (
        str(tmp_path) not in text
        and tmp_path.name not in text
        and "2026-" not in text
        and "example.invalid" not in text.replace(inv["upstream"]["repository"], "")
    )
    assert ob.observe(inv, GitStore(up.git_dir), base) == {**obs, "target": {**obs["target"], "requested": base}}


def test_an_unknown_revision_is_observed_as_unavailable(world: Any) -> None:
    up, _, inv = world
    obs = ob.observe(inv, GitStore(up.git_dir), "f" * 40)
    assert obs["target"]["available"] is False and obs["target"]["commit"] is None
    r = ev.evaluate(inv, obs, fx.verified(inv))
    assert dims(r, "one")[1:3] == ("INDETERMINATE", "INDETERMINATE") and dims(r, "one")[4] == "MANUAL_REVIEW"
    assert "target-revision-unavailable" in reasons(r, "one", B)


# --- positive controls: nothing that matters changed -----------------------------------------------------------------


def test_the_same_content_under_another_commit_needs_no_action(world: Any) -> None:
    up, base, inv = world
    later = up.commit("nothing changed", allow_empty=True)
    r = run(inv, up, later)
    assert later != base and dims(r, "one") == ("VERIFIED", "IDENTICAL", "CURRENT", "PREVIOUSLY_REPRODUCED", "NO_ACTION")
    assert dims(r, "two") == ("VERIFIED", "IDENTICAL", "CURRENT", "PREVIOUSLY_REPRODUCED", "NO_ACTION")
    assert r["comparisons"][base]["sameTree"] is True and r["comparisons"][base]["changes"] == []
    assert reasons(r, "one", B) == ["every-recorded-input-has-its-recorded-digest"]


def test_a_merge_commit_with_the_same_content_needs_no_action(world: Any) -> None:
    up, base, inv = world
    up.git("checkout", "-q", "-b", "side")
    up.commit("side", {"other/side.txt": "side\n"})
    up.git("checkout", "-q", "main")
    up.commit("main moves", {"other/main.txt": "main\n"})
    up.git("merge", "-q", "--no-ff", "-m", "merge", "side")
    merge = up.git("rev-parse", "HEAD").strip()
    r = run(inv, up, merge)
    assert len(r["target"]["parents"]) == 2 and dims(r, "one")[1:] == ("IDENTICAL", "CURRENT", "PREVIOUSLY_REPRODUCED", "NO_ACTION")
    assert r["comparisons"][base]["relation"] == "target-descends-from-pinned"
    assert {c["path"] for c in r["comparisons"][base]["changes"]} == {"other/side.txt", "other/main.txt"}


def test_an_unrelated_edit_and_a_version_bump_disturb_no_study(world: Any) -> None:
    up, base, inv = world
    c = up.commit("bump", {"other/unrelated.txt": "changed\n", "package.json": '{"name": "upstream", "version": "1.0.1"}\n'})
    r = run(inv, up, c)
    assert dims(r, "one")[4] == "NO_ACTION" and dims(r, "two")[4] == "NO_ACTION"
    classes = {x["path"]: x["class"] for x in r["comparisons"][base]["changes"]}
    assert classes == {"other/unrelated.txt": "other", "package.json": "dependency-or-lockfile"}
    assert all(x["relation"] == "outside-every-dependency-set" for x in r["comparisons"][base]["changes"])
    assert r["matrix"] == []


def test_a_test_only_change_inside_a_unit_directory_disturbs_no_study(world: Any) -> None:
    up, base, inv = world
    r = run(inv, up, up.commit("tests", {"kernel/closure-a/test/a.test.ts": "// more tests\n"}))
    (ch,) = r["comparisons"][base]["changes"]
    assert (ch["class"], ch["relation"], ch["beside"]) == ("test", "outside-every-dependency-set", ["closure-a"])
    assert dims(r, "one")[4] == "NO_ACTION"


def test_a_source_file_added_beside_a_unit_is_reported_and_changes_no_dimension(world: Any) -> None:
    up, base, inv = world
    r = run(inv, up, up.commit("new contract", {"kernel/closure-a/contracts/New.sol": "pragma solidity 0.8.24;\ncontract New {}\n"}))
    assert dims(r, "one") == ("VERIFIED", "IDENTICAL", "CURRENT", "PREVIOUSLY_REPRODUCED", "NO_ACTION")
    assert ev.study(r, "one")["notes"] == ["source-added-beside-a-unit:kernel/closure-a/contracts/New.sol"]
    assert ev.study(r, "two")["notes"] == []


# --- negative controls: something a study depends on changed ---------------------------------------------------------


def test_one_changed_byte_in_a_contract_is_a_targeted_revalidation_of_that_unit_only(world: Any) -> None:
    up, base, inv = world
    r = run(inv, up, up.commit("one byte", {"kernel/closure-a/contracts/Lib.sol": fx.LIB_SOL.replace("return 1;", "return 3;")}))
    assert dims(r, "one") == ("VERIFIED", "CHANGED", "CURRENT", "PREVIOUSLY_REPRODUCED", "TARGETED_REVALIDATION")
    one = ev.study(r, "one")
    assert one["revalidationScope"] == ["closure-a"] and one["standing"] == "PARTLY_APPLICABLE"
    (ch,) = one["changes"]
    assert ch["path"] == "kernel/closure-a/contracts/Lib.sol" and ch["class"] == "contract-source-code" and ch["status"] == "CHANGED"
    assert ch["recordedSha512"] == fx.sha512(fx.LIB_SOL.encode()) and ch["targetSha512"] == fx.sha512(
        fx.LIB_SOL.replace("return 1;", "return 3;").encode()
    )
    units = {u["id"]: u for u in one["units"]}
    assert units["closure-a"]["sourceIdentity"] == "CHANGED" and units["closure-a"]["artifactIdentity"] == "EXPECTED_DIFFERENT"
    assert units["closure-a"]["behaviour"] == "NOT_OBSERVED_FOR_THESE_INPUTS"
    assert units["closure-b"]["sourceIdentity"] == "IDENTICAL" and units["closure-b"]["artifactIdentity"] == "EXPECTED_IDENTICAL"
    assert units["closure-b"]["behaviour"] == "OBSERVED_ON_IDENTICAL_INPUTS"
    # the study that does not pin closure A is not disturbed
    assert dims(r, "two") == ("VERIFIED", "IDENTICAL", "CURRENT", "PREVIOUSLY_REPRODUCED", "NO_ACTION")
    (row,) = r["matrix"]
    assert row["path"] == "kernel/closure-a/contracts/Lib.sol" and row["directlyAffected"] == ["one"] and row["category"] == "executable"
    assert row["evidenceRecords"] == ["records/world.json", "records/analysis.json"]


def test_a_comment_only_edit_to_solidity_is_never_harmless(world: Any) -> None:
    up, base, inv = world
    r = run(inv, up, up.commit("comment", {"kernel/closure-a/contracts/A.sol": fx.A_SOL.replace("// a counter", "// counts the calls")}))
    assert dims(r, "one")[1] == "CHANGED" and dims(r, "one")[4] == "TARGETED_REVALIDATION"
    (ch,) = ev.study(r, "one")["changes"]
    assert ch["class"] == "contract-source-comments-or-spacing-only"
    unit = next(u for u in ev.study(r, "one")["units"] if u["id"] == "closure-a")
    assert unit["artifactIdentity"] == "EXPECTED_DIFFERENT" and "solidity-metadata-commits-to-the-source-text" in unit["reasons"]


def test_a_changed_compiler_setting_is_a_revalidation(world: Any) -> None:
    up, base, inv = world
    r = run(inv, up, up.commit("runs", {"kernel/closure-b/hardhat.config.ts": fx.CONFIG.replace("runs: 200", "runs: 1000")}))
    (ch,) = ev.study(r, "one")["changes"]
    assert ch["class"] == "compiler-configuration" and ch["category"] == "compilation"
    assert dims(r, "one")[4] == "TARGETED_REVALIDATION" and ev.study(r, "one")["revalidationScope"] == ["closure-b"]
    # study two has one closure only, and it is the one whose configuration changed
    assert dims(r, "two") == ("VERIFIED", "CHANGED", "CURRENT", "PREVIOUSLY_REPRODUCED", "FULL_REVALIDATION")
    assert ev.study(r, "two")["standing"] == "NOT_APPLICABLE"
    assert next(x for x in r["matrix"])["directlyAffected"] == ["one", "two"]


def test_a_changed_import_reaches_every_closure_that_calls_the_verifier(world: Any) -> None:
    up, base, inv = world
    r = run(inv, up, up.commit("dep", {"kernel/verifier/vendor/d/D.sol": fx.D_SOL.replace("return 2;", "return 4;")}))
    assert dims(r, "one")[4] == "FULL_REVALIDATION" and ev.study(r, "one")["revalidationScope"] == ["closure-a", "closure-b", "verifier"]
    assert dims(r, "two")[4] == "FULL_REVALIDATION"
    units = {u["id"]: u for u in ev.study(r, "one")["units"]}
    assert units["closure-a"]["sourceIdentity"] == "IDENTICAL" and units["closure-a"]["artifactIdentity"] == "EXPECTED_IDENTICAL"
    assert (
        units["closure-a"]["behaviour"] == "NOT_OBSERVED_FOR_THESE_INPUTS"
        and "depends-on-a-changed-unit:verifier" in units["closure-a"]["reasons"]
    )


def test_a_changed_dependency_pin_list_is_a_compilation_change(world: Any) -> None:
    up, base, inv = world
    r = run(inv, up, up.commit("pins", {"kernel/verifier/SOURCE_PINS.json": '{"upstreams": {"d": "0002"}}\n'}))
    (ch,) = ev.study(r, "two")["changes"]
    assert ch["class"] == "dependency-pins" and dims(r, "two")[4] == "FULL_REVALIDATION"


def test_a_changed_document_is_a_documentation_review_only(world: Any) -> None:
    up, base, inv = world
    r = run(inv, up, up.commit("docs", {"kernel/docs/NOTES.md": "# Notes\n\nRewritten.\n"}))
    assert dims(r, "one") == ("VERIFIED", "IDENTICAL", "CHANGED", "PREVIOUSLY_REPRODUCED", "DOCUMENTATION_REVIEW")
    assert ev.study(r, "one")["revalidationScope"] == [] and ev.study(r, "one")["standing"] == "APPLICABLE"
    assert dims(r, "two")[4] == "NO_ACTION"
    (row,) = r["matrix"]
    assert row["category"] == "documentary" and row["evidenceRecords"] == ["records/analysis.json"]


def test_a_changed_measurement_record_asks_for_the_comparison_to_be_made_again(world: Any) -> None:
    up, base, inv = world
    path = "kernel/closure-a/MEASUREMENTS.json"
    r = run(inv, up, up.commit("measured", {path: '{"limits": {"closureRuntimeBytes": 101}}\n'}))
    (ch,) = ev.study(r, "one")["changes"]
    assert ch["class"] == "measurement-record" and dims(r, "one")[1:3] == ("IDENTICAL", "CHANGED")
    # the harness parses this record and compares what it measures with it: more than a document to read again
    assert dim(r, "one", E) == {
        "value": "TARGETED_REVALIDATION",
        "reasons": ["a-recorded-measurement-the-study-compares-with-changed"],
        "evidence": [path],
    }
    one = ev.study(r, "one")
    assert (one["revalidationScope"], one["comparisonScope"], one["documentsOpen"], one["standing"]) == (
        [],
        ["closure-a"],
        [path],
        "APPLICABLE",
    )
    assert (
        unit(r, "one", "closure-a")["documentsOpen"] == [path] and unit(r, "one", "closure-a")["artifactIdentity"] == "EXPECTED_IDENTICAL"
    )
    (row,) = r["matrix"]
    assert row["revalidation"] == {"one": ["closure-a"]}


def test_a_document_added_beside_the_documents_read_asks_for_a_documentation_review(world: Any) -> None:
    up, base, inv = world
    r = run(inv, up, up.commit("response", {"kernel/docs/RESPONSE.md": "# Response\n"}))
    assert dims(r, "one") == ("VERIFIED", "IDENTICAL", "CURRENT", "PREVIOUSLY_REPRODUCED", "DOCUMENTATION_REVIEW")
    assert reasons(r, "one", E) == ["documents-added-beside-the-documents-read"]
    assert ev.study(r, "one")["notes"] == ["document-added-beside-a-unit:kernel/docs/RESPONSE.md"]
    assert dims(r, "two")[4] == "NO_ACTION"


def test_a_quotation_that_left_the_document_is_reported(tmp_path: Path) -> None:
    up, base = fx.upstream(tmp_path)
    quoted = [
        {"id": "S-1", "path": "kernel/docs/NOTES.md", "text": "A reappointment is an owner decision.", "absent": False},
        {"id": "S-2", "path": "kernel/docs/NOTES.md", "text": "never stated anywhere", "absent": True},
    ]
    inv = fx.inventory(fx.study("one", base, ["closure-a", "docs"], statements=quoted))
    same = run(inv, up, base)
    assert [s["asRecorded"] for s in ev.study(same, "one")["statements"]] == [True, True]
    r = run(inv, up, up.commit("reworded", {"kernel/docs/NOTES.md": "# Notes\n\nnever stated anywhere, until now.\n"}))
    assert [s["asRecorded"] for s in ev.study(r, "one")["statements"]] == [False, False]
    assert "quotations-no-longer-as-recorded" in reasons(r, "one", C)


def test_a_pinned_file_missing_at_the_target_is_a_manual_review(world: Any) -> None:
    up, base, inv = world
    r = run(inv, up, up.commit("removed", {"kernel/closure-a/contracts/Lib.sol": None}))
    (ch,) = ev.study(r, "one")["changes"]
    assert ch["status"] == "MISSING" and ch["targetSha512"] is None and ch["class"] == "removed"
    assert dims(r, "one")[1] == "CHANGED" and dims(r, "one")[4] == "MANUAL_REVIEW"
    assert reasons(r, "one", E) == ["recorded-input-missing-at-the-target"]


def test_a_renamed_dependency_is_found_and_left_to_a_person(world: Any) -> None:
    up, base, inv = world
    up.git("mv", "kernel/closure-a/contracts/Lib.sol", "kernel/closure-a/contracts/Library.sol")
    r = run(inv, up, up.commit("renamed"))
    (ch,) = ev.study(r, "one")["changes"]
    assert (ch["status"], ch["class"], ch["movedTo"]) == ("MOVED", "moved", ["kernel/closure-a/contracts/Library.sol"])
    assert dims(r, "one")[4] == "MANUAL_REVIEW" and reasons(r, "one", E) == ["recorded-input-moved"]


def test_a_recorded_digest_that_is_not_the_pinned_files_is_indeterminate(world: Any) -> None:
    up, base, inv = world
    bad = copy.deepcopy(inv)
    bad["studies"][1]["upstream"]["entries"][0]["sha512"] = "ab" * 64
    r = run(bad, up, up.commit("later", allow_empty=True))
    assert dims(r, "two")[1] == "INDETERMINATE" and dims(r, "two")[4] == "MANUAL_REVIEW"
    assert "recorded-digest-is-not-the-pinned-source" in reasons(r, "two", B)
    assert dims(r, "one")[4] == "NO_ACTION"


def test_a_file_the_inventory_pins_but_the_pinned_commit_lacks_is_indeterminate(world: Any) -> None:
    up, base, inv = world
    bad = copy.deepcopy(inv)
    ghost = dict(bad["studies"][1]["upstream"]["entries"][0], path="kernel/closure-b/contracts/Ghost.sol")
    bad["studies"][1]["upstream"]["entries"].append(ghost)
    r = run(bad, up, base)
    assert dims(r, "two")[1] == "INDETERMINATE" and "pinned-source-missing" in reasons(r, "two", B)


def test_an_import_the_inventory_does_not_cover_is_an_incomplete_inventory(world: Any) -> None:
    up, base, inv = world
    bad = copy.deepcopy(inv)
    bad["studies"][0]["upstream"]["entries"] = [e for e in bad["studies"][0]["upstream"]["entries"] if not e["path"].endswith("/Lib.sol")]
    r = run(bad, up, base)
    assert dims(r, "one")[1] == "INDETERMINATE" and dims(r, "one")[4] == "MANUAL_REVIEW"
    assert reasons(r, "one", B) == ["incomplete-inventory"]
    assert ev.study(r, "one")["uncovered"] == [
        {"importer": "kernel/closure-a/contracts/A.sol", "import": "./Lib.sol", "resolved": "kernel/closure-a/contracts/Lib.sol"}
    ]
    assert dims(r, "two")[4] == "NO_ACTION"


def test_an_import_that_cannot_be_resolved_is_an_incomplete_inventory(world: Any) -> None:
    up, base, inv = world
    bad = copy.deepcopy(inv)
    bad["importRemappings"] = {}
    r = run(bad, up, base)
    assert reasons(r, "two", B) == ["incomplete-inventory"] and ev.study(r, "two")["uncovered"][0]["resolved"] is None


def test_an_unclassified_dependency_is_an_incomplete_inventory(world: Any) -> None:
    up, base, inv = world
    bad = copy.deepcopy(inv)
    bad["studies"][1]["upstream"]["entries"][0]["category"] = "unclassified"
    r = run(bad, up, base)
    assert reasons(r, "two", B) == ["incomplete-inventory"]


def test_a_missing_historical_commit_leaves_the_digests_in_the_report_and_every_answer_to_a_person(world: Any) -> None:
    up, base, inv = world
    gone = json.loads(json.dumps(inv).replace(base, "d" * 40))
    r = run(gone, up, up.commit("later", allow_empty=True))
    assert r["comparisons"]["d" * 40] == {"pinnedAvailable": False, "relation": "unknown", "sameTree": None, "changes": None}
    # the digests at the target are the recorded ones, and that is not enough: whether the recorded digests are the
    # pinned files' cannot be seen, and with the commit present an answer could only be the same or less affirmative
    assert dims(r, "one") == ("VERIFIED", "INDETERMINATE", "INDETERMINATE", "PREVIOUSLY_REPRODUCED", "MANUAL_REVIEW")
    assert reasons(r, "one", B) == ["pinned-commit-not-in-the-store"] == reasons(r, "one", C)
    assert reasons(r, "one", E) == ["a-dimension-is-indeterminate"] and ev.study(r, "one")["standing"] == "INDETERMINATE"
    assert {u["behaviour"] for u in ev.study(r, "one")["units"]} == {"UNKNOWN", "NOT_APPLICABLE"}
    assert ev.study(r, "one")["changes"] == [] and r["observation"]["entries"]["kernel/closure-b/contracts/B.sol"]["sha512"] == fx.sha512(
        fx.B_SOL.encode()
    )
    changed = run(gone, up, up.commit("byte", {"kernel/closure-b/contracts/B.sol": fx.B_SOL + "\n"}))
    assert dims(changed, "two")[1] == "INDETERMINATE" and ev.study(changed, "two")["changes"][0]["class"] == "contract-source"
    assert ev.study(changed, "two")["changes"][0]["status"] == "CHANGED"


def test_a_revision_that_moves_during_the_evaluation_is_not_evaluated_as_settled(world: Any) -> None:
    up, base, inv = world

    class Moving(GitStore):
        calls = 0

        def resolve(self, rev: str) -> str:
            Moving.calls += 1
            if rev == "main" and Moving.calls == 2:
                up.commit("moved meanwhile", allow_empty=True)
            return super().resolve(rev)

    obs = ob.observe(inv, Moving(up.git_dir), "main")
    assert obs["target"]["commit"] == base and obs["target"]["resolvedAgain"] != base and obs["target"]["moved"] is True
    r = ev.evaluate(inv, obs, fx.verified(inv))
    assert dims(r, "one")[1:3] == ("INDETERMINATE", "INDETERMINATE") and dims(r, "one")[4] == "MANUAL_REVIEW"
    assert reasons(r, "one", B) == ["revision-moved-during-the-evaluation"]


# --- historical evidence, reproduction and succession ----------------------------------------------------------------


@pytest.mark.parametrize("status", ["FAILED", "UNAVAILABLE"])
def test_evidence_that_does_not_verify_is_never_called_applicable(world: Any, status: str) -> None:
    up, base, inv = world
    integ = fx.verified(inv)
    integ["two"] = {"status": status, "checks": [{"id": "the-package-is-consistent", "holds": False, "detail": "records/world.json"}]}
    r = run(inv, up, base, integrity=integ)
    assert dims(r, "two")[0] == status and dims(r, "two")[4] == "MANUAL_REVIEW"
    assert reasons(r, "two", E) == ["historical-evidence-not-verified"] and dims(r, "one")[4] == "NO_ACTION"
    assert dim(r, "two", D) == {"value": "UNAVAILABLE", "reasons": ["the-sealed-records-are-not-verified"], "evidence": []}
    assert dims(r, "one")[3] == "PREVIOUSLY_REPRODUCED"
    # the bytes are the same, and still nothing is said to apply or to have been observed on them
    assert dims(r, "two")[1] == "IDENTICAL" and ev.study(r, "two")["standing"] == "INDETERMINATE"
    assert {u["behaviour"] for u in ev.study(r, "two")["units"]} == {"UNKNOWN"}
    assert ev.study(r, "one")["standing"] == "APPLICABLE"


def test_integrity_results_must_cover_every_study(world: Any) -> None:
    up, base, inv = world
    r = run(inv, up, base, integrity={"one": fx.verified(inv)["one"]})
    assert dims(r, "two")[0] == "UNAVAILABLE" and dims(r, "two")[4] == "MANUAL_REVIEW"


def execution(inv: dict[str, Any], sid: str, identical: bool = True, **over: Any) -> dict[str, Any]:
    s = next(x for x in inv["studies"] if x["id"] == sid)
    return {
        "schema": "walletwall.quantum-lab/gen2-evidence-continuity/execution.v1",
        "labCommit": "e" * 40,
        "harnessSetSha512": inv["harness"]["setSha512"],
        "studies": {
            sid: {
                "sealedPackageIdentity": s["package"]["identity"],
                "records": [{"record": "records/world.json", "identical": identical}],
                **over,
            }
        },
    }


def test_a_run_made_during_the_evaluation_is_told_apart_from_a_sealed_one(world: Any) -> None:
    up, base, inv = world
    r = run(inv, up, base, execution=execution(inv, "one"))
    assert dims(r, "one")[3] == "REPRODUCED" and dims(r, "two")[3] == "PREVIOUSLY_REPRODUCED"
    assert reasons(r, "one", D) == ["run-record-supplied-and-identical-to-the-sealed-records"]
    assert reasons(r, "two", D) == ["sealed-reproduction-on-record"]


def test_a_run_that_differs_is_a_failure_and_a_manual_review(world: Any) -> None:
    up, base, inv = world
    r = run(inv, up, base, execution=execution(inv, "one", identical=False))
    assert dims(r, "one")[3:] == ("FAILED", "MANUAL_REVIEW") and reasons(r, "one", E) == ["reproduction-failed"]


def test_a_run_of_another_package_is_not_a_reproduction(world: Any) -> None:
    up, base, inv = world
    r = run(inv, up, base, execution=execution(inv, "one", sealedPackageIdentity="1" * 128))
    assert dims(r, "one")[3:] == ("UNAVAILABLE", "MANUAL_REVIEW") and reasons(r, "one", D) == ["run-record-is-not-of-this-sealed-package"]
    empty = run(inv, up, base, execution=execution(inv, "one", records=[]))
    assert dims(empty, "one")[3] == "UNAVAILABLE"


def test_no_reproduction_on_record_is_not_run_and_asks_for_one(world: Any) -> None:
    up, base, inv = world
    bare = copy.deepcopy(inv)
    bare["studies"][0]["historical"]["reproductions"] = []
    r = run(bare, up, base)
    assert dims(r, "one")[3:] == ("NOT_RUN", "TARGETED_REVALIDATION") and reasons(r, "one", E) == ["no-reproduction-on-record"]
    broken = copy.deepcopy(inv)
    broken["studies"][0]["historical"]["reproductions"][0]["allIdentical"] = False
    assert dims(run(broken, up, base), "one")[3:] == ("FAILED", "MANUAL_REVIEW")
    unknown = copy.deepcopy(inv)
    del unknown["studies"][0]["historical"]["reproductions"]
    assert dims(run(unknown, up, base), "one")[3:] == ("UNAVAILABLE", "MANUAL_REVIEW")


@pytest.fixture
def succession(tmp_path: Path) -> tuple[fx.Upstream, dict[str, Any], str, str]:
    """An earlier study pins closure A; a later study that names it as the study it follows pins the revised closure."""
    up, base = fx.upstream(tmp_path)
    revised_text = fx.A_SOL.replace("n += Lib.one()", "n += Lib.one() + Lib.one()")
    revised = up.commit(
        "revised", {"kernel/closure-a/contracts/A.sol": revised_text, "kernel/closure-a/README.md": "# Closure A\n\nNow by two.\n"}
    )
    later = fx.study("later", revised, ["closure-a"], follows="earlier")
    for e in later["upstream"]["entries"]:
        e["sha512"] = fx.sha512(up.root.joinpath(e["path"]).read_bytes())
    return up, fx.inventory(fx.study("earlier", base, ["closure-a"]), later), base, revised


def test_a_superseded_study_stays_an_observation_of_its_own_revision(succession: Any) -> None:
    up, inv, base, revised = succession
    r = run(inv, up, up.commit("merged", allow_empty=True))
    assert dims(r, "later") == ("VERIFIED", "IDENTICAL", "CURRENT", "PREVIOUSLY_REPRODUCED", "NO_ACTION")
    assert dims(r, "earlier") == ("VERIFIED", "CHANGED", "CHANGED", "PREVIOUSLY_REPRODUCED", "NO_ACTION")
    earlier = ev.study(r, "earlier")
    assert earlier["standing"] == "SUPERSEDED" and earlier["remeasuredBy"] == {"closure-a": "later"} and earlier["revalidationScope"] == []
    assert reasons(r, "earlier", E) == ["changed-inputs-measured-by-a-study-that-follows-this-one"]
    assert ev.study(r, "later")["standing"] == "APPLICABLE"
    row = next(x for x in r["matrix"] if x["path"].endswith("/A.sol"))
    assert row["directlyAffected"] == ["earlier"] and row["measuredAtTheTargetBy"] == ["later"] and row["indirectlyAffected"] == ["later"]
    # at its own revision the earlier study is applicable, and the later one is the changed one
    own = run(inv, up, base)
    assert dims(own, "earlier")[1:] == ("IDENTICAL", "CURRENT", "PREVIOUSLY_REPRODUCED", "NO_ACTION")
    assert dims(own, "later")[1] == "CHANGED" and dims(own, "later")[4] == "FULL_REVALIDATION"
    assert own["comparisons"][revised]["relation"] == "pinned-descends-from-target"


def test_a_later_study_that_does_not_name_the_earlier_one_does_not_supersede_it(succession: Any) -> None:
    up, inv, base, revised = succession
    apart = copy.deepcopy(inv)
    apart["studies"][1]["historical"]["follows"] = None
    r = run(apart, up, revised)
    assert dims(r, "earlier")[4] == "FULL_REVALIDATION" and ev.study(r, "earlier")["remeasuredBy"] == {}
    assert next(x for x in r["matrix"] if x["path"].endswith("/A.sol"))["measuredAtTheTargetBy"] == ["later"]


def test_a_follower_that_is_itself_changed_or_unverified_supersedes_nothing(succession: Any) -> None:
    up, inv, base, revised = succession
    again = up.commit("again", {"kernel/closure-a/contracts/A.sol": fx.A_SOL.replace("n += Lib.one()", "n += 7")})
    r = run(inv, up, again)
    assert dims(r, "later")[4] == "FULL_REVALIDATION" and dims(r, "earlier")[4] == "FULL_REVALIDATION"
    integ = fx.verified(inv)
    integ["later"] = {"status": "FAILED", "checks": []}
    assert dims(run(inv, up, revised, integrity=integ), "earlier")[4] == "FULL_REVALIDATION"


def test_a_follower_must_pin_every_changed_file_of_the_unit(succession: Any) -> None:
    up, inv, base, revised = succession
    partial = copy.deepcopy(inv)
    partial["studies"][1]["upstream"]["entries"] = [
        e for e in partial["studies"][1]["upstream"]["entries"] if not e["path"].endswith("README.md")
    ]
    r = run(partial, up, revised)
    # the follower measured the contract again but did not read the README this study pins
    assert ev.study(r, "earlier")["remeasuredBy"] == {"closure-a": "later"} and ev.study(r, "earlier")["rereadBy"] == {}
    assert dims(r, "earlier")[4] == "DOCUMENTATION_REVIEW" and ev.study(r, "earlier")["standing"] == "SUPERSEDED"


# --- reports ---------------------------------------------------------------------------------------------------------


def test_one_study_can_be_evaluated_alone(world: Any) -> None:
    up, base, inv = world
    obs = ob.observe(inv, GitStore(up.git_dir), base)
    r = ev.evaluate(inv, obs, fx.verified(inv), only=["two"])
    assert [s["id"] for s in r["studies"]] == ["two"]
    with pytest.raises(ev.EvaluationError):
        ev.evaluate(inv, obs, fx.verified(inv), only=["three"])


def test_the_same_inputs_give_the_same_report_bytes(world: Any) -> None:
    up, base, inv = world
    c = up.commit("byte", {"kernel/closure-a/contracts/Lib.sol": fx.LIB_SOL + "\n"})
    first, second = (ev.report_text(run(inv, up, c)) for _ in range(2))
    assert first == second and first.endswith("\n") and first.isascii()
    assert ev.report_text(run(inv, up, "main")) != first  # the name asked for is part of the report


def test_a_report_recomputes_from_what_it_holds(world: Any) -> None:
    up, base, inv = world
    r = run(inv, up, up.commit("docs", {"kernel/docs/NOTES.md": "# Notes\n"}))
    assert ev.verify_report(r, inv, fx.verified(inv)) == []
    tampered = copy.deepcopy(r)
    ev.study(tampered, "one")["dimensions"][E]["value"] = "NO_ACTION"
    assert ev.verify_report(tampered, inv, fx.verified(inv)) == ["the-report-is-not-what-its-observation-gives"]


def test_a_report_made_from_another_inventory_is_stale(world: Any) -> None:
    up, base, inv = world
    r = run(inv, up, base)
    newer = copy.deepcopy(inv)
    newer["studies"][0]["upstream"]["entries"][0]["sha512"] = "cd" * 64
    assert ev.verify_report(r, newer, fx.verified(newer)) == ["stale:the-inventory-is-not-the-one-the-report-was-made-from"]


def test_a_report_whose_evidence_no_longer_verifies_is_stale(world: Any) -> None:
    up, base, inv = world
    r = run(inv, up, base)
    now = fx.verified(inv)
    now["one"] = {"status": "FAILED", "checks": []}
    assert ev.verify_report(r, inv, now) == ["stale:the-historical-evidence-no-longer-verifies-as-the-report-states"]


def test_a_report_is_checked_against_the_store_when_one_is_given(world: Any) -> None:
    up, base, inv = world
    r = run(inv, up, "main")
    assert ev.verify_report(r, inv, fx.verified(inv), GitStore(up.git_dir)) == []
    up.commit("moved on", allow_empty=True)
    assert ev.verify_report(r, inv, fx.verified(inv), GitStore(up.git_dir)) == ["stale:the-name-asked-for-now-resolves-to-another-commit"]
    other = copy.deepcopy(r)
    other["observation"]["entries"]["kernel/docs/NOTES.md"]["sha512"] = "ef" * 64
    assert "the-observation-is-not-what-the-store-holds" in ev.verify_report(other, inv, fx.verified(inv), GitStore(up.git_dir))


# --- a set of revisions declared in advance --------------------------------------------------------------------------


def declared(up: fx.Upstream, base: str) -> tuple[dict[str, Any], dict[str, str]]:
    later = up.commit("nothing changed", allow_empty=True)
    changed = up.commit("byte", {"kernel/closure-a/contracts/Lib.sol": fx.LIB_SOL.replace("return 1;", "return 3;")})
    same = ["IDENTICAL", "CURRENT", "NO_ACTION", "APPLICABLE"]
    doc = {
        "revisions": [
            {"id": "a", "case": "own pin", "commit": base, "what": "pinned"},
            {"id": "b", "case": "A", "commit": later, "what": "moved"},
            {"id": "c", "case": "B", "commit": changed, "what": "changed"},
        ],
        "expectColumns": [B, C, E, "standing"],
        "expect": {
            "a": {"one": same, "two": same},
            "b": {"one": same, "two": same},
            "c": {"one": ["CHANGED", "CURRENT", "TARGETED_REVALIDATION", "PARTLY_APPLICABLE"], "two": same},
        },
        "sameContent": [["a", "b"]],
        "notEvaluated": [{"case": "D", "what": "not published", "why": "nothing to read"}],
    }
    return doc, {"a": base, "b": later, "c": changed}


def observed(inv: dict[str, Any], up: fx.Upstream, commits: dict[str, str]) -> dict[str, Any]:
    return {rid: ob.observe(inv, GitStore(up.git_dir), commit) for rid, commit in commits.items()}


def test_declared_revisions_are_evaluated_and_compared_with_what_was_declared(world: Any) -> None:
    up, base, inv = world
    doc, commits = declared(up, base)
    out = cs.run(inv, fx.verified(inv), doc, observed(inv, up, commits))
    matrix = out["matrix"]
    assert sorted(out["reports"]) == ["a", "b", "c"] and matrix["expectations"] == {
        "columns": [B, C, E, "standing"],
        "unmet": [],
        "sameContentAsDeclared": True,
        "allMet": True,
    }
    assert matrix["sameContent"] == [["a", "b"], ["c"]]
    assert [r["commit"] for r in matrix["revisions"]] == [base, commits["b"], commits["c"]]
    cell = matrix["cells"]["c"]["one"]
    assert cell["dimensions"] == {A: "VERIFIED", B: "CHANGED", C: "CURRENT", D: "PREVIOUSLY_REPRODUCED", E: "TARGETED_REVALIDATION"}
    assert (
        cell["standing"] == "PARTLY_APPLICABLE"
        and cell["revalidationScope"] == ["closure-a"]
        and cell["different"] == ["kernel/closure-a/contracts/Lib.sol"]
    )
    assert matrix["cells"]["b"]["one"]["different"] == [] and matrix["notEvaluated"] == doc["notEvaluated"]
    assert out["reports"]["c"] == ev.evaluate(inv, ob.observe(inv, GitStore(up.git_dir), commits["c"]), fx.verified(inv))


def test_a_cell_that_is_not_as_declared_is_reported(world: Any) -> None:
    up, base, inv = world
    doc, commits = declared(up, base)
    doc["expect"]["c"]["one"][2] = "NO_ACTION"
    del doc["expect"]["b"]["two"]
    doc["sameContent"] = [["a", "c"]]
    matrix = cs.run(inv, fx.verified(inv), doc, observed(inv, up, commits))["matrix"]
    assert matrix["expectations"]["unmet"] == [
        {"revision": "b", "study": "two", "column": "every column", "expected": None, "observed": "not declared"},
        {"revision": "c", "study": "one", "column": E, "expected": "NO_ACTION", "observed": "TARGETED_REVALIDATION"},
    ]
    assert matrix["expectations"]["sameContentAsDeclared"] is False and matrix["expectations"]["allMet"] is False


def test_a_declared_revision_must_be_the_commit_observed(world: Any) -> None:
    up, base, inv = world
    doc, commits = declared(up, base)
    obs = observed(inv, up, commits)
    with pytest.raises(ev.EvaluationError, match="is of another commit"):
        cs.run(inv, fx.verified(inv), doc, {**obs, "a": obs["b"]})
    with pytest.raises(ev.EvaluationError, match="no observation"):
        cs.run(inv, fx.verified(inv), doc, {k: v for k, v in obs.items() if k != "c"})


# --- every value and every reason is asserted somewhere (the cases below were found by the mutation run) -------------


def unit(report: dict[str, Any], sid: str, uid: str) -> dict[str, Any]:
    return next(u for u in ev.study(report, sid)["units"] if u["id"] == uid)


def dim(report: dict[str, Any], sid: str, name: str) -> dict[str, Any]:
    return ev.study(report, sid)["dimensions"][name]  # type: ignore[no-any-return]


def pinned_study(up: fx.Upstream, sid: str, commit: str, units: list[str], follows: str | None = None) -> dict[str, Any]:
    """A study that pins the named units at a commit, with the digests the files have at that commit."""
    s = fx.study(sid, commit, units, follows=follows)
    store = GitStore(up.git_dir)
    for e in s["upstream"]["entries"]:
        data = store.read(commit, e["path"])
        assert data is not None
        e["sha512"] = fx.sha512(data)
    return s


def link_where_a_file_was(up: fx.Upstream, path: str, to: str) -> str:
    """A commit in which the path holds a link to another repository's commit instead of a file."""
    (up.root / path).unlink()
    up.git("update-index", "--force-remove", path)
    up.git("update-index", "--add", "--cacheinfo", f"160000,{to},{path}")
    up.git("commit", "-q", "-m", "a link where a file was")
    return up.git("rev-parse", "HEAD").strip()


def test_when_nothing_changed_every_answer_says_why(world: Any) -> None:
    up, base, inv = world
    r = run(inv, up, base)
    assert dim(r, "one", A) == {
        "value": "VERIFIED",
        "reasons": ["the-sealed-package-verifies-against-its-recorded-identities"],
        "evidence": ["1 checks hold"],
    }
    assert dim(r, "one", B)["evidence"] == ["8 inputs compared by SHA-512"]
    assert dim(r, "one", C) == {
        "value": "CURRENT",
        "reasons": ["every-recorded-document-has-its-recorded-digest"],
        "evidence": ["4 documents compared by SHA-512"],
    }
    assert dim(r, "one", D)["evidence"] == ["two-runs-at-sealing in evidence/one"]
    assert dim(r, "one", E) == {"value": "NO_ACTION", "reasons": ["nothing-this-study-depends-on-changed"], "evidence": []}
    assert r["comparisons"][base] == {"pinnedAvailable": True, "relation": "same-commit", "sameTree": True, "changes": []}
    assert unit(r, "one", "closure-a") == {
        "id": "closure-a",
        "kind": "closure",
        "directory": "kernel/closure-a",
        "sourceIdentity": "IDENTICAL",
        "artifactIdentity": "EXPECTED_IDENTICAL",
        "behaviour": "OBSERVED_ON_IDENTICAL_INPUTS",
        "documents": "CURRENT",
        "sameTree": True,
        "different": [],
        "remeasuredBy": None,
        "documentsOpen": [],
        "reasons": [],
    }
    docs = unit(r, "one", "docs")
    assert (docs["sourceIdentity"], docs["artifactIdentity"], docs["behaviour"], docs["documents"]) == (
        "NOT_APPLICABLE",
        "NOT_APPLICABLE",
        "NOT_APPLICABLE",
        "CURRENT",
    )
    assert unit(r, "one", "verifier")["documents"] == "NOT_APPLICABLE"
    solidity = [p for p in fx.BASE_FILES if p.endswith(".sol")]
    assert set(r["observation"]["sources"]) == {fx.sha512(fx.BASE_FILES[p].encode()) for p in solidity}
    assert r["observation"]["sources"][fx.sha512(fx.A_SOL.encode())]["imports"] == ["./Lib.sol"]
    assert r["observation"]["trees"] == {d: up.git("rev-parse", f"{base}:{d}").strip() for d in fx.UNIT_DIRS.values()}
    assert r["observation"]["entries"]["kernel/docs/NOTES.md"] == {
        "present": True,
        "type": "blob",
        "mode": "100644",
        "gitObject": up.git("rev-parse", f"{base}:kernel/docs/NOTES.md").strip(),
        "sha512": fx.sha512(fx.BASE_FILES["kernel/docs/NOTES.md"].encode()),
        "bytes": str(len(fx.BASE_FILES["kernel/docs/NOTES.md"])),
    }


def test_a_changed_contract_is_reported_in_every_place(world: Any) -> None:
    up, base, inv = world
    path = "kernel/closure-b/contracts/B.sol"
    r = run(inv, up, up.commit("b", {path: fx.B_SOL.replace("uint256 public m;", "uint256 public m = 1;")}))
    assert dim(r, "one", B) == {"value": "CHANGED", "reasons": ["recorded-inputs-differ-at-the-target"], "evidence": [path]}
    assert dim(r, "one", E) == {
        "value": "TARGETED_REVALIDATION",
        "reasons": ["executable-or-compilation-inputs-changed"],
        "evidence": ["closure-b"],
    }
    assert dim(r, "two", E)["value"] == "FULL_REVALIDATION"
    b, a = unit(r, "one", "closure-b"), unit(r, "one", "closure-a")
    assert (b["sameTree"], b["different"], b["documents"], b["reasons"]) == (False, [path], "CURRENT", [ev.METADATA])
    assert (a["sameTree"], a["different"], a["reasons"]) == (True, [], [])
    assert r["comparisons"][base]["changes"] == [
        {
            "path": path,
            "status": "M",
            "class": "contract-source",
            "relation": "recorded-input",
            "studies": ["one", "two"],
            "beside": ["closure-b"],
        }
    ]
    (row,) = r["matrix"]
    assert row["recorded"] == [
        {
            "commit": base,
            "sha512": fx.sha512(fx.B_SOL.encode()),
            "status": "CHANGED",
            "class": "contract-source-code",
            "studies": ["one", "two"],
        }
    ]
    assert row["directlyAffected"] == ["one", "two"]
    assert (row["indirectlyAffected"], row["measuredAtTheTargetBy"], row["interpretation"]) == ([], [], [])
    assert row["revalidation"] == {"one": ["closure-b"], "two": ["closure-b"]} and row["kind"] == "contract-source"


def test_added_changed_and_deleted_paths_are_told_apart(world: Any) -> None:
    up, base, inv = world
    r = run(inv, up, up.commit("mixed", {"other/new.txt": "new\n", "other/unrelated.txt": None, "package.json": "{}\n"}))
    assert {x["path"]: x["status"] for x in r["comparisons"][base]["changes"]} == {
        "other/new.txt": "A",
        "other/unrelated.txt": "D",
        "package.json": "M",
    }
    assert r["comparisons"][base]["sameTree"] is False


def test_a_link_where_verifier_source_was_is_unreadable_and_leaves_the_closures_unknown(world: Any) -> None:
    up, base, inv = world
    r = run(inv, up, link_where_a_file_was(up, "kernel/verifier/vendor/v/src/V.sol", base))
    assert r["observation"]["entries"]["kernel/verifier/vendor/v/src/V.sol"] == {
        "present": True,
        "type": "commit",
        "mode": "160000",
        "gitObject": base,
        "sha512": None,
        "bytes": None,
    }
    assert dim(r, "one", B) == {"value": "INDETERMINATE", "reasons": ["target-object-unreadable"], "evidence": []}
    assert dims(r, "one") == ("VERIFIED", "INDETERMINATE", "CURRENT", "PREVIOUSLY_REPRODUCED", "MANUAL_REVIEW")
    assert reasons(r, "one", E) == ["a-dimension-is-indeterminate"] and ev.study(r, "one")["standing"] == "INDETERMINATE"
    v, a = unit(r, "one", "verifier"), unit(r, "one", "closure-a")
    assert (v["sourceIdentity"], v["artifactIdentity"], v["behaviour"]) == ("INDETERMINATE", "UNKNOWN", "UNKNOWN")
    assert (a["sourceIdentity"], a["artifactIdentity"], a["behaviour"], a["reasons"]) == ("IDENTICAL", "EXPECTED_IDENTICAL", "UNKNOWN", [])
    assert ev.study(r, "one")["changes"] == [] and ev.study(r, "one")["revalidationScope"] == []


def test_a_link_where_a_document_was_leaves_the_sources_identical(world: Any) -> None:
    up, base, inv = world
    r = run(inv, up, link_where_a_file_was(up, "kernel/docs/NOTES.md", base))
    assert dims(r, "one") == ("VERIFIED", "IDENTICAL", "INDETERMINATE", "PREVIOUSLY_REPRODUCED", "MANUAL_REVIEW")
    assert reasons(r, "one", C) == ["target-object-unreadable"] and reasons(r, "one", E) == ["a-dimension-is-indeterminate"]
    assert unit(r, "one", "docs")["documents"] == "INDETERMINATE" and ev.study(r, "one")["standing"] == "INDETERMINATE"
    assert unit(r, "one", "closure-a")["sourceIdentity"] == "IDENTICAL" and ev.study(r, "two")["standing"] == "APPLICABLE"
    assert dims(r, "two")[4] == "NO_ACTION"


def test_the_document_answer_has_its_own_reasons(world: Any) -> None:
    up, base, inv = world
    later = up.commit("later", allow_empty=True)
    wrong = copy.deepcopy(inv)
    next(e for e in wrong["studies"][0]["upstream"]["entries"] if e["path"] == "kernel/docs/NOTES.md")["sha512"] = "ab" * 64
    r = run(wrong, up, later)
    assert dims(r, "one")[1:3] == ("IDENTICAL", "INDETERMINATE") and reasons(r, "one", C) == ["recorded-digest-is-not-the-pinned-source"]
    assert unit(r, "one", "docs")["documents"] == "INDETERMINATE" and unit(r, "one", "closure-a")["documents"] == "CURRENT"
    ghost = copy.deepcopy(inv)
    ghost["studies"][0]["upstream"]["entries"].append(
        {
            "commit": base,
            "role": "only",
            "unit": "docs",
            "path": "kernel/docs/GHOST.md",
            "sha512": "ab" * 64,
            "category": "documentary",
            "kind": "document",
        }
    )
    r = run(ghost, up, later)
    assert dims(r, "one")[1:3] == ("IDENTICAL", "INDETERMINATE") and reasons(r, "one", C) == ["pinned-source-missing"]
    unclassified = copy.deepcopy(inv)
    unclassified["studies"][1]["upstream"]["entries"][0]["category"] = "unclassified"
    assert reasons(run(unclassified, up, later), "two", C) == ["incomplete-inventory"]


def test_a_wrong_source_digest_leaves_the_documents_current(world: Any) -> None:
    up, base, inv = world
    bad = copy.deepcopy(inv)
    bad["studies"][1]["upstream"]["entries"][0]["sha512"] = "ab" * 64
    r = run(bad, up, up.commit("later", allow_empty=True))
    assert dims(r, "two")[1:3] == ("INDETERMINATE", "CURRENT") and reasons(r, "two", B) == ["recorded-digest-is-not-the-pinned-source"]
    b = unit(r, "two", "closure-b")
    assert (b["sourceIdentity"], b["artifactIdentity"], b["behaviour"]) == ("INDETERMINATE", "UNKNOWN", "UNKNOWN")
    assert unit(r, "two", "verifier")["sourceIdentity"] == "IDENTICAL" and ev.study(r, "two")["standing"] == "INDETERMINATE"


def test_an_observation_that_lacks_a_path_gives_no_answer_for_it(world: Any) -> None:
    up, base, inv = world
    narrow = ob.observe(fx.inventory(inv["studies"][1]), GitStore(up.git_dir), base)
    r = ev.evaluate(inv, narrow, fx.verified(inv))
    assert reasons(r, "one", B) == ["pinned-source-missing", "target-object-unreadable"] and dims(r, "one")[4] == "MANUAL_REVIEW"
    assert reasons(r, "one", C) == ["pinned-source-missing", "target-object-unreadable"]
    assert dims(r, "two") == ("VERIFIED", "IDENTICAL", "CURRENT", "PREVIOUSLY_REPRODUCED", "NO_ACTION")


def test_a_run_is_reproduced_only_when_every_record_is_the_same(world: Any) -> None:
    up, base, inv = world
    assert dim(run(inv, up, base, execution=execution(inv, "one")), "one", D)["evidence"] == ["1 records compared"]
    both = {**inv, "runRecords": ["records/world.json", "records/analysis.json"]}
    mixed = execution(
        both, "one", records=[{"record": "records/world.json", "identical": True}, {"record": "records/analysis.json", "identical": False}]
    )
    assert dim(run(both, up, base, execution=mixed), "one", D) == {
        "value": "FAILED",
        "reasons": ["run-record-supplied-differs-from-the-sealed-records"],
        "evidence": ["records/analysis.json"],
    }
    loose = execution(inv, "one", records=[{"record": "records/world.json", "identical": "yes"}])
    assert dim(run(inv, up, base, execution=loose), "one", D)["value"] == "FAILED"
    assert reasons(run(inv, up, base, execution=execution(inv, "one", records=[])), "one", D) == ["run-record-has-no-records"]


def test_sealed_reproductions_must_all_be_identical(world: Any) -> None:
    up, base, inv = world
    two = copy.deepcopy(inv)
    two["studies"][0]["historical"]["reproductions"].append(
        {"kind": "replay-in-a-later-study", "package": "evidence/two", "labCommit": "c" * 40, "allIdentical": False, "records": "7"}
    )
    assert dim(run(two, up, base), "one", D) == {
        "value": "FAILED",
        "reasons": ["a-sealed-reproduction-differs"],
        "evidence": ["evidence/two"],
    }
    two["studies"][0]["historical"]["reproductions"][1]["allIdentical"] = "yes"
    assert dim(run(two, up, base), "one", D)["value"] == "FAILED"
    none = copy.deepcopy(inv)
    none["studies"][0]["historical"]["reproductions"] = []
    assert reasons(run(none, up, base), "one", D) == ["no-reproduction-on-record"]
    del none["studies"][0]["historical"]["reproductions"]
    r = run(none, up, base)
    assert reasons(r, "one", D) == ["reproduction-records-unreadable"] and reasons(r, "one", E) == ["reproduction-records-unavailable"]


def test_the_evidence_answer_names_the_checks_that_failed(world: Any) -> None:
    up, base, inv = world
    integ = fx.verified(inv)
    integ["one"] = {
        "status": "FAILED",
        "checks": [{"id": "held", "holds": True, "detail": ""}, {"id": "did-not-hold", "holds": False, "detail": ""}],
    }
    integ["two"] = {"status": "FAILED", "checks": []}
    r = run(inv, up, base, integrity=integ)
    assert dim(r, "one", A) == {"value": "FAILED", "reasons": ["did-not-hold"], "evidence": []}
    assert reasons(r, "two", A) == ["the-sealed-package-does-not-verify"]
    r = run(inv, up, base, integrity={"one": {"status": "SOMETHING_ELSE", "checks": []}})
    assert dim(r, "one", A) == {"value": "UNAVAILABLE", "reasons": ["no-integrity-result"], "evidence": []} and reasons(r, "two", A) == [
        "no-integrity-result"
    ]
    unavailable = fx.verified(inv)
    unavailable["one"] = {"status": "UNAVAILABLE", "checks": [{"id": "cannot-read", "holds": False, "detail": ""}]}
    assert dim(run(inv, up, base, integrity=unavailable), "one", A)["reasons"] == ["cannot-read"]


def test_documents_and_sources_added_beside_a_unit_are_matched_to_what_the_unit_holds(world: Any) -> None:
    up, base, inv = world
    r = run(
        inv,
        up,
        up.commit(
            "added",
            {
                "kernel/closure-b/CHANGES.md": "# Changes\n",
                "kernel/verifier/NOTES.md": "# Notes\n",
                "kernel/docs/Odd.sol": "contract Odd {}\n",
            },
        ),
    )
    # closure B has a README among its inputs; the verifier has no document and the documents have no source
    assert ev.study(r, "one")["notes"] == ["document-added-beside-a-unit:kernel/closure-b/CHANGES.md"]
    assert ev.study(r, "two")["notes"] == ["document-added-beside-a-unit:kernel/closure-b/CHANGES.md"]
    assert dim(r, "two", E) == {
        "value": "DOCUMENTATION_REVIEW",
        "reasons": ["documents-added-beside-the-documents-read"],
        "evidence": ["kernel/closure-b/CHANGES.md"],
    }
    both = run(inv, up, up.commit("and changed", {"kernel/closure-b/README.md": "# Closure B\n\nRewritten.\n"}))
    assert dim(both, "two", E) == {
        "value": "DOCUMENTATION_REVIEW",
        "reasons": ["recorded-documents-changed", "documents-added-beside-the-documents-read"],
        "evidence": ["kernel/closure-b/README.md", "kernel/closure-b/CHANGES.md"],
    }
    assert reasons(both, "two", C) == ["recorded-documents-differ-at-the-target"] and dim(both, "two", C)["evidence"] == [
        "kernel/closure-b/README.md"
    ]


def test_a_document_a_follower_pins_is_not_one_the_earlier_study_must_be_read_against(tmp_path: Path) -> None:
    up, base = fx.upstream(tmp_path)
    revised = up.commit(
        "revised", {"kernel/closure-a/README.md": "# Closure A\n\nRevised.\n", "kernel/closure-a/RESPONSE.md": "# Response\n"}
    )
    later = pinned_study(up, "later", revised, ["closure-a"], follows="earlier")
    response = {
        "commit": revised,
        "role": "only",
        "unit": "closure-a",
        "path": "kernel/closure-a/RESPONSE.md",
        "sha512": fx.sha512(b"# Response\n"),
        "category": "documentary",
        "kind": "document",
    }
    reads_it = copy.deepcopy(later)
    reads_it["upstream"]["entries"].append(response)
    r = run(fx.inventory(fx.study("earlier", base, ["closure-a"]), reads_it), up, revised)
    assert (
        ev.study(r, "earlier")["notes"] == []
        and dims(r, "earlier")[4] == "NO_ACTION"
        and ev.study(r, "earlier")["rereadBy"] == {"kernel/closure-a/README.md": "later"}
    )
    r = run(fx.inventory(fx.study("earlier", base, ["closure-a"]), later), up, revised)
    assert ev.study(r, "earlier")["notes"] == ["document-added-beside-a-unit:kernel/closure-a/RESPONSE.md"]
    assert dims(r, "earlier")[4] == "DOCUMENTATION_REVIEW" and ev.study(r, "earlier")["rereadBy"] == {"kernel/closure-a/README.md": "later"}
    assert ev.study(r, "later")["notes"] == [] and dims(r, "later")[4] == "NO_ACTION"


def chain(tmp_path: Path) -> tuple[fx.Upstream, str, str, str]:
    up, base = fx.upstream(tmp_path)
    second = up.commit("second", {"kernel/closure-a/contracts/A.sol": fx.A_SOL.replace("n += Lib.one()", "n += 2")})
    third = up.commit("third", {"kernel/closure-a/contracts/A.sol": fx.A_SOL.replace("n += Lib.one()", "n += 3")})
    return up, base, second, third


def test_succession_passes_through_the_studies_in_between(tmp_path: Path) -> None:
    up, base, second, third = chain(tmp_path)
    inv = fx.inventory(
        pinned_study(up, "s1", base, ["closure-a"]),
        pinned_study(up, "s2", second, ["closure-a"], follows="s1"),
        pinned_study(up, "s3", third, ["closure-a"], follows="s2"),
    )
    r = run(inv, up, third)
    assert ev.study(r, "s1")["remeasuredBy"] == {"closure-a": "s3"} and ev.study(r, "s2")["remeasuredBy"] == {"closure-a": "s3"}
    assert [dims(r, s)[4] for s in ("s1", "s2", "s3")] == ["NO_ACTION", "NO_ACTION", "NO_ACTION"]
    assert [ev.study(r, s)["standing"] for s in ("s1", "s2", "s3")] == ["SUPERSEDED", "SUPERSEDED", "APPLICABLE"]
    row = next(x for x in r["matrix"] if x["path"].endswith("/A.sol"))
    assert [(p["commit"], p["status"], p["class"], p["studies"]) for p in row["recorded"]] == [
        (base, "CHANGED", "contract-source-code", ["s1"]),
        (second, "CHANGED", "contract-source-code", ["s2"]),
    ]
    assert row["recorded"][0]["sha512"] == fx.sha512(fx.A_SOL.encode())
    assert (row["directlyAffected"], row["indirectlyAffected"], row["measuredAtTheTargetBy"], row["interpretation"]) == (
        ["s1", "s2"],
        ["s3"],
        ["s3"],
        [],
    )
    # at the second revision the third study is the changed one and the second supersedes the first
    r = run(inv, up, second)
    assert ev.study(r, "s1")["remeasuredBy"] == {"closure-a": "s2"} and dims(r, "s3")[4] == "FULL_REVALIDATION"


def test_the_first_follower_that_measured_the_unit_again_is_the_one_named(tmp_path: Path) -> None:
    up, base, second, _ = chain(tmp_path)
    inv = fx.inventory(
        pinned_study(up, "s1", base, ["closure-a"]),
        pinned_study(up, "s2", second, ["closure-a"], follows="s1"),
        pinned_study(up, "s3", second, ["closure-a"], follows="s2"),
    )
    assert ev.study(run(inv, up, second), "s1")["remeasuredBy"] == {"closure-a": "s2"}


def test_an_unnamed_later_study_is_a_matter_of_judgment(succession: Any) -> None:
    up, inv, base, revised = succession
    apart = copy.deepcopy(inv)
    apart["studies"][1]["historical"]["follows"] = None
    row = next(x for x in run(apart, up, revised)["matrix"] if x["path"].endswith("/A.sol"))
    assert row["interpretation"] == ["another-study-measured-these-bytes:whether-it-covers-this-studys-observations-is-a-research-judgment"]
    declared_row = next(x for x in run(inv, up, revised)["matrix"] if x["path"].endswith("/A.sol"))
    assert declared_row["interpretation"] == [] and declared_row["revalidation"] == {"earlier": []}


def test_a_closure_is_measured_again_only_with_the_verifier_it_calls(tmp_path: Path) -> None:
    up, base = fx.upstream(tmp_path)
    changed = up.commit("dep", {"kernel/verifier/vendor/d/D.sol": fx.D_SOL.replace("return 2;", "return 4;")})
    old = fx.study("old", base, ["closure-a", "verifier"])
    both = run(fx.inventory(old, pinned_study(up, "new", changed, ["closure-a", "verifier"], follows="old")), up, changed)
    assert ev.study(both, "old")["remeasuredBy"] == {"closure-a": "new", "verifier": "new"}
    assert dims(both, "old")[4] == "NO_ACTION" and ev.study(both, "old")["standing"] == "SUPERSEDED"
    verifier_only = run(fx.inventory(old, pinned_study(up, "new", changed, ["verifier"], follows="old")), up, changed)
    assert ev.study(verifier_only, "old")["remeasuredBy"] == {"verifier": "new"} and ev.study(verifier_only, "old")[
        "revalidationScope"
    ] == ["closure-a"]
    assert dims(verifier_only, "old")[4] == "FULL_REVALIDATION" and ev.study(verifier_only, "old")["standing"] == "NOT_APPLICABLE"
    closure_only = run(fx.inventory(old, pinned_study(up, "new", changed, ["closure-a"], follows="old")), up, changed)
    assert ev.study(closure_only, "old")["remeasuredBy"] == {} and ev.study(closure_only, "old")["revalidationScope"] == [
        "closure-a",
        "verifier",
    ]


def test_one_missing_pinned_commit_of_two_leaves_only_what_was_pinned_there_unknown(world: Any) -> None:
    up, base, inv = world
    split = copy.deepcopy(inv)
    for e in split["studies"][0]["upstream"]["entries"]:
        if e["unit"] == "closure-a":
            e["commit"] = "d" * 40
    r = run(split, up, up.commit("later", allow_empty=True))
    assert reasons(r, "one", B) == ["pinned-commit-not-in-the-store"] and dims(r, "one")[4] == "MANUAL_REVIEW"
    assert dims(r, "two")[4] == "NO_ACTION"
    a, b = unit(r, "one", "closure-a"), unit(r, "one", "closure-b")
    assert (a["sourceIdentity"], a["sameTree"]) == ("INDETERMINATE", None) and (b["sourceIdentity"], b["sameTree"]) == ("IDENTICAL", True)


def test_a_unit_pinned_at_two_commits_has_no_single_tree_to_compare(world: Any) -> None:
    up, base, inv = world
    later = up.commit("later", allow_empty=True)
    twice = copy.deepcopy(inv)
    twice["studies"][1]["upstream"]["entries"] += [
        dict(e, commit=later) for e in twice["studies"][1]["upstream"]["entries"] if e["unit"] == "verifier"
    ]
    r = run(twice, up, later)
    assert unit(r, "two", "verifier")["sameTree"] is None and unit(r, "two", "closure-b")["sameTree"] is True
    assert dims(r, "two") == ("VERIFIED", "IDENTICAL", "CURRENT", "PREVIOUSLY_REPRODUCED", "NO_ACTION")


def test_what_is_named_as_missing_or_moved_is_only_that(world: Any) -> None:
    up, base, inv = world
    up.git("mv", "kernel/closure-a/contracts/Lib.sol", "kernel/closure-a/contracts/Library.sol")
    moved = up.commit("moved and changed", {"kernel/closure-b/contracts/B.sol": fx.B_SOL + "\n"})
    r = run(inv, up, moved)
    assert dim(r, "one", E) == {
        "value": "MANUAL_REVIEW",
        "reasons": ["recorded-input-moved"],
        "evidence": ["kernel/closure-a/contracts/Lib.sol"],
    }
    assert [c["path"] for c in ev.study(r, "one")["changes"]] == ["kernel/closure-a/contracts/Lib.sol", "kernel/closure-b/contracts/B.sol"]
    gone = up.commit("and a document removed", {"kernel/docs/NOTES.md": None})
    r = run(inv, up, gone)
    assert dim(r, "one", E) == {
        "value": "MANUAL_REVIEW",
        "reasons": ["recorded-input-missing-at-the-target"],
        "evidence": ["kernel/docs/NOTES.md"],
    }
    assert unit(r, "one", "docs")["sameTree"] is None and r["observation"]["trees"]["kernel/docs"] is None
    assert ev.study(r, "one")["standing"] == "NOT_APPLICABLE"


def test_a_revision_older_than_the_pinned_commit_lacks_the_input_rather_than_having_lost_it(tmp_path: Path) -> None:
    up = fx.Upstream(tmp_path / "upstream")
    first = up.commit("first", {k: v for k, v in fx.BASE_FILES.items() if k != "kernel/docs/NOTES.md"})
    base = up.commit("documents", {"kernel/docs/NOTES.md": fx.BASE_FILES["kernel/docs/NOTES.md"]})
    r = run(fx.inventory(fx.study("one", base, ["closure-a", "docs"])), up, first)
    (ch,) = ev.study(r, "one")["changes"]
    assert (ch["status"], ch["class"]) == ("MISSING", "absent-at-an-earlier-revision") and r["comparisons"][base][
        "relation"
    ] == "pinned-descends-from-target"
    assert dims(r, "one") == ("VERIFIED", "IDENTICAL", "CHANGED", "PREVIOUSLY_REPRODUCED", "MANUAL_REVIEW")
    assert reasons(r, "one", E) == ["recorded-input-absent-at-an-earlier-revision"]


def test_a_quotation_in_a_document_that_is_gone_cannot_be_as_recorded(tmp_path: Path) -> None:
    up, base = fx.upstream(tmp_path)
    quoted = [{"id": "S-1", "path": "kernel/docs/NOTES.md", "text": "never stated anywhere", "absent": True}]
    r = run(fx.inventory(fx.study("one", base, ["docs"], statements=quoted)), up, up.commit("gone", {"kernel/docs/NOTES.md": None}))
    assert ev.study(r, "one")["statements"] == [
        {"id": "S-1", "path": "kernel/docs/NOTES.md", "recordedAbsent": True, "found": None, "asRecorded": False}
    ]


def test_a_study_that_is_not_in_a_report_is_refused(world: Any) -> None:
    up, base, inv = world
    r = run(inv, up, base, only=["two"])
    with pytest.raises(ev.EvaluationError, match="no study one in the report"):
        ev.study(r, "one")
    assert ev.verify_report(r, inv, fx.verified(inv)) == [] and r["matrix"] == []
    whole = run(inv, up, base)
    assert ev.verify_report(whole, inv, fx.verified(inv)) == [] and ev.inventory_sha512(inv) == whole["inventory"]["sha512"]
    other_tool = copy.deepcopy(whole)
    other_tool["tool"]["version"] = "0"
    assert ev.verify_report(other_tool, inv, fx.verified(inv)) == ["stale:the-report-was-made-by-another-version-of-the-tool"]


def test_comment_and_string_edges() -> None:
    assert sol.strip_comments("a/**/b") == "a b" and sol.strip_comments("/*x*/b") == " b"
    assert sol.strip_comments("a /* never closed") == "a  " and sol.strip_comments("a/*") == "a "
    assert sol.strip_comments("x // tail") == "x " and sol.strip_comments("a//") == "a"
    assert sol.strip_comments("x / y") == "x / y" and sol.strip_comments("x /") == "x /"
    assert sol.strip_comments('s = "a\\\\"; // c\n') == 's = "a\\\\"; \n'
    assert sol.strip_comments('"a\\"b" // c') == '"a\\"b" ' and sol.strip_comments('"abc" // c') == '"abc" '
    assert sol.strip_comments("'it' // c") == "'it' " and sol.strip_comments('"s"//c') == '"s"'
    assert sol.strip_comments('"open // not a comment\nnext // c') == '"open // not a comment\nnext '
    assert sol.strip_comments('"') == '"' and sol.strip_comments("") == ""
    assert sol.code_text("a/**/b") == "a b" != sol.code_text("ab") and sol.code_text("  a\n\n b  ") == "a b"


def test_the_longest_remapping_wins() -> None:
    maps = {"dep/": "x/", "dep/sub/": "y/"}
    assert sol.resolve("a.sol", "dep/sub/Z.sol", maps) == "y/Z.sol" and sol.resolve("a.sol", "dep/Z.sol", maps) == "x/Z.sol"
    assert sol.resolve("a/b.sol", "./c.sol", maps) == "a/c.sol" and sol.resolve("b.sol", "./c.sol", maps) == "c.sol"


def test_a_replacement_object_is_not_honoured(world: Any) -> None:
    up, base, _ = world
    original = up.git("rev-parse", f"{base}:kernel/docs/NOTES.md").strip()
    up.git("replace", original, up.git("rev-parse", f"{base}:kernel/closure-b/README.md").strip())
    assert GitStore(up.git_dir).read(base, "kernel/docs/NOTES.md") == fx.BASE_FILES["kernel/docs/NOTES.md"].encode()


def test_what_the_store_holds_and_what_it_refuses(world: Any, tmp_path: Path) -> None:
    up, base, _ = world
    st = GitStore(up.git_dir)
    assert st.has(base) and not st.has("f" * 40) and not st.has("main") and not st.has(base[:12])
    assert st.tree_id(base, "kernel/docs") == up.git("rev-parse", f"{base}:kernel/docs").strip()
    assert st.tree_id(base, "kernel/absent") is None and st.tree_id(base, "kernel/docs/NOTES.md") is None
    assert st.commit_info(base) == {"tree": up.git("rev-parse", f"{base}^{{tree}}").strip(), "parents": []}
    assert st.is_ancestor(base, base) and st.ls_tree(base)["kernel/docs/NOTES.md"]["mode"] == "100644"
    with pytest.raises(StoreError) as e:
        st.blob("0" * 40)
    assert (e.value.code, e.value.detail, str(e.value)) == ("git-failed", "git cat-file failed", "git-failed: git cat-file failed")
    with pytest.raises(StoreError) as e:
        GitStore(tmp_path / "absent")
    assert str(e.value) == "store-not-found: not a directory"
    (tmp_path / "plain").mkdir()
    with pytest.raises(StoreError) as e:
        GitStore.from_checkout(tmp_path / "plain")
    assert (e.value.code, e.value.detail) == ("checkout-not-readable", "git rev-parse failed")
    with pytest.raises(StoreError) as e:
        st.resolve("no-such")
    assert str(e.value) == "unknown-revision: no such commit in the store"


def test_an_unknown_revision_is_recorded_as_such(world: Any) -> None:
    up, _, inv = world
    obs = ob.observe(inv, GitStore(up.git_dir), "no-such")
    assert obs["target"] == {
        "requested": "no-such",
        "commit": None,
        "tree": None,
        "parents": [],
        "available": False,
        "resolvedAgain": None,
        "moved": False,
    }
    assert (obs["entries"], obs["pinned"], obs["trees"], obs["sources"]) == ({}, {}, {}, {})


def test_a_run_counts_only_when_the_inventoried_harness_made_it(world: Any) -> None:
    up, base, inv = world
    bound = {**inv, "harness": {"setSha512": "aa" * 64}}
    ours = {**execution(bound, "one"), "harnessSetSha512": "aa" * 64}
    assert dims(run(bound, up, base, execution=ours), "one")[3] == "REPRODUCED"
    r = run(bound, up, base, execution={**ours, "harnessSetSha512": "bb" * 64})
    assert dims(r, "one")[3:] == ("UNAVAILABLE", "MANUAL_REVIEW") and reasons(r, "one", D) == ["run-record-names-another-harness"]
    nameless = {k: v for k, v in ours.items() if k != "harnessSetSha512"}
    assert dims(run(bound, up, base, execution=nameless), "one")[3] == "UNAVAILABLE"  # a run that names no harness
    assert dims(run(bound, up, base), "one")[3] == "PREVIOUSLY_REPRODUCED" and dims(r, "two")[3] == "PREVIOUSLY_REPRODUCED"


def test_a_follower_whose_documents_changed_again_still_supersedes_the_sources(succession: Any) -> None:
    up, inv, base, revised = succession
    r = run(
        inv, up, up.commit("the README corrected once more", {"kernel/closure-a/README.md": "# Closure A\n\nNow by two, stated exactly.\n"})
    )
    assert dims(r, "later") == ("VERIFIED", "IDENTICAL", "CHANGED", "PREVIOUSLY_REPRODUCED", "DOCUMENTATION_REVIEW")
    assert dims(r, "earlier") == ("VERIFIED", "CHANGED", "CHANGED", "PREVIOUSLY_REPRODUCED", "DOCUMENTATION_REVIEW")
    earlier = ev.study(r, "earlier")
    assert (earlier["remeasuredBy"], earlier["rereadBy"], earlier["revalidationScope"], earlier["standing"]) == (
        {"closure-a": "later"},
        {},
        [],
        "SUPERSEDED",
    )
    assert reasons(r, "earlier", E) == ["recorded-documents-changed"] and dim(r, "earlier", E)["evidence"] == ["kernel/closure-a/README.md"]
    assert (unit(r, "earlier", "closure-a")["remeasuredBy"], unit(r, "earlier", "closure-a")["documentsOpen"]) == (
        "later",
        ["kernel/closure-a/README.md"],
    )
    # at the revision the follower pinned, it read the documents again as well
    own = run(inv, up, revised)
    assert ev.study(own, "earlier")["rereadBy"] == {"kernel/closure-a/README.md": "later"} and dim(own, "earlier", E)["evidence"] == [
        "later"
    ]
    assert unit(own, "earlier", "closure-a")["documentsOpen"] == [] and ev.study(own, "earlier")["documentsOpen"] == []


def test_documents_can_be_read_again_by_a_follower_that_measured_nothing_again(tmp_path: Path) -> None:
    up, base = fx.upstream(tmp_path)
    noted = up.commit("notes", {"kernel/docs/NOTES.md": "# Notes\n\nRewritten.\n"})
    inv = fx.inventory(fx.study("earlier", base, ["closure-a", "docs"]), pinned_study(up, "later", noted, ["docs"], follows="earlier"))
    r = run(inv, up, noted)
    assert dims(r, "earlier") == ("VERIFIED", "IDENTICAL", "CHANGED", "PREVIOUSLY_REPRODUCED", "NO_ACTION")
    assert ev.study(r, "earlier")["rereadBy"] == {"kernel/docs/NOTES.md": "later"} and ev.study(r, "earlier")["remeasuredBy"] == {}
    assert reasons(r, "earlier", E) == ["changed-inputs-measured-by-a-study-that-follows-this-one"]
    fewer = copy.deepcopy(inv)
    fewer["studies"][1]["upstream"]["entries"] = []
    assert dims(run(fewer, up, noted), "earlier")[4] == "DOCUMENTATION_REVIEW"


# --- found by the second mutation run --------------------------------------------------------------------------------


def test_an_empty_string_literal_ends_where_it_starts() -> None:
    assert sol.strip_comments('"" // c') == '"" ' and sol.strip_comments("'' /* c */ x") == "''   x"


def test_a_checkout_is_not_written_to_either(world: Any) -> None:
    up, base, _ = world
    import os

    os.utime(up.root / "package.json", (1_500_000_000, 1_500_000_000))  # the index no longer matches the file's time
    index = (up.git_dir / "index").read_bytes()
    assert GitStore.from_checkout(up.root).resolve("HEAD") == base
    assert (up.git_dir / "index").read_bytes() == index


def test_a_bare_repository_is_not_a_checkout(world: Any, tmp_path: Path) -> None:
    up, _, _ = world
    up.git("clone", "-q", "--bare", str(up.root), str(tmp_path / "bare.git"))
    with pytest.raises(StoreError) as e:
        GitStore.from_checkout(tmp_path / "bare.git")
    assert (e.value.code, e.value.detail) == ("checkout-not-readable", "git status failed")


def test_changes_are_listed_in_path_order_whatever_the_order_of_the_inventory(tmp_path: Path) -> None:
    up, base = fx.upstream(tmp_path)
    inv = fx.inventory(fx.study("one", base, ["closure-b", "closure-a"]))
    r = run(
        inv,
        up,
        up.commit("two", {"kernel/closure-a/contracts/Lib.sol": fx.LIB_SOL + "\n", "kernel/closure-b/contracts/B.sol": fx.B_SOL + "\n"}),
    )
    assert [c["path"] for c in ev.study(r, "one")["changes"]] == ["kernel/closure-a/contracts/Lib.sol", "kernel/closure-b/contracts/B.sol"]


def test_succession_does_not_depend_on_the_order_of_the_inventory(tmp_path: Path) -> None:
    up, base, second, third = chain(tmp_path)
    inv = fx.inventory(
        pinned_study(up, "s1", base, ["closure-a"]),
        pinned_study(up, "s3", third, ["closure-a"], follows="s2"),
        pinned_study(up, "s2", second, ["closure-a"], follows="s1"),
    )
    r = run(inv, up, third)
    assert ev.study(r, "s1")["remeasuredBy"] == {"closure-a": "s3"} and dims(r, "s1")[4] == "NO_ACTION"


def test_one_input_removed_and_one_not_yet_there_is_reported_as_missing(tmp_path: Path) -> None:
    up = fx.Upstream(tmp_path / "upstream")
    early = up.commit("early", {k: v for k, v in fx.BASE_FILES.items() if k != "kernel/docs/NOTES.md"})
    target = up.commit("a contract file removed", {"kernel/closure-a/contracts/Lib.sol": None})
    late = up.commit("documents", {"kernel/docs/NOTES.md": fx.BASE_FILES["kernel/docs/NOTES.md"]})
    one = fx.study("one", early, ["closure-a", "docs"])
    for e in one["upstream"]["entries"]:
        if e["unit"] == "docs":
            e["commit"] = late
    r = run(fx.inventory(one), up, target)
    assert {c["path"].rsplit("/", 1)[1]: c["class"] for c in ev.study(r, "one")["changes"]} == {
        "Lib.sol": "removed",
        "NOTES.md": "absent-at-an-earlier-revision",
    }
    assert dim(r, "one", E) == {
        "value": "MANUAL_REVIEW",
        "reasons": ["recorded-input-missing-at-the-target"],
        "evidence": ["kernel/closure-a/contracts/Lib.sol", "kernel/docs/NOTES.md"],
    }


def test_every_declared_group_and_every_cell_must_hold(world: Any) -> None:
    up, base, inv = world
    doc, commits = declared(up, base)
    obs = observed(inv, up, commits)
    doc["sameContent"] = [["a", "b"], ["a", "c"]]
    e = cs.run(inv, fx.verified(inv), doc, obs)["matrix"]["expectations"]
    assert (e["unmet"], e["sameContentAsDeclared"], e["allMet"]) == ([], False, False)
    doc["sameContent"] = [["a", "b"], ["c"]]
    doc["expect"]["a"]["one"] = ["IDENTICAL", "CURRENT", "NO_ACTION", "SUPERSEDED"]
    e = cs.run(inv, fx.verified(inv), doc, obs)["matrix"]["expectations"]
    assert (len(e["unmet"]), e["sameContentAsDeclared"], e["allMet"]) == (1, True, False)
    doc["expect"]["a"]["one"] = ["IDENTICAL", "CURRENT", "NO_ACTION"]
    with pytest.raises(ValueError, match="zip"):
        cs.run(inv, fx.verified(inv), doc, obs)


def test_a_document_gone_from_a_unit_whose_sources_were_measured_again_is_still_missing(succession: Any) -> None:
    up, inv, base, revised = succession
    sources_only = copy.deepcopy(inv)
    sources_only["studies"][1]["upstream"]["entries"] = [
        e for e in sources_only["studies"][1]["upstream"]["entries"] if e["category"] != "documentary"
    ]
    r = run(sources_only, up, up.commit("a record removed", {"kernel/closure-a/MEASUREMENTS.json": None}))
    earlier = ev.study(r, "earlier")
    assert (earlier["remeasuredBy"], earlier["rereadBy"]) == ({"closure-a": "later"}, {})
    assert dim(r, "earlier", E) == {
        "value": "MANUAL_REVIEW",
        "reasons": ["recorded-input-missing-at-the-target"],
        "evidence": ["kernel/closure-a/MEASUREMENTS.json"],
    }


# --- found by reading the code again before the review -----------------------------------------------------------------


def test_a_changed_file_mode_is_not_a_changed_input(world: Any) -> None:
    up, base, inv = world
    path = "kernel/closure-b/contracts/B.sol"
    up.git("update-index", "--chmod=+x", path)
    up.git("commit", "-q", "-m", "an executable bit")
    r = run(inv, up, up.git("rev-parse", "HEAD").strip())
    assert dims(r, "two") == ("VERIFIED", "IDENTICAL", "CURRENT", "PREVIOUSLY_REPRODUCED", "NO_ACTION")
    (ch,) = r["comparisons"][base]["changes"]
    assert (ch["path"], ch["status"], ch["relation"]) == (path, "T", "recorded-input") and r["observation"]["entries"][path][
        "mode"
    ] == "100755"
    assert r["matrix"] == []


def test_a_study_with_no_source_input_on_record_is_not_called_identical(world: Any) -> None:
    up, base, inv = world
    documents_only = copy.deepcopy(inv)
    documents_only["studies"][1]["upstream"]["entries"] = [
        e for e in documents_only["studies"][1]["upstream"]["entries"] if e["category"] == "documentary"
    ]
    r = run(documents_only, up, base)
    assert (
        dims(r, "two")[1] == "INDETERMINATE"
        and reasons(r, "two", B) == ["no-source-input-recorded"]
        and dims(r, "two")[4] == "MANUAL_REVIEW"
    )
    nothing = copy.deepcopy(inv)
    nothing["studies"][1]["upstream"]["entries"] = []
    r = run(nothing, up, base)
    assert reasons(r, "two", B) == ["no-source-input-recorded"] and dims(r, "one")[4] == "NO_ACTION"


def test_an_entry_or_a_dependency_that_names_no_unit_is_an_incomplete_inventory(world: Any) -> None:
    up, base, inv = world
    stray = copy.deepcopy(inv)
    stray["studies"][1]["upstream"]["entries"][0]["unit"] = "elsewhere"
    assert reasons(run(stray, up, base), "two", B) == ["incomplete-inventory"]
    dangling = copy.deepcopy(inv)
    dangling["studies"][1]["upstream"]["units"][0]["dependsOn"] = ["no-such-unit"]
    r = run(dangling, up, base)
    assert reasons(r, "two", B) == ["incomplete-inventory"] and dims(r, "two")[4] == "MANUAL_REVIEW" and dims(r, "one")[4] == "NO_ACTION"


def test_a_run_record_that_does_not_say_identical_is_a_failure(world: Any) -> None:
    up, base, inv = world
    r = run(inv, up, base, execution=execution(inv, "one", records=[{"record": "records/world.json"}]))
    assert dim(r, "one", D) == {
        "value": "FAILED",
        "reasons": ["run-record-supplied-differs-from-the-sealed-records"],
        "evidence": ["records/world.json"],
    }


# --- found by the independent review -----------------------------------------------------------------------------------


def test_a_follower_that_is_not_itself_established_supersedes_nothing(succession: Any) -> None:
    up, inv, base, revised = succession
    assert dims(run(inv, up, revised), "earlier")[4] == "NO_ACTION"
    # the follower's inventory misses a file its own contract imports
    incomplete = copy.deepcopy(inv)
    incomplete["studies"][1]["upstream"]["entries"] = [
        e for e in incomplete["studies"][1]["upstream"]["entries"] if not e["path"].endswith("/Lib.sol")
    ]
    r = run(incomplete, up, revised)
    assert reasons(r, "later", B) == ["incomplete-inventory"] and ev.study(r, "earlier")["remeasuredBy"] == {}
    assert ev.study(r, "earlier")["rereadBy"] == {} and ev.study(run(inv, up, revised), "earlier")["rereadBy"] != {}
    assert dims(r, "earlier")[4] == "FULL_REVALIDATION" and ev.study(r, "earlier")["standing"] == "NOT_APPLICABLE"
    # the follower's own records were never reproduced, or a sealed reproduction of it differs
    for reproductions in (
        [],
        [{"kind": "two-runs-at-sealing", "package": "evidence/later", "labCommit": "c" * 40, "allIdentical": False, "records": "7"}],
    ):
        doubtful = copy.deepcopy(inv)
        doubtful["studies"][1]["historical"]["reproductions"] = reproductions
        r = run(doubtful, up, revised)
        assert (
            ev.study(r, "earlier")["remeasuredBy"] == {}
            and ev.study(r, "earlier")["rereadBy"] == {}
            and dims(r, "earlier")[4] == "FULL_REVALIDATION"
        )
    # a reproduction of the follower that was of some other package
    other = copy.deepcopy(inv)
    other["studies"][1]["historical"]["reproductions"][0]["namesThisPackage"] = False
    r = run(other, up, revised)
    assert dims(r, "later")[3] == "FAILED" and ev.study(r, "earlier")["remeasuredBy"] == {}


def test_a_report_on_one_study_goes_stale_with_the_study_it_rested_on(succession: Any) -> None:
    up, inv, base, revised = succession
    r = run(inv, up, revised, only=["earlier"])
    assert dims(r, "earlier")[4] == "NO_ACTION" and ev.verify_report(r, inv, fx.verified(inv)) == []
    now = fx.verified(inv)
    now["later"] = {"status": "FAILED", "checks": []}
    assert ev.verify_report(r, inv, now) == ["stale:the-historical-evidence-no-longer-verifies-as-the-report-states"]
    assert dims(run(inv, up, revised, only=["earlier"], integrity=now), "earlier")[4] == "FULL_REVALIDATION"


def test_verified_is_not_taken_on_a_results_word(world: Any) -> None:
    up, base, inv = world
    claimed = fx.verified(inv)
    claimed["one"] = {
        "status": "VERIFIED",
        "checks": [{"id": "held", "holds": True, "detail": ""}, {"id": "did-not-hold", "holds": False, "detail": ""}],
    }
    claimed["two"] = {"status": "VERIFIED", "checks": []}
    r = run(inv, up, base, integrity=claimed)
    assert dim(r, "one", A) == {"value": "FAILED", "reasons": ["did-not-hold"], "evidence": []} and dims(r, "one")[4] == "MANUAL_REVIEW"
    assert (
        dim(r, "two", A) == {"value": "UNAVAILABLE", "reasons": ["no-check-was-made"], "evidence": []}
        and dims(r, "two")[4] == "MANUAL_REVIEW"
    )
    loose = fx.verified(inv)
    loose["one"]["checks"][0]["holds"] = "yes"
    assert dims(run(inv, up, base, integrity=loose), "one")[0] == "FAILED"


def test_a_report_does_not_change_when_only_the_laboratory_harness_does(world: Any) -> None:
    up, base, inv = world
    plain = fx.verified(inv)
    with_harness = {
        sid: {**r, "harness": {"status": "CHANGED", "checks": [{"id": "harness-file-as-inventoried:x", "holds": False, "detail": ""}]}}
        for sid, r in plain.items()
    }
    r = run(inv, up, base, integrity=with_harness)
    assert ev.report_text(r) == ev.report_text(run(inv, up, base, integrity=plain)) and "harness" not in r["integrity"]["one"]
    assert ev.verify_report(r, inv, plain) == []


def test_a_quotation_that_no_longer_stands_is_never_no_action(tmp_path: Path) -> None:
    up, base = fx.upstream(tmp_path)
    quoted = [{"id": "S-1", "path": "other/unrelated.txt", "text": "nothing to do with the kernel", "absent": False}]
    inv = fx.inventory(fx.study("one", base, ["closure-a"], statements=quoted))
    assert dims(run(inv, up, base), "one")[4] == "NO_ACTION"
    r = run(inv, up, up.commit("reworded", {"other/unrelated.txt": "something else\n"}))
    assert dims(r, "one") == ("VERIFIED", "IDENTICAL", "CHANGED", "PREVIOUSLY_REPRODUCED", "DOCUMENTATION_REVIEW")
    assert dim(r, "one", E) == {"value": "DOCUMENTATION_REVIEW", "reasons": ["quotations-no-longer-as-recorded"], "evidence": ["S-1"]}


def test_a_quotation_in_a_document_a_follower_read_again_is_settled_with_it(tmp_path: Path) -> None:
    up, base = fx.upstream(tmp_path)
    quoted = [{"id": "S-1", "path": "kernel/docs/NOTES.md", "text": "A reappointment is an owner decision.", "absent": False}]
    noted = up.commit("notes", {"kernel/docs/NOTES.md": "# Notes\n\nRewritten.\n"})
    earlier = fx.study("earlier", base, ["closure-a", "docs"], statements=quoted)
    r = run(fx.inventory(earlier, pinned_study(up, "later", noted, ["closure-b", "docs"], follows="earlier")), up, noted)
    assert dims(r, "earlier") == ("VERIFIED", "IDENTICAL", "CHANGED", "PREVIOUSLY_REPRODUCED", "NO_ACTION")
    assert dims(run(fx.inventory(earlier), up, noted), "earlier")[4] == "DOCUMENTATION_REVIEW"


def test_a_changed_configuration_or_record_predicts_nothing_about_the_artifact(world: Any) -> None:
    up, base, inv = world
    r = run(inv, up, up.commit("runs", {"kernel/closure-b/hardhat.config.ts": fx.CONFIG.replace("runs: 200", "runs: 1000")}))
    b = unit(r, "two", "closure-b")
    assert (b["sourceIdentity"], b["artifactIdentity"], b["behaviour"]) == ("CHANGED", "UNKNOWN", "NOT_OBSERVED_FOR_THESE_INPUTS")
    assert b["reasons"] == ["no-code-input-changed:the-artifact-is-not-predicted"]
    gone = run(inv, up, up.commit("removed", {"kernel/closure-b/contracts/B.sol": None}))
    assert unit(gone, "two", "closure-b")["artifactIdentity"] == "UNKNOWN" and ev.METADATA not in unit(gone, "two", "closure-b")["reasons"]
    pins = run(inv, up, up.commit("pins", {"kernel/verifier/SOURCE_PINS.json": '{"upstreams": {"d": "0002"}}\n'}))
    assert unit(pins, "two", "verifier")["artifactIdentity"] == "UNKNOWN"


def test_a_run_record_must_cover_what_a_run_writes(world: Any) -> None:
    up, base, inv = world
    listed = {**inv, "runRecords": ["records/world.json", "records/analysis.json"]}
    whole = execution(
        listed, "one", records=[{"record": "records/world.json", "identical": True}, {"record": "records/analysis.json", "identical": True}]
    )
    assert dims(run(listed, up, base, execution=whole), "one")[3] == "REPRODUCED"
    r = run(listed, up, base, execution=execution(listed, "one"))
    assert dims(r, "one")[3:] == ("UNAVAILABLE", "MANUAL_REVIEW") and reasons(r, "one", D) == [
        "run-record-does-not-cover-what-a-run-writes"
    ]


def test_a_document_on_no_record_is_said_to_be_so(world: Any) -> None:
    up, base, inv = world
    bare = fx.inventory(fx.study("one", base, ["verifier"]))
    r = run(bare, up, base)
    assert dim(r, "one", C) == {"value": "CURRENT", "reasons": ["no-document-on-record"], "evidence": []}


class Partial(GitStore):
    """A store that names an object and does not hold it."""

    missing: tuple[str, ...] = ()

    def blob(self, oid: str) -> bytes:
        if oid in self.missing:
            raise StoreError("git-failed", "git cat-file failed")
        return super().blob(oid)

    def ls_tree(self, commit: str) -> dict[str, dict[str, str]]:
        if commit in self.missing:
            raise StoreError("git-failed", "git ls-tree failed")
        return super().ls_tree(commit)


def test_an_object_a_partial_store_lacks_is_unreadable_and_never_assumed(world: Any) -> None:
    up, base, inv = world
    later = up.commit("later", allow_empty=True)
    store = Partial(up.git_dir)
    store.missing = (up.git("rev-parse", f"{base}:kernel/closure-b/contracts/B.sol").strip(),)
    obs = ob.observe(inv, store, later)
    assert obs["entries"]["kernel/closure-b/contracts/B.sol"]["sha512"] is None and obs["target"]["available"] is True
    r = ev.evaluate(inv, obs, fx.verified(inv))
    assert reasons(r, "two", B) == ["pinned-source-unreadable", "target-object-unreadable"] and dims(r, "two")[4] == "MANUAL_REVIEW"
    # a pinned commit whose tree the store does not hold is a missing commit; a target like that is no target
    store = Partial(up.git_dir)
    store.missing = (base,)
    obs = ob.observe(inv, store, later)
    assert obs["pinned"][base] == {"available": False}
    assert dims(ev.evaluate(inv, obs, fx.verified(inv)), "one")[4] == "MANUAL_REVIEW"
    store.missing = (later,)
    obs = ob.observe(inv, store, later)
    assert obs["target"] == {
        "requested": later,
        "commit": later,
        "tree": None,
        "parents": [],
        "available": False,
        "resolvedAgain": None,
        "moved": False,
    }
    assert reasons(ev.evaluate(inv, obs, fx.verified(inv)), "one", B) == ["target-revision-unavailable"]


def test_the_callers_environment_cannot_point_git_elsewhere(world: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    up, base, _ = world
    for name in ("GIT_DIR", "GIT_OBJECT_DIRECTORY", "GIT_INDEX_FILE", "GIT_WORK_TREE"):
        monkeypatch.setenv(name, str(tmp_path / "elsewhere"))
    monkeypatch.setenv("GIT_CONFIG_COUNT", "1")
    monkeypatch.setenv("GIT_CONFIG_KEY_0", "core.repositoryformatversion")
    monkeypatch.setenv("GIT_CONFIG_VALUE_0", "99")
    assert GitStore(up.git_dir).read(base, "kernel/docs/NOTES.md") == fx.BASE_FILES["kernel/docs/NOTES.md"].encode()


def test_a_directory_that_is_not_a_git_directory_is_not_a_store(tmp_path: Path) -> None:
    (tmp_path / "plain").mkdir()
    with pytest.raises(StoreError) as e:
        GitStore(tmp_path / "plain")
    assert (e.value.code, e.value.detail) == ("store-not-readable", "not a Git directory")


def test_a_comment_ends_at_a_carriage_return_too() -> None:
    assert sol.strip_comments("a // c\rb") == "a \rb" and sol.imports('// x\rimport "y.sol";') == ["y.sol"]
    assert sol.code_text("a // one\rb") != sol.code_text("a // one\rc")
    assert sol.strip_comments('"open\rnext // c') == '"open\rnext '


# --- answers the mutation run found nothing asserting -----------------------------------------------------------------


def test_the_environment_handed_to_git_is_the_callers_without_what_redirects_it(monkeypatch: pytest.MonkeyPatch) -> None:
    from walletwall_quantum.gec import store as st

    redirecting = (
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_COMMON_DIR",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_INDEX_FILE",
        "GIT_NAMESPACE",
        "GIT_GRAFT_FILE",
        "GIT_SHALLOW_FILE",
        "GIT_REPLACE_REF_BASE",
        "GIT_CONFIG_PARAMETERS",
        "GIT_CONFIG_COUNT",
        "GIT_CONFIG_KEY_0",
        "GIT_CONFIG_VALUE_0",
        "GIT_CONFIG_KEY_17",
        "GIT_CONFIG_VALUE_17",
    )
    for name in redirecting:
        monkeypatch.setenv(name, "elsewhere")
    fixed = {
        "GIT_OPTIONAL_LOCKS": "0",
        "GIT_NO_REPLACE_OBJECTS": "1",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_NO_LAZY_FETCH": "1",
        "GIT_ALLOW_PROTOCOL": "",
    }
    for name, value in fixed.items():
        monkeypatch.setenv(name, "1" if value == "0" else "0")  # the caller asks for the opposite of each
    monkeypatch.setenv("GIT_ALLOW_PROTOCOL", "file:https")
    monkeypatch.setenv("GEC_UNRELATED", "kept")
    env = st._env()
    assert not set(redirecting) & set(env)
    assert {k: env[k] for k in fixed} == fixed
    assert env["GEC_UNRELATED"] == "kept" and env["PATH"] == os.environ["PATH"]
    # the one command that fetches on request keeps a restriction the caller set, and sets none of its own
    fetching = st._env(offline=False)
    assert fetching["GIT_ALLOW_PROTOCOL"] == "file:https" and not set(redirecting) & set(fetching)
    monkeypatch.delenv("GIT_ALLOW_PROTOCOL")
    assert "GIT_ALLOW_PROTOCOL" not in st._env(offline=False) and st._env()["GIT_ALLOW_PROTOCOL"] == ""


def test_a_changed_contract_beside_a_changed_document_is_still_expected_to_give_other_code(world: Any) -> None:
    up, base, inv = world
    contract, readme = "kernel/closure-b/contracts/B.sol", "kernel/closure-b/README.md"
    r = run(
        inv,
        up,
        up.commit("both", {contract: fx.B_SOL.replace("uint256 public m;", "uint256 public m = 1;"), readme: "# Closure B\n\nIt moves.\n"}),
    )
    b = unit(r, "two", "closure-b")
    assert (b["sourceIdentity"], b["artifactIdentity"], b["documents"]) == ("CHANGED", "EXPECTED_DIFFERENT", "CHANGED")
    assert b["reasons"] == [ev.METADATA] and b["different"] == [readme, contract]
    # the document is what is left to read; the contract is a matter of the revalidation, not a document
    assert b["documentsOpen"] == [readme] and ev.study(r, "two")["documentsOpen"] == [readme]
    assert dims(r, "two")[4] == "FULL_REVALIDATION" and ev.study(r, "two")["revalidationScope"] == ["closure-b"]


def test_a_changed_helper_is_expected_to_give_other_code_without_the_metadata_reason(world: Any) -> None:
    up, base, inv = world
    helper = copy.deepcopy(inv)
    for s in helper["studies"]:
        for e in s["upstream"]["entries"]:
            if e["path"] == "kernel/verifier/SOURCE_PINS.json":
                e.update(category="executable", kind="helper-bytecode")
    r = run(helper, up, up.commit("helper", {"kernel/verifier/SOURCE_PINS.json": '{"upstreams": {"d": "0002"}}\n'}))
    v = unit(r, "two", "verifier")
    assert (v["sourceIdentity"], v["artifactIdentity"], v["reasons"]) == ("CHANGED", "EXPECTED_DIFFERENT", [])


def test_a_follower_reproduced_by_a_supplied_run_record_still_stands_in(succession: Any) -> None:
    up, inv, base, revised = succession
    r = run(inv, up, revised, execution=execution(inv, "later"))
    assert dims(r, "later")[3] == "REPRODUCED" and dims(r, "earlier")[3] == "PREVIOUSLY_REPRODUCED"
    assert ev.study(r, "earlier")["remeasuredBy"] == {"closure-a": "later"} and ev.study(r, "earlier")["standing"] == "SUPERSEDED"
    # and a run record of the follower that differs takes that away
    failed = run(inv, up, revised, execution=execution(inv, "later", identical=False))
    assert dims(failed, "later")[3] == "FAILED" and ev.study(failed, "earlier")["remeasuredBy"] == {}


def test_a_study_that_follows_one_of_two_affected_studies_is_indirectly_affected(succession: Any) -> None:
    up, inv, base, revised = succession
    both = fx.inventory(fx.study("apart", base, ["closure-a"]), *inv["studies"])
    r = run(both, up, revised)
    row = next(x for x in r["matrix"] if x["path"].endswith("/A.sol"))
    assert row["directlyAffected"] == ["apart", "earlier"] and row["indirectlyAffected"] == ["later"]
    assert row["measuredAtTheTargetBy"] == ["later"]
    # the study no later one follows is the one still open, and the row says that covering it is a judgment
    assert dims(r, "apart")[4] == "FULL_REVALIDATION" and dims(r, "earlier")[4] == "NO_ACTION"
    assert row["interpretation"] == ["another-study-measured-these-bytes:whether-it-covers-this-studys-observations-is-a-research-judgment"]


# --- the second review: answers that were still affirmative on something not known ----------------------------------


def test_a_pinned_object_the_store_lacks_is_never_taken_to_hold_the_recorded_digest(world: Any) -> None:
    up, base, inv = world
    contract, readme = "kernel/closure-b/contracts/B.sol", "kernel/closure-b/README.md"
    edited = {contract: fx.B_SOL.replace("uint256 public m;", "uint256 public m = 1;"), readme: "# Closure B\n\nIt moves.\n"}
    later = up.commit("edited", dict(edited))
    wrong = copy.deepcopy(inv)
    for s in wrong["studies"]:
        for e in s["upstream"]["entries"]:
            if e["path"] in edited:
                e["sha512"] = fx.sha512(edited[e["path"]].encode())  # not the digest of the file the pinned commit holds
    # with the whole store, the wrong digests are seen for what they are
    whole = run(wrong, up, later)
    assert reasons(whole, "two", B) == ["recorded-digest-is-not-the-pinned-source"] == reasons(whole, "two", C)
    # with the pinned objects withheld they cannot be seen, and still nothing is called identical or current
    store = Partial(up.git_dir)
    store.missing = tuple(up.git("rev-parse", f"{base}:{p}").strip() for p in edited)
    obs = ob.observe(wrong, store, later)
    assert obs["entries"][contract]["sha512"] == fx.sha512(edited[contract].encode())
    assert obs["pinned"][base]["files"][contract]["sha512"] is None and obs["pinned"][base]["files"][contract]["present"] is True
    r = ev.evaluate(wrong, obs, fx.verified(wrong))
    assert dim(r, "two", B) == {"value": "INDETERMINATE", "reasons": ["pinned-source-unreadable"], "evidence": []}
    assert dim(r, "two", C) == {"value": "INDETERMINATE", "reasons": ["pinned-source-unreadable"], "evidence": []}
    assert dims(r, "two")[4] == "MANUAL_REVIEW" and ev.study(r, "two")["standing"] == "INDETERMINATE"
    b = unit(r, "two", "closure-b")
    assert (b["sourceIdentity"], b["documents"], b["artifactIdentity"], b["behaviour"]) == (
        "INDETERMINATE",
        "INDETERMINATE",
        "UNKNOWN",
        "UNKNOWN",
    )


def test_a_follower_whose_own_verifier_changed_did_not_measure_these_bytes(tmp_path: Path) -> None:
    up, base = fx.upstream(tmp_path)
    revised = up.commit("revised", {"kernel/closure-a/contracts/A.sol": fx.A_SOL.replace("n += Lib.one()", "n += 2")})
    target = up.commit("verifier", {"kernel/verifier/vendor/d/D.sol": fx.D_SOL.replace("return 2;", "return 3;")})
    inv = fx.inventory(
        pinned_study(up, "earlier", base, ["closure-a"]), pinned_study(up, "later", revised, ["closure-a", "verifier"], follows="earlier")
    )
    r = run(inv, up, target)
    assert dims(r, "later")[4] == "FULL_REVALIDATION" and unit(r, "later", "closure-a")["behaviour"] == "NOT_OBSERVED_FOR_THESE_INPUTS"
    earlier = ev.study(r, "earlier")
    assert earlier["remeasuredBy"] == {} and earlier["standing"] == "NOT_APPLICABLE" and dims(r, "earlier")[4] == "FULL_REVALIDATION"
    # with the verifier as the later study pinned it, the later study does stand in
    assert ev.study(run(inv, up, revised), "earlier")["remeasuredBy"] == {"closure-a": "later"}


def test_succession_does_not_pass_through_a_study_that_is_itself_in_question(tmp_path: Path) -> None:
    up, base, second, third = chain(tmp_path)
    inv = fx.inventory(
        pinned_study(up, "s1", base, ["closure-a"]),
        pinned_study(up, "s2", second, ["closure-a"], follows="s1"),
        pinned_study(up, "s3", third, ["closure-a"], follows="s2"),
    )
    integ = fx.verified(inv)
    integ["s2"] = {"status": "FAILED", "checks": [{"id": "the-package-is-consistent", "holds": False, "detail": ""}]}
    r = run(inv, up, third, integrity=integ)
    assert ev.study(r, "s1")["remeasuredBy"] == {} and dims(r, "s1")[4] == "FULL_REVALIDATION" and dims(r, "s3")[4] == "NO_ACTION"
    never = copy.deepcopy(inv)
    never["studies"][1]["historical"]["reproductions"] = []
    assert ev.study(run(never, up, third), "s1")["remeasuredBy"] == {}
    # the study in between need not apply at the target itself: it only has to be established
    assert dims(run(inv, up, third), "s2")[1] == "CHANGED" and ev.study(run(inv, up, third), "s1")["remeasuredBy"] == {"closure-a": "s3"}


def test_the_units_of_an_incomplete_inventory_are_not_called_identical(world: Any) -> None:
    up, base, inv = world
    partial = copy.deepcopy(inv)
    partial["studies"][0]["upstream"]["entries"] = [
        e for e in partial["studies"][0]["upstream"]["entries"] if not e["path"].endswith("/Lib.sol")
    ]
    r = run(partial, up, up.commit("lib", {"kernel/closure-a/contracts/Lib.sol": fx.LIB_SOL.replace("return 1;", "return 2;")}))
    assert reasons(r, "one", B) == ["incomplete-inventory"] and ev.study(r, "one")["standing"] == "INDETERMINATE"
    a = unit(r, "one", "closure-a")
    assert (a["sourceIdentity"], a["artifactIdentity"], a["behaviour"]) == ("INDETERMINATE", "UNKNOWN", "UNKNOWN")
    assert [u["sourceIdentity"] for u in ev.study(r, "one")["units"]] == [
        "INDETERMINATE",
        "INDETERMINATE",
        "INDETERMINATE",
        "NOT_APPLICABLE",
    ]
    # the study that pins nothing of it is left alone
    assert dims(r, "two")[4] == "NO_ACTION" and unit(r, "two", "closure-b")["behaviour"] == "OBSERVED_ON_IDENTICAL_INPUTS"


def test_a_follower_row_that_is_itself_in_doubt_settles_nothing_for_the_earlier_study(succession: Any) -> None:
    up, inv, base, revised = succession
    readme = "kernel/closure-a/README.md"
    again = "# Closure A\n\nBy two, said otherwise.\n"
    target = up.commit("again", {readme: again})
    doubtful = copy.deepcopy(inv)
    for e in doubtful["studies"][1]["upstream"]["entries"]:
        if e["path"] == readme:
            e["sha512"] = fx.sha512(again.encode())  # the target's bytes, which the follower's own pinned commit does not hold
    r = run(doubtful, up, target)
    assert dim(r, "later", C)["value"] == "INDETERMINATE" and reasons(r, "later", C) == ["recorded-digest-is-not-the-pinned-source"]
    earlier = ev.study(r, "earlier")
    assert earlier["remeasuredBy"] == {"closure-a": "later"} and earlier["rereadBy"] == {}
    assert dims(r, "earlier")[4] == "DOCUMENTATION_REVIEW" and earlier["documentsOpen"] == [readme]


def test_a_measurement_record_is_compared_again_only_by_a_follower_that_measured_the_unit(tmp_path: Path) -> None:
    up, base = fx.upstream(tmp_path)
    record = "kernel/closure-a/MEASUREMENTS.json"
    target = up.commit("measured", {record: '{"limits": {"closureRuntimeBytes": 120}}\n'})
    earlier = pinned_study(up, "earlier", base, ["closure-a"])
    later = pinned_study(up, "later", target, ["closure-a"], follows="earlier")
    reads_only = copy.deepcopy(later)
    reads_only["upstream"]["entries"] = [e for e in later["upstream"]["entries"] if e["category"] == "documentary"]
    r = run(fx.inventory(earlier, reads_only), up, target)
    assert ev.study(r, "earlier")["rereadBy"] == {} and dims(r, "earlier")[4] == "TARGETED_REVALIDATION"
    assert reasons(r, "earlier", E) == ["a-recorded-measurement-the-study-compares-with-changed"]
    # a follower that measured the unit's sources as they are at the target made the comparison again
    r = run(fx.inventory(earlier, later), up, target)
    assert ev.study(r, "earlier")["rereadBy"] == {record: "later"} and dims(r, "earlier")[4] == "NO_ACTION"


def test_a_study_that_is_not_itself_established_has_no_affirmative_standing(world: Any) -> None:
    up, base, inv = world
    failed = run(inv, up, base, execution=execution(inv, "one", identical=False))
    assert dims(failed, "one")[1:4] == ("IDENTICAL", "CURRENT", "FAILED") and ev.study(failed, "one")["standing"] == "INDETERMINATE"
    assert [u["behaviour"] for u in ev.study(failed, "one")["units"]] == ["UNKNOWN", "UNKNOWN", "UNKNOWN", "NOT_APPLICABLE"]
    assert ev.study(failed, "two")["standing"] == "APPLICABLE"
    never = copy.deepcopy(inv)
    never["studies"][0]["historical"]["reproductions"] = []
    r = run(never, up, base)
    assert dims(r, "one")[3] == "NOT_RUN" and ev.study(r, "one")["standing"] == "INDETERMINATE"
    assert unit(r, "one", "closure-a")["behaviour"] == "UNKNOWN" and unit(r, "one", "closure-a")["sourceIdentity"] == "IDENTICAL"


def test_a_run_record_counts_for_nothing_when_the_inventory_does_not_say_what_a_run_is(world: Any) -> None:
    up, base, inv = world
    record = execution(inv, "one")
    assert dims(run(inv, up, base, execution=record), "one")[3] == "REPRODUCED"
    for bare in (
        {k: v for k, v in inv.items() if k != "runRecords"},
        {k: v for k, v in inv.items() if k != "harness"},
        {**inv, "runRecords": []},
    ):
        r = run(bare, up, base, execution=record)
        assert dims(r, "one")[3:] == ("UNAVAILABLE", "MANUAL_REVIEW") and dims(r, "two")[3] == "PREVIOUSLY_REPRODUCED"
        assert reasons(r, "one", D) == ["the-inventory-does-not-say-what-a-run-is"]


def test_a_reproduction_on_record_must_say_that_it_is_of_this_package(world: Any) -> None:
    up, base, inv = world
    silent = copy.deepcopy(inv)
    del silent["studies"][0]["historical"]["reproductions"][0]["namesThisPackage"]
    r = run(silent, up, base)
    assert dims(r, "one")[3:] == ("FAILED", "MANUAL_REVIEW") and dims(r, "two")[3] == "PREVIOUSLY_REPRODUCED"
    assert dim(r, "one", D)["evidence"] == ["evidence/one"]


def test_a_source_whose_imports_were_not_read_is_not_called_identical(world: Any) -> None:
    up, base, inv = world
    obs = ob.observe(inv, GitStore(up.git_dir), base)
    del obs["sources"][fx.sha512(fx.A_SOL.encode())]
    r = ev.evaluate(inv, obs, fx.verified(inv))
    assert dim(r, "one", B) == {"value": "INDETERMINATE", "reasons": ["imports-of-a-recorded-source-were-not-read"], "evidence": []}
    assert unit(r, "one", "closure-a")["sourceIdentity"] == "INDETERMINATE" and dims(r, "two")[1] == "IDENTICAL"
    assert ev.study(r, "one")["uncovered"] == []


def test_evidence_verifies_only_when_every_study_has_checks_that_hold(world: Any) -> None:
    _, _, inv = world
    assert ev.evidence_verifies(inv, fx.verified(inv)) is True and ev.evidence_verifies(inv, {}) is False
    partial = fx.verified(inv)
    del partial["two"]
    bare = fx.verified(inv)
    bare["two"] = {"status": "VERIFIED", "checks": []}
    assert ev.evidence_verifies(inv, partial) is False and ev.evidence_verifies(inv, bare) is False


def test_revisions_with_an_unreadable_or_absent_input_are_not_grouped_as_the_same_content(world: Any) -> None:
    up, base, inv = world
    doc, commits = declared(up, base)
    obs = copy.deepcopy(observed(inv, up, commits))
    path = "kernel/docs/NOTES.md"
    for rid in ("a", "b"):
        obs[rid]["entries"][path] = {**obs[rid]["entries"][path], "sha512": None, "bytes": None}
    matrix = cs.run(inv, fx.verified(inv), doc, obs)["matrix"]
    assert matrix["sameContent"] == [["a"], ["b"], ["c"]] and matrix["expectations"]["sameContentAsDeclared"] is False
    # gone in one and unreadable in the other is not the same content; gone in both is
    obs["a"]["entries"][path] = {"present": False}
    assert cs.run(inv, fx.verified(inv), doc, obs)["matrix"]["sameContent"] == [["a"], ["b"], ["c"]]
    obs["b"]["entries"][path] = {"present": False}
    assert cs.run(inv, fx.verified(inv), doc, obs)["matrix"]["sameContent"] == [["a", "b"], ["c"]]
    # two revisions whose trees could not be read hold nothing that can be compared
    blind = copy.deepcopy(observed(inv, up, commits))
    for rid in ("a", "b"):
        blind[rid]["entries"] = {}
        blind[rid]["target"] = {**blind[rid]["target"], "available": False}
    assert cs.run(inv, fx.verified(inv), doc, blind)["matrix"]["sameContent"] == [["a"], ["b"], ["c"]]


def test_ancestry_that_git_cannot_decide_is_unknown_and_not_a_divergence(world: Any) -> None:
    up, base, inv = world
    later = up.commit("later", allow_empty=True)
    st = GitStore(up.git_dir)
    assert st.is_ancestor(base, later) is True and st.is_ancestor(later, base) is False
    assert st.is_ancestor("0" * 40, later) is None

    class Undecided(GitStore):
        def is_ancestor(self, older: str, newer: str) -> bool | None:
            return None

    class HalfDecided(GitStore):
        def is_ancestor(self, older: str, newer: str) -> bool | None:
            return False if older == base else None

    class OtherHalf(GitStore):
        def is_ancestor(self, older: str, newer: str) -> bool | None:
            return None if older == base else False

    assert ob.observe(inv, Undecided(up.git_dir), later)["pinned"][base]["relation"] == "unknown"
    assert ob.observe(inv, HalfDecided(up.git_dir), later)["pinned"][base]["relation"] == "unknown"
    assert ob.observe(inv, OtherHalf(up.git_dir), later)["pinned"][base]["relation"] == "unknown"
    assert ob.observe(inv, st, later)["pinned"][base]["relation"] == "target-descends-from-pinned"


def test_a_real_partial_store_is_read_without_fetching_what_it_lacks(world: Any, tmp_path: Path) -> None:
    import subprocess

    up, base, inv = world
    up.git("config", "uploadpack.allowFilter", "true")
    partial = tmp_path / "partial.git"
    subprocess.run(
        ["git", "clone", "-q", "--bare", "--filter=blob:none", f"file://{up.root}", str(partial)],
        check=True,
        capture_output=True,
        env=up.env,
    )
    # the store itself allows the transport its remote uses, as a store's own configuration may
    subprocess.run(
        ["git", "--git-dir", str(partial), "config", "protocol.file.allow", "always"], check=True, capture_output=True, env=up.env
    )
    path = "kernel/docs/NOTES.md"
    oid = up.git("rev-parse", f"{base}:{path}").strip()

    def held() -> bool:  # asked in a way that cannot fetch
        quiet = {**up.env, "GIT_NO_LAZY_FETCH": "1", "GIT_ALLOW_PROTOCOL": ""}
        return (
            subprocess.run(
                ["git", "--git-dir", str(partial), "cat-file", "-e", oid], check=False, capture_output=True, env=quiet
            ).returncode
            == 0
        )

    assert not held()
    store = GitStore(partial)
    with pytest.raises(StoreError):
        store.read(base, path)
    obs = ob.observe(inv, store, base)
    assert obs["target"]["available"] is True and obs["entries"][path]["sha512"] is None and not held()
    r = ev.evaluate(inv, obs, fx.verified(inv))
    assert dims(r, "one")[1:3] == ("INDETERMINATE", "INDETERMINATE") and dims(r, "one")[4] == "MANUAL_REVIEW"
    assert ev.study(r, "one")["standing"] == "INDETERMINATE"
    # the empty list of allowed transports is enough by itself, whatever a version of git makes of the other setting
    alone = subprocess.run(
        ["git", "--git-dir", str(partial), "cat-file", "blob", oid],
        check=False,
        capture_output=True,
        env={**up.env, "GIT_ALLOW_PROTOCOL": ""},
    )
    assert alone.returncode != 0 and not held()
    # positive control: read by plain git, the same object is fetched, so this fixture would have shown a fetch
    subprocess.run(["git", "--git-dir", str(partial), "cat-file", "blob", oid], check=True, capture_output=True, env=up.env)
    assert held()


def test_a_quotation_is_matched_as_bytes_on_one_line(tmp_path: Path) -> None:
    up, base = fx.upstream(tmp_path)
    notes = "kernel/docs/NOTES.md"
    odd = up.commit("odd", {notes: b"# Notes\n\nA reappointment \xff is an owner decision.\nA reappointment is\nan owner decision.\n"})
    plain, marked = "A reappointment is an owner decision.", "A reappointment \ufffd is an owner decision."
    quoted = [{"id": "Q-1", "path": notes, "text": plain, "absent": False}, {"id": "Q-2", "path": notes, "text": marked, "absent": True}]
    inv = fx.inventory(fx.study("one", base, ["closure-a", "docs"], statements=quoted))
    assert ob.observe(inv, GitStore(up.git_dir), base)["statements"][notes] == {plain: True, marked: False}
    # a byte that is not text is not read as the character that stands for one, and a sentence over two lines is not found
    assert ob.observe(inv, GitStore(up.git_dir), odd)["statements"][notes] == {plain: False, marked: False}


def test_every_read_runs_git_with_no_transport_allowed_and_only_acquisition_does_not(
    world: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from walletwall_quantum.gec import store as st

    up, base, _ = world
    monkeypatch.delenv("GIT_ALLOW_PROTOCOL", raising=False)
    seen: list[tuple[list[str], str | None]] = []
    real = st.subprocess.run

    def spy(cmd: list[str], **kw: Any) -> Any:
        seen.append((cmd, kw["env"].get("GIT_ALLOW_PROTOCOL")))
        return real(cmd, **kw)

    monkeypatch.setattr(st.subprocess, "run", spy)
    store = GitStore.from_checkout(up.root)
    assert store.resolve("main") == base and store.read(base, "kernel/docs/NOTES.md") is not None
    assert store.has(base) and store.is_ancestor(base, base) is True and store.tree_id(base, "kernel/docs") is not None
    assert len(seen) > 6 and {allowed for _, allowed in seen} == {""}
    assert all("protocol.allow=never" in cmd for cmd, _ in seen)
    seen.clear()
    assert st.acquire(tmp_path / "acquired.git", str(up.root), "main") == base
    asked = [(next(w for w in cmd if w in ("init", "ls-remote", "fetch", "rev-parse")), allowed) for cmd, allowed in seen]
    assert asked[:3] == [("init", None), ("ls-remote", None), ("fetch", None)]
    # what acquisition reads back afterwards is read like everything else
    assert asked[3:] and {allowed for _, allowed in asked[3:]} == {""}


# --- the third check: what was still more affirmative with something withheld than with it present ------------------


def test_a_follower_pinned_at_a_commit_the_store_does_not_hold_stands_in_for_nothing(succession: Any) -> None:
    up, inv, base, revised = succession
    assert ev.study(run(inv, up, revised), "earlier")["remeasuredBy"] == {"closure-a": "later"}
    ghost = copy.deepcopy(inv)
    for e in ghost["studies"][1]["upstream"]["entries"]:
        e["commit"] = "9" * 40  # the digests are the target's; the commit they are said to be of is not in the store
    r = run(ghost, up, revised)
    assert dim(r, "later", B) == {"value": "INDETERMINATE", "reasons": ["pinned-commit-not-in-the-store"], "evidence": []}
    assert dims(r, "later")[4] == "MANUAL_REVIEW" and ev.study(r, "later")["standing"] == "INDETERMINATE"
    assert [u["behaviour"] for u in ev.study(r, "later")["units"]] == ["UNKNOWN"]
    earlier = ev.study(r, "earlier")
    assert earlier["remeasuredBy"] == {} and earlier["rereadBy"] == {} and dims(r, "earlier")[4] == "FULL_REVALIDATION"
    assert next(x for x in r["matrix"] if x["path"].endswith("/A.sol"))["measuredAtTheTargetBy"] == []


def test_an_entry_that_names_no_unit_does_not_stop_the_evaluation(succession: Any) -> None:
    up, inv, base, revised = succession
    record = "kernel/closure-a/MEASUREMENTS.json"
    target = up.commit("measured", {record: '{"limits": {"closureRuntimeBytes": 120}}\n'})
    astray = copy.deepcopy(inv["studies"][0])
    for e in astray["upstream"]["entries"]:
        if e["path"] == record:
            e["unit"] = "nowhere"
    r = run(fx.inventory(astray, pinned_study(up, "later", target, ["closure-a"], follows="earlier")), up, target)
    assert reasons(r, "earlier", B) == ["incomplete-inventory"] and dims(r, "earlier")[4] == "MANUAL_REVIEW"
    assert record not in ev.study(r, "earlier")["rereadBy"] and dims(r, "later")[4] == "NO_ACTION"


def test_revisions_are_compared_at_every_path_of_the_inventory(world: Any) -> None:
    up, base, inv = world
    doc, commits = declared(up, base)
    obs = copy.deepcopy(observed(inv, up, commits))
    for rid in ("a", "b"):
        del obs[rid]["entries"]["kernel/docs/NOTES.md"]  # an observation made of fewer paths than the inventory holds
    assert cs.run(inv, fx.verified(inv), doc, obs)["matrix"]["sameContent"] == [["a"], ["b"], ["c"]]


def test_only_an_established_study_with_an_undoubted_pin_is_named_as_having_measured_the_bytes(succession: Any) -> None:
    up, inv, base, revised = succession

    def measured(report: dict[str, Any]) -> list[str]:
        return list(next(x for x in report["matrix"] if x["path"].endswith("/A.sol"))["measuredAtTheTargetBy"])

    apart = copy.deepcopy(inv)
    apart["studies"][1]["historical"]["follows"] = None
    assert measured(run(apart, up, revised)) == ["later"]
    integ = fx.verified(apart)
    integ["later"] = {"status": "FAILED", "checks": [{"id": "the-package-is-consistent", "holds": False, "detail": ""}]}
    assert measured(run(apart, up, revised, integrity=integ)) == []
    doubtful = copy.deepcopy(apart)
    for e in doubtful["studies"][1]["upstream"]["entries"]:
        if e["path"].endswith("/A.sol"):
            e["commit"] = base  # the recorded digest is the target's, and the commit named for it holds other bytes
    assert measured(run(doubtful, up, revised)) == []


def test_a_missing_file_is_called_removed_only_when_the_target_descends_from_the_pinned_commit(world: Any) -> None:
    up, base, inv = world
    path = "kernel/closure-b/README.md"

    def change(report: dict[str, Any]) -> dict[str, Any]:
        return next(c for c in ev.study(report, "two")["changes"] if c["path"] == path)

    gone = up.commit("gone", {path: None})
    assert change(run(inv, up, gone))["class"] == "removed"

    class Undecided(GitStore):
        def is_ancestor(self, older: str, newer: str) -> bool | None:
            return None

    r = ev.evaluate(inv, ob.observe(inv, Undecided(up.git_dir), gone), fx.verified(inv))
    assert r["comparisons"][base]["relation"] == "unknown" and change(r)["class"] == "absent"
    # on another line of history nothing says that the file was ever taken away
    up.git("checkout", "-q", "--orphan", "side")
    side = up.commit("another line", allow_empty=True)
    r = run(inv, up, side)
    assert r["comparisons"][base]["relation"] == "diverged" and change(r)["class"] == "absent"
    assert reasons(r, "two", E) == ["recorded-input-missing-at-the-target"]
