"""Gen-2 evidence continuity 01: the inventory of the six Gen-2 studies, their sealed packages, and the commands.

These tests read the repository itself: the committed inventory must be the one the repository gives, every sealed
package must verify against the identities recorded for it, and each control alters one thing in a copy (a record of a
package, a package re-sealed after the alteration, a missing package, a harness file, a shared lockfile, a recorded
digest, a rule) and names the check that must notice. Nothing here needs a network or the Vault's sources.
"""

from __future__ import annotations

import copy
import json
import os
import re
import shutil
from pathlib import Path
from typing import Any

import gec_fixtures as fx
import pytest

from walletwall_quantum import evidence
from walletwall_quantum.cv import independence
from walletwall_quantum.gec import __main__ as cli
from walletwall_quantum.gec import evaluate as ev
from walletwall_quantum.gec import inventory as inv
from walletwall_quantum.gec.store import GitStore, StoreError, acquire

REPO = Path(os.path.abspath(os.path.join(os.path.dirname(__file__), os.pardir, os.pardir)))
STUDIES = {
    "gen2-verifier-conformance-01": ("GEN2-VERIFIER-CONFORMANCE-01", "24", "R-39", 40),
    "gen2-guardian-conformance-01": ("GEN2-GUARDIAN-CONFORMANCE-01", "25", "R-42", 40),
    "gen2-stateful-conformance-01": ("GEN2-STATEFUL-CONFORMANCE-01", "26", "R-43", 40),
    "gen2-stateful-conformance-02": ("GEN2-STATEFUL-CONFORMANCE-02", "27", "R-44", 40),
    "gen2-stateful-conformance-03": ("GEN2-STATEFUL-CONFORMANCE-03", "28", "R-45", 27),
    "gen2-verifier-conformance-02": ("GEN2-VERIFIER-CONFORMANCE-02", "29", "R-46", 28),
}
FIRST = "gen2-verifier-conformance-01"
# The one check of the recorded harness that no longer holds, for every study: fips204 went from 0.5.1 to 0.5.2
# (RUSTSEC-2026-0707) after they were sealed, and Cargo.lock with it. What a control alters is noticed beside it.
SINCE_SEALED = ["the-cargo-lockfile-is-the-one-recorded"]


def definitions() -> dict[str, Any]:
    return json.loads(Path(REPO, "experiments", "gec01", "definitions.json").read_text(encoding="utf-8"))  # type: ignore[no-any-return]


def committed() -> dict[str, Any]:
    return json.loads(Path(REPO, "experiments", "gec01", "inventory.json").read_text(encoding="ascii"))  # type: ignore[no-any-return]


def by_id(doc: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {s["id"]: s for s in doc["studies"]}


def altered_package(tmp: Path, sid: str, rel: str, reseal: bool = False) -> inv.Repo:
    """The repository with one study's package served from a copy in which one record has one more byte."""
    copy_dir = tmp / sid
    shutil.copytree(REPO / "evidence" / sid, copy_dir)
    target = copy_dir.joinpath(*rel.split("/"))
    target.write_bytes(target.read_bytes() + b" ")
    if reseal:
        for name in (evidence.MANIFEST_FILE, evidence.SUMS_FILE, evidence.IDENTITY_FILE):
            (copy_dir / name).unlink()
        evidence.write(str(copy_dir), evidence.build(str(copy_dir), "EVIDENCE_PACKAGE", sid))
    return inv.Repo(REPO, {f"evidence/{sid}": copy_dir})


def altered_file(tmp: Path, rel: str) -> inv.Repo:
    changed = tmp / Path(rel).name
    changed.write_bytes(Path(REPO, *rel.split("/")).read_bytes() + b"\n")
    return inv.Repo(REPO, {rel: changed})


# --- the inventory ---------------------------------------------------------------------------------------------------


def test_the_committed_inventory_is_what_the_repository_gives() -> None:
    assert inv.check(inv.Repo(REPO), definitions(), committed()) == []
    text = Path(REPO, "experiments", "gec01", "inventory.json").read_text(encoding="ascii")
    assert text == ev.report_text(inv.build(inv.Repo(REPO), definitions()))


def test_the_six_studies_are_the_merged_ones_under_their_names() -> None:
    studies = by_id(committed())
    assert list(studies) == list(STUDIES)
    for sid, (name, pull, roadmap, files) in STUDIES.items():
        s = studies[sid]
        assert (s["name"], s["pullRequest"], s["roadmap"], len(s["upstream"]["entries"])) == (name, pull, roadmap, files)
        assert s["documents"]["record"]["path"] == f"research/{name}.md"
        title = Path(REPO, s["documents"]["record"]["path"]).read_text(encoding="utf-8").splitlines()[0]
        assert s["title"].lower() in title.lower() and s["roadmap"] in Path(REPO, "docs", "ROADMAP.md").read_text(encoding="utf-8")
        assert s["package"]["identity"] == Path(REPO, "evidence", sid, evidence.IDENTITY_FILE).read_text(encoding="ascii").split()[0]
        env = json.loads(Path(REPO, "evidence", sid, "inputs", "environment.json").read_text(encoding="ascii"))
        assert s["research"]["producingCommit"] == env["gitHead"] and len(s["research"]["mergeCommit"]) == 40


def test_every_pinned_path_has_a_category_a_unit_and_the_sealed_digest() -> None:
    for sid, s in by_id(committed()).items():
        lock_name = next(f["path"] for f in s["package"]["files"] if f["path"].endswith("vault.lock.json"))
        sealed = json.loads(Path(REPO, "evidence", sid, *lock_name.split("/")).read_text(encoding="ascii"))["files"]
        assert {f"{e['commit']}/{e['path']}": e["sha512"] for e in s["upstream"]["entries"]} == sealed
        units = {u["id"]: u for u in s["upstream"]["units"]}
        assert {e["unit"] for e in s["upstream"]["entries"]} == set(units)
        assert all(e["category"] in ev.CATEGORIES for e in s["upstream"]["entries"])
        assert all(e["path"].startswith(units[e["unit"]]["directory"] + "/") for e in s["upstream"]["entries"])
        closures = [u for u in units.values() if u["kind"] == "closure"]
        assert closures and all(u["dependsOn"] == ["pq-verifier-spike"] for u in closures)
        assert units["pq-verifier-spike"]["kind"] == "verifier" and units["pq-verifier-spike"]["dependsOn"] == []


def test_the_categories_are_what_the_harness_does_with_each_file() -> None:
    kinds = {(e["kind"], e["category"]) for s in committed()["studies"] for e in s["upstream"]["entries"]}
    assert kinds == {
        ("contract-source", "executable"),
        ("helper-bytecode", "executable"),
        ("key-expansion-module", "executable"),
        ("compiler-configuration", "compilation"),
        ("dependency-pins", "compilation"),
        ("build-record", "compilation"),
        ("measurement-record", "documentary"),
        ("document", "documentary"),
    }
    # against what the harness and the plans name, not against the definitions: the files a plan compiles are contract
    # sources, the three records it reads beside each closure are what their names say, and the verifier's files are
    # the ones the harness's own lists give for each use
    rules = Path(REPO, "evm", "src", "g2v_rules.mjs").read_text(encoding="utf-8")
    spike = "prototype/vnext-kernel/pq-verifier-spike/"
    listed = {
        name: set(re.findall(r"\$\{SPIKE\}/([^`'\"]+)", rules[rules.index(f"export const {name} ") :].split(";", 1)[0]))
        for name in ("VENDORED_UNITS", "VENDORED_JS", "VENDORED_HELPER", "SPIKE_BUILD_RECORD", "SPIKE_SOURCE_PINS")
    }
    assert [len(v) for v in listed.values()] == [9, 3, 1, 1, 1]
    expected = {
        "VENDORED_UNITS": "contract-source",
        "VENDORED_JS": "key-expansion-module",
        "VENDORED_HELPER": "helper-bytecode",
        "SPIKE_BUILD_RECORD": "build-record",
        "SPIKE_SOURCE_PINS": "dependency-pins",
    }
    by_record = {"hardhat.config.ts": "compiler-configuration", "MEASUREMENTS.json": "measurement-record", "README.md": "document"}
    for s in committed()["studies"]:
        kind = {e["path"]: e["kind"] for e in s["upstream"]["entries"]}
        plan = json.loads(Path(REPO, *s["plan"]["sealed"].split("/")).read_text(encoding="ascii"))
        for name, paths in listed.items():
            assert {kind[spike + p] for p in paths} == {expected[name]}, (s["id"], name)
        for c in plan.get("closures", []):
            assert kind[f"{c['dir']}/{c['contractFile']}"] == kind[f"{c['dir']}/{c['assetFile']}"] == "contract-source"
            assert [kind[f"{c['dir']}/{r}"] for r in c["records"]] == [by_record[r] for r in c["records"]]
        for f in plan["vault"].get("fixtures", []):
            assert kind[f["file"]] == "contract-source"
        for d in plan["vault"].get("documents", []):
            assert kind[d["file"]] == "document"
    # the harness parses each measurement record and compares it with what it measures (hence the reason of its own)
    assert "MEASUREMENTS.json'), 'utf8'))" in Path(REPO, "evm", "src", "g2v_v2.mjs").read_text(encoding="utf-8")


def test_succession_and_reproductions_are_read_from_the_packages() -> None:
    studies = by_id(committed())
    assert {sid: s["historical"]["follows"] for sid, s in studies.items() if s["historical"]["follows"]} == {
        "gen2-stateful-conformance-03": "gen2-stateful-conformance-02"
    }
    replays = {
        sid: [r["package"] for r in s["historical"]["reproductions"] if r["kind"] == "replay-in-a-later-study"]
        for sid, s in studies.items()
    }
    assert len(replays[FIRST]) == 5 and replays["gen2-verifier-conformance-02"] == []
    assert replays["gen2-stateful-conformance-03"] == ["evidence/gen2-verifier-conformance-02"]
    assert all(r["allIdentical"] is True for s in studies.values() for r in s["historical"]["reproductions"])
    assert all(s["historical"]["reproductions"][0]["labCommit"] == s["research"]["producingCommit"] for s in studies.values())
    assert [q["id"] for q in studies["gen2-stateful-conformance-03"]["statements"] if q["absent"]] == ["S-A5-recovery"]
    assert len(studies["gen2-verifier-conformance-02"]["statements"]) == 30 and studies[FIRST]["statements"] == []


def test_the_harness_is_found_by_following_imports() -> None:
    harness = committed()["harness"]
    paths = [f["path"] for f in harness["files"]]
    assert paths == sorted(set(paths))
    for needed in (
        "evm/src/g2v.mjs",
        "evm/src/g2v_v4.mjs",
        "evm/src/g2v_rules.mjs",
        "evm/src/compile.mjs",
        "evm/src/world.mjs",
        "evm/tools/install.mjs",
        "evm/tools/verify_lock.mjs",
        "evm/tools/lock_subset.mjs",
        "python/walletwall_quantum/__init__.py",
        "python/walletwall_quantum/g2v/analysis.py",
        "python/walletwall_quantum/g2v/lifecycle.py",
        "python/walletwall_quantum/emc/cases.py",
        "evm/package-lock.json",
        "evm/probe/EmcForward.sol",
        "Cargo.lock",
    ):
        assert needed in paths, needed
    assert not any(p.startswith(("python/walletwall_quantum/gec/", "evm/src/vreg", "evm/node_modules/")) for p in paths)
    assert {"ethers", "hardhat"} <= set(harness["modulesNotInTheRepository"]["node"])
    assert all(Path(REPO, *f["path"].split("/")).is_file() for f in harness["files"])


def test_the_remappings_are_the_harnesss_own() -> None:
    rules = Path(REPO, "evm", "src", "g2v_rules.mjs").read_text(encoding="utf-8")
    impls = Path(REPO, "evm", "src", "impls.mjs").read_text(encoding="utf-8")
    spike = "prototype/vnext-kernel/pq-verifier-spike"
    for prefix, directory in definitions()["importRemappings"].items():
        assert f"'{prefix}=" in impls and directory.startswith(spike + "/vendor/")
        assert "${SPIKE}" + directory[len(spike) :] in rules


def test_a_path_no_rule_classifies_stops_the_inventory() -> None:
    d = definitions()
    d["pathRules"] = [r for r in d["pathRules"] if r["kind"] != "helper-bytecode"]
    with pytest.raises(inv.InventoryError, match="no rule says what kind of input"):
        inv.build(inv.Repo(REPO), d)


def test_a_file_outside_the_plans_directories_must_be_a_document() -> None:
    d = definitions()
    d["pathRules"] = [dict(r, category="executable") if r["kind"] == "document" else r for r in d["pathRules"]]
    with pytest.raises(inv.InventoryError, match="outside every directory the plan names"):
        inv.build(inv.Repo(REPO), d)


# --- the sealed packages ---------------------------------------------------------------------------------------------


def test_every_sealed_package_verifies_and_only_the_cargo_lockfile_has_moved_on() -> None:
    result = inv.integrity(inv.Repo(REPO), committed())
    assert {sid: (r["status"], r["harness"]["status"]) for sid, r in result.items()} == dict.fromkeys(STUDIES, ("VERIFIED", "CHANGED"))
    assert all([c["id"] for c in r["harness"]["checks"] if not c["holds"]] == SINCE_SEALED for r in result.values())
    assert all(c["holds"] for r in result.values() for c in r["checks"]) and all(len(r["checks"]) >= 10 for r in result.values())
    assert [c["id"] for c in result["gen2-stateful-conformance-03"]["checks"] if c["id"].startswith("the-study-it-follows")] == [
        "the-study-it-follows-has-the-identity-the-plan-names"
    ]


def test_only_the_fips204_update_separates_the_harness_from_the_one_the_studies_recorded(tmp_path: Path) -> None:
    now, then = (independence.REVIEWED[f"fips204 {v}"]["checksum"] for v in ("0.5.2", "0.5.1"))
    undo = {
        "Cargo.lock": [('name = "fips204"\nversion = "0.5.2"', 'name = "fips204"\nversion = "0.5.1"'), (now, then)],
        "crates/lab-crypto-validation/Cargo.toml": [('fips204 = { version = "=0.5.2"', 'fips204 = { version = "=0.5.1"')],
    }
    before = {rel: tmp_path / Path(rel).name for rel in undo}
    for rel, edits in undo.items():
        text = Path(REPO, *rel.split("/")).read_text(encoding="utf-8")
        for present, recorded in edits:
            assert text.count(present) == 1
            text = text.replace(present, recorded)
        before[rel].write_text(text, encoding="utf-8", newline="\n")
    package = Path(REPO, "evidence", "gen2-evidence-continuity-01")
    sealed = json.loads((package / "inputs" / "inventory.json").read_text(encoding="ascii"))
    result = inv.integrity(inv.Repo(REPO, before), sealed)
    assert {sid: (r["status"], r["harness"]["status"]) for sid, r in result.items()} == dict.fromkeys(STUDIES, ("VERIFIED", "SAME"))
    assert list(inv.difference(sealed, committed())) == [
        *(f"/harness/files/{rel}/sha512" for rel in undo),
        "/harness/setSha512",
    ]


def test_one_more_byte_in_a_record_fails_that_study_only(tmp_path: Path) -> None:
    result = inv.integrity(altered_package(tmp_path, FIRST, "records/analysis.json"), committed())
    assert result[FIRST]["status"] == "FAILED"
    assert [c["id"] for c in result[FIRST]["checks"] if not c["holds"]] == ["the-package-is-consistent-with-its-manifest"]
    assert all(r["status"] == "VERIFIED" for sid, r in result.items() if sid != FIRST)


def test_a_package_sealed_again_after_an_alteration_has_another_identity(tmp_path: Path) -> None:
    result = inv.integrity(altered_package(tmp_path, FIRST, "records/analysis.json", reseal=True), committed())
    failed = [c["id"] for c in result[FIRST]["checks"] if not c["holds"]]
    assert result[FIRST]["status"] == "FAILED" and "the-package-is-consistent-with-its-manifest" not in failed
    assert "the-identity-is-the-one-the-inventory-records" in failed and "the-inventory-lists-the-files-the-package-lists" in failed


def test_an_altered_sealed_pin_lock_is_not_the_one_the_measurement_recorded(tmp_path: Path) -> None:
    result = inv.integrity(altered_package(tmp_path, FIRST, "inputs/g2v-vault.lock.json", reseal=True), committed())
    failed = [c["id"] for c in result[FIRST]["checks"] if not c["holds"]]
    assert "the-sealed-pin-lock-is-the-one-the-measurement-recorded" in failed


def test_a_missing_package_is_unavailable_not_failed(tmp_path: Path) -> None:
    result = inv.integrity(inv.Repo(REPO, {f"evidence/{FIRST}": tmp_path / "nothing-here"}), committed())
    assert (result[FIRST]["status"], result[FIRST]["harness"]["status"]) == ("UNAVAILABLE", "INDETERMINATE")
    # the studies that ran the missing one again hold their own record of that run and are not disturbed
    assert all(r["status"] == "VERIFIED" for sid, r in result.items() if sid != FIRST)


def test_a_recorded_digest_that_is_not_the_sealed_locks_is_noticed() -> None:
    wrong = copy.deepcopy(committed())
    wrong["studies"][0]["upstream"]["entries"][0]["sha512"] = "ab" * 64
    result = inv.integrity(inv.Repo(REPO), wrong)
    assert [c["id"] for c in result[FIRST]["checks"] if not c["holds"]] == ["the-inventory-pins-what-the-sealed-pin-lock-pins"]
    (where,) = inv.check(inv.Repo(REPO), definitions(), wrong)
    assert where.startswith(f"/studies/{FIRST}/upstream/entries/") and where.endswith("/sha512")


def test_a_changed_harness_file_is_noticed_and_is_not_a_fault_of_the_evidence(tmp_path: Path) -> None:
    repo = altered_file(tmp_path, "evm/src/g2v_v3.mjs")
    assert inv.check(repo, definitions(), committed()) == ["/harness/files/evm/src/g2v_v3.mjs/sha512", "/harness/setSha512"]
    result = inv.integrity(repo, committed())
    for r in result.values():
        assert r["status"] == "VERIFIED" and r["harness"]["status"] == "CHANGED"
        failed = [c["id"] for c in r["harness"]["checks"] if not c["holds"]]
        assert failed == [*SINCE_SEALED, "harness-file-as-inventoried:evm/src/g2v_v3.mjs"]


def test_a_changed_shared_lockfile_is_a_harness_change(tmp_path: Path) -> None:
    result = inv.integrity(altered_file(tmp_path, "evm/package-lock.json"), committed())
    failed = [c["id"] for c in result[FIRST]["harness"]["checks"] if not c["holds"]]
    assert result[FIRST]["status"] == "VERIFIED" and result[FIRST]["harness"]["status"] == "CHANGED"
    assert failed == ["the-harness-lockfile-is-the-one-recorded", *SINCE_SEALED, "harness-file-as-inventoried:evm/package-lock.json"]


def test_a_committed_plan_that_is_not_the_sealed_plan_is_a_harness_change(tmp_path: Path) -> None:
    result = inv.integrity(altered_file(tmp_path, "experiments/g2v01/plan.json"), committed())
    failed = {sid: [c["id"] for c in r["harness"]["checks"] if not c["holds"]] for sid, r in result.items()}
    assert result[FIRST]["status"] == "VERIFIED" and failed[FIRST] == ["the-committed-plan-is-the-sealed-plan", *SINCE_SEALED]
    assert failed["gen2-guardian-conformance-01"] == SINCE_SEALED


# --- the commands ----------------------------------------------------------------------------------------------------


def test_the_commands_check_the_repository(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["--repo", str(REPO), "inventory", "--check"]) == 0
    assert "the committed inventory is what the repository gives" in capsys.readouterr().out
    assert cli.main(["--repo", str(REPO), "integrity"]) == 0
    out = capsys.readouterr().out
    assert out.count("evidence VERIFIED") == 6 and out.count("harness CHANGED") == out.count(SINCE_SEALED[0]) == 6


def test_a_recorded_integrity_result_passes_only_with_checks_that_hold_for_every_study(tmp_path: Path) -> None:
    recorded = tmp_path / "integrity.json"
    result = inv.integrity(inv.Repo(REPO), committed())
    recorded.write_text(ev.report_text(result), encoding="ascii")
    assert cli.main(["--repo", str(REPO), "--integrity", str(recorded), "integrity"]) == 0
    for doubtful in ({}, {k: v for k, v in result.items() if k != FIRST}, {**result, FIRST: {**result[FIRST], "checks": []}}):
        recorded.write_text(ev.report_text(doubtful), encoding="ascii")
        assert cli.main(["--repo", str(REPO), "--integrity", str(recorded), "integrity"]) == 1


def test_a_stale_inventory_fails_the_check(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    stale = copy.deepcopy(committed())
    stale["harness"]["files"][0]["sha512"] = "00" * 64
    path = tmp_path / "inventory.json"
    path.write_text(ev.report_text(stale), encoding="ascii")
    assert cli.main(["--repo", str(REPO), "--inventory", str(path), "inventory", "--check"]) == 1
    assert "NOT the inventory the repository gives" in capsys.readouterr().out


def fixture_inventory(tmp_path: Path) -> tuple[fx.Upstream, str, Path]:
    up, base = fx.upstream(tmp_path)
    path = tmp_path / "inventory.json"
    path.write_text(ev.report_text(fx.inventory(fx.study("one", base, ["closure-a", "verifier", "docs"]))), encoding="ascii")
    return up, base, path


def test_evaluate_summary_and_verify_from_the_command_line(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    up, base, inventory_path = fixture_inventory(tmp_path)
    common = ["--repo", str(tmp_path), "--inventory", str(inventory_path)]
    observation, report = tmp_path / "observation.json", tmp_path / "report.json"
    assert cli.main([*common, "observe", "--store", str(up.git_dir), "--revision", "main", "--out", str(observation)]) == 0
    assert cli.main([*common, "evaluate", "--observation", str(observation), "--out", str(report)]) == 0
    first = report.read_bytes()
    # no sealed package stands behind the fixture study, so nothing affirmative is said of it
    # and no reproduction of records that do not verify is counted
    assert (
        "one                              UNAVAILABLE IDENTICAL CURRENT UNAVAILABLE MANUAL_REVIEW [INDETERMINATE]"
        in capsys.readouterr().out
    )
    assert cli.main([*common, "evaluate", "--checkout", str(up.root), "--revision", "main", "--out", str(report)]) == 0
    assert report.read_bytes() == first
    assert cli.main([*common, "verify-report", str(report)]) == 0
    assert cli.main([*common, "verify-report", str(report), "--store", str(up.git_dir)]) == 0
    assert cli.main([*common, "summary", str(report), "--out", str(tmp_path / "summary.md")]) == 0
    text = (tmp_path / "summary.md").read_text(encoding="ascii")
    assert (
        f"# Evidence applicability at {base}" in text
        and "| one | UNAVAILABLE | IDENTICAL | CURRENT | UNAVAILABLE | MANUAL_REVIEW | INDETERMINATE |" in text
    )
    up.commit("moved on", allow_empty=True)
    assert cli.main([*common, "verify-report", str(report), "--store", str(up.git_dir)]) == 1
    assert "stale:the-name-asked-for-now-resolves-to-another-commit" in capsys.readouterr().out


def test_the_commands_refuse_what_they_cannot_do(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    up, base, inventory_path = fixture_inventory(tmp_path)
    common = ["--repo", str(tmp_path), "--inventory", str(inventory_path)]
    out = str(tmp_path / "out.json")
    assert cli.main([*common, "observe", "--revision", "main", "--out", out]) == 64  # no source named
    assert cli.main([*common, "observe", "--store", str(up.git_dir), "--checkout", str(up.root), "--revision", "main", "--out", out]) == 64
    assert cli.main([*common, "observe", "--store", str(up.git_dir), "--revision", "no-such", "--out", out]) == 1
    assert cli.main([*common, "evaluate", "--store", str(up.git_dir), "--revision", "main", "--study", "two", "--out", out]) == 65
    assert cli.main([*common, "evaluate", "--out", out]) == 64
    assert cli.main([*common, "observe", "--store", str(tmp_path / "absent"), "--revision", "main", "--out", out]) == 66
    assert cli.main(["--repo", str(tmp_path), "--inventory", str(tmp_path / "absent.json"), "integrity"]) == 66
    up.write({"other/unrelated.txt": "edited in place\n"})
    assert cli.main([*common, "observe", "--checkout", str(up.root), "--revision", "main", "--out", out]) == 66
    assert "checkout-not-clean" in capsys.readouterr().err


def test_acquisition_fetches_one_revision_by_identifier(tmp_path: Path) -> None:
    up, base = fx.upstream(tmp_path)
    later = up.commit("later", {"other/later.txt": "later\n"})
    store = tmp_path / "store.git"
    assert acquire(store, str(up.root), base) == base
    held = GitStore(store)
    assert held.read(base, "kernel/docs/NOTES.md") == fx.BASE_FILES["kernel/docs/NOTES.md"].encode() and not held.has(later)
    assert acquire(store, str(up.root), "main") == later and held.has(later)
    with pytest.raises(StoreError):
        acquire(store, str(up.root), "no-such-branch")
    assert not (store / "FETCH_HEAD").exists() and not list((store / "refs" / "heads").glob("*"))


# --- what the mutation run showed was not asserted -------------------------------------------------------------------


def test_the_checks_made_of_a_sealed_package_are_these() -> None:
    result = inv.integrity(inv.Repo(REPO), committed())
    third = result["gen2-stateful-conformance-03"]
    assert [c["id"] for c in third["checks"]] == [
        "the-package-is-consistent-with-its-manifest",
        "the-identity-is-the-one-the-inventory-records",
        "the-research-record-quotes-the-identity",
        "the-sealed-pin-lock-is-the-one-the-measurement-recorded",
        "the-sealed-upstream-lock-is-the-one-the-measurement-recorded",
        "the-inventory-pins-what-the-sealed-pin-lock-pins",
        "the-inventory-lists-the-files-the-package-lists",
        "the-two-sealing-runs-were-of-the-producing-commit-and-identical",
        "the-baseline-package-has-the-identity-the-plan-names",
        "the-study-it-follows-has-the-identity-the-plan-names",
        "the-reproductions-on-record-are-the-ones-the-packages-hold",
        "reproduced-identically-and-of-this-package:two-runs-at-sealing:evidence/gen2-stateful-conformance-03",
        "reproduced-identically-and-of-this-package:replay-in-a-later-study:evidence/gen2-verifier-conformance-02",
    ]
    assert [c["id"] for c in third["harness"]["checks"]] == [
        "the-committed-plan-is-the-sealed-plan",
        "the-committed-pin-lock-is-the-sealed-pin-lock",
        "the-committed-upstream-lock-is-the-sealed-one",
        "the-harness-lockfile-is-the-one-recorded",
        "the-cargo-lockfile-is-the-one-recorded",
    ]
    assert all(c["detail"] == "" for c in third["checks"])


def test_identities_recorded_beside_a_package_are_checked() -> None:
    wrong = copy.deepcopy(committed())
    wrong["studies"][4]["historical"]["followsIdentity"] = "11" * 64
    wrong["studies"][0]["research"]["producingCommit"] = "0" * 40
    wrong["studies"][1]["historical"]["baseline"]["identity"] = "00" * 64
    wrong["studies"][2]["historical"]["reproductions"][1]["allIdentical"] = False
    wrong["studies"][3]["package"]["identity"] = "00" * 64
    result = inv.integrity(inv.Repo(REPO), wrong)
    failed = {sid: [c["id"] for c in r["checks"] if not c["holds"]] for sid, r in result.items()}
    assert failed == {
        "gen2-verifier-conformance-01": ["the-two-sealing-runs-were-of-the-producing-commit-and-identical"],
        "gen2-guardian-conformance-01": ["the-baseline-package-has-the-identity-the-plan-names"],
        "gen2-stateful-conformance-01": ["the-reproductions-on-record-are-the-ones-the-packages-hold"],
        "gen2-stateful-conformance-02": ["the-identity-is-the-one-the-inventory-records", "the-research-record-quotes-the-identity"],
        "gen2-stateful-conformance-03": ["the-study-it-follows-has-the-identity-the-plan-names"],
        "gen2-verifier-conformance-02": [],
    }
    unknown = copy.deepcopy(committed())
    unknown["studies"][4]["historical"]["follows"] = "no-such-study"
    assert inv.integrity(inv.Repo(REPO), unknown)["gen2-stateful-conformance-03"]["status"] == "FAILED"


def test_a_package_that_cannot_be_read_says_so(tmp_path: Path) -> None:
    result = inv.integrity(inv.Repo(REPO, {f"evidence/{FIRST}": tmp_path / "nothing-here"}), committed())
    (only,) = result[FIRST]["checks"]
    assert (only["id"], only["holds"]) == ("the-package-and-its-records-can-be-read", False) and only["detail"].endswith("Error")
    assert [(c["id"], c["holds"]) for c in result[FIRST]["harness"]["checks"]] == [("the-laboratory-inputs-can-be-read", False)]


@pytest.mark.parametrize(
    ("path", "check"),
    [
        ("evm/g2v-vault.lock.json", "the-committed-pin-lock-is-the-sealed-pin-lock"),
        ("evm/upstream.lock.json", "the-committed-upstream-lock-is-the-sealed-one"),
        ("Cargo.lock", "the-cargo-lockfile-is-the-one-recorded"),
    ],
)
def test_each_recorded_laboratory_input_is_compared(tmp_path: Path, path: str, check: str) -> None:
    result = inv.integrity(altered_file(tmp_path, path), committed())
    failed = [c["id"] for c in result[FIRST]["harness"]["checks"] if not c["holds"]]
    assert check in failed and result[FIRST]["status"] == "VERIFIED" and result[FIRST]["harness"]["status"] == "CHANGED"
    assert all(c["holds"] is False for c in result[FIRST]["harness"]["checks"] if c["id"] in failed)


def test_difference_names_where_two_documents_differ() -> None:
    def d(a: Any, b: Any) -> list[str]:
        return list(inv.difference(a, b))

    assert d({"a": 1, "b": [1, 2]}, {"a": 1, "b": [1, 2]}) == [] and d({"a": 1}, {"a": 2}) == ["/a"]
    assert d({"a": 1}, {"b": 1}) == ["/a", "/b"] and d({"a": [1]}, {"a": [1, 2]}) == ["/a (length)"]
    assert d({"a": {"x": 1}}, {"a": [1]}) == ["/a"] and d({"a": [1]}, {"a": {"x": 1}}) == ["/a"]
    assert d([{"path": "p", "v": 1}], [{"path": "p", "v": 2}]) == ["/p/v"] and d([{"id": "i", "v": 1}, 3], [{"id": "i", "v": 1}, 4]) == [
        "/1"
    ]
    assert d({"a": {"x": 1}}, {"a": {"x": 1, "y": 2}}) == ["/a/y"] and d("s", "s") == [] and d([], []) == []


def test_a_mount_serves_the_longest_matching_path(tmp_path: Path) -> None:
    repo = inv.Repo(tmp_path / "root", {"a": tmp_path / "x", "a/b": tmp_path / "y"})
    assert repo.path("a/b/c") == tmp_path / "y" / "c" and repo.path("a/z") == tmp_path / "x" / "z"
    assert repo.path("a") == tmp_path / "x" and repo.path("ab/c") == tmp_path / "root" / "ab" / "c" and repo.path("a/b") == tmp_path / "y"
    assert not repo.exists("a/z")


def rules() -> list[Any]:
    import re

    return [(re.compile(r"\.sol$"), "executable", "contract-source"), (re.compile(r"\.md$"), "documentary", "document")]


def test_units_are_the_directories_the_plan_names_and_the_longest_one_holds_a_file() -> None:
    plan = {"vault": {"spike": "k/spike", "old": {"closure": "k/legacy"}}, "closures": [{"dir": "k/outer"}, {"dir": "k/outer/inner"}]}
    lock = {
        "repository": "r",
        "commits": {"x": "c1", "y": "c1"},
        "files": {
            "c1/k/outer/inner/A.sol": "d1",
            "c1/k/outer/B.sol": "d2",
            "c1/k/spike/V.sol": "d3",
            "c1/k/notes/N.md": "d4",
            "c1/k/legacy/L.sol": "d5",
        },
    }
    got = inv._upstream(plan, lock, rules())
    assert {e["path"]: (e["unit"], e["role"]) for e in got["entries"]} == {
        "k/outer/inner/A.sol": ("inner", "x"),
        "k/outer/B.sol": ("outer", "x"),
        "k/spike/V.sol": ("spike", "x"),
        "k/notes/N.md": ("notes", "x"),
        "k/legacy/L.sol": ("legacy", "x"),
    }
    assert got["units"] == [
        {"id": "legacy", "kind": "closure", "directory": "k/legacy", "dependsOn": ["spike"]},
        {"id": "notes", "kind": "documents", "directory": "k/notes", "dependsOn": []},
        {"id": "outer", "kind": "closure", "directory": "k/outer", "dependsOn": ["spike"]},
        {"id": "inner", "kind": "closure", "directory": "k/outer/inner", "dependsOn": ["spike"]},
        {"id": "spike", "kind": "verifier", "directory": "k/spike", "dependsOn": []},
    ]
    assert got["commits"] == {"x": "c1", "y": "c1"} and got["repository"] == "r"


def test_a_lock_or_a_plan_that_does_not_hang_together_stops_the_inventory(tmp_path: Path) -> None:
    plan = {"vault": {"spike": "k/spike"}, "closures": [{"dir": "k/a/x"}, {"dir": "k/b/x"}]}
    lock = {"repository": "r", "commits": {"x": "c1"}, "files": {"c1/k/a/x/A.sol": "d1", "c1/k/b/x/B.sol": "d2"}}
    with pytest.raises(inv.InventoryError, match="two directories of one study have the same name"):
        inv._upstream(plan, lock, rules())
    with pytest.raises(inv.InventoryError, match="a commit it does not name"):
        inv._upstream(plan, {**lock, "files": {"c9/k/a/x/A.sol": "d1"}}, rules())
    package = tmp_path / "pkg"
    package.mkdir()
    (package / evidence.SUMS_FILE).write_text(
        "aa  inputs/a-vault.lock.json\nbb  inputs/b-vault.lock.json\ncc  inputs/plan.json\n", encoding="ascii"
    )
    with pytest.raises(inv.InventoryError, match="expected one Vault pin lock among its inputs, found 2"):
        inv._lock_name(inv.Repo(tmp_path), "pkg")
    (package / evidence.SUMS_FILE).write_text("aa  inputs/a-vault.lock.json\ncc  inputs/plan.json\n", encoding="ascii")
    assert inv._lock_name(inv.Repo(tmp_path), "pkg") == "inputs/a-vault.lock.json"
    swapped = inv.Repo(REPO, {"evidence/gen2-guardian-conformance-01": REPO / "evidence" / "gen2-stateful-conformance-01"})
    with pytest.raises(inv.InventoryError, match="its plan is of gen2-stateful-conformance-01"):
        inv.build(swapped, definitions())


def test_imports_are_followed_through_packages_cycles_and_relative_levels(tmp_path: Path) -> None:
    files = {
        "pk/__init__.py": "",
        "pk/a/__init__.py": "from . import m\n",
        "pk/a/m.py": "from .. import top\nfrom ..b.n import thing\nimport json\nimport pk.c\n",
        "pk/top.py": "from .a import m\n",
        "pk/b/__init__.py": "",
        "pk/b/n.py": "thing = 1\nfrom . import n\n",
        "pk/c.py": "import os.path\n",
        "pk/unused.py": "",
        "json.py": "",
        "js/a.mjs": "import { x } from './b.mjs';\nimport fs from 'node:fs';\nconst y = await import('./sub/c.mjs');\n",
        "js/b.mjs": "import './a.mjs';\nexport const x = 1;\n",
        "js/sub/c.mjs": 'import "pkg";\nexport * from "../b.mjs";\n',
        "js/unused.mjs": "",
    }
    for rel, text in files.items():
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text(text, encoding="utf-8")
    repo = inv.Repo(tmp_path)
    seen, other = inv._py_closure(repo, "", "pk.a")
    assert seen == {
        "pk/__init__.py",
        "pk/a/__init__.py",
        "pk/a/m.py",
        "pk/top.py",
        "pk/b/__init__.py",
        "pk/b/n.py",
        "pk/c.py",
    } and other == {"json", "os"}
    assert inv._py_closure(repo, "", "pk.c") == ({"pk/__init__.py", "pk/c.py"}, {"os"})
    with pytest.raises(inv.InventoryError, match="no module pk.absent"):
        inv._py_closure(repo, "", "pk.absent")
    assert inv._js_closure(repo, "js/a.mjs") == ({"js/a.mjs", "js/b.mjs", "js/sub/c.mjs"}, {"node:fs", "pkg"})


def test_acquisition_says_why_it_failed(tmp_path: Path) -> None:
    up, base = fx.upstream(tmp_path)
    with pytest.raises(StoreError) as e:
        acquire(tmp_path / "s1.git", str(up.root), "no-such-branch")
    assert (e.value.code, str(e.value)) == ("unknown-revision", "unknown-revision: the remote has no single reference of that name")
    with pytest.raises(StoreError) as e:
        acquire(tmp_path / "s2.git", str(tmp_path / "no-such-repository"), base)
    assert (e.value.code, e.value.detail) == ("acquisition-failed", "git fetch failed")
    with pytest.raises(StoreError) as e:
        acquire(tmp_path / "s3.git", str(tmp_path / "no-such-repository"), "main")
    assert (e.value.code, e.value.detail) == ("acquisition-failed", "git ls-remote failed")
    (tmp_path / "a-file").write_text("not a directory\n", encoding="ascii")
    with pytest.raises(StoreError) as e:
        acquire(tmp_path / "a-file", str(up.root), base)
    assert (e.value.code, e.value.detail) == ("acquisition-failed", "git init failed")
    up.git("tag", "main", base)  # a tag and a branch of one name that denote different commits
    up.commit("later", {"other/later.txt": "later\n"})
    with pytest.raises(StoreError) as e:
        acquire(tmp_path / "s4.git", str(up.root), "main")
    assert e.value.code == "unknown-revision"
    assert acquire(tmp_path / "s4.git", str(up.root), "refs/heads/main") == up.git("rev-parse", "refs/heads/main").strip()


def test_declared_revisions_from_the_command_line(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    up, base, inventory_path = fixture_inventory(tmp_path)
    later = up.commit("nothing changed", allow_empty=True)
    unverified = ["IDENTICAL", "CURRENT", "MANUAL_REVIEW", "INDETERMINATE"]  # no sealed package stands behind the fixture study
    doc = {
        "revisions": [
            {"id": "a", "case": "own pin", "commit": base, "what": "pinned"},
            {"id": "b", "case": "A", "commit": later, "what": "moved"},
        ],
        "expectColumns": [ev.B, ev.C, ev.E, "standing"],
        "expect": {"a": {"one": unverified}, "b": {"one": unverified}},
        "sameContent": [["a", "b"]],
        "notEvaluated": [],
    }
    cases_path = tmp_path / "cases.json"
    cases_path.write_text(json.dumps(doc), encoding="ascii")
    common = ["--repo", str(tmp_path), "--inventory", str(inventory_path), "cases", "--cases", str(cases_path)]
    first, second = tmp_path / "first", tmp_path / "second"
    assert cli.main([*common, "--store", str(up.git_dir), "--out", str(first)]) == 0
    assert "every study at every revision is as declared" in capsys.readouterr().out
    assert cli.main([*common, "--observations", str(first / "observations"), "--out", str(second)]) == 0
    names = sorted(p.relative_to(first).as_posix() for p in first.rglob("*") if p.is_file())
    assert names == ["integrity.json", "matrix.json", "observations/a.json", "observations/b.json", "reports/a.json", "reports/b.json"]
    assert all((first / n).read_bytes() == (second / n).read_bytes() for n in names)
    assert cli.main([*common, "--out", str(second)]) == 64
    doc["expect"]["b"]["one"] = ["CHANGED", "CURRENT", "MANUAL_REVIEW", "INDETERMINATE"]
    cases_path.write_text(json.dumps(doc), encoding="ascii")
    assert cli.main([*common, "--store", str(up.git_dir), "--out", str(second)]) == 1
    assert "NOT AS DECLARED   b one upstreamSourceApplicability: declared CHANGED, observed IDENTICAL" in capsys.readouterr().out


def run_directory(tmp: Path, sid: str, alter: str | None = None, drop: str | None = None) -> Path:
    """What one run of a study writes, here copied from the sealed records (one file altered or left out on request)."""
    directory = tmp / sid
    for written, sealed in inv.RUN_RECORDS.items():
        target = directory.joinpath(*written.split("/"))
        target.parent.mkdir(parents=True, exist_ok=True)
        if written != drop:
            target.write_bytes(Path(REPO, "evidence", sid, *sealed.split("/")).read_bytes() + (b" " if written == alter else b""))
    return directory


def test_fresh_runs_are_compared_with_the_sealed_records(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    repo = inv.Repo(REPO)
    record = inv.execution_record(repo, committed(), {FIRST: run_directory(tmp_path / "same", FIRST)}, "a" * 40)
    assert (record["labCommit"], record["harnessSetSha512"]) == ("a" * 40, committed()["harness"]["setSha512"])
    assert (
        list(record["studies"]) == [FIRST]
        and record["studies"][FIRST]["sealedPackageIdentity"] == by_id(committed())[FIRST]["package"]["identity"]
    )
    assert [(r["record"], r["identical"]) for r in record["studies"][FIRST]["records"]] == [
        (sealed, True) for sealed in inv.RUN_RECORDS.values()
    ]
    assert len(inv.RUN_RECORDS) == 7 and all(len(r["sha512"]) == 128 for r in record["studies"][FIRST]["records"])
    altered = inv.execution_record(
        repo, committed(), {FIRST: run_directory(tmp_path / "altered", FIRST, alter="analysis.json", drop="evm/battery.json")}, "a" * 40
    )
    by_record = {r["record"]: r for r in altered["studies"][FIRST]["records"]}
    assert [name for name, r in by_record.items() if not r["identical"]] == ["records/analysis.json", "records/evm/battery.json"]
    assert by_record["records/evm/battery.json"]["sha512"] is None and by_record["records/analysis.json"]["sha512"] is not None
    with pytest.raises(inv.InventoryError, match="no study nope in the inventory"):
        inv.execution_record(repo, committed(), {"nope": tmp_path}, "a" * 40)
    other_harness = inv.execution_record(altered_file(tmp_path, "evm/src/g2v_v3.mjs"), committed(), {}, "a" * 40)
    assert other_harness["harnessSetSha512"] != committed()["harness"]["setSha512"] and other_harness["studies"] == {}
    out = tmp_path / "execution.json"
    common = ["--repo", str(REPO), "execution", "--lab-commit", "a" * 40, "--out", str(out)]
    assert cli.main([*common, "--run", f"{FIRST}={tmp_path / 'same' / FIRST}"]) == 0
    assert json.loads(out.read_text(encoding="ascii")) == record and "7 of 7 records identical" in capsys.readouterr().out
    assert cli.main([*common, "--run", f"{FIRST}={tmp_path / 'altered' / FIRST}"]) == 1


# --- found by the independent review -----------------------------------------------------------------------------------


def test_a_laboratory_file_that_is_gone_is_not_a_fault_of_the_evidence(tmp_path: Path) -> None:
    result = inv.integrity(inv.Repo(REPO, {"tools/g2v_revision_controls.py": tmp_path / "gone"}), committed())
    for r in result.values():
        assert (r["status"], r["harness"]["status"]) == ("VERIFIED", "CHANGED")
        failed = [c["id"] for c in r["harness"]["checks"] if not c["holds"]]
        assert failed == [*SINCE_SEALED, "harness-file-as-inventoried:tools/g2v_revision_controls.py"]
    lost = inv.integrity(inv.Repo(REPO, {"Cargo.lock": tmp_path / "gone"}), committed())[FIRST]
    assert (lost["status"], lost["harness"]["status"]) == ("VERIFIED", "INDETERMINATE")
    assert [(c["id"], c["holds"]) for c in lost["harness"]["checks"]][-1] == ("the-laboratory-inputs-can-be-read", False)


def test_reproductions_are_read_again_from_the_packages_that_hold_them(tmp_path: Path) -> None:
    studies = by_id(committed())
    again = inv._reproductions(inv.Repo(REPO), list(studies.values()), FIRST, studies[FIRST]["package"]["identity"])
    assert again == studies[FIRST]["historical"]["reproductions"] and len(again) == 6
    assert all(r["allIdentical"] is True and r["namesThisPackage"] is True for r in again)
    other = inv._reproductions(inv.Repo(REPO), list(studies.values()), FIRST, "00" * 64)
    assert [r["namesThisPackage"] for r in other] == [True, False, False, False, False, False]
    # a package sealed again has another identity, and the later packages that ran the study name the earlier one
    result = inv.integrity(altered_package(tmp_path, FIRST, "records/analysis.json", reseal=True), committed())
    failed = [c["id"] for c in result[FIRST]["checks"] if not c["holds"]]
    assert "the-reproductions-on-record-are-the-ones-the-packages-hold" in failed
    assert "reproduced-identically-and-of-this-package:replay-in-a-later-study:evidence/gen2-verifier-conformance-02" in failed


def test_a_quotation_must_be_from_a_file_the_study_pins() -> None:
    upstream = {"entries": [{"path": "k/README.md"}]}
    quoted = {
        "statements": [
            {"id": "Q-1", "file": "k/README.md", "text": "as stated"},
            {"id": "Q-2", "file": "k/README.md", "text": "nowhere", "absent": True},
        ]
    }
    assert inv._statements(quoted, "evidence/x", upstream) == [
        {"id": "Q-1", "path": "k/README.md", "text": "as stated", "absent": False},
        {"id": "Q-2", "path": "k/README.md", "text": "nowhere", "absent": True},
    ]
    with pytest.raises(inv.InventoryError, match="quotation Q-9 is from a file the study does not pin"):
        inv._statements({"statements": [{"id": "Q-9", "file": "k/OTHER.md", "text": "t"}]}, "evidence/x", upstream)
    assert committed()["runRecords"] == list(inv.RUN_RECORDS.values())
    assert all(q["path"] in {e["path"] for e in s["upstream"]["entries"]} for s in committed()["studies"] for q in s["statements"])


def test_evaluating_a_revision_that_cannot_be_read_is_not_a_success(tmp_path: Path) -> None:
    up, base, inventory_path = fixture_inventory(tmp_path)
    common = ["--repo", str(tmp_path), "--inventory", str(inventory_path)]
    out = tmp_path / "report.json"
    assert cli.main([*common, "evaluate", "--store", str(up.git_dir), "--revision", "no-such", "--out", str(out)]) == 1
    assert json.loads(out.read_text(encoding="ascii"))["target"]["available"] is False
    recorded = tmp_path / "integrity.json"
    recorded.write_text(
        json.dumps({"one": {"status": "VERIFIED", "checks": [{"id": "held", "holds": True, "detail": ""}]}}), encoding="ascii"
    )
    assert (
        cli.main([*common, "--integrity", str(recorded), "evaluate", "--store", str(up.git_dir), "--revision", "main", "--out", str(out)])
        == 0
    )
    assert ev.study(json.loads(out.read_text(encoding="ascii")), "one")["standing"] == "APPLICABLE"
