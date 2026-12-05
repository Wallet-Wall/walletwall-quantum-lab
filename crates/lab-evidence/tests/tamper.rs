//! Tamper detection: every change to a package after it is built must produce a finding.

use lab_core::artifact::{ArtifactSpec, Assumption, build_artifact};
use lab_core::jcs::canonicalize;
use lab_core::json::Value;
use lab_evidence::{IDENTITY_FILE, MANIFEST_FILE, SUMS_FILE, build, check, write};
use std::path::{Path, PathBuf};

fn fresh_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("wwql-tamper-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("ql02")).expect("mkdir");
    dir
}

fn artifact_text() -> String {
    let spec = ArtifactSpec {
        kind: "TEST_FIXTURE".into(),
        experiment_id: "tamper-test".into(),
        capability: "QL-02".into(),
        title: "Tamper test".into(),
        run_id: "run-0001".into(),
        producer_name: "tamper-test".into(),
        producer_version: "0.1.0".into(),
        language: "rust".into(),
        source_commit: None,
        source_dirty: true,
        dependencies: vec![],
        environment: vec![],
        recorded_at: None,
        inputs: Value::obj([("x", Value::str("1"))]),
        assumptions: vec![Assumption::new("T-1", "Synthetic.", "Test.")],
        results: Value::obj([("y", Value::str("2"))]),
        deterministic: true,
        procedure: "Recompute.".into(),
        reproduce: "cargo test".into(),
        limitations: vec!["Test only.".into()],
        non_claims: vec!["No claim.".into()],
    };
    format!(
        "{}\n",
        canonicalize(&build_artifact(&spec).expect("artifact")).expect("canonical")
    )
}

fn package(name: &str) -> PathBuf {
    let dir = fresh_dir(name);
    std::fs::write(dir.join("notes.txt"), b"synthetic evidence\n").expect("write");
    std::fs::write(dir.join("ql02").join("model.json"), artifact_text()).expect("write");
    let pkg = build(&dir, "EVIDENCE_PACKAGE", "tamper-test-package").expect("build");
    write(&dir, &pkg).expect("write package");
    dir
}

fn codes(dir: &Path) -> Vec<&'static str> {
    check(dir)
        .expect("check")
        .findings
        .iter()
        .map(|f| f.code)
        .collect()
}

#[test]
fn untouched_package_is_consistent() {
    let dir = package("clean");
    let r = check(&dir).expect("check");
    assert!(r.passed(), "{:?}", r.findings);
    assert_eq!(r.files_checked, 2);
    assert_eq!(r.artifacts.len(), 1);
}

#[test]
fn rebuilding_gives_the_same_identity() {
    let a = package("same-a");
    let b = package("same-b");
    assert_eq!(
        check(&a).expect("a").identity,
        check(&b).expect("b").identity
    );
}

#[test]
fn a_changed_byte_is_detected() {
    let dir = package("byte");
    std::fs::write(dir.join("notes.txt"), b"synthetic evidencE\n").expect("write");
    assert_eq!(codes(&dir), vec!["DIGEST_MISMATCH"]);
}

#[test]
fn a_changed_size_is_detected() {
    let dir = package("size");
    std::fs::write(dir.join("notes.txt"), b"synthetic evidence!\n").expect("write");
    assert_eq!(codes(&dir), vec!["SIZE_MISMATCH", "DIGEST_MISMATCH"]);
}

#[test]
fn missing_and_extra_files_are_detected() {
    let dir = package("missing");
    std::fs::remove_file(dir.join("notes.txt")).expect("rm");
    std::fs::write(dir.join("extra.txt"), b"x").expect("write");
    assert_eq!(codes(&dir), vec!["MISSING_FILE", "EXTRA_FILE"]);
}

#[test]
fn an_edited_manifest_changes_the_identity() {
    let dir = package("manifest");
    let text = std::fs::read_to_string(dir.join(MANIFEST_FILE)).expect("read");
    let edited = text.replace("tamper-test-package", "tamper-test-packagf");
    std::fs::write(dir.join(MANIFEST_FILE), edited).expect("write");
    assert_eq!(codes(&dir), vec!["IDENTITY_MISMATCH"]);
}

#[test]
fn a_reformatted_manifest_keeps_its_identity() {
    // Identity is over the JSON value, not the bytes: whitespace and member order are not changes.
    let dir = package("reformat");
    let text = std::fs::read_to_string(dir.join(MANIFEST_FILE)).expect("read");
    std::fs::write(dir.join(MANIFEST_FILE), text.replace(",\"", ", \"")).expect("write");
    assert!(check(&dir).expect("check").passed());
}

#[test]
fn edited_sums_and_identity_files_are_detected() {
    let dir = package("sidecars");
    std::fs::write(dir.join(SUMS_FILE), b"").expect("write");
    std::fs::write(dir.join(IDENTITY_FILE), b"0  MANIFEST.wwip.json\n").expect("write");
    assert_eq!(codes(&dir), vec!["IDENTITY_MISMATCH", "SUMS_MISMATCH"]);
}

#[test]
fn a_tampered_artifact_with_updated_digests_is_still_caught_by_its_commitment() {
    // An attacker who edits an artifact's results and then rebuilds the package makes the package
    // consistent again; the artifact's own results commitment still exposes the edit.
    let dir = package("artifact");
    let p = dir.join("ql02").join("model.json");
    let text = std::fs::read_to_string(&p).expect("read");
    std::fs::write(&p, text.replace("\"y\":\"2\"", "\"y\":\"3\"")).expect("write");
    let pkg = build(&dir, "EVIDENCE_PACKAGE", "tamper-test-package").expect("rebuild");
    write(&dir, &pkg).expect("write");
    assert_eq!(codes(&dir), vec!["ARTIFACT_NOT_VERIFIED"]);
}
