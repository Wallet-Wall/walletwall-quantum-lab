//! Cross-implementation vectors.
//! - tests/vectors/jcs-ww-reference.json: outputs of the WalletWall reference implementation
//!   (copilot canonical.ts + preimage.ts); this crate must reproduce every canonical text and
//!   every L1 digest, and refuse every input the reference refuses.
//! - tests/vectors/artifacts/: the cross-language artifact corpus with declared expectations.

use lab_core::artifact::{validate_artifact, verify_artifact};
use lab_core::digest::{Tag, l1_digest, sha512_hex};
use lab_core::jcs::canonicalize;
use lab_core::json::{Value, admit_default};
use std::path::PathBuf;

fn repo() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
}

fn load(rel: &str) -> Value {
    let bytes = std::fs::read(repo().join(rel)).expect("vector file");
    admit_default(&bytes).expect("vector file admitted")
}

fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v.get(k)
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("missing text {k}"))
}

#[test]
fn reproduces_the_reference_canonicalization_and_l1_digests() {
    let doc = load("tests/vectors/jcs-ww-reference.json");
    let vectors = doc
        .get("vectors")
        .and_then(Value::as_array)
        .expect("vectors");
    assert!(vectors.len() >= 30, "corpus unexpectedly small");
    let mut refused = 0;
    for vec in vectors {
        let name = s(vec, "name");
        let input = s(vec, "input");
        let ours = admit_default(input.as_bytes())
            .ok()
            .and_then(|v| canonicalize(&v).ok().map(|c| (v, c)));
        match vec.get("canonical").and_then(Value::as_str) {
            None => {
                assert!(
                    ours.is_none(),
                    "{name}: the reference refuses, this implementation accepted"
                );
                refused += 1;
            }
            Some(expected) => {
                let (value, canonical) =
                    ours.unwrap_or_else(|| panic!("{name}: refused, the reference accepted"));
                assert_eq!(canonical, expected, "{name}: canonical text");
                assert_eq!(sha512_hex(canonical.as_bytes()), s(vec, "l0"), "{name}: L0");
                let l1 = vec.get("l1").expect("l1");
                for tag in Tag::ALL {
                    assert_eq!(
                        &l1_digest(tag, &value).expect("digest"),
                        s(l1, tag.as_str()),
                        "{name}: L1 {}",
                        tag.as_str()
                    );
                }
            }
        }
    }
    assert!(refused >= 8, "negative vectors missing");
}

#[test]
fn artifact_fixtures_match_their_declared_outcomes() {
    let doc = load("tests/vectors/artifacts/expected.json");
    let fixtures = doc
        .get("fixtures")
        .and_then(Value::as_array)
        .expect("fixtures");
    assert!(fixtures.len() >= 20);
    for fx in fixtures {
        let file = s(fx, "file");
        let bytes =
            std::fs::read(repo().join("tests/vectors/artifacts").join(file)).expect("fixture");
        let admitted = fx
            .get("admitted")
            .and_then(Value::as_bool)
            .expect("admitted");
        let code = fx.get("code").and_then(Value::as_str);
        let pointer = fx.get("pointer").and_then(Value::as_str);
        match admit_default(&bytes) {
            Err(e) => {
                assert!(
                    !admitted,
                    "{file}: not admitted ({e}) but expected admitted"
                );
                assert_eq!(Some(e.code.as_str()), code, "{file}: admission code");
                if let Some(p) = pointer {
                    assert_eq!(e.pointer.as_deref(), Some(p), "{file}: admission pointer");
                }
            }
            Ok(v) => {
                assert!(admitted, "{file}: admitted but expected refusal {code:?}");
                let stage = fx.get("stage").and_then(Value::as_str);
                match verify_artifact(&v) {
                    Ok(report) => {
                        assert_eq!(stage, None, "{file}: verified but expected {code:?}");
                        assert_eq!(
                            Some(report.identity.as_str()),
                            fx.get("identity").and_then(Value::as_str),
                            "{file}: identity"
                        );
                    }
                    Err(e) => {
                        assert_eq!(Some(e.code.as_str()), code, "{file}: code");
                        assert_eq!(Some(e.code.stage()), stage, "{file}: stage");
                        assert_eq!(Some(e.pointer.as_str()), pointer, "{file}: pointer");
                        if e.code.stage() == "commitment" {
                            assert!(
                                validate_artifact(&v).is_ok(),
                                "{file}: must be schema-valid"
                            );
                        }
                    }
                }
            }
        }
    }
}
