//! The Rust reference serializer against the shared golden vectors in tests/vectors/authorization.

use lab_authorization::{self as a, Error, MessageClass, Operation};
use serde_json::Value;
use std::path::PathBuf;

fn load(name: &str) -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/vectors/authorization")
        .join(name);
    let text = std::fs::read_to_string(&path).expect("read vector file");
    serde_json::from_str(&text).expect("vector file is JSON")
}

fn s<'v>(v: &'v Value, key: &str) -> &'v str {
    v[key].as_str().expect("string member")
}

fn unhex(h: &str) -> Vec<u8> {
    assert!(h.len().is_multiple_of(2), "odd hex length");
    (0..h.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&h[i..i + 2], 16).expect("hex digit"))
        .collect()
}

fn vectors(doc: &Value) -> &Vec<Value> {
    doc["vectors"].as_array().expect("vectors array")
}

fn camel(snake: &str) -> String {
    let mut out = String::new();
    let mut upper = false;
    for c in snake.chars() {
        if c == '_' {
            upper = true;
        } else if upper {
            out.push(c.to_ascii_uppercase());
            upper = false;
        } else {
            out.push(c);
        }
    }
    out
}

/// Members of a canonical text form, as (name, value) pairs (the form has no escapes).
fn members(text: &str) -> Vec<(String, String)> {
    text.trim_start_matches('{')
        .trim_end_matches('}')
        .split(',')
        .map(|m| {
            let (k, v) = m.split_once(':').expect("member");
            (
                k.trim_matches('"').to_string(),
                v.trim_matches('"').to_string(),
            )
        })
        .collect()
}

#[test]
fn valid_vectors_encode_decode_and_commit_identically() {
    let doc = load("valid.json");
    assert_eq!(a::hex_plain(&a::DOMAIN_TAG), s(&doc, "domainTag"));
    let tr = unhex(s(&doc, "signerKeyIdentity"));
    for c in MessageClass::ALL {
        assert_eq!(
            doc["contexts"][c.name()]
                .as_str()
                .expect("context")
                .as_bytes(),
            c.context()
        );
    }
    let mut seen = std::collections::BTreeSet::new();
    for v in vectors(&doc) {
        let id = s(v, "id");
        let text = s(v, "text");
        let msg = unhex(s(v, "message"));
        let m = a::from_text(text.as_bytes()).unwrap_or_else(|e| panic!("{id}: {e}"));
        let encoded = a::encode(&m).expect("encode");
        assert_eq!(encoded.as_slice(), msg.as_slice(), "{id}");
        assert_eq!(a::encode(&m).expect("encode"), encoded, "{id}: determinism");
        let d = a::decode(&msg).expect("decode");
        assert_eq!(d, m, "{id}");
        assert_eq!(a::to_text(&d).expect("text"), text, "{id}");
        assert_eq!(
            a::hex_plain(&a::authorization_id(&msg).expect("id")),
            s(v, "authorizationId")
        );
        assert_eq!(m.class.context(), s(v, "context").as_bytes(), "{id}");
        assert_eq!(
            a::hex_plain(&a::message_prime(&msg).expect("M'")),
            s(v, "messagePrime"),
            "{id}"
        );
        assert_eq!(
            a::hex_plain(&a::mu(&tr, &msg).expect("mu")),
            s(v, "mu"),
            "{id}"
        );
        seen.insert((m.class.code(), m.operation().code()));
    }
    assert_eq!(seen.len(), 6, "every class and operation pair has a vector");
}

#[test]
fn invalid_messages_are_refused_with_their_codes() {
    let doc = load("invalid-messages.json");
    assert!(vectors(&doc).len() >= 40);
    for v in vectors(&doc) {
        let got = a::decode(&unhex(s(v, "message")))
            .map(|_| ())
            .map_err(Error::code);
        assert_eq!(got, Err(s(v, "error")), "{}", s(v, "id"));
    }
}

#[test]
fn invalid_texts_are_refused_with_their_codes() {
    let doc = load("invalid-texts.json");
    assert!(vectors(&doc).len() >= 40);
    for v in vectors(&doc) {
        let got = a::from_text(&unhex(s(v, "textHex")))
            .map(|_| ())
            .map_err(Error::code);
        assert_eq!(got, Err(s(v, "error")), "{}", s(v, "id"));
    }
}

#[test]
fn policy_commitments_and_key_identities() {
    let doc = load("commitments.json");
    assert_eq!(s(&doc, "policyTag").as_bytes(), a::POLICY_TAG);
    assert_eq!(s(&doc, "messageTag").as_bytes(), a::MESSAGE_TAG);
    for p in doc["policy"].as_array().expect("policy") {
        let d = unhex(s(p, "descriptorHex"));
        assert_eq!(a::hex_plain(&a::policy_commitment(&d)), s(p, "commitment"));
    }
    for k in doc["keys"].as_array().expect("keys") {
        let pk = unhex(s(k, "publicKey"));
        assert_eq!(
            a::hex_plain(&a::key_identity(&pk).expect("tr")),
            s(k, "keyIdentity")
        );
    }
}

#[test]
fn layout_partitions_every_message() {
    for op in Operation::ALL {
        let mut pos = 0;
        for (_, offset, width) in a::layout(op) {
            assert_eq!(offset, pos);
            assert!(width > 0);
            pos += width;
        }
        assert_eq!(pos, a::LENGTH);
    }
}

/// Flipping one bit inside one field either is refused, or decodes to a tuple that differs from the
/// original in exactly that field's text member and re-encodes to the same bytes.
#[test]
fn every_field_is_bound_to_its_own_bytes_and_member() {
    let doc = load("valid.json");
    let mut accepted = 0;
    for v in vectors(&doc) {
        let msg = unhex(s(v, "message"));
        let original = a::decode(&msg).expect("decode");
        let text0 = members(s(v, "text"));
        for (name, offset, width) in a::layout(original.operation()) {
            if matches!(
                name,
                "domain_tag" | "schema_version" | "authorization_version" | "padding"
            ) {
                continue;
            }
            let mut mutated = msg.clone();
            mutated[offset + width - 1] ^= 0x01;
            let Ok(m) = a::decode(&mutated) else {
                continue;
            };
            accepted += 1;
            assert_eq!(
                a::encode(&m).expect("encode").as_slice(),
                mutated.as_slice()
            );
            let text1 = members(&a::to_text(&m).expect("text"));
            let changed: Vec<String> = text1
                .iter()
                .zip(text0.iter())
                .filter(|(x, y)| x != y)
                .map(|(x, _)| x.0.clone())
                .collect();
            // The operation byte is read with the class byte, so a MIGRATION <-> RECOVERY flip also
            // renames MIGRATE <-> RECOVER (the same byte, the same body layout).
            let expected: Vec<String> = if name == "message_class" && changed.len() == 2 {
                vec!["messageClass".to_string(), "operation".to_string()]
            } else {
                vec![camel(name)]
            };
            assert_eq!(changed, expected, "{} {name}", s(v, "id"));
        }
    }
    assert!(accepted > 300, "only {accepted} mutations were accepted");
}

/// Every accepted byte string is the unique encoding of its tuple.
#[test]
fn accepted_mutations_re_encode_to_themselves() {
    let doc = load("valid.json");
    let mut state: u64 = 0x2026_1206_0000_0001;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let mut accepted = 0;
    for v in vectors(&doc) {
        let msg = unhex(s(v, "message"));
        for _ in 0..40 {
            let i = (next() % a::LENGTH as u64) as usize;
            let bit = (next() % 8) as u8;
            let mut mutated = msg.clone();
            mutated[i] ^= 1 << bit;
            if let Ok(m) = a::decode(&mutated) {
                accepted += 1;
                assert_eq!(
                    a::encode(&m).expect("encode").as_slice(),
                    mutated.as_slice()
                );
                assert_eq!(
                    a::from_text(a::to_text(&m).expect("text").as_bytes()).expect("parse"),
                    m
                );
            }
        }
    }
    assert!(accepted > 100, "only {accepted} mutations were accepted");
}

#[test]
fn class_separation_is_one_byte_and_one_context() {
    let doc = load("valid.json");
    let by_id = |id: &str| -> Vec<u8> {
        unhex(s(
            vectors(&doc)
                .iter()
                .find(|v| s(v, "id") == id)
                .expect("vector"),
            "message",
        ))
    };
    for (x, y) in [
        ("M-MIGRATE-NATIVE", "R-RECOVER-NATIVE"),
        ("A-CANCEL", "M-CANCEL"),
        ("M-CANCEL", "R-CANCEL"),
    ] {
        let (mx, my) = (by_id(x), by_id(y));
        let diff: Vec<usize> = (0..a::LENGTH).filter(|i| mx[*i] != my[*i]).collect();
        assert_eq!(diff, vec![36]);
        let (cx, cy) = (
            a::decode(&mx).expect("decode").class.context(),
            a::decode(&my).expect("decode").class.context(),
        );
        assert_ne!(cx, cy);
        assert_ne!(
            a::message_prime(&mx).expect("M'"),
            a::message_prime(&my).expect("M'")
        );
    }
}
