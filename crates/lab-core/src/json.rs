//! Strict JSON admission into a number-free value model.
//!
//! The rules follow WWIP 0.1 section 3.1 (strict JSON text) and section 3.2 (no JSON numbers).
//! This is the lab's own implementation of those rules for its research artifacts; it is not a
//! WWIP verifier and makes no WWIP conformance claim.
//!
//! Admission, in this order:
//! 1. the byte length is checked against the limit before decoding (`TOO_LARGE`);
//! 2. a leading UTF-8 byte-order mark is refused, never stripped (`BOM_NOT_ALLOWED`);
//! 3. UTF-8 is decoded fatally (`INVALID_UTF8`);
//! 4. the text must be exactly one RFC 8259 JSON value (`JSON_SYNTAX`); an escape that encodes an
//!    unpaired surrogate is refused (`LONE_SURROGATE`);
//! 5. nesting deeper than 64 is refused, the JCS-WW bound (`NESTING_TOO_DEEP`);
//! 6. in document order: a repeated member name, compared after escape decoding, is refused
//!    (`DUPLICATE_MEMBER`), and so is every JSON number (`NUMBER_NOT_ALLOWED`).
//!
//! A document that violates exactly one rule gets that rule's code in both the Rust and the
//! Python implementation. For a document that violates several rules of step 4, the two
//! implementations may report different codes; both refuse it (see docs/ARTIFACT-CONTRACT.md).

use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use std::collections::HashSet;
use std::fmt;

/// Maximum nesting: the root value has depth 0; a value at depth 65 is refused.
pub const MAX_DEPTH: usize = 64;
/// Default byte limit for one artifact or manifest document.
pub const DEFAULT_MAX_BYTES: usize = 8 * 1024 * 1024;

/// A number-free JSON value. Object members keep their document order; canonicalization sorts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Null,
    Bool(bool),
    String(String),
    Array(Vec<Value>),
    Object(Vec<(String, Value)>),
}

impl Value {
    /// Member lookup on an object (first match; admitted objects have unique names).
    pub fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Value::Object(members) => members.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::String(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Value::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[Value]> {
        match self {
            Value::Array(items) => Some(items),
            _ => None,
        }
    }

    pub fn as_object(&self) -> Option<&[(String, Value)]> {
        match self {
            Value::Object(members) => Some(members),
            _ => None,
        }
    }

    /// The JSON type name, as used in error reports.
    pub fn json_type(&self) -> &'static str {
        match self {
            Value::Null => "null",
            Value::Bool(_) => "boolean",
            Value::String(_) => "string",
            Value::Array(_) => "array",
            Value::Object(_) => "object",
        }
    }

    /// Builder helper: a string value.
    pub fn str(s: impl Into<String>) -> Value {
        Value::String(s.into())
    }

    /// Builder helper: an object from (name, value) pairs.
    pub fn obj<K: Into<String>>(pairs: impl IntoIterator<Item = (K, Value)>) -> Value {
        Value::Object(pairs.into_iter().map(|(k, v)| (k.into(), v)).collect())
    }

    /// Builder helper: an array of strings.
    pub fn str_array<S: Into<String>>(items: impl IntoIterator<Item = S>) -> Value {
        Value::Array(items.into_iter().map(|s| Value::String(s.into())).collect())
    }
}

/// Admission error codes (shared with the Python implementation and the fixture corpus).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AdmissionCode {
    TooLarge,
    BomNotAllowed,
    InvalidUtf8,
    JsonSyntax,
    LoneSurrogate,
    NestingTooDeep,
    DuplicateMember,
    NumberNotAllowed,
}

impl AdmissionCode {
    pub fn as_str(self) -> &'static str {
        match self {
            AdmissionCode::TooLarge => "TOO_LARGE",
            AdmissionCode::BomNotAllowed => "BOM_NOT_ALLOWED",
            AdmissionCode::InvalidUtf8 => "INVALID_UTF8",
            AdmissionCode::JsonSyntax => "JSON_SYNTAX",
            AdmissionCode::LoneSurrogate => "LONE_SURROGATE",
            AdmissionCode::NestingTooDeep => "NESTING_TOO_DEEP",
            AdmissionCode::DuplicateMember => "DUPLICATE_MEMBER",
            AdmissionCode::NumberNotAllowed => "NUMBER_NOT_ALLOWED",
        }
    }
}

/// An admission failure: the code and, for structural failures, an RFC 6901 JSON Pointer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdmissionError {
    pub code: AdmissionCode,
    pub pointer: Option<String>,
}

impl fmt::Display for AdmissionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.pointer {
            Some(p) => write!(f, "{} at {}", self.code.as_str(), p.escape_debug()),
            None => f.write_str(self.code.as_str()),
        }
    }
}

impl std::error::Error for AdmissionError {}

fn code_only(code: AdmissionCode) -> AdmissionError {
    AdmissionError {
        code,
        pointer: None,
    }
}

fn at(code: AdmissionCode, pointer: &str) -> AdmissionError {
    AdmissionError {
        code,
        pointer: Some(pointer.to_string()),
    }
}

/// Raw parse tree. It may hold numbers and repeated member names; admission refuses both.
enum Raw {
    Null,
    Bool(bool),
    Number,
    String(String),
    Array(Vec<Raw>),
    Object(Vec<(String, Raw)>),
}

impl<'de> Deserialize<'de> for Raw {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(RawVisitor)
    }
}

struct RawVisitor;

impl<'de> Visitor<'de> for RawVisitor {
    type Value = Raw;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_bool<E: de::Error>(self, v: bool) -> Result<Raw, E> {
        Ok(Raw::Bool(v))
    }

    fn visit_i64<E: de::Error>(self, _: i64) -> Result<Raw, E> {
        Ok(Raw::Number)
    }

    fn visit_u64<E: de::Error>(self, _: u64) -> Result<Raw, E> {
        Ok(Raw::Number)
    }

    fn visit_i128<E: de::Error>(self, _: i128) -> Result<Raw, E> {
        Ok(Raw::Number)
    }

    fn visit_u128<E: de::Error>(self, _: u128) -> Result<Raw, E> {
        Ok(Raw::Number)
    }

    fn visit_f64<E: de::Error>(self, _: f64) -> Result<Raw, E> {
        Ok(Raw::Number)
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Raw, E> {
        Ok(Raw::String(v.to_owned()))
    }

    fn visit_string<E: de::Error>(self, v: String) -> Result<Raw, E> {
        Ok(Raw::String(v))
    }

    fn visit_unit<E: de::Error>(self) -> Result<Raw, E> {
        Ok(Raw::Null)
    }

    fn visit_none<E: de::Error>(self) -> Result<Raw, E> {
        Ok(Raw::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Raw, A::Error> {
        let mut items = Vec::new();
        while let Some(item) = seq.next_element::<Raw>()? {
            items.push(item);
        }
        Ok(Raw::Array(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Raw, A::Error> {
        let mut members = Vec::new();
        while let Some((k, v)) = map.next_entry::<String, Raw>()? {
            members.push((k, v));
        }
        Ok(Raw::Object(members))
    }
}

/// Map a serde_json error to an admission code. The messages are those of the pinned
/// serde_json version; `tests/admission.rs` pins each mapping with a fixture.
fn classify(err: &serde_json::Error) -> AdmissionError {
    let msg = err.to_string();
    let code = if msg.starts_with("lone leading surrogate in hex escape")
        || msg.starts_with("unexpected end of hex escape")
    {
        AdmissionCode::LoneSurrogate
    } else if msg.starts_with("recursion limit exceeded") {
        AdmissionCode::NestingTooDeep
    } else if msg.starts_with("number out of range") {
        AdmissionCode::NumberNotAllowed
    } else {
        AdmissionCode::JsonSyntax
    };
    code_only(code)
}

/// Append one RFC 6901 reference token to a pointer.
pub fn push_token(pointer: &mut String, token: &str) {
    pointer.push('/');
    for c in token.chars() {
        match c {
            '~' => pointer.push_str("~0"),
            '/' => pointer.push_str("~1"),
            other => pointer.push(other),
        }
    }
}

fn check_depth(raw: &Raw, depth: usize, pointer: &mut String) -> Result<(), AdmissionError> {
    if depth > MAX_DEPTH {
        return Err(at(AdmissionCode::NestingTooDeep, pointer));
    }
    match raw {
        Raw::Array(items) => {
            for (i, item) in items.iter().enumerate() {
                let len = pointer.len();
                push_token(pointer, &i.to_string());
                check_depth(item, depth + 1, pointer)?;
                pointer.truncate(len);
            }
        }
        Raw::Object(members) => {
            for (k, v) in members {
                let len = pointer.len();
                push_token(pointer, k);
                check_depth(v, depth + 1, pointer)?;
                pointer.truncate(len);
            }
        }
        _ => {}
    }
    Ok(())
}

fn convert(raw: Raw, pointer: &mut String) -> Result<Value, AdmissionError> {
    match raw {
        Raw::Null => Ok(Value::Null),
        Raw::Bool(b) => Ok(Value::Bool(b)),
        Raw::Number => Err(at(AdmissionCode::NumberNotAllowed, pointer)),
        Raw::String(s) => Ok(Value::String(s)),
        Raw::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for (i, item) in items.into_iter().enumerate() {
                let len = pointer.len();
                push_token(pointer, &i.to_string());
                out.push(convert(item, pointer)?);
                pointer.truncate(len);
            }
            Ok(Value::Array(out))
        }
        Raw::Object(members) => {
            let mut seen: HashSet<String> = HashSet::with_capacity(members.len());
            let mut out = Vec::with_capacity(members.len());
            for (k, v) in members {
                let len = pointer.len();
                push_token(pointer, &k);
                if !seen.insert(k.clone()) {
                    return Err(at(AdmissionCode::DuplicateMember, pointer));
                }
                let value = convert(v, pointer)?;
                out.push((k, value));
                pointer.truncate(len);
            }
            Ok(Value::Object(out))
        }
    }
}

/// Admit a document under the rules in the module documentation.
pub fn admit(bytes: &[u8], max_bytes: usize) -> Result<Value, AdmissionError> {
    if bytes.len() > max_bytes {
        return Err(code_only(AdmissionCode::TooLarge));
    }
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Err(code_only(AdmissionCode::BomNotAllowed));
    }
    let text = std::str::from_utf8(bytes).map_err(|_| code_only(AdmissionCode::InvalidUtf8))?;
    let mut de = serde_json::Deserializer::from_str(text);
    let raw = Raw::deserialize(&mut de).map_err(|e| classify(&e))?;
    de.end().map_err(|e| classify(&e))?;
    let mut pointer = String::new();
    check_depth(&raw, 0, &mut pointer)?;
    let mut pointer = String::new();
    convert(raw, &mut pointer)
}

/// Admit with the default byte limit.
pub fn admit_default(bytes: &[u8]) -> Result<Value, AdmissionError> {
    admit(bytes, DEFAULT_MAX_BYTES)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn code(input: &[u8]) -> Option<&'static str> {
        admit_default(input).err().map(|e| e.code.as_str())
    }

    #[test]
    fn admits_plain_values() {
        let v = admit_default(br#"{"a":["x",true,null],"b":{"c":"d"}}"#).expect("admitted");
        assert_eq!(
            v.get("b").and_then(|b| b.get("c")).and_then(Value::as_str),
            Some("d")
        );
    }

    #[test]
    fn refuses_each_rule_with_its_code() {
        assert_eq!(code(b"\xEF\xBB\xBF{}"), Some("BOM_NOT_ALLOWED"));
        assert_eq!(code(b"{\"a\":\"\xED\xA0\x80\"}"), Some("INVALID_UTF8"));
        assert_eq!(code(b"{\"a\":1}"), Some("NUMBER_NOT_ALLOWED"));
        assert_eq!(code(b"{\"a\":1e400}"), Some("NUMBER_NOT_ALLOWED"));
        assert_eq!(code(b"{\"a\":\"x\",\"a\":\"y\"}"), Some("DUPLICATE_MEMBER"));
        assert_eq!(
            code(b"{\"a\":\"x\",\"\\u0061\":\"y\"}"),
            Some("DUPLICATE_MEMBER")
        );
        assert_eq!(code(b"{\"a\":\"\\ud800\"}"), Some("LONE_SURROGATE"));
        assert_eq!(code(b"{\"a\":\"\\udc00\"}"), Some("LONE_SURROGATE"));
        assert_eq!(code(b"{\"a\":\"\\ud800x\"}"), Some("LONE_SURROGATE"));
        assert_eq!(code(b"{\"a\":NaN}"), Some("JSON_SYNTAX"));
        assert_eq!(code(b"{\"a\":\"x\",}"), Some("JSON_SYNTAX"));
        assert_eq!(code(b"{} {}"), Some("JSON_SYNTAX"));
        assert_eq!(code(b""), Some("JSON_SYNTAX"));
        assert_eq!(
            admit(b"\"abc\"", 4).err().map(|e| e.code.as_str()),
            Some("TOO_LARGE")
        );
    }

    #[test]
    fn nesting_bound_is_64() {
        let ok = format!("{}null{}", "[".repeat(64), "]".repeat(64));
        assert!(admit_default(ok.as_bytes()).is_ok());
        let deep = format!("{}null{}", "[".repeat(65), "]".repeat(65));
        assert_eq!(code(deep.as_bytes()), Some("NESTING_TOO_DEEP"));
        let very_deep = format!("{}null{}", "[".repeat(200), "]".repeat(200));
        assert_eq!(code(very_deep.as_bytes()), Some("NESTING_TOO_DEEP"));
    }

    #[test]
    fn pointer_names_the_first_violation_in_document_order() {
        let e = admit_default(br#"{"z":{"a/b":[null,2]},"y":3}"#).expect_err("refused");
        assert_eq!(e.code, AdmissionCode::NumberNotAllowed);
        assert_eq!(e.pointer.as_deref(), Some("/z/a~1b/1"));
    }
}
