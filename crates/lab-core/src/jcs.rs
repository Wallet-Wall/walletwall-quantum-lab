//! JCS-WW: RFC 8785 canonical JSON restricted as WWIP 0.1 section 3.4 restricts it.
//!
//! Only `null`, booleans, strings, arrays and objects exist in [`Value`], so every JSON number is
//! refused before canonicalization. Strings are escaped exactly as ECMAScript `JSON.stringify`
//! escapes them (RFC 8785 section 3.2.2.2); object members are ordered by UTF-16 code units
//! (RFC 8785 section 3.2.3); a value nested deeper than 64 is refused. This mirrors the reference
//! `canonicalize(value)` in its default mode (Wallet-Wall/walletwall-copilot,
//! `packages/mcp/src/canonical.ts`); `tests/vectors/jcs-ww-reference.json` holds its outputs.

use crate::json::{MAX_DEPTH, Value};
use std::fmt::Write as _;

/// Why a value cannot be canonicalized.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CanonError {
    /// A value is nested deeper than [`MAX_DEPTH`].
    TooDeep,
    /// An object built in code repeats a member name (admitted documents never do).
    DuplicateMember,
}

impl std::fmt::Display for CanonError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            CanonError::TooDeep => "CANONICALIZATION_TOO_DEEP",
            CanonError::DuplicateMember => "CANONICALIZATION_DUPLICATE_MEMBER",
        })
    }
}

impl std::error::Error for CanonError {}

/// The JCS-WW canonical text of a value.
pub fn canonicalize(value: &Value) -> Result<String, CanonError> {
    let mut out = String::new();
    write_value(value, 0, &mut out)?;
    Ok(out)
}

fn write_value(value: &Value, depth: usize, out: &mut String) -> Result<(), CanonError> {
    if depth > MAX_DEPTH {
        return Err(CanonError::TooDeep);
    }
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::String(s) => write_string(s, out),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_value(item, depth + 1, out)?;
            }
            out.push(']');
        }
        Value::Object(members) => {
            let mut sorted: Vec<&(String, Value)> = members.iter().collect();
            sorted.sort_by(|a, b| a.0.encode_utf16().cmp(b.0.encode_utf16()));
            for pair in sorted.windows(2) {
                if pair[0].0 == pair[1].0 {
                    return Err(CanonError::DuplicateMember);
                }
            }
            out.push('{');
            for (i, (k, v)) in sorted.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_string(k, out);
                out.push(':');
                write_value(v, depth + 1, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

/// ECMAScript `JSON.stringify` string serialization (QuoteJSONString). Rust strings cannot hold
/// unpaired surrogates, so the lone-surrogate refusal of JCS-WW happens at admission.
fn write_string(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{09}' => out.push_str("\\t"),
            '\u{0A}' => out.push_str("\\n"),
            '\u{0C}' => out.push_str("\\f"),
            '\u{0D}' => out.push_str("\\r"),
            c if (c as u32) < 0x20 => {
                // Writing to a String cannot fail.
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::admit_default;

    fn canon(text: &str) -> String {
        canonicalize(&admit_default(text.as_bytes()).expect("admitted")).expect("canonical")
    }

    #[test]
    fn sorts_members_by_utf16_code_units() {
        // U+FB01 (one code unit) sorts after U+1F600 (a surrogate pair starting 0xD83D) in UTF-16
        // order, although its scalar value is smaller.
        assert_eq!(
            canon("{\"\u{FB01}\":\"a\",\"\u{1F600}\":\"b\",\"z\":\"c\",\"A\":\"d\"}"),
            "{\"A\":\"d\",\"z\":\"c\",\"\u{1F600}\":\"b\",\"\u{FB01}\":\"a\"}"
        );
    }

    #[test]
    fn escapes_like_json_stringify() {
        assert_eq!(
            canon("[\"\\u0000\\u001f\\b\\t\\n\\f\\r\\\"\\\\/\\u007f\\u2028\"]"),
            "[\"\\u0000\\u001f\\b\\t\\n\\f\\r\\\"\\\\/\u{7f}\u{2028}\"]"
        );
    }

    #[test]
    fn whitespace_and_order_do_not_change_the_text() {
        assert_eq!(
            canon(" { \"b\" : [ true , null ] , \"a\" : \"x\" } "),
            "{\"a\":\"x\",\"b\":[true,null]}"
        );
    }

    #[test]
    fn refuses_built_duplicates_and_depth() {
        let dup = Value::obj([("a", Value::Null), ("a", Value::Null)]);
        assert_eq!(canonicalize(&dup), Err(CanonError::DuplicateMember));
        let mut v = Value::Null;
        for _ in 0..65 {
            v = Value::Array(vec![v]);
        }
        assert_eq!(canonicalize(&v), Err(CanonError::TooDeep));
    }
}
