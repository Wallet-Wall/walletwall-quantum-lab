//! Decimal strings: how the lab writes quantities, since artifacts contain no JSON numbers.
//!
//! Grammar (same as the JSON number grammar of RFC 8259):
//! `-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?`
//! The string is the committed value. A consumer parses it; the producer's exact characters are
//! what the commitment binds, so no cross-language float formatting agreement is needed.

/// Shortest round-trip text of a finite `f64`; `None` for NaN or infinity.
/// Values in [1e-4, 1e16) use positional notation, others exponent notation ("1e-5").
pub fn fmt_f64(x: f64) -> Option<String> {
    if !x.is_finite() {
        return None;
    }
    if x == 0.0 {
        return Some("0".to_string());
    }
    let a = x.abs();
    Some(if (1e-4..1e16).contains(&a) {
        format!("{x}")
    } else {
        format!("{x:e}")
    })
}

/// `fmt_f64` for values the caller has already checked to be finite.
pub fn f(x: f64) -> String {
    fmt_f64(x).unwrap_or_else(|| "NaN-refused".to_string())
}

/// Decimal text of an unsigned integer.
pub fn u(n: u64) -> String {
    n.to_string()
}

/// Whether `s` matches the decimal grammar above.
pub fn is_decimal(s: &str) -> bool {
    let b = s.as_bytes();
    let mut i = 0;
    if i < b.len() && b[i] == b'-' {
        i += 1;
    }
    if i >= b.len() {
        return false;
    }
    if b[i] == b'0' {
        i += 1;
    } else if b[i].is_ascii_digit() {
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
    } else {
        return false;
    }
    if i < b.len() && b[i] == b'.' {
        i += 1;
        let start = i;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        if i == start {
            return false;
        }
    }
    if i < b.len() && (b[i] == b'e' || b[i] == b'E') {
        i += 1;
        if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
            i += 1;
        }
        let start = i;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        if i == start {
            return false;
        }
    }
    i == b.len()
}

/// Parse a decimal string (grammar-checked) to `f64`.
pub fn parse(s: &str) -> Option<f64> {
    if is_decimal(s) {
        s.parse::<f64>().ok().filter(|x| x.is_finite())
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formatting_round_trips() {
        for x in [
            0.9453125_f64,
            1e-5,
            2.5e20,
            123_456.0,
            -0.001,
            1.0 / 3.0,
            5e-324,
            1.7976931348623157e308,
        ] {
            let s = fmt_f64(x).expect("finite");
            assert!(is_decimal(&s), "{s}");
            assert_eq!(parse(&s), Some(x));
        }
        assert_eq!(fmt_f64(0.9453125).as_deref(), Some("0.9453125"));
        assert_eq!(fmt_f64(1e-5).as_deref(), Some("1e-5"));
        assert_eq!(fmt_f64(-0.0).as_deref(), Some("0"));
        assert_eq!(fmt_f64(f64::NAN), None);
        assert_eq!(fmt_f64(f64::INFINITY), None);
    }

    #[test]
    fn grammar() {
        for ok in ["0", "-0", "12", "1.5", "1e5", "1E-5", "-2.50e+3"] {
            assert!(is_decimal(ok), "{ok}");
        }
        for bad in [
            "", "-", "01", "1.", ".5", "1e", "+1", "NaN", "inf", "1_000", " 1",
        ] {
            assert!(!is_decimal(bad), "{bad}");
        }
    }
}
