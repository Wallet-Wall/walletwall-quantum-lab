//! SHA-512 fingerprints (L0) and domain-separated commitments (L1).
//!
//! L0 = SHA-512 of raw bytes (WWIP 0.1 section 7).
//! L1 = SHA-512( UTF-8(tag) || 0x00 || UTF-8(JCS-WW(object)) ) (WWIP 0.1 section 8, the WallPrint
//! `domainSeparatedPreimage` construction with SHA-512).
//!
//! Tags are a closed enum, so no caller can pass an arbitrary tag. `WwipManifest` is the WWIP 0.1
//! registry tag, used only for WWIP Manifest 0.1 objects. The `walletwall.quantum-lab/0.1/...`
//! tags are lab-owned (as WallPrint owns its own tags under the same construction); they are not
//! WWIP registry entries. No tag is a prefix of another, and none contains 0x00.

use crate::jcs::{CanonError, canonicalize};
use crate::json::Value;
use sha2::{Digest, Sha512};

/// Domain tags known to the lab.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tag {
    /// WWIP 0.1 registry: identity of a WWIP Manifest 0.1.
    WwipManifest,
    /// Lab: identity of a whole research artifact envelope.
    LabArtifact,
    /// Lab: commitment to an artifact's `inputs` object.
    LabInputs,
    /// Lab: commitment to an artifact's `results` object.
    LabResults,
}

impl Tag {
    pub const ALL: [Tag; 4] = [
        Tag::WwipManifest,
        Tag::LabArtifact,
        Tag::LabInputs,
        Tag::LabResults,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Tag::WwipManifest => "walletwall.integrity/0.1/manifest",
            Tag::LabArtifact => "walletwall.quantum-lab/0.1/artifact",
            Tag::LabInputs => "walletwall.quantum-lab/0.1/inputs",
            Tag::LabResults => "walletwall.quantum-lab/0.1/results",
        }
    }
}

const HEX: &[u8; 16] = b"0123456789abcdef";

/// Lower-case hexadecimal encoding.
pub fn hex_lower(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

/// L0: SHA-512 of raw bytes, as 128 lower-case hex characters.
pub fn sha512_hex(bytes: &[u8]) -> String {
    let digest = Sha512::digest(bytes);
    let raw: &[u8] = digest.as_ref();
    hex_lower(raw)
}

/// The L1 preimage `UTF-8(tag) || 0x00 || UTF-8(canonical_text)`.
pub fn l1_preimage(tag: Tag, canonical_text: &str) -> Vec<u8> {
    let t = tag.as_str().as_bytes();
    let mut out = Vec::with_capacity(t.len() + 1 + canonical_text.len());
    out.extend_from_slice(t);
    out.push(0x00);
    out.extend_from_slice(canonical_text.as_bytes());
    out
}

/// L1: SHA-512 of the domain-separated JCS-WW text of `value`.
pub fn l1_digest(tag: Tag, value: &Value) -> Result<String, CanonError> {
    let text = canonicalize(value)?;
    Ok(sha512_hex(&l1_preimage(tag, &text)))
}

/// `[0-9a-f]{128}`
pub fn is_hex512(s: &str) -> bool {
    s.len() == 128 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha512_known_answers() {
        // FIPS 180-4 / NIST CSRC example values.
        assert_eq!(
            sha512_hex(b"abc"),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
             2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
        assert_eq!(
            sha512_hex(b""),
            "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce\
             47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
        );
    }

    #[test]
    fn tags_are_prefix_free_ascii_without_nul() {
        for a in Tag::ALL {
            assert!(a.as_str().bytes().all(|b| (0x21..=0x7e).contains(&b)));
            for b in Tag::ALL {
                if a != b {
                    assert!(
                        !b.as_str().starts_with(a.as_str()),
                        "{} prefixes {}",
                        a.as_str(),
                        b.as_str()
                    );
                }
            }
        }
    }

    #[test]
    fn preimage_has_a_single_separator() {
        let p = l1_preimage(Tag::LabInputs, "{\"a\":\"b\"}");
        assert_eq!(p.iter().filter(|b| **b == 0).count(), 1);
        assert_eq!(
            &p[..Tag::LabInputs.as_str().len()],
            Tag::LabInputs.as_str().as_bytes()
        );
    }

    #[test]
    fn domain_separation_changes_the_digest() {
        let v = Value::obj([("a", Value::str("b"))]);
        let inputs = l1_digest(Tag::LabInputs, &v).expect("digest");
        let results = l1_digest(Tag::LabResults, &v).expect("digest");
        assert_ne!(inputs, results);
        assert!(is_hex512(&inputs));
    }
}
