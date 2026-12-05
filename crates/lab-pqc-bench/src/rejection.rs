//! Invalid-signature rejection checks.
//!
//! A verifier must accept the honest signature (positive control) and reject every input below.
//! These are negative tests of the implementation under measurement, not a security evaluation:
//! passing them shows these particular malformations are rejected, nothing more.

use crate::schemes::{MlDsa65Scheme, Scheme, SchemeError};

/// One rejection case: how many mutated inputs were tried and how many were (wrongly) accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RejectionCase {
    pub id: &'static str,
    pub description: &'static str,
    pub source: &'static str,
    pub trials: u32,
    pub accepted: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RejectionReport {
    pub positive_controls: u32,
    pub positive_accepted: u32,
    pub cases: Vec<RejectionCase>,
}

impl RejectionReport {
    /// Every honest signature accepted, every case exercised at least once, nothing else accepted.
    pub fn passed(&self) -> bool {
        self.positive_controls > 0
            && self.positive_accepted == self.positive_controls
            && self.cases.iter().all(|c| c.trials > 0 && c.accepted == 0)
    }
}

/// Bit flips per signature in the generic check.
pub const FLIPS_PER_SIGNATURE: u32 = 16;

/// Deterministic, well-spread positions (SplitMix64 finalizer); documented so a reviewer can
/// regenerate the exact positions.
pub fn mix(i: u32, j: u32) -> u64 {
    let mut z = (u64::from(i) << 32 | u64::from(j)).wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// The synthetic message number `i` (32 bytes; content has no effect on the schemes' cost).
pub fn synthetic_message(i: u32) -> Vec<u8> {
    (0..32u32).map(|j| (mix(i, j) & 0xff) as u8).collect()
}

struct Case {
    id: &'static str,
    description: &'static str,
    source: &'static str,
    trials: u32,
    accepted: u32,
}

impl Case {
    fn new(id: &'static str, description: &'static str, source: &'static str) -> Self {
        Case {
            id,
            description,
            source,
            trials: 0,
            accepted: 0,
        }
    }

    fn record(&mut self, accepted: bool) {
        self.trials += 1;
        if accepted {
            self.accepted += 1;
        }
    }

    fn done(self) -> RejectionCase {
        RejectionCase {
            id: self.id,
            description: self.description,
            source: self.source,
            trials: self.trials,
            accepted: self.accepted,
        }
    }
}

const GENERIC: &str = "Verification must reject any input that is not the honest (message, context, key, signature) tuple; FIPS 204 Algorithm 3 / FIPS 205 Algorithm 24.";

/// Generic checks over `signatures` fresh signatures of one key.
pub fn generic_rejection<S: Scheme>(signatures: u32) -> Result<RejectionReport, SchemeError> {
    let (sk, vk) = S::keygen()?;
    let (_, other_vk) = S::keygen()?;
    let mut positive = 0u32;
    let mut positive_ok = 0u32;
    let mut wrong_message = Case::new("WRONG_MESSAGE", "One bit of the message flipped.", GENERIC);
    let mut wrong_context = Case::new(
        "WRONG_CONTEXT",
        "Verified under a non-empty context string instead of the empty one.",
        GENERIC,
    );
    let mut wrong_key = Case::new(
        "WRONG_KEY",
        "Verified under an independent public key.",
        GENERIC,
    );
    let mut bit_flip = Case::new(
        "SIGNATURE_BIT_FLIP",
        "One bit of the encoded signature flipped (16 deterministic positions per signature).",
        GENERIC,
    );
    let mut truncated = Case::new(
        "TRUNCATED",
        "Encoded signature shortened by one byte.",
        GENERIC,
    );
    let mut extended = Case::new(
        "EXTENDED",
        "Encoded signature extended by one zero byte.",
        GENERIC,
    );
    let mut zeroed = Case::new(
        "ALL_ZERO",
        "All-zero byte string of the signature length.",
        GENERIC,
    );
    for i in 0..signatures {
        let msg = synthetic_message(i);
        let sig = S::sign(&sk, &msg, b"")?;
        positive += 1;
        if S::verify(&vk, &msg, b"", &sig) {
            positive_ok += 1;
        }
        let mut m2 = msg.clone();
        let bit = (mix(i, 999) % (m2.len() as u64 * 8)) as usize;
        m2[bit / 8] ^= 1 << (bit % 8);
        wrong_message.record(S::verify(&vk, &m2, b"", &sig));
        wrong_context.record(S::verify(&vk, &msg, b"walletwall-quantum-lab", &sig));
        wrong_key.record(S::verify(&other_vk, &msg, b"", &sig));
        for j in 0..FLIPS_PER_SIGNATURE {
            let mut s2 = sig.clone();
            let bit = (mix(i, j) % (s2.len() as u64 * 8)) as usize;
            s2[bit / 8] ^= 1 << (bit % 8);
            bit_flip.record(S::verify(&vk, &msg, b"", &s2));
        }
        truncated.record(S::verify(&vk, &msg, b"", &sig[..sig.len() - 1]));
        let mut longer = sig.clone();
        longer.push(0);
        extended.record(S::verify(&vk, &msg, b"", &longer));
        zeroed.record(S::verify(&vk, &msg, b"", &vec![0u8; sig.len()]));
    }
    Ok(RejectionReport {
        positive_controls: positive,
        positive_accepted: positive_ok,
        cases: [
            wrong_message,
            wrong_context,
            wrong_key,
            bit_flip,
            truncated,
            extended,
            zeroed,
        ]
        .into_iter()
        .map(Case::done)
        .collect(),
    })
}

/// ML-DSA-65 hint encoding (FIPS 204 Algorithm 21, HintBitUnpack): omega = 55, k = 6. The last
/// omega + k bytes of a signature are the hint indices followed by k cumulative counts.
pub const ML_DSA_65_OMEGA: usize = 55;
pub const ML_DSA_65_K: usize = 6;

const HINT_SOURCE: &str = "FIPS 204 Algorithm 21 (HintBitUnpack) must return failure; cf. advisory GHSA-5x2r-hc65-25f9 (ml-dsa accepted repeated hint indices, fixed before 0.1.2).";

/// Malformed-hint checks; each case is applied to the first signatures where it is applicable,
/// up to `max_signatures` signatures.
pub fn ml_dsa_65_hint_rejection(max_signatures: u32) -> Result<Vec<RejectionCase>, SchemeError> {
    let (sk, vk) = MlDsa65Scheme::keygen()?;
    let mut dup = Case::new(
        "HINT_REPEATED_INDEX",
        "A hint index repeated inside one polynomial (indices must be strictly increasing).",
        HINT_SOURCE,
    );
    let mut pad = Case::new(
        "HINT_NONZERO_PADDING",
        "A non-zero byte in the unused hint index positions.",
        HINT_SOURCE,
    );
    let mut over = Case::new(
        "HINT_COUNT_ABOVE_OMEGA",
        "The last cumulative hint count set to omega + 1.",
        HINT_SOURCE,
    );
    let mut decreasing = Case::new(
        "HINT_COUNTS_DECREASING",
        "A cumulative hint count smaller than the previous one.",
        HINT_SOURCE,
    );
    let (o, k) = (ML_DSA_65_OMEGA, ML_DSA_65_K);
    for i in 0..max_signatures {
        let msg = synthetic_message(10_000 + i);
        let sig = MlDsa65Scheme::sign(&sk, &msg, b"")?;
        let base = sig.len() - (o + k);
        let counts: Vec<usize> = sig[base + o..].iter().map(|c| usize::from(*c)).collect();
        // Repeated index: a polynomial with at least two hints.
        let mut prev = 0usize;
        for &c in &counts {
            if c >= prev + 2 {
                let mut s2 = sig.clone();
                s2[base + prev + 1] = s2[base + prev];
                dup.record(MlDsa65Scheme::verify(&vk, &msg, b"", &s2));
                break;
            }
            prev = c;
        }
        // Non-zero padding: needs fewer than omega hints in total.
        let total = counts[k - 1];
        if total < o {
            let mut s2 = sig.clone();
            s2[base + total] = 1;
            pad.record(MlDsa65Scheme::verify(&vk, &msg, b"", &s2));
        }
        // Count above omega.
        let mut s2 = sig.clone();
        s2[base + o + k - 1] = (o + 1) as u8;
        over.record(MlDsa65Scheme::verify(&vk, &msg, b"", &s2));
        // Decreasing counts.
        let mut s2 = sig.clone();
        if counts[0] > 0 {
            s2[base + o + 1] = (counts[0] - 1) as u8;
            decreasing.record(MlDsa65Scheme::verify(&vk, &msg, b"", &s2));
        } else if counts[1] < o {
            s2[base + o] = (counts[1] + 1) as u8;
            decreasing.record(MlDsa65Scheme::verify(&vk, &msg, b"", &s2));
        }
        if dup.trials > 0 && pad.trials > 0 && over.trials >= 3 && decreasing.trials > 0 {
            break;
        }
    }
    Ok([dup, pad, over, decreasing]
        .into_iter()
        .map(Case::done)
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schemes::SlhDsaSha2_192sScheme;

    #[test]
    fn ml_dsa_generic_rejection_passes() {
        let r = generic_rejection::<MlDsa65Scheme>(2).expect("run");
        assert!(r.passed(), "{r:?}");
    }

    #[test]
    fn ml_dsa_hint_rejection_passes() {
        let cases = ml_dsa_65_hint_rejection(40).expect("run");
        for c in &cases {
            assert!(c.trials > 0, "{} never applicable", c.id);
            assert_eq!(c.accepted, 0, "{} accepted", c.id);
        }
    }

    #[test]
    fn slh_dsa_generic_rejection_passes() {
        let r = generic_rejection::<SlhDsaSha2_192sScheme>(1).expect("run");
        assert!(r.passed(), "{r:?}");
    }

    #[test]
    fn a_verifier_that_accepts_everything_fails_the_report() {
        // Negative control for `passed`: an accepted mutation must fail the report.
        let mut r = generic_rejection::<MlDsa65Scheme>(1).expect("run");
        r.cases[0].accepted = 1;
        assert!(!r.passed());
    }
}
