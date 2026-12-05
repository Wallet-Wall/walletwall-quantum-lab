//! Bounded timing harness: per-operation iteration and wall-time budgets, raw samples kept.

use crate::heap::{self, HeapUse};
use crate::rejection::{
    RejectionReport, generic_rejection, ml_dsa_65_hint_rejection, synthetic_message,
};
use crate::schemes::{MlDsa65Scheme, Scheme, SchemeError};
use std::time::Instant;

/// Iterations and a wall-clock ceiling for one operation. The ceiling stops the loop early and
/// marks the samples as truncated; it never silently extends a run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpBudget {
    pub iterations: u32,
    pub max_seconds: u64,
}

/// A named measurement profile. `expensive` profiles need an explicit opt-in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Profile {
    pub name: &'static str,
    pub warmup: u32,
    pub keygen: OpBudget,
    pub sign: OpBudget,
    pub verify: OpBudget,
    pub rejection_signatures: u32,
    pub hint_signatures: u32,
    pub expensive: bool,
}

const fn b(iterations: u32, max_seconds: u64) -> OpBudget {
    OpBudget {
        iterations,
        max_seconds,
    }
}

/// The profiles of each scheme. SLH-DSA-SHA2-192s signing takes on the order of a second per
/// signature, so its counts are far smaller than ML-DSA-65's.
pub fn profile(scheme: &str, name: &str) -> Option<Profile> {
    let p =
        |name, warmup, keygen, sign, verify, rejection_signatures, hint_signatures, expensive| {
            Profile {
                name,
                warmup,
                keygen,
                sign,
                verify,
                rejection_signatures,
                hint_signatures,
                expensive,
            }
        };
    match (scheme, name) {
        ("ML-DSA-65", "smoke") => Some(p("smoke", 1, b(5, 60), b(5, 60), b(5, 60), 2, 20, false)),
        ("ML-DSA-65", "default") => Some(p(
            "default",
            10,
            b(300, 300),
            b(300, 300),
            b(300, 300),
            20,
            40,
            false,
        )),
        ("ML-DSA-65", "full") => Some(p(
            "full",
            50,
            b(3000, 1800),
            b(3000, 1800),
            b(3000, 1800),
            100,
            100,
            true,
        )),
        ("SLH-DSA-SHA2-192s", "smoke") => {
            Some(p("smoke", 0, b(1, 120), b(1, 120), b(2, 120), 1, 0, false))
        }
        ("SLH-DSA-SHA2-192s", "default") => Some(p(
            "default",
            1,
            b(10, 600),
            b(10, 600),
            b(50, 600),
            3,
            0,
            false,
        )),
        ("SLH-DSA-SHA2-192s", "full") => Some(p(
            "full",
            2,
            b(50, 3600),
            b(50, 3600),
            b(500, 3600),
            10,
            0,
            true,
        )),
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpSamples {
    pub budget: OpBudget,
    pub nanos: Vec<u64>,
    pub truncated: bool,
}

/// Everything one run measured. Raw samples are kept; statistics are computed separately.
#[derive(Debug, Clone)]
pub struct RunOutput {
    pub scheme: &'static str,
    pub standard: &'static str,
    pub crate_name: &'static str,
    pub crate_version: &'static str,
    pub keygen_note: &'static str,
    pub sign_note: &'static str,
    pub std_pk_len: usize,
    pub std_sk_len: usize,
    pub std_sig_len: usize,
    pub profile: Profile,
    pub message_len: usize,
    pub keygen: OpSamples,
    pub sign: OpSamples,
    pub verify: OpSamples,
    pub verify_failures: u32,
    pub pk_len: usize,
    pub sig_len: usize,
    pub heap_keygen: Option<HeapUse>,
    pub heap_sign: Option<HeapUse>,
    pub heap_verify: Option<HeapUse>,
    pub rejection: RejectionReport,
    pub wall_seconds: f64,
}

fn time_op<T>(
    budget: OpBudget,
    mut op: impl FnMut(u32) -> Result<T, SchemeError>,
    mut keep: impl FnMut(T),
) -> Result<OpSamples, SchemeError> {
    let start = Instant::now();
    let mut nanos = Vec::with_capacity(budget.iterations as usize);
    let mut truncated = false;
    for i in 0..budget.iterations {
        if start.elapsed().as_secs() >= budget.max_seconds {
            truncated = true;
            break;
        }
        let t0 = Instant::now();
        let out = std::hint::black_box(op(i)?);
        let dt = t0.elapsed();
        keep(out);
        nanos.push(u64::try_from(dt.as_nanos()).unwrap_or(u64::MAX));
    }
    Ok(OpSamples {
        budget,
        nanos,
        truncated,
    })
}

/// Run one profile for scheme `S`.
pub fn run<S: Scheme>(profile: &Profile) -> Result<RunOutput, SchemeError> {
    let wall = Instant::now();
    for i in 0..profile.warmup {
        let (sk, vk) = S::keygen()?;
        let m = synthetic_message(i);
        let s = S::sign(&sk, &m, b"")?;
        std::hint::black_box(S::verify(&vk, &m, b"", &s));
    }
    let keygen = time_op(profile.keygen, |_| S::keygen(), drop)?;
    let (sk, vk) = S::keygen()?;
    let messages: Vec<Vec<u8>> = (0..profile.sign.iterations.max(1))
        .map(synthetic_message)
        .collect();
    let mut signatures: Vec<Vec<u8>> = Vec::with_capacity(messages.len());
    let sign = time_op(
        profile.sign,
        |i| S::sign(&sk, &messages[i as usize], b""),
        |s| signatures.push(s),
    )?;
    if signatures.is_empty() {
        return Err(SchemeError("NO_SIGNATURE_WITHIN_BUDGET"));
    }
    let n = signatures.len();
    let mut failures = 0u32;
    let verify = time_op(
        profile.verify,
        |i| {
            Ok(S::verify(
                &vk,
                &messages[i as usize % n],
                b"",
                &signatures[i as usize % n],
            ))
        },
        |ok| {
            if !ok {
                failures += 1;
            }
        },
    )?;
    let (_, heap_keygen) = heap::measure(|| S::keygen().map(|(_, vk)| S::vk_bytes(&vk).len()));
    let (_, heap_sign) = heap::measure(|| S::sign(&sk, &messages[0], b"").map(|s| s.len()));
    let (_, heap_verify) = heap::measure(|| S::verify(&vk, &messages[0], b"", &signatures[0]));
    let mut rejection = generic_rejection::<S>(profile.rejection_signatures)?;
    if S::NAME == MlDsa65Scheme::NAME {
        rejection
            .cases
            .extend(ml_dsa_65_hint_rejection(profile.hint_signatures)?);
    }
    Ok(RunOutput {
        scheme: S::NAME,
        standard: S::STANDARD,
        crate_name: S::CRATE,
        crate_version: S::CRATE_VERSION,
        keygen_note: S::KEYGEN_NOTE,
        sign_note: S::SIGN_NOTE,
        std_pk_len: S::PK_LEN,
        std_sk_len: S::SK_LEN,
        std_sig_len: S::SIG_LEN,
        profile: profile.clone(),
        message_len: messages[0].len(),
        keygen,
        sign,
        verify,
        verify_failures: failures,
        pk_len: S::vk_bytes(&vk).len(),
        sig_len: signatures[0].len(),
        heap_keygen,
        heap_sign,
        heap_verify,
        rejection,
        wall_seconds: wall.elapsed().as_secs_f64(),
    })
}

/// Order statistics of a sample. Quantiles use the nearest-rank method:
/// the q-quantile of n sorted values is the value at rank ceil(q * n) (1-based, clamped to [1, n]).
#[derive(Debug, Clone, PartialEq)]
pub struct Stats {
    pub n: usize,
    pub min: u64,
    pub p05: u64,
    pub median: u64,
    pub p95: u64,
    pub max: u64,
    pub mean: f64,
    /// Median absolute deviation from the median (nearest-rank), same unit as the samples.
    pub mad: u64,
}

pub fn nearest_rank(sorted: &[u64], q: f64) -> u64 {
    let n = sorted.len();
    let rank = ((q * n as f64).ceil() as usize).clamp(1, n);
    sorted[rank - 1]
}

pub fn stats(samples: &[u64]) -> Option<Stats> {
    if samples.is_empty() {
        return None;
    }
    let mut s = samples.to_vec();
    s.sort_unstable();
    let median = nearest_rank(&s, 0.5);
    let mut dev: Vec<u64> = s.iter().map(|x| x.abs_diff(median)).collect();
    dev.sort_unstable();
    Some(Stats {
        n: s.len(),
        min: s[0],
        p05: nearest_rank(&s, 0.05),
        median,
        p95: nearest_rank(&s, 0.95),
        max: s[s.len() - 1],
        mean: s.iter().map(|x| *x as f64).sum::<f64>() / s.len() as f64,
        mad: nearest_rank(&dev, 0.5),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schemes::SlhDsaSha2_192sScheme;

    #[test]
    fn stats_known_answer() {
        let s = stats(&[5, 1, 4, 2, 3]).expect("stats");
        assert_eq!(
            (s.n, s.min, s.p05, s.median, s.p95, s.max, s.mad),
            (5, 1, 1, 3, 5, 5, 1)
        );
        assert!((s.mean - 3.0).abs() < 1e-12);
        let s = stats(&[10, 20]).expect("stats");
        assert_eq!(s.median, 10);
        assert!(stats(&[]).is_none());
    }

    #[test]
    fn every_scheme_has_bounded_profiles() {
        for scheme in ["ML-DSA-65", "SLH-DSA-SHA2-192s"] {
            for name in ["smoke", "default", "full"] {
                let p = profile(scheme, name).expect("profile");
                assert_eq!(p.expensive, name == "full");
                for op in [p.keygen, p.sign, p.verify] {
                    assert!(op.iterations > 0 && op.max_seconds > 0 && op.max_seconds <= 3600);
                }
            }
        }
        assert!(profile("RSA-2048", "smoke").is_none());
    }

    #[test]
    fn the_wall_time_budget_truncates() {
        let samples = time_op(b(1000, 0), |_| Ok(()), drop).expect("run");
        assert!(samples.truncated && samples.nanos.is_empty());
    }

    #[test]
    fn ml_dsa_smoke_run_is_consistent() {
        let p = profile("ML-DSA-65", "smoke").expect("profile");
        let out = run::<MlDsa65Scheme>(&p).expect("run");
        assert_eq!(out.verify_failures, 0);
        assert_eq!((out.pk_len, out.sig_len), (1952, 3309));
        assert_eq!(out.sign.nanos.len(), 5);
        assert!(out.rejection.passed());
    }

    #[test]
    fn slh_dsa_smoke_run_is_consistent() {
        let p = profile("SLH-DSA-SHA2-192s", "smoke").expect("profile");
        let out = run::<SlhDsaSha2_192sScheme>(&p).expect("run");
        assert_eq!(out.verify_failures, 0);
        assert_eq!((out.pk_len, out.sig_len), (48, 16224));
        assert!(out.rejection.passed());
    }
}
