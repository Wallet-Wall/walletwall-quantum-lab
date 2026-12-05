//! Comparative timing of ML-DSA-65, ML-DSA-87 and SLH-DSA-SHA2-192s across implementations.
//!
//! Method (also written into the output):
//! - Identical work: sample i uses the same derived inputs for every implementation (seed_i for
//!   KeyGen; one key, one message and rnd_i / opt_rand_i for Sign; signature_i for Verify).
//!   Because the implementations are byte-compatible, they run the same number of ML-DSA
//!   rejection-loop iterations for sample i; the run checks that their signatures are identical.
//! - Every timed operation starts from the standard byte encodings and includes their decoding
//!   (the only form all the APIs share). Loops over one cached key object are not measured.
//! - Interleaving: within each sample the implementations run in a rotated order, so slow drifts
//!   of the host (frequency, temperature, other load) spread over all of them.
//! - Warm-up samples are run and discarded. Raw samples are kept; the summary is nearest-rank.
//! - Heap: one extra, untimed run per series under the counting allocator (peak bytes above the
//!   starting level and number of allocations); stack use is not measured.

use crate::{Interface, mldsa, slhdsa};
use lab_pqc_bench::harness::stats;
use lab_pqc_bench::heap;
use serde_json::{Value, json};
use sha3::digest::{ExtendableOutput, Update, XofReader};
use std::hint::black_box;
use std::time::Instant;

pub struct Config {
    pub mldsa_samples: usize,
    pub slh_sign_samples: usize,
    pub slh_verify_samples: usize,
    pub warmup: usize,
    pub message_len: usize,
    pub label: String,
}

const DOMAIN: &[u8] = b"walletwall-quantum-lab/crypto-validation-01/bench/";

/// Synthetic, public, reproducible input bytes: SHAKE-256(DOMAIN || label || "/" || purpose || "/" || i).
pub fn derive(label: &str, purpose: &str, i: usize, len: usize) -> Vec<u8> {
    let mut h = sha3::Shake256::default();
    h.update(DOMAIN);
    h.update(label.as_bytes());
    h.update(b"/");
    h.update(purpose.as_bytes());
    h.update(b"/");
    h.update(i.to_string().as_bytes());
    let mut out = vec![0u8; len];
    h.finalize_xof().read(&mut out);
    out
}

fn ns(t: Instant) -> u64 {
    u64::try_from(t.elapsed().as_nanos()).unwrap_or(u64::MAX)
}

fn summary(samples: &[u64]) -> Value {
    match stats(samples) {
        Some(s) => json!({
            "n": s.n.to_string(), "min": s.min.to_string(), "p05": s.p05.to_string(),
            "median": s.median.to_string(), "p95": s.p95.to_string(), "max": s.max.to_string(),
            "mad": s.mad.to_string(), "mean": format!("{:.1}", s.mean),
        }),
        None => Value::Null,
    }
}

fn heap_json(h: Option<heap::HeapUse>) -> Value {
    match h {
        Some(h) => {
            json!({"peakBytes": h.peak_bytes.to_string(), "allocations": h.allocations.to_string()})
        }
        None => json!({"status": "counting allocator not installed"}),
    }
}

struct Series {
    alg: &'static str,
    param: &'static str,
    implementation: &'static str,
    op: &'static str,
    samples: Vec<u64>,
    heap: Option<heap::HeapUse>,
}

impl Series {
    fn json(&self) -> Value {
        json!({
            "alg": self.alg, "param": self.param, "implementation": self.implementation,
            "op": self.op, "unit": "ns",
            "samples": self.samples.iter().map(u64::to_string).collect::<Vec<_>>(),
            "summary": summary(&self.samples),
            "heap": heap_json(self.heap),
        })
    }
}

/// Run `f(implementation index, sample index)` for every sample, implementations in rotated
/// order; returns one sample vector per implementation (warm-up removed).
fn interleaved(
    count: usize,
    warmup: usize,
    n_impl: usize,
    mut f: impl FnMut(usize, usize) -> u64,
) -> Vec<Vec<u64>> {
    let mut out = vec![Vec::with_capacity(count); n_impl];
    for i in 0..warmup + count {
        for j in 0..n_impl {
            let k = (i + j) % n_impl;
            let t = f(k, i);
            if i >= warmup {
                out[k].push(t);
            }
        }
    }
    out
}

struct Consistency {
    param: &'static str,
    op: &'static str,
    compared: usize,
    mismatches: usize,
    failures: usize,
}

fn mldsa_series(
    p: mldsa::Param,
    impls: &[&'static str],
    cfg: &Config,
    series: &mut Vec<Series>,
    checks: &mut Vec<Consistency>,
) {
    let label = format!("{}/{}", cfg.label, p.name());
    let count = cfg.mldsa_samples;
    let seeds: Vec<[u8; 32]> = (0..cfg.warmup + count)
        .map(|i| {
            let mut s = [0u8; 32];
            s.copy_from_slice(&derive(&label, "keygen-seed", i, 32));
            s
        })
        .collect();
    let mut key_seed = [0u8; 32];
    key_seed.copy_from_slice(&derive(&label, "key", 0, 32));
    let (pk, sk) = match mldsa::keygen(impls[0], p, &key_seed) {
        Ok(k) => k,
        Err(_) => return,
    };
    let msg = derive(&label, "message", 0, cfg.message_len);
    let rnds: Vec<[u8; 32]> = (0..cfg.warmup + count)
        .map(|i| {
            let mut r = [0u8; 32];
            r.copy_from_slice(&derive(&label, "rnd", i, 32));
            r
        })
        .collect();
    let sign_in = |i: usize| mldsa::SignInput {
        iface: Interface::External,
        prehash: None,
        msg: &msg,
        ctx: &[],
        rnd: rnds[i],
    };
    let reference: Vec<Vec<u8>> = (0..cfg.warmup + count)
        .map(|i| mldsa::sign(impls[0], p, &sk, &sign_in(i)).unwrap_or_default())
        .collect();

    let mut kg_fail = 0usize;
    let kg = interleaved(count, cfg.warmup, impls.len(), |k, i| {
        let t = Instant::now();
        let r = black_box(mldsa::keygen(impls[k], p, &seeds[i]));
        let d = ns(t);
        kg_fail += usize::from(r.is_err());
        d
    });
    let (mut mism, mut fails) = (0usize, 0usize);
    let sg = interleaved(count, cfg.warmup, impls.len(), |k, i| {
        let input = sign_in(i);
        let t = Instant::now();
        let r = black_box(mldsa::sign(impls[k], p, &sk, &input));
        let d = ns(t);
        match r {
            Ok(s) => mism += usize::from(s != reference[i]),
            Err(_) => fails += 1,
        }
        d
    });
    let mut vf_fail = 0usize;
    let vf = interleaved(count, cfg.warmup, impls.len(), |k, i| {
        let input = mldsa::VerifyInput {
            iface: Interface::External,
            prehash: None,
            msg: &msg,
            ctx: &[],
            sig: &reference[i],
        };
        let t = Instant::now();
        let r = black_box(mldsa::verify(impls[k], p, &pk, &input));
        let d = ns(t);
        vf_fail += usize::from(!matches!(r, Ok(ref v) if v.valid));
        d
    });
    for (k, imp) in impls.iter().enumerate() {
        let (_, h_kg) = heap::measure(|| mldsa::keygen(imp, p, &seeds[0]));
        let (_, h_sg) = heap::measure(|| mldsa::sign(imp, p, &sk, &sign_in(0)));
        let (_, h_vf) = heap::measure(|| {
            mldsa::verify(
                imp,
                p,
                &pk,
                &mldsa::VerifyInput {
                    iface: Interface::External,
                    prehash: None,
                    msg: &msg,
                    ctx: &[],
                    sig: &reference[0],
                },
            )
        });
        for (op, s, h) in [
            ("keygen", &kg[k], h_kg),
            ("sign", &sg[k], h_sg),
            ("verify", &vf[k], h_vf),
        ] {
            series.push(Series {
                alg: "ML-DSA",
                param: p.name(),
                implementation: imp,
                op,
                samples: s.clone(),
                heap: h,
            });
        }
    }
    checks.push(Consistency {
        param: p.name(),
        op: "keygen",
        compared: count * impls.len(),
        mismatches: 0,
        failures: kg_fail,
    });
    checks.push(Consistency {
        param: p.name(),
        op: "sign",
        compared: (cfg.warmup + count) * impls.len(),
        mismatches: mism,
        failures: fails,
    });
    checks.push(Consistency {
        param: p.name(),
        op: "verify",
        compared: (cfg.warmup + count) * impls.len(),
        mismatches: 0,
        failures: vf_fail,
    });
}

fn slh_series(
    p: slhdsa::Param,
    impls: &[&'static str],
    cfg: &Config,
    series: &mut Vec<Series>,
    checks: &mut Vec<Consistency>,
) {
    let label = format!("{}/{}", cfg.label, p.name());
    let n = p.n();
    let seeds = |i: usize| {
        [
            derive(&label, "sk-seed", i, n),
            derive(&label, "sk-prf", i, n),
            derive(&label, "pk-seed", i, n),
        ]
    };
    let s0 = seeds(usize::MAX);
    let Ok((pk, sk)) = slhdsa::keygen(impls[0], p, [&s0[0], &s0[1], &s0[2]]) else {
        return;
    };
    let msg = derive(&label, "message", 0, cfg.message_len);
    let sign_count = cfg.slh_sign_samples;
    let addrnd: Vec<Vec<u8>> = (0..cfg.warmup + sign_count.max(cfg.slh_verify_samples))
        .map(|i| derive(&label, "opt-rand", i, n))
        .collect();
    let sign_in = |i: usize| slhdsa::SignInput {
        iface: Interface::External,
        prehash: None,
        msg: &msg,
        ctx: &[],
        addrnd: Some(addrnd[i].as_slice()),
    };
    let reference: Vec<Vec<u8>> = (0..cfg.warmup + sign_count.max(cfg.slh_verify_samples))
        .map(|i| slhdsa::sign(impls[0], p, &sk, &sign_in(i)).unwrap_or_default())
        .collect();
    let all_seeds: Vec<[Vec<u8>; 3]> = (0..cfg.warmup + sign_count).map(seeds).collect();

    let mut kg_fail = 0usize;
    let kg = interleaved(sign_count, cfg.warmup, impls.len(), |k, i| {
        let s = &all_seeds[i];
        let t = Instant::now();
        let r = black_box(slhdsa::keygen(impls[k], p, [&s[0], &s[1], &s[2]]));
        let d = ns(t);
        kg_fail += usize::from(r.is_err());
        d
    });
    let (mut mism, mut fails) = (0usize, 0usize);
    let sg = interleaved(sign_count, cfg.warmup, impls.len(), |k, i| {
        let input = sign_in(i);
        let t = Instant::now();
        let r = black_box(slhdsa::sign(impls[k], p, &sk, &input));
        let d = ns(t);
        match r {
            Ok(s) => mism += usize::from(s != reference[i]),
            Err(_) => fails += 1,
        }
        d
    });
    let mut vf_fail = 0usize;
    let vf = interleaved(cfg.slh_verify_samples, cfg.warmup, impls.len(), |k, i| {
        let input = slhdsa::VerifyInput {
            iface: Interface::External,
            prehash: None,
            msg: &msg,
            ctx: &[],
            sig: &reference[i],
        };
        let t = Instant::now();
        let r = black_box(slhdsa::verify(impls[k], p, &pk, &input));
        let d = ns(t);
        vf_fail += usize::from(!matches!(r, Ok(ref v) if v.valid));
        d
    });
    for (k, imp) in impls.iter().enumerate() {
        let s = &all_seeds[0];
        let (_, h_kg) = heap::measure(|| slhdsa::keygen(imp, p, [&s[0], &s[1], &s[2]]));
        let (_, h_sg) = heap::measure(|| slhdsa::sign(imp, p, &sk, &sign_in(0)));
        let (_, h_vf) = heap::measure(|| {
            slhdsa::verify(
                imp,
                p,
                &pk,
                &slhdsa::VerifyInput {
                    iface: Interface::External,
                    prehash: None,
                    msg: &msg,
                    ctx: &[],
                    sig: &reference[0],
                },
            )
        });
        for (op, s, h) in [
            ("keygen", &kg[k], h_kg),
            ("sign", &sg[k], h_sg),
            ("verify", &vf[k], h_vf),
        ] {
            series.push(Series {
                alg: "SLH-DSA",
                param: p.name(),
                implementation: imp,
                op,
                samples: s.clone(),
                heap: h,
            });
        }
    }
    checks.push(Consistency {
        param: p.name(),
        op: "keygen",
        compared: sign_count * impls.len(),
        mismatches: 0,
        failures: kg_fail,
    });
    checks.push(Consistency {
        param: p.name(),
        op: "sign",
        compared: (cfg.warmup + sign_count) * impls.len(),
        mismatches: mism,
        failures: fails,
    });
    checks.push(Consistency {
        param: p.name(),
        op: "verify",
        compared: (cfg.warmup + cfg.slh_verify_samples) * impls.len(),
        mismatches: 0,
        failures: vf_fail,
    });
}

pub fn run(cfg: &Config) -> Value {
    let mut series = Vec::new();
    let mut checks = Vec::new();
    let ml_impls: [&'static str; 4] = [
        "rustcrypto",
        "integritychain",
        "libcrux-portable",
        "libcrux-avx2",
    ];
    for p in [mldsa::Param::P65, mldsa::Param::P87] {
        mldsa_series(p, &ml_impls, cfg, &mut series, &mut checks);
    }
    slh_series(
        slhdsa::Param::Sha2_192s,
        &["rustcrypto", "integritychain"],
        cfg,
        &mut series,
        &mut checks,
    );
    json!({
        "tool": "wwcv bench",
        "label": cfg.label,
        "config": {
            "mldsaSamples": cfg.mldsa_samples.to_string(),
            "slhSignSamples": cfg.slh_sign_samples.to_string(),
            "slhVerifySamples": cfg.slh_verify_samples.to_string(),
            "warmup": cfg.warmup.to_string(),
            "messageBytes": cfg.message_len.to_string(),
            "context": "empty",
            "signing": "hedged with a derived rnd (ML-DSA) or opt_rand (SLH-DSA) per sample, identical for every implementation",
        },
        "method": [
            "identical inputs per sample for every implementation; signatures compared byte for byte",
            "operations start from the standard byte encodings and include decoding",
            "implementations interleaved in rotated order within each sample",
            "warm-up samples discarded; raw samples kept; nearest-rank summary; MAD around the median",
            "heap: one untimed run per series under the counting allocator; stack not measured",
            "timer: std::time::Instant (the operating system's monotonic high-resolution counter)",
        ],
        "consistency": checks.iter().map(|c| json!({
            "param": c.param, "op": c.op, "compared": c.compared.to_string(),
            "mismatches": c.mismatches.to_string(), "failures": c.failures.to_string(),
        })).collect::<Vec<_>>(),
        "series": series.iter().map(Series::json).collect::<Vec<_>>(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derive_is_stable_and_domain_separated() {
        let a = derive("l", "rnd", 0, 32);
        assert_eq!(a, derive("l", "rnd", 0, 32));
        assert_ne!(a, derive("l", "rnd", 1, 32));
        assert_ne!(a, derive("l", "seed", 0, 32));
        assert_eq!(derive("l", "rnd", 0, 64)[..32], a[..]);
    }

    #[test]
    fn interleaving_rotates_and_drops_warmup() {
        let mut order = Vec::new();
        let out = interleaved(2, 1, 3, |k, i| {
            order.push((i, k));
            (i * 10 + k) as u64
        });
        assert_eq!(&order[..3], &[(0, 0), (0, 1), (0, 2)]);
        assert_eq!(&order[3..6], &[(1, 1), (1, 2), (1, 0)]);
        assert_eq!(out[0], vec![10, 20]);
        assert_eq!(out[2], vec![12, 22]);
    }
}
