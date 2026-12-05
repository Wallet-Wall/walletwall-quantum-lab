//! Benchmark artifacts: a raw artifact (samples exactly as measured) and a summary artifact that
//! is a deterministic function of the raw artifact alone. The summary commits to the raw
//! artifact's identity, so an interpretation can always be traced to its measurements.

use crate::harness::{OpSamples, RunOutput, stats};
use crate::heap::HeapUse;
use lab_core::artifact::{ArtifactSpec, Assumption, Dependency, verify_artifact};
use lab_core::decimal::{f, parse, u};
use lab_core::json::Value;
use lab_core::provenance::RunContext;

pub const PRODUCER: &str = "wwql";

fn experiment_id(scheme: &str) -> String {
    format!("ql03-pqc-bench-{}", scheme.to_ascii_lowercase())
}

fn heap_value(h: Option<HeapUse>) -> Value {
    match h {
        Some(h) => Value::obj([
            ("peakBytes", Value::str(u(h.peak_bytes as u64))),
            ("allocations", Value::str(u(h.allocations as u64))),
        ]),
        None => Value::str("NOT_MEASURED"),
    }
}

fn samples_value(s: &OpSamples) -> Value {
    Value::Array(s.nanos.iter().map(|n| Value::str(u(*n))).collect())
}

fn budget_value(name: &str, s: &OpSamples) -> (String, Value) {
    (
        name.to_string(),
        Value::obj([
            ("iterations", Value::str(u(u64::from(s.budget.iterations)))),
            ("maxSeconds", Value::str(u(s.budget.max_seconds))),
        ]),
    )
}

pub fn dependencies() -> Vec<Dependency> {
    vec![
        Dependency::new("crates.io", "ml-dsa", env!("LAB_DEP_ML_DSA")),
        Dependency::new("crates.io", "slh-dsa", env!("LAB_DEP_SLH_DSA")),
        Dependency::new("crates.io", "sha2", env!("LAB_DEP_SHA2")),
        Dependency::new("crates.io", "sha3", env!("LAB_DEP_SHA3")),
        Dependency::new("crates.io", "shake", env!("LAB_DEP_SHAKE")),
        Dependency::new("crates.io", "getrandom", env!("LAB_DEP_GETRANDOM")),
        Dependency::new("crates.io", "signature", env!("LAB_DEP_SIGNATURE")),
        Dependency::new("crates.io", "hybrid-array", env!("LAB_DEP_HYBRID_ARRAY")),
        Dependency::new("crates.io", "zeroize", env!("LAB_DEP_ZEROIZE")),
    ]
}

pub fn cargo_lock_sha512() -> &'static str {
    env!("LAB_CARGO_LOCK_SHA512")
}

const BENCH_LIMITATIONS: [&str; 7] = [
    "Measured on one host that was not isolated: other processes (including antivirus and other agent sessions) ran concurrently, so absolute times carry unquantified interference.",
    "No CPU pinning, frequency locking or turbo control; times include scheduler and power-state effects.",
    "Times are wall-clock durations of single operations from a monotonic clock; timer resolution and call overhead are included in every sample.",
    "Heap figures cover only the Rust global allocator; stack use, where these implementations keep most of their state, is not measured.",
    "Hedged signing and key generation include the OS random number generator call in the timed region.",
    "The rejection checks exercise specific malformed inputs; they do not show that every invalid signature is rejected.",
    "Results describe this implementation version, compiler and platform only; they are not portable performance claims.",
];

const BENCH_NON_CLAIMS: [&str; 4] = [
    "Performance measurements are not cryptographic security validation.",
    "No claim of constant-time behaviour or side-channel resistance is made or tested.",
    "No claim of FIPS 140 validation, audit or certification of any implementation.",
    "Keys and messages are synthetic and ephemeral; no private key is recorded in this artifact.",
];

/// The raw artifact of one run.
pub fn raw_spec(out: &RunOutput, ctx: &RunContext, tool_sha512: Option<&str>) -> ArtifactSpec {
    let p = &out.profile;
    let inputs = Value::obj([
        ("scheme", Value::str(out.scheme)),
        ("standard", Value::str(out.standard)),
        (
            "implementation",
            Value::obj([
                ("crate", Value::str(out.crate_name)),
                ("version", Value::str(out.crate_version)),
            ]),
        ),
        (
            "profile",
            Value::Object(vec![
                ("name".to_string(), Value::str(p.name)),
                (
                    "warmupIterations".to_string(),
                    Value::str(u(u64::from(p.warmup))),
                ),
                budget_value("keygen", &out.keygen),
                budget_value("sign", &out.sign),
                budget_value("verify", &out.verify),
                (
                    "rejectionSignatures".to_string(),
                    Value::str(u(u64::from(p.rejection_signatures))),
                ),
                (
                    "hintSignatures".to_string(),
                    Value::str(u(u64::from(p.hint_signatures))),
                ),
                ("expensive".to_string(), Value::Bool(p.expensive)),
            ]),
        ),
        (
            "message",
            Value::obj([
                ("lengthBytes", Value::str(u(out.message_len as u64))),
                (
                    "generator",
                    Value::str(
                        "synthetic_message(i): byte j = low byte of SplitMix64-finalizer(i << 32 | j); crates/lab-pqc-bench/src/rejection.rs",
                    ),
                ),
            ]),
        ),
        ("contextString", Value::str("")),
        ("keygenVariant", Value::str(out.keygen_note)),
        ("signVariant", Value::str(out.sign_note)),
        (
            "timer",
            Value::str(
                "std::time::Instant (monotonic); one reading before and one after each operation",
            ),
        ),
        ("cargoLockSha512", Value::str(cargo_lock_sha512())),
        (
            "toolBinarySha512",
            Value::str(tool_sha512.unwrap_or("unknown")),
        ),
    ]);
    let rej = &out.rejection;
    let results = Value::obj([
        (
            "samplesNs",
            Value::obj([
                ("keygen", samples_value(&out.keygen)),
                ("sign", samples_value(&out.sign)),
                ("verify", samples_value(&out.verify)),
            ]),
        ),
        (
            "truncatedByBudget",
            Value::obj([
                ("keygen", Value::Bool(out.keygen.truncated)),
                ("sign", Value::Bool(out.sign.truncated)),
                ("verify", Value::Bool(out.verify.truncated)),
            ]),
        ),
        (
            "verifyFailures",
            Value::str(u(u64::from(out.verify_failures))),
        ),
        (
            "sizesBytes",
            Value::obj([
                ("publicKey", Value::str(u(out.pk_len as u64))),
                ("signature", Value::str(u(out.sig_len as u64))),
            ]),
        ),
        (
            "heap",
            Value::obj([
                ("keygen", heap_value(out.heap_keygen)),
                ("sign", heap_value(out.heap_sign)),
                ("verify", heap_value(out.heap_verify)),
            ]),
        ),
        (
            "rejection",
            Value::obj([
                (
                    "positiveControls",
                    Value::str(u(u64::from(rej.positive_controls))),
                ),
                (
                    "positiveAccepted",
                    Value::str(u(u64::from(rej.positive_accepted))),
                ),
                (
                    "cases",
                    Value::Array(
                        rej.cases
                            .iter()
                            .map(|c| {
                                Value::obj([
                                    ("id", Value::str(c.id)),
                                    ("description", Value::str(c.description)),
                                    ("source", Value::str(c.source)),
                                    ("trials", Value::str(u(u64::from(c.trials)))),
                                    ("accepted", Value::str(u(u64::from(c.accepted)))),
                                ])
                            })
                            .collect(),
                    ),
                ),
            ]),
        ),
        ("wallSeconds", Value::str(f(out.wall_seconds))),
    ]);
    ArtifactSpec {
        kind: "BENCHMARK_RAW".into(),
        experiment_id: experiment_id(out.scheme),
        capability: "QL-03".into(),
        title: format!("Raw timing samples and rejection checks: {} ({} {})", out.scheme, out.crate_name, out.crate_version),
        run_id: ctx.run_id.clone(),
        producer_name: PRODUCER.into(),
        producer_version: ctx.producer_version.clone(),
        language: "rust".into(),
        source_commit: ctx.source.commit.clone(),
        source_dirty: ctx.source.dirty,
        dependencies: dependencies(),
        environment: ctx.environment.clone(),
        recorded_at: ctx.recorded_at.clone(),
        inputs,
        assumptions: vec![
            Assumption::new("BM-1", "The monotonic clock's resolution is well below the measured durations (microseconds to seconds).", "Platform documentation; checked by the spread of the samples."),
            Assumption::new("BM-2", "Message content does not change the cost beyond its length: both schemes hash the message first.", "FIPS 204 Algorithm 7 (mu = H(tr || M')); FIPS 205 Algorithm 19 (H_msg)."),
            Assumption::new("BM-3", "The implementation is exercised only through the byte-string interface of its standard.", "crates/lab-pqc-bench/src/schemes.rs"),
        ],
        results,
        deterministic: false,
        procedure: "Verify the commitments (wwql artifact verify). The samples are measurements and are not expected to reproduce exactly; re-running the same profile gives a new sample of the same distribution on comparable hosts.".into(),
        reproduce: format!("wwql bench pqc --scheme {} --profile {}", out.scheme, p.name),
        limitations: BENCH_LIMITATIONS.iter().map(|s| s.to_string()).collect(),
        non_claims: BENCH_NON_CLAIMS.iter().map(|s| s.to_string()).collect(),
    }
}

/// Errors when a raw artifact cannot be summarized.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SummaryError(pub String);

impl std::fmt::Display for SummaryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for SummaryError {}

fn path<'a>(v: &'a Value, keys: &[&str]) -> Result<&'a Value, SummaryError> {
    let mut cur = v;
    for k in keys {
        cur = cur
            .get(k)
            .ok_or_else(|| SummaryError(format!("RAW_MISSING:{}", keys.join("/"))))?;
    }
    Ok(cur)
}

fn text<'a>(v: &'a Value, keys: &[&str]) -> Result<&'a str, SummaryError> {
    path(v, keys)?
        .as_str()
        .ok_or_else(|| SummaryError(format!("RAW_NOT_TEXT:{}", keys.join("/"))))
}

fn count(v: &Value, keys: &[&str]) -> Result<u64, SummaryError> {
    text(v, keys)?
        .parse::<u64>()
        .map_err(|_| SummaryError(format!("RAW_NOT_COUNT:{}", keys.join("/"))))
}

/// The summary artifact, computed only from a verified raw artifact.
pub fn summary_spec(
    raw: &Value,
    raw_file: &str,
    ctx: &RunContext,
) -> Result<ArtifactSpec, SummaryError> {
    let report = verify_artifact(raw).map_err(|e| SummaryError(format!("RAW_NOT_VERIFIED:{e}")))?;
    if raw.get("kind").and_then(Value::as_str) != Some("BENCHMARK_RAW") {
        return Err(SummaryError("RAW_WRONG_KIND".into()));
    }
    let scheme = text(raw, &["inputs", "scheme"])?.to_string();
    let (std_pk, std_sk, std_sig) = match scheme.as_str() {
        "ML-DSA-65" => (1952u64, 4032u64, 3309u64),
        "SLH-DSA-SHA2-192s" => (48, 96, 16224),
        _ => return Err(SummaryError("RAW_UNKNOWN_SCHEME".into())),
    };
    let mut ops = Vec::new();
    for op in ["keygen", "sign", "verify"] {
        let arr = path(raw, &["results", "samplesNs", op])?
            .as_array()
            .ok_or_else(|| SummaryError("RAW_SAMPLES_NOT_ARRAY".into()))?;
        let mut ns = Vec::with_capacity(arr.len());
        for item in arr {
            let s = item
                .as_str()
                .ok_or_else(|| SummaryError("RAW_SAMPLE_NOT_TEXT".into()))?;
            ns.push(
                s.parse::<u64>()
                    .map_err(|_| SummaryError("RAW_SAMPLE_NOT_COUNT".into()))?,
            );
        }
        let st = stats(&ns).ok_or_else(|| SummaryError(format!("RAW_NO_SAMPLES:{op}")))?;
        let truncated = path(raw, &["results", "truncatedByBudget", op])?
            .as_bool()
            .unwrap_or(true);
        ops.push((
            op.to_string(),
            Value::obj([
                ("n", Value::str(u(st.n as u64))),
                ("minNs", Value::str(u(st.min))),
                ("p05Ns", Value::str(u(st.p05))),
                ("medianNs", Value::str(u(st.median))),
                ("meanNs", Value::str(f(st.mean))),
                ("p95Ns", Value::str(u(st.p95))),
                ("maxNs", Value::str(u(st.max))),
                ("madNs", Value::str(u(st.mad))),
                (
                    "relativeMad",
                    Value::str(f(st.mad as f64 / st.median.max(1) as f64)),
                ),
                (
                    "medianOpsPerSecond",
                    Value::str(f(1e9 / st.median.max(1) as f64)),
                ),
                ("truncatedByBudget", Value::Bool(truncated)),
            ]),
        ));
    }
    let pk = count(raw, &["results", "sizesBytes", "publicKey"])?;
    let sig = count(raw, &["results", "sizesBytes", "signature"])?;
    let positive = count(raw, &["results", "rejection", "positiveControls"])?;
    let positive_ok = count(raw, &["results", "rejection", "positiveAccepted"])?;
    let cases = path(raw, &["results", "rejection", "cases"])?
        .as_array()
        .ok_or_else(|| SummaryError("RAW_CASES_NOT_ARRAY".into()))?;
    let mut trials = 0u64;
    let mut accepted = 0u64;
    let mut unexercised = 0u64;
    for c in cases {
        let t = count(c, &["trials"])?;
        trials += t;
        accepted += count(c, &["accepted"])?;
        if t == 0 {
            unexercised += 1;
        }
    }
    let rejection_passed = positive > 0
        && positive_ok == positive
        && accepted == 0
        && unexercised == 0
        && !cases.is_empty();
    let verify_failures = count(raw, &["results", "verifyFailures"])?;
    let size = |measured: u64, standard: u64| {
        Value::obj([
            ("measuredBytes", Value::str(u(measured))),
            ("standardBytes", Value::str(u(standard))),
            ("matchesStandard", Value::Bool(measured == standard)),
        ])
    };
    let results = Value::obj([
        ("scheme", Value::str(&scheme)),
        ("operations", Value::Object(ops)),
        (
            "sizes",
            Value::obj([
                ("publicKey", size(pk, std_pk)),
                ("signature", size(sig, std_sig)),
                (
                    "privateKey",
                    Value::obj([
                        ("standardBytes", Value::str(u(std_sk))),
                        (
                            "note",
                            Value::str(
                                "Standard encoding size; the implementation's encoding length is checked by a unit test, and no private key is serialized by the benchmark.",
                            ),
                        ),
                    ]),
                ),
            ]),
        ),
        (
            "correctness",
            Value::obj([
                ("verifyFailures", Value::str(u(verify_failures))),
                (
                    "allHonestSignaturesVerified",
                    Value::Bool(verify_failures == 0),
                ),
            ]),
        ),
        (
            "rejection",
            Value::obj([
                ("passed", Value::Bool(rejection_passed)),
                ("cases", Value::str(u(cases.len() as u64))),
                ("mutatedInputsTried", Value::str(u(trials))),
                ("mutatedInputsAccepted", Value::str(u(accepted))),
                ("casesNeverExercised", Value::str(u(unexercised))),
            ]),
        ),
        ("heap", path(raw, &["results", "heap"])?.clone()),
    ]);
    let inputs = Value::obj([
        (
            "rawArtifact",
            Value::obj([
                ("file", Value::str(raw_file)),
                ("identity", Value::str(&report.identity)),
                ("resultsCommitment", Value::str(&report.results_commitment)),
            ]),
        ),
        (
            "method",
            Value::obj([
                (
                    "quantiles",
                    Value::str("nearest-rank: value at rank ceil(q*n) of the sorted samples"),
                ),
                (
                    "dispersion",
                    Value::str(
                        "median absolute deviation from the median (nearest-rank); relativeMad = mad / median",
                    ),
                ),
                ("unit", Value::str("nanoseconds")),
            ]),
        ),
    ]);
    let raw_ctx_commit = path(raw, &["provenance", "sourceRevision", "commit"])?
        .as_str()
        .unwrap_or("unknown")
        .to_string();
    Ok(ArtifactSpec {
        kind: "BENCHMARK_SUMMARY".into(),
        experiment_id: experiment_id(&scheme),
        capability: "QL-03".into(),
        title: format!("Summary statistics: {scheme} (derived from raw artifact {})", &report.identity[..16]),
        run_id: text(raw, &["experiment", "runId"])?.to_string(),
        producer_name: PRODUCER.into(),
        producer_version: ctx.producer_version.clone(),
        language: "rust".into(),
        source_commit: ctx.source.commit.clone(),
        source_dirty: ctx.source.dirty,
        dependencies: dependencies(),
        environment: ctx.environment.clone(),
        recorded_at: None,
        inputs,
        assumptions: vec![
            Assumption::new("SM-1", "Order statistics summarize the raw samples without assuming a distribution.", "Nearest-rank quantiles; median absolute deviation."),
            Assumption::new("SM-2", format!("The raw artifact's measurements were produced from source revision {raw_ctx_commit}.").as_str(), "The raw artifact's provenance."),
        ],
        results,
        deterministic: true,
        procedure: "Verify the raw artifact, then recompute this summary from it (wwql bench summarize); the results commitment must be identical. The summary adds no measurement.".into(),
        reproduce: format!("wwql bench summarize --raw {raw_file}"),
        limitations: BENCH_LIMITATIONS.iter().map(|s| s.to_string()).collect(),
        non_claims: BENCH_NON_CLAIMS.iter().map(|s| s.to_string()).collect(),
    })
}

/// Parse a decimal string back to f64 (exposed for tests and the CLI).
pub fn decimal(s: &str) -> Option<f64> {
    parse(s)
}
