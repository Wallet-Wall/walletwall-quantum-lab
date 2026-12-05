//! wwcv: drive ML-DSA and SLH-DSA implementations through one batch interface, and benchmark them.
//!
//! Exit codes: 0 success; 64 usage; 65 malformed request; 66 cannot read input; 70 internal
//! error; 73 cannot write output.

use lab_crypto_validation::{IMPLEMENTATIONS, batch, bench};
use serde_json::{Value, json};
use std::process::ExitCode;

#[global_allocator]
static ALLOC: lab_pqc_bench::heap::CountingAlloc = lab_pqc_bench::heap::CountingAlloc;

const USAGE: &str = "usage:
  wwcv info
  wwcv batch --impl NAME --in REQUEST.json --out RESULTS.json
  wwcv bench --out FILE [--label L] [--mldsa-samples N] [--slh-sign-samples N]
             [--slh-verify-samples N] [--warmup N] [--message-bytes N]
implementations: rustcrypto, integritychain, libcrux-portable, libcrux-avx2";

struct Fail(u8, String);

fn options(args: &[String]) -> Result<Vec<(String, String)>, Fail> {
    let mut out = Vec::new();
    let mut it = args.iter();
    while let Some(k) = it.next() {
        let Some(name) = k.strip_prefix("--") else {
            return Err(Fail(64, format!("unexpected argument {k}")));
        };
        let v = it
            .next()
            .ok_or_else(|| Fail(64, format!("option --{name} needs a value")))?;
        out.push((name.to_string(), v.clone()));
    }
    Ok(out)
}

fn get<'a>(opts: &'a [(String, String)], name: &str) -> Option<&'a str> {
    opts.iter()
        .rev()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.as_str())
}

fn number(opts: &[(String, String)], name: &str, default: usize) -> Result<usize, Fail> {
    match get(opts, name) {
        None => Ok(default),
        Some(v) => v
            .parse()
            .map_err(|_| Fail(64, format!("--{name} must be a non-negative integer"))),
    }
}

fn write_json(path: &str, v: &Value) -> Result<(), Fail> {
    let text = serde_json::to_string(v).map_err(|e| Fail(70, e.to_string()))?;
    std::fs::write(path, text + "\n").map_err(|e| Fail(73, format!("{path}: {e}")))
}

fn capabilities() -> Value {
    json!([
        {"implementation": "rustcrypto", "crates": ["ml-dsa", "slh-dsa"],
         "ML-DSA": {"external": true, "internal": true, "mu": true, "prehash": []},
         "SLH-DSA": {"external": true, "internal": true, "prehash": []}},
        {"implementation": "integritychain", "crates": ["fips204", "fips205"],
         "ML-DSA": {"external": true, "internal": "acvp-internal hook", "mu": "acvp-internal hook", "prehash": lab_crypto_validation::prehash::NAMES},
         "SLH-DSA": {"external": true, "internal": "acvp-internal hook", "prehash": lab_crypto_validation::prehash::NAMES}},
        {"implementation": "libcrux-portable", "crates": ["libcrux-ml-dsa"],
         "ML-DSA": {"external": true, "internal": "acvp feature", "mu": false, "prehash": ["SHAKE-128"]},
         "SLH-DSA": false},
        {"implementation": "libcrux-avx2", "crates": ["libcrux-ml-dsa (simd256)"],
         "ML-DSA": {"external": true, "internal": "acvp feature", "mu": false, "prehash": ["SHAKE-128"]},
         "SLH-DSA": false},
    ])
}

fn info() -> Value {
    let deps: serde_json::Map<String, Value> = lab_crypto_validation::dependency_versions()
        .into_iter()
        .map(|(k, v)| (k.to_string(), json!(v)))
        .collect();
    let facts = |v: Vec<(String, String)>| -> Value {
        Value::Object(v.into_iter().map(|(k, x)| (k, json!(x))).collect())
    };
    json!({
        "tool": "wwcv",
        "version": env!("CARGO_PKG_VERSION"),
        "implementations": IMPLEMENTATIONS,
        "capabilities": capabilities(),
        "dependencies": deps,
        "cargoLockSha512": lab_crypto_validation::CARGO_LOCK_SHA512,
        "build": facts(lab_core::provenance::build_facts()),
        "platform": facts(lab_core::provenance::platform_facts()),
        "executableSha512": lab_core::provenance::current_exe_sha512().unwrap_or_default(),
    })
}

fn run(argv: &[String]) -> Result<(), Fail> {
    match argv.first().map(String::as_str) {
        Some("info") => {
            println!(
                "{}",
                serde_json::to_string_pretty(&info()).map_err(|e| Fail(70, e.to_string()))?
            );
            Ok(())
        }
        Some("batch") => {
            let o = options(&argv[1..])?;
            let (Some(imp), Some(input), Some(output)) =
                (get(&o, "impl"), get(&o, "in"), get(&o, "out"))
            else {
                return Err(Fail(64, USAGE.to_string()));
            };
            let text =
                std::fs::read_to_string(input).map_err(|e| Fail(66, format!("{input}: {e}")))?;
            let req: Value =
                serde_json::from_str(&text).map_err(|e| Fail(65, format!("{input}: {e}")))?;
            let out = batch::run(imp, &req).map_err(|e| Fail(65, e))?;
            write_json(output, &out)
        }
        Some("bench") => {
            let o = options(&argv[1..])?;
            let Some(output) = get(&o, "out") else {
                return Err(Fail(64, USAGE.to_string()));
            };
            let cfg = bench::Config {
                mldsa_samples: number(&o, "mldsa-samples", 300)?,
                slh_sign_samples: number(&o, "slh-sign-samples", 20)?,
                slh_verify_samples: number(&o, "slh-verify-samples", 100)?,
                warmup: number(&o, "warmup", 5)?,
                message_len: number(&o, "message-bytes", 64)?,
                label: get(&o, "label").unwrap_or("session").to_string(),
            };
            let mut v = bench::run(&cfg);
            if let Value::Object(m) = &mut v {
                m.insert("environment".into(), info());
            }
            write_json(output, &v)
        }
        _ => Err(Fail(64, USAGE.to_string())),
    }
}

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    match run(&argv) {
        Ok(()) => ExitCode::SUCCESS,
        Err(Fail(code, msg)) => {
            eprintln!("wwcv: {msg}");
            ExitCode::from(code)
        }
    }
}
