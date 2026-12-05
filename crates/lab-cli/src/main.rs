//! wwql: the WalletWall Quantum Lab command-line tool.
//!
//! Exit codes: 0 success; 1 a verification or check found a problem; 64 usage error;
//! 65 input not admitted or invalid; 66 input unreadable; 70 internal error; 73 output not
//! writable. Every artifact is written as its JCS-WW canonical text plus one LF.

use lab_core::artifact::{ArtifactSpec, build_artifact, verify_artifact};
use lab_core::digest::sha512_hex;
use lab_core::jcs::canonicalize;
use lab_core::json::{DEFAULT_MAX_BYTES, Value, admit_default};
use lab_core::provenance::{
    RunContext, build_facts, current_exe_sha512, platform_facts, source_revision, utc_now,
};
use lab_pqc_bench::harness::{profile, run};
use lab_pqc_bench::schemes::{MlDsa65Scheme, SlhDsaSha2_192sScheme};
use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[global_allocator]
static ALLOC: lab_pqc_bench::heap::CountingAlloc = lab_pqc_bench::heap::CountingAlloc;

const VERSION: &str = env!("CARGO_PKG_VERSION");

const USAGE: &str = "usage:
  wwql version
  wwql canon FILE
  wwql digest FILE...
  wwql artifact verify FILE
  wwql model surface-code --params FILE [--out FILE] [--run-id ID]
  wwql bench pqc --scheme ML-DSA-65|SLH-DSA-SHA2-192s --profile smoke|default|full --out-dir DIR [--run-id ID] [--allow-expensive]
  wwql bench summarize --raw FILE [--out FILE]
  wwql evidence build DIR --kind KIND --id ID
  wwql evidence check DIR";

struct Fail(u8, String);

type R = Result<(), Fail>;

fn usage(msg: &str) -> Fail {
    Fail(64, format!("{msg}\n{USAGE}"))
}

/// Minimal argument parser: `--name value` options, `--switch` flags, positionals.
struct Args {
    positional: Vec<String>,
    options: BTreeMap<String, String>,
    switches: Vec<String>,
}

fn parse_args(raw: &[String], options: &[&str], switches: &[&str]) -> Result<Args, Fail> {
    let mut a = Args {
        positional: vec![],
        options: BTreeMap::new(),
        switches: vec![],
    };
    let mut i = 0;
    while i < raw.len() {
        let s = &raw[i];
        if let Some(name) = s.strip_prefix("--") {
            if switches.contains(&name) {
                a.switches.push(name.to_string());
            } else if options.contains(&name) {
                let v = raw
                    .get(i + 1)
                    .ok_or_else(|| usage(&format!("--{name} needs a value")))?;
                if a.options.insert(name.to_string(), v.clone()).is_some() {
                    return Err(usage(&format!("--{name} given twice")));
                }
                i += 1;
            } else {
                return Err(usage(&format!("unknown option --{name}")));
            }
        } else {
            a.positional.push(s.clone());
        }
        i += 1;
    }
    Ok(a)
}

impl Args {
    fn need(&self, name: &str) -> Result<&str, Fail> {
        self.options
            .get(name)
            .map(String::as_str)
            .ok_or_else(|| usage(&format!("--{name} is required")))
    }
    fn has(&self, name: &str) -> bool {
        self.switches.iter().any(|s| s == name)
    }
}

fn read(path: &Path) -> Result<Vec<u8>, Fail> {
    std::fs::read(path).map_err(|e| Fail(66, format!("cannot read {}: {e}", path.display())))
}

fn admit_file(path: &Path) -> Result<Value, Fail> {
    // At most one byte past the limit is read, so an oversized file is refused without being read whole.
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(DEFAULT_MAX_BYTES as u64 + 1).read_to_end(&mut bytes))
        .map_err(|e| Fail(66, format!("cannot read {}: {e}", path.display())))?;
    admit_default(&bytes).map_err(|e| Fail(65, format!("{} not admitted: {e}", path.display())))
}

fn write_canonical(path: &Path, v: &Value) -> R {
    let text = canonicalize(v).map_err(|e| Fail(70, e.to_string()))?;
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)
            .map_err(|e| Fail(73, format!("cannot create {}: {e}", parent.display())))?;
    }
    std::fs::write(path, format!("{text}\n"))
        .map_err(|e| Fail(73, format!("cannot write {}: {e}", path.display())))
}

fn context(run_id: Option<&str>, deterministic: bool) -> Result<RunContext, Fail> {
    let now = utc_now();
    let default_id = format!("run-{}", now.replace(['-', ':'], "").to_ascii_lowercase());
    let run_id = run_id.map(str::to_string).unwrap_or(default_id);
    if !lab_core::artifact::is_id(&run_id) {
        return Err(usage("--run-id must match [a-z0-9][a-z0-9._-]{2,127}"));
    }
    let mut environment = platform_facts();
    environment.extend(build_facts());
    environment.push((
        "toolBinarySha512".to_string(),
        current_exe_sha512().unwrap_or_else(|| "unknown".to_string()),
    ));
    Ok(RunContext {
        run_id,
        producer_version: VERSION.to_string(),
        source: source_revision(Path::new(".")),
        environment,
        recorded_at: if deterministic { None } else { Some(now) },
    })
}

fn build(spec: &ArtifactSpec) -> Result<Value, Fail> {
    build_artifact(spec).map_err(|e| {
        Fail(
            70,
            format!("artifact contract violated by the producer: {e}"),
        )
    })
}

fn print_report(label: &str, v: &Value) -> R {
    let r = verify_artifact(v).map_err(|e| Fail(1, format!("{label}: NOT VERIFIED: {e}")))?;
    println!("{label}");
    println!("  identity          {}", r.identity);
    println!("  inputs commitment {}", r.inputs_commitment);
    println!("  results commitment {}", r.results_commitment);
    Ok(())
}

fn cmd_canon(a: &Args) -> R {
    let [file] = a.positional.as_slice() else {
        return Err(usage("canon takes one FILE"));
    };
    let v = admit_file(Path::new(file))?;
    println!("{}", canonicalize(&v).map_err(|e| Fail(65, e.to_string()))?);
    Ok(())
}

fn cmd_digest(a: &Args) -> R {
    if a.positional.is_empty() {
        return Err(usage("digest takes at least one FILE"));
    }
    for file in &a.positional {
        println!("{}  {file}", sha512_hex(&read(Path::new(file))?));
    }
    Ok(())
}

fn cmd_artifact_verify(a: &Args) -> R {
    let [file] = a.positional.as_slice() else {
        return Err(usage("artifact verify takes one FILE"));
    };
    let v = admit_file(Path::new(file))?;
    print_report(file, &v)
}

fn cmd_model(a: &Args) -> R {
    let params_path = a.need("params")?;
    let params = admit_file(Path::new(params_path))?;
    let ctx = context(a.options.get("run-id").map(String::as_str), true)?;
    let spec = lab_resource_models::model::spec(&params, &ctx)
        .map_err(|e| Fail(65, format!("parameters: {e}")))?;
    let v = build(&spec)?;
    let out = a
        .options
        .get("out")
        .cloned()
        .unwrap_or_else(|| "ql02-surface-code.json".to_string());
    write_canonical(Path::new(&out), &v)?;
    print_report(&out, &v)
}

fn scheme_slug(scheme: &str) -> String {
    scheme.to_ascii_lowercase()
}

fn cmd_bench_pqc(a: &Args) -> R {
    let scheme = a.need("scheme")?;
    let profile_name = a.need("profile")?;
    let out_dir = PathBuf::from(a.need("out-dir")?);
    let p = profile(scheme, profile_name).ok_or_else(|| usage("unknown --scheme or --profile"))?;
    if p.expensive && !a.has("allow-expensive") {
        return Err(Fail(
            64,
            format!(
                "profile '{}' is expensive; pass --allow-expensive to run it",
                p.name
            ),
        ));
    }
    let ctx = context(a.options.get("run-id").map(String::as_str), false)?;
    eprintln!(
        "running {scheme} profile {profile_name} (bounded; see crates/lab-pqc-bench/src/harness.rs)"
    );
    let out = match scheme {
        "ML-DSA-65" => run::<MlDsa65Scheme>(&p),
        "SLH-DSA-SHA2-192s" => run::<SlhDsaSha2_192sScheme>(&p),
        _ => return Err(usage("unknown --scheme")),
    }
    .map_err(|e| Fail(70, format!("benchmark failed: {e}")))?;
    let raw = build(&lab_pqc_bench::artifacts::raw_spec(
        &out,
        &ctx,
        current_exe_sha512().as_deref(),
    ))?;
    let raw_name = format!("{}.raw.json", scheme_slug(scheme));
    write_canonical(&out_dir.join(&raw_name), &raw)?;
    print_report(&out_dir.join(&raw_name).display().to_string(), &raw)?;
    let summary_spec = lab_pqc_bench::artifacts::summary_spec(&raw, &raw_name, &ctx)
        .map_err(|e| Fail(70, e.to_string()))?;
    let summary = build(&summary_spec)?;
    let summary_name = format!("{}.summary.json", scheme_slug(scheme));
    write_canonical(&out_dir.join(&summary_name), &summary)?;
    print_report(&out_dir.join(&summary_name).display().to_string(), &summary)?;
    if !out.rejection.passed() || out.verify_failures != 0 {
        return Err(Fail(
            1,
            "rejection checks or honest verification FAILED; see the raw artifact".to_string(),
        ));
    }
    Ok(())
}

fn cmd_bench_summarize(a: &Args) -> R {
    let raw_path = PathBuf::from(a.need("raw")?);
    let raw = admit_file(&raw_path)?;
    let raw_name = raw_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("raw.json")
        .to_string();
    let ctx = context(None, true)?;
    let spec = lab_pqc_bench::artifacts::summary_spec(&raw, &raw_name, &ctx)
        .map_err(|e| Fail(65, e.to_string()))?;
    let v = build(&spec)?;
    let out = a
        .options
        .get("out")
        .cloned()
        .unwrap_or_else(|| raw_name.replace(".raw.json", ".summary.recomputed.json"));
    let out_path = raw_path
        .parent()
        .map(|p| p.join(&out))
        .unwrap_or_else(|| PathBuf::from(&out));
    write_canonical(&out_path, &v)?;
    print_report(&out_path.display().to_string(), &v)
}

fn cmd_evidence_build(a: &Args) -> R {
    let [dir] = a.positional.as_slice() else {
        return Err(usage("evidence build takes one DIR"));
    };
    let pkg = lab_evidence::build(Path::new(dir), a.need("kind")?, a.need("id")?)
        .map_err(|e| Fail(65, e.to_string()))?;
    lab_evidence::write(Path::new(dir), &pkg).map_err(|e| Fail(73, e.to_string()))?;
    println!("manifest identity {}", pkg.identity);
    println!(
        "files             {}",
        pkg.manifest
            .get("files")
            .and_then(Value::as_array)
            .map_or(0, <[Value]>::len)
    );
    Ok(())
}

fn cmd_evidence_check(a: &Args) -> R {
    let [dir] = a.positional.as_slice() else {
        return Err(usage("evidence check takes one DIR"));
    };
    let report = lab_evidence::check(Path::new(dir)).map_err(|e| Fail(66, e.to_string()))?;
    if let Some(id) = &report.identity {
        println!("manifest identity {id}");
    }
    println!("files checked     {}", report.files_checked);
    for (path, id) in &report.artifacts {
        println!("artifact          {path} {id}");
    }
    for finding in &report.findings {
        println!(
            "FINDING           {} {}",
            finding.code,
            finding.path.escape_debug()
        );
    }
    if report.passed() {
        println!(
            "RESULT            CONSISTENT (integrity relative to the manifest identity above; not authenticity)"
        );
        Ok(())
    } else {
        Err(Fail(1, "RESULT            NOT CONSISTENT".to_string()))
    }
}

fn dispatch(argv: &[String]) -> R {
    let words: Vec<&str> = argv.iter().take(2).map(String::as_str).collect();
    match words.as_slice() {
        ["version", ..] => {
            println!("wwql {VERSION}");
            Ok(())
        }
        ["canon", ..] => cmd_canon(&parse_args(&argv[1..], &[], &[])?),
        ["digest", ..] => cmd_digest(&parse_args(&argv[1..], &[], &[])?),
        ["artifact", "verify"] => cmd_artifact_verify(&parse_args(&argv[2..], &[], &[])?),
        ["model", "surface-code"] => {
            cmd_model(&parse_args(&argv[2..], &["params", "out", "run-id"], &[])?)
        }
        ["bench", "pqc"] => cmd_bench_pqc(&parse_args(
            &argv[2..],
            &["scheme", "profile", "out-dir", "run-id"],
            &["allow-expensive"],
        )?),
        ["bench", "summarize"] => {
            cmd_bench_summarize(&parse_args(&argv[2..], &["raw", "out"], &[])?)
        }
        ["evidence", "build"] => cmd_evidence_build(&parse_args(&argv[2..], &["kind", "id"], &[])?),
        ["evidence", "check"] => cmd_evidence_check(&parse_args(&argv[2..], &[], &[])?),
        _ => Err(usage("unknown command")),
    }
}

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    match dispatch(&argv) {
        Ok(()) => ExitCode::SUCCESS,
        Err(Fail(code, msg)) => {
            eprintln!("{msg}");
            ExitCode::from(code)
        }
    }
}
