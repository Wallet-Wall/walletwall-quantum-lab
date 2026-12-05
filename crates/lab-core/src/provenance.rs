//! Provenance capture: source revision, toolchain, platform and a UTC clock reading.

use crate::digest::sha512_hex;
use std::path::Path;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

/// The git revision of `repo_dir`. `dirty` covers tracked changes and untracked files outside
/// `evidence/` (generated evidence must not mark its own source as dirty). `None` = unknown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceRevision {
    pub commit: Option<String>,
    pub dirty: bool,
}

pub fn source_revision(repo_dir: &Path) -> SourceRevision {
    let commit = Command::new("git")
        .arg("-C")
        .arg(repo_dir)
        .args(["rev-parse", "HEAD"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| (s.len() == 40 || s.len() == 64) && s.bytes().all(|b| b.is_ascii_hexdigit()));
    let dirty = match &commit {
        None => true,
        Some(_) => Command::new("git")
            .arg("-C")
            .arg(repo_dir)
            .args([
                "--no-optional-locks",
                "status",
                "--porcelain=v1",
                "--untracked-files=all",
                "--",
                ".",
                ":(exclude)evidence",
            ])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| !o.stdout.is_empty())
            .unwrap_or(true),
    };
    SourceRevision { commit, dirty }
}

/// Everything about one run that is not the experiment itself: who produced the artifact, from
/// which source, where, and when (`recorded_at` is `None` for deterministic artifacts).
#[derive(Debug, Clone)]
pub struct RunContext {
    pub run_id: String,
    pub producer_version: String,
    pub source: SourceRevision,
    pub environment: Vec<(String, String)>,
    pub recorded_at: Option<String>,
}

/// Compiler and build facts recorded by `build.rs`.
pub fn build_facts() -> Vec<(String, String)> {
    vec![
        ("rustc".to_string(), env!("LAB_RUSTC_VERSION").to_string()),
        (
            "buildProfile".to_string(),
            env!("LAB_BUILD_PROFILE").to_string(),
        ),
        ("optLevel".to_string(), env!("LAB_OPT_LEVEL").to_string()),
        ("target".to_string(), env!("LAB_TARGET").to_string()),
    ]
}

/// Platform facts. CPU identification is best-effort and never used in a computation.
pub fn platform_facts() -> Vec<(String, String)> {
    let mut facts = vec![
        ("os".to_string(), std::env::consts::OS.to_string()),
        ("arch".to_string(), std::env::consts::ARCH.to_string()),
        (
            "logicalCpus".to_string(),
            std::thread::available_parallelism()
                .map(|n| n.get().to_string())
                .unwrap_or_else(|_| "unknown".to_string()),
        ),
    ];
    let cpu = if cfg!(windows) {
        std::env::var("PROCESSOR_IDENTIFIER").ok()
    } else {
        std::fs::read_to_string("/proc/cpuinfo").ok().and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("model name"))
                .and_then(|l| l.split_once(':'))
                .map(|(_, v)| v.trim().to_string())
        })
    };
    facts.push((
        "cpu".to_string(),
        ascii_only(&cpu.unwrap_or_else(|| "unknown".to_string())),
    ));
    facts
}

/// SHA-512 of the running executable, binding an artifact to the exact binary that made it.
pub fn current_exe_sha512() -> Option<String> {
    let path = std::env::current_exe().ok()?;
    let bytes = std::fs::read(path).ok()?;
    Some(sha512_hex(&bytes))
}

/// Replace every character outside printable ASCII with '?', so recorded facts satisfy the
/// artifact contract's ASCII rule.
pub fn ascii_only(s: &str) -> String {
    s.chars()
        .map(|c| if (' '..='~').contains(&c) { c } else { '?' })
        .collect()
}

/// Days since 1970-01-01 to a proleptic Gregorian date (H. Hinnant's civil_from_days).
pub fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// RFC 3339 UTC timestamp with second precision for a Unix time.
pub fn rfc3339_utc(unix_seconds: i64) -> String {
    let days = unix_seconds.div_euclid(86_400);
    let secs = unix_seconds.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

/// The current UTC time (the clock reading is provenance, never part of a deterministic result).
pub fn utc_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    rfc3339_utc(secs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn civil_dates() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(20_792), (2026, 12, 5));
        assert_eq!(civil_from_days(-1), (1969, 12, 31));
        assert_eq!(civil_from_days(11_016), (2000, 2, 29));
        assert_eq!(rfc3339_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339_utc(1_796_428_799), "2026-12-04T23:59:59Z");
    }

    #[test]
    fn ascii_only_replaces_non_printables() {
        assert_eq!(ascii_only("ab\u{e9}\tc"), "ab??c");
    }
}
