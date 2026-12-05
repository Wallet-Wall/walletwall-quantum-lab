//! lab-evidence: evidence packages in the formats of the WalletWall Integrity Profile (WWIP) 0.1.
//!
//! A package directory holds research files plus three package files:
//! - `MANIFEST.wwip.json`: a WWIP Manifest 0.1 (subject, and per file: path, bytes, sha512);
//! - `SHA512SUMS`: the L0 fingerprints in GNU `sha512sum` format (`<hex>  <path>` + LF);
//! - `MANIFEST.wwip.identity.txt`: one line `<manifest identity>  MANIFEST.wwip.json` + LF, the
//!   L1 identity SHA-512(`walletwall.integrity/0.1/manifest` || 0x00 || JCS-WW(manifest)).
//!
//! This crate PRODUCES those files and runs the lab's own consistency check over them. It is not
//! a WWIP 0.1 verifier: it implements neither WWIP's admission error classes, nor its coverage
//! and receipt model, nor its exit contract (those belong to the WWIP verifier work). A WWIP verifier
//! can check the same package; the lab claims only that its files follow the WWIP formats.

#![forbid(unsafe_code)]

use lab_core::artifact::{ARTIFACT_TYPE, is_id, verify_artifact};
use lab_core::digest::{Tag, is_hex512, l1_digest, sha512_hex};
use lab_core::jcs::canonicalize;
use lab_core::json::{Value, admit_default};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

pub const MANIFEST_FILE: &str = "MANIFEST.wwip.json";
pub const SUMS_FILE: &str = "SHA512SUMS";
pub const IDENTITY_FILE: &str = "MANIFEST.wwip.identity.txt";
pub const MANIFEST_TYPE: &str = "walletwall.integrity.manifest";
pub const MANIFEST_VERSION: &str = "0.1";
pub const SUBJECT_KINDS: [&str; 5] = [
    "RELEASE",
    "EVIDENCE_PACKAGE",
    "DATASET_EXPORT",
    "PUBLICATION",
    "ASSURANCE_ARTIFACT",
];
pub const MAX_FILES: usize = 10_000;

/// A package-level error that stops building or checking.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceError {
    pub code: &'static str,
    pub detail: String,
}

impl std::fmt::Display for EvidenceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.detail.escape_debug())
    }
}

impl std::error::Error for EvidenceError {}

fn e(code: &'static str, detail: impl Into<String>) -> EvidenceError {
    EvidenceError {
        code,
        detail: detail.into(),
    }
}

// ---------------------------------------------------------------------------------------------
// WWIP 0.1 section 6: path grammar and path-set rules.

const RESERVED: [&str; 4] = ["CON", "PRN", "AUX", "NUL"];

/// Check one path against the WWIP 0.1 RelPath grammar; the error names the failed rule.
pub fn check_rel_path(p: &str) -> Result<(), &'static str> {
    if p.len() > 240 {
        return Err("PATH_TOO_LONG");
    }
    let segments: Vec<&str> = p.split('/').collect();
    if segments.len() > 16 {
        return Err("TOO_MANY_SEGMENTS");
    }
    for s in segments {
        if s.is_empty() {
            return Err("EMPTY_SEGMENT");
        }
        if s == "." || s == ".." {
            return Err("DOT_SEGMENT");
        }
        if s.len() > 64 {
            return Err("SEGMENT_TOO_LONG");
        }
        if !s
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
        {
            return Err("CHARACTER");
        }
        if s.starts_with('-') {
            return Err("LEADING_HYPHEN");
        }
        if s.ends_with('.') {
            return Err("TRAILING_DOT");
        }
        let stem = s.split('.').next().unwrap_or(s).to_ascii_uppercase();
        let numbered = (stem.len() == 4)
            && (stem.starts_with("COM") || stem.starts_with("LPT"))
            && stem.as_bytes()[3].is_ascii_digit();
        if RESERVED.contains(&stem.as_str()) || numbered {
            return Err("RESERVED_NAME");
        }
    }
    Ok(())
}

/// WWIP 0.1 section 6.2 rules over the declared paths (files in order, then self and sidecars).
pub fn check_path_set(files: &[String], extra: &[&str]) -> Result<(), EvidenceError> {
    for w in files.windows(2) {
        if w[0].as_bytes() >= w[1].as_bytes() {
            return Err(e("NOT_SORTED", &w[1]));
        }
    }
    let mut all: Vec<&str> = files.iter().map(String::as_str).collect();
    all.extend_from_slice(extra);
    let mut seen = BTreeSet::new();
    for p in &all {
        if !seen.insert(*p) {
            return Err(e("DUPLICATE_PATH", *p));
        }
    }
    for (i, a) in all.iter().enumerate() {
        for b in &all[i + 1..] {
            let sa: Vec<&str> = a.split('/').collect();
            let sb: Vec<&str> = b.split('/').collect();
            for (x, y) in sa.iter().zip(sb.iter()) {
                if x != y {
                    if x.eq_ignore_ascii_case(y) {
                        return Err(e("CASE_FOLD_COLLISION", format!("{a} / {b}")));
                    }
                    break;
                }
            }
            let n = sa.len().min(sb.len());
            if sa[..n] == sb[..n] && sa.len() != sb.len() {
                return Err(e("PATH_PREFIX_CONFLICT", format!("{a} / {b}")));
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Enumeration.

fn is_package_file(rel: &str) -> bool {
    rel == MANIFEST_FILE || rel == SUMS_FILE || rel == IDENTITY_FILE
}

fn walk(root: &Path, dir: &Path, out: &mut Vec<String>) -> Result<(), EvidenceError> {
    let rd = std::fs::read_dir(dir)
        .map_err(|x| e("READ_DIR_FAILED", format!("{}: {x}", dir.display())))?;
    for entry in rd {
        let entry = entry.map_err(|x| e("READ_DIR_FAILED", x.to_string()))?;
        let path = entry.path();
        let meta = std::fs::symlink_metadata(&path).map_err(|x| e("STAT_FAILED", x.to_string()))?;
        let rel_os = path
            .strip_prefix(root)
            .map_err(|_| e("PATH_OUTSIDE_ROOT", path.display().to_string()))?;
        let rel = rel_os
            .to_str()
            .ok_or_else(|| e("PATH_NOT_UNICODE", path.display().to_string()))?
            .replace('\\', "/");
        if meta.file_type().is_symlink() {
            return Err(e("LINK_NOT_ALLOWED", rel));
        }
        if meta.is_dir() {
            walk(root, &path, out)?;
        } else if meta.is_file() {
            out.push(rel);
        } else {
            return Err(e("NOT_A_REGULAR_FILE", rel));
        }
    }
    Ok(())
}

/// All regular files under `root` except the package files, sorted by path bytes.
pub fn enumerate(root: &Path) -> Result<Vec<String>, EvidenceError> {
    let mut out = Vec::new();
    walk(root, root, &mut out)?;
    out.retain(|p| !is_package_file(p));
    out.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    for p in &out {
        check_rel_path(p).map_err(|reason| e("INVALID_PATH", format!("{p} ({reason})")))?;
    }
    if out.is_empty() {
        return Err(e("FILES_EMPTY", root.display().to_string()));
    }
    if out.len() > MAX_FILES {
        return Err(e("TOO_MANY_FILES", out.len().to_string()));
    }
    Ok(out)
}

fn file_path(root: &Path, rel: &str) -> PathBuf {
    rel.split('/')
        .fold(root.to_path_buf(), |acc, s| acc.join(s))
}

// ---------------------------------------------------------------------------------------------
// Building.

/// A built package: the manifest value, its identity, and the two derived texts.
#[derive(Debug, Clone)]
pub struct Package {
    pub manifest: Value,
    pub identity: String,
    pub manifest_text: String,
    pub sums_text: String,
    pub identity_text: String,
}

pub fn build(root: &Path, kind: &str, id: &str) -> Result<Package, EvidenceError> {
    if !SUBJECT_KINDS.contains(&kind) {
        return Err(e("INVALID_KIND", kind));
    }
    if !is_id(id) {
        return Err(e("INVALID_ID", id));
    }
    let files = enumerate(root)?;
    let sidecars = [IDENTITY_FILE, SUMS_FILE];
    let mut extra = vec![MANIFEST_FILE];
    extra.extend_from_slice(&sidecars);
    check_path_set(&files, &extra)?;
    let mut entries = Vec::with_capacity(files.len());
    let mut sums = String::new();
    for rel in &files {
        let bytes = std::fs::read(file_path(root, rel))
            .map_err(|x| e("READ_FAILED", format!("{rel}: {x}")))?;
        let digest = sha512_hex(&bytes);
        sums.push_str(&format!("{digest}  {rel}\n"));
        entries.push(Value::obj([
            ("path", Value::str(rel)),
            ("bytes", Value::str(bytes.len().to_string())),
            ("sha512", Value::str(digest)),
        ]));
    }
    let manifest = Value::obj([
        ("type", Value::str(MANIFEST_TYPE)),
        ("manifestVersion", Value::str(MANIFEST_VERSION)),
        (
            "subject",
            Value::obj([("kind", Value::str(kind)), ("id", Value::str(id))]),
        ),
        ("files", Value::Array(entries)),
        ("selfPath", Value::str(MANIFEST_FILE)),
        ("sidecarPaths", Value::str_array(sidecars)),
    ]);
    let identity = l1_digest(Tag::WwipManifest, &manifest)
        .map_err(|x| e("CANONICALIZATION", x.to_string()))?;
    let manifest_text = format!(
        "{}\n",
        canonicalize(&manifest).map_err(|x| e("CANONICALIZATION", x.to_string()))?
    );
    let identity_text = format!("{identity}  {MANIFEST_FILE}\n");
    Ok(Package {
        manifest,
        identity,
        manifest_text,
        sums_text: sums,
        identity_text,
    })
}

/// Write the three package files into `root`.
pub fn write(root: &Path, pkg: &Package) -> Result<(), EvidenceError> {
    for (name, text) in [
        (MANIFEST_FILE, &pkg.manifest_text),
        (SUMS_FILE, &pkg.sums_text),
        (IDENTITY_FILE, &pkg.identity_text),
    ] {
        std::fs::write(root.join(name), text.as_bytes())
            .map_err(|x| e("WRITE_FAILED", format!("{name}: {x}")))?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Checking.

/// One discrepancy found by `check`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub code: &'static str,
    pub path: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckReport {
    /// The recomputed manifest identity (`None` if the manifest could not be read).
    pub identity: Option<String>,
    pub files_checked: usize,
    /// (path, artifact identity) of every research artifact found in the package.
    pub artifacts: Vec<(String, String)>,
    pub findings: Vec<Finding>,
}

impl CheckReport {
    pub fn passed(&self) -> bool {
        self.identity.is_some() && self.findings.is_empty()
    }
}

fn f(code: &'static str, path: &str) -> Finding {
    Finding {
        code,
        path: path.to_string(),
    }
}

fn closed_keys(v: &Value, allowed: &[&str], required: &[&str]) -> bool {
    match v.as_object() {
        Some(m) => {
            m.iter().all(|(k, _)| allowed.contains(&k.as_str()))
                && required.iter().all(|r| v.get(r).is_some())
        }
        None => false,
    }
}

/// Parse the manifest subset the lab writes; returns the declared (path, bytes, sha512) entries.
fn read_manifest(v: &Value) -> Result<Vec<(String, u64, String)>, &'static str> {
    let root_keys = [
        "type",
        "manifestVersion",
        "subject",
        "files",
        "selfPath",
        "sidecarPaths",
    ];
    if !closed_keys(v, &root_keys, &root_keys[..4]) {
        return Err("MANIFEST_SHAPE");
    }
    if v.get("type").and_then(Value::as_str) != Some(MANIFEST_TYPE)
        || v.get("manifestVersion").and_then(Value::as_str) != Some(MANIFEST_VERSION)
    {
        return Err("MANIFEST_TYPE_OR_VERSION");
    }
    let subject = v.get("subject").ok_or("MANIFEST_SHAPE")?;
    if !closed_keys(subject, &["kind", "id"], &["kind", "id"])
        || !subject
            .get("kind")
            .and_then(Value::as_str)
            .is_some_and(|k| SUBJECT_KINDS.contains(&k))
        || !subject.get("id").and_then(Value::as_str).is_some_and(is_id)
    {
        return Err("MANIFEST_SUBJECT");
    }
    let files = v
        .get("files")
        .and_then(Value::as_array)
        .ok_or("MANIFEST_FILES")?;
    if files.is_empty() || files.len() > MAX_FILES {
        return Err("MANIFEST_FILES");
    }
    let mut out = Vec::with_capacity(files.len());
    for entry in files {
        if !closed_keys(
            entry,
            &["path", "bytes", "sha512", "sha256"],
            &["path", "bytes", "sha512"],
        ) {
            return Err("MANIFEST_ENTRY");
        }
        let path = entry
            .get("path")
            .and_then(Value::as_str)
            .ok_or("MANIFEST_ENTRY")?;
        check_rel_path(path).map_err(|_| "MANIFEST_PATH")?;
        let bytes_text = entry
            .get("bytes")
            .and_then(Value::as_str)
            .ok_or("MANIFEST_ENTRY")?;
        let canonical_decimal = bytes_text == "0"
            || (!bytes_text.starts_with('0') && bytes_text.bytes().all(|c| c.is_ascii_digit()));
        let bytes = bytes_text
            .parse::<u64>()
            .ok()
            .filter(|_| canonical_decimal)
            .ok_or("MANIFEST_BYTES")?;
        let sha = entry
            .get("sha512")
            .and_then(Value::as_str)
            .filter(|s| is_hex512(s))
            .ok_or("MANIFEST_SHA512")?;
        out.push((path.to_string(), bytes, sha.to_string()));
    }
    Ok(out)
}

/// The lab's consistency check of a package directory (see the module documentation).
pub fn check(root: &Path) -> Result<CheckReport, EvidenceError> {
    let mut findings = Vec::new();
    let manifest_bytes = std::fs::read(root.join(MANIFEST_FILE))
        .map_err(|x| e("MANIFEST_UNREADABLE", x.to_string()))?;
    let manifest = match admit_default(&manifest_bytes) {
        Ok(v) => v,
        Err(_) => {
            findings.push(f("MANIFEST_NOT_ADMITTED", MANIFEST_FILE));
            return Ok(CheckReport {
                identity: None,
                files_checked: 0,
                artifacts: vec![],
                findings,
            });
        }
    };
    let declared = match read_manifest(&manifest) {
        Ok(d) => d,
        Err(code) => {
            findings.push(f(code, MANIFEST_FILE));
            return Ok(CheckReport {
                identity: None,
                files_checked: 0,
                artifacts: vec![],
                findings,
            });
        }
    };
    let identity = l1_digest(Tag::WwipManifest, &manifest)
        .map_err(|x| e("CANONICALIZATION", x.to_string()))?;
    match std::fs::read(root.join(IDENTITY_FILE)) {
        Ok(text) if text == format!("{identity}  {MANIFEST_FILE}\n").as_bytes() => {}
        Ok(_) => findings.push(f("IDENTITY_MISMATCH", IDENTITY_FILE)),
        Err(_) => findings.push(f("IDENTITY_FILE_MISSING", IDENTITY_FILE)),
    }
    let mut expected_sums = String::new();
    let mut artifacts = Vec::new();
    let declared_paths: Vec<String> = declared.iter().map(|(p, _, _)| p.clone()).collect();
    if let Err(x) = check_path_set(&declared_paths, &[MANIFEST_FILE, IDENTITY_FILE, SUMS_FILE]) {
        findings.push(f(x.code, MANIFEST_FILE));
    }
    for (path, bytes, sha) in &declared {
        expected_sums.push_str(&format!("{sha}  {path}\n"));
        let full = file_path(root, path);
        match std::fs::symlink_metadata(&full) {
            Ok(m) if m.file_type().is_symlink() => {
                findings.push(f("LINK_NOT_ALLOWED", path));
                continue;
            }
            Ok(m) if m.is_file() => {}
            _ => {
                findings.push(f("MISSING_FILE", path));
                continue;
            }
        }
        let content = std::fs::read(&full).map_err(|x| e("READ_FAILED", format!("{path}: {x}")))?;
        if content.len() as u64 != *bytes {
            findings.push(f("SIZE_MISMATCH", path));
        }
        if sha512_hex(&content) != *sha {
            findings.push(f("DIGEST_MISMATCH", path));
        }
        if path.ends_with(".json")
            && let Ok(v) = admit_default(&content)
            && v.get("type").and_then(Value::as_str) == Some(ARTIFACT_TYPE)
        {
            match verify_artifact(&v) {
                Ok(r) => artifacts.push((path.clone(), r.identity)),
                Err(_) => findings.push(f("ARTIFACT_NOT_VERIFIED", path)),
            }
        }
    }
    match std::fs::read(root.join(SUMS_FILE)) {
        Ok(text) if text == expected_sums.as_bytes() => {}
        Ok(_) => findings.push(f("SUMS_MISMATCH", SUMS_FILE)),
        Err(_) => findings.push(f("SUMS_FILE_MISSING", SUMS_FILE)),
    }
    let present = enumerate(root).unwrap_or_default();
    let declared_set: BTreeSet<&str> = declared.iter().map(|(p, _, _)| p.as_str()).collect();
    for p in &present {
        if !declared_set.contains(p.as_str()) {
            findings.push(f("EXTRA_FILE", p));
        }
    }
    Ok(CheckReport {
        identity: Some(identity),
        files_checked: declared.len(),
        artifacts,
        findings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rel_path_grammar() {
        for ok in ["a.json", "ql01/run-1/result.json", "A_b-c.d"] {
            assert_eq!(check_rel_path(ok), Ok(()), "{ok}");
        }
        let bad = [
            ("", "EMPTY_SEGMENT"),
            ("a//b", "EMPTY_SEGMENT"),
            ("a/../b", "DOT_SEGMENT"),
            ("-a", "LEADING_HYPHEN"),
            ("a.", "TRAILING_DOT"),
            ("a b", "CHARACTER"),
            ("a\\b", "CHARACTER"),
            ("con.txt", "RESERVED_NAME"),
            ("x/LPT1", "RESERVED_NAME"),
        ];
        for (p, reason) in bad {
            assert_eq!(check_rel_path(p), Err(reason), "{p}");
        }
        assert_eq!(check_rel_path(&"a".repeat(65)), Err("SEGMENT_TOO_LONG"));
    }

    #[test]
    fn path_set_rules() {
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert!(check_path_set(&s(&["a", "b"]), &[]).is_ok());
        assert_eq!(
            check_path_set(&s(&["b", "a"]), &[]).err().map(|x| x.code),
            Some("NOT_SORTED")
        );
        assert_eq!(
            check_path_set(&s(&["A.txt", "a.txt"]), &[])
                .err()
                .map(|x| x.code),
            Some("CASE_FOLD_COLLISION")
        );
        assert_eq!(
            check_path_set(&s(&["Docs/x", "docs/y"]), &[])
                .err()
                .map(|x| x.code),
            Some("CASE_FOLD_COLLISION")
        );
        assert_eq!(
            check_path_set(&s(&["a", "a/b"]), &[]).err().map(|x| x.code),
            Some("PATH_PREFIX_CONFLICT")
        );
        assert_eq!(
            check_path_set(&s(&["a"]), &["a"]).err().map(|x| x.code),
            Some("DUPLICATE_PATH")
        );
    }
}
