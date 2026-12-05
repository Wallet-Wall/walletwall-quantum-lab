//! The research artifact contract, version 0.1.
//!
//! Normative schema: `schemas/artifact-0.1.schema.json`. This module enforces the same rules,
//! plus two that JSON Schema alone cannot express identically in every validator: every member
//! name and string is printable ASCII (U+0020..U+007E), and the commitments must recompute.
//! The Python package enforces the same contract (`walletwall_quantum.artifact`); the fixture
//! corpus in `tests/vectors/artifacts/` is run through both.

use crate::digest::{Tag, is_hex512, l1_digest};
use crate::json::{Value, push_token};

pub const ARTIFACT_TYPE: &str = "walletwall.quantum-lab.artifact";
pub const ARTIFACT_VERSION: &str = "0.1";
pub const KINDS: [&str; 5] = [
    "SIMULATION_RESULT",
    "RESOURCE_ESTIMATE",
    "BENCHMARK_RAW",
    "BENCHMARK_SUMMARY",
    "TEST_FIXTURE",
];
pub const CAPABILITIES: [&str; 4] = ["QL-01", "QL-02", "QL-03", "QL-04"];
pub const LANGUAGES: [&str; 2] = ["rust", "python"];
pub const ECOSYSTEMS: [&str; 4] = ["crates.io", "PyPI", "toolchain", "system"];

const ROOT_MEMBERS: [&str; 12] = [
    "type",
    "artifactVersion",
    "kind",
    "experiment",
    "provenance",
    "inputs",
    "assumptions",
    "results",
    "commitments",
    "verification",
    "limitations",
    "nonClaims",
];

/// Contract violation codes (shared with the Python implementation).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ArtifactCode {
    NotAnObject,
    WrongType,
    UnsupportedVersion,
    NonAsciiText,
    UnknownMember,
    MissingMember,
    WrongJsonType,
    InvalidValue,
    EmptyList,
    CommitmentMismatch,
    Canonicalization,
}

impl ArtifactCode {
    pub fn as_str(self) -> &'static str {
        match self {
            ArtifactCode::NotAnObject => "NOT_AN_OBJECT",
            ArtifactCode::WrongType => "WRONG_TYPE",
            ArtifactCode::UnsupportedVersion => "UNSUPPORTED_VERSION",
            ArtifactCode::NonAsciiText => "NON_ASCII_TEXT",
            ArtifactCode::UnknownMember => "UNKNOWN_MEMBER",
            ArtifactCode::MissingMember => "MISSING_MEMBER",
            ArtifactCode::WrongJsonType => "WRONG_JSON_TYPE",
            ArtifactCode::InvalidValue => "INVALID_VALUE",
            ArtifactCode::EmptyList => "EMPTY_LIST",
            ArtifactCode::CommitmentMismatch => "COMMITMENT_MISMATCH",
            ArtifactCode::Canonicalization => "CANONICALIZATION",
        }
    }

    /// The verification stage a code belongs to (compared across languages).
    pub fn stage(self) -> &'static str {
        match self {
            ArtifactCode::CommitmentMismatch => "commitment",
            ArtifactCode::Canonicalization => "canonicalization",
            _ => "schema",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactError {
    pub code: ArtifactCode,
    pub pointer: String,
}

impl std::fmt::Display for ArtifactError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} at {}",
            self.code.as_str(),
            self.pointer.escape_debug()
        )
    }
}

impl std::error::Error for ArtifactError {}

fn err(code: ArtifactCode, pointer: &str) -> ArtifactError {
    ArtifactError {
        code,
        pointer: pointer.to_string(),
    }
}

fn canon_err(pointer: &'static str) -> impl Fn(crate::jcs::CanonError) -> ArtifactError {
    move |_| err(ArtifactCode::Canonicalization, pointer)
}

fn join(base: &str, token: &str) -> String {
    let mut p = base.to_string();
    push_token(&mut p, token);
    p
}

// ---------------------------------------------------------------------------------------------
// Grammars (each mirrors a pattern in the JSON Schema).

/// `[a-z0-9][a-z0-9._-]{2,127}` (the WWIP `Id` grammar)
pub fn is_id(s: &str) -> bool {
    let b = s.as_bytes();
    (3..=128).contains(&b.len())
        && matches!(b[0], b'a'..=b'z' | b'0'..=b'9')
        && b[1..]
            .iter()
            .all(|c| matches!(c, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
}

/// 1 to 4096 printable ASCII characters.
pub fn is_text(s: &str) -> bool {
    (1..=4096).contains(&s.len()) && is_printable_ascii(s)
}

/// 1 to 128 printable ASCII characters.
pub fn is_short_text(s: &str) -> bool {
    (1..=128).contains(&s.len()) && is_printable_ascii(s)
}

/// `[0-9A-Za-z.+-]{1,64}`
pub fn is_version_text(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'+' | b'-'))
}

/// `unknown`, or a git object id of 40 or 64 lower-case hex characters.
pub fn is_commit(s: &str) -> bool {
    s == "unknown"
        || ((s.len() == 40 || s.len() == 64)
            && s.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')))
}

/// `YYYY-MM-DDTHH:MM:SSZ` with month 01-12, day 01-31, hour 00-23, minute and second 00-59.
pub fn is_rfc3339_utc(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 20
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
        || b[19] != b'Z'
    {
        return false;
    }
    let digits = [0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18];
    if !digits.iter().all(|&i| b[i].is_ascii_digit()) {
        return false;
    }
    let n = |i: usize| u32::from(b[i] - b'0') * 10 + u32::from(b[i + 1] - b'0');
    (1..=12).contains(&n(5))
        && (1..=31).contains(&n(8))
        && n(11) <= 23
        && n(14) <= 59
        && n(17) <= 59
}

/// `[A-Z][A-Z0-9-]{0,31}`
pub fn is_assumption_id(s: &str) -> bool {
    let b = s.as_bytes();
    (1..=32).contains(&b.len())
        && b[0].is_ascii_uppercase()
        && b[1..]
            .iter()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || *c == b'-')
}

/// `[A-Za-z0-9._-]{1,64}`
pub fn is_env_key(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

pub fn is_printable_ascii(s: &str) -> bool {
    s.bytes().all(|c| (0x20..=0x7e).contains(&c))
}

// ---------------------------------------------------------------------------------------------
// Validation helpers. Order: unknown members (document order), then missing members (schema
// order), then each member's type and value in schema order.

fn closed<'a>(
    v: &'a Value,
    ptr: &str,
    members: &[&str],
) -> Result<&'a [(String, Value)], ArtifactError> {
    let obj = v
        .as_object()
        .ok_or_else(|| err(ArtifactCode::WrongJsonType, ptr))?;
    for (k, _) in obj {
        if !members.contains(&k.as_str()) {
            return Err(err(ArtifactCode::UnknownMember, &join(ptr, k)));
        }
    }
    for m in members {
        if v.get(m).is_none() {
            return Err(err(ArtifactCode::MissingMember, &join(ptr, m)));
        }
    }
    Ok(obj)
}

fn member<'a>(v: &'a Value, ptr: &str, name: &str) -> Result<&'a Value, ArtifactError> {
    v.get(name)
        .ok_or_else(|| err(ArtifactCode::MissingMember, &join(ptr, name)))
}

fn string_with(
    v: &Value,
    ptr: &str,
    name: &str,
    ok: fn(&str) -> bool,
) -> Result<(), ArtifactError> {
    let p = join(ptr, name);
    let s = member(v, ptr, name)?
        .as_str()
        .ok_or_else(|| err(ArtifactCode::WrongJsonType, &p))?;
    if ok(s) {
        Ok(())
    } else {
        Err(err(ArtifactCode::InvalidValue, &p))
    }
}

fn string_in(v: &Value, ptr: &str, name: &str, allowed: &[&str]) -> Result<(), ArtifactError> {
    let p = join(ptr, name);
    let s = member(v, ptr, name)?
        .as_str()
        .ok_or_else(|| err(ArtifactCode::WrongJsonType, &p))?;
    if allowed.contains(&s) {
        Ok(())
    } else {
        Err(err(ArtifactCode::InvalidValue, &p))
    }
}

fn boolean(v: &Value, ptr: &str, name: &str) -> Result<(), ArtifactError> {
    let p = join(ptr, name);
    member(v, ptr, name)?
        .as_bool()
        .map(|_| ())
        .ok_or_else(|| err(ArtifactCode::WrongJsonType, &p))
}

fn object_member<'a>(
    v: &'a Value,
    ptr: &str,
    name: &str,
    members: &[&str],
) -> Result<&'a Value, ArtifactError> {
    let m = member(v, ptr, name)?;
    closed(m, &join(ptr, name), members)?;
    Ok(m)
}

fn array_member<'a>(
    v: &'a Value,
    ptr: &str,
    name: &str,
    non_empty: bool,
) -> Result<&'a [Value], ArtifactError> {
    let p = join(ptr, name);
    let items = member(v, ptr, name)?
        .as_array()
        .ok_or_else(|| err(ArtifactCode::WrongJsonType, &p))?;
    if non_empty && items.is_empty() {
        return Err(err(ArtifactCode::EmptyList, &p));
    }
    Ok(items)
}

fn text_list(v: &Value, ptr: &str, name: &str) -> Result<(), ArtifactError> {
    let p = join(ptr, name);
    for (i, item) in array_member(v, ptr, name, true)?.iter().enumerate() {
        let ip = join(&p, &i.to_string());
        let s = item
            .as_str()
            .ok_or_else(|| err(ArtifactCode::WrongJsonType, &ip))?;
        if !is_text(s) {
            return Err(err(ArtifactCode::InvalidValue, &ip));
        }
    }
    Ok(())
}

fn check_ascii(v: &Value, ptr: &mut String) -> Result<(), ArtifactError> {
    match v {
        Value::String(s) if !is_printable_ascii(s) => Err(err(ArtifactCode::NonAsciiText, ptr)),
        Value::Array(items) => {
            for (i, item) in items.iter().enumerate() {
                let len = ptr.len();
                push_token(ptr, &i.to_string());
                check_ascii(item, ptr)?;
                ptr.truncate(len);
            }
            Ok(())
        }
        Value::Object(members) => {
            for (k, item) in members {
                let len = ptr.len();
                push_token(ptr, k);
                if !is_printable_ascii(k) {
                    return Err(err(ArtifactCode::NonAsciiText, ptr));
                }
                check_ascii(item, ptr)?;
                ptr.truncate(len);
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Check the closed envelope schema and every grammar. Does not recompute commitments.
pub fn validate_artifact(v: &Value) -> Result<(), ArtifactError> {
    if v.as_object().is_none() {
        return Err(err(ArtifactCode::NotAnObject, ""));
    }
    if v.get("type").and_then(Value::as_str) != Some(ARTIFACT_TYPE) {
        return Err(err(ArtifactCode::WrongType, "/type"));
    }
    if v.get("artifactVersion").and_then(Value::as_str) != Some(ARTIFACT_VERSION) {
        return Err(err(ArtifactCode::UnsupportedVersion, "/artifactVersion"));
    }
    check_ascii(v, &mut String::new())?;
    closed(v, "", &ROOT_MEMBERS)?;
    string_in(v, "", "kind", &KINDS)?;

    let exp = object_member(v, "", "experiment", &["id", "capability", "title", "runId"])?;
    string_with(exp, "/experiment", "id", is_id)?;
    string_in(exp, "/experiment", "capability", &CAPABILITIES)?;
    string_with(exp, "/experiment", "title", is_text)?;
    string_with(exp, "/experiment", "runId", is_id)?;

    let prov = object_member(
        v,
        "",
        "provenance",
        &[
            "producer",
            "sourceRevision",
            "dependencies",
            "environment",
            "recordedAt",
        ],
    )?;
    let producer = object_member(
        prov,
        "/provenance",
        "producer",
        &["name", "version", "language"],
    )?;
    string_with(producer, "/provenance/producer", "name", is_id)?;
    string_with(producer, "/provenance/producer", "version", is_version_text)?;
    string_in(producer, "/provenance/producer", "language", &LANGUAGES)?;
    let rev = object_member(
        prov,
        "/provenance",
        "sourceRevision",
        &["vcs", "commit", "dirty"],
    )?;
    string_in(rev, "/provenance/sourceRevision", "vcs", &["git"])?;
    string_with(rev, "/provenance/sourceRevision", "commit", is_commit)?;
    boolean(rev, "/provenance/sourceRevision", "dirty")?;
    for (i, dep) in array_member(prov, "/provenance", "dependencies", false)?
        .iter()
        .enumerate()
    {
        let p = format!("/provenance/dependencies/{i}");
        closed(dep, &p, &["ecosystem", "name", "version"])?;
        string_in(dep, &p, "ecosystem", &ECOSYSTEMS)?;
        string_with(dep, &p, "name", is_short_text)?;
        string_with(dep, &p, "version", is_short_text)?;
    }
    let env = member(prov, "/provenance", "environment")?;
    let env_members = env
        .as_object()
        .ok_or_else(|| err(ArtifactCode::WrongJsonType, "/provenance/environment"))?;
    for (k, val) in env_members {
        let p = join("/provenance/environment", k);
        if !is_env_key(k) {
            return Err(err(ArtifactCode::InvalidValue, &p));
        }
        let s = val
            .as_str()
            .ok_or_else(|| err(ArtifactCode::WrongJsonType, &p))?;
        if !is_text(s) {
            return Err(err(ArtifactCode::InvalidValue, &p));
        }
    }
    match member(prov, "/provenance", "recordedAt")? {
        Value::Null => {}
        Value::String(s) if is_rfc3339_utc(s) => {}
        Value::String(_) => return Err(err(ArtifactCode::InvalidValue, "/provenance/recordedAt")),
        _ => return Err(err(ArtifactCode::WrongJsonType, "/provenance/recordedAt")),
    }

    if member(v, "", "inputs")?.as_object().is_none() {
        return Err(err(ArtifactCode::WrongJsonType, "/inputs"));
    }
    for (i, a) in array_member(v, "", "assumptions", true)?.iter().enumerate() {
        let p = format!("/assumptions/{i}");
        closed(a, &p, &["id", "statement", "source"])?;
        string_with(a, &p, "id", is_assumption_id)?;
        string_with(a, &p, "statement", is_text)?;
        string_with(a, &p, "source", is_text)?;
    }
    if member(v, "", "results")?.as_object().is_none() {
        return Err(err(ArtifactCode::WrongJsonType, "/results"));
    }
    let com = object_member(
        v,
        "",
        "commitments",
        &["digestAlgorithm", "canonicalization", "inputs", "results"],
    )?;
    string_in(com, "/commitments", "digestAlgorithm", &["SHA-512"])?;
    string_in(com, "/commitments", "canonicalization", &["RFC8785"])?;
    string_with(com, "/commitments", "inputs", is_hex512)?;
    string_with(com, "/commitments", "results", is_hex512)?;
    let ver = object_member(
        v,
        "",
        "verification",
        &["deterministic", "procedure", "reproduce"],
    )?;
    boolean(ver, "/verification", "deterministic")?;
    string_with(ver, "/verification", "procedure", is_text)?;
    string_with(ver, "/verification", "reproduce", is_text)?;
    text_list(v, "", "limitations")?;
    text_list(v, "", "nonClaims")?;
    Ok(())
}

/// What a successful verification establishes: the commitments recompute, and the artifact's
/// identity is this L1 digest. Integrity relative to a trusted copy of `identity` only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactReport {
    pub identity: String,
    pub inputs_commitment: String,
    pub results_commitment: String,
}

/// Validate, recompute both commitments and compute the artifact identity.
pub fn verify_artifact(v: &Value) -> Result<ArtifactReport, ArtifactError> {
    validate_artifact(v)?;
    let inputs = member(v, "", "inputs")?;
    let results = member(v, "", "results")?;
    let ic = l1_digest(Tag::LabInputs, inputs).map_err(canon_err("/inputs"))?;
    let rc = l1_digest(Tag::LabResults, results).map_err(canon_err("/results"))?;
    let com = member(v, "", "commitments")?;
    if com.get("inputs").and_then(Value::as_str) != Some(ic.as_str()) {
        return Err(err(ArtifactCode::CommitmentMismatch, "/commitments/inputs"));
    }
    if com.get("results").and_then(Value::as_str) != Some(rc.as_str()) {
        return Err(err(
            ArtifactCode::CommitmentMismatch,
            "/commitments/results",
        ));
    }
    let identity = l1_digest(Tag::LabArtifact, v).map_err(canon_err(""))?;
    Ok(ArtifactReport {
        identity,
        inputs_commitment: ic,
        results_commitment: rc,
    })
}

// ---------------------------------------------------------------------------------------------
// Building.

#[derive(Debug, Clone)]
pub struct Assumption {
    pub id: String,
    pub statement: String,
    pub source: String,
}

impl Assumption {
    pub fn new(id: &str, statement: &str, source: &str) -> Self {
        Assumption {
            id: id.to_string(),
            statement: statement.to_string(),
            source: source.to_string(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Dependency {
    pub ecosystem: String,
    pub name: String,
    pub version: String,
}

impl Dependency {
    pub fn new(ecosystem: &str, name: &str, version: &str) -> Self {
        Dependency {
            ecosystem: ecosystem.to_string(),
            name: name.to_string(),
            version: version.to_string(),
        }
    }
}

/// Everything an artifact states; `build_artifact` adds the commitments and validates.
#[derive(Debug, Clone)]
pub struct ArtifactSpec {
    pub kind: String,
    pub experiment_id: String,
    pub capability: String,
    pub title: String,
    pub run_id: String,
    pub producer_name: String,
    pub producer_version: String,
    pub language: String,
    pub source_commit: Option<String>,
    pub source_dirty: bool,
    pub dependencies: Vec<Dependency>,
    pub environment: Vec<(String, String)>,
    pub recorded_at: Option<String>,
    pub inputs: Value,
    pub assumptions: Vec<Assumption>,
    pub results: Value,
    pub deterministic: bool,
    pub procedure: String,
    pub reproduce: String,
    pub limitations: Vec<String>,
    pub non_claims: Vec<String>,
}

pub fn build_artifact(spec: &ArtifactSpec) -> Result<Value, ArtifactError> {
    let ic = l1_digest(Tag::LabInputs, &spec.inputs).map_err(canon_err("/inputs"))?;
    let rc = l1_digest(Tag::LabResults, &spec.results).map_err(canon_err("/results"))?;
    let v = Value::obj([
        ("type", Value::str(ARTIFACT_TYPE)),
        ("artifactVersion", Value::str(ARTIFACT_VERSION)),
        ("kind", Value::str(&spec.kind)),
        (
            "experiment",
            Value::obj([
                ("id", Value::str(&spec.experiment_id)),
                ("capability", Value::str(&spec.capability)),
                ("title", Value::str(&spec.title)),
                ("runId", Value::str(&spec.run_id)),
            ]),
        ),
        (
            "provenance",
            Value::obj([
                (
                    "producer",
                    Value::obj([
                        ("name", Value::str(&spec.producer_name)),
                        ("version", Value::str(&spec.producer_version)),
                        ("language", Value::str(&spec.language)),
                    ]),
                ),
                (
                    "sourceRevision",
                    Value::obj([
                        ("vcs", Value::str("git")),
                        (
                            "commit",
                            Value::str(
                                spec.source_commit
                                    .clone()
                                    .unwrap_or_else(|| "unknown".to_string()),
                            ),
                        ),
                        ("dirty", Value::Bool(spec.source_dirty)),
                    ]),
                ),
                (
                    "dependencies",
                    Value::Array(
                        spec.dependencies
                            .iter()
                            .map(|d| {
                                Value::obj([
                                    ("ecosystem", Value::str(&d.ecosystem)),
                                    ("name", Value::str(&d.name)),
                                    ("version", Value::str(&d.version)),
                                ])
                            })
                            .collect(),
                    ),
                ),
                (
                    "environment",
                    Value::obj(
                        spec.environment
                            .iter()
                            .map(|(k, v)| (k.clone(), Value::str(v))),
                    ),
                ),
                (
                    "recordedAt",
                    spec.recorded_at
                        .clone()
                        .map(Value::String)
                        .unwrap_or(Value::Null),
                ),
            ]),
        ),
        ("inputs", spec.inputs.clone()),
        (
            "assumptions",
            Value::Array(
                spec.assumptions
                    .iter()
                    .map(|a| {
                        Value::obj([
                            ("id", Value::str(&a.id)),
                            ("statement", Value::str(&a.statement)),
                            ("source", Value::str(&a.source)),
                        ])
                    })
                    .collect(),
            ),
        ),
        ("results", spec.results.clone()),
        (
            "commitments",
            Value::obj([
                ("digestAlgorithm", Value::str("SHA-512")),
                ("canonicalization", Value::str("RFC8785")),
                ("inputs", Value::str(ic)),
                ("results", Value::str(rc)),
            ]),
        ),
        (
            "verification",
            Value::obj([
                ("deterministic", Value::Bool(spec.deterministic)),
                ("procedure", Value::str(&spec.procedure)),
                ("reproduce", Value::str(&spec.reproduce)),
            ]),
        ),
        (
            "limitations",
            Value::str_array(spec.limitations.iter().cloned()),
        ),
        (
            "nonClaims",
            Value::str_array(spec.non_claims.iter().cloned()),
        ),
    ]);
    validate_artifact(&v)?;
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jcs::canonicalize;
    use crate::json::admit_default;

    pub(crate) fn sample_spec() -> ArtifactSpec {
        ArtifactSpec {
            kind: "TEST_FIXTURE".into(),
            experiment_id: "contract-selftest".into(),
            capability: "QL-02".into(),
            title: "Contract self-test".into(),
            run_id: "run-0001".into(),
            producer_name: "lab-core-tests".into(),
            producer_version: "0.1.0".into(),
            language: "rust".into(),
            source_commit: None,
            source_dirty: true,
            dependencies: vec![Dependency::new("crates.io", "sha2", "0.11.3")],
            environment: vec![("os".into(), "test".into())],
            recorded_at: None,
            inputs: Value::obj([("n", Value::str("3"))]),
            assumptions: vec![Assumption::new("A-1", "Synthetic.", "Test.")],
            results: Value::obj([("value", Value::str("0.5"))]),
            deterministic: true,
            procedure: "Recompute.".into(),
            reproduce: "cargo test".into(),
            limitations: vec!["Test only.".into()],
            non_claims: vec!["No scientific claim.".into()],
        }
    }

    #[test]
    fn built_artifact_verifies_and_round_trips() {
        let a = build_artifact(&sample_spec()).expect("built");
        let report = verify_artifact(&a).expect("verified");
        let text = canonicalize(&a).expect("canonical");
        let back = admit_default(text.as_bytes()).expect("admitted");
        assert_eq!(
            verify_artifact(&back).expect("verified").identity,
            report.identity
        );
    }

    fn mutate(f: impl FnOnce(&mut Vec<(String, Value)>)) -> Value {
        let mut a = build_artifact(&sample_spec()).expect("built");
        if let Value::Object(m) = &mut a {
            f(m);
        }
        a
    }

    fn set(m: &mut [(String, Value)], key: &str, v: Value) {
        if let Some(slot) = m.iter_mut().find(|(k, _)| k == key) {
            slot.1 = v;
        }
    }

    #[test]
    fn tampering_is_detected() {
        let a = mutate(|m| set(m, "results", Value::obj([("value", Value::str("0.6"))])));
        assert_eq!(
            verify_artifact(&a).map_err(|e| e.code),
            Err(ArtifactCode::CommitmentMismatch)
        );
        let a = mutate(|m| set(m, "inputs", Value::obj([("n", Value::str("4"))])));
        assert_eq!(
            verify_artifact(&a).map_err(|e| e.pointer),
            Err("/commitments/inputs".to_string())
        );
    }

    #[test]
    fn schema_violations_are_named() {
        let a = mutate(|m| m.push(("extra".into(), Value::Null)));
        assert_eq!(
            validate_artifact(&a).map_err(|e| e.code),
            Err(ArtifactCode::UnknownMember)
        );
        let a = mutate(|m| m.retain(|(k, _)| k != "nonClaims"));
        assert_eq!(
            validate_artifact(&a).map_err(|e| e.code),
            Err(ArtifactCode::MissingMember)
        );
        let a = mutate(|m| set(m, "kind", Value::str("OTHER")));
        assert_eq!(
            validate_artifact(&a).map_err(|e| e.code),
            Err(ArtifactCode::InvalidValue)
        );
        let a = mutate(|m| set(m, "limitations", Value::Array(vec![])));
        assert_eq!(
            validate_artifact(&a).map_err(|e| e.code),
            Err(ArtifactCode::EmptyList)
        );
        let a = mutate(|m| {
            set(
                m,
                "results",
                Value::obj([("value", Value::str("caf\u{e9}"))]),
            )
        });
        assert_eq!(
            validate_artifact(&a).map_err(|e| e.code),
            Err(ArtifactCode::NonAsciiText)
        );
        let a = mutate(|m| set(m, "artifactVersion", Value::str("0.2")));
        assert_eq!(
            validate_artifact(&a).map_err(|e| e.code),
            Err(ArtifactCode::UnsupportedVersion)
        );
    }

    #[test]
    fn grammars() {
        assert!(is_id("ql01-grover.v1") && !is_id("Ql01") && !is_id("ab"));
        assert!(is_rfc3339_utc("2026-12-05T03:04:05Z") && !is_rfc3339_utc("2026-13-05T03:04:05Z"));
        assert!(!is_rfc3339_utc("2026-12-05T24:00:00Z") && !is_rfc3339_utc("2026-12-05 03:04:05Z"));
        assert!(is_commit("unknown") && !is_commit("ABCDEF"));
        assert!(is_assumption_id("SC-1") && !is_assumption_id("sc-1"));
    }
}
