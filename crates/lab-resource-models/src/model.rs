//! QL-02 experiment: a sensitivity grid of the surface-code model over physical error rates,
//! crossing prefactors and error budgets, for one published logical estimate. Deterministic:
//! the same parameter file gives the same results commitment on every host.

use crate::surface_code::{
    DistanceRule, GUARD_RELATIVE_MARGIN, LogicalCounts, PhysicalQubit, Status, SurfaceCode,
    estimate, estimate_with, roetteler_2017_ecdlp,
};
use lab_core::artifact::{ArtifactSpec, Assumption};
use lab_core::decimal::{f, parse, u};
use lab_core::json::Value;
use lab_core::provenance::RunContext;

/// Model 0.1: the estimator's formulas, code distance from its closed-form inverse formula.
pub const MODEL_ID: &str = "surface-code-beverland2022-qre-formulas/0.1";
/// Model 0.2: the same formulas, code distance from the guarded rule, quantity kinds stated
/// explicitly. Model 0.1 stays available unchanged so that its sealed results reproduce.
pub const MODEL_ID_V02: &str = "surface-code-beverland2022-qre-formulas/0.2";

/// Which model version a parameter file selects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModelVersion {
    V01,
    V02,
}
pub const QRE_COMMIT: &str = "2f390c2873f839ed84c0072bf06e8e4c686835ad";
pub const EXPERIMENT_ID: &str = "ql02-surface-code-ecdlp-256";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParamError(pub String);

impl std::fmt::Display for ParamError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ParamError {}

fn perr(s: &str) -> ParamError {
    ParamError(s.to_string())
}

fn text<'a>(v: &'a Value, key: &str) -> Result<&'a str, ParamError> {
    v.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| ParamError(format!("PARAM_MISSING_TEXT:{key}")))
}

fn dec(v: &Value, key: &str) -> Result<f64, ParamError> {
    parse(text(v, key)?).ok_or_else(|| ParamError(format!("PARAM_NOT_DECIMAL:{key}")))
}

fn count(v: &Value, key: &str) -> Result<u64, ParamError> {
    text(v, key)?
        .parse::<u64>()
        .map_err(|_| ParamError(format!("PARAM_NOT_COUNT:{key}")))
}

fn dec_list(v: &Value, key: &str) -> Result<Vec<f64>, ParamError> {
    let arr = v
        .get(key)
        .and_then(Value::as_array)
        .ok_or_else(|| ParamError(format!("PARAM_MISSING_LIST:{key}")))?;
    if arr.is_empty() || arr.len() > 16 {
        return Err(ParamError(format!("PARAM_LIST_SIZE:{key}")));
    }
    arr.iter()
        .map(|x| {
            x.as_str()
                .and_then(parse)
                .ok_or_else(|| ParamError(format!("PARAM_NOT_DECIMAL:{key}")))
        })
        .collect()
}

/// The parsed parameter file.
#[derive(Debug, Clone)]
pub struct Params {
    pub version: ModelVersion,
    pub logical: LogicalCounts,
    pub logical_id: String,
    pub qubits: Vec<PhysicalQubit>,
    pub prefactors: Vec<f64>,
    pub budgets: Vec<f64>,
    pub threshold: f64,
    pub max_distance: u64,
}

pub fn parse_params(v: &Value) -> Result<Params, ParamError> {
    let version = match text(v, "model")? {
        MODEL_ID => ModelVersion::V01,
        MODEL_ID_V02 => ModelVersion::V02,
        _ => return Err(perr("PARAM_UNKNOWN_MODEL")),
    };
    let le = v
        .get("logicalEstimate")
        .ok_or_else(|| perr("PARAM_MISSING:logicalEstimate"))?;
    let logical_id = text(le, "id")?.to_string();
    let logical = match logical_id.as_str() {
        "roetteler2017-ecdlp" => roetteler_2017_ecdlp(count(le, "curveBits")?)
            .map_err(|e| ParamError(e.0.to_string()))?,
        _ => return Err(perr("PARAM_UNKNOWN_LOGICAL_ESTIMATE")),
    };
    let qs = v
        .get("physicalQubits")
        .and_then(Value::as_array)
        .ok_or_else(|| perr("PARAM_MISSING_LIST:physicalQubits"))?;
    if qs.is_empty() || qs.len() > 16 {
        return Err(perr("PARAM_LIST_SIZE:physicalQubits"));
    }
    let mut qubits = Vec::new();
    for q in qs {
        qubits.push(PhysicalQubit {
            name: text(q, "name")?.to_string(),
            clifford_error_rate: dec(q, "cliffordErrorRate")?,
            two_qubit_gate_ns: count(q, "twoQubitGateNs")?,
            measurement_ns: count(q, "measurementNs")?,
        });
    }
    Ok(Params {
        version,
        logical,
        logical_id,
        qubits,
        prefactors: dec_list(v, "crossingPrefactors")?,
        budgets: dec_list(v, "totalErrorBudgets")?,
        threshold: dec(v, "threshold")?,
        max_distance: count(v, "maxCodeDistance")?,
    })
}

fn days(ns: u128) -> f64 {
    ns as f64 / 1e9 / 86_400.0
}

/// Run the grid of the parameter file's model version; returns the `results` object.
pub fn run_grid(p: &Params) -> Result<Value, ParamError> {
    match p.version {
        ModelVersion::V01 => run_grid_v01(p),
        ModelVersion::V02 => run_grid_v02(p),
    }
}

fn logical_estimate_value(p: &Params) -> Value {
    Value::obj([
        ("id", Value::str(&p.logical_id)),
        ("logicalQubits", Value::str(u(p.logical.qubits))),
        ("toffoliCount", Value::str(u(p.logical.ccz_count))),
        ("tCount", Value::str(u(p.logical.t_count))),
        (
            "measurementCount",
            Value::str(u(p.logical.measurement_count)),
        ),
        ("rotationCount", Value::str(u(p.logical.rotation_count))),
    ])
}

fn opt(ok: bool, text: String) -> Value {
    if ok { Value::str(text) } else { Value::Null }
}

/// Model 0.2 grid: guarded distance, the formula's value recorded beside it, quantity kinds.
fn run_grid_v02(p: &Params) -> Result<Value, ParamError> {
    let mut rows = Vec::new();
    for q in &p.qubits {
        for &a in &p.prefactors {
            for &eps in &p.budgets {
                let code = SurfaceCode {
                    crossing_prefactor: a,
                    threshold: p.threshold,
                    max_distance: p.max_distance,
                };
                let e = estimate_with(&p.logical, q, &code, eps, DistanceRule::Guarded)
                    .map_err(|e| ParamError(e.0.to_string()))?;
                let ok = e.status != Status::AboveThreshold;
                let margin_met = ok
                    && e.achieved_logical_error_rate
                        <= e.required_logical_error_rate * (1.0 - GUARD_RELATIVE_MARGIN);
                rows.push(Value::obj([
                    ("physicalQubit", Value::str(&q.name)),
                    ("cliffordErrorRate", Value::str(f(q.clifford_error_rate))),
                    ("twoQubitGateNs", Value::str(u(q.two_qubit_gate_ns))),
                    ("measurementNs", Value::str(u(q.measurement_ns))),
                    ("crossingPrefactor", Value::str(f(a))),
                    ("totalErrorBudget", Value::str(f(eps))),
                    ("status", Value::str(e.status.as_str())),
                    ("layoutLogicalQubits", Value::str(u(e.layout_qubits))),
                    ("logicalCycles", Value::str(u(e.logical_cycles))),
                    ("magicStatesRequired", Value::str(u(e.magic_states))),
                    (
                        "requiredLogicalErrorRatePerQubitCycle",
                        Value::str(f(e.required_logical_error_rate)),
                    ),
                    ("estimatorFormulaDistance", opt(ok, u(e.formula_distance))),
                    ("codeDistance", opt(ok, u(e.code_distance))),
                    (
                        "achievedLogicalErrorRatePerQubitCycle",
                        opt(ok, f(e.achieved_logical_error_rate)),
                    ),
                    ("budgetMetWithGuardMargin", Value::Bool(margin_met)),
                    (
                        "physicalQubitsAlgorithmPatchesOnly",
                        opt(ok, u(e.physical_qubits_excluding_factories)),
                    ),
                    ("logicalCycleNs", opt(ok, u(e.logical_cycle_ns))),
                    (
                        "modelRuntimeDays",
                        opt(ok, f(days(e.runtime_lower_bound_ns))),
                    ),
                ]));
            }
        }
    }
    Ok(Value::obj([
        ("logicalEstimate", logical_estimate_value(p)),
        (
            "distanceRule",
            Value::str(
                "Smallest odd d with a (p/p*)^((d+1)/2) <= required x (1 - 1e-9), evaluated in f64, starting from the estimator's closed-form formula; the formula's value is recorded as estimatorFormulaDistance. At an exact boundary the rule selects the next odd distance (conservative).",
            ),
        ),
        (
            "quantityKinds",
            Value::obj([
                (
                    "logicalQubits",
                    Value::str(
                        "ALGORITHMIC_UPPER_BOUND: the source states at most this many logical qubits for its circuits.",
                    ),
                ),
                (
                    "toffoliCount",
                    Value::str(
                        "ALGORITHMIC_UPPER_BOUND: the source states at most this many Toffoli gates for its circuits.",
                    ),
                ),
                (
                    "codeDistance",
                    Value::str(
                        "CONDITIONAL_MODEL_OUTPUT: valid only under the stated code, layout, error budget and physical parameters.",
                    ),
                ),
                (
                    "physicalQubitsAlgorithmPatchesOnly",
                    Value::str(
                        "CONDITIONAL_MODEL_OUTPUT and WITHIN_MODEL_LOWER_BOUND: magic-state factory qubits are excluded, so the model's total would be higher for these logical counts.",
                    ),
                ),
                (
                    "modelRuntimeDays",
                    Value::str(
                        "CONDITIONAL_MODEL_OUTPUT and WITHIN_MODEL_LOWER_BOUND: logical depth x logical cycle time, with factory throughput, decoding and control latency excluded. It is not a lower bound on the runtime of any real attack, because the logical counts are 2017 upper bounds and other algorithms, codes and hardware give different values.",
                    ),
                ),
            ]),
        ),
        ("rows", Value::Array(rows)),
    ]))
}

/// Model 0.1 grid (unchanged; its sealed results must keep reproducing).
fn run_grid_v01(p: &Params) -> Result<Value, ParamError> {
    let mut rows = Vec::new();
    for q in &p.qubits {
        for &a in &p.prefactors {
            for &eps in &p.budgets {
                let code = SurfaceCode {
                    crossing_prefactor: a,
                    threshold: p.threshold,
                    max_distance: p.max_distance,
                };
                let e =
                    estimate(&p.logical, q, &code, eps).map_err(|e| ParamError(e.0.to_string()))?;
                let ok = e.status != Status::AboveThreshold;
                rows.push(Value::obj([
                    ("physicalQubit", Value::str(&q.name)),
                    ("cliffordErrorRate", Value::str(f(q.clifford_error_rate))),
                    ("crossingPrefactor", Value::str(f(a))),
                    ("totalErrorBudget", Value::str(f(eps))),
                    ("status", Value::str(e.status.as_str())),
                    ("layoutLogicalQubits", Value::str(u(e.layout_qubits))),
                    ("logicalCycles", Value::str(u(e.logical_cycles))),
                    ("magicStatesRequired", Value::str(u(e.magic_states))),
                    (
                        "requiredLogicalErrorRatePerQubitCycle",
                        Value::str(f(e.required_logical_error_rate)),
                    ),
                    (
                        "codeDistance",
                        if ok {
                            Value::str(u(e.code_distance))
                        } else {
                            Value::Null
                        },
                    ),
                    (
                        "achievedLogicalErrorRatePerQubitCycle",
                        if ok {
                            Value::str(f(e.achieved_logical_error_rate))
                        } else {
                            Value::Null
                        },
                    ),
                    (
                        "physicalQubitsExcludingFactories",
                        if ok {
                            Value::str(u(e.physical_qubits_excluding_factories))
                        } else {
                            Value::Null
                        },
                    ),
                    (
                        "logicalCycleNs",
                        if ok {
                            Value::str(u(e.logical_cycle_ns))
                        } else {
                            Value::Null
                        },
                    ),
                    (
                        "runtimeLowerBoundDays",
                        if ok {
                            Value::str(f(days(e.runtime_lower_bound_ns)))
                        } else {
                            Value::Null
                        },
                    ),
                ]));
            }
        }
    }
    Ok(Value::obj([
        (
            "logicalEstimate",
            Value::obj([
                ("id", Value::str(&p.logical_id)),
                ("logicalQubits", Value::str(u(p.logical.qubits))),
                ("toffoliCount", Value::str(u(p.logical.ccz_count))),
                ("tCount", Value::str(u(p.logical.t_count))),
                (
                    "measurementCount",
                    Value::str(u(p.logical.measurement_count)),
                ),
                ("rotationCount", Value::str(u(p.logical.rotation_count))),
            ]),
        ),
        ("rows", Value::Array(rows)),
    ]))
}

pub fn spec(params: &Value, ctx: &RunContext) -> Result<ArtifactSpec, ParamError> {
    let parsed = parse_params(params)?;
    match parsed.version {
        ModelVersion::V01 => spec_v01(params, &parsed, ctx),
        ModelVersion::V02 => spec_v02(params, &parsed, ctx),
    }
}

fn spec_v01(params: &Value, parsed: &Params, ctx: &RunContext) -> Result<ArtifactSpec, ParamError> {
    let results = run_grid(parsed)?;
    let qre =
        format!("microsoft/qsharp source/resource_estimator at commit {QRE_COMMIT} (MIT licence)");
    Ok(ArtifactSpec {
        kind: "RESOURCE_ESTIMATE".into(),
        experiment_id: EXPERIMENT_ID.into(),
        capability: "QL-02".into(),
        title: "Surface-code physical resource model applied to the Roetteler et al. (2017) ECDLP-256 logical upper bounds".into(),
        run_id: ctx.run_id.clone(),
        producer_name: "wwql".into(),
        producer_version: ctx.producer_version.clone(),
        language: "rust".into(),
        source_commit: ctx.source.commit.clone(),
        source_dirty: ctx.source.dirty,
        dependencies: vec![],
        environment: ctx.environment.clone(),
        recorded_at: None,
        inputs: params.clone(),
        assumptions: vec![
            Assumption::new("LC-1", "Logical counts are the upper-bound formulas of Roetteler, Naehrig, Svore and Lauter (2017) for an n-bit prime-field curve: 9n + 2 ceil(log2 n) + 10 qubits and 448 n^3 log2 n + 4090 n^3 Toffoli gates.", "arXiv:1706.06752 (abstract), ASIACRYPT 2017."),
            Assumption::new("LC-2", "Every Toffoli is counted as one CCZ (3 logical cycles, 4 magic states); no other T gates, measurements or rotations are counted.", "Modelling choice; constants from the estimator source (NUM_MEASUREMENTS_PER_TOF = 3)."),
            Assumption::new("SC-1", "Logical error rate per logical qubit per cycle is a (p/p*)^((d+1)/2) with p* = 0.01; a is varied over the parameter file's values (0.03 is the estimator default).", &format!("Beverland et al. 2022, arXiv:2211.07629; {qre}.")),
            Assumption::new("SC-2", "Layout: 2Q + ceil(sqrt(8Q)) + 1 logical patches of 2 d^2 physical qubits each; logical cycle (4 t_2q + 2 t_meas) d.", &qre),
            Assumption::new("SC-3", "One third of the total error budget goes to logical errors (uniform split).", &qre),
            Assumption::new("PQ-1", "Physical qubits: the estimator's gate-based nanosecond presets (2-qubit gate 50 ns, measurement 100 ns) with Clifford error rate 1e-3 or 1e-4, plus 5e-4 as an interpolated sensitivity point that is not an estimator preset.", &qre),
        ],
        results,
        deterministic: true,
        procedure: "Re-run the model on the same parameter file with any build of the same model version; the results commitment must be identical. The unit tests recompute one row by hand and cross-check the code-distance formula against direct search.".into(),
        reproduce: "wwql model surface-code --params experiments/ql02/ecdlp-256-surface-code.params.json".into(),
        limitations: vec![
            "Magic-state factories are not modelled: their physical qubits are excluded and their throughput limits are ignored, so physical qubit counts and runtimes are lower bounds.".into(),
            "Runtime is the logical depth times the logical cycle time; classical decoding and control latency are not modelled.".into(),
            "The logical counts are 2017 upper bounds; later work (for example Haener et al. 2020, Litinski 2023) reduces the gate counts substantially, so these rows do not describe the best known attack cost.".into(),
            "The model is a closed-form approximation with the estimator's default constants; it is not a simulation of a quantum computer, and its constants are not calibrated to any existing device.".into(),
            "Physical error rates of 1e-3 to 1e-4 at nanosecond gate times describe hypothetical devices; no device with these properties at this scale exists as of the source dates.".into(),
        ],
        non_claims: vec![
            "No prediction of when, or whether, any cryptographic system will be broken.".into(),
            "No statement about any real wallet, key or person; inputs are published model parameters only.".into(),
            "Model outputs are not independent verification of the cited papers or of the Azure Quantum Resource Estimator.".into(),
        ],
    })
}

fn spec_v02(params: &Value, parsed: &Params, ctx: &RunContext) -> Result<ArtifactSpec, ParamError> {
    let results = run_grid(parsed)?;
    let qre =
        format!("microsoft/qsharp source/resource_estimator at commit {QRE_COMMIT} (MIT licence)");
    Ok(ArtifactSpec {
        kind: "RESOURCE_ESTIMATE".into(),
        experiment_id: EXPERIMENT_ID.into(),
        capability: "QL-02".into(),
        title: "Surface-code resource model 0.2 (conditional outputs) for Shor's algorithm on a 256-bit prime-field elliptic curve, Roetteler et al. (2017) logical upper bounds".into(),
        run_id: ctx.run_id.clone(),
        producer_name: "wwql".into(),
        producer_version: ctx.producer_version.clone(),
        language: "rust".into(),
        source_commit: ctx.source.commit.clone(),
        source_dirty: ctx.source.dirty,
        dependencies: vec![],
        environment: ctx.environment.clone(),
        recorded_at: None,
        inputs: params.clone(),
        assumptions: vec![
            Assumption::new("SCN-1", "Problem: the discrete logarithm on an elliptic curve over a prime field of n = 256 bits. The source simulated the NIST curves P-192 to P-521 (P-256 among them) and states its bounds for any curve over an n-bit prime field; nothing here is specific to secp256k1 or to any deployed key.", "arXiv:1706.06752 (abstract)."),
            Assumption::new("ALG-1", "Algorithm and logical counts: Shor's algorithm with the reversible point-addition circuits of Roetteler, Naehrig, Svore and Lauter (2017). The counts are the source's algorithmic UPPER bounds: at most 9n + 2 ceil(log2 n) + 10 = 2330 logical qubits and at most 448 n^3 log2 n + 4090 n^3 = 128748355584 Toffoli gates.", "arXiv:1706.06752 (abstract), ASIACRYPT 2017."),
            Assumption::new("LC-2", "Every Toffoli is counted as one CCZ (3 logical cycles, 4 magic states); no other T gates, measurements or rotations are counted.", "Modelling choice; constants from the estimator source (NUM_MEASUREMENTS_PER_TOF = 3)."),
            Assumption::new("SC-1", "Error correction: gate-based surface code with logical error rate a (p/p*)^((d+1)/2) per logical qubit per cycle, p* = 0.01; a is varied over the parameter file's values (0.03 is the estimator default).", &format!("Beverland et al. 2022, arXiv:2211.07629; {qre}.")),
            Assumption::new("SC-2", "Layout: 2Q + ceil(sqrt(8Q)) + 1 logical patches of 2 d^2 physical qubits each; logical cycle (4 t_2q + 2 t_meas) d.", &qre),
            Assumption::new("SC-3", "One third of the total error budget goes to logical errors (uniform split).", &qre),
            Assumption::new("SEL-1", "Code distance: the smallest odd d whose computed logical error rate is at most the required rate x (1 - 1e-9). The margin exceeds the floating-point error of the evaluation by about six orders of magnitude, so a selected distance meets the budget in exact arithmetic over the stated decimal parameters; at an exact boundary the next odd distance is chosen.", "crates/lab-resource-models/src/surface_code.rs; exact rational check in python/tests/test_ql02_exact.py."),
            Assumption::new("PQ-1", "Hardware timing and error rates are hypothetical presets, not measurements of any device: two-qubit gate 50 ns, measurement 100 ns, Clifford error rate 1e-3 or 1e-4 (estimator presets) and 5e-4 (an interpolated sensitivity point).", &qre),
            Assumption::new("OMIT-1", "Omitted: magic-state factories (their qubits, and any limit their throughput places on the runtime), rotation synthesis, routing beyond the layout formula, decoding and classical control latency.", "Model scope."),
        ],
        results,
        deterministic: true,
        procedure: "Re-run the model on the same parameter file with any build of model 0.2; the results commitment must be identical. Verify every row's error budget in exact rational arithmetic (python/tests/test_ql02_exact.py).".into(),
        reproduce: "wwql model surface-code --params experiments/ql02/ecdlp-256-surface-code-v0.2.params.json".into(),
        limitations: vec![
            "Three kinds of quantity are combined and must not be confused: the logical counts are algorithmic upper bounds from 2017; every row is a conditional model output; within the model, physical qubits and runtime are lower bounds for these logical counts because factories and latencies are omitted. The rows are therefore neither upper nor lower bounds on the cost of any real attack.".into(),
            "modelRuntimeDays is not a minimum runtime for a quantum attack: other algorithms (later constructions report far lower logical costs, for example Haener et al. 2020 and Litinski 2023), other codes, architectures and hardware give different values.".into(),
            "Magic-state factories are omitted: their physical qubits are excluded and their throughput is assumed unlimited.".into(),
            "The model is a closed-form approximation with the estimator's default constants; it is not a simulation of a quantum computer, and its constants are not calibrated to any existing device.".into(),
            "Physical error rates of 1e-3 to 1e-4 at nanosecond gate times describe hypothetical devices; no device with these properties at this scale existed as of the source dates.".into(),
        ],
        non_claims: vec![
            "No prediction of when, or whether, any cryptographic system will be broken.".into(),
            "No minimum attack time and no minimum qubit count for any real quantum attack.".into(),
            "No statement about any real wallet, key or person; inputs are published model parameters only.".into(),
            "Model outputs are not independent verification of the cited papers or of the Azure Quantum Resource Estimator.".into(),
        ],
    })
}
