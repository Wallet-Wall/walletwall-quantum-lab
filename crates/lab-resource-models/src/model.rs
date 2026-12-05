//! QL-02 experiment: a sensitivity grid of the surface-code model over physical error rates,
//! crossing prefactors and error budgets, for one published logical estimate. Deterministic:
//! the same parameter file gives the same results commitment on every host.

use crate::surface_code::{
    LogicalCounts, PhysicalQubit, Status, SurfaceCode, estimate, roetteler_2017_ecdlp,
};
use lab_core::artifact::{ArtifactSpec, Assumption};
use lab_core::decimal::{f, parse, u};
use lab_core::json::Value;
use lab_core::provenance::RunContext;

pub const MODEL_ID: &str = "surface-code-beverland2022-qre-formulas/0.1";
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
    pub logical: LogicalCounts,
    pub logical_id: String,
    pub qubits: Vec<PhysicalQubit>,
    pub prefactors: Vec<f64>,
    pub budgets: Vec<f64>,
    pub threshold: f64,
    pub max_distance: u64,
}

pub fn parse_params(v: &Value) -> Result<Params, ParamError> {
    if text(v, "model")? != MODEL_ID {
        return Err(perr("PARAM_UNKNOWN_MODEL"));
    }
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

/// Run the grid; returns the `results` object.
pub fn run_grid(p: &Params) -> Result<Value, ParamError> {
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
    let results = run_grid(&parsed)?;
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
