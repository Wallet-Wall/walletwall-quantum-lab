//! The gate-based surface-code model of Beverland et al. (2022), arXiv:2211.07629, exactly as
//! implemented by the Azure Quantum Resource Estimator in microsoft/qsharp (MIT licence),
//! `source/resource_estimator/src`, commit 2f390c2873f839ed84c0072bf06e8e4c686835ad:
//!
//! | Quantity | Formula | Source in that commit |
//! | --- | --- | --- |
//! | layout qubits Q_alg | 2Q + ceil(sqrt(8Q)) + 1 | system/data/logical_counts.rs `logical_qubits` |
//! | logical depth C (no rotations) | M_meas + M_T + 3 (M_CCZ + M_CCiX) | logical_counts.rs `logical_depth`; constants.rs NUM_MEASUREMENTS_PER_TOF = 3 |
//! | magic states | 4 (M_CCZ + M_CCiX) + M_T | logical_counts.rs `num_magic_states` |
//! | required logical error rate | eps_logical / (Q_alg * C) | estimates/physical_estimation.rs `required_logical_error_rate` |
//! | logical error rate | a (p / p*)^((d + 1) / 2) | estimates/error_correction/code_with_threshold_and_distance.rs |
//! | code distance | (ceil(2 ln(a / P_req) / ln(p* / p) - 1)) OR 1 | same file, `compute_smallest_code_parameter_with_inverse_formula` |
//! | surface code a, p* | 0.03, 0.01 | system/modeling/fault_tolerance.rs `surface_code_gate_based` |
//! | physical qubits per logical qubit | 2 d^2 | same function |
//! | logical cycle time | (4 t_2q + 2 t_meas) d | same function |
//! | Clifford error rate p | max(1q gate, 2q gate, idle) error rate | system/modeling/physical_qubit.rs `clifford_error_rate` |
//! | maximum code distance | 50 | system/constants.rs MAX_CODE_DISTANCE |
//! | uniform error budget | eps / 3 to logical errors | estimates/error_budget.rs `from_uniform` |
//!
//! Deliberately NOT modelled (each is a stated limitation of every output): magic-state
//! factories (their qubits and the extra cycles when factories limit throughput), rotation
//! synthesis, routing beyond the layout formula, classical control and decoding latency.
//! Runtime is therefore the lower bound C x cycle time, and physical qubits cover the
//! algorithm's logical patches only.

/// Published logical-level resource counts for one algorithm instance.
#[derive(Debug, Clone, PartialEq)]
pub struct LogicalCounts {
    pub qubits: u64,
    pub t_count: u64,
    pub ccz_count: u64,
    pub ccix_count: u64,
    pub measurement_count: u64,
    pub rotation_count: u64,
}

/// Physical qubit parameters: Clifford error rate and operation times in nanoseconds.
#[derive(Debug, Clone, PartialEq)]
pub struct PhysicalQubit {
    pub name: String,
    pub clifford_error_rate: f64,
    pub two_qubit_gate_ns: u64,
    pub measurement_ns: u64,
}

/// Surface-code parameters.
#[derive(Debug, Clone, PartialEq)]
pub struct SurfaceCode {
    pub crossing_prefactor: f64,
    pub threshold: f64,
    pub max_distance: u64,
}

impl SurfaceCode {
    /// The estimator's gate-based defaults.
    pub fn qre_default() -> Self {
        SurfaceCode {
            crossing_prefactor: 0.03,
            threshold: 0.01,
            max_distance: 50,
        }
    }
}

/// Outcome category of one estimate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// A code distance within the maximum meets the error budget.
    Ok,
    /// The physical error rate is not below the threshold: no distance helps.
    AboveThreshold,
    /// The required distance exceeds the maximum the model admits.
    DistanceAboveMaximum,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Status::Ok => "OK",
            Status::AboveThreshold => "PHYSICAL_ERROR_RATE_NOT_BELOW_THRESHOLD",
            Status::DistanceAboveMaximum => "CODE_DISTANCE_ABOVE_MAXIMUM",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Estimate {
    pub status: Status,
    pub layout_qubits: u64,
    pub logical_cycles: u64,
    pub magic_states: u64,
    pub logical_error_budget: f64,
    pub required_logical_error_rate: f64,
    /// The estimator's closed-form inverse formula value (model 0.1's choice).
    pub formula_distance: u64,
    /// The selected distance under the rule used (also when it exceeds the maximum).
    pub code_distance: u64,
    pub achieved_logical_error_rate: f64,
    pub physical_qubits_excluding_factories: u64,
    pub logical_cycle_ns: u64,
    pub runtime_lower_bound_ns: u128,
}

/// Input errors (refused, never coerced).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelError(pub &'static str);

impl std::fmt::Display for ModelError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for ModelError {}

pub fn layout_qubits(q: u64) -> Result<u64, ModelError> {
    let padding = ((8 * q) as f64).sqrt().ceil() as u64 + 1;
    q.checked_mul(2)
        .and_then(|v| v.checked_add(padding))
        .ok_or(ModelError("LAYOUT_QUBITS_OVERFLOW"))
}

pub fn logical_cycles(c: &LogicalCounts) -> Result<u64, ModelError> {
    if c.rotation_count != 0 {
        return Err(ModelError("ROTATIONS_NOT_SUPPORTED_IN_MODEL_0_1"));
    }
    (c.ccz_count.checked_add(c.ccix_count))
        .and_then(|t| t.checked_mul(3))
        .and_then(|t| t.checked_add(c.t_count))
        .and_then(|t| t.checked_add(c.measurement_count))
        .ok_or(ModelError("LOGICAL_DEPTH_OVERFLOW"))
}

pub fn magic_states(c: &LogicalCounts) -> Result<u64, ModelError> {
    (c.ccz_count.checked_add(c.ccix_count))
        .and_then(|t| t.checked_mul(4))
        .and_then(|t| t.checked_add(c.t_count))
        .ok_or(ModelError("MAGIC_STATES_OVERFLOW"))
}

/// a (p / p*)^((d + 1) / 2)
// Written exactly as the published exponent (d + 1) / 2; `d.div_ceil(2)` is equal but hides it.
#[allow(clippy::manual_div_ceil)]
pub fn logical_error_rate(code: &SurfaceCode, p: f64, d: u64) -> f64 {
    code.crossing_prefactor * (p / code.threshold).powi(((d + 1) / 2) as i32)
}

/// The estimator's inverse formula: the smallest odd d with a (p/p*)^((d+1)/2) <= required.
pub fn code_distance(code: &SurfaceCode, p: f64, required: f64) -> u64 {
    let numerator = 2.0 * (code.crossing_prefactor / required).ln();
    let denominator = (code.threshold / p).ln();
    (((numerator / denominator) - 1.0).ceil() as u64) | 1
}

/// The same quantity by direct search over odd distances (used to cross-check the formula).
pub fn code_distance_by_search(
    code: &SurfaceCode,
    p: f64,
    required: f64,
    limit: u64,
) -> Option<u64> {
    (1..=limit)
        .step_by(2)
        .find(|&d| logical_error_rate(code, p, d) <= required)
}

/// Relative safety margin of the guarded rule (model 0.2). Evaluating a (p/p*)^k and
/// eps / (3 Q C) in f64 has a relative error of a few tens of units in the last place (about
/// 1e-14 at most for k <= 32), six orders of magnitude below this margin. A distance accepted by
/// the guarded check therefore also meets the error budget in exact arithmetic over the stated
/// decimal parameters (argument and exact-arithmetic tests: research/interpretations).
pub const GUARD_RELATIVE_MARGIN: f64 = 1e-9;

/// How the code distance is selected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DistanceRule {
    /// Model 0.1: the estimator's closed-form inverse formula, exactly as published.
    EstimatorFormula,
    /// Model 0.2: the smallest odd d whose computed logical error rate is at most
    /// required x (1 - GUARD_RELATIVE_MARGIN). At an exact boundary (equality) it selects the
    /// next odd distance: conservative by one step, never below the budget.
    Guarded,
}

/// The guarded selection: start at the formula's value, step down while the next smaller odd
/// distance still passes the guarded check, step up until the current one passes.
pub fn code_distance_guarded(code: &SurfaceCode, p: f64, required: f64, limit: u64) -> Option<u64> {
    let target = required * (1.0 - GUARD_RELATIVE_MARGIN);
    let ok = |d: u64| logical_error_rate(code, p, d) <= target;
    let mut d = code_distance(code, p, required).max(1) | 1;
    while d >= 3 && ok(d - 2) {
        d -= 2;
    }
    while !ok(d) {
        d += 2;
        if d > limit {
            return None;
        }
    }
    Some(d)
}

/// One estimate with the model 0.1 rule (the estimator's formula).
pub fn estimate(
    counts: &LogicalCounts,
    qubit: &PhysicalQubit,
    code: &SurfaceCode,
    total_error_budget: f64,
) -> Result<Estimate, ModelError> {
    estimate_with(
        counts,
        qubit,
        code,
        total_error_budget,
        DistanceRule::EstimatorFormula,
    )
}

/// One estimate. `total_error_budget` is split uniformly: one third to logical errors.
pub fn estimate_with(
    counts: &LogicalCounts,
    qubit: &PhysicalQubit,
    code: &SurfaceCode,
    total_error_budget: f64,
    rule: DistanceRule,
) -> Result<Estimate, ModelError> {
    if counts.qubits == 0 {
        return Err(ModelError("ZERO_LOGICAL_QUBITS"));
    }
    if !(total_error_budget > 0.0 && total_error_budget < 1.0) {
        return Err(ModelError("ERROR_BUDGET_OUT_OF_RANGE"));
    }
    let p = qubit.clifford_error_rate;
    if !(p > 0.0 && p < 1.0) {
        return Err(ModelError("PHYSICAL_ERROR_RATE_OUT_OF_RANGE"));
    }
    if !(code.crossing_prefactor > 0.0
        && code.crossing_prefactor <= 0.5
        && code.threshold > 0.0
        && code.threshold < 1.0)
    {
        return Err(ModelError("CODE_PARAMETERS_OUT_OF_RANGE"));
    }
    let q_alg = layout_qubits(counts.qubits)?;
    let cycles = logical_cycles(counts)?;
    if cycles == 0 {
        return Err(ModelError("ZERO_LOGICAL_DEPTH"));
    }
    let magic = magic_states(counts)?;
    let eps_logical = total_error_budget / 3.0;
    let required = eps_logical / (q_alg as f64 * cycles as f64);
    let cycle_unit_ns = 4 * qubit.two_qubit_gate_ns + 2 * qubit.measurement_ns;
    if p >= code.threshold {
        return Ok(Estimate {
            status: Status::AboveThreshold,
            layout_qubits: q_alg,
            logical_cycles: cycles,
            magic_states: magic,
            logical_error_budget: eps_logical,
            required_logical_error_rate: required,
            formula_distance: 0,
            code_distance: 0,
            achieved_logical_error_rate: f64::NAN,
            physical_qubits_excluding_factories: 0,
            logical_cycle_ns: 0,
            runtime_lower_bound_ns: 0,
        });
    }
    let formula_d = code_distance(code, p, required);
    let d = match rule {
        DistanceRule::EstimatorFormula => formula_d,
        DistanceRule::Guarded => code_distance_guarded(code, p, required, 10_001)
            .ok_or(ModelError("NO_DISTANCE_WITHIN_LIMIT"))?,
    };
    let status = if d > code.max_distance {
        Status::DistanceAboveMaximum
    } else {
        Status::Ok
    };
    let per_logical = 2 * d * d;
    let physical = q_alg
        .checked_mul(per_logical)
        .ok_or(ModelError("PHYSICAL_QUBITS_OVERFLOW"))?;
    let cycle_ns = cycle_unit_ns * d;
    Ok(Estimate {
        status,
        layout_qubits: q_alg,
        logical_cycles: cycles,
        magic_states: magic,
        logical_error_budget: eps_logical,
        required_logical_error_rate: required,
        formula_distance: formula_d,
        code_distance: d,
        achieved_logical_error_rate: logical_error_rate(code, p, d),
        physical_qubits_excluding_factories: physical,
        logical_cycle_ns: cycle_ns,
        runtime_lower_bound_ns: u128::from(cycles) * u128::from(cycle_ns),
    })
}

/// Roetteler, Naehrig, Svore, Lauter (2017), arXiv:1706.06752, abstract: an n-bit prime-field
/// elliptic curve discrete logarithm with at most 9n + 2 ceil(log2 n) + 10 qubits and at most
/// 448 n^3 log2(n) + 4090 n^3 Toffoli gates. These are the paper's upper-bound formulas, used here
/// as Toffoli (CCZ) counts with no T gates, measurements or rotations counted separately.
pub fn roetteler_2017_ecdlp(n: u64) -> Result<LogicalCounts, ModelError> {
    if !(2..=4096).contains(&n) {
        return Err(ModelError("CURVE_SIZE_OUT_OF_RANGE"));
    }
    let log2_ceil = 64 - u64::from((n - 1).leading_zeros());
    let qubits = 9 * n + 2 * log2_ceil + 10;
    let n3 = n
        .checked_pow(3)
        .ok_or(ModelError("CURVE_SIZE_OUT_OF_RANGE"))?;
    // log2(n) is exact only for powers of two; other sizes are refused rather than rounded.
    if !n.is_power_of_two() {
        return Err(ModelError("CURVE_SIZE_NOT_POWER_OF_TWO"));
    }
    let log2 = u64::from(n.trailing_zeros());
    let toffoli = n3
        .checked_mul(448 * log2 + 4090)
        .ok_or(ModelError("TOFFOLI_OVERFLOW"))?;
    Ok(LogicalCounts {
        qubits,
        t_count: 0,
        ccz_count: toffoli,
        ccix_count: 0,
        measurement_count: 0,
        rotation_count: 0,
    })
}

/// The estimator's gate-based nanosecond presets (system/modeling/physical_qubit.rs).
pub fn qubit_gate_ns(error_rate: f64, name: &str) -> PhysicalQubit {
    PhysicalQubit {
        name: name.to_string(),
        clifford_error_rate: error_rate,
        two_qubit_gate_ns: 50,
        measurement_ns: 100,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roetteler_formula_for_256_bits() {
        let c = roetteler_2017_ecdlp(256).expect("counts");
        assert_eq!(c.qubits, 2330);
        assert_eq!(c.ccz_count, 128_748_355_584);
        assert_eq!(
            roetteler_2017_ecdlp(384).err(),
            Some(ModelError("CURVE_SIZE_NOT_POWER_OF_TWO"))
        );
    }

    #[test]
    fn known_answer_ecdlp_256_at_1e3() {
        // Worked by hand: Q_alg = 2*2330 + ceil(sqrt(18640)) + 1 = 4798; C = 3 * 128748355584;
        // P_req = (1e-3/3) / (4798 * C) = 1.7987e-19; d = ceil(2 ln(0.03/P_req)/ln 10 - 1) | 1 = 35;
        // qubits = 4798 * 2 * 35^2; cycle = (4*50 + 2*100) * 35 ns.
        let c = roetteler_2017_ecdlp(256).expect("counts");
        let e = estimate(
            &c,
            &qubit_gate_ns(1e-3, "qubit_gate_ns_e3"),
            &SurfaceCode::qre_default(),
            1e-3,
        )
        .expect("estimate");
        assert_eq!(e.status, Status::Ok);
        assert_eq!(e.layout_qubits, 4798);
        assert_eq!(e.logical_cycles, 386_245_066_752);
        assert_eq!(e.magic_states, 514_993_422_336);
        assert_eq!(e.code_distance, 35);
        assert_eq!(e.physical_qubits_excluding_factories, 11_755_100);
        assert_eq!(e.logical_cycle_ns, 14_000);
        assert_eq!(e.runtime_lower_bound_ns, 386_245_066_752u128 * 14_000);
        assert!((e.required_logical_error_rate / 1.798_68e-19 - 1.0).abs() < 1e-4);
        assert!(e.achieved_logical_error_rate <= e.required_logical_error_rate);
    }

    #[test]
    fn inverse_formula_matches_direct_search() {
        let code = SurfaceCode::qre_default();
        for p in [1e-3, 5e-4, 2e-4, 1e-4, 9e-3, 1e-5] {
            for required in [1e-6, 1e-9, 1e-12, 3.3e-15, 1.8e-19, 1e-24] {
                let by_formula = code_distance(&code, p, required);
                let by_search = code_distance_by_search(&code, p, required, 5001).expect("found");
                assert_eq!(by_formula, by_search, "p={p} required={required}");
                assert_eq!(by_formula % 2, 1);
            }
        }
    }

    #[test]
    fn exact_boundaries_can_move_the_formula_by_one_odd_step() {
        // Found by the cross-check above (first version of this test): when the required rate
        // equals a (p/p*)^k exactly (here 0.03 * 0.1^13 = 3e-15), floating-point rounding in the
        // logarithms and in powi decides between d = 25 and d = 27. The model keeps the
        // estimator's formula; this test pins that the disagreement is at most one odd step.
        let code = SurfaceCode::qre_default();
        let by_formula = code_distance(&code, 1e-3, 3e-15);
        let by_search = code_distance_by_search(&code, 1e-3, 3e-15, 101).expect("found");
        assert!(
            by_formula.abs_diff(by_search) <= 2,
            "formula {by_formula} search {by_search}"
        );
        assert!([25, 27].contains(&by_formula) && [25, 27].contains(&by_search));
    }

    #[test]
    fn guarded_rule_never_accepts_an_exact_boundary_and_steps_one_odd_distance() {
        let code = SurfaceCode::qre_default();
        for p in [1e-3, 5e-4, 2e-4, 1e-4, 9e-3] {
            for d0 in (1..=41u64).step_by(2) {
                // The required rate equals the logical error rate at d0 (an exact boundary).
                let required = logical_error_rate(&code, p, d0);
                let d = code_distance_guarded(&code, p, required, 10_001).expect("found");
                assert!(
                    logical_error_rate(&code, p, d) <= required * (1.0 - GUARD_RELATIVE_MARGIN)
                );
                assert_eq!(
                    d,
                    d0 + 2,
                    "p={p} d0={d0}: equality must not pass the margin"
                );
                // Slightly easier than the boundary: d0 itself is selected again.
                let easier = required * (1.0 + 1e-6);
                assert_eq!(
                    code_distance_guarded(&code, p, easier, 10_001),
                    Some(d0),
                    "p={p} d0={d0}"
                );
            }
        }
    }

    #[test]
    fn guarded_rule_equals_the_formula_away_from_boundaries() {
        let code = SurfaceCode::qre_default();
        for p in [1e-3, 5e-4, 2e-4, 1e-4, 9e-3, 1e-5] {
            for required in [1e-6, 1e-9, 1e-12, 3.3e-15, 1.8e-19, 1e-24] {
                assert_eq!(
                    code_distance_guarded(&code, p, required, 10_001),
                    Some(code_distance(&code, p, required)),
                    "p={p} required={required}"
                );
            }
        }
    }

    #[test]
    fn both_rules_agree_on_every_row_of_the_published_grid() {
        let c = roetteler_2017_ecdlp(256).expect("counts");
        for p in [1e-3, 5e-4, 1e-4] {
            for a in [0.03, 0.1] {
                for eps in [1e-3, 1e-2, 1e-1] {
                    let code = SurfaceCode {
                        crossing_prefactor: a,
                        threshold: 0.01,
                        max_distance: 50,
                    };
                    let q = qubit_gate_ns(p, "grid");
                    let f = estimate_with(&c, &q, &code, eps, DistanceRule::EstimatorFormula)
                        .expect("formula");
                    let g =
                        estimate_with(&c, &q, &code, eps, DistanceRule::Guarded).expect("guarded");
                    assert_eq!(f.code_distance, g.code_distance, "p={p} a={a} eps={eps}");
                    assert_eq!(g.formula_distance, f.code_distance);
                }
            }
        }
    }

    #[test]
    fn monotone_in_the_physical_error_rate() {
        let c = roetteler_2017_ecdlp(256).expect("counts");
        let code = SurfaceCode::qre_default();
        let mut last = 0u64;
        for p in [1e-4, 2e-4, 5e-4, 1e-3, 2e-3] {
            let e = estimate(&c, &qubit_gate_ns(p, "sweep"), &code, 1e-3).expect("estimate");
            assert!(e.code_distance >= last, "distance must not fall as p rises");
            last = e.code_distance;
        }
    }

    #[test]
    fn refuses_invalid_inputs() {
        let c = roetteler_2017_ecdlp(256).expect("counts");
        let code = SurfaceCode::qre_default();
        let q = qubit_gate_ns(1e-3, "x");
        assert_eq!(
            estimate(&c, &q, &code, 0.0).err(),
            Some(ModelError("ERROR_BUDGET_OUT_OF_RANGE"))
        );
        assert_eq!(
            estimate(&c, &qubit_gate_ns(f64::NAN, "x"), &code, 1e-3).err(),
            Some(ModelError("PHYSICAL_ERROR_RATE_OUT_OF_RANGE"))
        );
        let mut rot = c.clone();
        rot.rotation_count = 1;
        assert_eq!(
            estimate(&rot, &q, &code, 1e-3).err(),
            Some(ModelError("ROTATIONS_NOT_SUPPORTED_IN_MODEL_0_1"))
        );
        let above = estimate(&c, &qubit_gate_ns(0.02, "x"), &code, 1e-3).expect("estimate");
        assert_eq!(above.status, Status::AboveThreshold);
    }
}
