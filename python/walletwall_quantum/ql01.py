"""QL-01: a bounded, synthetic quantum simulation experiment (Qiskit + Qiskit Aer).

One experiment, three parts, all on a classical simulator:
1. Bell-state control: |Phi+> measured in the computational basis (correlation P(00) + P(11)).
2. CHSH entanglement check: four measurement settings; the simulated S value is compared with
   the classical bound 2 and the quantum (Tsirelson) bound 2*sqrt(2). On a simulator this checks
   that the simulator and circuits reproduce quantum predictions; it is NOT a Bell test of nature.
3. Grover search over N = 2^n items (n = 2, 3, 4 by default), one synthetic marked item,
   k = floor(pi/4 * sqrt(N)) iterations; theory sin^2((2k+1) asin(1/sqrt N)).
Each circuit is transpiled once (fixed seed) and run on an ideal and on a noisy simulator with
synthetic depolarizing and readout noise. Raw counts are kept apart from derived statistics.
"""

from __future__ import annotations

import math
import time
from typing import Any

from . import __version__
from .artifact import build
from .decimal_text import fmt, fmt_int, parse
from .provenance import dependencies, environment, source_revision

EXPERIMENT_FORMAT = "ql01-entanglement-and-grover/0.1"
EXPERIMENT_ID = "ql01-entanglement-and-grover"
DEFAULT_MAX_QUBITS = 8
HARD_MAX_QUBITS = 12
MAX_SHOTS = 100_000
MAX_CIRCUITS = 32
MAX_SECONDS = 600.0
ALLOWED_BASIS = {"cx", "rz", "sx", "x", "h", "ry", "cz", "measure"}

CHSH_SETTINGS = (
    ("chsh-a0-b0", 0.0, math.pi / 4),
    ("chsh-a0-b1", 0.0, -math.pi / 4),
    ("chsh-a1-b0", math.pi / 2, math.pi / 4),
    ("chsh-a1-b1", math.pi / 2, -math.pi / 4),
)


class ParamError(ValueError):
    pass


class BudgetError(RuntimeError):
    pass


def _int(p: dict[str, Any], key: str, lo: int, hi: int) -> int:
    s = p.get(key)
    if not isinstance(s, str) or not s.isdigit() or (len(s) > 1 and s[0] == "0"):
        raise ParamError(f"PARAM_NOT_COUNT:{key}")
    v = int(s)
    if not lo <= v <= hi:
        raise ParamError(f"PARAM_OUT_OF_RANGE:{key}")
    return v


def _prob(p: dict[str, Any], key: str) -> float:
    s = p.get(key)
    if not isinstance(s, str):
        raise ParamError(f"PARAM_NOT_DECIMAL:{key}")
    try:
        v = parse(s)
    except ValueError:
        raise ParamError(f"PARAM_NOT_DECIMAL:{key}") from None
    if not 0.0 <= v <= 0.5:
        raise ParamError(f"PARAM_OUT_OF_RANGE:{key}")
    return v


def parse_params(p: Any, allow_large: bool = False) -> dict[str, Any]:
    """Validate the parameter file; refuse anything outside the resource limits."""
    if not isinstance(p, dict) or p.get("experiment") != EXPERIMENT_FORMAT:
        raise ParamError("PARAM_UNKNOWN_EXPERIMENT")
    basis = p.get("basisGates")
    if not isinstance(basis, list) or not basis or not all(isinstance(g, str) and g in ALLOWED_BASIS for g in basis):
        raise ParamError("PARAM_BASIS_GATES")
    noise = p.get("noise")
    if not isinstance(noise, dict):
        raise ParamError("PARAM_NOISE")
    max_qubits = HARD_MAX_QUBITS if allow_large else DEFAULT_MAX_QUBITS
    grover = p.get("grover")
    if not isinstance(grover, list) or not grover:
        raise ParamError("PARAM_GROVER")
    instances = []
    for g in grover:
        if not isinstance(g, dict):
            raise ParamError("PARAM_GROVER")
        n = _int(g, "qubits", 2, HARD_MAX_QUBITS)
        if n > max_qubits:
            raise BudgetError(f"BUDGET_QUBITS: {n} > {max_qubits} (pass allow_large for up to {HARD_MAX_QUBITS})")
        marked = g.get("marked")
        if not isinstance(marked, str) or len(marked) != n or set(marked) - {"0", "1"}:
            raise ParamError("PARAM_MARKED")
        instances.append({"qubits": n, "marked": marked})
    n_circuits = 1 + len(CHSH_SETTINGS) + len(instances)
    if n_circuits > MAX_CIRCUITS:
        raise BudgetError(f"BUDGET_CIRCUITS: {n_circuits} > {MAX_CIRCUITS}")
    return {
        "shots": _int(p, "shots", 1, MAX_SHOTS),
        "seedSimulator": _int(p, "seedSimulator", 0, 2**32 - 1),
        "seedTranspiler": _int(p, "seedTranspiler", 0, 2**32 - 1),
        "optimizationLevel": _int(p, "optimizationLevel", 0, 3),
        "basisGates": list(basis),
        "p1": _prob(noise, "oneQubitDepolarizing"),
        "p2": _prob(noise, "twoQubitDepolarizing"),
        "readout": _prob(noise, "readoutFlip"),
        "grover": instances,
        "maxQubits": max_qubits,
    }


# ---------------------------------------------------------------------------------------------
# Circuits and exact (statevector) values.


def grover_iterations(n: int) -> int:
    return int(math.floor(math.pi / 4 * math.sqrt(2**n)))


def grover_theory(n: int, k: int) -> float:
    theta = math.asin(1 / math.sqrt(2**n))
    return math.sin((2 * k + 1) * theta) ** 2


def _mcz(qc: Any, n: int) -> None:
    if n == 1:
        qc.z(0)
    elif n == 2:
        qc.cz(0, 1)
    else:
        qc.h(n - 1)
        qc.mcx(list(range(n - 1)), n - 1)
        qc.h(n - 1)


def grover_circuit(n: int, marked: str, iterations: int, measure: bool = True) -> Any:
    """Marked is a bitstring in Qiskit order: marked[-1 - i] is qubit i."""
    from qiskit import QuantumCircuit

    qc = QuantumCircuit(n, n if measure else 0, name=f"grover-n{n}")
    qc.h(range(n))
    zeros = [i for i in range(n) if marked[n - 1 - i] == "0"]
    for _ in range(iterations):
        if zeros:
            qc.x(zeros)
        _mcz(qc, n)
        if zeros:
            qc.x(zeros)
        qc.h(range(n))
        qc.x(range(n))
        _mcz(qc, n)
        qc.x(range(n))
        qc.h(range(n))
    if measure:
        qc.measure(range(n), range(n))
    return qc


def bell_circuit(measure: bool = True) -> Any:
    from qiskit import QuantumCircuit

    qc = QuantumCircuit(2, 2 if measure else 0, name="bell-zz")
    qc.h(0)
    qc.cx(0, 1)
    if measure:
        qc.measure([0, 1], [0, 1])
    return qc


def chsh_circuit(name: str, theta_a: float, theta_b: float, measure: bool = True) -> Any:
    """Measure cos(t) Z + sin(t) X on each qubit of |Phi+>: RY(-t), then a Z measurement."""
    from qiskit import QuantumCircuit

    qc = QuantumCircuit(2, 2 if measure else 0, name=name)
    qc.h(0)
    qc.cx(0, 1)
    qc.ry(-theta_a, 0)
    qc.ry(-theta_b, 1)
    if measure:
        qc.measure([0, 1], [0, 1])
    return qc


def exact_probabilities(qc: Any) -> dict[str, float]:
    from qiskit.quantum_info import Statevector

    return {k: float(v) for k, v in Statevector(qc).probabilities_dict().items()}


def correlator(probs: dict[str, float]) -> float:
    return sum(v * (1 if k.count("1") % 2 == 0 else -1) for k, v in probs.items())


# ---------------------------------------------------------------------------------------------
# Statistics.


def clopper_pearson(k: int, n: int, alpha: float = 0.05) -> tuple[float, float]:
    """Exact binomial interval (Clopper and Pearson 1934)."""
    from scipy.stats import beta

    lo = 0.0 if k == 0 else float(beta.ppf(alpha / 2, k, n - k + 1))
    hi = 1.0 if k == n else float(beta.ppf(1 - alpha / 2, k + 1, n - k))
    return lo, hi


def total_variation(a: dict[str, int], b: dict[str, int]) -> float:
    na, nb = sum(a.values()), sum(b.values())
    keys = set(a) | set(b)
    return 0.5 * sum(abs(a.get(k, 0) / na - b.get(k, 0) / nb) for k in keys)


def chsh_statistic(counts: list[dict[str, int]]) -> dict[str, float]:
    """S = E(a0,b0) + E(a0,b1) + E(a1,b0) - E(a1,b1); SE from independent binomial settings."""
    es, var = [], 0.0
    for c in counts:
        n = sum(c.values())
        e = sum(v * (1 if k.count("1") % 2 == 0 else -1) for k, v in c.items()) / n
        es.append(e)
        var += (1 - e * e) / n
    s = es[0] + es[1] + es[2] - es[3]
    se = math.sqrt(var)
    return {"S": s, "standardError": se, "ci95Low": s - 1.959964 * se, "ci95High": s + 1.959964 * se}


# ---------------------------------------------------------------------------------------------
# The run.


def _counts_text(c: dict[str, int]) -> dict[str, str]:
    return {k: fmt_int(v) for k, v in sorted(c.items())}


def _ops(qc: Any) -> dict[str, str]:
    return {str(k): fmt_int(v) for k, v in sorted(qc.count_ops().items())}


def _metrics(qc: Any) -> dict[str, Any]:
    return {
        "depth": fmt_int(qc.depth()),
        "size": fmt_int(qc.size()),
        "twoQubitGates": fmt_int(qc.num_nonlocal_gates()),
        "ops": _ops(qc),
    }


def run(params: dict[str, Any]) -> dict[str, Any]:
    """Run the experiment; returns the `results` object of the artifact."""
    import qiskit
    import qiskit_aer
    from qiskit import transpile
    from qiskit.quantum_info import hellinger_fidelity
    from qiskit_aer import AerSimulator
    from qiskit_aer.noise import NoiseModel, ReadoutError, depolarizing_error

    started = time.monotonic()

    def budget(stage: str) -> None:
        if time.monotonic() - started > MAX_SECONDS:
            raise BudgetError(f"BUDGET_SECONDS exceeded at {stage}")

    circuits = [bell_circuit()] + [chsh_circuit(name, a, b) for name, a, b in CHSH_SETTINGS]
    grover_meta = []
    for g in params["grover"]:
        k = grover_iterations(g["qubits"])
        grover_meta.append({**g, "iterations": k})
        circuits.append(grover_circuit(g["qubits"], g["marked"], k))
    transpiled = transpile(
        circuits,
        basis_gates=params["basisGates"],
        optimization_level=params["optimizationLevel"],
        seed_transpiler=params["seedTranspiler"],
    )
    budget("transpile")
    noise = NoiseModel(basis_gates=params["basisGates"])
    if params["p1"] > 0:
        noise.add_all_qubit_quantum_error(
            depolarizing_error(params["p1"], 1), [g for g in ("sx", "x", "h", "ry") if g in params["basisGates"]]
        )
    if params["p2"] > 0:
        noise.add_all_qubit_quantum_error(depolarizing_error(params["p2"], 2), [g for g in ("cx", "cz") if g in params["basisGates"]])
    if params["readout"] > 0:
        r = params["readout"]
        noise.add_all_qubit_readout_error(ReadoutError([[1 - r, r], [r, 1 - r]]))
    sim_options = {
        "method": "statevector",
        "seed_simulator": params["seedSimulator"],
        "max_parallel_threads": 1,
        "max_parallel_experiments": 1,
        "max_parallel_shots": 1,
    }
    ideal = AerSimulator(**sim_options).run(transpiled, shots=params["shots"]).result()
    budget("ideal simulation")
    noisy = AerSimulator(noise_model=noise, **sim_options).run(transpiled, shots=params["shots"]).result()
    budget("noisy simulation")
    shots = params["shots"]

    circuit_rows = []
    ideal_counts, noisy_counts = [], []
    for i, (qc, tqc) in enumerate(zip(circuits, transpiled, strict=True)):
        ci, cn = ideal.get_counts(i), noisy.get_counts(i)
        ideal_counts.append(ci)
        noisy_counts.append(cn)
        circuit_rows.append(
            {
                "name": qc.name,
                "qubits": fmt_int(qc.num_qubits),
                "logical": _metrics(qc),
                "transpiled": _metrics(tqc),
                "simulatorMethod": {
                    "ideal": str(ideal.results[i].metadata.get("method", "unknown")),
                    "noisy": str(noisy.results[i].metadata.get("method", "unknown")),
                },
                "raw": {"idealCounts": _counts_text(ci), "noisyCounts": _counts_text(cn)},
                "derived": {
                    "totalVariationIdealVsNoisy": fmt(total_variation(ci, cn)),
                    "hellingerFidelityIdealVsNoisy": fmt(hellinger_fidelity(ci, cn)),
                },
            }
        )

    # Bell control.
    bell_exact = exact_probabilities(bell_circuit(measure=False))
    corr_i = ideal_counts[0].get("00", 0) + ideal_counts[0].get("11", 0)
    corr_n = noisy_counts[0].get("00", 0) + noisy_counts[0].get("11", 0)
    bell = {
        "exactCorrelation": fmt(bell_exact.get("00", 0.0) + bell_exact.get("11", 0.0)),
        "ideal": _binomial(corr_i, shots),
        "noisy": _binomial(corr_n, shots),
    }

    # CHSH.
    exact_e = [correlator(exact_probabilities(chsh_circuit(name, a, b, measure=False))) for name, a, b in CHSH_SETTINGS]
    exact_s = exact_e[0] + exact_e[1] + exact_e[2] - exact_e[3]
    chsh = {
        "exactCorrelators": [fmt(e) for e in exact_e],
        "exactS": fmt(exact_s),
        "classicalBound": "2",
        "tsirelsonBound": fmt(2 * math.sqrt(2)),
        "ideal": {k: fmt(v) for k, v in chsh_statistic(ideal_counts[1:5]).items()},
        "noisy": {k: fmt(v) for k, v in chsh_statistic(noisy_counts[1:5]).items()},
        "interval": "normal approximation, 1.959964 standard errors; settings treated as independent",
    }

    # Grover.
    grover = []
    for j, g in enumerate(grover_meta):
        idx = 5 + j
        n, marked, k = g["qubits"], g["marked"], g["iterations"]
        exact = exact_probabilities(grover_circuit(n, marked, k, measure=False)).get(marked, 0.0)
        grover.append(
            {
                "qubits": fmt_int(n),
                "searchSpace": fmt_int(2**n),
                "marked": marked,
                "iterations": fmt_int(k),
                "theoreticalSuccess": fmt(grover_theory(n, k)),
                "exactStatevectorSuccess": fmt(exact),
                "ideal": _binomial(ideal_counts[idx].get(marked, 0), shots),
                "noisy": _binomial(noisy_counts[idx].get(marked, 0), shots),
                "classicalRandomQueriesSuccess": fmt(min(1.0, k / 2**n)),
                "classicalNote": "Success probability of k distinct random classical queries at this N only; not an asymptotic claim.",
            }
        )

    return {
        "simulator": {
            "name": "AerSimulator",
            "configuredMethod": "statevector",
            "parallelism": "max_parallel_threads=1, max_parallel_experiments=1, max_parallel_shots=1",
            "qiskitVersion": qiskit.__version__,
            "qiskitAerVersion": qiskit_aer.__version__,
            "shots": fmt_int(shots),
        },
        "circuits": circuit_rows,
        "bell": bell,
        "chsh": chsh,
        "grover": grover,
        "resourceLimits": {
            "maxQubits": fmt_int(params["maxQubits"]),
            "hardMaxQubits": fmt_int(HARD_MAX_QUBITS),
            "maxShots": fmt_int(MAX_SHOTS),
            "maxCircuits": fmt_int(MAX_CIRCUITS),
            "maxSeconds": fmt(MAX_SECONDS),
        },
    }


def _binomial(k: int, n: int) -> dict[str, str]:
    lo, hi = clopper_pearson(k, n)
    return {
        "successes": fmt_int(k),
        "trials": fmt_int(n),
        "estimate": fmt(k / n),
        "ci95Low": fmt(lo),
        "ci95High": fmt(hi),
        "interval": "Clopper-Pearson exact, 95%",
    }


ASSUMPTIONS = [
    {
        "id": "QS-1",
        "statement": "Circuits are simulated classically with Qiskit Aer (statevector method, seeded); no quantum hardware is used.",
        "source": "Qiskit Aer documentation; simulator metadata recorded per circuit.",
    },
    {
        "id": "QS-2",
        "statement": "Noise is synthetic: depolarizing errors on single-qubit (sx, x) and two-qubit (cx) gates and symmetric readout flips, with the parameter-file rates; it is not calibrated to any device.",
        "source": "experiments/ql01/entanglement-grover.params.json",
    },
    {
        "id": "QS-3",
        "statement": "Grover uses k = floor(pi/4 sqrt(N)) iterations for one marked item; theory sin^2((2k+1) asin(1/sqrt N)).",
        "source": "Grover 1996 (arXiv:quant-ph/9605043); exact statevector values are recorded as an independent check.",
    },
    {
        "id": "QS-4",
        "statement": "Binomial uncertainties use exact Clopper-Pearson 95% intervals; the CHSH interval uses a normal approximation with independent settings.",
        "source": "Clopper and Pearson 1934 (Biometrika 26:404-413); CHSH: Clauser, Horne, Shimony, Holt 1969 (Phys. Rev. Lett. 23:880).",
    },
    {
        "id": "QS-5",
        "statement": "Marked items and all inputs are synthetic bitstrings chosen in the parameter file; no real data is searched.",
        "source": "experiments/ql01/entanglement-grover.params.json",
    },
]

LIMITATIONS = [
    "This is a classical simulation of small circuits; it is not physical quantum computation and says nothing about hardware performance.",
    "Sampled counts are reproducible for the same seeds, platform and dependency versions; bit-for-bit reproduction across platforms or versions is not guaranteed.",
    "The noise model is synthetic and simple (depolarizing plus readout); real devices have correlated, coherent and leakage errors that it does not represent.",
    "Grover search over 4 to 16 items demonstrates the algorithm's mechanics only; nothing here may be extrapolated to cryptographic key or hash search.",
    "The CHSH value on a simulator checks the simulator and circuits against quantum predictions; it is not evidence about nature or about any device.",
]

NON_CLAIMS = [
    "No claim about breaking, weakening or timelines of any cryptographic system.",
    "No claim of quantum advantage: every circuit here is easy to simulate classically.",
    "No real wallet, key, person or system is targeted; all inputs are synthetic.",
]


def build_artifact(param_value: dict[str, Any], run_id: str, allow_large: bool = False, repo_dir: str = ".") -> dict[str, Any]:
    params = parse_params(param_value, allow_large)
    results = run(params)
    return build(
        kind="SIMULATION_RESULT",
        experiment={
            "id": EXPERIMENT_ID,
            "capability": "QL-01",
            "title": "Bell/CHSH control and Grover search, ideal versus synthetic-noise simulation",
            "runId": run_id,
        },
        provenance={
            "producer": {"name": "walletwall-quantum", "version": __version__, "language": "python"},
            "sourceRevision": source_revision(repo_dir),
            "dependencies": dependencies(),
            "environment": environment(),
            "recordedAt": None,
        },
        inputs=param_value,
        assumptions=ASSUMPTIONS,
        results=results,
        verification={
            "deterministic": True,
            "procedure": "Verify the commitments; re-run with the same parameter file on the same platform and dependency versions and compare the results commitment. The tests recompute every exact (statevector) value independently of sampling.",
            "reproduce": "python -m walletwall_quantum run-ql01 --params experiments/ql01/entanglement-grover.params.json",
        },
        limitations=LIMITATIONS,
        non_claims=NON_CLAIMS,
    )
