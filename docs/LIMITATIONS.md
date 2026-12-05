# Limitations

## Scientific

- **QL-01 is classical simulation.** Circuits of 2 to 4 qubits run on Qiskit Aer; nothing is
  physical quantum computation and nothing describes hardware performance.
- **Synthetic noise.** Depolarizing gate errors and symmetric readout flips at chosen rates; no
  correlated, coherent, leakage or crosstalk errors; not calibrated to any device.
- **No extrapolation.** Grover search over 4 to 16 items shows the algorithm's mechanics only. It
  says nothing about searching for keys or hash preimages at cryptographic sizes.
- **CHSH on a simulator** checks the simulator and the circuits against quantum predictions; it
  is not a Bell test and says nothing about nature or devices.
- **Reproduction scope.** QL-01 samples reproduce exactly for the same seeds, platform and
  dependency versions; across platforms or versions only the statistics are comparable.
- **QL-02 is a closed-form model**, not a simulation: magic-state factories (qubits and
  throughput), rotation synthesis, routing beyond the layout formula, decoding and control
  latency are not modelled. Physical qubit counts and runtimes are therefore lower bounds for
  the stated assumptions.
- **QL-02 inputs are 2017 upper bounds.** Later constructions reduce the logical cost of
  ECDLP-256 substantially; the rows describe this one published estimate, not the best known
  attack, and are not predictions of any date.
- **QL-02 boundary rounding.** When a required error rate equals a (p/p*)^k exactly,
  floating-point rounding can move the estimator's closed-form code distance by one odd step;
  the model keeps the estimator's formula and the tests document the case.
- **QL-03 measures one implementation on one host.** The host was not isolated (other
  processes, antivirus and other agent sessions ran), had no CPU pinning or frequency control,
  and runs Windows. Absolute times are indicative only; ratios between operations measured in
  the same run are more robust than absolute values.
- **Heap figures** count only allocations through the Rust global allocator, including the
  benchmark adapter's own output buffers (for example the signature `Vec`); stack use, where
  these implementations keep most of their state, is not measured.
- **Rejection checks** exercise specific malformed inputs (11 cases for ML-DSA-65, 7 for
  SLH-DSA-SHA2-192s); passing them does not show that every invalid signature is rejected.
- **No cross-implementation interoperability test yet**: both schemes are measured with one
  implementation each (roadmap R-4).

## Security

- **Not audited.** Neither the lab's code nor the measured implementations have been
  independently audited for this use; the RustCrypto `ml-dsa` and `slh-dsa` crates are pre-1.0.
- **No side-channel evaluation.** Nothing here tests constant-time behaviour.
- **Integrity, not authenticity.** SHA-512 manifests show that bytes match a commitment; nothing
  is signed, and a manifest identity must come from a trusted channel to mean anything.
- **Not a WWIP verifier.** The lab writes WWIP 0.1 formats and checks its own packages; WWIP
  conformance belongs to the WWIP verifier work.
- **Lab-owned domain tags** (`walletwall.quantum-lab/0.1/...`) use the WWIP construction but are
  not WWIP registry entries.

## Platform

- Developed and measured on Windows 11 (x86_64, MSVC toolchain, Rust 1.96.0, CPython 3.13.14).
  CI targets Linux; the Linux run has not been observed because no remote exists yet.
- `python/pylock.toml` carries hashes for the Windows wheels used on the lab host; Linux uses the
  same pinned versions from `python/requirements-lock.txt`.
- Python is the Microsoft Store build; a quirk of the tool environment used to build the lab
  (foreground Store-Python processes returning early) is unrelated to the code but was observed.
