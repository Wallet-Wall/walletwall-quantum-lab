"""WalletWall Quantum Lab: Python side (Qiskit experiments and the artifact contract mirror).

Modules:
- jsonstrict: strict JSON admission (mirror of crates/lab-core/src/json.rs)
- jcs: JCS-WW canonicalization (mirror of crates/lab-core/src/jcs.rs)
- digest: SHA-512 L0 fingerprints and L1 domain-separated commitments
- artifact: the research artifact contract 0.1 (hand-written validator plus JSON Schema check)
- evidence: WWIP 0.1 format evidence packages (producer and consistency check, not a verifier)
- ql01: the bounded Qiskit Aer simulation experiment (QL-01)
"""

__version__ = "0.1.0"
