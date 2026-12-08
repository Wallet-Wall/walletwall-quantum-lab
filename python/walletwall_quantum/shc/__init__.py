"""Stateful hash conformance 01: what a published LMS and HSS verifier answers to the known answers of RFC 8554 and
RFC 9858, to cases derived from them, to NIST's own LMS verification cases and to synthetic HSS cases.

Nothing here signs or verifies anything for use, and no scheme, parameter set or profile is defined here. The package
reads the records of ``evm/src/shc.mjs`` (the verifier of stateful hash feasibility 01, pinned and unchanged, on a
simulated EVM) and sorts every answer by what the contract states it implements: supported and accepted, rejected,
unsupported and refused, ended without a verdict, or not executed, with the reason.
"""

from __future__ import annotations

SCHEMA = "walletwall.quantum-lab/stateful-hash-conformance-01/"
VECTORS_SCHEMA = SCHEMA + "vectors.v1"
PLAN_SCHEMA = SCHEMA + "case-plan.v1"
KNOWN_ANSWERS_SCHEMA = SCHEMA + "known-answers.v1"
ANALYSIS_SCHEMA = SCHEMA + "analysis.v1"
