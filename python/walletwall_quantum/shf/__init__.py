"""Stateful hash feasibility 01: arithmetic on LMS, HSS and XMSS parameter sets and on measured EVM verification costs.

Nothing here signs or verifies anything for use, and no scheme, parameter set or profile is defined here. The package
takes the shapes of the standardized stateful hash-based signature schemes from their specifications (RFC 8554 and
RFC 9858 for LMS and HSS, RFC 8391 for XMSS and XMSS^MT, with the parameter sets NIST SP 800-208 approves), counts
what a verification does, and reads the records of ``evm/src/shf.mjs``: a published LMS and HSS verifier measured on
a simulated EVM with synthetic keys. Every figure is labelled as measured, as derived from measurements by a stated
rule, or as a published claim that was read.
"""

from __future__ import annotations

SCHEMA = "walletwall.quantum-lab/stateful-hash-feasibility-01/"
PARAMS_SCHEMA = SCHEMA + "parameter-sets.v1"
VECTORS_SCHEMA = SCHEMA + "vectors.v1"
ANALYSIS_SCHEMA = SCHEMA + "analysis.v1"
TX_GAS_CAP = 16_777_216
"""EIP-7825: the most gas one transaction may carry."""
TX_BASE = 21_000
"""The intrinsic gas of any transaction."""
WARM_DISCOUNT = 2_500
"""EIP-2929: a call to an account not yet touched in the transaction costs 2,600 gas, a later one 100."""
