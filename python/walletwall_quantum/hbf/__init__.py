"""Hash-based feasibility 01: arithmetic on SLH-DSA parameter sets and on measured EVM hashing costs.

Nothing here verifies a signature, and no parameter set, combiner or primitive is defined here. The package counts
the hash calls of an SLH-DSA verification from a parameter set's published values (FIPS 205 Table 2, and Table 1 of
the SP 800-230 initial public draft), splits the sealed verification measurements of diverse authorization 01 by hash
function with the per-call costs measured by ``evm/src/hbf.mjs``, and derives what a verification would cost under
stated assumptions. Every derived figure is labelled as derived; a draft parameter set is labelled as a draft.
"""

from __future__ import annotations

SCHEMA = "walletwall.quantum-lab/hash-based-feasibility-01/"
PARAMS_SCHEMA = SCHEMA + "parameter-sets.v1"
ANALYSIS_SCHEMA = SCHEMA + "analysis.v1"
TX_GAS_CAP = 16_777_216
"""EIP-7825: the most gas one transaction may carry."""
