"""QL-04 security margins: transparent models of generic attack costs and of how they compose.

Everything here is arithmetic on published formulas and published figures. Each value the model
writes carries one of the kinds in `KINDS`, so that a normative statement, a published estimate,
a mathematical derivation, a conditional model output and a measurement are never mixed.

Nothing here attacks anything: no key, signature or hash value of any real system is an input,
and the small computational checks in `validation` run on synthetic strings at toy sizes.
"""

from __future__ import annotations

MODEL_ID = "ql04-security-margins/0.1"
VALIDATION_ID = "ql04-generic-attack-validation/0.1"
SIGNATURE_MODEL_ID = "ql04-signature-margins/0.1"
FEW_TIME_ID = "ql04-few-time-validation/0.1"

# The closed set of quantity kinds. A row's kind says what sort of statement its value is.
KINDS = (
    "NORMATIVE",  # stated in a standard (NIST FIPS or SP); reproduced here, never re-derived as a claim
    "GUIDANCE",  # stated by a standards body or agency outside a standard's normative text
    "PUBLISHED_ESTIMATE",  # a figure or asymptotic cost stated in a cited publication
    "DERIVED",  # follows by arithmetic from stated formulas; no modelling choice beyond them
    "CONDITIONAL_MODEL_OUTPUT",  # depends on modelling choices or hypothetical inputs named in the row
    "MEASURED",  # observed in a computation of this laboratory on synthetic inputs
    "UNRESOLVED",  # an open assumption; the model takes no position
)
