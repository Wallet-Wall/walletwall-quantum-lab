"""The regression framework's vocabulary: what one observation is, and what a comparison can find.

An observation is one subject's outcome on one input, read against the input's expectation. Three observation classes
pass; every other class, including an input the subject cannot take and an input nobody ran, never counts as passed.
A regression class is what a comparison of a candidate with its reference reports. The names are fixed by the
framework's schema version (verifier-regression v1); a later version may add classes, never rename these.
"""

from __future__ import annotations

SCHEMA_VERSION = "1"

#: Harness outcome codes (evm/src/vreg.mjs and, for the sealed baseline, evm/src/emc.mjs).
OUTCOMES = (
    "ACCEPT",  # the verifier answered true
    "REJECT",  # the verifier answered false
    "REVERT",  # the verifier reverted: the input never reached the primitive as a verification
    "KEY_REFUSED",  # the vendor's key preparation refused the key
    "NOT_EXPRESSIBLE",  # the entry cannot take this input (for example a context on an empty-context entry)
    "NO_VERDICT",  # out of gas under the per-transaction cap, also as a direct call
    "UNEXPECTED",  # return data of the wrong shape: the harness cannot read an answer
    "HARNESS_ERROR",  # the harness failed (exception, adapter calls a function the build does not have)
    "NOT_EXECUTED",  # no observation exists for this input
)

#: Observation classes, in report order.
OBSERVATION_CLASSES = (
    "accepted-valid",
    "rejected-invalid",
    "refused-invalid",
    "false-accept",
    "false-reject",
    "refused-valid",
    "unsupported",
    "no-verdict",
    "harness-failure",
    "not-executed",
)

#: The only classes that count as passed.
PASSING = frozenset({"accepted-valid", "rejected-invalid", "refused-invalid"})

#: Regression classes a comparison reports, in report order.
REGRESSION_CLASSES = (
    "FALSE_ACCEPTANCE",
    "FALSE_REJECTION",
    "INTERFACE_REFUSAL",
    "UNSUPPORTED_INPUT",
    "NO_VERDICT",
    "HARNESS_INDUCED_FAILURE",
    "RESOURCE_COST_REGRESSION",
    "KEY_BINDING_CHANGE",
)

REFUSALS = ("REVERT", "KEY_REFUSED")
ANSWERS = ("ACCEPT", "REJECT")


def classify(expected: str, outcome: str) -> str:
    """One observation against its expectation ("valid" or "invalid"). Raises on an unknown code or expectation."""
    if expected not in ("valid", "invalid"):
        raise ValueError(f"unknown expectation {expected!r}")
    if outcome not in OUTCOMES:
        raise ValueError(f"unknown outcome {outcome!r}")
    if outcome == "NOT_EXPRESSIBLE":
        return "unsupported"
    if outcome == "NO_VERDICT":
        return "no-verdict"
    if outcome in ("UNEXPECTED", "HARNESS_ERROR"):
        return "harness-failure"
    if outcome == "NOT_EXECUTED":
        return "not-executed"
    if outcome == "ACCEPT":
        return "accepted-valid" if expected == "valid" else "false-accept"
    if outcome == "REJECT":
        return "false-reject" if expected == "valid" else "rejected-invalid"
    return "refused-valid" if expected == "valid" else "refused-invalid"


def is_pass(observation_class: str) -> bool:
    """True only for the three passing classes; unknown classes raise."""
    if observation_class not in OBSERVATION_CLASSES:
        raise ValueError(f"unknown observation class {observation_class!r}")
    return observation_class in PASSING


def level(outcome: str) -> str:
    """Where an outcome sits: an answer (the primitive ran), a refusal (it did not), or neither."""
    if outcome in ANSWERS:
        return "answer"
    if outcome in REFUSALS:
        return "refusal"
    return "none"
