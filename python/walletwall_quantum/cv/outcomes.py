"""The outcome vocabulary for external conformance batteries, and the rules that map a batch result to it.

One executed case gets exactly one outcome:

- ``accepted-valid``: the battery marks the input valid and the implementation produced the expected result
  (a matching public key, a byte-identical signature, or an accepting verification).
- ``rejected-invalid``: the battery marks the input invalid and the implementation refused or rejected it.
- ``composite-pass``: a battery test that bundles several checks and reports one verdict passed.
- ``unsupported``: the implementation does not provide the operation (no emulation is attempted).
- ``unavailable``: the implementation could not be started in this environment.
- ``harness-failure``: the adapter or the battery driver failed; nothing is known about the implementation.
- ``aborted``: the implementation panicked instead of returning a result.
- ``disagreement``: the result contradicts the battery's expectation.
- ``unassessed``: the case was not executed (no vector, or a step it depends on did not produce its input).

Only the first three are passes. Every other outcome is counted on its own and never added to a pass count; a
summary is "all passed" only when every case is a pass.

A rejection carries a mode: ``implementation`` (the code under test returned false or an error) or ``interface``
(the input could not be expressed in the implementation's fixed-size interface, so the adapter refused it before
the implementation saw it). A disagreement carries the mode ``refused`` when the implementation gave no answer to an
input the battery marks valid (it, or the tool around it, declined the input); without a mode it gave a wrong answer:
it accepted an invalid input, rejected a valid one after processing it, or produced different bytes. A refusal is not
evidence of a wrong computation, and the defect register treats the two differently.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Mapping
from typing import Any

ACCEPTED_VALID = "accepted-valid"
REJECTED_INVALID = "rejected-invalid"
COMPOSITE_PASS = "composite-pass"  # noqa: S105 - an outcome name, not a credential
UNSUPPORTED = "unsupported"
UNAVAILABLE = "unavailable"
HARNESS_FAILURE = "harness-failure"
ABORTED = "aborted"
DISAGREEMENT = "disagreement"
UNASSESSED = "unassessed"

ORDER = (
    ACCEPTED_VALID,
    REJECTED_INVALID,
    COMPOSITE_PASS,
    UNSUPPORTED,
    UNAVAILABLE,
    HARNESS_FAILURE,
    ABORTED,
    DISAGREEMENT,
    UNASSESSED,
)
PASSING = frozenset({ACCEPTED_VALID, REJECTED_INVALID, COMPOSITE_PASS})

MODE_IMPLEMENTATION = "implementation"
MODE_INTERFACE = "interface"
MODE_REFUSED = "refused"
REFUSED_PREFIX = "refused"

PANIC_PREFIX = "the implementation panicked"
# Refusals the adapters issue themselves because the implementation's interface takes fixed-size values. The wwcv
# batch runner prefixes the first three with "malformed operation: ".
INTERFACE_REFUSALS = (
    "seed must be 32 bytes",
    "rnd must be 32 bytes",
    "seed length",
    "mu must be 64 bytes",
    "private key length",
    "public key length",
    "signature length",
)
MALFORMED_PREFIX = "malformed operation: "

Result = Mapping[str, Any]
Verdict = tuple[str, str, str]  # (outcome, rejection mode or "", explanation)


def is_pass(outcome: str) -> bool:
    return outcome in PASSING


def _detail(got: Result) -> str:
    return str(got.get("detail", ""))


def interface_refusal(detail: str) -> bool:
    text = detail[len(MALFORMED_PREFIX) :] if detail.startswith(MALFORMED_PREFIX) else detail
    return text in INTERFACE_REFUSALS


def _error(got: Result, expected_valid: bool) -> Verdict:
    """An ``error`` result: a panic, an adapter refusal, an adapter fault or a refusal by the implementation."""
    detail = _detail(got)
    if detail.startswith(PANIC_PREFIX):
        return ABORTED, "", detail[:200]
    if interface_refusal(detail):
        if expected_valid:
            return HARNESS_FAILURE, "", f"the adapter refused an input the battery marks valid: {detail[:160]}"
        return REJECTED_INVALID, MODE_INTERFACE, detail[:200]
    if detail.startswith((MALFORMED_PREFIX, "adapter: ")):
        return HARNESS_FAILURE, "", detail[:200]
    if expected_valid:
        return DISAGREEMENT, MODE_REFUSED, f"refused an input the battery marks valid: {detail[:160]}"
    return REJECTED_INVALID, MODE_IMPLEMENTATION, detail[:200]


def classify_keygen(expected_valid: bool, expected_pk: str | None, got: Result) -> Verdict:
    status = got.get("status")
    if status == "unsupported":
        return UNSUPPORTED, "", _detail(got)[:200]
    if status == "error":
        return _error(got, expected_valid)
    if status != "ok" or not isinstance(got.get("pk"), str) or not isinstance(got.get("sk"), str):
        return HARNESS_FAILURE, "", f"key generation result has no usable status or key: {status!r}"
    if not expected_valid:
        return DISAGREEMENT, "", "generated a key from a seed the battery marks invalid"
    if expected_pk is None:
        return UNASSESSED, "", "the battery gives no public key to compare with"
    if got["pk"] == expected_pk:
        return ACCEPTED_VALID, "", ""
    return DISAGREEMENT, "", "the public key differs from the battery's"


def classify_sign(expected_valid: bool, expected_signature: str | None, got: Result) -> Verdict:
    status = got.get("status")
    if status == "unsupported":
        return UNSUPPORTED, "", _detail(got)[:200]
    if status == "error":
        return _error(got, expected_valid)
    if status != "ok" or not isinstance(got.get("signature"), str):
        return HARNESS_FAILURE, "", f"signing result has no usable status or signature: {status!r}"
    if not expected_valid:
        return DISAGREEMENT, "", "produced a signature for an input the battery marks invalid"
    if expected_signature is None:
        return UNASSESSED, "", "the battery gives no signature to compare with"
    if got["signature"] == expected_signature:
        return ACCEPTED_VALID, "", ""
    return DISAGREEMENT, "", "the signature differs from the battery's"


def classify_verify(expected_valid: bool, got: Result) -> Verdict:
    status = got.get("status")
    if status == "unsupported":
        return UNSUPPORTED, "", _detail(got)[:200]
    if status == "error":
        return _error(got, expected_valid)
    valid = got.get("valid")
    if status != "ok" or not isinstance(valid, bool):
        return HARNESS_FAILURE, "", f"verification result has no usable status or verdict: {status!r}"
    detail = _detail(got)
    if valid:
        if expected_valid:
            return ACCEPTED_VALID, "", ""
        return DISAGREEMENT, "", "accepted a signature the battery marks invalid"
    if expected_valid:
        mode = MODE_REFUSED if detail.startswith(REFUSED_PREFIX) else ""
        return DISAGREEMENT, mode, f"rejected a signature the battery marks valid: {detail[:160]}"
    return REJECTED_INVALID, (MODE_INTERFACE if interface_refusal(detail) else MODE_IMPLEMENTATION), detail[:200]


def refusal(got: Result) -> bool:
    """A result that is no answer: an error that is not a panic, or a verification the tool declined to perform."""
    status, detail = got.get("status"), _detail(got)
    if status == "error":
        return not detail.startswith(PANIC_PREFIX)
    return status == "ok" and got.get("valid") is False and detail.startswith(REFUSED_PREFIX)


def limited(operation: str, message: str, got: Result, limits: Mapping[str, str]) -> str | None:
    """The reason, when this result is a refusal of an empty message by an implementation that was measured, with a
    valid input, to refuse every empty message for this operation. Such a case is unsupported whatever the battery
    expected: the refusal says nothing about the property under test."""
    reason = limits.get(operation)
    return reason if reason and message == "" and refusal(got) else None


def tally(outcomes: Iterable[str]) -> dict[str, str]:
    """Counts per outcome, every outcome present, as strings (records hold no JSON numbers)."""
    c = Counter(outcomes)
    unknown = set(c) - set(ORDER)
    if unknown:
        raise ValueError(f"unknown outcome {sorted(unknown)}")
    return {o: str(c.get(o, 0)) for o in ORDER}


def passes(counts: Mapping[str, str]) -> int:
    return sum(int(counts.get(o, "0")) for o in PASSING)


def total(counts: Mapping[str, str]) -> int:
    return sum(int(counts.get(o, "0")) for o in ORDER)


def all_passed(counts: Mapping[str, str]) -> bool:
    """True only for a non-empty set of cases in which every case is a pass."""
    n = total(counts)
    return n > 0 and passes(counts) == n
