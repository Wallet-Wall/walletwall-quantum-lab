"""The research artifact contract 0.1 (mirror of crates/lab-core/src/artifact.rs).

Two independent checks are available:
- `validate`: a hand-written port of the Rust validator (same order, codes and pointers);
- `schema_valid`: the normative JSON Schema (schemas/artifact-0.1.schema.json) via jsonschema.
`verify` runs `validate`, recomputes both commitments and returns the artifact identity.
"""

from __future__ import annotations

import json
import os
import re
from typing import Any

from .digest import TAG_LAB_ARTIFACT, TAG_LAB_INPUTS, TAG_LAB_RESULTS, is_hex512, l1_digest
from .jsonstrict import push_token

ARTIFACT_TYPE = "walletwall.quantum-lab.artifact"
ARTIFACT_VERSION = "0.1"
KINDS = ("SIMULATION_RESULT", "RESOURCE_ESTIMATE", "BENCHMARK_RAW", "BENCHMARK_SUMMARY", "TEST_FIXTURE")
CAPABILITIES = ("QL-01", "QL-02", "QL-03", "QL-04")
LANGUAGES = ("rust", "python")
ECOSYSTEMS = ("crates.io", "PyPI", "toolchain", "system")
ROOT_MEMBERS = (
    "type",
    "artifactVersion",
    "kind",
    "experiment",
    "provenance",
    "inputs",
    "assumptions",
    "results",
    "commitments",
    "verification",
    "limitations",
    "nonClaims",
)

_ID = re.compile(r"[a-z0-9][a-z0-9._-]{2,127}")
_VERSION = re.compile(r"[0-9A-Za-z.+-]{1,64}")
_COMMIT = re.compile(r"unknown|[0-9a-f]{40}|[0-9a-f]{64}")
_UTC = re.compile(r"[0-9]{4}-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])T([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]Z")
_ASSUMPTION_ID = re.compile(r"[A-Z][A-Z0-9-]{0,31}")
_ENV_KEY = re.compile(r"[A-Za-z0-9._-]{1,64}")
_PRINTABLE = re.compile(r"[ -~]*")


class ArtifactError(Exception):
    STAGES = {"COMMITMENT_MISMATCH": "commitment", "CANONICALIZATION": "canonicalization"}

    def __init__(self, code: str, pointer: str) -> None:
        super().__init__(f"{code} at {pointer!r}")
        self.code = code
        self.pointer = pointer

    @property
    def stage(self) -> str:
        return self.STAGES.get(self.code, "schema")


def is_printable_ascii(s: str) -> bool:
    return _PRINTABLE.fullmatch(s) is not None


def is_id(s: Any) -> bool:
    return isinstance(s, str) and _ID.fullmatch(s) is not None


def is_text(s: str) -> bool:
    return 1 <= len(s) <= 4096 and is_printable_ascii(s)


def is_short_text(s: str) -> bool:
    return 1 <= len(s) <= 128 and is_printable_ascii(s)


def _grammar(rx: re.Pattern[str]) -> Any:
    return lambda s: rx.fullmatch(s) is not None


def _check_ascii(v: Any, ptr: str) -> None:
    if isinstance(v, str):
        if not is_printable_ascii(v):
            raise ArtifactError("NON_ASCII_TEXT", ptr)
    elif isinstance(v, list):
        for i, item in enumerate(v):
            _check_ascii(item, push_token(ptr, str(i)))
    elif isinstance(v, dict):
        for k, item in v.items():
            p = push_token(ptr, k)
            if not is_printable_ascii(k):
                raise ArtifactError("NON_ASCII_TEXT", p)
            _check_ascii(item, p)


def _closed(v: Any, ptr: str, members: tuple[str, ...]) -> None:
    if not isinstance(v, dict):
        raise ArtifactError("WRONG_JSON_TYPE", ptr)
    for k in v:
        if k not in members:
            raise ArtifactError("UNKNOWN_MEMBER", push_token(ptr, k))
    for m in members:
        if m not in v:
            raise ArtifactError("MISSING_MEMBER", push_token(ptr, m))


def _string_with(v: dict[str, Any], ptr: str, name: str, ok: Any) -> None:
    p = push_token(ptr, name)
    s = v[name]
    if not isinstance(s, str):
        raise ArtifactError("WRONG_JSON_TYPE", p)
    if not ok(s):
        raise ArtifactError("INVALID_VALUE", p)


def _string_in(v: dict[str, Any], ptr: str, name: str, allowed: tuple[str, ...]) -> None:
    _string_with(v, ptr, name, lambda s: s in allowed)


def _boolean(v: dict[str, Any], ptr: str, name: str) -> None:
    if not isinstance(v[name], bool):
        raise ArtifactError("WRONG_JSON_TYPE", push_token(ptr, name))


def _object_member(v: dict[str, Any], ptr: str, name: str, members: tuple[str, ...]) -> dict[str, Any]:
    m = v[name]
    _closed(m, push_token(ptr, name), members)
    return m  # type: ignore[no-any-return]


def _array_member(v: dict[str, Any], ptr: str, name: str, non_empty: bool) -> list[Any]:
    p = push_token(ptr, name)
    items = v[name]
    if not isinstance(items, list):
        raise ArtifactError("WRONG_JSON_TYPE", p)
    if non_empty and not items:
        raise ArtifactError("EMPTY_LIST", p)
    return items


def _text_list(v: dict[str, Any], ptr: str, name: str) -> None:
    p = push_token(ptr, name)
    for i, item in enumerate(_array_member(v, ptr, name, True)):
        ip = push_token(p, str(i))
        if not isinstance(item, str):
            raise ArtifactError("WRONG_JSON_TYPE", ip)
        if not is_text(item):
            raise ArtifactError("INVALID_VALUE", ip)


def validate(v: Any) -> None:
    """Raise ArtifactError for the first contract violation (same order as the Rust validator)."""
    if not isinstance(v, dict):
        raise ArtifactError("NOT_AN_OBJECT", "")
    if v.get("type") != ARTIFACT_TYPE:
        raise ArtifactError("WRONG_TYPE", "/type")
    if v.get("artifactVersion") != ARTIFACT_VERSION:
        raise ArtifactError("UNSUPPORTED_VERSION", "/artifactVersion")
    _check_ascii(v, "")
    _closed(v, "", ROOT_MEMBERS)
    _string_in(v, "", "kind", KINDS)
    exp = _object_member(v, "", "experiment", ("id", "capability", "title", "runId"))
    _string_with(exp, "/experiment", "id", is_id)
    _string_in(exp, "/experiment", "capability", CAPABILITIES)
    _string_with(exp, "/experiment", "title", is_text)
    _string_with(exp, "/experiment", "runId", is_id)
    prov = _object_member(v, "", "provenance", ("producer", "sourceRevision", "dependencies", "environment", "recordedAt"))
    producer = _object_member(prov, "/provenance", "producer", ("name", "version", "language"))
    _string_with(producer, "/provenance/producer", "name", is_id)
    _string_with(producer, "/provenance/producer", "version", _grammar(_VERSION))
    _string_in(producer, "/provenance/producer", "language", LANGUAGES)
    rev = _object_member(prov, "/provenance", "sourceRevision", ("vcs", "commit", "dirty"))
    _string_in(rev, "/provenance/sourceRevision", "vcs", ("git",))
    _string_with(rev, "/provenance/sourceRevision", "commit", _grammar(_COMMIT))
    _boolean(rev, "/provenance/sourceRevision", "dirty")
    for i, dep in enumerate(_array_member(prov, "/provenance", "dependencies", False)):
        p = f"/provenance/dependencies/{i}"
        _closed(dep, p, ("ecosystem", "name", "version"))
        _string_in(dep, p, "ecosystem", ECOSYSTEMS)
        _string_with(dep, p, "name", is_short_text)
        _string_with(dep, p, "version", is_short_text)
    env = prov["environment"]
    if not isinstance(env, dict):
        raise ArtifactError("WRONG_JSON_TYPE", "/provenance/environment")
    for k, val in env.items():
        p = push_token("/provenance/environment", k)
        if _ENV_KEY.fullmatch(k) is None:
            raise ArtifactError("INVALID_VALUE", p)
        if not isinstance(val, str):
            raise ArtifactError("WRONG_JSON_TYPE", p)
        if not is_text(val):
            raise ArtifactError("INVALID_VALUE", p)
    rec = prov["recordedAt"]
    if rec is not None:
        if not isinstance(rec, str):
            raise ArtifactError("WRONG_JSON_TYPE", "/provenance/recordedAt")
        if _UTC.fullmatch(rec) is None:
            raise ArtifactError("INVALID_VALUE", "/provenance/recordedAt")
    if not isinstance(v["inputs"], dict):
        raise ArtifactError("WRONG_JSON_TYPE", "/inputs")
    for i, a in enumerate(_array_member(v, "", "assumptions", True)):
        p = f"/assumptions/{i}"
        _closed(a, p, ("id", "statement", "source"))
        _string_with(a, p, "id", _grammar(_ASSUMPTION_ID))
        _string_with(a, p, "statement", is_text)
        _string_with(a, p, "source", is_text)
    if not isinstance(v["results"], dict):
        raise ArtifactError("WRONG_JSON_TYPE", "/results")
    com = _object_member(v, "", "commitments", ("digestAlgorithm", "canonicalization", "inputs", "results"))
    _string_in(com, "/commitments", "digestAlgorithm", ("SHA-512",))
    _string_in(com, "/commitments", "canonicalization", ("RFC8785",))
    _string_with(com, "/commitments", "inputs", is_hex512)
    _string_with(com, "/commitments", "results", is_hex512)
    ver = _object_member(v, "", "verification", ("deterministic", "procedure", "reproduce"))
    _boolean(ver, "/verification", "deterministic")
    _string_with(ver, "/verification", "procedure", is_text)
    _string_with(ver, "/verification", "reproduce", is_text)
    _text_list(v, "", "limitations")
    _text_list(v, "", "nonClaims")


def verify(v: Any) -> dict[str, str]:
    """Validate and recompute the commitments; returns identity and both commitments."""
    validate(v)
    ic = l1_digest(TAG_LAB_INPUTS, v["inputs"])
    rc = l1_digest(TAG_LAB_RESULTS, v["results"])
    if v["commitments"]["inputs"] != ic:
        raise ArtifactError("COMMITMENT_MISMATCH", "/commitments/inputs")
    if v["commitments"]["results"] != rc:
        raise ArtifactError("COMMITMENT_MISMATCH", "/commitments/results")
    return {"identity": l1_digest(TAG_LAB_ARTIFACT, v), "inputsCommitment": ic, "resultsCommitment": rc}


_SCHEMA_VALIDATOR: Any = None


def schema_path() -> str:
    here = os.path.dirname(os.path.abspath(__file__))
    return os.path.join(here, os.pardir, os.pardir, "schemas", "artifact-0.1.schema.json")


def schema_valid(v: Any) -> bool:
    """Check against the normative JSON Schema (jsonschema, Draft 2020-12)."""
    global _SCHEMA_VALIDATOR
    if _SCHEMA_VALIDATOR is None:
        import jsonschema

        with open(schema_path(), encoding="utf-8") as fh:
            schema = json.load(fh)
        jsonschema.Draft202012Validator.check_schema(schema)
        _SCHEMA_VALIDATOR = jsonschema.Draft202012Validator(schema)
    return bool(_SCHEMA_VALIDATOR.is_valid(v))


def build(
    *,
    kind: str,
    experiment: dict[str, str],
    provenance: dict[str, Any],
    inputs: dict[str, Any],
    assumptions: list[dict[str, str]],
    results: dict[str, Any],
    verification: dict[str, Any],
    limitations: list[str],
    non_claims: list[str],
) -> dict[str, Any]:
    """Assemble an artifact, add both commitments and validate it."""
    v = {
        "type": ARTIFACT_TYPE,
        "artifactVersion": ARTIFACT_VERSION,
        "kind": kind,
        "experiment": experiment,
        "provenance": provenance,
        "inputs": inputs,
        "assumptions": assumptions,
        "results": results,
        "commitments": {
            "digestAlgorithm": "SHA-512",
            "canonicalization": "RFC8785",
            "inputs": l1_digest(TAG_LAB_INPUTS, inputs),
            "results": l1_digest(TAG_LAB_RESULTS, results),
        },
        "verification": verification,
        "limitations": limitations,
        "nonClaims": non_claims,
    }
    validate(v)
    return v
