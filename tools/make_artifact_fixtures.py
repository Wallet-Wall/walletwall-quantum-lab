#!/usr/bin/env python3
"""Generate the cross-language artifact fixture corpus in tests/vectors/artifacts/.

Each fixture is one byte-exact file plus its expected outcome, declared HERE by construction
(the expectation is not computed by either validator). Both the Rust tests
(crates/lab-core/tests/fixtures.rs) and the Python tests (python/tests/test_cross_language.py)
check every fixture against these expectations. The valid fixtures also record the artifact
identity computed by the Python implementation, which the Rust tests must reproduce.

Usage: python tools/make_artifact_fixtures.py   (from the repository root)
"""

from __future__ import annotations

import copy
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), os.pardir, "python"))

from walletwall_quantum import artifact  # noqa: E402
from walletwall_quantum.jcs import canonicalize  # noqa: E402

OUT = os.path.join("tests", "vectors", "artifacts")
BS = chr(92)


def base() -> dict:
    return artifact.build(
        kind="TEST_FIXTURE",
        experiment={"id": "fixture-base", "capability": "QL-02", "title": "Cross-language fixture", "runId": "run-fixture-0001"},
        provenance={
            "producer": {"name": "make-artifact-fixtures", "version": "0.1.0", "language": "python"},
            "sourceRevision": {"vcs": "git", "commit": "unknown", "dirty": True},
            "dependencies": [{"ecosystem": "toolchain", "name": "none", "version": "0"}],
            "environment": {"os": "fixture"},
            "recordedAt": "2026-12-05T00:00:00Z",
        },
        inputs={"n": "3", "nested": {"list": ["a", True, None]}},
        assumptions=[{"id": "FX-1", "statement": "Synthetic fixture.", "source": "tools/make_artifact_fixtures.py"}],
        results={"value": "0.5", "items": ["x", "y"]},
        verification={
            "deterministic": True,
            "procedure": "Recompute the commitments.",
            "reproduce": "python tools/make_artifact_fixtures.py",
        },
        limitations=["Fixture only."],
        non_claims=["No scientific claim."],
    )


def text(v: object) -> bytes:
    return (canonicalize(v) + "\n").encode("utf-8")


def main() -> int:
    os.makedirs(OUT, exist_ok=True)
    b = base()
    bt = text(b)
    ident = artifact.verify(b)["identity"]
    fixtures: list[dict] = []

    def add(
        name: str,
        data: bytes,
        admitted: bool,
        stage: str | None,
        code: str | None,
        pointer: str | None,
        schema_valid: bool | None,
        identity: str | None = None,
    ) -> None:
        with open(os.path.join(OUT, name), "wb") as fh:
            fh.write(data)
        fixtures.append(
            {
                "file": name,
                "admitted": admitted,
                "stage": stage,
                "code": code,
                "pointer": pointer,
                "schemaValid": schema_valid,
                "identity": identity,
            }
        )

    def mutated(f) -> bytes:  # type: ignore[no-untyped-def]
        v = copy.deepcopy(b)
        f(v)
        return text(v)

    # Valid.
    add("valid-base.json", bt, True, None, None, None, True, ident)
    pretty = json.dumps(dict(reversed(list(b.items()))), indent=2, ensure_ascii=True).encode("ascii") + b"\n"
    add("valid-reformatted.json", pretty, True, None, None, None, True, ident)

    # Admission (byte level).
    add("adm-bom.json", b"\xef\xbb\xbf" + bt, False, "admission", "BOM_NOT_ALLOWED", None, None)
    add("adm-invalid-utf8.json", bt.replace(b'"value":"0.5"', b'"value":"0.5\xff"'), False, "admission", "INVALID_UTF8", None, None)
    add("adm-number.json", bt.replace(b'"value":"0.5"', b'"value":0.5'), False, "admission", "NUMBER_NOT_ALLOWED", "/results/value", None)
    add("adm-duplicate.json", b'{"verification":"x",' + bt[1:], False, "admission", "DUPLICATE_MEMBER", "/verification", None)
    lone = (BS + "ud800").encode("ascii")
    add(
        "adm-lone-surrogate.json",
        bt.replace(b'"value":"0.5"', b'"value":"' + lone + b'"'),
        False,
        "admission",
        "LONE_SURROGATE",
        None,
        None,
    )
    add("adm-nan.json", bt.replace(b'"value":"0.5"', b'"value":NaN'), False, "admission", "JSON_SYNTAX", None, None)
    add("adm-trailing.json", bt + b" x", False, "admission", "JSON_SYNTAX", None, None)
    deep = b"[" * 70 + b"]" * 70
    add(
        "adm-deep.json",
        bt.replace(b'"n":"3"', b'"deep":' + deep + b',"n":"3"'),
        False,
        "admission",
        "NESTING_TOO_DEEP",
        "/inputs/deep" + "/0" * 63,
        None,
    )

    # Schema (admitted; the contract is violated).
    add("sch-not-object.json", b"[]\n", True, "schema", "NOT_AN_OBJECT", "", False)
    add(
        "sch-wrong-type.json",
        mutated(lambda v: v.update(type="walletwall.quantum-lab.other")),
        True,
        "schema",
        "WRONG_TYPE",
        "/type",
        False,
    )
    add(
        "sch-version.json",
        mutated(lambda v: v.update(artifactVersion="0.2")),
        True,
        "schema",
        "UNSUPPORTED_VERSION",
        "/artifactVersion",
        False,
    )
    add("sch-unknown-member.json", mutated(lambda v: v.update(extra=None)), True, "schema", "UNKNOWN_MEMBER", "/extra", False)
    add("sch-missing-member.json", mutated(lambda v: v.pop("nonClaims")), True, "schema", "MISSING_MEMBER", "/nonClaims", False)
    add(
        "sch-non-ascii.json",
        bt.replace(b'"value":"0.5"', b'"value":"caf' + (BS + "u00e9").encode("ascii") + b'"'),
        True,
        "schema",
        "NON_ASCII_TEXT",
        "/results/value",
        False,
    )
    add(
        "sch-newline-in-id.json",
        bt.replace(b'"id":"fixture-base"', b'"id":"fixture-base' + (BS + "n").encode("ascii") + b'"'),
        True,
        "schema",
        "NON_ASCII_TEXT",
        "/experiment/id",
        False,
    )
    add(
        "sch-bad-commit.json",
        mutated(lambda v: v["provenance"]["sourceRevision"].update(commit="ABCDEF")),
        True,
        "schema",
        "INVALID_VALUE",
        "/provenance/sourceRevision/commit",
        False,
    )
    add("sch-empty-limitations.json", mutated(lambda v: v.update(limitations=[])), True, "schema", "EMPTY_LIST", "/limitations", False)
    add(
        "sch-upper-hex.json",
        mutated(lambda v: v["commitments"].update(inputs=v["commitments"]["inputs"].upper())),
        True,
        "schema",
        "INVALID_VALUE",
        "/commitments/inputs",
        False,
    )
    add(
        "sch-string-boolean.json",
        mutated(lambda v: v["verification"].update(deterministic="true")),
        True,
        "schema",
        "WRONG_JSON_TYPE",
        "/verification/deterministic",
        False,
    )
    add(
        "sch-bad-date.json",
        mutated(lambda v: v["provenance"].update(recordedAt="2026-12-05 00:00:00Z")),
        True,
        "schema",
        "INVALID_VALUE",
        "/provenance/recordedAt",
        False,
    )

    # Commitments (schema-valid, but the commitments do not recompute).
    add(
        "com-results-tampered.json",
        mutated(lambda v: v["results"].update(value="0.6")),
        True,
        "commitment",
        "COMMITMENT_MISMATCH",
        "/commitments/results",
        True,
    )
    add(
        "com-inputs-tampered.json",
        mutated(lambda v: v["inputs"].update(n="4")),
        True,
        "commitment",
        "COMMITMENT_MISMATCH",
        "/commitments/inputs",
        True,
    )

    def swap(v: dict) -> None:
        c = v["commitments"]
        c["inputs"], c["results"] = c["results"], c["inputs"]

    add("com-swapped.json", mutated(swap), True, "commitment", "COMMITMENT_MISMATCH", "/commitments/inputs", True)

    doc = {"generator": "tools/make_artifact_fixtures.py", "fixtures": fixtures}
    with open(os.path.join(OUT, "expected.json"), "wb") as fh:
        fh.write((canonicalize(doc) + "\n").encode("utf-8"))
    print(f"wrote {len(fixtures)} fixtures to {OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
