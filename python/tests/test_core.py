"""Admission, JCS-WW and digests: rules, reference vectors and the shared fixture corpus."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import IO

import pytest
from conftest import repo_path

from walletwall_quantum import artifact, jsonstrict
from walletwall_quantum.digest import TAGS, l1_digest, l1_preimage, sha512_hex
from walletwall_quantum.jcs import CanonError, canonicalize
from walletwall_quantum.jsonstrict import AdmissionError, admit


def code(data: bytes) -> str | None:
    try:
        admit(data)
    except AdmissionError as exc:
        return exc.code
    return None


@pytest.mark.parametrize(
    ("data", "expected"),
    [
        (b"\xef\xbb\xbf{}", "BOM_NOT_ALLOWED"),
        (b'{"a":"\xed\xa0\x80"}', "INVALID_UTF8"),
        (b'{"a":1}', "NUMBER_NOT_ALLOWED"),
        (b'{"a":1e400}', "NUMBER_NOT_ALLOWED"),
        (b'{"a":"x","a":"y"}', "DUPLICATE_MEMBER"),
        (b'{"a":"x","\\u0061":"y"}', "DUPLICATE_MEMBER"),
        (b'{"a":"\\ud800"}', "LONE_SURROGATE"),
        (b'{"a":"\\udc00"}', "LONE_SURROGATE"),
        (b'{"a":"\\ud800x"}', "LONE_SURROGATE"),
        (b'{"a":NaN}', "JSON_SYNTAX"),
        (b'{"a":"x",}', "JSON_SYNTAX"),
        (b"{} {}", "JSON_SYNTAX"),
        (b"", "JSON_SYNTAX"),
        (b"[" * 65 + b"null" + b"]" * 65, "NESTING_TOO_DEEP"),
        (b"[" * 5000 + b"]" * 5000, "NESTING_TOO_DEEP"),
        (b"[" * 64 + b"null" + b"]" * 64, None),
    ],
)
def test_admission_rules(data: bytes, expected: str | None) -> None:
    assert code(data) == expected


def test_admission_size_limit() -> None:
    with pytest.raises(AdmissionError) as exc:
        admit(b'"abc"', max_bytes=4)
    assert exc.value.code == "TOO_LARGE"


def test_pointer_is_first_violation_in_document_order() -> None:
    with pytest.raises(AdmissionError) as exc:
        admit(b'{"z":{"a/b":[null,2]},"y":3}')
    assert (exc.value.code, exc.value.pointer) == ("NUMBER_NOT_ALLOWED", "/z/a~1b/1")


def test_surrogate_pass_needs_no_recursion() -> None:
    # The surrogate pass runs before the depth check, so it must handle any nesting the parser
    # accepted; CPython's C parser accepts far deeper nesting on Linux than the recursion limit.
    depth = 3 * sys.getrecursionlimit()
    nested: object = "\ud800"
    for _ in range(depth):
        nested = [nested]
    with pytest.raises(AdmissionError) as exc:
        jsonstrict._check_surrogates(nested, "")
    assert (exc.value.code, exc.value.pointer) == ("LONE_SURROGATE", "/0" * depth)


def test_admit_file_reads_at_most_one_byte_past_the_limit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "large.json"
    path.write_bytes(b'"' + b"x" * 4096 + b'"')
    requested: list[int] = []
    real_open = open

    class Spy:
        def __init__(self, fh: IO[bytes]) -> None:
            self.fh = fh

        def __enter__(self) -> Spy:
            return self

        def __exit__(self, *exc_info: object) -> None:
            self.fh.close()

        def read(self, size: int = -1) -> bytes:
            requested.append(size)
            return self.fh.read(size)

    monkeypatch.setattr(jsonstrict, "open", lambda file, mode="r": Spy(real_open(file, mode)), raising=False)
    with pytest.raises(AdmissionError) as exc:
        jsonstrict.admit_file(str(path), max_bytes=16)
    assert exc.value.code == "TOO_LARGE"
    assert requested == [17]


def test_admit_file_admits_a_file_at_the_limit(tmp_path: Path) -> None:
    path = tmp_path / "exact.json"
    path.write_bytes(b'"abc"')
    assert jsonstrict.admit_file(str(path), max_bytes=5) == "abc"


def test_sha512_known_answers() -> None:
    assert sha512_hex(b"abc") == (
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
    )


def test_tags_prefix_free_and_preimage_separator() -> None:
    for a in TAGS:
        assert all(0x21 <= ord(c) <= 0x7E for c in a)
        for b in TAGS:
            assert a == b or not b.startswith(a)
    assert l1_preimage(TAGS[2], "{}").count(b"\x00") == 1
    with pytest.raises(ValueError):
        l1_preimage("walletwall.other/0.1/x", "{}")


def test_canonicalize_refuses_numbers_and_depth() -> None:
    with pytest.raises(CanonError):
        canonicalize({"a": 1})
    with pytest.raises(CanonError):
        canonicalize({"a": 0.5})
    v: object = None
    for _ in range(65):
        v = [v]
    with pytest.raises(CanonError):
        canonicalize(v)


def test_reference_vectors() -> None:
    with open(repo_path("tests", "vectors", "jcs-ww-reference.json"), "rb") as fh:
        doc = admit(fh.read())
    refused = 0
    assert len(doc["vectors"]) >= 30
    for vec in doc["vectors"]:
        try:
            value = admit(vec["input"].encode("utf-8"))
            canonical = canonicalize(value)
        except (AdmissionError, CanonError):
            assert "canonical" not in vec, f"{vec['name']}: refused, the reference accepted"
            refused += 1
            continue
        assert "canonical" in vec, f"{vec['name']}: accepted, the reference refused"
        assert canonical == vec["canonical"], vec["name"]
        assert sha512_hex(canonical.encode("utf-8")) == vec["l0"], vec["name"]
        for tag in TAGS:
            assert l1_digest(tag, value) == vec["l1"][tag], f"{vec['name']} {tag}"
    assert refused >= 8


def _fixtures() -> list[dict]:
    with open(repo_path("tests", "vectors", "artifacts", "expected.json"), "rb") as fh:
        return admit(fh.read())["fixtures"]  # type: ignore[no-any-return]


@pytest.mark.parametrize("fx", _fixtures(), ids=lambda f: f["file"])
def test_artifact_fixture(fx: dict) -> None:
    with open(repo_path("tests", "vectors", "artifacts", fx["file"]), "rb") as fh:
        data = fh.read()
    try:
        value = admit(data)
    except AdmissionError as exc:
        assert not fx["admitted"], f"refused with {exc.code}"
        assert exc.code == fx["code"]
        if fx["pointer"] is not None:
            assert exc.pointer == fx["pointer"]
        return
    assert fx["admitted"]
    assert artifact.schema_valid(value) is fx["schemaValid"], "JSON Schema verdict"
    try:
        report = artifact.verify(value)
    except artifact.ArtifactError as exc:
        assert (exc.code, exc.stage, exc.pointer) == (fx["code"], fx["stage"], fx["pointer"])
        return
    assert fx["stage"] is None
    assert report["identity"] == fx["identity"]


def test_schema_file_is_a_valid_2020_12_schema() -> None:
    import jsonschema

    with open(artifact.schema_path(), encoding="utf-8") as fh:
        jsonschema.Draft202012Validator.check_schema(json.load(fh))


def test_schema_patterns_reject_a_trailing_line_feed() -> None:
    # The (?![\s\S]) anchor: with a plain "$", Python's re would accept "abc\n".
    with open(repo_path("tests", "vectors", "artifacts", "valid-base.json"), "rb") as fh:
        v = admit(fh.read())
    v["experiment"]["runId"] = "run-fixture-0001\n"
    assert artifact.schema_valid(v) is False
