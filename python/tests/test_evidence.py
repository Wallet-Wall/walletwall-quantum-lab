"""Evidence packages: build, check and tamper detection (mirror of the Rust tamper tests)."""

from __future__ import annotations

import os
import shutil

import pytest
from conftest import repo_path

from walletwall_quantum import evidence


def make_package(root: str) -> str:
    os.makedirs(os.path.join(root, "ql02"), exist_ok=True)
    with open(os.path.join(root, "notes.txt"), "wb") as fh:
        fh.write(b"synthetic evidence\n")
    shutil.copy(repo_path("tests", "vectors", "artifacts", "valid-base.json"), os.path.join(root, "ql02", "model.json"))
    pkg = evidence.build(root, "EVIDENCE_PACKAGE", "tamper-test-package")
    evidence.write(root, pkg)
    return pkg["identity"]  # type: ignore[no-any-return]


def codes(root: str) -> list[str]:
    return [c for c, _ in evidence.check(root)["findings"]]


def test_clean_package(tmp_path: object) -> None:
    root = str(tmp_path)
    ident = make_package(root)
    rep = evidence.check(root)
    assert evidence.passed(rep) and rep["identity"] == ident and rep["filesChecked"] == 2
    assert len(rep["artifacts"]) == 1


@pytest.mark.parametrize(
    ("mutate", "expected"),
    [
        (lambda r: open(os.path.join(r, "notes.txt"), "wb").write(b"synthetic evidencE\n"), ["DIGEST_MISMATCH"]),
        (lambda r: open(os.path.join(r, "notes.txt"), "wb").write(b"synthetic evidence!\n"), ["SIZE_MISMATCH", "DIGEST_MISMATCH"]),
        (
            lambda r: (os.remove(os.path.join(r, "notes.txt")), open(os.path.join(r, "extra.txt"), "wb").write(b"x")),
            ["MISSING_FILE", "EXTRA_FILE"],
        ),
        (lambda r: open(os.path.join(r, evidence.SUMS_FILE), "wb").write(b""), ["SUMS_MISMATCH"]),
        (lambda r: open(os.path.join(r, evidence.IDENTITY_FILE), "wb").write(b"0  MANIFEST.wwip.json\n"), ["IDENTITY_MISMATCH"]),
    ],
)
def test_tampering_is_detected(tmp_path: object, mutate: object, expected: list[str]) -> None:
    root = str(tmp_path)
    make_package(root)
    mutate(root)  # type: ignore[operator]
    assert codes(root) == expected


def test_edited_manifest_changes_identity(tmp_path: object) -> None:
    root = str(tmp_path)
    make_package(root)
    p = os.path.join(root, evidence.MANIFEST_FILE)
    with open(p, encoding="utf-8") as fh:
        text = fh.read()
    with open(p, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text.replace("tamper-test-package", "tamper-test-packagf"))
    assert codes(root) == ["IDENTITY_MISMATCH"]


def test_tampered_artifact_survives_a_rebuilt_package_but_not_its_commitment(tmp_path: object) -> None:
    root = str(tmp_path)
    make_package(root)
    p = os.path.join(root, "ql02", "model.json")
    with open(p, encoding="utf-8") as fh:
        text = fh.read()
    with open(p, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text.replace('"value":"0.5"', '"value":"0.6"'))
    evidence.write(root, evidence.build(root, "EVIDENCE_PACKAGE", "tamper-test-package"))
    assert codes(root) == ["ARTIFACT_NOT_VERIFIED"]


@pytest.mark.parametrize(
    ("path", "reason"),
    [
        ("a//b", "EMPTY_SEGMENT"),
        ("a/../b", "DOT_SEGMENT"),
        ("-a", "LEADING_HYPHEN"),
        ("a.", "TRAILING_DOT"),
        ("a b", "CHARACTER"),
        ("con.txt", "RESERVED_NAME"),
        ("x/LPT1", "RESERVED_NAME"),
        ("a" * 65, "SEGMENT_TOO_LONG"),
        ("ql01/run-1/result.json", None),
    ],
)
def test_rel_path_grammar(path: str, reason: str | None) -> None:
    assert evidence.check_rel_path(path) == reason


def test_path_set_rules() -> None:
    with pytest.raises(evidence.EvidenceError) as exc:
        evidence.check_path_set(["Docs/x", "docs/y"], [])
    assert exc.value.code == "CASE_FOLD_COLLISION"
    with pytest.raises(evidence.EvidenceError) as exc:
        evidence.check_path_set(["a", "a/b"], [])
    assert exc.value.code == "PATH_PREFIX_CONFLICT"
