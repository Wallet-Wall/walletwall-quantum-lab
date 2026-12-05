"""Cross-language compatibility: artifacts and evidence packages made by one language are
verified by the other, and both compute the same identities."""

from __future__ import annotations

import os
import shutil
import subprocess

from conftest import repo_path

from walletwall_quantum import artifact, evidence
from walletwall_quantum.jsonstrict import admit


def run(cmd: list[str], cwd: str | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, capture_output=True, text=True, cwd=cwd, timeout=600, check=False)


def identity_from(stdout: str, label: str) -> str:
    for line in stdout.splitlines():
        if line.strip().startswith(label):
            return line.split()[-1]
    raise AssertionError(f"{label} not in output:\n{stdout}")


def test_rust_verifies_a_python_artifact(wwql: str) -> None:
    path = repo_path("tests", "vectors", "artifacts", "valid-base.json")
    with open(path, "rb") as fh:
        expected = artifact.verify(admit(fh.read()))["identity"]
    r = run([wwql, "artifact", "verify", path])
    assert r.returncode == 0, r.stderr
    assert identity_from(r.stdout, "identity") == expected


def test_rust_rejects_a_tampered_python_artifact(wwql: str) -> None:
    r = run([wwql, "artifact", "verify", repo_path("tests", "vectors", "artifacts", "com-results-tampered.json")])
    assert r.returncode == 1 and "COMMITMENT_MISMATCH" in (r.stdout + r.stderr)


def test_python_verifies_a_rust_artifact(wwql: str, tmp_path: object) -> None:
    out = os.path.join(str(tmp_path), "model.json")
    r = run(
        [
            wwql,
            "model",
            "surface-code",
            "--params",
            repo_path("experiments", "ql02", "ecdlp-256-surface-code.params.json"),
            "--out",
            out,
            "--run-id",
            "run-cross-language",
        ],
        cwd=repo_path(),
    )
    assert r.returncode == 0, r.stderr
    with open(out, "rb") as fh:
        value = admit(fh.read())
    assert artifact.schema_valid(value)
    assert artifact.verify(value)["identity"] == identity_from(r.stdout, "identity")


def test_evidence_packages_are_interchangeable(wwql: str, tmp_path: object) -> None:
    py_dir = os.path.join(str(tmp_path), "py")
    rs_dir = os.path.join(str(tmp_path), "rs")
    for d in (py_dir, rs_dir):
        os.makedirs(os.path.join(d, "ql02"))
        shutil.copy(repo_path("tests", "vectors", "artifacts", "valid-base.json"), os.path.join(d, "ql02", "model.json"))
        with open(os.path.join(d, "notes.txt"), "wb") as fh:
            fh.write(b"cross-language\n")
    py_pkg = evidence.build(py_dir, "EVIDENCE_PACKAGE", "cross-language-test")
    evidence.write(py_dir, py_pkg)
    r = run([wwql, "evidence", "build", rs_dir, "--kind", "EVIDENCE_PACKAGE", "--id", "cross-language-test"])
    assert r.returncode == 0, r.stderr
    assert identity_from(r.stdout, "manifest identity") == py_pkg["identity"]
    for name in (evidence.MANIFEST_FILE, evidence.SUMS_FILE, evidence.IDENTITY_FILE):
        with open(os.path.join(py_dir, name), "rb") as a, open(os.path.join(rs_dir, name), "rb") as b:
            assert a.read() == b.read(), f"{name} differs between Python and Rust"
    r = run([wwql, "evidence", "check", py_dir])
    assert r.returncode == 0, r.stdout + r.stderr
    assert evidence.passed(evidence.check(rs_dir))
