#!/usr/bin/env python3
"""Negative controls: deliberately wrong implementations must make named tests fail.

Each mutation replaces exactly one source fragment in a scratch copy of the repository, runs the
test command that should catch it, and records which tests failed. A mutation counts as KILLED
only when the code still builds and at least one test fails by assertion; a compile error, an
unchanged file or a failing baseline voids the result instead of counting as a kill.

Usage: python tools/negative_controls.py WORK_DIR OUT.json
  WORK_DIR  scratch directory (created; the repository is copied into WORK_DIR/repo and Rust
            builds go to WORK_DIR/target, so the checkout itself is never modified)
Runs for several minutes (one incremental Rust build per Rust mutation).
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
import sys
import time
import xml.etree.ElementTree as ET

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, os.pardir))
sys.path.insert(0, os.path.join(REPO, "python"))

from walletwall_quantum.jcs import canonicalize  # noqa: E402

SKIP = {"target", ".venv", ".git", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache", "evidence", "scratch"}

# (id, capability, description, file, find, replace, kind, crate-or-pytest-target)
MUTATIONS = [
    (
        "M-JCS-SORT-UTF8",
        "evidence",
        "JCS-WW member order by UTF-8 bytes instead of UTF-16 code units",
        "crates/lab-core/src/jcs.rs",
        "a.0.encode_utf16().cmp(b.0.encode_utf16())",
        "a.0.as_bytes().cmp(b.0.as_bytes())",
        "rust",
        "lab-core",
    ),
    (
        "M-JCS-ESCAPE-DEL",
        "evidence",
        "JCS-WW escapes U+007F although JSON.stringify does not",
        "crates/lab-core/src/jcs.rs",
        "c if (c as u32) < 0x20 =>",
        "c if (c as u32) < 0x20 || c == '\\u{7f}' =>",
        "rust",
        "lab-core",
    ),
    (
        "M-L1-NO-SEPARATOR",
        "evidence",
        "L1 preimage without the 0x00 domain separator",
        "crates/lab-core/src/digest.rs",
        "    out.push(0x00);\n",
        "",
        "rust",
        "lab-core",
    ),
    (
        "M-SHA256-FOR-SHA512",
        "evidence",
        "SHA-256 silently used where SHA-512 is required",
        "crates/lab-core/src/digest.rs",
        "use sha2::{Digest, Sha512};",
        "use sha2::{Digest, Sha256 as Sha512};",
        "rust",
        "lab-core",
    ),
    (
        "M-ADMIT-NUMBERS",
        "contract",
        "Admission turns JSON numbers into null instead of refusing them",
        "crates/lab-core/src/json.rs",
        "Raw::Number => Err(at(AdmissionCode::NumberNotAllowed, pointer)),",
        "Raw::Number => Ok(Value::Null),",
        "rust",
        "lab-core",
    ),
    (
        "M-ADMIT-DUPLICATES",
        "contract",
        "Admission accepts repeated member names",
        "crates/lab-core/src/json.rs",
        "if !seen.insert(k.clone()) {",
        "if !seen.insert(k.clone()) && false {",
        "rust",
        "lab-core",
    ),
    (
        "M-SKIP-RESULTS-COMMITMENT",
        "contract",
        "Verification does not compare the results commitment",
        "crates/lab-core/src/artifact.rs",
        'if com.get("results").and_then(Value::as_str) != Some(rc.as_str()) {',
        'if com.get("results").and_then(Value::as_str) != Some(rc.as_str()) && false {',
        "rust",
        "lab-core",
    ),
    (
        "M-EVIDENCE-NO-EXTRA",
        "evidence",
        "The package check ignores undeclared files",
        "crates/lab-evidence/src/lib.rs",
        'findings.push(f("EXTRA_FILE", p));',
        "let _ = p;",
        "rust",
        "lab-evidence",
    ),
    (
        "M-SC-EXPONENT",
        "QL-02",
        "Logical error rate exponent (d-1)/2 instead of (d+1)/2",
        "crates/lab-resource-models/src/surface_code.rs",
        "powi(((d + 1) / 2) as i32)",
        "powi(((d - 1) / 2) as i32)",
        "rust",
        "lab-resource-models",
    ),
    (
        "M-SC-PATCH-QUBITS",
        "QL-02",
        "d^2 instead of 2 d^2 physical qubits per logical patch",
        "crates/lab-resource-models/src/surface_code.rs",
        "let per_logical = 2 * d * d;",
        "let per_logical = d * d;",
        "rust",
        "lab-resource-models",
    ),
    (
        "M-SC-CCZ-CYCLES",
        "QL-02",
        "One logical cycle per CCZ instead of three",
        "crates/lab-resource-models/src/surface_code.rs",
        ".and_then(|t| t.checked_mul(3))",
        ".and_then(|t| t.checked_mul(1))",
        "rust",
        "lab-resource-models",
    ),
    (
        "M-PQC-ACCEPT-ALL",
        "QL-03",
        "ML-DSA verification accepts every decodable signature",
        "crates/lab-pqc-bench/src/schemes.rs",
        "vk.verify_with_context(msg, ctx, &decoded)",
        "{ let _ = (vk, msg, ctx, decoded); true }",
        "rust",
        "lab-pqc-bench",
    ),
    (
        "M-PQC-NOOP-HINT-MUTATION",
        "QL-03",
        "The repeated-hint check forgets to change the signature",
        "crates/lab-pqc-bench/src/rejection.rs",
        "s2[base + prev + 1] = s2[base + prev];",
        "let _ = &mut s2;",
        "rust",
        "lab-pqc-bench",
    ),
    (
        "M-STATS-FLOOR-RANK",
        "QL-03",
        "Nearest-rank quantile with floor instead of ceil",
        "crates/lab-pqc-bench/src/harness.rs",
        "((q * n as f64).ceil() as usize)",
        "((q * n as f64).floor() as usize)",
        "rust",
        "lab-pqc-bench",
    ),
    (
        "P-JCS-SORT-CODEPOINTS",
        "evidence",
        "Python JCS-WW sorts by code points instead of UTF-16 code units",
        "python/walletwall_quantum/jcs.py",
        "sorted(keys, key=_utf16_key)",
        "sorted(keys)",
        "python",
        "python/tests/test_core.py",
    ),
    (
        "P-ADMIT-DUPLICATES",
        "contract",
        "Python admission accepts repeated member names",
        "python/walletwall_quantum/jsonstrict.py",
        "            if k in out:\n",
        "            if k in out and False:\n",
        "python",
        "python/tests/test_core.py",
    ),
    (
        "P-ASCII-RULE-OFF",
        "contract",
        "Python contract check accepts non-ASCII text",
        "python/walletwall_quantum/artifact.py",
        "return _PRINTABLE.fullmatch(s) is not None",
        "return True",
        "python",
        "python/tests/test_core.py",
    ),
    (
        "P-GROVER-WRONG-ORACLE",
        "QL-01",
        "Grover oracle marks the complement of the intended item",
        "python/walletwall_quantum/ql01.py",
        'marked[n - 1 - i] == "0"]',
        'marked[n - 1 - i] == "1"]',
        "python",
        "python/tests/test_ql01.py",
    ),
    (
        "P-GROVER-ITERATIONS",
        "QL-01",
        "Grover iterations rounded up instead of down",
        "python/walletwall_quantum/ql01.py",
        "int(math.floor(math.pi / 4 * math.sqrt(2**n)))",
        "int(math.ceil(math.pi / 4 * math.sqrt(2**n)))",
        "python",
        "python/tests/test_ql01.py",
    ),
    (
        "P-CHSH-BOB-SIGN",
        "QL-01",
        "CHSH: Bob's measurement rotation has the wrong sign",
        "python/walletwall_quantum/ql01.py",
        "qc.ry(-theta_b, 1)",
        "qc.ry(theta_b, 1)",
        "python",
        "python/tests/test_ql01.py",
    ),
    (
        "P-CP-ONE-SIDED",
        "QL-01",
        "Clopper-Pearson lower bound uses alpha instead of alpha/2",
        "python/walletwall_quantum/ql01.py",
        "beta.ppf(alpha / 2, k, n - k + 1)",
        "beta.ppf(alpha, k, n - k + 1)",
        "python",
        "python/tests/test_ql01.py",
    ),
    (
        "P-EVIDENCE-NO-SIZE",
        "evidence",
        "Python package check skips the size comparison",
        "python/walletwall_quantum/evidence.py",
        "if len(data) != size:",
        "if len(data) != size and False:",
        "python",
        "python/tests/test_evidence.py",
    ),
    (
        "P-KA-TR-OFFSET",
        "key admission 01",
        "tr is read from bytes 32..95 of the private key instead of 64..127",
        "python/walletwall_quantum/cv/admission_conformance.py",
        "return sk[64:128] == hashlib.shake_256(pk).digest(64)",
        "return sk[32:96] == hashlib.shake_256(pk).digest(64)",
        "python",
        "python/tests/test_admission_conformance.py",
    ),
    (
        "P-KA-VECTORS-ALWAYS-MATCH",
        "key admission 01",
        "a vector file is reported as matching the reference record whatever its digest",
        "python/walletwall_quantum/cv/admission_conformance.py",
        '"matchesReferenceRecord": known.get(f["directory"]) == f["sha512"]',
        '"matchesReferenceRecord": True',
        "python",
        "python/tests/test_admission_conformance.py",
    ),
    (
        "P-KA-POP-NO-CONTEXT",
        "key admission 01",
        "the assurance message is signed without its context string",
        "python/walletwall_quantum/cv/admission_conformance.py",
        'r = _one(o, _op("sign", param, sk=sk, message=msg, context=POP_CONTEXT, rnd=rnd))',
        'r = _one(o, _op("sign", param, sk=sk, message=msg, context=b"", rnd=rnd))',
        "python",
        "python/tests/test_admission_conformance.py",
    ),
    (
        "P-KA-COUNT-RULE-HALF",
        "key admission 01",
        "the published count rule asks for K*N/2 coefficients instead of K*N/4",
        "python/walletwall_quantum/cv/keyadmission.py",
        "return CountRule(low, high, PARAMS[param].k * N // 4)",
        "return CountRule(low, high, PARAMS[param].k * N // 2)",
        "python",
        "python/tests/test_keyadmission.py",
    ),
    (
        "P-KA-DECODE-ORDER",
        "key admission 01",
        "pkDecode returns the t1 polynomials in reverse order",
        "python/walletwall_quantum/cv/keyadmission.py",
        "return [list(p.coeffs) for row in t1._data for p in row]",
        "return [list(p.coeffs) for row in t1._data for p in row][::-1]",
        "python",
        "python/tests/test_keyadmission.py",
    ),
]

RUST_TEST_LINE = re.compile(r"^test (\S+) \.\.\. (ok|FAILED|ignored)\s*$")


def sha512(path: str) -> str:
    with open(path, "rb") as fh:
        return hashlib.sha512(fh.read()).hexdigest()


def copy_repo(dst: str) -> None:
    if os.path.exists(dst):
        shutil.rmtree(dst)
    for dirpath, dirnames, filenames in os.walk(REPO):
        dirnames[:] = [d for d in dirnames if d not in SKIP]
        rel = os.path.relpath(dirpath, REPO)
        os.makedirs(os.path.join(dst, rel), exist_ok=True)
        for f in filenames:
            # copy, not copy2: fresh modification times, so cargo can never reuse a build made from
            # a mutated file of an earlier (interrupted) run that had a newer time stamp.
            shutil.copy(os.path.join(dirpath, f), os.path.join(dst, rel, f))


def run_rust(repo: str, target: str, crate: str) -> dict:
    env = dict(os.environ, CARGO_TARGET_DIR=target, CARGO_TERM_COLOR="never")
    cargo = shutil.which("cargo") or os.path.join(os.path.expanduser("~"), ".cargo", "bin", "cargo")
    t0 = time.monotonic()
    p = subprocess.run(
        [cargo, "test", "-p", crate, "--no-fail-fast"],
        cwd=repo,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=1800,
        check=False,
    )
    results = [m.groups() for m in (RUST_TEST_LINE.match(line) for line in p.stdout.splitlines()) if m]
    compile_error = "could not compile" in p.stderr or "error[E" in p.stderr
    return {
        "exit": p.returncode,
        "seconds": time.monotonic() - t0,
        "compileError": compile_error,
        "tests": len(results),
        "failed": sorted(n for n, s in results if s == "FAILED"),
    }


def run_python(repo: str, target: str, junit: str) -> dict:
    t0 = time.monotonic()
    p = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", target, "--junitxml", junit],
        cwd=repo,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=1800,
        check=False,
    )
    tests, failed, errored = 0, [], []
    if os.path.exists(junit):
        root = ET.parse(junit).getroot()
        for case in root.iter("testcase"):
            tests += 1
            name = f"{case.get('classname')}::{case.get('name')}"
            if case.find("failure") is not None:
                failed.append(name)
            if case.find("error") is not None:
                errored.append(name)
        os.remove(junit)
    return {
        "exit": p.returncode,
        "seconds": time.monotonic() - t0,
        "compileError": bool(errored) and not failed,
        "tests": tests,
        "failed": sorted(failed + errored),
    }


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print(__doc__, file=sys.stderr)
        return 64
    work, out = os.path.abspath(argv[1]), argv[2]
    repo, target = os.path.join(work, "repo"), os.path.join(work, "target")
    os.makedirs(work, exist_ok=True)
    copy_repo(repo)
    junit = os.path.join(work, "junit.xml")

    def run(kind: str, tgt: str) -> dict:
        return run_rust(repo, target, tgt) if kind == "rust" else run_python(repo, tgt, junit)

    baselines: dict[tuple[str, str], dict] = {}
    for _, _, _, _, _, _, kind, tgt in MUTATIONS:
        if (kind, tgt) not in baselines:
            baselines[(kind, tgt)] = run(kind, tgt)
            print(f"baseline {kind} {tgt}: {baselines[(kind, tgt)]['tests']} tests, failed {baselines[(kind, tgt)]['failed']}", flush=True)

    rows = []
    for mid, cap, desc, rel, find, replace, kind, tgt in MUTATIONS:
        path = os.path.join(repo, *rel.split("/"))
        with open(path, encoding="utf-8", newline="") as fh:
            original = fh.read()
        before = sha512(path)
        row = {"id": mid, "capability": cap, "description": desc, "file": rel, "testTarget": tgt}
        base = baselines[(kind, tgt)]
        if base["failed"] or base["tests"] == 0 or base["exit"] != 0:
            row.update(status="VOID_BASELINE_NOT_CLEAN")
        elif original.count(find) != 1:
            row.update(status="VOID_FRAGMENT_NOT_UNIQUE", occurrences=str(original.count(find)))
        else:
            try:
                with open(path, "w", encoding="utf-8", newline="") as fh:
                    fh.write(original.replace(find, replace))
                after = sha512(path)
                res = run(kind, tgt)
            finally:
                with open(path, "w", encoding="utf-8", newline="") as fh:
                    fh.write(original)
            restored = sha512(path) == before
            if after == before:
                status = "VOID_FILE_UNCHANGED"
            elif res["compileError"]:
                status = "VOID_COMPILE_ERROR"
            elif res["failed"]:
                status = "KILLED"
            else:
                status = "SURVIVED"
            row.update(
                status=status,
                testsRun=str(res["tests"]),
                failedTests=res["failed"],
                fileRestored=restored,
                seconds=f"{res['seconds']:.1f}",
                sha512Before=before,
                sha512Mutated=after,
            )
        rows.append(row)
        print(f"{mid}: {row['status']} {row.get('failedTests', '')}", flush=True)

    killed = sum(1 for r in rows if r["status"] == "KILLED")
    report = {
        "tool": "tools/negative_controls.py",
        "rule": "KILLED = builds and at least one test fails; VOID results are not kills",
        "baselines": [
            {"kind": k, "target": t, "tests": str(b["tests"]), "failed": b["failed"], "exit": str(b["exit"])}
            for (k, t), b in baselines.items()
        ],
        "mutations": rows,
        "summary": {
            "mutations": str(len(rows)),
            "killed": str(killed),
            "survived": str(sum(1 for r in rows if r["status"] == "SURVIVED")),
            "void": str(sum(1 for r in rows if r["status"].startswith("VOID"))),
        },
    }
    with open(out, "wb") as fh:
        fh.write((canonicalize(report) + "\n").encode("utf-8"))
    print(f"wrote {out}: {killed}/{len(rows)} killed")
    return 0 if killed == len(rows) else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
