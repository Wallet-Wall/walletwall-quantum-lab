"""Key admission 01 conformance steps, run here with the in-process dilithium-py oracle (and wwcv when it is
built). Expected outcomes come from FIPS 204 (sections 3.6.2 and 7.2, Algorithms 6, 22 and 23) and SP 800-89
(section 6.3.1), not from the code under test.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from walletwall_quantum.cv import __main__ as cv_main
from walletwall_quantum.cv import admission_conformance as ac
from walletwall_quantum.cv import oracles

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), os.pardir, os.pardir))


def python_oracle() -> dict[str, oracles.Oracle]:
    return {"dilithium-py": oracles.DilithiumPyOracle()}


def with_wwcv() -> dict[str, oracles.Oracle]:
    try:
        exe = oracles.find_wwcv(REPO)
    except FileNotFoundError:
        pytest.skip("wwcv not built (cargo build --release -p lab-crypto-validation)")
    return {"rustcrypto": oracles.WwcvOracle("rustcrypto", exe), "dilithium-py": oracles.DilithiumPyOracle()}


def numbers(v: Any) -> list[Any]:
    if isinstance(v, bool) or v is None or isinstance(v, str):
        return []
    if isinstance(v, (int, float)):
        return [v]
    if isinstance(v, dict):
        return [n for x in v.values() for n in numbers(x)]
    return [n for x in v for n in numbers(x)]


def strings(v: Any) -> list[str]:
    if isinstance(v, str):
        return [v]
    if isinstance(v, dict):
        return [s for k, x in v.items() for s in (k, *strings(x))]
    if isinstance(v, list):
        return [s for x in v for s in strings(x)]
    return []


def synthetic_vectors(root: Path, per_param: int = 2, corrupt_tr: bool = False) -> Path:
    """A vector directory in the ACVP layout, holding honest dilithium-py keys (the NIST files are not
    redistributed in this repository)."""
    o = oracles.DilithiumPyOracle()
    for d, src in (("ML-DSA-keyGen-FIPS204", "kg"), ("ML-DSA-sigVer-FIPS204", "sv")):
        groups = []
        for g, param in enumerate(ac.ML_PARAMS):
            tests = []
            for i in range(per_param):
                pk, sk = o.pure[param].key_derive(hashlib.shake_256(f"test/{src}/{param}/{i}".encode()).digest(32))
                if corrupt_tr and src == "kg" and i == 0:
                    sk = sk[:64] + bytes([sk[64] ^ 1]) + sk[65:]
                tests.append({"tcId": i + 1, "pk": pk.hex().upper(), "sk": sk.hex().upper()})
            groups.append({"tgId": g + 1, "parameterSet": param, "tests": tests})
        (root / d).mkdir(parents=True)
        (root / d / "internalProjection.json").write_text(json.dumps({"testGroups": groups}), encoding="ascii")
    return root


def reference_record(root: Path, vectors: Path, tamper: str = "") -> Path:
    files = []
    for d in ac.VECTOR_DIRS:
        digest = hashlib.sha512((vectors / d / "internalProjection.json").read_bytes()).hexdigest()
        files.append({"directory": d, "sha512": ("0" * 128) if d == tamper else digest})
    p = root / "download-record.json"
    p.write_text(json.dumps({"files": files}), encoding="ascii")
    return p


def test_other_lengths_are_refused_and_the_own_key_is_accepted() -> None:
    out = ac.parameter_binding(python_oracle(), ("ML-DSA-44",))
    rows = {r["variant"]: r["implementations"]["dilithium-py"] for r in out["cases"]}
    assert set(rows) == {"own parameter set (positive control)", "empty", "ML-DSA-65 public key", "ML-DSA-87 public key"}
    assert rows["own parameter set (positive control)"]["valid"] is True
    for variant in ("empty", "ML-DSA-65 public key", "ML-DSA-87 public key"):
        assert rows[variant]["valid"] is False, variant
    assert out["summary"] == {"positiveControlsAccepted": True, "allWrongLengthsRefused": True}


def test_every_encoding_of_the_right_length_round_trips() -> None:
    out = ac.encoding_round_trip(("ML-DSA-44",), random_encodings=3, official=[])
    case = out["cases"][0]
    assert case["param"] == "ML-DSA-44" and case["publicKeyBytes"] == "1312"
    assert case["synthetic"] == {"encodings": "3", "roundTripIdentical": "3"}
    assert case["official"] == {"encodings": "0", "roundTripIdentical": "0"}
    assert case["decoderRefusesOtherLengths"] is True


def test_key_generation_agrees_binds_tr_and_separates_parameter_sets() -> None:
    out = ac.key_generation(with_wwcv(), ("ML-DSA-44", "ML-DSA-65"), seeds=2)
    assert len(out["keys"]) == 4
    for row in out["keys"]:
        assert row["identicalAcrossImplementations"] is True
        assert all(v["trMatchesPublicKey"] is True for v in row["implementations"].values())
    # FIPS 204 Algorithm 6 line 1 hashes k and l with the seed: one seed gives unrelated keys per parameter set.
    assert out["sameSeedAcrossParameterSets"]["rhoDistinct"] is True


def test_tr_check_detects_a_changed_tr_byte() -> None:
    pk, sk = oracles.DilithiumPyOracle().pure["ML-DSA-65"].key_derive(bytes(32))
    assert ac.tr_matches(pk, sk)
    assert not ac.tr_matches(pk, sk[:64] + bytes([sk[64] ^ 0x80]) + sk[65:])
    assert not ac.tr_matches(pk[:-1] + bytes([pk[-1] ^ 1]), sk)


def test_official_vectors_are_read_counted_and_checked(tmp_path: Path) -> None:
    vec = synthetic_vectors(tmp_path / "v", corrupt_tr=True)
    keys, files = ac.load_official(str(vec))
    assert len(keys) == 12 and [f["directory"] for f in files] == list(ac.VECTOR_DIRS)
    rec = ac.official_vectors(str(vec), str(reference_record(tmp_path, vec)), "download-record.json")
    assert all(f["matchesReferenceRecord"] is True for f in rec["files"])
    assert rec["keyPairs"]["keyGen/ML-DSA-87"] == "2" and rec["keyPairs"]["sigVer/ML-DSA-44"] == "2"
    tampered = ac.official_vectors(str(vec), str(reference_record(tmp_path, vec, tamper=ac.VECTOR_DIRS[1])), "r")
    assert [f["matchesReferenceRecord"] for f in tampered["files"]] == [True, False]
    tr = {(r["source"], r["param"]): r for r in ac.key_generation(python_oracle(), ac.ML_PARAMS, 0, keys)["official"]}
    # One key-generation key per parameter set had a changed tr byte: the check must count it out.
    assert {k: (v["keys"], v["trMatchesPublicKey"]) for k, v in tr.items() if k[0] == "keyGen"} == {
        ("keyGen", p): ("2", "1") for p in ac.ML_PARAMS
    }
    assert all(v["trMatchesPublicKey"] == "2" for k, v in tr.items() if k[0] == "sigVer")
    enc = {c["param"]: c for c in ac.encoding_round_trip(ac.ML_PARAMS, 0, keys)["cases"]}
    assert all(c["official"] == {"encodings": "4", "roundTripIdentical": "4"} for c in enc.values())
    rules = {r["param"]: r for r in ac.count_rule(ac.ML_PARAMS, keys)["rules"]}
    assert all(r["officialPublicKeys"] == "4" and r["officialAdmitted"] == "4" for r in rules.values())


def test_an_unexpected_parameter_set_is_refused(tmp_path: Path) -> None:
    vec = synthetic_vectors(tmp_path / "v", per_param=1)
    p = vec / ac.VECTOR_DIRS[0] / "internalProjection.json"
    doc = json.loads(p.read_text(encoding="ascii"))
    doc["testGroups"][0]["parameterSet"] = "ML-DSA-128"
    p.write_text(json.dumps(doc), encoding="ascii")
    with pytest.raises(ValueError, match="unexpected parameter set"):
        ac.load_official(str(vec))


def test_proof_of_possession_binds_every_field_context_and_key() -> None:
    out = ac.proof_of_possession(python_oracle(), ("ML-DSA-44",))
    row = out["cases"][0]
    assert row["distinctSignatures"] == "1" and row["accepted"]["dilithium-py"] == "1"
    assert row["messageBytes"] == str(3 * 32 + 1312)
    controls = row["negativeControls"]
    assert set(controls) == {
        "changed nonce",
        "changed signatory",
        "changed intended verifier",
        "changed context",
        "empty context",
        "another honest key of the same parameter set",
        "signed through the internal interface",
    }
    assert all(c["dilithium-py"] is False for c in controls.values())


def test_assurance_message_layout_and_field_lengths() -> None:
    v, s, n, pk = b"\x01" * 32, b"\x02" * 32, b"\x03" * 32, b"\x04" * 1312
    assert ac.assurance_message(v, s, n, pk) == v + s + n + pk
    for bad in ((b"\x01" * 31, s, n), (v, s + b"\x00", n), (v, s, b"")):
        with pytest.raises(ValueError):
            ac.assurance_message(*bad, pk)


def test_published_count_rule_thresholds_and_exact_refusal() -> None:
    out = ac.count_rule(("ML-DSA-44", "ML-DSA-65", "ML-DSA-87"), official=[])
    rules = {r["param"]: r for r in out["rules"]}
    # "at least K*N/4 coefficients with abs(2^d t1 mod+- q) > gamma2": 4*256/4, 6*256/4, 8*256/4.
    assert {p: rules[p]["totalMin"] for p in rules} == {"ML-DSA-44": "256", "ML-DSA-65": "384", "ML-DSA-87": "512"}
    assert rules["ML-DSA-65"]["window"] == "[32, 991]" and rules["ML-DSA-44"]["window"] == "[12, 1011]"
    # 960 values of t1 (32..991), each the high part of 8192 values of t: 7864320 / 8380417, about 94 percent.
    assert rules["ML-DSA-65"]["windowProbabilityExact"] == "7864320/8380417"
    assert all(float(r["log2RefusalProbability"]) < -1000 for r in rules.values())
    assert all(r["officialPublicKeys"] == "0" and r["officialInWindowMin"] == "" for r in rules.values())


def test_records_are_number_free_and_hold_no_private_key() -> None:
    secrets: set[str] = set()
    for purpose in ("keygen", "pop", "pop-other", "length"):
        seed = ac.seed_for("ML-DSA-44", purpose, 0)
        _, sk = oracles.DilithiumPyOracle().pure["ML-DSA-44"].key_derive(seed)
        secrets |= {seed.hex(), sk.hex()}
    assert len(secrets) == 8 and all(len(s) >= 64 for s in secrets)
    records = [
        ac.parameter_binding(python_oracle(), ("ML-DSA-44",)),
        ac.proof_of_possession(python_oracle(), ("ML-DSA-44",)),
        ac.key_generation(python_oracle(), ("ML-DSA-44",), seeds=1),
        ac.encoding_round_trip(("ML-DSA-44",), 2, []),
        ac.count_rule(("ML-DSA-44",), []),
    ]
    for r in records:
        assert numbers(r) == []
        assert not secrets.intersection(strings(r))


def test_seed_derivation_is_label_bound() -> None:
    # SHAKE-256 over the lab label, the parameter set, the purpose and the index (hand-assembled here).
    want = hashlib.shake_256(b"walletwall-quantum-lab/key-admission-01/ML-DSA-65/keygen/1").digest(32)
    assert ac.seed_for("ML-DSA-65", "keygen", 1) == want


SEALED = Path(REPO, "evidence", "key-admission-01")


def _report_tool() -> ModuleType:
    spec = importlib.util.spec_from_file_location("ka_report", os.path.join(REPO, "tools", "ka_report.py"))
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def sealed(step: str) -> Any:
    return json.loads((SEALED / "records" / f"{step}.json").read_text(encoding="ascii"))["result"]


def test_the_sealed_package_still_renders_as_published(tmp_path: Path) -> None:
    out = tmp_path / "ka01.md"
    assert _report_tool().main(["ka_report.py", str(SEALED), str(out)]) == 0
    assert out.read_bytes() == Path(REPO, "research", "key-admission-01-results.md").read_bytes()


def test_the_sealed_records_hold_the_expected_outcomes() -> None:
    impls = set(oracles.ALL_IMPLEMENTATIONS)
    vec = sealed("ka-vectors")
    assert all(f["matchesReferenceRecord"] is True for f in vec["files"])
    assert sorted(vec["keyPairs"].values()) == ["25", "25", "25", "60", "60", "60"]
    binding = sealed("ka-binding")
    assert binding["summary"] == {"positiveControlsAccepted": True, "allWrongLengthsRefused": True}
    assert all(set(c["implementations"]) == impls for c in binding["cases"]) and len(binding["cases"]) == 12
    for c in sealed("ka-encoding")["cases"]:
        assert c["official"] == {"encodings": "85", "roundTripIdentical": "85"}
        assert c["synthetic"]["roundTripIdentical"] == c["synthetic"]["encodings"] == "256"
    keygen = sealed("ka-keygen")
    assert all(k["identicalAcrossImplementations"] is True and set(k["implementations"]) == impls for k in keygen["keys"])
    assert all(v["trMatchesPublicKey"] is True for k in keygen["keys"] for v in k["implementations"].values())
    assert all(o["trMatchesPublicKey"] == o["keys"] for o in keygen["official"]) and len(keygen["official"]) == 6
    for c in sealed("ka-possession")["cases"]:
        assert c["distinctSignatures"] == "1" and set(c["accepted"].values()) == {"1"} and set(c["accepted"]) == impls
        assert all(v is False for per in c["negativeControls"].values() for v in per.values())
    for r in sealed("ka-count-rule")["rules"]:
        assert r["officialAdmitted"] == r["officialPublicKeys"] == "85" and float(r["log2RefusalProbability"]) < -1000
    assert json.loads((SEALED / "verification" / "reproduction.json").read_text(encoding="ascii"))["allIdentical"] is True


def test_cli_writes_number_free_key_admission_records(tmp_path: Path) -> None:
    with_wwcv()  # the run records the wwcv executable's SHA-512
    vec = synthetic_vectors(tmp_path / "v", per_param=1)
    ref = reference_record(tmp_path, vec)
    out = tmp_path / "out"
    code = cv_main.main(
        ["key-admission", "--vectors", str(vec), "--reference-record", str(ref), "--out", str(out), "--only", "dilithium-py", "--quick"]
    )
    assert code == 0
    names = sorted(p.name for p in out.iterdir())
    assert names == sorted([f"{s}.json" for s in cv_main.KA_STEPS] + ["run-log.json"])
    for p in out.iterdir():
        doc = json.loads(p.read_text(encoding="ascii"))
        assert numbers(doc) == [], p.name
