"""EVM ML-DSA conformance 01: the case builder, the independent key expansion and its decoders, and the analysis of a
synthetic world whose answers are known.

The sealed package is tested in test_emc_sealed.py. Nothing here runs an EVM: the records below are written by hand in
the shape evm/src/emc.mjs writes them. dilithium-py (the pinned crypto-validation oracle) signs the few real cases.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest
from dilithium_py.ml_dsa import ML_DSA_65

from walletwall_quantum.emc import analysis, cases, expand

SEED = hashlib.shake_256(b"walletwall.quantum-lab/evm-mldsa-conformance-01/test-key").digest(32)


def keypair() -> tuple[bytes, bytes]:
    return ML_DSA_65.key_derive(SEED)


def sign(sk: bytes, msg: bytes, ctx: bytes = b"") -> bytes:
    return ML_DSA_65.sign(sk, msg, ctx=ctx, deterministic=True)


# ---------------------------------------------------------------------------------------------- outcome classes


def test_every_outcome_has_one_class_by_what_the_case_is() -> None:
    c = analysis.classify
    assert c("valid", "ACCEPT") == "accepted-valid"
    assert c("invalid", "ACCEPT") == "false-accept"
    assert c("invalid", "REJECT") == "rejected-invalid"
    for refusal in ("REVERT", "KEY_REFUSED", "THROW"):
        assert c("invalid", refusal) == "refused-invalid"
        assert c("valid", refusal) == "false-reject"
    assert c("valid", "REJECT") == "false-reject"
    # an unanswered or inexpressible case is never a pass, whatever was expected
    for exp in ("valid", "invalid"):
        assert c(exp, "NO_VERDICT") == "no-verdict"
        assert c(exp, "NOT_EXPRESSIBLE") == "not-expressible"
    with pytest.raises(ValueError):
        c("invalid", "MAYBE")


def test_the_sealed_native_codes_keep_interface_refusals_apart() -> None:
    n = analysis._native_class  # noqa: SLF001
    assert n("invalid", "R") == "rejected-invalid"
    assert n("invalid", "r") == "refused-invalid"
    assert n("valid", "r") == "false-reject"
    assert n("invalid", "A") == "false-accept"
    assert n("valid", "U") == "not-expressible"


# ---------------------------------------------------------------------------------------------- the case builder


def _acvp(tmp: Path, pk: bytes, msg: bytes, sig: bytes, ctx: bytes) -> Path:
    test = {
        "tcId": 1,
        "pk": pk.hex().upper(),
        "message": msg.hex().upper(),
        "signature": sig.hex().upper(),
        "context": ctx.hex().upper(),
        "testPassed": True,
        "reason": "valid",
        "deferred": False,
        "hashAlg": "none",
        "sk": "",
    }
    groups = [
        {
            "tgId": 1,
            "parameterSet": "ML-DSA-65",
            "signatureInterface": "external",
            "preHash": "pure",
            "externalMu": False,
            "testType": "AFT",
            "tests": [test],
        },
        {
            "tgId": 2,
            "parameterSet": "ML-DSA-65",
            "signatureInterface": "internal",
            "preHash": "none",
            "externalMu": True,
            "testType": "AFT",
            "tests": [test, test],
        },
        {
            "tgId": 3,
            "parameterSet": "ML-DSA-65",
            "signatureInterface": "external",
            "preHash": "preHash",
            "externalMu": False,
            "testType": "AFT",
            "tests": [test],
        },
        {
            "tgId": 4,
            "parameterSet": "ML-DSA-44",
            "signatureInterface": "external",
            "preHash": "pure",
            "externalMu": False,
            "testType": "AFT",
            "tests": [test],
        },
    ]
    p = tmp / "acvp" / cases.ACVP_FILE
    p.parent.mkdir(parents=True)
    p.write_text(json.dumps({"testGroups": groups}), encoding="ascii")
    return tmp / "acvp"


def _wycheproof(tmp: Path, pk: bytes, msg: bytes, sig: bytes) -> Path:
    for ps, rel in cases.WYCHEPROOF_FILES.items():
        p = tmp / "w" / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        tests = (
            []
            if ps != "ML-DSA-65"
            else [
                {"tcId": 1, "comment": "ok", "flags": ["ValidSignature"], "msg": msg.hex(), "sig": sig.hex(), "result": "valid"},
                {
                    "tcId": 2,
                    "comment": "bad",
                    "flags": ["ModifiedSignature"],
                    "msg": msg.hex(),
                    "sig": bytes([sig[0] ^ 1]).hex() + sig[1:].hex(),
                    "result": "invalid",
                },
                {
                    "tcId": 3,
                    "comment": "ctx",
                    "flags": ["InvalidContext"],
                    "msg": msg.hex(),
                    "sig": sig.hex(),
                    "ctx": "61" * 256,
                    "result": "invalid",
                },
            ]
        )
        p.write_text(json.dumps({"testGroups": [{"publicKey": pk.hex(), "tests": tests}]}), encoding="ascii")
    return tmp / "w"


def test_only_the_external_pure_groups_are_executable_and_the_rest_are_counted(tmp_path: Path) -> None:
    pk, sk = keypair()
    msg, ctx = b"a message", b"a context"
    doc = cases.build(_acvp(tmp_path, pk, msg, sign(sk, msg, ctx), ctx), _wycheproof(tmp_path, pk, msg, sign(sk, msg)))
    acvp = [c for c in doc["cases"] if c["source"] == "acvp"]
    assert [c["id"] for c in acvp] == ["A65-1-1"]
    assert acvp[0]["dilithiumPy"] == "ACCEPT" and acvp[0]["ctxBytes"] == len(ctx)
    ne = {x["what"]: int(x["cases"]) for x in doc["notExpressible"]}
    assert ne == {"ML-DSA-65 internal/none/externalMu": 2, "ML-DSA-65 external/preHash": 1, "ML-DSA-44 external/pure": 1}
    w = {c["id"]: c for c in doc["cases"] if c["source"] == "wycheproof"}
    assert (w["W65-1"]["dilithiumPy"], w["W65-2"]["dilithiumPy"], w["W65-3"]["dilithiumPy"]) == ("ACCEPT", "REJECT", "THROW")
    assert set(doc["sources"]["wycheproof"]) == set(cases.WYCHEPROOF_FILES.values())


# ---------------------------------------------------------------------------------------------- key data


def _zknox_encode(kd: expand.KeyData) -> bytes:
    """The vendor's documented layout (js/mldsa65.js encodePublicKey65), written from its comment for the test."""
    out = bytearray()
    for poly in (*kd.a_hat, *kd.t1_hat):
        out += (32).to_bytes(32, "big")
        for m in range(32):
            w = 0
            for f in range(8):
                w |= poly[8 * m + f] << (32 * f)
            out += w.to_bytes(32, "big")
    return bytes(out + (64).to_bytes(32, "big") + kd.tr)


def _skale_encode(kd: expand.KeyData) -> bytes:
    return kd.tr + b"".join(c.to_bytes(3, "big") for p in (*kd.a_hat, *kd.t1_hat) for c in p)


def test_the_independent_expansion_follows_fips_204() -> None:
    pk, _ = keypair()
    kd = expand.independent("ML-DSA-65", pk)
    assert kd.tr == hashlib.shake_256(pk).digest(64)
    assert (len(kd.a_hat), len(kd.t1_hat)) == (30, 6)
    assert all(len(p) == 256 and all(0 <= c < expand.Q for c in p) for p in (*kd.a_hat, *kd.t1_hat))
    assert kd.out_of_range() == 0
    with pytest.raises(ValueError):
        expand.independent("ML-DSA-65", pk[:-1])


def test_both_layouts_decode_to_what_was_encoded_and_a_change_is_seen() -> None:
    pk, _ = keypair()
    kd = expand.independent("ML-DSA-65", pk)
    assert expand.decode_zknox("ML-DSA-65", _zknox_encode(kd)) == kd
    assert expand.decode_skale("ML-DSA-65", _skale_encode(kd), "big") == kd
    # the same residue written as c + q: equal once reduced, different as bytes, and counted as out of range
    a = [list(p) for p in kd.a_hat]
    a[0][0] += expand.Q
    noncanon = expand.KeyData(kd.tr, tuple(tuple(p) for p in a), kd.t1_hat)
    dec = expand.decode_zknox("ML-DSA-65", _zknox_encode(noncanon))
    assert dec != kd and dec.canonical() == kd and dec.out_of_range() == 1
    cmp = expand.compare(dec, kd)
    assert cmp == {"trEqual": True, "aHatPolysDiffering": 1, "t1HatPolysDiffering": 0, "equal": False}
    with pytest.raises(ValueError):
        expand.decode_zknox("ML-DSA-65", _zknox_encode(kd)[:-1])


# ---------------------------------------------------------------------------------------------- the analysis


FILE = "testvectors_v1/mldsa_65_verify_test.json"
FILE_SHA = "ab" * 64


def _derived(substitution_published: str = "REJECT", drop: str = "") -> list[dict[str, Any]]:
    out = []
    for entry, ids in analysis.DERIVED_IDS.items():
        name = "zknox-65-calldata" if entry == "zknox" else entry
        for i in ids:
            if i == drop:
                continue
            row: dict[str, Any] = {
                "id": i,
                "parameterSet": "ML-DSA-65",
                "entry": name,
                "outcome": analysis.DERIVED_CONTROLS.get(i, "ACCEPT"),
            }
            if i == "BX-PUBLISHED-A-SUBST":
                row["outcome"] = substitution_published
            if i == "NOBLE":
                row.update(outcome="RECORD", sigA_underA="ACCEPT", sigBx_underA="REJECT", sigBx_underB="REJECT")
            out.append(row)
    return out


def _world(
    *, evm_accepts_invalid: bool = False, substitution_published: str = "REJECT", drop: str = ""
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Two cases on one entry set, and their records, as emc.mjs and the case builder write them."""
    pk = "00" * 4
    c = [
        {
            "id": "W65-1",
            "source": "wycheproof",
            "file": FILE,
            "parameterSet": "ML-DSA-65",
            "expected": "valid",
            "pk": pk,
            "msgBytes": 1,
            "ctxBytes": 0,
            "dilithiumPy": "ACCEPT",
        },
        {
            "id": "W65-2",
            "source": "wycheproof",
            "file": FILE,
            "parameterSet": "ML-DSA-65",
            "expected": "invalid",
            "pk": pk,
            "msgBytes": 1,
            "ctxBytes": 0,
            "dilithiumPy": "REJECT",
        },
    ]
    entries = ["zknox-65-code", "zknox-65-calldata", "skale-verifier-full", "skale-verifier-registered"]

    def row(cid: str, ok: bool) -> dict[str, Any]:
        o = {"outcome": "ACCEPT" if ok else "REJECT", "detail": "", "gas": "100"}
        return {"id": cid, "parameterSet": "ML-DSA-65", "noble": o["outcome"], "entries": {e: dict(o) for e in entries}}

    verdicts = [row("W65-1", True), row("W65-2", False)]
    if evm_accepts_invalid:
        verdicts[1]["entries"]["zknox-65-calldata"]["outcome"] = "ACCEPT"
    evm = {
        "environment": {"entries": [{"id": e} for e in entries], "skaleCoefficientByteOrder": "be"},
        "keys": {"keys": []},
        "verdicts": {"verdicts": verdicts},
        "derived": {"derived": _derived(substitution_published, drop)},
    }
    return {"cases": c, "notExpressible": [], "sources": {"wycheproof": {FILE: FILE_SHA}}}, evm


def _native(codes: tuple[str, str] = ("A", "R"), sha: str = FILE_SHA) -> dict[str, dict[str, str]]:
    return {
        cid: {**dict.fromkeys(analysis.NATIVE, code), "_expected": exp, "_fileSha512": sha}
        for cid, code, exp in (("W65-1", codes[0], "valid"), ("W65-2", codes[1], "invalid"))
    }


NATIVE = _native()


def test_a_known_world_is_placed_and_held_consistent(tmp_path: Path) -> None:
    doc, evm = _world()
    a = analysis.analyze(doc, evm, tmp_path, NATIVE)
    assert a["table"]["zknox-65-calldata"] == {"accepted-valid": 1, "rejected-invalid": 1}
    assert a["table"]["rustcrypto"] == {"accepted-valid": 1, "rejected-invalid": 1}
    assert a["crossAgreement"] == {"unanimous": 2}
    assert all(v == 0 for v in a["consistency"].values())


def test_a_false_acceptance_is_named_and_splits_the_case(tmp_path: Path) -> None:
    doc, evm = _world(evm_accepts_invalid=True)
    a = analysis.analyze(doc, evm, tmp_path, NATIVE)
    assert a["failures"] == [{"case": "W65-2", "entry": "zknox-65-calldata", "expected": "invalid", "outcome": "ACCEPT", "detail": ""}]
    assert a["consistency"]["falseAccepts"] == 1 and a["consistency"]["splitCases"] == 1


def test_a_derived_control_with_the_wrong_answer_is_counted(tmp_path: Path) -> None:
    doc, evm = _world(substitution_published="ACCEPT")
    a = analysis.analyze(doc, evm, tmp_path, NATIVE)
    assert a["consistency"]["derivedControlsWrong"] == 1


def test_records_are_number_free_and_refuse_fractions() -> None:
    assert analysis.record_text({"b": 1, "a": [True, None, 2]}) == '{"a":[true,null,"2"],"b":"1"}\n'
    with pytest.raises(ValueError):
        analysis.record_text({"x": 0.5})


def test_a_different_tr_or_an_out_of_range_t1_coefficient_is_seen() -> None:
    pk, _ = keypair()
    kd = expand.independent("ML-DSA-65", pk)
    other_tr = expand.KeyData(bytes(64), kd.a_hat, kd.t1_hat)
    assert expand.compare(other_tr, kd) == {"trEqual": False, "aHatPolysDiffering": 0, "t1HatPolysDiffering": 0, "equal": False}
    t = [list(p) for p in kd.t1_hat]
    t[5][255] += expand.Q
    assert expand.KeyData(kd.tr, kd.a_hat, tuple(tuple(p) for p in t)).out_of_range() == 1


# ---------------------------------------------------------------------------------------------- the results tables


def _report() -> Any:
    import importlib.util

    spec = importlib.util.spec_from_file_location("emc_report", Path(__file__).parents[2] / "tools" / "emc_report.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _package(tmp: Path, consistency: dict[str, str], tamper: bool = False) -> Path:
    pkg = tmp / "pkg"
    (pkg / "records" / "evm").mkdir(parents=True)
    inputs = {}
    for name in ("environment", "keys", "verdicts", "derived"):
        p = pkg / "records" / "evm" / f"{name}.json"
        p.write_text("{}\n", encoding="ascii")
        inputs[f"{name}Sha512"] = hashlib.sha512(p.read_bytes()).hexdigest()
    if tamper:
        (pkg / "records" / "evm" / "keys.json").write_text('{"changed":true}\n', encoding="ascii")
    (pkg / "records" / "analysis.json").write_text(json.dumps({"inputs": inputs, "consistency": consistency}), encoding="ascii")
    return pkg


def test_the_tables_are_refused_for_an_anomalous_or_altered_package(tmp_path: Path) -> None:
    report = _report()
    zeros = dict.fromkeys(report.MUST_BE_ZERO, "0")
    with pytest.raises(SystemExit, match="anomaly"):
        report.render(str(_package(tmp_path / "a", zeros | {"falseAccepts": "1"})))
    with pytest.raises(SystemExit, match="keys.json is not the record"):
        report.render(str(_package(tmp_path / "b", zeros, tamper=True)))


def test_a_sealed_native_failure_is_counted_and_a_foreign_record_refused(tmp_path: Path) -> None:
    doc, evm = _world()
    a = analysis.analyze(doc, evm, tmp_path, _native(("A", "A")))
    assert a["consistency"]["falseAccepts"] == len(analysis.NATIVE) and a["consistency"]["splitCases"] == 1
    assert {f["entry"] for f in a["failures"]} == set(analysis.NATIVE)
    with pytest.raises(ValueError, match="another case or file"):
        analysis.analyze(doc, evm, tmp_path, _native(sha="cd" * 64))
    partial = _native()
    del partial["W65-2"]["openssl"]
    with pytest.raises(ValueError, match="all six"):
        analysis.analyze(doc, evm, tmp_path, partial)


def test_a_missing_derived_control_is_counted(tmp_path: Path) -> None:
    doc, evm = _world(drop="BX-TR-SUBST")
    assert analysis.analyze(doc, evm, tmp_path, NATIVE)["consistency"]["derivedControlsWrong"] == 2
