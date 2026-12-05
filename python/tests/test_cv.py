"""Crypto validation: the oracle interface, DER containers, ACVP mapping and malformed-input builders."""

from __future__ import annotations

import hashlib
import os
import shutil
import subprocess

import pytest

from walletwall_quantum.cv import acvp, der, experiments, oracles

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), os.pardir, os.pardir))


def wwcv_or_skip() -> str:
    try:
        return oracles.find_wwcv(REPO)
    except FileNotFoundError:
        pytest.skip("wwcv not built (cargo build --release -p lab-crypto-validation)")


def openssl_with_mldsa_or_skip() -> str:
    exe = os.environ.get("WWCV_OPENSSL") or shutil.which("openssl") or oracles.DEFAULT_OPENSSL
    if not os.path.isfile(exe) and shutil.which(exe) is None:
        pytest.skip("no openssl command")
    p = subprocess.run([exe, "list", "-signature-algorithms"], capture_output=True, text=True, check=False)
    if "ML-DSA-65" not in p.stdout:
        pytest.skip("this openssl has no ML-DSA (3.5 or later needed)")
    return exe


def test_der_round_trips_and_refusals() -> None:
    pk, sk = bytes(range(256)) * 8, bytes(range(32)) * 3
    for param in ("ML-DSA-65", "SLH-DSA-SHA2-192s"):
        assert der.public_key_from_spki(der.spki(param, pk)) == pk
        assert der.private_key_from_pkcs8(param, der.pkcs8(param, sk)) == sk
    both = der.tlv(
        0x30,
        der.tlv(0x02, b"\x00")
        + der.tlv(0x30, der.oid("ML-DSA-65"))
        + der.tlv(0x04, der.tlv(0x30, der.tlv(0x04, b"s" * 32) + der.tlv(0x04, sk))),
    )
    assert der.private_key_from_pkcs8("ML-DSA-65", both) == sk
    with pytest.raises(der.DerError):
        der.oid("ML-DSA-99")
    with pytest.raises(der.DerError):
        der.public_key_from_spki(b"\x30\x05\x02\x01\x00")
    with pytest.raises(der.DerError):
        der.read(b"\x04\x85\x00")


def test_acvp_cases_map_every_test_form() -> None:
    data = {
        "testGroups": [
            {
                "tgId": 1,
                "parameterSet": "ML-DSA-44",
                "signatureInterface": "internal",
                "preHash": "none",
                "deterministic": False,
                "externalMu": True,
                "tests": [{"tcId": 7, "mu": "AB" * 64, "sk": "01", "rnd": "CD" * 32, "signature": "EF", "hashAlg": "none"}],
            },
            {
                "tgId": 2,
                "parameterSet": "ML-DSA-44",
                "signatureInterface": "external",
                "preHash": "preHash",
                "deterministic": True,
                "externalMu": False,
                "tests": [{"tcId": 8, "message": "11", "context": "22", "sk": "01", "signature": "EF", "hashAlg": "SHA2-512"}],
            },
        ]
    }
    cs = acvp.cases("ML-DSA", "sigGen", data)
    (m1, op1, e1), (m2, op2, e2) = cs
    assert op1["interface"] == "mu" and op1["message"] == "ab" * 64 and op1["rnd"] == "cd" * 32 and "prehash" not in op1
    assert op2["interface"] == "external" and op2["prehash"] == "SHA2-512" and op2["context"] == "22" and "rnd" not in op2
    assert e1 == {"signature": "ef"} and m2["setting"] == "external/preHash/deterministic"
    assert acvp.outcome({"valid": False}, {"status": "ok", "valid": False})[0] == "pass"
    assert acvp.outcome({"signature": "aa"}, {"status": "ok", "signature": "ab"})[0] == "fail"
    assert acvp.outcome({"signature": "aa"}, {"status": "unsupported"})[0] == "unsupported"


def test_python_oracle_agrees_with_rust_and_mutations_are_rejected() -> None:
    wwcv = wwcv_or_skip()
    ors = {
        "rustcrypto": oracles.WwcvOracle("rustcrypto", wwcv),
        "libcrux-portable": oracles.WwcvOracle("libcrux-portable", wwcv),
        "dilithium-py": oracles.DilithiumPyOracle(),
    }
    seed = hashlib.shake_256(b"test_cv").hexdigest(32)
    keys = {n: o.run([{"id": "k", "alg": "ML-DSA", "param": "ML-DSA-44", "op": "keygen", "seed": seed}])[0] for n, o in ors.items()}
    assert len({(r["pk"], r["sk"]) for r in keys.values()}) == 1
    pk, sk = keys["rustcrypto"]["pk"], keys["rustcrypto"]["sk"]
    sign = {
        "id": "s",
        "alg": "ML-DSA",
        "param": "ML-DSA-44",
        "op": "sign",
        "sk": sk,
        "message": "6d7367",
        "context": "0102",
        "rnd": "07" * 32,
    }
    sigs = {n: o.run([sign])[0]["signature"] for n, o in ors.items()}
    assert len(set(sigs.values())) == 1
    sig = bytes.fromhex(sigs["rustcrypto"])
    muts = experiments.mldsa_signature_mutations("ML-DSA-44", sig)
    assert {label for label, _ in muts} >= {
        "hint counts decreasing",
        "hint count above omega",
        "hint padding not zero",
        "z coefficient at gamma1 - beta (norm bound)",
    }
    ops = [
        {
            "id": label,
            "alg": "ML-DSA",
            "param": "ML-DSA-44",
            "op": "verify",
            "pk": pk,
            "message": "6d7367",
            "context": "0102",
            "signature": s.hex(),
        }
        for label, s in muts
    ]
    for name, o in ors.items():
        verdicts = o.run(ops)
        accepted = [r["id"] for r in verdicts if r.get("valid") is True]
        assert accepted == [], f"{name} accepted {accepted}"
    # The unmodified signature still verifies (the corpus is not rejecting everything for a trivial reason).
    good = {**ops[0], "signature": sig.hex()}
    assert all(o.run([good])[0]["valid"] is True for o in ors.values())


def test_unsupported_is_reported_not_emulated() -> None:
    o = oracles.DilithiumPyOracle()
    r = o.run(
        [
            {
                "id": "x",
                "alg": "SLH-DSA",
                "param": "SLH-DSA-SHA2-128f",
                "op": "keygen",
                "skSeed": "00" * 16,
                "skPrf": "00" * 16,
                "pkSeed": "00" * 16,
            }
        ]
    )[0]
    assert r["status"] == "unsupported"
    r = o.run([{"id": "y", "alg": "ML-DSA", "param": "ML-DSA-44", "op": "sign", "sk": "00", "message": "", "prehash": "SHA3-256"}])[0]
    assert r["status"] == "unsupported"


def test_openssl_oracle_matches_rust() -> None:
    wwcv = wwcv_or_skip()
    exe = openssl_with_mldsa_or_skip()
    rc, ossl = oracles.WwcvOracle("rustcrypto", wwcv), oracles.OpenSSLOracle(exe)
    seed = hashlib.shake_256(b"test_cv/openssl").hexdigest(32)
    k1, k2 = (o.run([{"id": "k", "alg": "ML-DSA", "param": "ML-DSA-65", "op": "keygen", "seed": seed}])[0] for o in (rc, ossl))
    assert (k1["pk"], k1["sk"]) == (k2["pk"], k2["sk"])
    op = {"id": "s", "alg": "ML-DSA", "param": "ML-DSA-65", "op": "sign", "sk": k1["sk"], "message": "61", "context": "", "rnd": "09" * 32}
    assert rc.run([op])[0]["signature"] == ossl.run([op])[0]["signature"]
