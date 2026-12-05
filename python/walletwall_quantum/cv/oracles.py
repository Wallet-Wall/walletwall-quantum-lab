"""The implementations under test, each behind the ``wwcv-batch/0.1`` operation format.

- ``rustcrypto``, ``integritychain``, ``libcrux-portable``, ``libcrux-avx2``: Rust crates, driven
  through the ``wwcv`` binary (``wwcv batch``).
- ``openssl``: the OpenSSL command line (3.5 or later implements ML-DSA and SLH-DSA), driven with
  ``genpkey`` and ``pkeyutl``; keys travel as SPKI / PKCS #8 DER built here.
- ``dilithium-py``: the pure-Python ML-DSA implementation, in process.

A function an implementation does not provide yields status ``unsupported``; nothing is emulated.
Every temporary file (keys included) lives in a temporary directory removed after each batch.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from collections.abc import Callable, Sequence
from typing import Any

from . import der

Op = dict[str, Any]
Result = dict[str, Any]

PROTOCOL = "wwcv-batch/0.1"
WWCV_IMPLEMENTATIONS = ("rustcrypto", "integritychain", "libcrux-portable", "libcrux-avx2")
ALL_IMPLEMENTATIONS = (*WWCV_IMPLEMENTATIONS, "openssl", "dilithium-py")
DEFAULT_OPENSSL = r"C:\Program Files\Git\mingw64\bin\openssl.exe"


def result(op: Op, status: str, detail: str = "", **fields: Any) -> Result:
    return {"id": op.get("id", ""), "status": status, "detail": detail, **fields}


class Oracle:
    name = "oracle"

    def run(self, ops: Sequence[Op]) -> list[Result]:
        raise NotImplementedError


class WwcvOracle(Oracle):
    """A Rust implementation, through ``wwcv batch`` (one process per batch)."""

    def __init__(self, implementation: str, wwcv: str) -> None:
        self.name = implementation
        self.wwcv = wwcv

    def run(self, ops: Sequence[Op]) -> list[Result]:
        if not ops:
            return []
        with tempfile.TemporaryDirectory(prefix="wwcv-") as d:
            req, out = os.path.join(d, "request.json"), os.path.join(d, "results.json")
            with open(req, "w", encoding="ascii") as fh:
                json.dump({"protocol": PROTOCOL, "ops": list(ops)}, fh)
            p = subprocess.run(
                [self.wwcv, "batch", "--impl", self.name, "--in", req, "--out", out], capture_output=True, text=True, check=False
            )
            if p.returncode != 0:
                raise RuntimeError(f"wwcv batch --impl {self.name} failed ({p.returncode}): {p.stderr.strip()}")
            with open(out, encoding="ascii") as fh:
                res: list[Result] = json.load(fh)["results"]
        if len(res) != len(ops):
            raise RuntimeError("wwcv returned a different number of results")
        return res


class OpenSSLOracle(Oracle):
    """The OpenSSL command line. Pre-hash variants are not exposed by it (reported unsupported)."""

    name = "openssl"

    def __init__(self, exe: str) -> None:
        self.exe = exe

    def version(self) -> str:
        p = subprocess.run([self.exe, "version"], capture_output=True, text=True, check=False)
        return p.stdout.strip()

    def _call(self, args: list[str], cwd: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run([self.exe, *args], capture_output=True, text=True, cwd=cwd, check=False)

    @staticmethod
    def _why(p: subprocess.CompletedProcess[str]) -> str:
        lines = [ln.strip() for ln in (p.stderr + p.stdout).splitlines() if ln.strip()]
        return f"exit {p.returncode}: " + (lines[0][:200] if lines else "no message")

    def run(self, ops: Sequence[Op]) -> list[Result]:
        out: list[Result] = []
        with tempfile.TemporaryDirectory(prefix="wwcv-openssl-") as d:
            for op in ops:
                try:
                    out.append(self._one(op, d))
                except (der.DerError, ValueError, KeyError) as e:
                    out.append(result(op, "error", f"adapter: {e}"))
        return out

    def _one(self, op: Op, d: str) -> Result:
        alg, kind, param = op["alg"], op["op"], op["param"]
        iface = op.get("interface", "external")
        if op.get("prehash"):
            return result(op, "unsupported", "pre-hash variants are not exposed by the openssl command line")
        if iface == "mu" and alg != "ML-DSA":
            return result(op, "unsupported", "mu is an ML-DSA notion")
        if kind == "keygen":
            seed = op["seed"] if alg == "ML-DSA" else op["skSeed"] + op["skPrf"] + op["pkSeed"]
            p = self._call(["genpkey", "-algorithm", param, "-pkeyopt", f"hexseed:{seed}", "-outform", "DER", "-out", "k.der"], d)
            if p.returncode != 0:
                return result(op, "error", self._why(p))
            p = self._call(["pkey", "-inform", "DER", "-in", "k.der", "-pubout", "-outform", "DER", "-out", "p.der"], d)
            if p.returncode != 0:
                return result(op, "error", self._why(p))
            with open(os.path.join(d, "k.der"), "rb") as fh:
                sk = der.private_key_from_pkcs8(param, fh.read())
            with open(os.path.join(d, "p.der"), "rb") as fh:
                pk = der.public_key_from_spki(fh.read())
            return result(op, "ok", pk=pk.hex(), sk=sk.hex())
        opts: list[str] = []
        if op.get("context"):
            opts += ["-pkeyopt", f"hexcontext-string:{op['context']}"]
        if iface == "internal":
            opts += ["-pkeyopt", "message-encoding:0"]
        elif iface == "mu":
            opts += ["-pkeyopt", "mu:1"]
        with open(os.path.join(d, "m.bin"), "wb") as fh:
            fh.write(bytes.fromhex(op["message"]))
        if kind == "sign":
            with open(os.path.join(d, "sk.der"), "wb") as fh:
                fh.write(der.pkcs8(param, bytes.fromhex(op["sk"])))
            if alg == "ML-DSA":
                opts += ["-pkeyopt", f"hextest-entropy:{op.get('rnd') or '00' * 32}"]
            elif op.get("addrnd"):
                opts += ["-pkeyopt", f"hextest-entropy:{op['addrnd']}"]
            else:
                opts += ["-pkeyopt", "deterministic:1"]
            if os.path.exists(os.path.join(d, "s.bin")):
                os.remove(os.path.join(d, "s.bin"))
            p = self._call(["pkeyutl", "-sign", "-rawin", "-inkey", "sk.der", "-keyform", "DER", "-in", "m.bin", "-out", "s.bin", *opts], d)
            if p.returncode != 0:
                return result(op, "error", self._why(p))
            with open(os.path.join(d, "s.bin"), "rb") as fh:
                return result(op, "ok", signature=fh.read().hex())
        if kind == "verify":
            with open(os.path.join(d, "pk.der"), "wb") as fh:
                fh.write(der.spki(param, bytes.fromhex(op["pk"])))
            with open(os.path.join(d, "s.bin"), "wb") as fh:
                fh.write(bytes.fromhex(op["signature"]))
            p = self._call(
                [
                    "pkeyutl",
                    "-verify",
                    "-rawin",
                    "-pubin",
                    "-inkey",
                    "pk.der",
                    "-keyform",
                    "DER",
                    "-in",
                    "m.bin",
                    "-sigfile",
                    "s.bin",
                    *opts,
                ],
                d,
            )
            text = p.stdout + p.stderr
            if p.returncode == 0 and "Signature Verified Successfully" in text:
                return result(op, "ok", "accepted", valid=True)
            if "Signature Verification Failure" in text:
                return result(op, "ok", "rejected", valid=False)
            return result(op, "ok", "refused: " + self._why(p), valid=False)
        return result(op, "error", f"unknown operation {kind}")


class DilithiumPyOracle(Oracle):
    """dilithium-py (pure Python ML-DSA). Randomness is supplied by replacing the instance's
    ``random_bytes`` for the duration of one call, so the library's own Sign is exercised."""

    name = "dilithium-py"
    PREHASH = {"SHA2-256": "SHA256", "SHA2-512": "SHA512", "SHAKE-128": "SHAKE128"}

    def __init__(self) -> None:
        from dilithium_py import ml_dsa as m

        self.pure = {"ML-DSA-44": m.ML_DSA_44, "ML-DSA-65": m.ML_DSA_65, "ML-DSA-87": m.ML_DSA_87}
        self.hashed = {
            "ML-DSA-44": m.HASH_ML_DSA_44_WITH_SHA512,
            "ML-DSA-65": m.HASH_ML_DSA_65_WITH_SHA512,
            "ML-DSA-87": m.HASH_ML_DSA_87_WITH_SHA512,
        }

    @staticmethod
    def _with_rnd(obj: Any, rnd: bytes, call: Callable[[], bytes]) -> bytes:
        drawn: list[int] = []

        def source(n: int) -> bytes:
            drawn.append(n)
            if n != len(rnd):
                raise ValueError(f"asked for {n} random bytes")
            return rnd

        saved = obj.random_bytes
        obj.random_bytes = source
        try:
            sig = call()
        finally:
            obj.random_bytes = saved
        if drawn != [len(rnd)]:
            raise ValueError("rnd was not drawn exactly once")
        return sig

    def run(self, ops: Sequence[Op]) -> list[Result]:
        return [self._one(op) for op in ops]

    def _one(self, op: Op) -> Result:  # noqa: PLR0911 - one branch per operation form
        if op["alg"] != "ML-DSA":
            return result(op, "unsupported", "dilithium-py implements ML-DSA only")
        obj, hobj = self.pure[op["param"]], self.hashed[op["param"]]
        kind, iface, ph = op["op"], op.get("interface", "external"), op.get("prehash")
        if ph and (iface != "external" or ph not in self.PREHASH):
            return result(op, "unsupported", f"pre-hash {ph} (dilithium-py offers SHA-256, SHA-512, SHAKE-128)")
        if kind == "verify" and iface == "mu":
            return result(op, "unsupported", "no verification entry point for an external mu")
        ctx = bytes.fromhex(op.get("context") or "")
        try:
            if kind == "keygen":
                pk, sk = obj.key_derive(bytes.fromhex(op["seed"]))
                return result(op, "ok", pk=pk.hex(), sk=sk.hex())
            msg = bytes.fromhex(op["message"])
            if kind == "sign":
                sk = bytes.fromhex(op["sk"])
                rnd = bytes.fromhex(op.get("rnd") or "00" * 32)
                if iface == "internal":
                    sig = obj._sign_internal(sk, msg, rnd)
                elif iface == "mu":
                    sig = self._with_rnd(obj, rnd, lambda: obj.sign_external_mu(sk, msg, deterministic=False))
                elif ph:
                    name = self.PREHASH[ph]
                    sig = self._with_rnd(hobj, rnd, lambda: hobj._sign_with_pre_hash(sk, msg, name, ctx, deterministic=False))
                else:
                    sig = self._with_rnd(obj, rnd, lambda: obj.sign(sk, msg, ctx, deterministic=False))
                return result(op, "ok", signature=sig.hex())
            if kind == "verify":
                pk, sig = bytes.fromhex(op["pk"]), bytes.fromhex(op["signature"])
                if iface == "internal":
                    ok = obj._verify_internal(pk, msg, sig)
                elif ph:
                    ok = hobj._verify_with_pre_hash(pk, msg, sig, self.PREHASH[ph], ctx)
                else:
                    ok = obj.verify(pk, msg, sig, ctx)
                return result(op, "ok", "accepted" if ok else "rejected", valid=bool(ok))
        except Exception as e:  # noqa: BLE001 - an exception is this library's way to refuse
            if kind == "verify":
                return result(op, "ok", f"refused: {type(e).__name__}: {str(e)[:160]}", valid=False)
            return result(op, "error", f"{type(e).__name__}: {str(e)[:160]}")
        return result(op, "error", f"unknown operation {kind}")


def find_wwcv(repo: str) -> str:
    exe = "wwcv.exe" if os.name == "nt" else "wwcv"
    for profile in ("release", "debug"):
        p = os.path.join(repo, "target", profile, exe)
        if os.path.isfile(p):
            return p
    found = shutil.which("wwcv")
    if found is None:
        raise FileNotFoundError("wwcv binary not built (cargo build --release -p lab-crypto-validation)")
    return found


def make(names: Sequence[str], repo: str, openssl: str | None = None) -> dict[str, Oracle]:
    oracles: dict[str, Oracle] = {}
    for n in names:
        if n in WWCV_IMPLEMENTATIONS:
            oracles[n] = WwcvOracle(n, find_wwcv(repo))
        elif n == "openssl":
            oracles[n] = OpenSSLOracle(openssl or os.environ.get("WWCV_OPENSSL") or shutil.which("openssl") or DEFAULT_OPENSSL)
        elif n == "dilithium-py":
            oracles[n] = DilithiumPyOracle()
        else:
            raise ValueError(f"unknown implementation {n}")
    return oracles
