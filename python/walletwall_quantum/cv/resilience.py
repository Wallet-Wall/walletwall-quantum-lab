"""Crypto resilience 01: what ties the external batteries, the controls and the published-defect register together.

- ``availability`` starts each implementation and asks it for one key pair; an implementation that cannot do that is
  recorded as unavailable for every case, never skipped silently.
- ``versions`` reads the versions under test from ``Cargo.lock`` (bound to the ``wwcv`` binary by the lock's
  SHA-512, which the binary carries), the OpenSSL command and the Python environment.
- ``empty_message_limits`` asks each implementation to sign and to verify a valid empty message. One that refuses
  has a measured limit; a battery case with an empty message that it refuses is then unsupported whatever the
  battery expected, because that refusal says nothing about the property under test.
- ``controls_step`` runs both batteries on an unmodified base implementation and on each defect-class control, and
  reports which battery noticed which control. The controls are void unless the base itself is clean, and a control
  counts as not noticed by a battery only if that run was conclusive: every case that passed on the base either
  still passes or became a disagreement or an abort.
"""

from __future__ import annotations

import hashlib
import importlib.metadata
import json
import os
import platform
import re
import subprocess
import sys
from collections import Counter
from collections.abc import Mapping, Sequence
from typing import Any

from . import controls, crucible, oracles, wycheproof
from . import outcomes as oc
from .experiments import derive
from .oracles import Op, Oracle

PROBE: Op = {"id": "probe", "alg": "ML-DSA", "param": "ML-DSA-44", "op": "keygen", "seed": "00" * 32}
CRATES = (
    "ml-dsa",
    "slh-dsa",
    "fips204",
    "fips205",
    "libcrux-ml-dsa",
    "libcrux-sha3",
    "libcrux-intrinsics",
    "module-lattice",
    "sha3",
    "keccak",
    "shake",
)
FAMILY_CRATES = {
    "rustcrypto": ("ml-dsa", "slh-dsa"),
    "integritychain": ("fips204", "fips205"),
    "libcrux-portable": ("libcrux-ml-dsa", "libcrux-sha3", "libcrux-intrinsics"),
    "libcrux-avx2": ("libcrux-ml-dsa", "libcrux-sha3", "libcrux-intrinsics"),
}


def availability(names: Sequence[str], repo: str, openssl: str | None) -> tuple[dict[str, Oracle], dict[str, str]]:
    """The implementations that answer a key generation request, and the reason for each one that does not."""
    ready: dict[str, Oracle] = {}
    missing: dict[str, str] = {}
    for name in names:
        try:
            oracle = oracles.make([name], repo, openssl)[name]
            got = oracle.run([PROBE])
        except Exception as exc:  # noqa: BLE001 - whatever stops an implementation from starting makes it unavailable
            missing[name] = f"{type(exc).__name__}: {str(exc)[:160]}"
            continue
        if len(got) == 1 and got[0].get("status") == "ok":
            ready[name] = oracle
        else:
            missing[name] = (
                f"the key generation probe returned {got[0].get('status') if got else 'nothing'}: {str(got[0].get('detail', ''))[:120] if got else ''}"
            )
    return ready, missing


def empty_message_limits(ready: Mapping[str, Oracle]) -> dict[str, dict[str, str]]:
    """Per implementation, the operations ("sign", "verify") for which it refuses a valid empty message, with the
    reason. Measured on a synthetic ML-DSA-44 key: each implementation signs the empty message with its own key; the
    first signature obtained is the reference every implementation is asked to verify."""
    seed = derive("cr01/limits/seed", 0, 32).hex()
    limits: dict[str, dict[str, str]] = {name: {} for name in ready}
    reference: tuple[str, str] | None = None
    for name, oracle in ready.items():
        key = oracle.run([{"id": "k", "alg": "ML-DSA", "param": "ML-DSA-44", "op": "keygen", "seed": seed}])[0]
        if key.get("status") != "ok":
            continue
        got = oracle.run([{"id": "s", "alg": "ML-DSA", "param": "ML-DSA-44", "op": "sign", "sk": key["sk"], "message": "", "context": ""}])[
            0
        ]
        if got.get("status") == "ok" and isinstance(got.get("signature"), str):
            reference = reference or (key["pk"], got["signature"])
        elif oc.refusal(got):
            limits[name]["sign"] = f"this implementation refuses to sign any empty message: {str(got.get('detail', ''))[:120]}"
    if reference is not None:
        op: Op = {"id": "v", "alg": "ML-DSA", "param": "ML-DSA-44", "op": "verify", "pk": reference[0], "message": "", "context": ""}
        for name, oracle in ready.items():
            got = oracle.run([{**op, "signature": reference[1]}])[0]
            if got.get("valid") is not True and oc.refusal(got):
                limits[name]["verify"] = f"this implementation refuses to verify any empty message: {str(got.get('detail', ''))[:120]}"
    return limits


def cargo_lock_versions(repo: str) -> tuple[dict[str, list[str]], str]:
    """Every locked version of the crates under test, and the SHA-512 of ``Cargo.lock``."""
    with open(os.path.join(repo, "Cargo.lock"), "rb") as fh:
        raw = fh.read()
    found: dict[str, list[str]] = {}
    for name, version in re.findall(r'\[\[package\]\]\nname = "([^"]+)"\nversion = "([^"]+)"', raw.decode("utf-8")):
        if name in CRATES:
            found.setdefault(name, []).append(version)
    return {k: sorted(v) for k, v in sorted(found.items())}, hashlib.sha512(raw).hexdigest()


def versions(repo: str, openssl: str | None) -> dict[str, Any]:
    crates, lock_sha512 = cargo_lock_versions(repo)
    out: dict[str, Any] = {
        "cargoLockSha512": lock_sha512,
        "crates": crates,
        "machine": platform.machine(),
        "python": sys.version.split()[0],
    }
    try:
        info = json.loads(subprocess.run([oracles.find_wwcv(repo), "info"], capture_output=True, text=True, check=True).stdout)
        out["wwcvCargoLockSha512"] = info["cargoLockSha512"]
        out["wwcvBuiltFromThisLock"] = info["cargoLockSha512"] == lock_sha512
    except (OSError, subprocess.SubprocessError, ValueError, KeyError) as exc:
        out["wwcvCargoLockSha512"] = None
        out["wwcvBuiltFromThisLock"] = False
        out["wwcvInfoError"] = f"{type(exc).__name__}: {str(exc)[:120]}"
    per: dict[str, dict[str, str]] = {n: {c: ", ".join(crates.get(c, ["absent"])) for c in cs} for n, cs in FAMILY_CRATES.items()}
    packages: dict[str, list[str]] = dict(crates)
    if openssl:
        try:
            text = subprocess.run([openssl, "version"], capture_output=True, text=True, check=False).stdout.strip()
        except OSError as exc:
            text = f"unavailable: {type(exc).__name__}"
        per["openssl"] = {"openssl": text}
        m = re.match(r"OpenSSL (\d+\.\d+\.\d+)", text)
        if m:
            packages["openssl"] = [m.group(1)]
    try:
        per["dilithium-py"] = {"dilithium-py": importlib.metadata.version("dilithium-py")}
        packages["dilithium-py"] = [per["dilithium-py"]["dilithium-py"]]
    except importlib.metadata.PackageNotFoundError:
        per["dilithium-py"] = {"dilithium-py": "not-installed"}
    out["implementations"] = per
    out["packages"] = packages
    return out


NOTICED = ("D", "d", "X")  # a disagreement (wrong answer or refusal) or an abort: the battery reported the control


def _flips(base_codes: str, control_codes: str) -> list[int]:
    """Positions that pass on the base and are a disagreement or an abort on the control."""
    if len(base_codes) != len(control_codes):
        raise ValueError("the control ran a different number of cases than the base")
    return [
        i for i, (b, c) in enumerate(zip(base_codes, control_codes, strict=True)) if oc.is_pass(wycheproof.OUTCOME_OF[b]) and c in NOTICED
    ]


def _inconclusive(base_codes: str, control_codes: str) -> int:
    """Cases that passed on the base and, on the control, neither pass nor are noticed (a harness failure, an
    unsupported or unassessed case): the control run says nothing about them."""
    if len(base_codes) != len(control_codes):
        return max(len(base_codes), 1)
    return sum(
        1
        for b, c in zip(base_codes, control_codes, strict=True)
        if oc.is_pass(wycheproof.OUTCOME_OF[b]) and not oc.is_pass(wycheproof.OUTCOME_OF[c]) and c not in NOTICED
    )


def _lost_secret(base: Oracle, control: Oracle) -> dict[str, Any]:
    """Signatures made with the private key's K field cleared: do they differ from the correct ones, and does a
    correct verifier still accept them? Synthetic keys and messages only."""
    rows = []
    for param in ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87"):
        key = base.run([{"id": "k", "alg": "ML-DSA", "param": param, "op": "keygen", "seed": derive(f"cr01/{param}/seed", 0, 32).hex()}])[0]
        message = derive(f"cr01/{param}/message", 0, 64).hex()
        sign: Op = {"id": "s", "alg": "ML-DSA", "param": param, "op": "sign", "sk": key["sk"], "message": message, "context": ""}
        good, bad = base.run([sign])[0], control.run([sign])[0]
        verdict = base.run(
            [
                {
                    "id": "v",
                    "alg": "ML-DSA",
                    "param": param,
                    "op": "verify",
                    "pk": key["pk"],
                    "message": message,
                    "context": "",
                    "signature": bad["signature"],
                }
            ]
        )[0]
        rows.append(
            {
                "param": param,
                "signatureDiffersFromTheCorrectOne": good["signature"] != bad["signature"],
                "acceptedByTheUnmodifiedVerifier": verdict.get("valid") is True,
            }
        )
    return {
        "statement": "A signer that lost the secret K produces signatures a correct verifier accepts; only a "
        "byte-exact comparison with a known answer shows the difference.",
        "rows": rows,
        "everySignatureDiffers": all(r["signatureDiffersFromTheCorrectOne"] for r in rows),
        "everySignatureStillVerifies": all(r["acceptedByTheUnmodifiedVerifier"] for r in rows),
    }


def controls_step(
    base_name: str,
    repo: str,
    wycheproof_root: str,
    wycheproof_pin: Mapping[str, Any],
    crucible_exe: str,
    crucible_source: str,
    crucible_pin: Mapping[str, Any],
    python: str,
    openssl: str | None,
) -> dict[str, Any]:
    base = oracles.make([base_name], repo, openssl)[base_name]
    w0 = wycheproof.run({base_name: base}, {}, wycheproof_root, wycheproof_pin)
    c0 = crucible.run([base_name], {}, crucible_exe, crucible_source, crucible_pin, python, openssl)
    bad = (oc.DISAGREEMENT, oc.ABORTED, oc.HARNESS_FAILURE)
    clean = all(w0["totals"][base_name][o] == "0" for o in bad) and all(c0["totals"][base_name][o] == "0" for o in bad)
    clean = clean and oc.passes(c0["totals"][base_name]) > 0 and oc.passes(w0["totals"][base_name]) > 0
    rows: list[dict[str, Any]] = []
    for control in controls.CONTROLS:
        spec = f"{base_name}{controls.SEPARATOR}{control}"
        w = wycheproof.run({spec: controls.Control(base, control)}, {}, wycheproof_root, wycheproof_pin)
        c = crucible.run([spec], {}, crucible_exe, crucible_source, crucible_pin, python, openssl)
        by_flag: Counter[tuple[str, str, str]] = Counter()
        w_flipped = 0
        unclear = 0
        for f in w0["files"]:
            base_codes, control_codes = w0["outcomes"][base_name][f["path"]], w["outcomes"][spec][f["path"]]
            unclear += _inconclusive(base_codes, control_codes)
            for i in _flips(base_codes, control_codes):
                case = f["cases"][i]
                w_flipped += 1
                by_flag[(f["kind"], case["expected"], "+".join(case["flags"]))] += 1
            unclear += _inconclusive(w0["keyGenerationOutcomes"][base_name][f["path"]], w["keyGenerationOutcomes"][spec][f["path"]])
        key_flipped = sum(
            len(_flips(w0["keyGenerationOutcomes"][base_name][f["path"]], w["keyGenerationOutcomes"][spec][f["path"]])) for f in w0["files"]
        )
        c_unclear = _inconclusive(c0["outcomes"][base_name], c["outcomes"][spec]) + (1 if c["notRun"].get(spec) else 0)
        c_ids = [c0["tests"][i]["id"] for i in _flips(c0["outcomes"][base_name], c["outcomes"][spec])] if not c_unclear else []
        detected = [n for n, hit in (("wycheproof", w_flipped + key_flipped > 0), ("crucible", bool(c_ids))) if hit]
        rows.append(
            {
                "control": control,
                "wycheproof": {
                    "casesNoLongerPassing": str(w_flipped),
                    "keyGenerationChecksNoLongerPassing": str(key_flipped),
                    "inconclusiveCases": str(unclear),
                    "byKindExpectationAndFlags": [
                        {"kind": k, "expected": e, "flags": fl, "cases": str(n)} for (k, e, fl), n in sorted(by_flag.items())
                    ],
                    "totals": w["totals"][spec],
                },
                "crucible": {
                    "testsNoLongerPassing": str(len(c_ids)),
                    "inconclusiveTests": str(c_unclear),
                    "ids": c_ids,
                    "totals": c["totals"][spec],
                    "notRun": c["notRun"].get(spec),
                },
                "conclusive": unclear == 0 and c_unclear == 0,
                "detectedBy": detected,
            }
        )
    lost = _lost_secret(base, controls.Control(base, "sign-clears-k"))
    return {
        "base": base_name,
        "baseline": {"wycheproof": w0["totals"][base_name], "crucible": c0["totals"][base_name], "clean": clean},
        "controls": rows,
        "everyControlDetectedByAtLeastOneBattery": clean and all(r["detectedBy"] for r in rows),
        "everyControlRunConclusive": all(r["conclusive"] for r in rows),
        "valid": clean and all(r["conclusive"] for r in rows),
        "lostSecret": lost,
    }
