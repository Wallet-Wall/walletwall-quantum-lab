"""Synthetic-input experiments across implementations: interoperability, malformed-input rejection,
context and pre-hash semantics, and key admission.

All inputs are public and reproducible: SHAKE-256 over a fixed label (``derive``). No result holds
a private key; keys and signatures are recorded as SHA-512 digests.
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping, Sequence
from typing import Any

from .oracles import Op, Oracle, Result

LABEL = b"walletwall-quantum-lab/crypto-validation-01/"

# FIPS 204 Table 1 / sigEncode layout: (c_tilde bytes, l, z bits, omega, k, gamma1, beta, eta, eta bits)
ML_DSA = {
    "ML-DSA-44": {"ctilde": 32, "l": 4, "zbits": 18, "omega": 80, "k": 4, "gamma1": 1 << 17, "beta": 78, "eta": 2, "etabits": 3},
    "ML-DSA-65": {"ctilde": 48, "l": 5, "zbits": 20, "omega": 55, "k": 6, "gamma1": 1 << 19, "beta": 196, "eta": 4, "etabits": 4},
    "ML-DSA-87": {"ctilde": 64, "l": 7, "zbits": 20, "omega": 75, "k": 8, "gamma1": 1 << 19, "beta": 120, "eta": 2, "etabits": 3},
}
SLH_N = {
    "SLH-DSA-SHA2-128s": 16,
    "SLH-DSA-SHA2-128f": 16,
    "SLH-DSA-SHA2-192s": 24,
    "SLH-DSA-SHA2-192f": 24,
    "SLH-DSA-SHA2-256s": 32,
    "SLH-DSA-SHA2-256f": 32,
}
SLH_FORS = {"SLH-DSA-SHA2-192s": 17 * 15 * 24, "SLH-DSA-SHA2-128f": 33 * 7 * 16}


def derive(purpose: str, i: int, n: int) -> bytes:
    return hashlib.shake_256(LABEL + purpose.encode() + b"/" + str(i).encode()).digest(n)


def sha512(b: bytes) -> str:
    return hashlib.sha512(b).hexdigest()


def run_all(oracles: Mapping[str, Oracle], ops: Sequence[Op], algs: Mapping[str, str]) -> dict[str, list[Result]]:
    """Run the same operations on every implementation that supports their algorithm."""
    return {name: o.run(ops) for name, o in oracles.items() if algs.get(name, "both") in ("both", ops[0]["alg"] if ops else "")}


def supports(name: str, alg: str) -> bool:
    return alg == "ML-DSA" or name in ("rustcrypto", "integritychain", "openssl")


def keys(oracles: Mapping[str, Oracle], alg: str, param: str, i: int) -> tuple[bytes, bytes, dict[str, dict[str, str]]]:
    """Key i from every implementation; returns the reference key pair and per-implementation digests."""
    if alg == "ML-DSA":
        op: Op = {"id": f"k{i}", "alg": alg, "param": param, "op": "keygen", "seed": derive(f"{param}/seed", i, 32).hex()}
    else:
        n = SLH_N[param]
        op = {
            "id": f"k{i}",
            "alg": alg,
            "param": param,
            "op": "keygen",
            "skSeed": derive(f"{param}/sk-seed", i, n).hex(),
            "skPrf": derive(f"{param}/sk-prf", i, n).hex(),
            "pkSeed": derive(f"{param}/pk-seed", i, n).hex(),
        }
    seen: dict[str, dict[str, str]] = {}
    ref: tuple[bytes, bytes] | None = None
    for name, o in oracles.items():
        if not supports(name, alg):
            continue
        r = o.run([op])[0]
        if r["status"] != "ok":
            seen[name] = {"status": r["status"], "detail": str(r.get("detail", ""))[:160]}
            continue
        pk, sk = bytes.fromhex(r["pk"]), bytes.fromhex(r["sk"])
        seen[name] = {"status": "ok", "pkSha512": sha512(pk), "skSha512": sha512(sk)}
        if ref is None:
            ref = (pk, sk)
    if ref is None:
        raise RuntimeError(f"no implementation generated a {param} key")
    return ref[0], ref[1], seen


# ---------------------------------------------------------------- interoperability


def interop(oracles: Mapping[str, Oracle], ml_params: Sequence[str], slh_params: Sequence[str]) -> dict[str, Any]:
    out: dict[str, Any] = {"keygen": [], "signatures": [], "verification": []}
    plan: list[tuple[str, str, int, tuple[int, ...], tuple[bytes, ...]]] = [
        ("ML-DSA", p, 3, (0, 1, 1000, 65536), (b"", b"\x00", derive("ctx32", 0, 32), derive("ctx255", 0, 255))) for p in ml_params
    ]
    plan += [("SLH-DSA", p, 2, (0, 1000), (b"", derive("ctx32", 0, 32))) for p in slh_params]
    for alg, param, nkeys, msg_lens, ctxs in plan:
        impls = [n for n in oracles if supports(n, alg)]
        sign_ops: list[Op] = []
        meta: list[dict[str, str]] = []
        key_material: dict[int, tuple[bytes, bytes]] = {}
        for ki in range(nkeys):
            pk, sk, seen = keys(oracles, alg, param, ki)
            key_material[ki] = (pk, sk)
            pk_set = {v.get("pkSha512") for v in seen.values()}
            sk_set = {v.get("skSha512") for v in seen.values()}
            out["keygen"].append(
                {
                    "alg": alg,
                    "param": param,
                    "key": str(ki),
                    "implementations": seen,
                    "publicKeysIdentical": len(pk_set) == 1 and None not in pk_set,
                    "privateKeysIdentical": len(sk_set) == 1 and None not in sk_set,
                }
            )
            for mi, ml in enumerate(msg_lens):
                msg = derive(f"{param}/msg/{ki}", mi, ml) if ml else b""
                for ci, ctx in enumerate(ctxs):
                    for mode in ("deterministic", "hedged"):
                        op: Op = {
                            "id": f"{param}/{ki}/{mi}/{ci}/{mode}",
                            "alg": alg,
                            "param": param,
                            "op": "sign",
                            "sk": sk.hex(),
                            "message": msg.hex(),
                            "context": ctx.hex(),
                        }
                        if mode == "hedged":
                            if alg == "ML-DSA":
                                op["rnd"] = derive(f"{param}/rnd", len(sign_ops), 32).hex()
                            else:
                                op["addrnd"] = derive(f"{param}/addrnd", len(sign_ops), SLH_N[param]).hex()
                        sign_ops.append(op)
                        meta.append({"key": str(ki), "messageBytes": str(ml), "contextBytes": str(len(ctx)), "mode": mode})
        signed = {n: oracles[n].run(sign_ops) for n in impls}
        distinct: dict[str, tuple[int, set[str]]] = {}
        for idx, m in enumerate(meta):
            per = {n: signed[n][idx] for n in impls}
            digests = {
                n: (sha512(bytes.fromhex(r["signature"])) if r["status"] == "ok" else f"{r['status']}: {str(r.get('detail', ''))[:80]}")
                for n, r in per.items()
            }
            out["signatures"].append(
                {"alg": alg, "param": param, **m, "identical": len(set(digests.values())) == 1, "sha512ByImplementation": digests}
            )
            for n, r in per.items():
                if r["status"] == "ok":
                    distinct.setdefault(r["signature"], (idx, set()))[1].add(n)
        verify_ops: list[Op] = []
        producers: list[list[str]] = []
        for sig_hex, (idx, by) in distinct.items():
            sop = sign_ops[idx]
            pk = key_material[int(meta[idx]["key"])][0]
            verify_ops.append(
                {
                    "id": f"v{len(verify_ops)}",
                    "alg": alg,
                    "param": param,
                    "op": "verify",
                    "pk": pk.hex(),
                    "message": sop["message"],
                    "context": sop["context"],
                    "signature": sig_hex,
                }
            )
            producers.append(sorted(by))
        # Negative controls inside the matrix: a changed message and a changed context must fail.
        negatives = []
        for vop in verify_ops[:4]:
            bad_msg = bytes.fromhex(vop["message"]) + b"\x00"
            negatives.append({**vop, "id": vop["id"] + "-msg", "message": bad_msg.hex()})
            negatives.append({**vop, "id": vop["id"] + "-ctx", "context": (bytes.fromhex(vop["context"]) + b"\x01").hex()})
        for n in impls:
            rs = oracles[n].run(verify_ops + negatives)
            pos, neg = rs[: len(verify_ops)], rs[len(verify_ops) :]
            out["verification"].append(
                {
                    "alg": alg,
                    "param": param,
                    "verifier": n,
                    "distinctSignatures": str(len(verify_ops)),
                    "accepted": str(sum(1 for r in pos if r.get("valid") is True)),
                    "signersCovered": sorted({s for p in producers for s in p}),
                    "negativeControls": str(len(neg)),
                    "negativeControlsRejected": str(sum(1 for r in neg if r.get("valid") is False)),
                    "refusedByTheTool": str(sum(1 for r in pos if str(r.get("detail", "")).startswith("refused"))),
                    "rejectedCryptographically": str(
                        sum(1 for r in pos if r.get("valid") is not True and not str(r.get("detail", "")).startswith("refused"))
                    ),
                    "rejectedDetails": sorted({str(r.get("detail", ""))[:120] for r in pos if r.get("valid") is not True}),
                }
            )
    out["summary"] = {
        "keyPairs": str(len(out["keygen"])),
        "keyPairsIdenticalAcrossImplementations": str(
            sum(1 for k in out["keygen"] if k["publicKeysIdentical"] and k["privateKeysIdentical"])
        ),
        "signatureCases": str(len(out["signatures"])),
        "signatureCasesIdenticalAcrossImplementations": str(sum(1 for s in out["signatures"] if s["identical"])),
        "verifierRuns": str(len(out["verification"])),
        "verifierRunsAcceptingAll": str(sum(1 for v in out["verification"] if v["accepted"] == v["distinctSignatures"])),
        "verifierRunsWithACryptographicRejection": str(sum(1 for v in out["verification"] if v["rejectedCryptographically"] != "0")),
        "negativeControlsAllRejected": all(v["negativeControls"] == v["negativeControlsRejected"] for v in out["verification"]),
    }
    produced_agree = 0
    refusals: dict[str, int] = {}
    for s in out["signatures"]:
        made = {v for v in s["sha512ByImplementation"].values() if not v.startswith(("error", "unsupported"))}
        produced_agree += int(len(made) == 1)
        for n, v in s["sha512ByImplementation"].items():
            if v.startswith(("error", "unsupported")):
                key = f"{n}: {v[:110]}"
                refusals[key] = refusals.get(key, 0) + 1
    out["summary"]["signatureCasesWhereEverySignatureProducedAgrees"] = str(produced_agree)
    out["summary"]["signingRefusals"] = {k: str(v) for k, v in sorted(refusals.items())}
    return out


# ---------------------------------------------------------------- malformed inputs


def _bits_set(buf: bytearray, bit_offset: int, width: int, value: int) -> None:
    for b in range(width):
        pos = bit_offset + b
        byte, bit = divmod(pos, 8)
        if (value >> b) & 1:
            buf[byte] |= 1 << bit
        else:
            buf[byte] &= ~(1 << bit) & 0xFF


def _flip(sig: bytes, i: int) -> bytes:
    b = bytearray(sig)
    b[i] ^= 0x01
    return bytes(b)


def mldsa_signature_mutations(param: str, sig: bytes) -> list[tuple[str, bytes]]:
    p = ML_DSA[param]
    ct, zlen = p["ctilde"], p["l"] * 256 * p["zbits"] // 8
    omega, k = p["omega"], p["k"]
    h0 = ct + zlen
    out: list[tuple[str, bytes]] = [
        ("empty signature", b""),
        ("truncated by one byte", sig[:-1]),
        ("extended by one zero byte", sig + b"\x00"),
        ("c_tilde bit flipped", _flip(sig, 0)),
        ("z bit flipped", _flip(sig, ct + zlen // 2)),
        ("hint index bit flipped", _flip(sig, h0)),
    ]
    for label, encoded in (
        ("z coefficient at gamma1 - beta (norm bound)", p["beta"]),
        ("z coefficient at gamma1 - beta - 1 (inside the bound)", p["beta"] + 1),
        ("z coefficient at -(gamma1 - 1)", 2 * p["gamma1"] - 1),
    ):
        b = bytearray(sig)
        _bits_set(b, ct * 8, p["zbits"], encoded)
        out.append((label, bytes(b)))
    y = bytearray(sig[h0:])
    counts = [y[omega + i] for i in range(k)]
    total = counts[-1]
    # (1) cumulative counts decreasing
    for i in range(k - 1):
        if counts[i] >= 1:
            b = bytearray(sig)
            b[h0 + omega + i + 1] = counts[i] - 1
            out.append(("hint counts decreasing", bytes(b)))
            break
    # (2) a count above omega
    b = bytearray(sig)
    b[h0 + omega + k - 1] = omega + 1
    out.append(("hint count above omega", bytes(b)))
    # (3) indices not strictly increasing within one polynomial
    start = 0
    for i in range(k):
        if counts[i] - start >= 2:
            b = bytearray(sig)
            b[h0 + start + 1] = b[h0 + start]
            out.append(("hint indices not increasing", bytes(b)))
            break
        start = counts[i]
    # (4) non-zero padding after the last hint index
    if total < omega:
        b = bytearray(sig)
        b[h0 + omega - 1] = 1
        out.append(("hint padding not zero", bytes(b)))
    return out


def slh_signature_mutations(param: str, sig: bytes) -> list[tuple[str, bytes]]:
    n = SLH_N[param]
    fors = SLH_FORS.get(param, 0)
    return [
        ("empty signature", b""),
        ("truncated by one byte", sig[:-1]),
        ("extended by one zero byte", sig + b"\x00"),
        ("R bit flipped", _flip(sig, 0)),
        ("SIG_FORS bit flipped", _flip(sig, n + fors // 2)),
        ("SIG_HT bit flipped", _flip(sig, len(sig) - 1)),
    ]


def malformed(oracles: Mapping[str, Oracle], ml_params: Sequence[str], slh_params: Sequence[str]) -> dict[str, Any]:
    cases: list[dict[str, Any]] = []
    for alg, params in (("ML-DSA", ml_params), ("SLH-DSA", slh_params)):
        for param in params:
            pk, sk, _ = keys(oracles, alg, param, 0)
            msg, ctx = derive(f"{param}/malformed-msg", 0, 100), derive("ctx32", 0, 32)
            base = oracles["rustcrypto"].run(
                [{"id": "s", "alg": alg, "param": param, "op": "sign", "sk": sk.hex(), "message": msg.hex(), "context": ctx.hex()}]
            )[0]
            sig = bytes.fromhex(base["signature"])
            variants: list[tuple[str, dict[str, str]]] = [("unmodified (control: must verify)", {})]
            muts = mldsa_signature_mutations(param, sig) if alg == "ML-DSA" else slh_signature_mutations(param, sig)
            variants += [(label, {"signature": s.hex()}) for label, s in muts]
            flip_pk = bytearray(pk)
            flip_pk[0] ^= 1
            flip_pk2 = bytearray(pk)
            flip_pk2[-1] ^= 1
            variants += [
                ("public key first byte flipped", {"pk": bytes(flip_pk).hex()}),
                ("public key last byte flipped", {"pk": bytes(flip_pk2).hex()}),
                ("public key truncated by one byte", {"pk": pk[:-1].hex()}),
                ("public key extended by one byte", {"pk": (pk + b"\x00").hex()}),
                ("public key all zero", {"pk": bytes(len(pk)).hex()}),
                ("message last byte changed", {"message": (msg[:-1] + bytes([msg[-1] ^ 1])).hex()}),
                ("context changed", {"context": (ctx[:-1] + bytes([ctx[-1] ^ 1])).hex()}),
                ("context of 256 bytes", {"context": (ctx * 8).hex()}),
                ("empty context instead of the signed one", {"context": ""}),
            ]
            ops = [
                {
                    "id": f"{param}/{i}",
                    "alg": alg,
                    "param": param,
                    "op": "verify",
                    "pk": pk.hex(),
                    "message": msg.hex(),
                    "context": ctx.hex(),
                    "signature": sig.hex(),
                    **over,
                }
                for i, (_, over) in enumerate(variants)
            ]
            verdicts = {n: o.run(ops) for n, o in oracles.items() if supports(n, alg)}
            for i, (label, _) in enumerate(variants):
                expect = i == 0
                per = {
                    n: {"valid": r.get("valid"), "status": r["status"], "detail": str(r.get("detail", ""))[:140]}
                    for n, r in ((n, v[i]) for n, v in verdicts.items())
                }
                cases.append(
                    {
                        "alg": alg,
                        "param": param,
                        "case": label,
                        "expectedValid": expect,
                        "allAsExpected": all(v["valid"] is expect for v in per.values()),
                        "implementations": per,
                    }
                )
    return {
        "cases": cases,
        "summary": {
            "cases": str(len(cases)),
            "casesWhereEveryImplementationBehavedAsExpected": str(sum(1 for c in cases if c["allAsExpected"])),
            "acceptancesOfMalformedInput": [
                f"{c['param']}: {c['case']}: {n}"
                for c in cases
                if not c["expectedValid"]
                for n, v in c["implementations"].items()
                if v["valid"] is True
            ],
        },
    }


# ---------------------------------------------------------------- context, interface and pre-hash semantics


def _m_prime(ctx: bytes, msg: bytes) -> bytes:
    return b"\x00" + bytes([len(ctx)]) + ctx + msg


def semantics(oracles: Mapping[str, Oracle], ml_params: Sequence[str], slh_params: Sequence[str]) -> dict[str, Any]:  # noqa: PLR0915 - a flat list of checks
    checks: list[dict[str, Any]] = []

    def check(name: str, alg: str, param: str, expectation: str, per: Mapping[str, Any], ok: bool) -> None:
        checks.append({"check": name, "alg": alg, "param": param, "expectation": expectation, "holds": ok, "implementations": per})

    for alg, params in (("ML-DSA", ml_params), ("SLH-DSA", slh_params)):
        for param in params:
            pk, sk, _ = keys(oracles, alg, param, 1)
            impls = [n for n in oracles if supports(n, alg)]
            msg = derive(f"{param}/sem-msg", 0, 77)
            ctx_a, ctx_b = derive("ctxA", 0, 32), derive("ctxB", 0, 32)

            def sign(
                n: str, extra: Mapping[str, Any], *, _sk: bytes = sk, _param: str = param, _alg: str = alg, _msg: bytes = msg
            ) -> Result:
                return oracles[n].run(
                    [{"id": "s", "alg": _alg, "param": _param, "op": "sign", "sk": _sk.hex(), "message": _msg.hex(), **extra}]
                )[0]

            def verify(
                n: str, sig: str, extra: Mapping[str, Any], *, _pk: bytes = pk, _param: str = param, _alg: str = alg, _msg: bytes = msg
            ) -> Result:
                return oracles[n].run(
                    [
                        {
                            "id": "v",
                            "alg": _alg,
                            "param": _param,
                            "op": "verify",
                            "pk": _pk.hex(),
                            "message": _msg.hex(),
                            "signature": sig,
                            **extra,
                        }
                    ]
                )[0]

            ref = sign("rustcrypto", {"context": ctx_a.hex()})["signature"]
            per: dict[str, Any] = {
                n: [verify(n, ref, {"context": ctx_a.hex()}).get("valid"), verify(n, ref, {"context": ctx_b.hex()}).get("valid")]
                for n in impls
            }
            check(
                "context binding",
                alg,
                param,
                "a signature verifies under its context and not under another",
                per,
                all(v == [True, False] for v in per.values()),
            )

            c255, c256 = derive("ctx255", 1, 255), derive("ctx255", 1, 256)
            s255 = {n: sign(n, {"context": c255.hex()}) for n in impls}
            sigs255 = {n: (r.get("signature") or r["status"]) for n, r in s255.items()}
            per = {
                n: {
                    "signatureSha512": sha512(bytes.fromhex(s)) if r["status"] == "ok" else r["status"],
                    "verifies": verify(n, ref255, {"context": c255.hex()}).get("valid"),
                }
                for n, r in s255.items()
                for s in [sigs255[n]]
                for ref255 in [sigs255["rustcrypto"]]
            }
            check(
                "255-byte context",
                alg,
                param,
                "every implementation signs; signatures identical; all verify",
                per,
                len(set(sigs255.values())) == 1 and all(v["verifies"] is True for v in per.values()),
            )
            per = {
                n: {"sign": sign(n, {"context": c256.hex()})["status"], "verifyValid": verify(n, ref, {"context": c256.hex()}).get("valid")}
                for n in impls
            }
            check(
                "256-byte context",
                alg,
                param,
                "signing is refused and verification fails",
                per,
                all(v["sign"] != "ok" and v["verifyValid"] is not True for v in per.values()),
            )

            mp = _m_prime(ctx_a, msg)
            ext = {n: sign(n, {"context": ctx_a.hex()}).get("signature") for n in impls}
            internal = {
                n: oracles[n].run(
                    [{"id": "i", "alg": alg, "param": param, "op": "sign", "interface": "internal", "sk": sk.hex(), "message": mp.hex()}]
                )[0]
                for n in impls
            }
            per = {
                n: {"internalStatus": r["status"], "equalsExternal": r.get("signature") == ext[n] if r["status"] == "ok" else None}
                for n, r in internal.items()
            }
            check(
                "external = internal on M' = 0 || |ctx| || ctx || M",
                alg,
                param,
                "where the internal interface exists, it yields the external signature",
                per,
                all(v["equalsExternal"] is not False for v in per.values()) and any(v["equalsExternal"] for v in per.values()),
            )

            if alg == "ML-DSA":
                tr = hashlib.shake_256(pk).digest(64)
                mu = hashlib.shake_256(tr + mp).digest(64)
                mus = {
                    n: oracles[n].run(
                        [{"id": "m", "alg": alg, "param": param, "op": "sign", "interface": "mu", "sk": sk.hex(), "message": mu.hex()}]
                    )[0]
                    for n in impls
                }
                per = {
                    n: {
                        "muSignStatus": r["status"],
                        "equalsExternal": (r.get("signature") == ext[n]) if r["status"] == "ok" else None,
                        "muVerify": verify(n, ext[n] or "", {"interface": "mu", "message": mu.hex()}).get("valid")
                        if r["status"] == "ok"
                        else None,
                    }
                    for n, r in mus.items()
                }
                check(
                    "external mu = H(H(pk) || M')",
                    alg,
                    param,
                    "where mu is accepted, signing mu yields the external signature",
                    per,
                    all(v["equalsExternal"] is not False for v in per.values()) and any(v["equalsExternal"] for v in per.values()),
                )

            for ph in ("SHA2-512", "SHAKE-128", "SHA2-256", "SHA3-256"):
                hs = {n: sign(n, {"context": ctx_a.hex(), "prehash": ph}) for n in impls}
                made = {n: r["signature"] for n, r in hs.items() if r["status"] == "ok"}
                per2: dict[str, Any] = {}
                for n in impls:
                    entry: dict[str, Any] = {"preHashSign": hs[n]["status"]}
                    if made:
                        any_sig = next(iter(made.values()))
                        entry["preHashVerifies"] = verify(n, any_sig, {"context": ctx_a.hex(), "prehash": ph}).get("valid")
                        entry["preHashSignatureAsPure"] = verify(n, any_sig, {"context": ctx_a.hex()}).get("valid")
                        entry["pureSignatureAsPreHash"] = verify(n, ref, {"context": ctx_a.hex(), "prehash": ph}).get("valid")
                    per2[n] = entry
                ok = len(set(made.values())) <= 1 and all(
                    e.get("preHashSignatureAsPure") is not True and e.get("pureSignatureAsPreHash") is not True for e in per2.values()
                )
                check(
                    f"pre-hash {ph}: agreement and separation from pure signing",
                    alg,
                    param,
                    "pre-hash signatures agree where produced; neither form verifies as the other",
                    per2,
                    ok,
                )
    return {
        "checks": checks,
        "summary": {
            "checks": str(len(checks)),
            "holding": str(sum(1 for c in checks if c["holds"])),
            "notHolding": [f"{c['param']}: {c['check']}" for c in checks if not c["holds"]],
        },
    }


# ---------------------------------------------------------------- key admission


def admission(oracles: Mapping[str, Oracle], ml_params: Sequence[str], slh_params: Sequence[str]) -> dict[str, Any]:
    probes: list[dict[str, Any]] = []
    for alg, params in (("ML-DSA", ml_params), ("SLH-DSA", slh_params)):
        for param in params:
            impls = [n for n in oracles if supports(n, alg)]
            pk, sk, _ = keys(oracles, alg, param, 2)
            msg, ctx = derive(f"{param}/adm-msg", 0, 50), b""
            sig = oracles["rustcrypto"].run(
                [{"id": "s", "alg": alg, "param": param, "op": "sign", "sk": sk.hex(), "message": msg.hex(), "context": ""}]
            )[0]["signature"]
            for label, cand in (
                ("random bytes of public-key length", derive(f"{param}/random-pk", 0, len(pk))),
                ("all-0xFF public key", b"\xff" * len(pk)),
            ):
                per = {
                    n: {"valid": r.get("valid"), "detail": str(r.get("detail", ""))[:120]}
                    for n in impls
                    for r in oracles[n].run(
                        [
                            {
                                "id": "a",
                                "alg": alg,
                                "param": param,
                                "op": "verify",
                                "pk": cand.hex(),
                                "message": msg.hex(),
                                "context": "",
                                "signature": sig,
                            }
                        ]
                    )
                }
                probes.append(
                    {
                        "alg": alg,
                        "param": param,
                        "probe": label,
                        "observation": "an arbitrary byte string of the right length is admitted as a key (verification simply fails)"
                        if not any(str(v["detail"]).startswith(("public key", "refused")) for v in per.values())
                        else "at least one implementation refused the key itself",
                        "implementations": per,
                    }
                )
            bad_sk = bytearray(sk)
            if alg == "ML-DSA":
                bad_sk[64] ^= 1  # tr starts at byte 64 (rho 32, K 32)
                label = "private key with tr not matching the public key"
            else:
                bad_sk[-1] ^= 1  # PK.root is the last n bytes
                label = "private key with PK.root not matching the public key"
            per = {}
            for n in impls:
                r = oracles[n].run(
                    [
                        {
                            "id": "b",
                            "alg": alg,
                            "param": param,
                            "op": "sign",
                            "sk": bytes(bad_sk).hex(),
                            "message": msg.hex(),
                            "context": ctx.hex(),
                        }
                    ]
                )[0]
                entry: dict[str, Any] = {"sign": r["status"], "detail": str(r.get("detail", ""))[:120]}
                if r["status"] == "ok":
                    entry["signatureVerifiesUnderTheRealPublicKey"] = (
                        oracles["rustcrypto"]
                        .run(
                            [
                                {
                                    "id": "v",
                                    "alg": alg,
                                    "param": param,
                                    "op": "verify",
                                    "pk": pk.hex(),
                                    "message": msg.hex(),
                                    "context": "",
                                    "signature": r["signature"],
                                }
                            ]
                        )[0]
                        .get("valid")
                    )
                per[n] = entry
            probes.append({"alg": alg, "param": param, "probe": label, "implementations": per})
            if alg == "ML-DSA":
                p = ML_DSA[param]
                out_of_range = bytearray(sk)
                _bits_set(out_of_range, 128 * 8, p["etabits"], (1 << p["etabits"]) - 1)  # first s1 coefficient beyond [-eta, eta]
                per = {}
                for n in impls:
                    r = oracles[n].run(
                        [
                            {
                                "id": "c",
                                "alg": alg,
                                "param": param,
                                "op": "sign",
                                "sk": bytes(out_of_range).hex(),
                                "message": msg.hex(),
                                "context": "",
                            }
                        ]
                    )[0]
                    entry = {"sign": r["status"], "detail": str(r.get("detail", ""))[:120]}
                    if r["status"] == "ok":
                        entry["signatureVerifiesUnderTheRealPublicKey"] = (
                            oracles["rustcrypto"]
                            .run(
                                [
                                    {
                                        "id": "v",
                                        "alg": alg,
                                        "param": param,
                                        "op": "verify",
                                        "pk": pk.hex(),
                                        "message": msg.hex(),
                                        "context": "",
                                        "signature": r["signature"],
                                    }
                                ]
                            )[0]
                            .get("valid")
                        )
                    per[n] = entry
                probes.append(
                    {"alg": alg, "param": param, "probe": "private key with an s1 coefficient outside [-eta, eta]", "implementations": per}
                )
    return {"probes": probes}
