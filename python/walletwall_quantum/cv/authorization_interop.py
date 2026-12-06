"""Authorization message format 1 under the standard ML-DSA-65 interfaces, on every crypto-validation implementation.

The inputs are the golden vectors in ``tests/vectors/authorization``. For every implementation:

- key generation from the three public synthetic seeds must give the public keys in ``commitments.json``;
- deterministic signing (rnd = 32 zero bytes) by key K-1 over each signed message, through three interfaces:
  ``external`` (pure ML-DSA.Sign, FIPS 204 Algorithm 2, with the class context), ``internal`` (Sign_internal over
  the reference serializer's M') and ``mu`` (signing an external mu that the reference serializer computed),
  must give the signature in ``signatures.json``;
- hedged signing with one fixed, published rnd must give the same signature on every implementation;
- verification must accept the golden and hedged signatures (external interface; internal over M' and external
  mu where the implementation exposes them), and must reject each golden signature under the two other class
  contexts, under the empty context, on the relabelled message of another class, and after one bit is flipped in
  any byte range of the message (every field, the domain tag, the versions and the padding).

A function an implementation does not expose is reported as unsupported; nothing is emulated. Records hold SHA-512
digests of signatures and public keys, never a private key. This experiment checks format and interface
compatibility; it says nothing about whether any key, verifier or vault is secure.
"""

from __future__ import annotations

import hashlib
import json
import os
from collections.abc import Mapping, Sequence
from typing import Any

from .. import authorization as A
from .oracles import Op, Oracle, Result

PARAM = "ML-DSA-65"
RND_LABEL = "walletwall.quantum-lab/authz/1/hedged-rnd/"
RELABELLED = (
    ("M-MIGRATE-NATIVE", "R-RECOVER-NATIVE"),
    ("R-RECOVER-NATIVE", "M-MIGRATE-NATIVE"),
    ("A-CANCEL", "M-CANCEL"),
    ("A-CANCEL", "R-CANCEL"),
    ("M-CANCEL", "A-CANCEL"),
    ("M-CANCEL", "R-CANCEL"),
    ("R-CANCEL", "A-CANCEL"),
    ("R-CANCEL", "M-CANCEL"),
)
FILES = ("valid.json", "invalid-messages.json", "invalid-texts.json", "commitments.json", "signatures.json")


def _sha512(b: bytes) -> str:
    return hashlib.sha512(b).hexdigest()


def load(vector_dir: str) -> tuple[dict[str, Any], dict[str, str]]:
    docs: dict[str, Any] = {}
    digests: dict[str, str] = {}
    for name in FILES:
        with open(os.path.join(vector_dir, name), "rb") as fh:
            raw = fh.read()
        docs[name] = json.loads(raw.decode("ascii"))
        digests[name] = _sha512(raw)
    return docs, digests


def _op(kind: str, **fields: str) -> Op:
    return {"alg": "ML-DSA", "param": PARAM, "op": kind, **fields}


class _Check:
    """One expectation, tallied per implementation."""

    def __init__(self, name: str, expectation: str) -> None:
        self.name, self.expectation = name, expectation
        self.rows: dict[str, dict[str, Any]] = {}

    def add(self, impl: str, outcome: str, case: str) -> None:
        row = self.rows.setdefault(impl, {"cases": 0, "met": 0, "unsupported": 0, "notMet": []})
        row["cases"] += 1
        if outcome == "met":
            row["met"] += 1
        elif outcome == "unsupported":
            row["unsupported"] += 1
        else:
            row["notMet"].append(f"{case}: {outcome}"[:200])

    def record(self) -> dict[str, Any]:
        return {
            "check": self.name,
            "expectation": self.expectation,
            "byImplementation": {
                n: {"cases": str(r["cases"]), "met": str(r["met"]), "unsupported": str(r["unsupported"]), "notMet": r["notMet"]}
                for n, r in sorted(self.rows.items())
            },
        }


def _verdict(r: Result, want_valid: bool) -> str:
    if r["status"] == "unsupported":
        return "unsupported"
    if r["status"] != "ok":
        return f"{r['status']}: {str(r.get('detail', ''))[:120]}"
    if r.get("valid") is want_valid:
        return "met"
    return f"valid={r.get('valid')} ({str(r.get('detail', ''))[:80]})"


def _signed(r: Result, want_hex: str | None) -> tuple[str, str | None]:
    if r["status"] == "unsupported":
        return "unsupported", None
    if r["status"] != "ok":
        return f"{r['status']}: {str(r.get('detail', ''))[:120]}", None
    sig = str(r["signature"])
    if want_hex is None or sig == want_hex:
        return "met", sig
    return f"different signature (sha512 {_sha512(bytes.fromhex(sig))[:32]}...)", sig


def run(oracles: Mapping[str, Oracle], vector_dir: str) -> dict[str, Any]:  # noqa: PLR0915 - one flat list of checks
    docs, digests = load(vector_dir)
    by_id = {v["id"]: v for v in docs["valid.json"]["vectors"]}
    keys = docs["commitments.json"]["keys"]
    golden = {r["id"]: r["signature"] for r in docs["signatures.json"]["vectors"]}
    pk1 = docs["signatures.json"]["publicKey"]
    signed_ids: Sequence[str] = [r["id"] for r in docs["signatures.json"]["vectors"]]
    checks = {
        "keygen": _Check("key generation from the public seeds", "the public key in commitments.json"),
        "sign-external": _Check("deterministic signing, external interface with the class context", "the golden signature"),
        "sign-internal": _Check("deterministic signing, internal interface over M'", "the golden signature"),
        "sign-mu": _Check("deterministic signing over the external mu", "the golden signature"),
        "sign-hedged": _Check("hedged signing with a published rnd, external interface", "the same signature on every implementation"),
        "verify-golden": _Check("verification of the golden signatures, external interface", "accepted"),
        "verify-hedged": _Check("verification of every hedged signature produced, external interface", "accepted"),
        "verify-internal": _Check("verification over M', internal interface", "accepted"),
        "verify-mu": _Check("verification over the external mu", "accepted"),
        "other-class-context": _Check("a golden signature under the two other class contexts", "rejected"),
        "empty-context": _Check("a golden signature under the empty context", "rejected"),
        "relabelled-class": _Check(
            "a golden signature on the same message with another class byte, under that class's context", "rejected"
        ),
        "bit-flip": _Check("a golden signature after one bit flip in each byte range of its message", "rejected"),
    }
    sk_by_impl: dict[str, str] = {}
    for impl, o in oracles.items():
        res = o.run([_op("keygen", id=k["id"], seed=k["seed"]) for k in keys])
        for k, r in zip(keys, res, strict=True):
            if r["status"] != "ok":
                checks["keygen"].add(impl, f"{r['status']}: {str(r.get('detail', ''))[:120]}", k["id"])
                continue
            checks["keygen"].add(impl, "met" if r["pk"] == k["publicKey"] else "different public key", k["id"])
            if k["id"] == "K-1":
                sk_by_impl[impl] = str(r["sk"])
    hedged_ref: dict[str, str] = {}
    hedged_all: dict[str, set[str]] = {}
    for impl, o in oracles.items():
        sk = sk_by_impl.get(impl)
        if sk is None:
            continue
        ops: list[Op] = []
        for vid in signed_ids:
            v = by_id[vid]
            ctx = v["context"].encode("ascii").hex()
            rnd = hashlib.shake_256((RND_LABEL + vid).encode("ascii")).hexdigest(32)
            ops.append(_op("sign", id=f"{vid}/external", sk=sk, message=v["message"], context=ctx, interface="external"))
            ops.append(_op("sign", id=f"{vid}/internal", sk=sk, message=v["messagePrime"], interface="internal"))
            ops.append(_op("sign", id=f"{vid}/mu", sk=sk, message=v["mu"], interface="mu"))
            ops.append(_op("sign", id=f"{vid}/hedged", sk=sk, message=v["message"], context=ctx, interface="external", rnd=rnd))
        res = o.run(ops)
        for op, r in zip(ops, res, strict=True):
            vid, kind = str(op["id"]).split("/")
            if kind == "hedged":
                outcome, sig = _signed(r, hedged_ref.get(vid))
                if sig is not None:
                    hedged_ref.setdefault(vid, sig)
                    hedged_all.setdefault(vid, set()).add(sig)
                checks["sign-hedged"].add(impl, outcome, vid)
            else:
                outcome, _ = _signed(r, golden[vid])
                checks[f"sign-{kind}"].add(impl, outcome, vid)
    for impl, o in oracles.items():
        ops = []
        plan: list[tuple[str, str, bool]] = []
        for vid in signed_ids:
            v = by_id[vid]
            msg = bytes.fromhex(v["message"])
            own = v["context"].encode("ascii")
            sig = golden[vid]
            ops.append(_op("verify", id=vid, pk=pk1, message=v["message"], context=own.hex(), signature=sig))
            plan.append(("verify-golden", vid, True))
            for i, h in enumerate(sorted(hedged_all.get(vid, set()))):
                ops.append(_op("verify", id=f"{vid}/h{i}", pk=pk1, message=v["message"], context=own.hex(), signature=h))
                plan.append(("verify-hedged", f"{vid}/h{i}", True))
            ops.append(_op("verify", id=vid, pk=pk1, message=v["messagePrime"], signature=sig, interface="internal"))
            plan.append(("verify-internal", vid, True))
            ops.append(_op("verify", id=vid, pk=pk1, message=v["mu"], signature=sig, interface="mu"))
            plan.append(("verify-mu", vid, True))
            for other in sorted(set(A.CONTEXTS.values()) - {own}):
                ops.append(_op("verify", id=vid, pk=pk1, message=v["message"], context=other.hex(), signature=sig))
                plan.append(("other-class-context", f"{vid} under {other.decode('ascii').rsplit('/', 1)[-1]}", False))
            ops.append(_op("verify", id=vid, pk=pk1, message=v["message"], context="", signature=sig))
            plan.append(("empty-context", vid, False))
            for name, offset, width in A.layout(A.decode(msg).operation):
                for at in sorted({offset, offset + width - 1}):
                    flipped = bytearray(msg)
                    flipped[at] ^= 0x01
                    ops.append(_op("verify", id=vid, pk=pk1, message=bytes(flipped).hex(), context=own.hex(), signature=sig))
                    plan.append(("bit-flip", f"{vid} {name} byte {at}", False))
        for src, dst in RELABELLED:
            target = by_id[dst]
            ops.append(
                _op(
                    "verify",
                    id=src,
                    pk=pk1,
                    message=target["message"],
                    context=target["context"].encode("ascii").hex(),
                    signature=golden[src],
                )
            )
            plan.append(("relabelled-class", f"{src} as {dst}", False))
        res = o.run(ops)
        for (check, case, want), r in zip(plan, res, strict=True):
            checks[check].add(impl, _verdict(r, want), case)
    records = [c.record() for c in checks.values()]
    summary = []
    for c in checks.values():
        cases = sum(r["cases"] for r in c.rows.values())
        met = sum(r["met"] for r in c.rows.values())
        unsupported = sum(r["unsupported"] for r in c.rows.values())
        summary.append(
            {
                "check": c.name,
                "cases": str(cases),
                "met": str(met),
                "unsupported": str(unsupported),
                "notMet": str(cases - met - unsupported),
                "implementationsWithEveryCaseMet": sorted(n for n, r in c.rows.items() if r["met"] == r["cases"]),
                "implementationsUnsupported": sorted(n for n, r in c.rows.items() if r["unsupported"] == r["cases"]),
            }
        )
    return {
        "profile": A.PROFILE,
        "parameterSet": PARAM,
        "vectorFilesSha512": digests,
        "signedVectors": list(signed_ids),
        "hedgedRndLabel": RND_LABEL + "<vector id>",
        "hedgedSignatureSha512": {vid: sorted(_sha512(bytes.fromhex(s)) for s in sigs) for vid, sigs in sorted(hedged_all.items())},
        "checks": records,
        "summary": summary,
        "everyExpectationMetOrUnsupported": all(s["notMet"] == "0" for s in summary),
        "claim": "format and ML-DSA interface compatibility only; no statement about key admission, verifier or vault security",
    }
