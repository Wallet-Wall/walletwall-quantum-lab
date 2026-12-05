"""Key admission 01: conformance steps for admitting ML-DSA public keys (FIPS 204), on synthetic keys and the
official NIST ACVP vectors.

Expected outcomes come from FIPS 204 (sections 3.5 and 3.6.2, Algorithms 6, 22 and 23) and SP 800-89 (sections 5
and 6.3.1), never from the code under test:

- ``parameter_binding``: verification refuses an empty public key and an honest public key of another parameter set
  (FIPS 204 section 3.6.2; the three public-key lengths differ), and a positive control verifies. Keys one byte short,
  one byte long or with a changed byte are crypto validation 01's malformed-input cases and are not repeated.
- ``encoding_round_trip``: pkDecode (Algorithm 23) is total on byte strings of public-key length and pkEncode
  (Algorithm 22) inverts it, so a public key has exactly one encoding: every official public key and every synthetic
  byte string of that length re-encodes to itself.
- ``key_generation``: tr = H(pk, 64) (Algorithm 6 line 9) in every official private key and in every
  implementation's keys, which agree byte for byte; one seed expanded under every parameter set gives unrelated keys
  (Algorithm 6 line 1).
- ``proof_of_possession``: an assurance message with the fields SP 800-89 section 6.3.1.1 requires (intended
  verifier, signatory, verifier nonce, public key), signed under a fixed non-empty context, verifies everywhere;
  changing a field, the context or the key, or signing through the internal interface, is rejected everywhere.
- ``count_rule``: the published coefficient-count rule's refusal probability for honest keys (exact, under a stated
  model) and its verdict on every official public key. The rule's sufficiency is not evaluated.

Keys come from ML-DSA.KeyGen on labelled seeds or from the official vectors. The only other inputs are the synthetic
byte strings of ``encoding_round_trip``, which are decoded and re-encoded and never used to verify, and the empty
key of ``parameter_binding``. No record holds a seed or a private key: keys and signatures appear as SHA-512 digests,
and every count is a decimal string.
"""

from __future__ import annotations

import hashlib
import json
import os
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from . import keyadmission as ka
from .oracles import Op, Oracle, Result

LABEL = b"walletwall-quantum-lab/key-admission-01/"
ML_PARAMS = ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87")
VECTOR_DIRS = ("ML-DSA-keyGen-FIPS204", "ML-DSA-sigVer-FIPS204")
POP_CONTEXT = b"walletwall-quantum-lab/key-admission-01/assurance-of-possession"
POP_LAYOUT = "intended verifier (32 bytes) || signatory (32 bytes) || verifier nonce (32 bytes) || public key"


def _derive(param: str, purpose: str, i: int, n: int) -> bytes:
    return hashlib.shake_256(LABEL + f"{param}/{purpose}/{i}".encode("ascii")).digest(n)


def seed_for(param: str, purpose: str, i: int) -> bytes:
    """The 32-byte KeyGen seed for one synthetic key: SHAKE-256 over the lane label, parameter set, purpose, index."""
    return _derive(param, purpose, i, 32)


def sha512(b: bytes) -> str:
    return hashlib.sha512(b).hexdigest()


def tr_matches(pk: bytes, sk: bytes) -> bool:
    """Whether the private key's tr field (bytes 64..127, after rho and K) is H(pk, 64) = SHAKE-256(pk, 64)."""
    return sk[64:128] == hashlib.shake_256(pk).digest(64)


def _op(kind: str, param: str, **fields: Any) -> Op:
    op: Op = {"id": kind, "alg": "ML-DSA", "param": param, "op": kind}
    for k, v in fields.items():
        op[k] = v.hex() if isinstance(v, bytes) else v
    return op


def _reference(oracles: Mapping[str, Oracle]) -> Oracle:
    for name in ("rustcrypto", "dilithium-py"):
        if name in oracles:
            return oracles[name]
    return next(iter(oracles.values()))


def _one(o: Oracle, op: Op) -> Result:
    return o.run([op])[0]


def _keygen(o: Oracle, param: str, seed: bytes) -> tuple[bytes, bytes]:
    r = _one(o, _op("keygen", param, seed=seed))
    if r["status"] != "ok":
        raise RuntimeError(f"{o.name} did not generate an {param} key: {r.get('detail', '')}")
    return bytes.fromhex(r["pk"]), bytes.fromhex(r["sk"])


def _sign(o: Oracle, param: str, sk: bytes, msg: bytes, ctx: bytes, rnd: bytes, interface: str = "external") -> bytes:
    r = _one(o, _op("sign", param, sk=sk, message=msg, context=ctx, rnd=rnd, interface=interface))
    if r["status"] != "ok":
        raise RuntimeError(f"{o.name} did not sign: {r.get('detail', '')}")
    return bytes.fromhex(r["signature"])


def _verdict(o: Oracle, param: str, pk: bytes, msg: bytes, sig: bytes, ctx: bytes) -> dict[str, Any]:
    r = _one(o, _op("verify", param, pk=pk, message=msg, signature=sig, context=ctx))
    if r["status"] != "ok":
        return {"status": r["status"], "valid": None, "detail": str(r.get("detail", ""))[:120]}
    return {"status": "ok", "valid": bool(r.get("valid")), "detail": str(r.get("detail", ""))[:120]}


# ---------------------------------------------------------------- official vectors


@dataclass(frozen=True)
class OfficialKey:
    """One key pair from the official vectors (public material: NIST publishes these test keys)."""

    source: str
    param: str
    pk: bytes
    sk: bytes


def load_official(vectors_dir: str) -> tuple[list[OfficialKey], list[dict[str, str]]]:
    """Every ML-DSA key pair of the ACVP key-generation and signature-verification files, and the files' digests."""
    keys: list[OfficialKey] = []
    files: list[dict[str, str]] = []
    for d in VECTOR_DIRS:
        with open(os.path.join(vectors_dir, d, "internalProjection.json"), "rb") as fh:
            raw = fh.read()
        files.append({"directory": d, "bytes": str(len(raw)), "sha512": sha512(raw)})
        source = d.split("-")[2]
        for g in json.loads(raw)["testGroups"]:
            param = g["parameterSet"]
            if param not in ML_PARAMS:
                raise ValueError(f"unexpected parameter set {param!r} in {d}")
            for t in g["tests"]:
                keys.append(OfficialKey(source, param, bytes.fromhex(t["pk"]), bytes.fromhex(t["sk"])))
    return keys, files


def official_vectors(vectors_dir: str, reference_record: str, reference_name: str) -> dict[str, Any]:
    """The vector files this lane reads, each compared with the SHA-512 that an earlier download record (crypto
    validation 01's ``inputs/acvp-download-record.json``) holds for it."""
    keys, files = load_official(vectors_dir)
    with open(reference_record, "rb") as fh:
        raw = fh.read()
    known = {f["directory"]: f["sha512"] for f in json.loads(raw)["files"]}
    checked = [{**f, "matchesReferenceRecord": known.get(f["directory"]) == f["sha512"]} for f in files]
    counts = {
        f"{src}/{p}": str(sum(1 for k in keys if k.source == src and k.param == p)) for src in ("keyGen", "sigVer") for p in ML_PARAMS
    }
    return {"files": checked, "referenceRecord": {"path": reference_name, "sha512": sha512(raw)}, "keyPairs": counts}


# ---------------------------------------------------------------- steps


def parameter_binding(oracles: Mapping[str, Oracle], params: Sequence[str]) -> dict[str, Any]:
    ref = _reference(oracles)
    honest = {p: _keygen(ref, p, seed_for(p, "length", 0)) for p in ML_PARAMS}
    cases: list[dict[str, Any]] = []
    for param in params:
        pk, sk = honest[param]
        msg = _derive(param, "length-message", 0, 64)
        sig = _sign(ref, param, sk, msg, b"", _derive(param, "length-rnd", 0, 32))
        variants = [("own parameter set (positive control)", pk), ("empty", b"")]
        variants += [(f"{other} public key", honest[other][0]) for other in ML_PARAMS if other != param]
        for label, cand in variants:
            per = {name: _verdict(o, param, cand, msg, sig, b"") for name, o in oracles.items()}
            cases.append({"param": param, "variant": label, "publicKeyBytes": str(len(cand)), "implementations": per})
    control = [c for c in cases if c["variant"].endswith("(positive control)")]
    other = [c for c in cases if c not in control]
    return {
        "cases": cases,
        "summary": {
            "positiveControlsAccepted": all(v["valid"] is True for c in control for v in c["implementations"].values()),
            "allWrongLengthsRefused": all(v["valid"] is False for c in other for v in c["implementations"].values()),
        },
    }


def encoding_round_trip(params: Sequence[str], random_encodings: int, official: Sequence[OfficialKey]) -> dict[str, Any]:
    cases: list[dict[str, Any]] = []
    for param in params:
        n = ka.PARAMS[param].pk_bytes
        mine = [k.pk for k in official if k.param == param]
        synthetic = [_derive(param, "encoding", i, n) for i in range(random_encodings)]
        row: dict[str, Any] = {"param": param, "publicKeyBytes": str(n)}
        for name, encodings in (("official", mine), ("synthetic", synthetic)):
            identical = 0
            for b in encodings:
                rows = ka.t1_rows(param, b)
                if all(0 <= c <= 1023 for r in rows for c in r) and ka.public_key(param, b[:32], rows) == b:
                    identical += 1
            row[name] = {"encodings": str(len(encodings)), "roundTripIdentical": str(identical)}
        refused = 0
        for length in (n - 1, n + 1):
            try:
                ka.t1_rows(param, bytes(length))
            except ValueError:
                refused += 1
        row["decoderRefusesOtherLengths"] = refused == 2
        cases.append(row)
    return {"cases": cases}


def key_generation(
    oracles: Mapping[str, Oracle], params: Sequence[str], seeds: int, official: Sequence[OfficialKey] = ()
) -> dict[str, Any]:
    keys: list[dict[str, Any]] = []
    for param in params:
        for i in range(seeds):
            seed = seed_for(param, "keygen", i)
            per: dict[str, dict[str, Any]] = {}
            pairs: set[tuple[bytes, bytes]] = set()
            for name, o in oracles.items():
                r = _one(o, _op("keygen", param, seed=seed))
                if r["status"] != "ok":
                    per[name] = {"status": r["status"], "detail": str(r.get("detail", ""))[:120]}
                    continue
                pk, sk = bytes.fromhex(r["pk"]), bytes.fromhex(r["sk"])
                pairs.add((pk, sk))
                per[name] = {"status": "ok", "pkSha512": sha512(pk), "skSha512": sha512(sk), "trMatchesPublicKey": tr_matches(pk, sk)}
            identical = len(pairs) == 1 and all(v["status"] == "ok" for v in per.values())
            keys.append({"param": param, "seedIndex": str(i), "identicalAcrossImplementations": identical, "implementations": per})
    ref = _reference(oracles)
    same = _derive("all-parameter-sets", "same-seed", 0, 32)
    pks = {p: _keygen(ref, p, same)[0] for p in params}
    rows = [
        {"source": src, "param": p, "keys": str(len(sel)), "trMatchesPublicKey": str(sum(tr_matches(k.pk, k.sk) for k in sel))}
        for src in ("keyGen", "sigVer")
        for p in params
        for sel in [[k for k in official if k.source == src and k.param == p]]
        if sel
    ]
    return {
        "keys": keys,
        "sameSeedAcrossParameterSets": {
            "params": list(params),
            "publicKeySha512": {p: sha512(pk) for p, pk in pks.items()},
            "rhoDistinct": len({pk[:32] for pk in pks.values()}) == len(pks),
        },
        "official": rows,
    }


def assurance_message(verifier: bytes, signatory: bytes, nonce: bytes, pk: bytes) -> bytes:
    """A test fixture with the fields of SP 800-89 section 6.3.1.1, in fixed-length fields (the public key's length is
    fixed by its parameter set). An illustration of what the signature binds, not a proposed format."""
    for name, v in (("verifier", verifier), ("signatory", signatory), ("nonce", nonce)):
        if len(v) != 32:
            raise ValueError(f"the {name} field is 32 bytes")
    return verifier + signatory + nonce + pk


def proof_of_possession(oracles: Mapping[str, Oracle], params: Sequence[str]) -> dict[str, Any]:
    ref = _reference(oracles)
    cases: list[dict[str, Any]] = []
    for param in params:
        pk, sk = _keygen(ref, param, seed_for(param, "pop", 0))
        other_pk, _ = _keygen(ref, param, seed_for(param, "pop-other", 0))
        verifier, signatory, nonce = (_derive(param, f"pop-{f}", 0, 32) for f in ("verifier", "signatory", "nonce"))
        msg = assurance_message(verifier, signatory, nonce, pk)
        rnd = _derive(param, "pop-rnd", 0, 32)
        signers: dict[str, dict[str, str]] = {}
        produced: list[bytes] = []
        for name, o in oracles.items():
            r = _one(o, _op("sign", param, sk=sk, message=msg, context=POP_CONTEXT, rnd=rnd))
            if r["status"] != "ok":
                signers[name] = {"status": r["status"], "detail": str(r.get("detail", ""))[:120]}
                continue
            s = bytes.fromhex(r["signature"])
            signers[name] = {"status": "ok", "signatureSha512": sha512(s)}
            produced.append(s)
        distinct = sorted(set(produced))
        accepted = {
            name: str(sum(1 for s in distinct if _verdict(o, param, pk, msg, s, POP_CONTEXT)["valid"] is True))
            for name, o in oracles.items()
        }
        sig = _sign(ref, param, sk, msg, POP_CONTEXT, rnd)
        internal = _sign(ref, param, sk, msg, b"", rnd, interface="internal")
        controls = [
            ("changed nonce", pk, assurance_message(verifier, signatory, _derive(param, "pop-nonce", 1, 32), pk), POP_CONTEXT, sig),
            ("changed signatory", pk, assurance_message(verifier, _derive(param, "pop-signatory", 1, 32), nonce, pk), POP_CONTEXT, sig),
            (
                "changed intended verifier",
                pk,
                assurance_message(_derive(param, "pop-verifier", 1, 32), signatory, nonce, pk),
                POP_CONTEXT,
                sig,
            ),
            ("changed context", pk, msg, POP_CONTEXT[:-1] + b"?", sig),
            ("empty context", pk, msg, b"", sig),
            ("another honest key of the same parameter set", other_pk, msg, POP_CONTEXT, sig),
            ("signed through the internal interface", pk, msg, POP_CONTEXT, internal),
        ]
        negative = {label: {name: _verdict(o, param, k, m, s, c)["valid"] for name, o in oracles.items()} for label, k, m, c, s in controls}
        cases.append(
            {
                "param": param,
                "messageLayout": POP_LAYOUT,
                "messageBytes": str(len(msg)),
                "context": POP_CONTEXT.decode("ascii"),
                "signers": signers,
                "distinctSignatures": str(len(distinct)),
                "accepted": accepted,
                "negativeControls": negative,
            }
        )
    return {"cases": cases}


def count_rule(params: Sequence[str], official: Sequence[OfficialKey]) -> dict[str, Any]:
    rules: list[dict[str, Any]] = []
    for param in params:
        rule = ka.published_count_rule(param)
        p = ka.window_probability(rule.low, rule.high)
        total = ka.PARAMS[param].k * ka.N
        counts = [sum(ka.window_counts(ka.t1_rows(param, k.pk), rule.low, rule.high)) for k in official if k.param == param]
        rules.append(
            {
                "param": param,
                "window": f"[{rule.low}, {rule.high}]",
                "coefficients": str(total),
                "totalMin": str(rule.total_min),
                "windowProbabilityExact": f"{p.numerator}/{p.denominator}",
                "windowProbability": f"{float(p):.6f}",
                "expectedInWindow": f"{float(p) * total:.1f}",
                "log2RefusalProbability": ka.log2_text(ka.count_rule_refusal(param)),
                "officialPublicKeys": str(len(counts)),
                "officialAdmitted": str(sum(1 for c in counts if c >= rule.total_min)),
                "officialInWindowMin": str(min(counts)) if counts else "",
                "officialInWindowMax": str(max(counts)) if counts else "",
            }
        )
    return {
        "model": "t coefficients independent and uniform modulo q (an assumption about honest keys, not a measurement)",
        "rules": rules,
    }
