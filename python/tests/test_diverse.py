"""Diverse authorization 01: the composition checks and the builder of the EVM measurement's inputs.

Most tests use a toy signature scheme behind the batch interface, sound or deliberately defective, so they need no
built binary: a check that holds on every implementation must stop holding when the scheme stops having the property.
The last test runs one pair of the composition step on the real implementations when wwcv is built; otherwise it is
skipped.
"""

from __future__ import annotations

import hashlib
import json
import os
from collections.abc import Sequence
from typing import Any

import pytest

from walletwall_quantum.cv import diverse, oracles, resilience
from walletwall_quantum.cv.oracles import Op, Oracle, Result, result

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), os.pardir, os.pardir))
AM1 = os.path.join(REPO, "tests", "vectors", "authorization")
# FIPS 205 Table 2: h, d and len (the WOTS+ chain count), to rebuild each signature length from its parts.
HYPERTREE = {
    "SLH-DSA-SHA2-128s": (63, 7, 35),
    "SLH-DSA-SHA2-128f": (66, 22, 35),
    "SLH-DSA-SHA2-192s": (63, 7, 51),
    "SLH-DSA-SHA2-192f": (66, 22, 51),
    "SLH-DSA-SHA2-256s": (64, 8, 67),
    "SLH-DSA-SHA2-256f": (68, 17, 67),
}


def sig_len(param: str) -> int:
    return diverse.SLH[param]["sig"] if param in diverse.SLH else diverse.ML[param]["sig"]


def pk_len(param: str) -> int:
    return 2 * diverse.SLH[param]["n"] if param in diverse.SLH else diverse.ML[param]["pk"]


class Toy(Oracle):
    """A stand-in for both schemes: a signature is a hash of the public key and the formatted message, stretched to
    the real signature length. The flags remove one property each."""

    def __init__(
        self,
        *,
        no_context: bool = False,
        accept_all: bool = False,
        salt: bytes = b"",
        no_internal: bool = False,
        panic: bool = False,
        refuse: bool = False,
        wrong_ids: bool = False,
    ) -> None:
        self.no_context, self.accept_all, self.salt, self.no_internal, self.panic = no_context, accept_all, salt, no_internal, panic
        self.refuse, self.wrong_ids = refuse, wrong_ids

    def run(self, ops: Sequence[Op]) -> list[Result]:
        out = [self._one(op) for op in ops]
        return [{**r, "id": "someone-else"} for r in out] if self.wrong_ids else out

    def _sig(self, param: str, pk: bytes, m_prime: bytes) -> bytes:
        return hashlib.shake_256(self.salt + pk + m_prime).digest(sig_len(param))

    def _one(self, op: Op) -> Result:
        kind, param, iface = op["op"], op["param"], op.get("interface", "external")
        if kind == "keygen":
            material = bytes.fromhex(op["seed"] if op["alg"] == "ML-DSA" else op["skSeed"] + op["skPrf"] + op["pkSeed"])
            sk = b"\x5a" + material
            return result(op, "ok", pk=hashlib.shake_256(sk).digest(pk_len(param)).hex(), sk=sk.hex())
        ctx = bytes.fromhex(op.get("context") or "")
        msg = bytes.fromhex(op["message"])
        if iface == "internal" and self.no_internal:
            return result(op, "unsupported", "no internal interface")
        if len(ctx) > 255:
            return result(op, "error", "context too long") if kind == "sign" else result(op, "ok", "refused: context too long", valid=False)
        m_prime = msg if iface == "internal" or self.no_context else b"\x00" + bytes([len(ctx)]) + ctx + msg
        if kind == "sign":
            pk = hashlib.shake_256(bytes.fromhex(op["sk"])).digest(pk_len(param))
            return result(op, "ok", signature=self._sig(param, pk, m_prime).hex())
        pk, sig = bytes.fromhex(op["pk"]), bytes.fromhex(op["signature"])
        if self.panic:
            return result(op, "error", "the implementation panicked: index out of bounds")
        if len(pk) != pk_len(param):
            return result(op, "error", "public key length")
        ok = self.accept_all or sig == self._sig(param, pk, m_prime)
        if self.refuse and not ok:
            return result(op, "ok", "refused: the tool declined the input", valid=False)
        return result(op, "ok", "accepted" if ok else "rejected", valid=ok)


def toys(**flags: Any) -> dict[str, Oracle]:
    """Four implementations, three of which provide SLH-DSA (the names decide that, as in the real set)."""
    return {name: Toy(**flags) for name in ("rustcrypto", "integritychain", "openssl", "dilithium-py")}


def ok(valid: bool, detail: str = "") -> Result:
    return {"id": "x", "status": "ok", "detail": detail, "valid": valid}


# ---------------------------------------------------------------- vocabulary and agreement rules


def test_an_opinion_is_one_of_four_words_and_anything_else_is_passed_through() -> None:
    assert diverse.opinion(True, ok(True)) == "accepted"
    assert diverse.opinion(False, ok(False, "rejected")) == "rejected"
    # the input never reached the primitive: a refusal by the tool, an adapter's fixed-size interface, an error
    assert diverse.opinion(False, ok(False, "refused: exit 1: bad length")) == "refused"
    assert diverse.opinion(False, {"id": "x", "status": "error", "detail": "signature length"}) == "refused"
    assert diverse.opinion(False, {"id": "x", "status": "error", "detail": "context too long"}) == "refused"
    assert diverse.opinion(True, {"id": "x", "status": "unsupported", "detail": "no such interface"}) == "unsupported"
    # wrong answers and breakages are not opinions: they come back under their own names
    assert diverse.opinion(False, ok(True)) == "disagreement"
    assert diverse.opinion(True, ok(False, "rejected")) == "disagreement"
    assert diverse.opinion(False, {"id": "x", "status": "error", "detail": "the implementation panicked: index"}) == "aborted"
    assert diverse.opinion(True, {"id": "x", "status": "ok"}) == "harness-failure"


def test_an_expectation_is_settled_by_two_expected_answers_and_unsupported_counts_for_nothing() -> None:
    assert diverse.settled(True, {"a": "accepted", "b": "accepted"})
    assert diverse.settled(False, {"a": "rejected", "b": "refused"})
    assert not diverse.settled(True, {"a": "accepted"})
    assert not diverse.settled(True, {"a": "accepted", "b": "unsupported"})
    assert not diverse.settled(True, {"a": "unsupported", "b": "unsupported", "c": "unsupported"})
    assert not diverse.settled(True, {})
    # one contrary answer undoes any number of expected ones
    assert not diverse.settled(True, {"a": "accepted", "b": "accepted", "c": "rejected"})
    assert not diverse.settled(True, {"a": "accepted", "b": "accepted", "c": "refused"})
    assert not diverse.settled(False, {"a": "rejected", "b": "rejected", "c": "accepted"})
    assert not diverse.settled(False, {"a": "rejected", "b": "rejected", "c": "disagreement"})
    # for a well-formed input a refusal is not the rejection that is expected: the primitive has to have said no
    assert diverse.settled(False, {"a": "rejected", "b": "rejected"}, refusal_agrees=False)
    assert not diverse.settled(False, {"a": "rejected", "b": "rejected", "c": "refused"}, refusal_agrees=False)
    assert not diverse.settled(False, {"a": "refused", "b": "refused"}, refusal_agrees=False)
    assert diverse.settled(True, {"a": "accepted", "b": "accepted"}, refusal_agrees=False)


def test_unanimous_needs_two_answers_with_the_same_bytes() -> None:
    def res(**values: str | None) -> dict[str, dict[str, Result]]:
        out: dict[str, dict[str, Result]] = {}
        for name, v in values.items():
            out[name] = {"s": {"id": "s", "status": "unsupported"} if v is None else {"id": "s", "status": "ok", "signature": v}}
        return out

    got, who = diverse.unanimous(res(a="aa", b="aa", c=None), "s", ("signature",))
    assert got == {"signature": "aa"} and who == {"a": "identical", "b": "identical", "c": "unsupported"}
    with pytest.raises(diverse.DiverseError, match="2 different results"):
        diverse.unanimous(res(a="aa", b="ab"), "s", ("signature",))
    with pytest.raises(diverse.DiverseError, match="1 implementations answered"):
        diverse.unanimous(res(a="aa", b=None), "s", ("signature",))
    with pytest.raises(diverse.DiverseError, match="error"):
        diverse.unanimous({"a": {"s": {"id": "s", "status": "error", "detail": "boom"}}, **res(b="aa", c="aa")}, "s", ("signature",))
    with pytest.raises(diverse.DiverseError, match="duplicate"):
        diverse.run_ops(toys(), [diverse.keygen_op("k", "ML-DSA-65", "p"), diverse.keygen_op("k", "ML-DSA-65", "q")])
    # a result is taken as the answer to an operation only when it carries that operation's identifier
    with pytest.raises(diverse.DiverseError, match="identifiers"):
        diverse.run_ops({"rustcrypto": Toy(wrong_ids=True)}, [diverse.keygen_op("k", "ML-DSA-65", "p")])


# ---------------------------------------------------------------- the signature layout the negative vectors rely on


def test_signature_lengths_follow_from_the_fips_205_parameters() -> None:
    for param, s in diverse.SLH.items():
        h, d, chains = HYPERTREE[param]
        n = s["n"]
        assert chains == 2 * n + 3
        # R, then SIG_FORS, then d XMSS signatures of (len + h/d) hashes each
        assert n + diverse.fors_bytes(param) + (h + d * chains) * n == s["sig"]
        assert s["category"] == {16: 1, 24: 3, 32: 5}[n]


def test_negative_vectors_change_what_they_say_and_nothing_else() -> None:
    param = "SLH-DSA-SHA2-128s"
    s = diverse.SLH[param]
    base: dict[str, Any] = {
        "signature": (bytes(range(256)) * 31)[: s["sig"]],
        "message": bytes(371),
        "context": b"class-a",
        "pk": "11" * 32,
    }
    cases = {c["id"]: c for c in diverse.negatives(param, base, b"class-b", b"\x07" * s["sig"], "22" * 32)}
    assert len(cases) == 17
    fields = ("pk", "context", "message", "signature", "interface")
    changed = {i: [f for f in fields if c[f] != {**base, "interface": "external"}[f]] for i, c in cases.items()}
    assert changed["N-MESSAGE-BIT"] == ["message"] and changed["N-CONTEXT-CLASS"] == ["context"] == changed["N-CONTEXT-EMPTY"]
    assert changed["N-OTHER-KEY"] == ["signature"] and changed["N-KEY-ARGUMENT"] == ["pk"] == changed["N-KEY-SHORT"]
    assert changed["N-INTERNAL-RAW"] == ["interface"] and changed["P-INTERNAL-FORMATTED"] == ["message", "interface"]
    assert changed["N-OTHER-SET"] == [] == changed["N-UNKNOWN-SET"]

    def differing(a: bytes, b: bytes) -> list[int]:
        return [i for i, (x, y) in enumerate(zip(a, b, strict=True)) if x != y]

    sig: bytes = base["signature"]
    n, fors = s["n"], diverse.fors_bytes(param)
    assert differing(cases["N-SIG-R"]["signature"], sig) == [0]
    (at,) = differing(cases["N-SIG-FORS"]["signature"], sig)
    assert n <= at < n + fors
    assert differing(cases["N-SIG-HT"]["signature"], sig) == [len(sig) - 1] and len(sig) - 1 >= n + fors
    assert len(cases["N-SIG-SHORT"]["signature"]) == len(sig) - 1 and len(cases["N-SIG-LONG"]["signature"]) == len(sig) + 1
    assert cases["N-SIG-EMPTY"]["signature"] == b"" and len(cases["N-CONTEXT-256"]["context"]) == 256
    assert cases["P-INTERNAL-FORMATTED"]["message"] == b"\x00\x07class-a" + bytes(371)
    # one control expects acceptance; everything else expects rejection; two cannot be put to an implementation
    assert [i for i, c in cases.items() if c["expect"] == "ACCEPT"] == ["P-INTERNAL-FORMATTED"]
    assert sorted(i for i, c in cases.items() if not c["offchain"]) == ["N-UNKNOWN-SET"]
    # which of them an implementation may refuse before the primitive runs: wrong sizes only
    malformed = sorted(i for i, c in cases.items() if "setId" in c or not diverse.well_formed(c.get("verifyAs", param), c))
    assert malformed == ["N-CONTEXT-256", "N-KEY-SHORT", "N-OTHER-SET", "N-SIG-EMPTY", "N-SIG-LONG", "N-SIG-SHORT", "N-UNKNOWN-SET"]
    assert cases["N-OTHER-SET"]["verifyAs"] == "SLH-DSA-SHA2-128f" and cases["N-UNKNOWN-SET"]["setId"] == "6"
    assert diverse.negatives("SLH-DSA-SHA2-256f", {**base, "signature": bytes(49856)}, b"", b"", "")[15]["verifyAs"] == "SLH-DSA-SHA2-256s"


# ---------------------------------------------------------------- composition


def test_composition_holds_on_a_sound_scheme_and_says_what_it_does_not_measure() -> None:
    out = diverse.composition(toys())
    assert out["everyCheckHeld"] is True
    assert out["summary"]["checks"] == "90" == out["summary"]["held"]
    assert [p["pair"] for p in out["pairs"]] == [
        "ML-DSA-65+SLH-DSA-SHA2-128s",
        "ML-DSA-65+SLH-DSA-SHA2-192s",
        "ML-DSA-87+SLH-DSA-SHA2-256s",
    ]
    pair = out["pairs"][0]
    by_id = {c["id"]: c for c in pair["checks"]}
    assert len(by_id) == 30
    # every expected rejection has an accepted twin that differs in the tested variable only
    assert by_id["CAT-ACCEPT/slh"]["expect"] == "accepted" and by_id["CAT-CONTEXT-EMPTY/slh"]["expect"] == "rejected"
    assert by_id["OTHER-KEY-ACCEPT/ml"]["expect"] == "accepted" and by_id["CAT-KEY/ml"]["expect"] == "rejected"
    # an ML-DSA check is answered by all four toys, an SLH-DSA check by the three that provide it
    assert len(by_id["CAT-ACCEPT/ml"]["opinions"]) == 4 and len(by_id["CAT-ACCEPT/slh"]["opinions"]) == 3
    # nesting: the outer scheme signs the message followed by the inner signature
    assert pair["sizes"]["outerSignedBytes"] == {"ml-inside": str(371 + 3309), "slh-inside": str(371 + 7856)}
    assert by_id["NEST-OUTER/ml-inside"]["messageBytes"] == "3680" and by_id["NEST-OUTER/ml-inside"]["parameterSet"] == "SLH-DSA-SHA2-128s"
    assert pair["sizes"]["signaturesBytes"] == str(3309 + 7856) and pair["sizes"]["publicKeysBytes"] == str(1952 + 32)
    assert pair["categories"] == {"mlDsa": "3", "slhDsa": "1"}
    # the context labels are distinct, and every signature was produced identically by every signer
    assert len(set(pair["contexts"].values())) == len(pair["contexts"]) == 6
    assert all(set(s["signedBy"].values()) == {"identical"} and len(s["signedBy"]) >= 3 for s in pair["signatures"])
    assert len(pair["signatures"]) == 12
    properties = [x["property"] for x in out["notMeasured"]]
    assert "strong non-separability" in properties and "key independence" in properties and len(properties) == 5


def test_composition_notices_a_scheme_that_does_not_bind_its_context() -> None:
    out = diverse.composition(toys(no_context=True))
    assert out["everyCheckHeld"] is False
    failed = sorted(c["id"] for c in out["pairs"][0]["checks"] if not c["holds"])
    # exactly the checks about the context: the same bytes verify under every label
    assert failed == sorted(
        f"{i}/{c}"
        for c in ("ml", "slh")
        for i in ("CAT-CONTEXT-EMPTY", "CAT-CONTEXT-SINGLE", "CAT-CONTEXT-OTHER-PAIR", "SINGLE-AS-COMPONENT")
    )


def test_a_refusal_of_a_well_formed_input_is_not_the_rejection_a_check_expects() -> None:
    out = diverse.composition({**toys(), "openssl": Toy(refuse=True)})
    failed = [c for p in out["pairs"] for c in p["checks"] if not c["holds"]]
    assert out["everyCheckHeld"] is False and len(failed) == 54
    assert all(c["expect"] == "rejected" and c["opinions"]["openssl"] == "refused" for c in failed)


def test_a_wrong_answer_makes_its_check_fail_and_a_breakage_stops_the_step() -> None:
    out = diverse.composition({**toys(), "openssl": Toy(accept_all=True)})
    assert out["everyCheckHeld"] is False and out["summary"]["held"] == "36"
    failed = [c for p in out["pairs"] for c in p["checks"] if not c["holds"]]
    assert len(failed) == 54 and all(c["expect"] == "rejected" and c["opinions"]["openssl"] == "disagreement" for c in failed)
    assert out["summary"]["opinions"]["disagreement"] == "54"
    with pytest.raises(diverse.DiverseError, match="aborted"):
        diverse.composition({**toys(), "openssl": Toy(panic=True)})
    mixed = toys()
    mixed["openssl"] = Toy(salt=b"another implementation's bytes")
    with pytest.raises(diverse.DiverseError, match="different results"):
        diverse.composition(mixed)
    # one implementation alone cannot settle anything
    with pytest.raises(diverse.DiverseError, match="1 implementations answered"):
        diverse.composition({"rustcrypto": Toy()})


# ---------------------------------------------------------------- inputs of the EVM measurement


def acvp_dir(tmp_path: Any, param: str, toy: Toy) -> str:
    """A NIST-shaped verification file made with the toy: a valid and an invalid case per interface, and a pre-hash group."""
    pk = hashlib.shake_256(b"acvp key").digest(pk_len(param))
    msg, ctx = b"nist message", b"nist"
    external = toy._sig(param, pk, b"\x00" + bytes([len(ctx)]) + ctx + msg)
    internal = toy._sig(param, pk, msg)

    def tests(sig: bytes, first: int, with_ctx: bool) -> list[dict[str, Any]]:
        extra = {"context": ctx.hex().upper()} if with_ctx else {}
        return [
            {
                "tcId": first,
                "testPassed": True,
                "reason": "valid signature and message",
                "pk": pk.hex().upper(),
                "message": msg.hex().upper(),
                "signature": sig.hex().upper(),
                **extra,
            },
            {
                "tcId": first + 1,
                "testPassed": False,
                "reason": "modified message",
                "pk": pk.hex(),
                "message": (msg + b"!").hex(),
                "signature": sig.hex(),
                **extra,
            },
        ]

    groups = [
        {"tgId": 1, "parameterSet": param, "signatureInterface": "external", "preHash": "pure", "tests": tests(external, 1, True)},
        {"tgId": 2, "parameterSet": param, "signatureInterface": "internal", "preHash": "none", "tests": tests(internal, 3, False)},
        {
            "tgId": 3,
            "parameterSet": param,
            "signatureInterface": "external",
            "preHash": "preHash",
            "tests": [{**t, "hashAlg": "SHA2-256"} for t in tests(external, 5, True)],
        },
        {
            "tgId": 4,
            "parameterSet": "SLH-DSA-SHAKE-128s",
            "signatureInterface": "external",
            "preHash": "pure",
            "tests": tests(external, 7, True),
        },
    ]
    d = tmp_path / "SLH-DSA-sigVer-FIPS205"
    d.mkdir()
    (d / "internalProjection.json").write_text(json.dumps({"vsId": 42, "testGroups": groups}), encoding="ascii")
    return str(tmp_path)


def test_inputs_carry_every_case_with_its_expectation_and_the_opinions_behind_it(tmp_path: Any) -> None:
    param = "SLH-DSA-SHA2-128f"
    record, evm = diverse.slh_inputs(toys(), AM1, acvp_dir(tmp_path, param, Toy()), sets=(param,))
    assert evm["schema"] == diverse.EVM_INPUTS_SCHEMA and evm["implementations"] == ["integritychain", "openssl", "rustcrypto"]
    (rec,) = record["sets"]
    (inp,) = evm["sets"]
    # 3 authorization messages + the short message + 17 made here + 4 NIST cases; the 2 pre-hash cases are not run
    assert rec["counts"]["cases"] == "25" and rec["counts"]["nistVectors"] == "4" and rec["counts"]["nistPreHashVectorsNotRun"] == "2"
    assert rec["counts"]["expectAccept"] == "7" and rec["counts"]["expectReject"] == "18" and rec["counts"]["notExpressibleOffChain"] == "1"
    assert rec["counts"]["wellFormed"] == "18" and rec["counts"]["malformed"] == "7"
    assert len(record["source"]["acvp"]["sha512"]) == 128 and record["source"]["acvp"]["comparedWith"] == "nothing"
    ids = [c["id"] for c in inp["cases"]]
    assert ids[:4] == ["AM1/A-TRANSFER-NATIVE", "AM1/M-MIGRATE-NATIVE", "AM1/R-RECOVER-NATIVE", "SHORT-32"]
    assert ids[-4:] == ["ACVP/1/1", "ACVP/1/2", "ACVP/2/3", "ACVP/2/4"] and len(ids) == len(set(ids)) == 25
    by_id = {c["id"]: c for c in inp["cases"]}
    first = by_id["AM1/A-TRANSFER-NATIVE"]
    assert first["key"] == "main" and first["pk"] == inp["keys"]["main"]["pk"] and len(first["message"]) == 2 * 371
    assert bytes.fromhex(first["context"]) == b"walletwall.quantum-lab/authz/1/authorization"
    assert len(first["signature"]) == 2 * 17088 and by_id["SHORT-32"]["context"] == "" and len(by_id["SHORT-32"]["message"]) == 64
    # a context of 256 bytes is refused, not rejected; an input no implementation can be asked about has no opinions
    assert set(by_id["N-CONTEXT-256"]["offchain"].values()) == {"refused"} and set(by_id["N-KEY-SHORT"]["offchain"].values()) == {"refused"}
    # an input offered under another parameter set is put to the implementations under that set
    assert set(by_id["N-OTHER-SET"]["offchain"].values()) == {"rejected"} and by_id["N-OTHER-SET"]["verifyAs"] == "SLH-DSA-SHA2-128s"
    assert by_id["N-OTHER-SET"]["wellFormed"] is False and "notExpressibleOffChain" not in by_id["N-OTHER-SET"]
    # the one input no implementation can be asked about says so and carries no opinion
    assert by_id["N-UNKNOWN-SET"]["offchain"] == {} and by_id["N-UNKNOWN-SET"]["notExpressibleOffChain"] is True
    assert by_id["N-MESSAGE-BIT"]["wellFormed"] is True and by_id["N-SIG-SHORT"]["wellFormed"] is False
    assert by_id["ACVP/2/3"]["interface"] == "internal" and by_id["ACVP/2/3"]["expect"] == "ACCEPT" and "context" in by_id["ACVP/2/3"]
    rows = {r["id"]: r for r in rec["cases"]}
    assert rows["ACVP/1/2"]["basis"] == "NIST vector" and rows["N-UNKNOWN-SET"]["basis"] == "made here; not expressible off-chain"
    assert rows["N-SIG-R"]["basis"] == "made here" and set(rows["N-SIG-R"]["opinions"].values()) == {"rejected"}
    # the record holds digests and opinions, never signature bytes; the seeds in the inputs are the labelled ones
    assert first["signature"] not in json.dumps(record) and inp["keys"]["main"]["label"].endswith(f"evm/{param}/key-main")
    assert all(set(s["signedBy"].values()) == {"identical"} for s in rec["signers"]) and len(rec["signers"]) == 4
    assert rec["counts"]["opinions"]["unsupported"] == "0"


def test_inputs_are_refused_when_an_expectation_is_not_settled(tmp_path: Any) -> None:
    param = "SLH-DSA-SHA2-128s"
    vectors = acvp_dir(tmp_path, param, Toy())
    # an implementation without the internal interface leaves two opinions: still settled
    partial = toys()
    partial["openssl"] = Toy(no_internal=True)
    record, _ = diverse.slh_inputs(partial, AM1, vectors, sets=(param,))
    assert record["sets"][0]["counts"]["opinions"]["unsupported"] == "4"
    # with two such implementations one opinion is left, which settles nothing
    partial["integritychain"] = Toy(no_internal=True)
    with pytest.raises(diverse.DiverseError, match="N-INTERNAL-RAW"):
        diverse.slh_inputs(partial, AM1, vectors, sets=(param,))
    with pytest.raises(diverse.DiverseError, match="N-MESSAGE-BIT.*disagreement"):
        diverse.slh_inputs({**toys(), "openssl": Toy(accept_all=True)}, AM1, vectors, sets=(param,))
    with pytest.raises(diverse.DiverseError, match="fewer than two"):
        diverse.slh_inputs({"rustcrypto": Toy(), "dilithium-py": Toy()}, AM1, vectors, sets=(param,))
    # a well-formed forgery that implementations merely refuse is not a settled rejection
    with pytest.raises(diverse.DiverseError, match="N-MESSAGE-BIT.*refused"):
        diverse.slh_inputs(toys(refuse=True), AM1, vectors, sets=(param,))
    # a parameter set for which the file holds no applicable vector is refused, not passed over
    with pytest.raises(diverse.DiverseError, match="no applicable NIST vector"):
        diverse.slh_inputs(toys(), AM1, vectors, sets=("SLH-DSA-SHA2-192s",))


def test_the_vector_file_must_be_the_one_the_download_record_names(tmp_path: Any) -> None:
    param = "SLH-DSA-SHA2-128s"
    vectors = acvp_dir(tmp_path, param, Toy())
    with open(os.path.join(vectors, "SLH-DSA-sigVer-FIPS205", "internalProjection.json"), "rb") as fh:
        digest = hashlib.sha512(fh.read()).hexdigest()
    good, bad = tmp_path / "good.json", tmp_path / "bad.json"
    good.write_text(json.dumps({"files": [{"directory": "SLH-DSA-sigVer-FIPS205", "sha512": digest}]}), encoding="ascii")
    bad.write_text(json.dumps({"files": [{"directory": "SLH-DSA-sigVer-FIPS205", "sha512": "00" * 64}]}), encoding="ascii")
    record, _ = diverse.slh_inputs(toys(), AM1, vectors, sets=(param,), acvp_reference=str(good))
    assert record["source"]["acvp"]["sha512"] == digest and record["source"]["acvp"]["comparedWith"].endswith(": equal")
    with pytest.raises(diverse.DiverseError, match="not the one the download record names"):
        diverse.slh_inputs(toys(), AM1, vectors, sets=(param,), acvp_reference=str(bad))


# ---------------------------------------------------------------- the real implementations, when built


def test_composition_on_the_real_implementations() -> None:
    try:
        oracles.find_wwcv(REPO)
    except FileNotFoundError:
        pytest.skip("wwcv not built")
    # every implementation that starts here takes part; an OpenSSL before 3.5 provides neither scheme and is left out
    ors, _missing = resilience.availability(list(oracles.ALL_IMPLEMENTATIONS), REPO, None)
    assert {"rustcrypto", "integritychain"} <= set(ors)
    out = diverse.composition_pair(ors, "ML-DSA-65", "SLH-DSA-SHA2-128s", "ML-DSA-65+SLH-DSA-SHA2-192s")
    assert len(out["checks"]) == 30 and all(c["holds"] for c in out["checks"])
    assert all(set(c["opinions"].values()) <= {"accepted", "rejected"} for c in out["checks"])
    assert all(set(s["signedBy"].values()) == {"identical"} for s in out["signatures"])
