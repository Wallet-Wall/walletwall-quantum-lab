"""Crypto resilience 01: outcome rules, the Wycheproof and Crucible adapters, the controls and the defect register.

Most tests use a toy oracle and vectors built here, so they need neither the external batteries nor a built binary.
The last tests run the pinned batteries when the environment names them (CR01_WYCHEPROOF, CR01_CRUCIBLE,
CR01_CRUCIBLE_SOURCE) and wwcv is built; otherwise they are skipped.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import sys
from collections.abc import Sequence
from typing import Any

import pytest

from walletwall_quantum.cv import controls, crucible, defects, oracles, pins, resilience, wycheproof
from walletwall_quantum.cv import outcomes as oc
from walletwall_quantum.cv.experiments import ML_DSA
from walletwall_quantum.cv.oracles import Op, Oracle, Result, result

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), os.pardir, os.pardir))
PARAM = "ML-DSA-44"


def toy_pk(seed: bytes) -> bytes:
    return hashlib.sha256(b"pk" + seed).digest()


def toy_mu(pk: bytes, msg: bytes, ctx: bytes) -> bytes:
    return hashlib.sha512(pk + bytes([len(ctx)]) + ctx + msg).digest()


def toy_sig(pk: bytes, mu: bytes, rnd: bytes) -> bytes:
    return hashlib.sha256(pk + mu + rnd).digest()


class Toy(Oracle):
    """A stand-in signature scheme behind the batch interface (private key = marker byte and seed)."""

    def __init__(
        self,
        name: str = "toy",
        *,
        mu: bool = True,
        lenient_seed: bool = False,
        fail: bool = False,
        panic_on_bad_sk: bool = False,
        no_empty: bool = False,
        no_keygen: str = "",
        wrong_ids: bool = False,
        adapter_error: str = "",
        hollow: bool = False,
    ) -> None:
        self.name, self.mu, self.lenient_seed, self.fail, self.panic_on_bad_sk = name, mu, lenient_seed, fail, panic_on_bad_sk
        self.no_empty, self.no_keygen, self.wrong_ids, self.adapter_error, self.hollow = (
            no_empty,
            no_keygen,
            wrong_ids,
            adapter_error,
            hollow,
        )

    def run(self, ops: Sequence[Op]) -> list[Result]:
        if self.fail:
            raise RuntimeError("the adapter broke")
        out = [self._one(op) for op in ops]
        return [{**r, "id": "someone-else"} for r in out] if self.wrong_ids else out

    def _one(self, op: Op) -> Result:
        kind, iface = op["op"], op.get("interface", "external")
        ctx = bytes.fromhex(op.get("context") or "")
        if self.adapter_error:
            return result(op, "error", self.adapter_error)
        if self.hollow:
            return result(op, "ok", "")
        if self.no_empty and kind in ("sign", "verify") and op.get("message") == "":
            if kind == "sign":
                return result(op, "error", "exit 1: no buffer for an empty input")
            return result(op, "ok", "refused: exit 1: no buffer for an empty input", valid=False)
        if kind == "keygen" and self.no_keygen:
            return result(op, self.no_keygen, "no key generation here")
        if iface == "mu" and not self.mu:
            return result(op, "unsupported", "an external mu is not exposed")
        if kind == "keygen":
            seed = bytes.fromhex(op["seed"])
            if len(seed) != 32 and not self.lenient_seed:
                return result(op, "error", "malformed operation: seed must be 32 bytes")
            return result(op, "ok", pk=toy_pk(seed).hex(), sk=(b"\x5a" + seed).hex())
        if kind == "sign":
            sk = bytes.fromhex(op["sk"])
            if sk[:1] != b"\x5a":
                if self.panic_on_bad_sk:
                    return result(op, "error", "the implementation panicked: assertion failed")
                return result(op, "error", "private key rejected")
            if len(ctx) > 255:
                return result(op, "error", "context too long")
            pk = toy_pk(sk[1:])
            mu = bytes.fromhex(op["message"]) if iface == "mu" else toy_mu(pk, bytes.fromhex(op["message"]), ctx)
            return result(op, "ok", signature=toy_sig(pk, mu, bytes.fromhex(op.get("rnd") or "00" * 32)).hex())
        pk = bytes.fromhex(op["pk"])
        if len(pk) != 32:
            return result(op, "ok", "public key length", valid=False)
        if len(ctx) > 255:
            return result(op, "ok", "rejected", valid=False)
        mu = bytes.fromhex(op["message"]) if iface in ("mu", "internal") else toy_mu(pk, bytes.fromhex(op["message"]), ctx)
        ok = bytes.fromhex(op["signature"]) == toy_sig(pk, mu, bytes(32))
        return result(op, "ok", "accepted" if ok else "rejected", valid=ok)


SEED = bytes(range(32))
PK = toy_pk(SEED)
MSG, CTX = b"message", b"ctx"


def sign_file(kind: str) -> dict[str, Any]:
    mu = toy_mu(PK, MSG, b"")
    good = {
        "tcId": 1,
        "comment": "plain",
        "flags": ["ValidSignature"],
        "msg": MSG.hex(),
        "mu": mu.hex(),
        "sig": toy_sig(PK, mu, bytes(32)).hex(),
        "result": "valid",
    }
    hedged = {**good, "tcId": 2, "flags": ["Randomized"], "rnd": "07" * 32, "sig": toy_sig(PK, mu, b"\x07" * 32).hex()}
    internal = {"tcId": 3, "comment": "mu only", "flags": ["Internal"], "mu": mu.hex(), "sig": good["sig"], "result": "valid"}
    long_ctx = {
        "tcId": 4,
        "comment": "context too long",
        "flags": ["InvalidContext"],
        "msg": MSG.hex(),
        "ctx": "00" * 256,
        "sig": "",
        "result": "invalid",
    }
    bad = {"tcId": 5, "comment": "short", "flags": ["IncorrectPrivateKeyLength"], "msg": MSG.hex(), "sig": "", "result": "invalid"}
    if kind == "sign_seed":
        groups = [
            {"privateSeed": SEED.hex(), "publicKey": PK.hex(), "tests": [good, hedged, internal, long_ctx]},
            {"privateSeed": SEED[:31].hex(), "publicKey": None, "tests": [bad]},
        ]
    else:
        groups = [
            {"privateKey": (b"\x5a" + SEED).hex(), "publicKey": PK.hex(), "tests": [good, hedged, internal, long_ctx]},
            {"privateKey": "00" * 10, "publicKey": None, "tests": [bad]},
        ]
    return {"algorithm": PARAM, "numberOfTests": 5, "testGroups": groups}


def verify_file() -> dict[str, Any]:
    sig = toy_sig(PK, toy_mu(PK, MSG, b""), bytes(32))
    with_ctx = toy_sig(PK, toy_mu(PK, MSG, CTX), bytes(32))
    tests = [
        {"tcId": 1, "comment": "valid", "flags": ["ValidSignature"], "msg": MSG.hex(), "sig": sig.hex(), "result": "valid"},
        {
            "tcId": 2,
            "comment": "valid with context",
            "flags": ["ValidSignature"],
            "msg": MSG.hex(),
            "ctx": CTX.hex(),
            "sig": with_ctx.hex(),
            "result": "valid",
        },
        {
            "tcId": 3,
            "comment": "bit flip",
            "flags": ["ModifiedSignature"],
            "msg": MSG.hex(),
            "sig": (bytes([sig[0] ^ 1]) + sig[1:]).hex(),
            "result": "invalid",
        },
        {
            "tcId": 4,
            "comment": "context dropped",
            "flags": ["InvalidSignature"],
            "msg": MSG.hex(),
            "ctx": CTX.hex(),
            "sig": sig.hex(),
            "result": "invalid",
        },
    ]
    short = {
        "publicKey": PK[:31].hex(),
        "tests": [
            {
                "tcId": 5,
                "comment": "short public key",
                "flags": ["IncorrectPublicKeyLength"],
                "msg": MSG.hex(),
                "sig": sig.hex(),
                "result": "invalid",
            }
        ],
    }
    return {"algorithm": PARAM, "numberOfTests": 5, "testGroups": [{"publicKey": PK.hex(), "tests": tests}, short]}


def outcomes_of(verdicts: Sequence[tuple[str, str, str]]) -> list[str]:
    return [v[0] for v in verdicts]


# ---------------------------------------------------------------- outcome rules


def test_only_three_outcomes_are_passes_and_nothing_else_is_ever_counted_as_one() -> None:
    assert oc.PASSING == {oc.ACCEPTED_VALID, oc.REJECTED_INVALID, oc.COMPOSITE_PASS}
    for outcome in oc.ORDER:
        counts = oc.tally([outcome])
        assert oc.passes(counts) == (1 if outcome in oc.PASSING else 0)
        assert oc.all_passed(counts) is (outcome in oc.PASSING)
    mixed = oc.tally([oc.ACCEPTED_VALID] * 9 + [oc.UNSUPPORTED])
    assert oc.passes(mixed) == 9 and oc.total(mixed) == 10 and not oc.all_passed(mixed)
    assert not oc.all_passed(oc.tally([]))
    with pytest.raises(ValueError, match="unknown outcome"):
        oc.tally(["pass"])


@pytest.mark.parametrize(
    ("expected_valid", "got", "outcome", "mode"),
    [
        (True, {"status": "ok", "valid": True}, oc.ACCEPTED_VALID, ""),
        (False, {"status": "ok", "valid": False, "detail": "rejected"}, oc.REJECTED_INVALID, oc.MODE_IMPLEMENTATION),
        (False, {"status": "ok", "valid": False, "detail": "signature length"}, oc.REJECTED_INVALID, oc.MODE_INTERFACE),
        (False, {"status": "ok", "valid": True}, oc.DISAGREEMENT, ""),
        (True, {"status": "ok", "valid": False, "detail": "rejected"}, oc.DISAGREEMENT, ""),
        (True, {"status": "ok", "valid": False, "detail": "refused: exit 1: no buffer"}, oc.DISAGREEMENT, oc.MODE_REFUSED),
        (True, {"status": "unsupported", "detail": "no mu"}, oc.UNSUPPORTED, ""),
        (False, {"status": "unsupported", "detail": "no mu"}, oc.UNSUPPORTED, ""),
        (False, {"status": "error", "detail": "the implementation panicked: boom"}, oc.ABORTED, ""),
        (True, {"status": "error", "detail": "malformed operation: missing field pk"}, oc.HARNESS_FAILURE, ""),
        (False, {"status": "error", "detail": "adapter: truncated"}, oc.HARNESS_FAILURE, ""),
        (True, {"status": "ok"}, oc.HARNESS_FAILURE, ""),
        (True, {"status": "ok", "valid": "yes"}, oc.HARNESS_FAILURE, ""),
    ],
)
def test_verification_results_map_to_one_outcome(expected_valid: bool, got: dict[str, Any], outcome: str, mode: str) -> None:
    assert oc.classify_verify(expected_valid, got)[:2] == (outcome, mode)


def test_signing_and_key_generation_rules() -> None:
    ok = {"status": "ok", "signature": "aa"}
    assert oc.classify_sign(True, "aa", ok)[0] == oc.ACCEPTED_VALID
    assert oc.classify_sign(True, "ab", ok)[0] == oc.DISAGREEMENT
    assert oc.classify_sign(False, None, ok)[0] == oc.DISAGREEMENT
    assert oc.classify_sign(False, None, {"status": "error", "detail": "context too long"})[:2] == (
        oc.REJECTED_INVALID,
        oc.MODE_IMPLEMENTATION,
    )
    assert oc.classify_sign(False, None, {"status": "error", "detail": "private key length"})[:2] == (
        oc.REJECTED_INVALID,
        oc.MODE_INTERFACE,
    )
    assert oc.classify_sign(True, "aa", {"status": "error", "detail": "exit 1: could not allocate"})[:2] == (
        oc.DISAGREEMENT,
        oc.MODE_REFUSED,
    )
    assert oc.classify_sign(True, "aa", {"status": "error", "detail": "private key length"})[0] == oc.HARNESS_FAILURE
    assert oc.classify_sign(False, None, {"status": "error", "detail": "the implementation panicked: x"})[0] == oc.ABORTED
    assert oc.classify_sign(True, None, ok)[0] == oc.UNASSESSED
    key = {"status": "ok", "pk": "01", "sk": "02"}
    assert oc.classify_keygen(True, "01", key)[0] == oc.ACCEPTED_VALID
    assert oc.classify_keygen(True, "03", key)[0] == oc.DISAGREEMENT
    assert oc.classify_keygen(False, None, key)[0] == oc.DISAGREEMENT
    assert oc.classify_keygen(False, None, {"status": "error", "detail": "malformed operation: seed must be 32 bytes"})[:2] == (
        oc.REJECTED_INVALID,
        oc.MODE_INTERFACE,
    )
    assert oc.classify_keygen(True, "01", {"status": "ok", "pk": "01"})[0] == oc.HARNESS_FAILURE


# ---------------------------------------------------------------- Wycheproof adapter


def test_verify_vectors_take_the_vectors_expectations() -> None:
    plan = wycheproof.verify_plan(PARAM, verify_file())
    assert [m["tcId"] for m, _ in plan] == ["1", "2", "3", "4", "5"]
    assert plan[1][1]["context"] == CTX.hex() and "context" not in plan[0][1]
    got = wycheproof.run_verify(Toy(), plan)
    assert outcomes_of(got) == [oc.ACCEPTED_VALID, oc.ACCEPTED_VALID, oc.REJECTED_INVALID, oc.REJECTED_INVALID, oc.REJECTED_INVALID]
    assert got[4][1] == oc.MODE_INTERFACE and got[2][1] == oc.MODE_IMPLEMENTATION
    assert set(outcomes_of(wycheproof.run_verify(Toy(fail=True), plan))) == {oc.HARNESS_FAILURE}


@pytest.mark.parametrize("kind", ["sign_seed", "sign_noseed"])
def test_signing_vectors_run_in_both_forms_and_need_identical_bytes(kind: str) -> None:
    groups, plan = wycheproof.sign_plan(PARAM, kind, sign_file(kind))
    forms = [(m["tcId"], m["form"]) for m, _ in plan]
    assert forms == [("1", "external"), ("1", "mu"), ("2", "external"), ("2", "mu"), ("3", "mu"), ("4", "external"), ("5", "external")]
    assert all("sk" not in op for _, op in plan)
    verdicts, key_verdicts = wycheproof.run_sign(Toy(), PARAM, kind, groups, plan)
    assert outcomes_of(verdicts) == [oc.ACCEPTED_VALID] * 5 + [oc.REJECTED_INVALID, oc.REJECTED_INVALID]
    if kind == "sign_seed":
        assert key_verdicts[0] is not None and key_verdicts[0][0] == oc.ACCEPTED_VALID
        assert verdicts[6][1] == oc.MODE_INTERFACE and verdicts[6][2].startswith("at key generation")
    else:
        assert key_verdicts == [None, None]
    without_mu, _ = wycheproof.run_sign(Toy(mu=False), PARAM, kind, groups, plan)
    assert outcomes_of(without_mu) == [
        oc.ACCEPTED_VALID,
        oc.UNSUPPORTED,
        oc.ACCEPTED_VALID,
        oc.UNSUPPORTED,
        oc.UNSUPPORTED,
        oc.REJECTED_INVALID,
        oc.REJECTED_INVALID,
    ]
    broken, _ = wycheproof.run_sign(Toy(fail=True), PARAM, kind, groups, plan)
    assert not any(oc.is_pass(o) for o in outcomes_of(broken))


def test_a_signer_that_ignores_the_randomness_or_accepts_a_bad_seed_disagrees() -> None:
    groups, plan = wycheproof.sign_plan(PARAM, "sign_seed", sign_file("sign_seed"))
    verdicts, _ = wycheproof.run_sign(controls.Control(Toy(), "sign-ignores-rnd"), PARAM, "sign_seed", groups, plan)
    assert outcomes_of(verdicts)[2:4] == [oc.DISAGREEMENT, oc.DISAGREEMENT] and outcomes_of(verdicts)[:2] == [oc.ACCEPTED_VALID] * 2
    lenient, _ = wycheproof.run_sign(Toy(lenient_seed=True), PARAM, "sign_seed", groups, plan)
    assert lenient[6][0] == oc.DISAGREEMENT and "marks invalid" in lenient[6][2]


def test_a_panic_is_aborted_not_a_rejection() -> None:
    groups, plan = wycheproof.sign_plan(PARAM, "sign_noseed", sign_file("sign_noseed"))
    verdicts, _ = wycheproof.run_sign(Toy(panic_on_bad_sk=True), PARAM, "sign_noseed", groups, plan)
    assert verdicts[6][0] == oc.ABORTED and not oc.is_pass(verdicts[6][0])


def test_a_valid_test_in_a_group_without_a_key_is_unassessed() -> None:
    data = sign_file("sign_seed")
    data["testGroups"][1]["tests"][0]["result"] = "valid"
    groups, plan = wycheproof.sign_plan(PARAM, "sign_seed", data)
    verdicts, _ = wycheproof.run_sign(Toy(), PARAM, "sign_seed", groups, plan)
    assert verdicts[6][0] == oc.UNASSESSED and "wrong length" in verdicts[6][2]


def test_vector_files_in_an_unexpected_form_are_refused() -> None:
    data = verify_file()
    data["testGroups"][0]["tests"][0]["result"] = "acceptable"
    with pytest.raises(wycheproof.VectorError, match="result"):
        wycheproof.verify_plan(PARAM, data)
    data = verify_file()
    data["testGroups"][0]["tests"][0]["sig"] = "0g"
    with pytest.raises(wycheproof.VectorError, match="hexadecimal"):
        wycheproof.verify_plan(PARAM, data)


def write_battery(root: str) -> dict[str, Any]:
    """The nine files Wycheproof would hold, built from the toy scheme, and a pin for them."""
    files: dict[str, dict[str, str]] = {}
    for number, param in wycheproof.PARAMS.items():
        for kind in wycheproof.KINDS:
            data = verify_file() if kind == "verify" else sign_file(kind)
            data["algorithm"] = param
            rel = wycheproof.path_of(number, kind)
            path = os.path.join(root, *rel.split("/"))
            os.makedirs(os.path.dirname(path), exist_ok=True)
            raw = json.dumps(data).encode()
            with open(path, "wb") as fh:
                fh.write(raw)
            files[rel] = {"bytes": str(len(raw)), "sha512": hashlib.sha512(raw).hexdigest(), "gitBlob": pins.git_blob_id(raw)}
    return {"repository": "toy", "revision": "0" * 40, "revisionDate": "-", "tree": "-", "licence": "-", "files": files}


def test_whole_run_counts_every_case_once_and_keeps_unavailable_apart(tmp_path: Any) -> None:
    pin = write_battery(str(tmp_path))
    record = wycheproof.run({"toy": Toy(), "no-mu": Toy(mu=False)}, {"absent": "FileNotFoundError: no binary"}, str(tmp_path), pin)
    assert record["battery"]["everyPinnedFileMatched"] is True and len(record["files"]) == 9
    cases = sum(len(f["cases"]) for f in record["files"])
    assert cases == 3 * (7 + 7 + 5)
    for name in ("toy", "no-mu", "absent"):
        assert oc.total(record["totals"][name]) == cases
        assert sum(len(c) for c in record["outcomes"][name].values()) == cases
    assert oc.all_passed(record["totals"]["toy"]) and oc.all_passed(record["keyGenerationTotals"]["toy"])
    assert record["totals"]["no-mu"][oc.UNSUPPORTED] == "18" and not oc.all_passed(record["totals"]["no-mu"])
    assert record["totals"]["absent"][oc.UNAVAILABLE] == str(cases) and oc.passes(record["totals"]["absent"]) == 0
    assert oc.passes(record["keyGenerationTotals"]["absent"]) == 0
    assert record["notPassing"] == []
    assert {(r["implementation"], r["outcome"], r["cases"]) for r in record["notExecuted"]} == {
        ("no-mu", oc.UNSUPPORTED, "18"),
        ("absent", oc.UNAVAILABLE, str(cases)),
    }
    written = json.dumps(record)
    assert SEED.hex() not in written and toy_sig(PK, toy_mu(PK, MSG, b""), bytes(32)).hex() not in written


def test_a_changed_or_missing_battery_file_stops_the_run(tmp_path: Any) -> None:
    pin = write_battery(str(tmp_path))
    victim = os.path.join(str(tmp_path), *wycheproof.path_of("65", "verify").split("/"))
    with open(victim, "ab") as fh:
        fh.write(b" ")
    with pytest.raises(pins.PinError, match="mldsa_65_verify"):
        wycheproof.run({"toy": Toy()}, {}, str(tmp_path), pin)
    os.remove(victim)
    with pytest.raises(pins.PinError, match="missing"):
        wycheproof.run({"toy": Toy()}, {}, str(tmp_path), pin)
    with pytest.raises(pins.PinError, match="no file"):
        pins.verify(str(tmp_path), {"files": {}})


# ---------------------------------------------------------------- Crucible harness and mapping


def ask(oracle: Oracle, function: str, inputs: dict[str, str], param_set: int = 44) -> tuple[dict[str, Any], dict[str, Any]]:
    return crucible.respond(oracle, json.dumps({"function": function, "inputs": inputs, "params": {"param_set": param_set}}))


def test_harness_translates_requests_and_answers_honestly() -> None:
    toy = Toy()
    key, entry = ask(toy, "ML_DSA_KeyGen", {"seed": SEED.hex()})
    assert key["outputs"]["pk"] == PK.hex() and entry["status"] == "ok" and entry["lengths"] == {"seed": "32"}
    mprime = b"\x00\x00" + MSG
    signed, _ = ask(toy, "ML_DSA_Sign", {"sk": key["outputs"]["sk"], "message": mprime.hex(), "rnd": "00" * 32})
    assert signed["outputs"]["signature"] == toy_sig(PK, toy_mu(PK, mprime, b""), bytes(32)).hex()
    internal_sig = toy_sig(PK, mprime, bytes(32)).hex()
    assert ask(toy, "ML_DSA_Verify", {"pk": PK.hex(), "message": mprime.hex(), "sigma": internal_sig})[0] == {"outputs": {"valid": "01"}}
    assert ask(toy, "ML_DSA_Verify", {"pk": PK.hex(), "message": mprime.hex(), "sigma": "00" * 32})[0] == {"outputs": {"valid": "00"}}
    refused, entry = ask(toy, "ML_DSA_Sign", {"sk": "00", "message": "", "rnd": "00" * 32})
    assert refused == {"error": "private key rejected"} and entry["status"] == "error" and entry["panic"] is False
    panicked, entry = ask(Toy(panic_on_bad_sk=True), "ML_DSA_Sign", {"sk": "00", "message": "", "rnd": "00" * 32})
    assert "panicked" in panicked["error"] and entry["panic"] is True
    assert ask(toy, "ML_KEM_KeyGen", {})[0] == {"unsupported": True}
    assert "error" in ask(toy, "ML_DSA_KeyGen", {"seed": SEED.hex()}, param_set=99)[0]
    assert "error" in ask(toy, "ML_DSA_Verify", {"pk": PK.hex(), "message": "zz", "sigma": ""})[0]
    broken, entry = ask(Toy(fail=True), "ML_DSA_KeyGen", {"seed": SEED.hex()})
    assert broken["error"].startswith("harness failure") and entry["status"] == "adapter-exception"
    assert crucible.respond(toy, "not json")[1]["status"] == "bad-request"


def test_harness_loop_writes_one_answer_and_one_transcript_line_per_request() -> None:
    requests = json.dumps({"function": "ML_DSA_KeyGen", "inputs": {"seed": SEED.hex()}, "params": {"param_set": 44}}) + "\n"
    out, transcript = io.StringIO(), io.StringIO()
    crucible.serve(Toy(), "toy", io.StringIO(requests * 2), out, transcript)
    lines = out.getvalue().splitlines()
    assert json.loads(lines[0]) == {"implementation": "toy", "functions": list(crucible.FUNCTIONS)}
    assert len(lines) == 3 and len(transcript.getvalue().splitlines()) == 2


def crucible_result(status: str, **fields: str) -> dict[str, Any]:
    return {"outcome": {"status": status, **fields}}


def test_crucible_verdicts_map_with_the_transcript() -> None:
    ok = {"function": "ML_DSA_Sign", "status": "ok", "panic": False, "detail": ""}
    refusal = {**ok, "status": "error", "detail": "private key rejected"}
    panic = {**ok, "status": "error", "panic": True, "detail": "the implementation panicked: x"}
    fault = {**ok, "status": "adapter-exception", "detail": "RuntimeError: broke"}
    assert crucible.classify(crucible_result("pass"), None)[:2] == (oc.COMPOSITE_PASS, "")
    assert crucible.classify(crucible_result("pass"), [ok, refusal])[0] == oc.COMPOSITE_PASS
    assert crucible.classify(crucible_result("pass"), [panic])[0] == oc.ABORTED
    assert crucible.classify(crucible_result("pass"), [fault])[0] == oc.HARNESS_FAILURE
    assert crucible.classify(crucible_result("fail", expected="a", actual="b"), [ok])[:2] == (oc.DISAGREEMENT, "")
    assert crucible.classify(crucible_result("skip", reason="no function"), [])[0] == oc.UNSUPPORTED
    assert crucible.classify(crucible_result("error", message="m"), [refusal])[:2] == (oc.DISAGREEMENT, oc.MODE_REFUSED)
    assert crucible.classify(crucible_result("error", message="m"), [panic])[0] == oc.ABORTED
    assert crucible.classify(crucible_result("error", message="m"), [fault])[0] == oc.HARNESS_FAILURE
    assert crucible.classify(crucible_result("error", message="m"), [])[0] == oc.HARNESS_FAILURE
    assert crucible.classify(crucible_result("mystery"), [])[0] == oc.HARNESS_FAILURE


# ---------------------------------------------------------------- controls


def hint_section(param: str, rows: list[list[int]]) -> bytes:
    p = ML_DSA[param]
    y = bytearray(p["omega"] + p["k"])
    index = 0
    for i, row in enumerate(rows):
        y[index : index + len(row)] = bytes(row)
        index += len(row)
        y[p["omega"] + i] = index
    return bytes(y)


def test_lenient_hint_decoding_collapses_a_repeated_index_and_nothing_else() -> None:
    p = ML_DSA[PARAM]
    head = bytes(controls.signature_bytes(PARAM) - p["omega"] - p["k"])
    canonical = head + hint_section(PARAM, [[3, 9], [], [200], [1, 2, 3]])
    repeated = head + hint_section(PARAM, [[3, 9, 9], [], [200], [1, 2, 3]])
    reversed_order = head + hint_section(PARAM, [[9, 3], [], [200], [1, 2, 3]])
    assert controls.canonical_hints(PARAM, repeated) == canonical
    assert controls.canonical_hints(PARAM, canonical) == canonical
    assert controls.canonical_hints(PARAM, reversed_order) == reversed_order
    padded = bytearray(canonical)
    padded[len(head) + 10] = 1
    assert controls.canonical_hints(PARAM, bytes(padded)) == bytes(padded)
    assert controls.canonical_hints(PARAM, canonical + b"\x00") == canonical + b"\x00"
    assert (
        controls.signature_bytes("ML-DSA-44") == 2420
        and controls.signature_bytes("ML-DSA-65") == 3309
        and controls.signature_bytes("ML-DSA-87") == 4627
    )


def test_each_control_changes_exactly_its_own_operation() -> None:
    plan = wycheproof.verify_plan(PARAM, verify_file())
    base = outcomes_of(wycheproof.run_verify(Toy(), plan))
    everything = outcomes_of(wycheproof.run_verify(controls.Control(Toy(), "verify-accepts-everything"), plan))
    assert everything == [oc.ACCEPTED_VALID, oc.ACCEPTED_VALID, oc.DISAGREEMENT, oc.DISAGREEMENT, oc.DISAGREEMENT]
    no_ctx = outcomes_of(wycheproof.run_verify(controls.Control(Toy(), "verify-ignores-context"), plan))
    assert no_ctx == [oc.ACCEPTED_VALID, oc.DISAGREEMENT, oc.REJECTED_INVALID, oc.DISAGREEMENT, oc.REJECTED_INVALID]
    assert outcomes_of(wycheproof.run_verify(controls.Control(Toy(), "sign-clears-k"), plan)) == base
    cleared = controls.Control(Toy(), "sign-clears-k")._rewrite({"alg": "ML-DSA", "op": "sign", "param": PARAM, "sk": "11" * 200})
    assert cleared["sk"] == "11" * 32 + "00" * 32 + "11" * 136
    lost = controls.Control(Toy(), "keygen-clears-k").run(
        [{"alg": "ML-DSA", "op": "keygen", "param": PARAM, "seed": SEED.hex(), "id": "k"}]
    )[0]
    assert lost["pk"] == PK.hex() and lost["sk"] == (b"Z" + SEED).hex()  # the toy key is shorter than a real K field
    real = controls.Control._clear_k({"alg": "ML-DSA", "op": "keygen"}, {"status": "ok", "pk": "aa", "sk": "22" * 200})
    assert real["sk"] == "22" * 32 + "00" * 32 + "22" * 136 and real["pk"] == "aa"
    assert len(controls.CONTROLS) == 7
    with pytest.raises(ValueError, match="unknown control"):
        controls.Control(Toy(), "verify-is-fine")
    made = controls.build("toy+sign-ignores-rnd", REPO, None, make=lambda names, repo, openssl: {n: Toy(n) for n in names})
    assert isinstance(made, controls.Control) and made.name == "toy+sign-ignores-rnd"
    assert isinstance(controls.build("toy", REPO, None, make=lambda names, repo, openssl: {n: Toy(n) for n in names}), Toy)


def test_flips_are_cases_that_passed_on_the_base_and_do_not_on_the_control() -> None:
    assert resilience._flips("AARRU", "ADRDU") == [1, 3]
    assert resilience._flips("AU", "AA") == []
    with pytest.raises(ValueError, match="different number"):
        resilience._flips("AA", "A")


# ---------------------------------------------------------------- defect register


def test_version_ranges_follow_semantic_version_precedence() -> None:
    assert defects.in_range("0.1.0-rc.3", ">= 0.0.4, < 0.1.0-rc.4")
    assert not defects.in_range("0.1.0-rc.4", ">= 0.0.4, < 0.1.0-rc.4")
    assert not defects.in_range("0.1.2", "<= 0.1.0-rc.4") and not defects.in_range("0.1.0", "<= 0.1.0-rc.4")
    assert defects.in_range("0.1.0-rc.10", "> 0.1.0-rc.9") and defects.in_range("0.0.3", "= 0.0.3")
    assert not defects.in_range("0.0.12", "< 0.0.8") and defects.in_range("0.0.7", "< 0.0.8")
    assert not defects.in_range("1.5.1", "< 1.5") and defects.in_range("1.4.0", "< 1.5")
    assert not defects.in_range("3.5.6", ">= 3.5.0, < 3.5.5") and defects.in_range("3.5.4", ">= 3.5.0, < 3.5.5")
    with pytest.raises(defects.RegisterError):
        defects.in_range("0.1.2", "~ 0.1")
    with pytest.raises(defects.RegisterError):
        defects.in_range("latest", "< 1.0")


def test_status_rules() -> None:
    probed = {"probes": [{"battery": "wycheproof"}], "scope": "class"}
    silent = {"probes": [], "scope": "class"}
    local = {"probes": [], "scope": "library"}
    arm = {"probes": [], "scope": "library", "platform": "aarch64"}
    s = defects.status_of
    assert s(probed, True, False, "x86_64", ["A", "R", "r", "C", "U"])[0] == defects.UNAFFECTED
    assert s(probed, False, None, "x86_64", ["A", "D"])[0] == defects.AFFECTED
    assert s(probed, False, None, "x86_64", ["A", "X"])[0] == defects.AFFECTED
    assert s(probed, False, None, "x86_64", ["A", "H"])[0] == defects.UNRESOLVED
    assert s(probed, True, False, "x86_64", ["U", "V", "N", "d"])[0] == defects.UNRESOLVED
    refused = s(probed, True, False, "x86_64", ["A", "d", "d"])
    assert refused[0] == defects.UNAFFECTED and "2 more were refused" in refused[1]
    assert s(probed, True, False, "x86_64", [])[0] == defects.UNRESOLVED
    assert s(silent, True, False, "x86_64", [])[0] == defects.FIXED_UPSTREAM
    assert s(silent, True, True, "x86_64", [])[0] == defects.UNRESOLVED
    assert s(silent, True, None, "x86_64", [])[0] == defects.UNRESOLVED
    assert s(silent, False, None, "x86_64", [])[0] == defects.UNRESOLVED
    assert s(local, False, None, "x86_64", [])[0] == defects.NOT_APPLICABLE
    assert s(arm, True, False, "x86_64", [])[0] == defects.NOT_APPLICABLE
    assert s(arm, True, False, "aarch64", [])[0] == defects.FIXED_UPSTREAM


def test_the_register_is_reviewed_for_exactly_the_locked_versions() -> None:
    register = defects.load()
    crates, _ = resilience.cargo_lock_versions(REPO)
    with open(os.path.join(REPO, "python", "requirements-cv-lock.txt"), encoding="ascii") as fh:
        pinned = {"dilithium-py": [ln.split("==")[1].split()[0] for ln in fh if ln.startswith("dilithium-py==")]}
    ids = [d["id"] for d in register["defects"]]
    assert ids == [f"PD-{n:02d}" for n in range(1, len(ids) + 1)]
    for d in register["defects"]:
        lib = d["library"]
        if lib is None:
            assert d["probes"], f"{d['id']}: a defect outside the libraries under test needs a probe to be listed"
            continue
        assert set(lib["implementations"]) <= set(oracles.ALL_IMPLEMENTATIONS)
        if lib["package"] == "openssl":
            continue
        assert lib["lockedVersions"] == {**crates, **pinned}[lib["package"]], d["id"]
        if lib["affected"] is not None:
            assert not any(defects.in_range(v, lib["affected"]) for v in lib["lockedVersions"]), d["id"]


def test_evaluation_reads_probe_outcomes_from_the_records(tmp_path: Any) -> None:
    pin = write_battery(str(tmp_path))
    w = wycheproof.run({"toy": Toy(), "bad": controls.Control(Toy(), "verify-accepts-everything")}, {}, str(tmp_path), pin)
    c = {"tests": [{"id": "norms-x-ML-DSA-44"}, {"id": "other-ML-DSA-44"}], "outcomes": {"toy": "CC", "bad": "DC"}}
    register = {
        "note": "n",
        "reviewedAt": "d",
        "defects": [
            {"id": "T-1", "title": "t", "class": "c", "basis": "b", "sources": [], "scope": "class", "library": None,
             "probes": [{"battery": "wycheproof", "kind": "verify", "commentContains": "bit flip"}, {"battery": "crucible", "idPrefix": "norms-"}]},
            {"id": "T-2", "title": "t", "class": "c", "basis": "b", "sources": [], "scope": "library",
             "library": {"implementations": ["toy"], "package": "pkg", "affected": "< 1.0", "fixed": "1.0", "lockedVersions": ["1.2.0"]}, "probes": []},
        ],
    }  # fmt: skip
    measured = {"packages": {"pkg": ["1.2.0"]}, "machine": "x86_64"}
    out = defects.evaluate(register, measured, w, c)
    t1, t2 = out["rows"]
    assert t1["implementations"]["toy"]["status"] == defects.UNAFFECTED
    assert (
        t1["implementations"]["toy"]["probeCases"][oc.REJECTED_INVALID] == "3"
        and t1["implementations"]["toy"]["probeCases"][oc.COMPOSITE_PASS] == "1"
    )
    assert t1["implementations"]["bad"]["status"] == defects.AFFECTED
    assert (
        t2["implementations"]["toy"]["status"] == defects.FIXED_UPSTREAM
        and t2["implementations"]["bad"]["status"] == defects.NOT_APPLICABLE
    )
    assert t2["library"]["aLockedVersionIsInTheAffectedRange"] is False
    with pytest.raises(defects.RegisterError, match="reviewed for"):
        defects.evaluate(register, {"packages": {"pkg": ["1.3.0"]}, "machine": "x86_64"}, w, c)


def test_the_pin_file_names_the_nine_vector_files_and_the_battery_sources() -> None:
    pin = pins.load()
    assert set(wycheproof.all_paths()) <= set(pin["wycheproof"]["files"])
    assert pin["wycheproof"]["upstreamTreeListing"]["pathsNamingSlhDsaOrSphincs"] == "0"
    assert any(p.startswith("crates/crucible-ml-dsa/") for p in pin["crucible"]["files"]) and "Cargo.lock" in pin["crucible"]["files"]
    for battery in ("wycheproof", "crucible"):
        assert len(pin[battery]["revision"]) == 40
        for meta in pin[battery]["files"].values():
            assert len(meta["sha512"]) == 128 and len(meta["gitBlob"]) == 40 and int(meta["bytes"]) > 0


def test_an_implementation_that_cannot_start_is_unavailable() -> None:
    ready, missing = resilience.availability(["openssl"], REPO, os.path.join(REPO, "no-such-openssl"))
    assert ready == {} and "openssl" in missing
    ready, missing = resilience.availability(["not-an-implementation"], REPO, None)
    assert ready == {} and "ValueError" in missing["not-an-implementation"]


# ---------------------------------------------------------------- review corrections


def empty_ops() -> tuple[list[tuple[dict[str, Any], Op]], Op]:
    """Two verification cases with an empty message (one valid, one invalid) and the matching signing operation."""
    sig = toy_sig(PK, toy_mu(PK, b"", b""), bytes(32))
    base: Op = {"alg": "ML-DSA", "param": PARAM, "op": "verify", "pk": PK.hex(), "message": ""}
    valid = ({"expected": "valid"}, {**base, "id": "0/1", "signature": sig.hex()})
    invalid = ({"expected": "invalid"}, {**base, "id": "0/2", "signature": (bytes([sig[0] ^ 1]) + sig[1:]).hex()})
    sign: Op = {"id": "s", "alg": "ML-DSA", "param": PARAM, "op": "sign", "sk": (b"Z" + SEED).hex(), "message": ""}
    return [valid, invalid], sign


def test_an_implementation_that_refuses_every_empty_message_gets_unsupported_not_a_pass() -> None:
    limits = resilience.empty_message_limits({"toy": Toy(), "cli": Toy("cli", no_empty=True)})
    assert limits["toy"] == {} and set(limits["cli"]) == {"sign", "verify"}
    assert "refuses to verify any empty message" in limits["cli"]["verify"]
    plan, sign = empty_ops()
    cli = Toy("cli", no_empty=True)
    # Without the measured limit, the refusal of the invalid case would read as a correct rejection.
    assert outcomes_of(wycheproof.run_verify(cli, plan)) == [oc.DISAGREEMENT, oc.REJECTED_INVALID]
    assert outcomes_of(wycheproof.run_verify(cli, plan, limits["cli"])) == [oc.UNSUPPORTED, oc.UNSUPPORTED]
    assert outcomes_of(wycheproof.run_verify(Toy(), plan, limits["toy"])) == [oc.ACCEPTED_VALID, oc.REJECTED_INVALID]
    refused = cli.run([sign])[0]
    assert oc.limited("sign", "", refused, limits["cli"]) == limits["cli"]["sign"]
    assert oc.limited("sign", "6d", refused, limits["cli"]) is None
    assert oc.limited("sign", "", {"status": "ok", "signature": "aa"}, limits["cli"]) is None
    assert oc.limited("sign", "", {"status": "error", "detail": "the implementation panicked: x"}, limits["cli"]) is None
    assert oc.limited("verify", "", {"status": "ok", "valid": False, "detail": "rejected"}, limits["cli"]) is None
    # A limit holds only for the operation it was measured on.
    assert outcomes_of(wycheproof.run_verify(cli, plan, {"sign": limits["cli"]["sign"]})) == [oc.DISAGREEMENT, oc.REJECTED_INVALID]


def test_results_that_do_not_carry_the_operations_identifiers_are_a_harness_failure() -> None:
    plan = wycheproof.verify_plan(PARAM, verify_file())
    assert set(outcomes_of(wycheproof.run_verify(Toy(wrong_ids=True), plan))) == {oc.HARNESS_FAILURE}


def test_tests_in_a_group_whose_key_generation_gave_no_key() -> None:
    groups, plan = wycheproof.sign_plan(PARAM, "sign_seed", sign_file("sign_seed"))
    verdicts, key_verdicts = wycheproof.run_sign(Toy(no_keygen="unsupported"), PARAM, "sign_seed", groups, plan)
    assert key_verdicts[0] is not None and key_verdicts[0][0] == oc.UNSUPPORTED
    assert outcomes_of(verdicts)[:6] == [oc.UNSUPPORTED] * 6
    verdicts, key_verdicts = wycheproof.run_sign(Toy(no_keygen="error"), PARAM, "sign_seed", groups, plan)
    assert key_verdicts[0] is not None and key_verdicts[0][0] == oc.DISAGREEMENT
    assert outcomes_of(verdicts)[:6] == [oc.UNASSESSED] * 6 and "no private key" in verdicts[0][2]
    assert not any(oc.is_pass(o) for o in outcomes_of(verdicts)[:6])


def test_harness_marks_adapter_faults_and_declined_verifications_and_copies_no_key() -> None:
    cli = Toy("cli", no_empty=True)
    declined, entry = ask(cli, "ML_DSA_Verify", {"pk": PK.hex(), "message": "", "sigma": "00" * 32})
    assert declined == {"outputs": {"valid": "00"}} and entry["refused"] is True and entry["lengths"]["message"] == "0"
    rejected, entry = ask(Toy(), "ML_DSA_Verify", {"pk": PK.hex(), "message": "6d", "sigma": "00" * 32})
    assert rejected == {"outputs": {"valid": "00"}} and entry["refused"] is False
    fault, entry = ask(Toy(adapter_error="adapter: truncated"), "ML_DSA_KeyGen", {"seed": SEED.hex()})
    assert fault["error"].startswith("harness failure") and entry["status"] == "adapter-fault"
    fault, entry = ask(Toy(adapter_error="malformed operation: missing field pk"), "ML_DSA_KeyGen", {"seed": SEED.hex()})
    assert entry["status"] == "adapter-fault"
    refusal, entry = ask(Toy(adapter_error="malformed operation: seed must be 32 bytes"), "ML_DSA_KeyGen", {"seed": SEED.hex()})
    assert refusal == {"error": "malformed operation: seed must be 32 bytes"} and entry["status"] == "error"
    hollow, entry = ask(Toy(hollow=True), "ML_DSA_Verify", {"pk": PK.hex(), "message": "6d", "sigma": "00" * 32})
    assert hollow["error"].startswith("harness failure") and entry["status"] == "adapter-fault"
    key, _ = ask(Toy(), "ML_DSA_KeyGen", {"seed": SEED.hex()})
    signed, entry = ask(Toy(), "ML_DSA_Sign", {"sk": key["outputs"]["sk"], "message": "6d", "rnd": "00" * 32})
    written = json.dumps(entry)
    assert key["outputs"]["sk"] not in written and signed["outputs"]["signature"] not in written and SEED.hex() not in written


def test_crucible_verdicts_with_measured_limits_and_declined_verifications() -> None:
    limits = {"sign": "refuses to sign any empty message", "verify": "refuses to verify any empty message"}
    empty_sign = {"function": "ML_DSA_Sign", "status": "error", "panic": False, "detail": "exit 1", "lengths": {"message": "0"}}
    empty_verify = {
        "function": "ML_DSA_Verify",
        "status": "ok",
        "panic": False,
        "refused": True,
        "detail": "refused: exit 1",
        "lengths": {"message": "0"},
    }
    declined = {**empty_verify, "lengths": {"message": "8"}}
    for status in ("pass", "fail", "error"):
        assert crucible.classify(crucible_result(status, message="m"), [empty_sign], limits)[:2] == (oc.UNSUPPORTED, "")
        assert crucible.classify(crucible_result(status, message="m"), [empty_verify], limits)[0] == oc.UNSUPPORTED
    # Without a measured limit the same transcript is a refusal, and never a pass on an error verdict.
    assert crucible.classify(crucible_result("error", message="m"), [empty_sign], {})[:2] == (oc.DISAGREEMENT, oc.MODE_REFUSED)
    assert crucible.classify(crucible_result("fail", expected="a", actual="b"), [declined], limits)[0] == oc.HARNESS_FAILURE
    assert crucible.classify(crucible_result("pass"), [declined], limits)[0] == oc.COMPOSITE_PASS
    long_hex = "ab" * 40
    why = crucible.classify(crucible_result("fail", expected=long_hex, actual="cd" * 16), [], {})[2]
    assert long_hex not in why and "<40 bytes>" in why and "<16 bytes>" in why


def fake_report(statuses: Sequence[str]) -> dict[str, Any]:
    results = [
        {
            "meta": {"id": f"t{i}-ML-DSA-44", "name": "n", "bug_class": {"category": "c", "subcategory": "s"},
                     "spec_ref": {"standard": "FIPS 204", "location": "x"}, "severity": "high"},
            "outcome": {"status": s, "message": "m", "expected": "e", "actual": "a"},
            "parameter_set": "ML-DSA-44",
        }
        for i, s in enumerate(statuses)
    ]  # fmt: skip
    return {"implementation": "fake", "results": results, "summary": {"total": len(results)}}


def test_driver_runs_tests_alone_when_anything_needs_attribution(monkeypatch: pytest.MonkeyPatch) -> None:
    ok = {"function": "ML_DSA_Verify", "status": "ok", "panic": False, "detail": "", "lengths": {"message": "8"}}
    panic = {"function": "ML_DSA_Sign", "status": "error", "panic": True, "detail": "the implementation panicked: x", "lengths": {}}
    calls: list[str | None] = []

    def clean(exe: str, python: str, name: str, openssl: str | None, workdir: str, test_id: str | None = None) -> Any:
        calls.append(test_id)
        return fake_report(["pass", "pass"]), [ok], ""

    monkeypatch.setattr(crucible, "invoke", clean)
    got = crucible.run_one("exe", "py", "fake", None, ".")
    assert [v[0] for v in got["verdicts"]] == [oc.COMPOSITE_PASS] * 2 and calls == [None]

    def panicking(exe: str, python: str, name: str, openssl: str | None, workdir: str, test_id: str | None = None) -> Any:
        calls.append(test_id)
        if test_id is None:
            return fake_report(["pass", "pass"]), [ok, panic], ""
        index = int(test_id[1])
        return (
            fake_report(["pass", "pass"][index : index + 1]) | {"results": fake_report(["pass", "pass"])["results"][index : index + 1]},
            ([panic] if index == 1 else [ok]),
            "",
        )

    calls.clear()
    monkeypatch.setattr(crucible, "invoke", panicking)
    got = crucible.run_one("exe", "py", "fake", None, ".")
    assert calls == [None, "t0-ML-DSA-44", "t1-ML-DSA-44"]
    assert [v[0] for v in got["verdicts"]] == [oc.COMPOSITE_PASS, oc.ABORTED] and got["attribution"].startswith("every test run again")

    def changing(exe: str, python: str, name: str, openssl: str | None, workdir: str, test_id: str | None = None) -> Any:
        if test_id is None:
            return fake_report(["fail"]), [ok], ""
        return fake_report(["pass"]), [ok], ""

    monkeypatch.setattr(crucible, "invoke", changing)
    assert crucible.run_one("exe", "py", "fake", None, ".")["verdicts"][0][0] == oc.HARNESS_FAILURE

    monkeypatch.setattr(crucible, "invoke", lambda *a, **k: (None, [], "crucible exit 2"))
    failed = crucible.run_one("exe", "py", "fake", None, ".")
    assert failed["failed"] == "crucible exit 2" and failed["verdicts"] == []


def test_a_battery_that_could_not_run_gives_no_passing_code(monkeypatch: pytest.MonkeyPatch, tmp_path: Any) -> None:
    source = tmp_path / "src"
    source.mkdir()
    (source / "f").write_bytes(b"x")
    exe = tmp_path / "exe"
    exe.write_bytes(b"binary")
    pin = {"repository": "r", "revision": "0" * 40, "revisionDate": "-", "tree": "-", "licence": "-",
           "files": {"f": {"bytes": "1", "sha512": hashlib.sha512(b"x").hexdigest(), "gitBlob": pins.git_blob_id(b"x")}}}  # fmt: skip

    def invoke(exe_: str, python: str, name: str, openssl: str | None, workdir: str, test_id: str | None = None) -> Any:
        if name == "broken":
            return None, [], "crucible exit 2"
        return fake_report(["pass", "pass"] if name == "good" else ["pass"]), [], ""

    monkeypatch.setattr(crucible, "invoke", invoke)
    record = crucible.run(["good", "broken", "other"], {"absent": "no binary"}, str(exe), str(source), pin, "py", None)
    assert record["outcomes"] == {"good": "CC", "broken": "HH", "other": "HH", "absent": "VV"}
    assert set(record["notRun"]) == {"broken", "other", "absent"}
    assert oc.passes(record["totals"]["broken"]) == 0 and oc.passes(record["totals"]["absent"]) == 0
    assert record["battery"]["executableSha512"] == hashlib.sha512(b"binary").hexdigest()


def test_a_control_is_noticed_only_by_a_disagreement_or_an_abort() -> None:
    assert resilience._flips("AAAAA", "ADdXH") == [1, 2, 3]
    assert resilience._flips("UA", "DA") == []
    assert resilience._inconclusive("AAAAA", "ADdXH") == 1
    assert resilience._inconclusive("AAUA", "AAUA") == 0 and resilience._inconclusive("AU", "AH") == 0
    assert resilience._inconclusive("AA", "") > 0


def test_versions_architectures_and_records_from_other_versions() -> None:
    assert defects.in_range("1.5.0", "<= 1.5") and defects.in_range("1.5", "= 1.5.0") and not defects.in_range("1.5.1", "= 1.5")
    assert defects.architecture("ARM64") == defects.architecture("aarch64") == "aarch64"
    assert defects.architecture("AMD64") == "x86_64" and defects.architecture("riscv64") == "riscv64"
    arm = {"probes": [], "scope": "library", "platform": "aarch64"}
    assert defects.status_of(arm, True, False, "arm64", [])[0] == defects.FIXED_UPSTREAM
    probed = {"probes": [{"battery": "wycheproof"}], "scope": "class"}
    only_adapter = defects.status_of(probed, True, False, "x86_64", ["r", "r"])
    assert only_adapter[0] == defects.UNRESOLVED and "rejected by the adapter" in only_adapter[1]
    a = {"cargoLockSha512": "1", "wwcvCargoLockSha512": "1", "packages": {"p": ["1.0.0"]}, "machine": "x86_64", "python": "3.13"}
    assert defects.same_versions(a, {**a, "python": "3.12"})
    assert not defects.same_versions(a, {**a, "packages": {"p": ["1.0.1"]}})
    assert not defects.same_versions(a, {**a, "wwcvCargoLockSha512": "2"})


# ---------------------------------------------------------------- the pinned batteries (when present)


def battery_or_skip() -> tuple[str, str, str]:
    root, exe, source = (os.environ.get(k, "") for k in ("CR01_WYCHEPROOF", "CR01_CRUCIBLE", "CR01_CRUCIBLE_SOURCE"))
    if not (os.path.isdir(root) and os.path.isfile(exe) and os.path.isdir(source)):
        pytest.skip("the pinned batteries are not on this machine (CR01_WYCHEPROOF, CR01_CRUCIBLE, CR01_CRUCIBLE_SOURCE)")
    try:
        oracles.find_wwcv(REPO)
    except FileNotFoundError:
        pytest.skip("wwcv not built")
    return root, exe, source


def test_pinned_wycheproof_files_match_and_one_verify_file_runs() -> None:
    root, _, _ = battery_or_skip()
    pin = pins.load()["wycheproof"]
    assert len(pins.verify(root, pin)) == len(pin["files"])
    rel = wycheproof.path_of("44", "verify")
    plan = wycheproof.verify_plan("ML-DSA-44", wycheproof.load(root, rel))
    base = oracles.make(["integritychain"], REPO)["integritychain"]
    verdicts = outcomes_of(wycheproof.run_verify(base, plan))
    assert all(oc.is_pass(o) for o in verdicts) and len(verdicts) == 180
    lenient = outcomes_of(wycheproof.run_verify(controls.Control(base, "verify-lenient-hints"), plan))
    flipped = [m["comment"] for (m, _), a, b in zip(plan, verdicts, lenient, strict=True) if a != b]
    assert flipped == ["signature with a repeated hint"]


def test_pinned_crucible_runs_one_test_through_the_harness(tmp_path: Any) -> None:
    _, exe, source = battery_or_skip()
    pins.verify(source, pins.load()["crucible"])
    report, entries, why = crucible.invoke(
        exe, sys.executable, "integritychain", None, str(tmp_path), test_id="norms-z-norm-bound-ML-DSA-44"
    )
    assert report is not None, why
    assert [r["outcome"]["status"] for r in report["results"]] == ["pass"]
    assert {e["function"] for e in entries} == set(crucible.FUNCTIONS) and not any(e["panic"] for e in entries)
    bad, _, why = crucible.invoke(
        exe,
        sys.executable,
        "integritychain+verify-accepts-everything",
        None,
        str(tmp_path),
        test_id="norms-z-norm-bound-ML-DSA-44",
    )
    assert bad is not None, why
    assert [r["outcome"]["status"] for r in bad["results"]] == ["fail"]
