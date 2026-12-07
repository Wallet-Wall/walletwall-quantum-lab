"""Diverse authorization 01: the sealed evidence package.

These tests read the committed package (evidence/diverse-authorization-01). Its summaries must follow from its
per-case data, a case without a verdict must never have been counted as one, the measurement must have read the
inputs the off-chain record names, the generated tables must be the rendering of the package, and the research record
must quote the package's identity and producing commit. Kept apart from test_diverse.py because the mutation controls
copy the repository without this package.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
from collections import Counter
from pathlib import Path
from types import ModuleType
from typing import Any

from walletwall_quantum.cv import diverse

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), os.pardir, os.pardir))
SEALED = Path(REPO, "evidence", "diverse-authorization-01")
RESULTS = Path(REPO, "research", "diverse-authorization-01-results.md")
RECORD = Path(REPO, "research", "DIVERSE-AUTHORIZATION-01.md")
IMPLEMENTATIONS = {"rustcrypto", "integritychain", "libcrux-portable", "libcrux-avx2", "openssl", "dilithium-py"}
SLH_IMPLEMENTATIONS = ["integritychain", "openssl", "rustcrypto"]
CAP = 16_777_216
EVM_RECORDS = ("environment", "inputs", "deployments", "verification", "dual", "vendor-reconciliation")


def load(*parts: str) -> Any:
    return json.loads(Path(SEALED, *parts).read_text(encoding="ascii"))


def sha512(path: Path) -> str:
    return hashlib.sha512(path.read_bytes()).hexdigest()


def report_tool() -> ModuleType:
    spec = importlib.util.spec_from_file_location("da_report", os.path.join(REPO, "tools", "da_report.py"))
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_both_off_chain_records_come_from_one_clean_commit_and_all_six_implementations() -> None:
    commits = set()
    for name in ("composition", "slh-inputs"):
        rec = load("records", f"{name}.json")
        rev = rec["provenance"]["sourceRevision"]
        assert rev["dirty"] is False
        commits.add(rev["commit"])
        assert set(rec["implementations"]) == IMPLEMENTATIONS
        assert rec["versions"]["wwcvBuiltFromThisLock"] is True and rec["versions"]["machine"] == "x86_64"
    assert len(commits) == 1
    assert load("verification", "reproduction.json")["commit"] in commits


def test_every_composition_check_holds_by_the_recorded_opinions_and_the_summary_follows() -> None:
    r = load("records", "composition.json")["result"]
    checks = [c for p in r["pairs"] for c in p["checks"]]
    assert r["everyCheckHeld"] is True and len(checks) == 90 and [len(p["checks"]) for p in r["pairs"]] == [30, 30, 30]
    tally: Counter[str] = Counter()
    for c in checks:
        expected = c["expect"] == "accepted"
        # every input of these checks is well formed: a refusal would not be the rejection that is expected
        assert c["holds"] is True and diverse.settled(expected, c["opinions"], refusal_agrees=False)
        # nobody was unable to answer, and nobody answered otherwise
        assert set(c["opinions"].values()) == {"accepted" if expected else "rejected"}
        assert len(c["opinions"]) == (6 if c["parameterSet"].startswith("ML-DSA") else 3)
        tally.update(c["opinions"].values())
    s = r["summary"]
    assert s["checks"] == "90" == s["held"] and int(s["expectAccepted"]) + int(s["expectRejected"]) == 90
    assert {k: int(v) for k, v in s["opinions"].items() if v != "0"} == dict(tally)
    assert s["opinions"]["unsupported"] == "0" == s["opinions"]["disagreement"]
    # every expected rejection of a check group has an accepted twin in the same pair
    for p in r["pairs"]:
        ids = {c["id"]: c["expect"] for c in p["checks"]}
        for c in ("ml", "slh"):
            assert (
                ids[f"CAT-ACCEPT/{c}"]
                == ids[f"SINGLE-ACCEPT/{c}"]
                == ids[f"OTHER-MESSAGE-ACCEPT/{c}"]
                == ids[f"OTHER-KEY-ACCEPT/{c}"]
                == "accepted"
            )
        signatures = p["signatures"]
        assert len(signatures) == 12 and all(set(x["signedBy"].values()) == {"identical"} for x in signatures)
        assert all(len(x["signedBy"]) == (6 if x["parameterSet"].startswith("ML-DSA") else 3) for x in signatures)
    assert len(r["notMeasured"]) == 5


def test_every_input_case_is_settled_off_chain_and_the_counts_follow() -> None:
    r = load("records", "slh-inputs.json")["result"]
    assert r["implementations"] == SLH_IMPLEMENTATIONS and [s["parameterSet"] for s in r["sets"]] == list(diverse.SLH)
    for s in r["sets"]:
        cases = s["cases"]
        assert len(cases) == 49 == int(s["counts"]["cases"]) and len({c["id"] for c in cases}) == 49
        tally: Counter[str] = Counter()
        loose = 0
        for c in cases:
            tally.update(c["opinions"].values())
            if c["basis"].endswith("not expressible off-chain"):
                assert c["opinions"] == {} and c["expect"] == "REJECT" and c["id"] == "N-UNKNOWN-SET" and c["wellFormed"] is False
                loose += 1
            else:
                # for a well-formed input the primitive itself must have answered: a refusal settles nothing there
                assert diverse.settled(c["expect"] == "ACCEPT", c["opinions"], refusal_agrees=not c["wellFormed"])
                assert len(c["opinions"]) == 3
            if c["wellFormed"]:
                assert "refused" not in c["opinions"].values()
        assert loose == 1 == int(s["counts"]["notExpressibleOffChain"])
        assert int(s["counts"]["wellFormed"]) == sum(1 for c in cases if c["wellFormed"]) == 34
        assert int(s["counts"]["malformed"]) == sum(1 for c in cases if not c["wellFormed"]) == 15
        assert {k: int(v) for k, v in s["counts"]["opinions"].items() if v != "0"} == dict(tally)
        assert s["counts"]["opinions"]["unsupported"] == "0"
        assert int(s["counts"]["expectAccept"]) == sum(1 for c in cases if c["expect"] == "ACCEPT") == 9
        assert int(s["counts"]["nistVectors"]) == sum(1 for c in cases if c["family"] == "acvp") == 28
        # the pre-hash vectors are counted as not run and appear nowhere among the cases
        assert s["counts"]["nistPreHashVectorsNotRun"] == "14" and not any("preHash" in c["what"] for c in cases)
        assert all(set(x["signedBy"].values()) == {"identical"} and len(x["signedBy"]) == 3 for x in s["signers"])


def test_the_measurement_read_the_inputs_and_the_pins_the_package_names() -> None:
    env = load("records", "evm", "environment.json")
    slh = load("records", "slh-inputs.json")["result"]
    rep = load("verification", "reproduction.json")
    assert env["inputsSha512"] == slh["evmInputsSha512"] == rep["evmInputsSha512"]
    # the NIST vector file is the one crypto validation 01 downloaded and recorded
    with open(os.path.join(REPO, "evidence", "crypto-validation-01", "inputs", "acvp-download-record.json"), encoding="ascii") as fh:
        known = {f["directory"]: f["sha512"] for f in json.load(fh)["files"]}
    assert slh["source"]["acvp"]["sha512"] == known["SLH-DSA-sigVer-FIPS205"] and slh["source"]["acvp"]["comparedWith"].endswith(": equal")
    lock = Path(REPO, "evm", "slh-upstream.lock.json")
    assert Path(SEALED, "inputs", "slh-upstream.lock.json").read_bytes() == lock.read_bytes()
    assert env["upstream"]["pinLockSha512"] == sha512(lock)
    assert env["mldsaUpstream"]["pinLockSha512"] == sha512(Path(REPO, "evm", "upstream.lock.json"))
    assert env["probe"]["sourceSha512"] == sha512(Path(REPO, "evm", "probe", "SlhProbe.sol"))
    assert env["evm"]["capped"]["txGasCap"] == str(CAP) and env["evm"]["capped"]["hardfork"] == "osaka"
    assert env["evm"]["uncapped"]["txGasCap"] == "none" and env["evm"]["uncapped"]["hardfork"] == "prague"
    # the cases measured are the cases the off-chain record lists, in order, with the same expectations
    ver = load("records", "evm", "verification.json")
    for measured, listed in zip(ver["sets"], slh["sets"], strict=True):
        assert measured["parameterSet"] == listed["parameterSet"]
        assert [(c["id"], c["expect"], c["wellFormed"], c["offchain"]) for c in measured["cases"]] == [
            (c["id"], c["expect"], c["wellFormed"], c["opinions"]) for c in listed["cases"]
        ]


def test_no_case_without_a_verdict_was_counted_as_a_verdict() -> None:
    ver = load("records", "evm", "verification.json")
    assert ver["txGasCap"] == str(CAP)
    for s in ver["sets"]:
        cases = s["cases"]
        out_of_gas = [c for c in cases if c["capped"]["outcome"] == "OUT_OF_GAS"]
        for c in cases:
            # without the cap every case has the expected verdict; under it, that verdict or none
            assert c["uncapped"]["outcome"] == c["expect"]
            assert c["capped"]["outcome"] in (c["expect"], "OUT_OF_GAS")
            assert c["noble"] in (c["expect"], "NOT_APPLICABLE") or (c["noble"] == "THROW" and c["expect"] == "REJECT")
        for c in out_of_gas:
            assert int(c["uncapped"]["gas"]) > int(c["capped"]["gas"]) and int(c["uncapped"]["gas"]) > CAP * 63 // 64
        for c in cases:
            # a well-formed input costs a full verification whatever the verdict; a malformed one is refused before
            # any hashing; and wherever the capped network gave a verdict, both networks charged the same gas
            assert (int(c["uncapped"]["gas"]) > 1_000_000) is c["wellFormed"] and (int(c["uncapped"]["gas"]) < 100_000) is not c[
                "wellFormed"
            ]
            if c not in out_of_gas:
                assert c["capped"]["gas"] == c["uncapped"]["gas"]
        if s["category"] == "1":
            # the two networks price this code identically wherever both can run it
            assert out_of_gas == [] and all(c["capped"]["gas"] == c["uncapped"]["gas"] for c in cases)
        else:
            # under the cap these sets answer the malformed inputs and nothing else
            assert len(out_of_gas) == 34 and all(c["wellFormed"] for c in out_of_gas)
            assert all(not c["wellFormed"] and c["capped"]["outcome"] == "REJECT" for c in cases if c not in out_of_gas)
        m = s["summary"]
        assert int(m["cappedOutOfGas"]) == len(out_of_gas) and int(m["cappedVerdicts"]) == len(cases) - len(out_of_gas)
        assert int(m["accepted"]) == sum(1 for c in cases if c["expect"] == "ACCEPT") and int(m["rejected"]) == len(cases) - int(
            m["accepted"]
        )
        accept = [int(c["uncapped"]["gas"]) for c in cases if c["expect"] == "ACCEPT"]
        assert (int(m["acceptGas"]["min"]), int(m["acceptGas"]["max"]), int(m["acceptGas"]["n"])) == (min(accept), max(accept), len(accept))
        for p in s["positives"]:
            fits = int(p["uncappedTx"]["gasUsed"]) <= CAP
            assert p["fitsCap"] is fits and (p["cappedTx"]["status"] == "0x1") is fits and p["uncappedTx"]["status"] == "0x1"
            assert int(p["headroom"]) == CAP - int(p["uncappedTx"]["gasUsed"]) and p["nobleSignsSameBytes"] is True
            assert p["forwardedCallGas"] == next(c for c in cases if c["id"] == p["id"])["uncapped"]["gas"]
            assert fits is (s["category"] == "1")
        assert int(m["positivesFitCap"]) == sum(1 for p in s["positives"] if p["fitsCap"]) and len(s["positives"]) == 4


def test_two_verifications_fit_only_when_both_returned_a_verdict_under_the_cap() -> None:
    dual = load("records", "evm", "dual.json")
    ver = load("records", "evm", "verification.json")
    with open(os.path.join(REPO, "evidence", "verifier-economics-01", "records", "verification.json"), encoding="ascii") as fh:
        ve = json.load(fh)["results"]
    assert len(dual["rows"]) == 18 and sum(1 for r in dual["rows"] if r["fitsCap"]) == 6
    for r in dual["rows"]:
        un, cap = r["uncapped"], r["capped"]
        assert un["status"] == "0x1" and [c["outcome"] for c in un["calls"]] == ["ACCEPT", "ACCEPT"]
        fits = int(un["gasUsed"]) <= CAP
        assert r["fitsCap"] is fits and int(r["headroom"]) == CAP - int(un["gasUsed"])
        outcomes = [c["outcome"] for c in cap["calls"]]
        if fits:
            assert outcomes == ["ACCEPT", "ACCEPT"] and cap["gasUsed"] == un["gasUsed"]
        else:
            # the transaction was mined, the ML-DSA call answered, the SLH-DSA call gave no verdict
            assert cap["status"] == "0x1" and outcomes == ["ACCEPT", "OUT_OF_GAS"]
        assert fits is r["slh"].startswith("SLH-DSA-SHA2-128")
        # the two single transactions (accepted evidence and this package) predict the measured one closely
        (key,) = [k for k, v in ve.items() if k.startswith(r["mldsa"] + "@") and "directTx" in v]
        single_ml = next(int(x["gasUsed"]) for x in ve[key]["directTx"] if f"AM1/{x['id']}" == r["vector"])
        s = next(x for x in ver["sets"] if x["parameterSet"] == r["slh"])
        single_slh = next(int(x["uncappedTx"]["gasUsed"]) for x in s["positives"] if x["id"] == r["vector"])
        assert abs(single_ml + single_slh - int(un["gasUsed"])) * 200 < int(un["gasUsed"])


def test_the_package_holds_no_private_key_material() -> None:
    text = "".join(p.read_text(encoding="ascii") for p in sorted(SEALED.rglob("*.json")))
    for param, shape in diverse.SLH.items():
        for key in ("main", "cross"):
            for part in ("skSeed", "skPrf"):
                assert diverse.seed(f"evm/{param}/key-{key}/{part}", shape["n"]).hex() not in text
    for ml, slh in diverse.PAIRS:
        for k in ("a", "b"):
            assert diverse.seed(f"composition/{ml}+{slh}/{ml}/key-{k}/seed", 32).hex() not in text
    assert '"sk"' not in text and '"skSeed"' not in text


def test_the_two_runs_were_identical_and_every_control_was_caught() -> None:
    rep = load("verification", "reproduction.json")
    assert rep["allIdentical"] is True and all(r["identical"] is True for r in rep["records"])
    assert sorted(r["record"] for r in rep["records"]) == sorted(
        [f"records/{n}.json" for n in ("composition", "slh-inputs")] + [f"records/evm/{n}.json" for n in EVM_RECORDS]
    )
    for r in rep["records"]:
        if r["record"].startswith("records/evm/"):
            assert r["fileSha512Run1"] == r["fileSha512Run2"] == sha512(Path(SEALED, *r["record"].split("/")))
    nc = load("verification", "negative-controls.json")
    assert nc["mutants"] == nc["killedByIntendedTest"] == str(len(nc["results"])) and int(nc["mutants"]) >= 19
    assert all(r["verdict"] == "KILLED" for r in nc["results"]) and nc["baselineBefore"] == nc["baselineAfter"] == "pass"
    tests = load("verification", "test-runs.json")
    assert (
        int(tests["passed"]) > 700
        and "failed" not in tests["summary"]
        and tests["nodeSummary"].split(" of ")[0] == tests["nodeSummary"].split(" of ")[1].split()[0]
    )


def test_the_generated_tables_are_the_rendering_of_the_package() -> None:
    assert report_tool().render(str(SEALED)) == RESULTS.read_text(encoding="ascii")


def test_the_research_record_quotes_the_identity_and_the_producing_commit() -> None:
    record = RECORD.read_text(encoding="ascii")
    identity = Path(SEALED, "MANIFEST.wwip.identity.txt").read_text(encoding="ascii").split()[0]
    commit = load("records", "composition.json")["provenance"]["sourceRevision"]["commit"]
    assert len(identity) == 128 and identity in record and commit in record
    assert "MANIFEST_IDENTITY" not in record and "PRODUCING_COMMIT" not in record
