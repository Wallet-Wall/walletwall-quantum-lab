"""The sealed historical baseline: read, never written.

A regression run compares candidates with a sealed evidence package. The package is used only if the lab's own
evidence check passes on it (every file's SHA-512, the manifest identity, no extra file) and its identity is the one
the suite names, so a baseline that changed is refused rather than silently compared against.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .. import evidence


class BaselineError(Exception):
    """The sealed baseline is not the one the suite names, or it does not pass its check."""


@dataclass(frozen=True)
class Baseline:
    identity: str
    cases: dict[str, dict[str, Any]]
    verdicts: dict[str, dict[str, Any]]
    keys: list[dict[str, Any]]
    derived: list[dict[str, Any]]
    environment: dict[str, Any]
    cases_sha512: str
    not_expressible: list[dict[str, Any]]

    def outcome(self, case_id: str, entry: str) -> dict[str, Any] | None:
        """The sealed observation of `entry` on `case_id`, or None when the baseline has none."""
        row = self.verdicts.get(case_id)
        if row is None:
            return None
        o = row["entries"].get(entry)
        return dict(o) if o is not None else None

    def derived_row(self, input_id: str, parameter_set: str, entry: str) -> dict[str, Any] | None:
        for d in self.derived:
            if d["id"] == input_id and d["parameterSet"] == parameter_set and d["entry"] == entry:
                return d
        return None

    def key_inventory(self, entry: str) -> dict[str, tuple[bool, str | None]]:
        """Every key record the baseline holds for one entry: the public key's SHA-512 -> (prepared, the key argument's
        SHA-512, or None when the vendor's preparation refused the key or the record gives no digest). A replay must
        show exactly this inventory. Refuses a baseline that holds one key twice for the entry."""
        out: dict[str, tuple[bool, str | None]] = {}
        for k in self.keys:
            z = k.get("zknox", {}).get(entry)
            if z is None:
                continue
            if k["pkSha512"] in out:
                raise BaselineError(f"the baseline holds two key records for {k['pkSha512'][:16]} under {entry}")
            prepared = z.get("prepared") is True
            out[k["pkSha512"]] = (prepared, str(z["blobSha512"]) if prepared and z.get("blobSha512") else None)
        return out


def _load(path: Path) -> Any:
    return json.loads(path.read_text(encoding="ascii"))


def load(repo_root: Path, suite: dict[str, Any]) -> Baseline:
    """Check and read the suite's sealed baseline package.

    Two kinds are read: an EVM ML-DSA conformance package (records/evm/verdicts.json), and a sealed verifier regression
    package (records/comparison.json), whose subjects become the baseline's entries under their subject ids, so that a
    later run can name an earlier regression run as its baseline. The case index of a regression package is its own
    baseline's, read through that baseline's identity check in turn.
    """
    spec = suite["baseline"]
    root = Path(repo_root, spec["package"])
    report = evidence.check(str(root))
    if not evidence.passed(report):
        raise BaselineError(f"the sealed baseline {spec['package']} fails its check: {report['findings']}")
    if report["identity"] != spec["identity"]:
        raise BaselineError(f"the sealed baseline's identity is {report['identity']}, not {spec['identity']}")
    if (root / "records" / "comparison.json").is_file():
        return _load_regression_package(Path(repo_root), root, str(report["identity"]))
    index = _load(root / "inputs" / "cases-index.json")
    verdicts = _load(root / "records" / "evm" / "verdicts.json")["verdicts"]
    return Baseline(
        identity=str(report["identity"]),
        cases={c["id"]: c for c in index["cases"]},
        verdicts={v["id"]: v for v in verdicts},
        keys=_load(root / "records" / "evm" / "keys.json")["keys"],
        derived=_load(root / "records" / "evm" / "derived.json")["derived"],
        environment=_load(root / "records" / "evm" / "environment.json"),
        cases_sha512=str(index["fullCasesSha512"]),
        not_expressible=list(index["notExpressible"]),
    )


def _load_regression_package(repo_root: Path, root: Path, identity: str) -> Baseline:
    """A sealed verifier regression package as a baseline. Its subjects' observations become entries beside the
    entries (and the off-chain opinions) of its own baseline, so a later run is compared with every earlier sealed
    answer, not only the newest."""
    sealed_comparison = _load(root / "records" / "comparison.json")
    if sealed_comparison.get("summary", {}).get("replayExact") is not True or sealed_comparison.get("missingPhases"):
        raise BaselineError(f"{root}: its run did not reproduce its own baseline exactly, or missed a phase: it cannot be a baseline")
    inner_suite = _load(root / "inputs" / "suite.json")
    inner = load(repo_root, inner_suite)
    verdicts: dict[str, dict[str, Any]] = {cid: {**row, "entries": dict(row["entries"])} for cid, row in inner.verdicts.items()}
    for cid in inner.cases:
        verdicts.setdefault(cid, {"id": cid, "entries": {}})
    for sid, rows in _load(root / "records" / "evm" / "observations.json")["subjects"].items():
        for r in rows:
            if r["id"] not in verdicts:
                raise BaselineError(f"{root}: observation of {r['id']} is not a case of its own baseline")
            verdicts[r["id"]]["entries"][sid] = {"outcome": r["outcome"], "gas": r["gas"], "detail": r.get("detail", "")}
    derived = list(inner.derived) + [
        {**r, "entry": r["subject"]} for r in _load(root / "records" / "evm" / "binding.json")["rows"] if r["id"] != "NOBLE"
    ]
    subjects = {s["id"]: s for s in inner_suite["subjects"]}
    by_pk: dict[str, dict[str, Any]] = {k["pkSha512"]: {**k, "zknox": dict(k.get("zknox", {}))} for k in inner.keys}
    if len(by_pk) != len(inner.keys):
        raise BaselineError(f"{root}: its own baseline holds a key twice")
    for k in _load(root / "records" / "evm" / "keys.json")["keys"]:
        for sid, s in subjects.items():
            if s["commit"] == k["commit"] and s["js"] == k["js"]:
                entry = by_pk.setdefault(k["pkSha512"], {"pkSha512": k["pkSha512"], "zknox": {}})
                if sid in entry["zknox"]:
                    raise BaselineError(f"{root}: two key records for one key of {sid}: it cannot be a baseline")
                entry["zknox"][sid] = {"prepared": k["prepared"], "blobSha512": k.get("blobSha512")}
    return Baseline(
        identity=identity,
        cases=inner.cases,
        verdicts=verdicts,
        keys=list(by_pk.values()),
        derived=derived,
        environment=_load(root / "records" / "evm" / "environment.json"),
        cases_sha512=inner.cases_sha512,
        not_expressible=inner.not_expressible,
    )
