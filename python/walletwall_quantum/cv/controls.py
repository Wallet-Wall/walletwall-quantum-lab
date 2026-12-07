"""Defect-class controls: deliberately defective wrappers around a correct implementation.

A battery is only evidence if it can fail. Each control here wraps one implementation behind the batch interface and
changes its inputs or outputs the way a documented class of ML-DSA software defect would, without touching the
implementation itself. Running the batteries against a control shows which of them notice that class.

| control | what it does | the documented class it stands for |
|---|---|---|
| ``verify-accepts-everything`` | every verification answers "valid" | a verifier whose checks are dead code |
| ``verify-ignores-context`` | verifies with an empty context string | context string not bound (FIPS 204 Algorithm 3) |
| ``verify-lenient-hints`` | accepts a repeated hint index (decodes with <= in place of <) | non-strict hint ordering (FIPS 204 Algorithm 21) |
| ``verify-ignores-trailing-bytes`` | cuts an over-long signature to the standard length | missing length check on the signature |
| ``sign-clears-k`` | signs with the private key's K field zeroed | lost signing secret: signatures still verify |
| ``sign-ignores-rnd`` | drops the caller's randomness | hedged signing that is not hedged |
| ``keygen-clears-k`` | returns private keys whose K field is zero (public key unchanged) | key generation that loses K |

The first four accept more than the standard allows; the last three keep producing signatures every correct verifier
accepts, which is why only a byte-exact comparison can see them. Classes that need a change inside the signing code
(repeated mask coefficients, a truncated hash input) cannot be expressed at this interface and are not simulated.

A test counts as a probe for a defect class in the register only where a control of that class makes it fail.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence

from . import oracles
from .experiments import ML_DSA
from .oracles import Op, Oracle, Result, result

CONTROLS = (
    "verify-accepts-everything",
    "verify-ignores-context",
    "verify-lenient-hints",
    "verify-ignores-trailing-bytes",
    "sign-clears-k",
    "sign-ignores-rnd",
    "keygen-clears-k",
)
SEPARATOR = "+"
K_FIELD = slice(64, 128)  # hex positions of K in skEncode: rho (32 bytes), K (32 bytes), tr (64 bytes), ...


def signature_bytes(param: str) -> int:
    p = ML_DSA[param]
    return p["ctilde"] + p["l"] * 256 * p["zbits"] // 8 + p["omega"] + p["k"]


def canonical_hints(param: str, signature: bytes) -> bytes:
    """Decode the hint section accepting a repeated index, and encode it again canonically (FIPS 204 Algorithms 20
    and 21 with ``<=`` in place of ``<`` in the ordering check). Any other malformation leaves the input unchanged."""
    p = ML_DSA[param]
    omega, k = p["omega"], p["k"]
    if len(signature) != signature_bytes(param):
        return signature
    head, y = signature[: -(omega + k)], signature[-(omega + k) :]
    rows: list[list[int]] = []
    index = 0
    for i in range(k):
        limit = y[omega + i]
        if limit < index or limit > omega:
            return signature
        row = list(y[index:limit])
        if any(row[j - 1] > row[j] for j in range(1, len(row))):
            return signature
        rows.append(sorted(set(row)))
        index = limit
    if any(y[index:omega]):
        return signature
    out = bytearray(omega + k)
    index = 0
    for i, row in enumerate(rows):
        out[index : index + len(row)] = bytes(row)
        index += len(row)
        out[omega + i] = index
    return head + bytes(out)


class Control(Oracle):
    """One implementation with one deliberate defect at its interface."""

    def __init__(self, base: Oracle, control: str) -> None:
        if control not in CONTROLS:
            raise ValueError(f"unknown control {control}")
        self.base = base
        self.control = control
        self.name = f"{base.name}{SEPARATOR}{control}"

    def _rewrite(self, op: Op) -> Op:
        kind, c = op.get("op"), self.control
        if op.get("alg") != "ML-DSA":
            return op
        if kind == "verify":
            if c == "verify-ignores-context" and op.get("interface", "external") == "external":
                return {k: v for k, v in op.items() if k != "context"}
            if c == "verify-lenient-hints":
                return {**op, "signature": canonical_hints(op["param"], bytes.fromhex(op["signature"])).hex()}
            if c == "verify-ignores-trailing-bytes":
                return {**op, "signature": op["signature"][: 2 * signature_bytes(op["param"])]}
        if kind == "sign":
            if c == "sign-clears-k" and len(op["sk"]) >= K_FIELD.stop:
                return {**op, "sk": op["sk"][: K_FIELD.start] + "00" * 32 + op["sk"][K_FIELD.stop :]}
            if c == "sign-ignores-rnd":
                return {k: v for k, v in op.items() if k != "rnd"}
        return op

    def run(self, ops: Sequence[Op]) -> list[Result]:
        if self.control == "verify-accepts-everything":
            passed = [op for op in ops if op.get("op") != "verify"]
            answers = iter(self.base.run(passed))
            return [result(op, "ok", "accepted", valid=True) if op.get("op") == "verify" else next(answers) for op in ops]
        results = self.base.run([self._rewrite(op) for op in ops])
        if self.control == "keygen-clears-k":
            return [self._clear_k(op, got) for op, got in zip(ops, results, strict=True)]
        return results

    @staticmethod
    def _clear_k(op: Op, got: Result) -> Result:
        sk = got.get("sk")
        if op.get("op") != "keygen" or op.get("alg") != "ML-DSA" or not isinstance(sk, str) or len(sk) < K_FIELD.stop:
            return got
        return {**got, "sk": sk[: K_FIELD.start] + "00" * 32 + sk[K_FIELD.stop :]}


def build(spec: str, repo: str, openssl: str | None = None, make: Callable[..., dict[str, Oracle]] = oracles.make) -> Oracle:
    """``NAME`` gives the implementation itself; ``NAME+CONTROL`` gives it wrapped in a control."""
    name, _, control = spec.partition(SEPARATOR)
    base = make([name], repo, openssl)[name]
    return Control(base, control) if control else base
