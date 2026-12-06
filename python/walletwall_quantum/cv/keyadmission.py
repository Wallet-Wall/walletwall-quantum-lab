"""Key admission 01: the ML-DSA parameter table (FIPS 204 Tables 1 and 2) and the public-key encodings
(Algorithms 22 and 23).

Encodings use dilithium-py's own packing. Nothing here generates, signs or verifies.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

Q = 8380417
N = 256


@dataclass(frozen=True)
class Param:
    """FIPS 204 Table 1 and the byte sizes of Table 2."""

    name: str
    k: int
    ell: int
    eta: int
    tau: int
    gamma1: int
    gamma2: int
    omega: int
    ctilde_bytes: int
    pk_bytes: int
    sk_bytes: int
    sig_bytes: int


PARAMS = {
    "ML-DSA-44": Param("ML-DSA-44", 4, 4, 2, 39, 1 << 17, (Q - 1) // 88, 80, 32, 1312, 2560, 2420),
    "ML-DSA-65": Param("ML-DSA-65", 6, 5, 4, 49, 1 << 19, (Q - 1) // 32, 55, 48, 1952, 4032, 3309),
    "ML-DSA-87": Param("ML-DSA-87", 8, 7, 2, 60, 1 << 19, (Q - 1) // 32, 75, 64, 2592, 4896, 4627),
}

Rows = list[list[int]]


def _ml_dsa(param: str) -> Any:
    from dilithium_py.ml_dsa import ML_DSA_44, ML_DSA_65, ML_DSA_87

    return {"ML-DSA-44": ML_DSA_44, "ML-DSA-65": ML_DSA_65, "ML-DSA-87": ML_DSA_87}[param]


def public_key(param: str, rho: bytes, rows: Sequence[Sequence[int]]) -> bytes:
    """pkEncode(rho, t1) (FIPS 204 Algorithm 22)."""
    p, o = PARAMS[param], _ml_dsa(param)
    if len(rho) != 32:
        raise ValueError("rho must be 32 bytes")
    if len(rows) != p.k or any(len(r) != N or any(not 0 <= c <= 1023 for c in r) for r in rows):
        raise ValueError(f"t1 must be {p.k} rows of {N} integers in [0, 1023]")
    return bytes(o._pack_pk(bytes(rho), o.M.vector([o.R(list(r)) for r in rows])))


def t1_rows(param: str, pk: bytes) -> Rows:
    """pkDecode's t1 (FIPS 204 Algorithm 23), one list of 256 coefficients per polynomial."""
    if len(pk) != PARAMS[param].pk_bytes:
        raise ValueError(f"an {param} public key is {PARAMS[param].pk_bytes} bytes")
    _, t1 = _ml_dsa(param)._unpack_pk(bytes(pk))
    return [list(p.coeffs) for row in t1._data for p in row]
