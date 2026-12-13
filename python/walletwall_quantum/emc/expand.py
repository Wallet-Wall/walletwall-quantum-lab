"""The key-dependent part of FIPS 204 Algorithm 8, computed independently, and the two on-chain key layouts decoded.

Both on-chain verifiers read precomputed key data instead of the 1,952- or 2,592-byte public key alone: tr =
H(pk, 64), A_hat = ExpandA(rho) and t1_hat = NTT(t1 * 2^d), all in FIPS 204's NTT domain. Here dilithium-py computes
those three from the public key (its own ExpandA, NTT and SHAKE256), and each verifier's key data is decoded by the
layout its vendor documents, so the two can be compared coefficient by coefficient.

ZKNOX (js/mldsa65.js and js/mldsa87.js at d46aa700): polynomials in reading order (A_hat row-major, then t1_hat), each
a 32-byte length word of 32 followed by 32 big-endian words holding eight 32-bit fields (coefficient 8m + f in bits
[32f, 32f + 32) of word m); then a length word of 64 and tr.
SKALE (src/MLDSA.sol at 088fee22): tr, then A_hat in order [i][j][n], then t1_hat in order [i][n], each coefficient in
three bytes (MLDSA._pack3); the byte order is taken from the first key and then held fixed (decode_skale returns it).
"""

from __future__ import annotations

from dataclasses import dataclass

from dilithium_py.ml_dsa import ML_DSA_65, ML_DSA_87

Q = 8380417
D = 13
DIMS = {"ML-DSA-65": (6, 5), "ML-DSA-87": (8, 7)}
SETS = {"ML-DSA-65": ML_DSA_65, "ML-DSA-87": ML_DSA_87}


@dataclass(frozen=True)
class KeyData:
    tr: bytes
    a_hat: tuple[tuple[int, ...], ...]  # k*l polynomials, row-major
    t1_hat: tuple[tuple[int, ...], ...]  # k polynomials

    def canonical(self) -> KeyData:
        """The same data with every coefficient reduced mod q."""
        return KeyData(
            self.tr,
            tuple(tuple(c % Q for c in p) for p in self.a_hat),
            tuple(tuple(c % Q for c in p) for p in self.t1_hat),
        )

    def out_of_range(self) -> int:
        """How many coefficients lie outside [0, q)."""
        return sum(1 for p in (*self.a_hat, *self.t1_hat) for c in p if not 0 <= c < Q)


def independent(parameter_set: str, pk: bytes) -> KeyData:
    """dilithium-py's tr, A_hat and t1_hat for `pk` (raises ValueError for a key of the wrong length)."""
    s = SETS[parameter_set]
    k, ell = DIMS[parameter_set]
    rho, t1 = s._unpack_pk(pk)  # noqa: SLF001 - the library's own pkDecode
    a = s._expand_matrix_from_seed(rho)  # noqa: SLF001 - the library's own ExpandA
    t1_hat = t1.scale(1 << D).to_ntt()
    tr = s._h(pk, 64)  # noqa: SLF001 - H = SHAKE256
    a_polys = tuple(tuple(int(c) % Q for c in a._data[i][j].coeffs) for i in range(k) for j in range(ell))  # noqa: SLF001
    rows = t1_hat._data  # noqa: SLF001 - a vector is one row (1 x k) or one column (k x 1) of the library's matrix
    t_list = rows[0] if len(rows) == 1 else [r[0] for r in rows]
    if len(t_list) != k:
        raise ValueError(f"t1 has {len(t_list)} polynomials, expected {k}")
    t_polys = tuple(tuple(int(c) % Q for c in p.coeffs) for p in t_list)
    return KeyData(tr, a_polys, t_polys)


def decode_zknox(parameter_set: str, blob: bytes) -> KeyData:
    k, ell = DIMS[parameter_set]
    n_polys = k * ell + k
    if len(blob) != n_polys * 1056 + 96:
        raise ValueError(f"ZKNOX key of {len(blob)} bytes for {parameter_set}")
    polys = []
    for f in range(n_polys):
        base = f * 1056
        if int.from_bytes(blob[base : base + 32], "big") != 32:
            raise ValueError(f"polynomial {f}: length word is not 32")
        coeffs: list[int] = []
        for m in range(32):
            w = int.from_bytes(blob[base + 32 + 32 * m : base + 64 + 32 * m], "big")
            coeffs.extend((w >> (32 * fld)) & 0xFFFFFFFF for fld in range(8))
        polys.append(tuple(coeffs))
    tail = n_polys * 1056
    if int.from_bytes(blob[tail : tail + 32], "big") != 64:
        raise ValueError("tr length word is not 64")
    return KeyData(bytes(blob[tail + 32 : tail + 96]), tuple(polys[: k * ell]), tuple(polys[k * ell :]))


def decode_skale(parameter_set: str, blob: bytes, byteorder: str) -> KeyData:
    k, ell = DIMS[parameter_set]
    if len(blob) != 64 + (k * ell + k) * 768:
        raise ValueError(f"SKALE blob of {len(blob)} bytes for {parameter_set}")
    polys = []
    for f in range(k * ell + k):
        base = 64 + f * 768
        polys.append(tuple(int.from_bytes(blob[base + 3 * n : base + 3 * n + 3], byteorder) for n in range(256)))  # type: ignore[arg-type]
    return KeyData(bytes(blob[:64]), tuple(polys[: k * ell]), tuple(polys[k * ell :]))


def compare(a: KeyData, b: KeyData) -> dict[str, int | bool]:
    """Coefficient-level comparison; counts of differing polynomials per component."""
    return {
        "trEqual": a.tr == b.tr,
        "aHatPolysDiffering": sum(1 for x, y in zip(a.a_hat, b.a_hat, strict=True) if x != y),
        "t1HatPolysDiffering": sum(1 for x, y in zip(a.t1_hat, b.t1_hat, strict=True) if x != y),
        "equal": a == b,
    }
