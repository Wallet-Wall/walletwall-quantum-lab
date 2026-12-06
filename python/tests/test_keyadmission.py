"""Key admission 01: the ML-DSA parameter table and the public-key encodings.

Every expected value is derived by hand from FIPS 204 (Tables 1 and 2, Algorithms 22 and 23), never by the
code under test.
"""

from __future__ import annotations

import hashlib

from walletwall_quantum.cv import keyadmission as ka

NAMES = ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87")  # literal, so an empty parameter table cannot make a test vacuous
K = {"ML-DSA-44": 4, "ML-DSA-65": 6, "ML-DSA-87": 8}
RHO = bytes(range(32))


def rows_of(param: str, value: int) -> list[list[int]]:
    return [[value] * 256 for _ in range(K[param])]


# ---------------------------------------------------------------- parameters and encodings


def test_parameters_follow_fips_204_tables_1_and_2() -> None:
    # (k, l, eta, tau, gamma1, gamma2, omega, c_tilde, pk, sk, signature bytes), typed from the standard.
    want = {
        "ML-DSA-44": (4, 4, 2, 39, 1 << 17, 95232, 80, 32, 1312, 2560, 2420),
        "ML-DSA-65": (6, 5, 4, 49, 1 << 19, 261888, 55, 48, 1952, 4032, 3309),
        "ML-DSA-87": (8, 7, 2, 60, 1 << 19, 261888, 75, 64, 2592, 4896, 4627),
    }
    for name, expected in want.items():
        p = ka.PARAMS[name]
        got = (p.k, p.ell, p.eta, p.tau, p.gamma1, p.gamma2, p.omega, p.ctilde_bytes, p.pk_bytes, p.sk_bytes, p.sig_bytes)
        assert got == expected


def test_public_key_encoding_of_hand_built_patterns() -> None:
    sizes = {"ML-DSA-44": 1312, "ML-DSA-65": 1952, "ML-DSA-87": 2592}
    for name in NAMES:
        k = K[name]
        assert ka.public_key(name, RHO, rows_of(name, 1023)) == RHO + b"\xff" * (320 * k)
        # 512 sets bit 9 of each ten-bit field: bits 9, 19, 29, 39 of every five-byte group.
        assert ka.public_key(name, RHO, rows_of(name, 512)) == RHO + bytes([0x00, 0x02, 0x08, 0x20, 0x80]) * (64 * k)
        one = rows_of(name, 0)
        one[0][1] = 1  # coefficient 1 of polynomial 0 occupies bits 10..19: bit 10 is byte 1, bit 2
        pk = ka.public_key(name, RHO, one)
        assert len(pk) == sizes[name]
        assert pk[32:35] == bytes([0x00, 0x04, 0x00]) and set(pk[35:]) == {0}


def test_public_key_decoding_returns_the_rows() -> None:
    pattern = [0, 1, 2, 31, 32, 511, 512, 513, 990, 991, 992, 1022, 1023]
    for name in NAMES:
        rows = [[pattern[(i * 7 + j) % len(pattern)] for j in range(256)] for i in range(K[name])]
        assert ka.t1_rows(name, ka.public_key(name, RHO, rows)) == rows


def test_every_byte_string_of_public_key_length_round_trips() -> None:
    # Algorithm 23 is total and Algorithm 22 inverts it: decoding then encoding returns the same bytes.
    sizes = {"ML-DSA-44": 1312, "ML-DSA-65": 1952, "ML-DSA-87": 2592}
    for name in NAMES:
        for i in range(4):
            b = hashlib.shake_256(b"test/round-trip/" + name.encode() + bytes([i])).digest(sizes[name])
            assert ka.public_key(name, b[:32], ka.t1_rows(name, b)) == b


def test_decoding_refuses_a_wrong_length() -> None:
    try:
        ka.t1_rows("ML-DSA-65", bytes(1951))
    except ValueError:
        return
    raise AssertionError("a 1951-byte ML-DSA-65 public key was decoded")
