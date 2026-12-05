"""Key admission 01: public-key encodings, coefficient statistics and the exact analysis of documented
coefficient-count admission filters.

Every expected value is derived by hand from FIPS 204 (Tables 1 and 2, Algorithms 22, 23 and 35), never by
the code under test.
"""

from __future__ import annotations

import hashlib
from fractions import Fraction

from walletwall_quantum.cv import keyadmission as ka

Q = 8380417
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


def test_centred_value_of_t1_times_2_to_the_d() -> None:
    # v * 8192 mod q, centred into (-(q-1)/2, (q-1)/2]; (q-1)/2 = 4190208.
    want = {0: 0, 1: 8192, 31: 253952, 32: 262144, 511: 4186112, 512: -4186113, 991: -262145, 992: -253953, 1022: -8193, 1023: -1}
    assert {v: ka.centred(v) for v in want} == want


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


# ---------------------------------------------------------------- coefficient statistics and count floors


def test_large_coefficient_window_per_parameter_set() -> None:
    # abs(centred(v)) > gamma2: 44 has gamma2 = 95232 (11 * 8192 = 90112 <= it < 98304 = 12 * 8192);
    # 65 and 87 have 261888 (31 * 8192 = 253952 <= it < 262144 = 32 * 8192); the upper end mirrors (+1 offset).
    assert ka.large_window("ML-DSA-44") == (12, 1011)
    assert ka.large_window("ML-DSA-65") == (32, 991)
    assert ka.large_window("ML-DSA-87") == (32, 991)


def test_window_counts_include_both_bounds() -> None:
    rows = rows_of("ML-DSA-65", 0)
    rows[0][:7] = [31, 32, 991, 992, 0, 1023, 512]
    assert ka.window_counts(rows, 32, 991) == [3, 0, 0, 0, 0, 0]


def test_published_count_rule_thresholds() -> None:
    # "At least K*N/4 coefficients with abs(2^d t1 mod+- q) > gamma2": 4*256/4, 6*256/4, 8*256/4.
    assert {n: ka.published_count_rule(n) for n in NAMES} == {
        "ML-DSA-44": ka.CountRule(low=12, high=1011, total_min=256),
        "ML-DSA-65": ka.CountRule(low=32, high=991, total_min=384),
        "ML-DSA-87": ka.CountRule(low=32, high=991, total_min=512),
    }


def test_count_rule_decisions_at_the_threshold() -> None:
    rule = ka.published_count_rule("ML-DSA-65")
    assert rule.admits(rows_of("ML-DSA-65", 700))  # every coefficient inside [32, 991]
    assert not rule.admits(rows_of("ML-DSA-65", 0))
    assert not rule.admits(rows_of("ML-DSA-65", 1023))

    def rows_with(total: int) -> list[list[int]]:
        flat = [700] * total + [0] * (6 * 256 - total)
        return [flat[i * 256 : (i + 1) * 256] for i in range(6)]

    assert not rule.admits(rows_with(383))
    assert rule.admits(rows_with(384))
    # The rule counts in total, not per polynomial: 384 inside one polynomial and a half suffice.
    assert rule.admits([[700] * 256, [700] * 128 + [0] * 128, *([[0] * 256] * 4)])


def test_window_probability_when_t_is_uniform_modulo_q() -> None:
    # t1 = 0 takes t in [0, 4096] (4097 values), t1 = 1023 takes [q - 4096, q - 1] (4096), every other value 8192.
    assert ka.window_probability(32, 991) == Fraction(960 * 8192, Q)
    assert ka.window_probability(0, 0) == Fraction(4097, Q)
    assert ka.window_probability(1023, 1023) == Fraction(4096, Q)
    assert ka.window_probability(0, 1023) == 1


def test_binomial_lower_tail_is_exact() -> None:
    assert ka.binomial_below(3, Fraction(1, 2), 2) == Fraction(1, 2)  # (1 + 3) / 8
    assert ka.binomial_below(4, Fraction(1, 3), 0) == 0
    assert ka.binomial_below(2, Fraction(1, 3), 3) == 1
    assert ka.binomial_below(2, Fraction(1, 3), 1) == Fraction(4, 9)
    assert ka.binomial_below(4, Fraction(1, 2), 3) == Fraction(11, 16)  # (1 + 4 + 6) / 16
    try:
        ka.binomial_below(2, Fraction(3, 2), 1)
    except ValueError:
        return
    raise AssertionError("a probability above 1 was accepted")


def test_count_rule_refusal_matches_the_binomial_tail() -> None:
    # 1536 coefficients, each inside [32, 991] with probability 960 * 8192 / q; refused below 384.
    p = Fraction(960 * 8192, Q)
    assert ka.count_rule_refusal("ML-DSA-65") == ka.binomial_below(1536, p, 384)
    # The tail is far below any practical concern (honest keys hold about 94 percent large coefficients).
    assert float(ka.log2_text(ka.count_rule_refusal("ML-DSA-65"))) < -1000


def test_log2_of_a_small_fraction() -> None:
    assert ka.log2_text(Fraction(1, 1 << 70)) == "-70.000"
    assert ka.log2_text(Fraction(3, 1 << 10)) == "-8.415"  # log2(3) - 10
    assert ka.log2_text(Fraction(0)) == "-inf"
