"""Tests for the number-theory helpers in rsakit._numtheory."""

from __future__ import annotations

import pytest

from rsakit._numtheory import (
    continued_fraction,
    convergents,
    crt,
    egcd,
    iroot,
    is_perfect_square,
    lcm,
    modinv,
)


# ---------------------------------------------------------------------------
# egcd / modinv
# ---------------------------------------------------------------------------


def test_egcd_identity():
    g, x, y = egcd(240, 46)
    assert g == 2
    assert 240 * x + 46 * y == g


def test_egcd_coprime():
    g, x, y = egcd(3, 7)
    assert g == 1
    assert 3 * x + 7 * y == 1


def test_modinv_basic():
    assert modinv(3, 7) == 5
    assert (3 * modinv(3, 7)) % 7 == 1


def test_modinv_inverse_property():
    for a, m in [(7, 26), (11, 240), (5, 26)]:
        assert (a * modinv(a, m)) % m == 1


def test_modinv_not_invertible():
    with pytest.raises(ValueError):
        modinv(2, 4)


# ---------------------------------------------------------------------------
# CRT
# ---------------------------------------------------------------------------


def test_crt_classic():
    # x ≡ 2 (mod 3), 3 (mod 5), 2 (mod 7)  ->  x = 23, M = 105
    x, M = crt([2, 3, 2], [3, 5, 7])
    assert M == 105
    assert x == 23
    assert x % 3 == 2 and x % 5 == 3 and x % 7 == 2


def test_crt_not_coprime():
    with pytest.raises(ValueError):
        crt([1, 1], [2, 4])


def test_crt_length_mismatch():
    with pytest.raises(ValueError):
        crt([1, 2], [3])


# ---------------------------------------------------------------------------
# Integer roots
# ---------------------------------------------------------------------------


def test_iroot_exact():
    assert iroot(2, 16) == 4
    assert iroot(3, 27) == 3
    assert iroot(2, 1) == 1
    assert iroot(1, 5) == 5  # first root of 5 is 5


def test_iroot_floor():
    assert iroot(2, 24) == 4  # floor(sqrt(24))
    assert iroot(3, 26) == 2  # 2^3=8 <= 26 < 27=3^3
    assert iroot(2, 2) == 1
    assert iroot(2, 0) == 0


def test_iroot_property():
    # For random bases/exponents, iroot(k, n)**k <= n < (iroot+1)**k
    cases = [(2, 10**30), (3, 10**30), (5, 2**200), (7, 123456789)]
    for k, n in cases:
        r = iroot(k, n)
        assert r ** k <= n < (r + 1) ** k


def test_iroot_invalid():
    with pytest.raises(ValueError):
        iroot(0, 10)
    with pytest.raises(ValueError):
        iroot(2, -1)


def test_is_perfect_square():
    assert is_perfect_square(0)
    assert is_perfect_square(16)
    assert is_perfect_square(1)
    assert not is_perfect_square(15)
    assert not is_perfect_square(-1)


# ---------------------------------------------------------------------------
# Continued fractions (Wiener's engine)
# ---------------------------------------------------------------------------


def test_continued_fraction():
    # 355/113 = [3; 7, 16]
    assert continued_fraction(355, 113) == [3, 7, 16]


def test_convergents():
    cf = continued_fraction(355, 113)
    assert list(convergents(cf)) == [(3, 1), (22, 7), (355, 113)]


def test_convergents_reconstruct():
    # The last convergent of e/n must reproduce e/n.
    e, n = 17, 41
    convs = list(convergents(continued_fraction(e, n)))
    num, den = convs[-1]
    assert num == e and den == n


def test_lcm():
    assert lcm(4, 6) == 12
    assert lcm(3, 5) == 15
    assert lcm(0, 5) == 0