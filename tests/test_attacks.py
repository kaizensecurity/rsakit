"""Tests for each RSA attack in rsakit.attacks, against generated weak keys."""

from __future__ import annotations

import pytest

from rsakit import (
    AttackError,
    batch_gcd,
    common_modulus,
    decrypt_crt,
    decrypt_with_factors,
    factor_from_dp,
    factor_from_d,
    factor_from_phi,
    fermat,
    hastad,
    perfect_power,
    pollard_pm1,
    pollard_rho,
    textbook,
    wiener,
)


# ---------------------------------------------------------------------------
# decrypt_with_factors
# ---------------------------------------------------------------------------


def test_decrypt_with_factors(make_normal_key):
    k = make_normal_key(seed=1)
    assert decrypt_with_factors(k.c, k.e, k.p, k.q) == k.m


# ---------------------------------------------------------------------------
# decrypt_crt (leaked CRT parameters)
# ---------------------------------------------------------------------------


def test_decrypt_crt(make_normal_key):
    k = make_normal_key(seed=1)
    dp = k.d % (k.p - 1)
    dq = k.d % (k.q - 1)
    assert decrypt_crt(k.c, dp, dq, k.p, k.q) == k.m


def test_decrypt_crt_bad_prime(make_normal_key):
    k = make_normal_key(seed=1)
    with pytest.raises(AttackError):
        decrypt_crt(k.c, k.d % (k.p - 1), k.d % (k.q - 1), 1, k.q)


def test_decrypt_crt_zero_exponent(make_normal_key):
    k = make_normal_key(seed=1)
    with pytest.raises(AttackError):
        decrypt_crt(k.c, 0, k.d % (k.q - 1), k.p, k.q)


# ---------------------------------------------------------------------------
# General-purpose factorization
# ---------------------------------------------------------------------------


def test_pollard_rho_small_factor(make_rho_key):
    k = make_rho_key(seed=1)
    pq = pollard_rho(k.n)
    assert pq is not None
    assert sorted(pq) == sorted((k.p, k.q))


def test_pollard_rho_even(make_rho_key):
    k = make_rho_key(seed=1)
    assert pollard_rho(k.n * 2) == (2, k.n)


def test_pollard_rho_prime_input(make_rho_key):
    k = make_rho_key(seed=1)
    assert pollard_rho(k.p, max_iterations=1000) is None


def test_pollard_rho_budget_exhausted(make_normal_key):
    k = make_normal_key(seed=1)
    assert pollard_rho(k.n, max_iterations=1000) is None


def test_perfect_power_square(make_prime_power):
    k = make_prime_power(exp=2, seed=1)
    assert perfect_power(k.n) == (k.p, 2)


def test_perfect_power_cube(make_prime_power):
    k = make_prime_power(exp=3, seed=2)
    assert perfect_power(k.n) == (k.p, 3)


def test_perfect_power_none(make_normal_key):
    k = make_normal_key(seed=1)
    assert perfect_power(k.n) is None


# ---------------------------------------------------------------------------
# Leaked-material factorization
# ---------------------------------------------------------------------------


def test_factor_from_phi(make_normal_key):
    k = make_normal_key(seed=1)
    pq = factor_from_phi(k.n, k.phi)
    assert pq is not None
    assert sorted(pq) == sorted((k.p, k.q))


def test_factor_from_d(make_normal_key):
    k = make_normal_key(seed=1)
    pq = factor_from_d(k.e, k.d, k.n)
    assert pq is not None
    assert sorted(pq) == sorted((k.p, k.q))


def test_factor_from_dp(make_normal_key):
    k = make_normal_key(seed=1)
    dp = k.d % (k.p - 1)
    pq = factor_from_dp(k.e, dp, k.n)
    assert pq is not None
    assert sorted(pq) == sorted((k.p, k.q))


def test_factor_from_d_rejects_huge_e(make_normal_key):
    k = make_normal_key(seed=1)
    with pytest.raises(AttackError):
        factor_from_d(2**32 + 1, k.d, k.n, max_k=1000)


# ---------------------------------------------------------------------------
# Textbook RSA
# ---------------------------------------------------------------------------


def test_textbook(make_textbook):
    d = make_textbook(e=3, seed=1)
    assert textbook(d.c, d.e) == d.m


def test_textbook_higher_exponent(make_textbook):
    d = make_textbook(e=5, seed=2)
    assert textbook(d.c, d.e) == d.m


def test_textbook_not_a_power(make_textbook):
    d = make_textbook(e=3, seed=1)
    assert textbook(d.c + 1, d.e) is None


def test_textbook_bad_exponent(make_textbook):
    d = make_textbook(e=3, seed=1)
    with pytest.raises(AttackError):
        textbook(d.c, 0)


def test_textbook_large_exponent_does_not_blow_up():
    # Regression: a huge exponent (like a Wiener key's public e) must not make
    # iroot compute an astronomically large intermediate power.
    c = 2**512 + 12345
    assert textbook(c, 2**200) is None


# ---------------------------------------------------------------------------
# Wiener
# ---------------------------------------------------------------------------


def test_wiener_recovers_factors(make_wiener_key):
    k = make_wiener_key(seed=1)
    pq = wiener(k.e, k.n)
    assert pq is not None
    p, q = sorted(pq)
    assert p * q == k.n


def test_wiener_decrypts(make_wiener_key):
    k = make_wiener_key(seed=1)
    p, q = wiener(k.e, k.n)
    assert decrypt_with_factors(k.c, k.e, p, q) == k.m


def test_wiener_multiple_seeds(make_wiener_key):
    for seed in (1, 2, 3):
        k = make_wiener_key(seed=seed)
        pq = wiener(k.e, k.n)
        assert pq is not None, f"wiener failed for seed {seed}"
        assert sorted(pq)[0] * sorted(pq)[1] == k.n


def test_wiener_small_modulus():
    assert wiener(3, 1) is None


# ---------------------------------------------------------------------------
# Fermat
# ---------------------------------------------------------------------------


def test_fermat_recovers_factors(make_fermat_key):
    k = make_fermat_key(seed=1)
    pq = fermat(k.n)
    assert pq is not None
    p, q = sorted(pq)
    assert p * q == k.n


def test_fermat_decrypts(make_fermat_key):
    k = make_fermat_key(seed=1)
    p, q = fermat(k.n)
    assert decrypt_with_factors(k.c, k.e, p, q) == k.m


def test_fermat_gives_up_on_distant_primes(make_normal_key):
    # Random primes are far apart; Fermat must not "find" anything quickly.
    k = make_normal_key(seed=1)
    assert fermat(k.n, max_iterations=2000) is None


# ---------------------------------------------------------------------------
# Pollard p-1
# ---------------------------------------------------------------------------


def test_pollard_recovers_factors(make_pollard_key):
    k = make_pollard_key(seed=1)
    pq = pollard_pm1(k.n, bound=1000)
    assert pq is not None
    p, q = sorted(pq)
    assert p * q == k.n


def test_pollard_decrypts(make_pollard_key):
    k = make_pollard_key(seed=1)
    p, q = pollard_pm1(k.n, bound=1000)
    assert decrypt_with_factors(k.c, k.e, p, q) == k.m


def test_pollard_finds_smooth_factor(make_pollard_key):
    k = make_pollard_key(seed=1)
    p, q = pollard_pm1(k.n, bound=1000)
    # The smooth-prime factor is the small one.
    assert min(p, q) == k.p


# ---------------------------------------------------------------------------
# Common modulus
# ---------------------------------------------------------------------------


def test_common_modulus(make_common_modulus):
    d = make_common_modulus(seed=1)
    assert common_modulus(d.n, d.e1, d.e2, d.c1, d.c2) == d.m


def test_common_modulus_not_coprime(make_common_modulus):
    d = make_common_modulus(seed=1)
    e1, e2 = 3, 6  # gcd = 3
    c1 = pow(d.m, e1, d.n)
    c2 = pow(d.m, e2, d.n)
    assert common_modulus(d.n, e1, e2, c1, c2) is None


# ---------------------------------------------------------------------------
# Håstad broadcast
# ---------------------------------------------------------------------------


def test_hastad(make_hastad):
    d = make_hastad(e=3, seed=1)
    assert hastad(d.cs, d.e, d.ns) == d.m


def test_hastad_e5(make_hastad):
    d = make_hastad(e=5, seed=2)
    assert hastad(d.cs, d.e, d.ns) == d.m


def test_hastad_too_few_ciphertexts(make_hastad):
    d = make_hastad(e=3, seed=1)
    assert hastad(d.cs[:2], d.e, d.ns[:2]) is None


def test_hastad_length_mismatch():
    with pytest.raises(AttackError):
        hastad([1, 2, 3], 3, [1, 2])


# ---------------------------------------------------------------------------
# Batch GCD
# ---------------------------------------------------------------------------


def test_batch_gcd(make_shared_gcd):
    d = make_shared_gcd(seed=1)
    assert batch_gcd([d.n1, d.n2]) == d.p


def test_batch_gcd_none(make_normal_key):
    k1 = make_normal_key(seed=1)
    k2 = make_normal_key(seed=2)
    assert batch_gcd([k1.n, k2.n]) is None