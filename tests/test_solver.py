"""Tests for the auto-solver and encoding helpers in rsakit.solver."""

from __future__ import annotations

import pytest

from rsakit import AttackError, factor, int_to_bytes, int_to_text, solve


# ---------------------------------------------------------------------------
# solve() dispatches to the right attack
# ---------------------------------------------------------------------------


def test_solve_textbook(make_textbook):
    d = make_textbook(e=3, seed=1)
    # Textbook needs no real modulus; solve() checks it first.
    assert solve(d.c + 1, d.e, d.c) == d.m


def test_solve_wiener(make_wiener_key):
    k = make_wiener_key(seed=1)
    assert solve(k.n, k.e, k.c) == k.m


def test_solve_fermat(make_fermat_key):
    k = make_fermat_key(seed=1)
    assert solve(k.n, k.e, k.c) == k.m


def test_solve_pollard(make_pollard_key):
    k = make_pollard_key(seed=1)
    # Keep Fermat cheap; the smooth p-1 is the intended solve here.
    assert solve(k.n, k.e, k.c, fermat_iterations=1000) == k.m


def test_solve_raises_on_strong_key(make_normal_key):
    k = make_normal_key(seed=1)
    with pytest.raises(AttackError):
        solve(k.n, k.e, k.c, fermat_iterations=1000, pollard_bound=1000, rho_iterations=1000)


# ---------------------------------------------------------------------------
# factor()
# ---------------------------------------------------------------------------


def test_factor_wiener(make_wiener_key):
    k = make_wiener_key(seed=1)
    result = factor(k.n, k.e)
    assert result is not None
    p, q, method = result
    assert method == "wiener"
    assert p * q == k.n


def test_factor_fermat_without_exponent(make_fermat_key):
    k = make_fermat_key(seed=1)
    # No e supplied -> Wiener skipped, Fermat used.
    result = factor(k.n)
    assert result is not None
    p, q, method = result
    assert method == "fermat"
    assert p * q == k.n


def test_factor_returns_none(make_normal_key):
    k = make_normal_key(seed=1)
    assert factor(k.n, k.e, fermat_iterations=500, pollard_bound=500, rho_iterations=500) is None


def test_solve_prime_power(make_prime_power):
    k = make_prime_power(exp=2, seed=1)
    assert solve(k.n, k.e, k.c) == k.m


def test_solve_with_leaked_d(make_normal_key):
    k = make_normal_key(seed=1)
    assert solve(k.n, k.e, k.c, d=k.d) == k.m


def test_solve_with_leaked_phi(make_normal_key):
    k = make_normal_key(seed=1)
    assert solve(k.n, k.e, k.c, phi=k.phi) == k.m


def test_solve_with_leaked_dp(make_normal_key):
    k = make_normal_key(seed=1)
    dp = k.d % (k.p - 1)
    assert solve(k.n, k.e, k.c, dp=dp) == k.m


def test_factor_with_leaked_phi(make_normal_key):
    k = make_normal_key(seed=1)
    result = factor(k.n, phi=k.phi)
    assert result is not None
    p, q, method = result
    assert method == "phi_leak"
    assert p * q == k.n


def test_factor_rho_method(make_rho_key):
    k = make_rho_key(seed=1)
    result = factor(k.n, fermat_iterations=1000, pollard_bound=1000, rho_iterations=200_000)
    assert result is not None
    p, q, method = result
    assert method == "rho"
    assert p * q == k.n


# ---------------------------------------------------------------------------
# Encoding helpers
# ---------------------------------------------------------------------------


def test_int_to_bytes():
    assert int_to_bytes(0) == b"\x00"
    assert int_to_bytes(255) == b"\xff"
    assert int_to_bytes(256) == b"\x01\x00"


def test_int_to_bytes_negative():
    with pytest.raises(ValueError):
        int_to_bytes(-1)


def test_int_to_text():
    flag_int = int.from_bytes(b"flag{test}", "big")
    assert int_to_text(flag_int) == "flag{test}"


def test_int_to_text_non_text():
    # A large random integer is very unlikely to be valid UTF-8.
    assert int_to_text(2**511 + 1) is None