"""RSA attacks used in CTF challenges.

Every public function here is self-contained and returns either a recovered
plaintext ``int`` or a factorization ``(p, q)``. Attacks that cannot succeed on
the given input return ``None`` (or raise :class:`AttackError` for the ones with
a single obvious failure mode) so the auto-solver in :mod:`rsakit.solver` can
try them in sequence.

Attack catalogue
----------------
- :func:`textbook`        -- message was never reduced mod n (m**e < n).
- :func:`wiener`          -- private exponent d is small (< n**0.25 / 3).
- :func:`fermat`          -- primes p and q are close together.
- :func:`pollard_pm1`     -- p - 1 is smooth (all small prime factors).
- :func:`common_modulus`  -- same n and m under two coprime exponents.
- :func:`hastad`          -- same m, small e, broadcast across many moduli.
- :func:`batch_gcd`       -- several moduli that share a prime factor.
"""

from __future__ import annotations

from math import gcd, isqrt
from typing import List, Optional, Sequence, Tuple

from ._numtheory import convergents, continued_fraction, crt, egcd, iroot, modinv

__all__ = [
    "AttackError",
    "textbook",
    "wiener",
    "fermat",
    "pollard_pm1",
    "common_modulus",
    "hastad",
    "batch_gcd",
    "decrypt_with_factors",
    "decrypt_crt",
]


class AttackError(ValueError):
    """Raised when an attack is given input it cannot possibly work on."""


def decrypt_with_factors(c: int, e: int, p: int, q: int) -> int:
    """Decrypt ``c`` once the factorization ``n = p * q`` is known."""
    phi = (p - 1) * (q - 1)
    d = modinv(e, phi)
    return pow(c, d, p * q)


def decrypt_crt(c: int, dp: int, dq: int, p: int, q: int) -> int:
    """Decrypt using leaked CRT parameters ``dp = d mod (p-1)``, ``dq = d mod (q-1)``.

    The public exponent is not needed: because ``e * dp ≡ 1 (mod p-1)`` and
    ``e * dq ≡ 1 (mod q-1)``, ``c**dp mod p`` and ``c**dq mod q`` recover
    ``m mod p`` and ``m mod q``, and the Chinese Remainder Theorem recombines
    them into ``m`` (valid whenever ``m < p * q``). This is the standard solve
    when a challenge leaks the CRT parameters — or a private exponent given in
    CRT form — but not ``e``.

    Raises :class:`AttackError` for inputs that cannot possibly work (``p`` or
    ``q`` below 2, negative/zero exponents, or non-coprime moduli).
    """
    if p < 2 or q < 2:
        raise AttackError("p and q must be >= 2")
    if c < 0:
        raise AttackError("ciphertext must be non-negative")
    if dp < 1 or dq < 1:
        raise AttackError("dp and dq must be >= 1")
    m1 = pow(c, dp, p)
    m2 = pow(c, dq, q)
    try:
        m, _ = crt([m1, m2], [p, q])
    except ValueError as exc:
        raise AttackError(str(exc)) from exc
    return m


def textbook(c: int, e: int) -> Optional[int]:
    """Textbook RSA: the plaintext was never reduced modulo n.

    When ``m ** e < n`` the ciphertext is simply ``c == m ** e`` over the
    integers, so the plaintext is the exact integer e-th root of ``c``. This is
    the classic ``e = 3`` small-message CTF gotcha.

    Returns ``None`` when ``c`` is not a perfect e-th power.
    """
    if e < 1:
        raise AttackError("exponent must be >= 1")
    root = iroot(e, c)
    if root ** e == c:
        return root
    return None


def wiener(e: int, n: int) -> Optional[Tuple[int, int]]:
    """Wiener's attack: recover ``(p, q)`` when the private exponent ``d`` is small.

    Works when ``d < n ** 0.25 / 3``. Computes the continued-fraction expansion
    of ``e / n`` and tests each convergent ``k / d`` as a candidate private
    exponent; for the right one, ``phi = (e * d - 1) / k`` and ``p``, ``q`` fall
    out of the quadratic ``x**2 - (n - phi + 1) x + n == 0``.

    Returns ``None`` when no convergent yields a valid factorization.
    """
    if n < 3:
        return None
    for k, d in convergents(continued_fraction(e, n)):
        if k == 0:
            continue
        # ed - 1 must be a positive multiple of k for phi to be an integer.
        if (e * d - 1) <= 0 or (e * d - 1) % k != 0:
            continue
        phi = (e * d - 1) // k
        # p + q = n - phi + 1, p * q = n  ->  solve the quadratic.
        s = n - phi + 1
        disc = s * s - 4 * n
        if disc < 0:
            continue
        r = isqrt(disc)
        if r * r != disc:
            continue
        if (s + r) % 2 != 0:
            continue
        p, q = (s + r) // 2, (s - r) // 2
        if p > 1 and q > 1 and p * q == n:
            return p, q
    return None


def fermat(n: int, max_iterations: int = 1_000_000) -> Optional[Tuple[int, int]]:
    """Fermat factorization: split ``n = p * q`` when ``p`` and ``q`` are close.

    Starts at ``a = ceil(sqrt(n))`` and increments until ``a**2 - n`` is a
    perfect square ``b**2``; then ``p = a - b`` and ``q = a + b``. Efficient
    only while the primes are near ``sqrt(n)``.

    Returns ``None`` after ``max_iterations`` without a factorization.
    """
    if n < 3:
        return None
    a = isqrt(n)
    if a * a < n:
        a += 1
    for _ in range(max_iterations):
        b2 = a * a - n
        b = isqrt(b2)
        if b * b == b2:
            p, q = a - b, a + b
            if p > 1 and q > 1 and p * q == n:
                return p, q
            return None
        a += 1
    return None


def pollard_pm1(n: int, bound: int = 10_000) -> Optional[Tuple[int, int]]:
    """Pollard's p-1 factorization: split ``n`` when ``p - 1`` is ``bound``-smooth.

    Repeatedly raises a base ``a`` to the power ``2, 3, ..., bound`` (so the
    exponent accumulates a multiple of every small number) and checks
    ``gcd(a - 1, n)``. When ``p - 1`` divides the accumulated exponent, the gcd
    reveals the factor ``p``.

    Returns ``None`` when no factor is found within the bound.
    """
    if n < 4:
        return None
    a = 2
    for j in range(2, bound + 1):
        a = pow(a, j, n)
        g = gcd(a - 1, n)
        if g == n:
            # Overshot; retrying with a different base sometimes helps, but for
            # a CTF tool a clean None keeps the solver moving.
            return None
        if g > 1:
            other = n // g
            return (min(g, other), max(g, other))
    return None


def common_modulus(n: int, e1: int, e2: int, c1: int, c2: int) -> Optional[int]:
    """Common-modulus attack: same ``n`` and ``m`` under two coprime exponents.

    When ``gcd(e1, e2) == 1`` there exist integers ``s``, ``t`` with
    ``s * e1 + t * e2 == 1``. Then ``m == c1**s * c2**t (mod n)``, where a
    negative exponent means taking a modular inverse.

    Returns ``None`` when the exponents are not coprime.
    """
    g, s, t = egcd(e1, e2)
    if g != 1:
        return None
    if s < 0:
        s = -s
        c1 = modinv(c1, n)
    elif t < 0:
        t = -t
        c2 = modinv(c2, n)
    return (pow(c1, s, n) * pow(c2, t, n)) % n


def hastad(cs: Sequence[int], e: int, ns: Sequence[int]) -> Optional[int]:
    """Håstad broadcast attack: same ``m``, small ``e``, many moduli.

    Given ``c_i == m**e (mod n_i)`` for at least ``e`` pairwise-coprime moduli,
    the CRT reconstructs ``M ≡ c_i (mod n_i)``. When ``m**e < prod(n_i)`` (the
    usual CTF case with a short message), ``M == m**e`` over the integers and
    the plaintext is the exact e-th root.

    Returns ``None`` when there are too few ciphertexts or the root is not exact.
    """
    if len(cs) != len(ns):
        raise AttackError("cs and ns must have the same length")
    if e < 1:
        raise AttackError("exponent must be >= 1")
    if len(cs) < e:
        return None
    try:
        m_prod, _ = crt(list(cs), list(ns))
    except ValueError:
        return None
    root = iroot(e, m_prod)
    if root ** e == m_prod:
        return root
    return None


def batch_gcd(ns: Sequence[int]) -> Optional[int]:
    """Find a prime factor shared between any two moduli (batch GCD).

    When several RSA moduli are generated with a overlapping prime pool, two of
    them share a factor. A pairwise ``gcd`` exposes it, letting you fully factor
    both moduli. Returns the shared factor, or ``None`` if none is found.
    """
    for i in range(len(ns)):
        for j in range(i + 1, len(ns)):
            g = gcd(ns[i], ns[j])
            if 1 < g < min(ns[i], ns[j]):
                return g
    return None