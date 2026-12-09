"""Number-theory helpers used across rsakit's attacks.

Everything here is pure standard library. The functions operate on Python's
arbitrary-precision ``int`` and raise :class:`ValueError` on inputs that make
no sense (negative roots, non-invertible values, ...).
"""

from __future__ import annotations

from math import gcd, isqrt
from typing import Iterator, List, Sequence, Tuple

__all__ = [
    "egcd",
    "modinv",
    "crt",
    "iroot",
    "is_perfect_square",
    "continued_fraction",
    "convergents",
    "lcm",
]


def egcd(a: int, b: int) -> Tuple[int, int, int]:
    """Extended Euclidean algorithm.

    Returns ``(g, x, y)`` such that ``a * x + b * y == g`` where ``g == gcd(a, b)``.
    """
    old_r, r = a, b
    old_s, s = 1, 0
    old_t, t = 0, 1
    while r:
        q = old_r // r
        old_r, r = r, old_r - q * r
        old_s, s = s, old_s - q * s
        old_t, t = t, old_t - q * t
    return old_r, old_s, old_t


def modinv(a: int, m: int) -> int:
    """Modular inverse of ``a`` modulo ``m``.

    Raises :class:`ValueError` when ``a`` is not invertible modulo ``m``
    (i.e. ``gcd(a, m) != 1``).
    """
    if m <= 0:
        raise ValueError("modulus must be positive")
    g, x, _ = egcd(a % m, m)
    if g != 1:
        raise ValueError(f"{a} is not invertible modulo {m}")
    return x % m


def crt(remainders: Sequence[int], moduli: Sequence[int]) -> Tuple[int, int]:
    """Chinese Remainder Theorem for pairwise-coprime moduli.

    Finds the smallest non-negative ``x`` with ``x ≡ r_i (mod m_i)`` for every
    pair, and returns ``(x, M)`` where ``M`` is the product of the moduli.

    Raises :class:`ValueError` if the moduli are not pairwise coprime.
    """
    if len(remainders) != len(moduli):
        raise ValueError("remainders and moduli must have the same length")
    x, m = 0, 1
    for r, mi in zip(remainders, moduli):
        # Combine current solution (x mod m) with (r mod mi).
        if gcd(m, mi) != 1:
            raise ValueError("moduli must be pairwise coprime")
        # x_new = x + m * t  where t ≡ (r - x) * m^{-1} (mod mi)
        t = ((r - x) * pow(m, -1, mi)) % mi
        x = x + m * t
        m *= mi
    return x % m, m


def iroot(k: int, n: int) -> int:
    """Integer k-th root: the largest ``x`` with ``x ** k <= n``.

    Equivalent to ``floor(n ** (1/k))`` but exact for arbitrary-precision ints.
    Raises :class:`ValueError` for ``k < 1`` or ``n < 0``.
    """
    if k < 1:
        raise ValueError("k must be >= 1")
    if n < 0:
        raise ValueError("n must be non-negative")
    if n < 2:
        return n
    if k == 1:
        return n
    if k == 2:
        return isqrt(n)
    if k >= n.bit_length():
        # 2**k > n for n >= 2, so the only possible k-th root is 1. Without this
        # guard a huge exponent (e.g. a Wiener key's public e) would make the
        # binary search compute an astronomically large intermediate power.
        return 1
    # Exponential upper bound, then binary search.
    hi = 1 << ((n.bit_length() + k - 1) // k)
    while hi ** k <= n:
        hi *= 2
    lo, hi = hi // 2, hi
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if mid ** k <= n:
            lo = mid
        else:
            hi = mid - 1
    return lo


def is_perfect_square(n: int) -> bool:
    """True when ``n`` is a perfect square."""
    if n < 0:
        return False
    r = isqrt(n)
    return r * r == n


def continued_fraction(num: int, den: int) -> List[int]:
    """Continued-fraction expansion of ``num / den`` as a list of quotients.

    For ``e / n`` this is the input Wiener's attack relies on.
    """
    if den == 0:
        raise ValueError("denominator must be non-zero")
    cf: List[int] = []
    while den:
        q, r = divmod(num, den)
        cf.append(q)
        num, den = den, r
    return cf


def convergents(cf: Sequence[int]) -> Iterator[Tuple[int, int]]:
    """Yield ``(numerator, denominator)`` convergents of a continued fraction.

    Given the quotient list ``[a0, a1, ...]`` from :func:`continued_fraction`,
    yields each convergent ``p_i / q_i`` using the standard recurrence.
    """
    h_prev, h = 0, 1  # h_{-2}, h_{-1}
    k_prev, k = 1, 0  # k_{-2}, k_{-1}
    for a in cf:
        h_prev, h = h, a * h + h_prev
        k_prev, k = k, a * k + k_prev
        yield h, k


def lcm(a: int, b: int) -> int:
    """Least common multiple (gcd-aware, avoids overflow on huge ints)."""
    if a == 0 or b == 0:
        return 0
    return a // gcd(a, b) * b