"""Auto-solver: try the available attacks in order and recover the plaintext.

:func:`solve` is the one-call entry point for the common CTF situation where you
have a modulus ``n``, public exponent ``e``, and ciphertext ``c`` and just want
the message. It tries textbook RSA, any leaked private material (``d``, ``phi``,
``dp``), prime-power moduli, then factors ``n`` with Wiener, Fermat, Pollard
p-1, and Pollard rho, decrypting with whichever succeeds.
"""

from __future__ import annotations

from typing import Optional, Tuple

from ._numtheory import modinv
from .attacks import (
    AttackError,
    decrypt_with_factors,
    factor_from_dp,
    factor_from_d,
    factor_from_phi,
    fermat,
    perfect_power,
    pollard_pm1,
    pollard_rho,
    textbook,
    wiener,
)

__all__ = ["solve", "factor", "int_to_bytes", "int_to_text"]


def factor(
    n: int,
    e: Optional[int] = None,
    *,
    pollard_bound: int = 10_000,
    fermat_iterations: int = 100_000,
    rho_iterations: int = 1_000_000,
    phi: Optional[int] = None,
    d: Optional[int] = None,
    dp: Optional[int] = None,
) -> Optional[Tuple[int, int, str]]:
    """Try to factor ``n`` with the available methods.

    Returns ``(p, q, method)`` for the first method that succeeds, or ``None``.
    ``method`` is one of ``"phi_leak"``, ``"d_leak"``, ``"dp_leak"``,
    ``"wiener"``, ``"fermat"``, ``"pollard_pm1"``, ``"rho"``. Leaked material
    (``phi``, ``d``, ``dp``) is tried first; Wiener only when ``e`` is given.
    Prime-power moduli (``n = p**k``) are not a ``(p, q)`` pair — use
    :func:`~rsakit.attacks.perfect_power` or :func:`solve` for those.
    """
    if phi is not None:
        pq = factor_from_phi(n, phi)
        if pq is not None:
            return (pq[0], pq[1], "phi_leak")
    if d is not None:
        if e is None:
            raise AttackError("e is required to factor from a leaked d")
        pq = factor_from_d(e, d, n)
        if pq is not None:
            return (pq[0], pq[1], "d_leak")
    if dp is not None:
        if e is None:
            raise AttackError("e is required to factor from a leaked dp")
        pq = factor_from_dp(e, dp, n)
        if pq is not None:
            return (pq[0], pq[1], "dp_leak")
    if e is not None:
        pq = wiener(e, n)
        if pq is not None:
            return (pq[0], pq[1], "wiener")
    pq = fermat(n, max_iterations=fermat_iterations)
    if pq is not None:
        return (pq[0], pq[1], "fermat")
    pq = pollard_pm1(n, bound=pollard_bound)
    if pq is not None:
        return (pq[0], pq[1], "pollard_pm1")
    pq = pollard_rho(n, max_iterations=rho_iterations)
    if pq is not None:
        return (pq[0], pq[1], "rho")
    return None


def solve(
    n: int,
    e: int,
    c: int,
    *,
    pollard_bound: int = 10_000,
    fermat_iterations: int = 100_000,
    rho_iterations: int = 1_000_000,
    phi: Optional[int] = None,
    d: Optional[int] = None,
    dp: Optional[int] = None,
) -> int:
    """Recover the plaintext ``m`` from ``n``, ``e``, ``c``.

    Tries textbook RSA (unreduced message), leaked private material (``d``
    decrypts directly, ``phi`` by inversion, ``dp`` by factoring first),
    prime-power moduli (``n = r**k``, result verified), then the general
    factorization chain. Raises :class:`~rsakit.attacks.AttackError` when no
    attack succeeds.
    """
    m = textbook(c, e)
    if m is not None:
        return m
    if d is not None:
        return pow(c, d, n)
    if phi is not None:
        try:
            d_leak = modinv(e, phi)
        except ValueError as exc:
            raise AttackError(f"e is not invertible modulo phi: {exc}") from exc
        return pow(c, d_leak, n)
    if dp is not None:
        pq = factor_from_dp(e, dp, n)
        if pq is not None:
            return decrypt_with_factors(c, e, pq[0], pq[1])
    # Prime-power modulus: n = r**k -> phi = r**(k-1) * (r-1). Verify before
    # trusting it, since a composite base would give the wrong phi.
    pp = perfect_power(n)
    if pp is not None:
        r, k = pp
        phi_pp = r ** (k - 1) * (r - 1)
        try:
            d_pp = modinv(e, phi_pp)
        except ValueError:
            d_pp = None
        if d_pp is not None:
            m = pow(c, d_pp, n)
            if pow(m, e, n) == c:
                return m
    result = factor(
        n,
        e,
        pollard_bound=pollard_bound,
        fermat_iterations=fermat_iterations,
        rho_iterations=rho_iterations,
    )
    if result is None:
        raise AttackError("no implemented attack recovered the plaintext")
    p, q, _method = result
    return decrypt_with_factors(c, e, p, q)


def int_to_bytes(m: int) -> bytes:
    """Big-endian bytes of a non-negative integer (the usual CTF encoding)."""
    if m < 0:
        raise ValueError("cannot convert a negative integer to bytes")
    length = max(1, (m.bit_length() + 7) // 8)
    return m.to_bytes(length, "big")


def int_to_text(m: int) -> Optional[str]:
    """Best-effort UTF-8 decode of :func:`int_to_bytes`; ``None`` if not text."""
    try:
        return int_to_bytes(m).decode("utf-8")
    except UnicodeDecodeError:
        return None