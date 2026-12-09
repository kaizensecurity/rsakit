"""Auto-solver: try the single-key attacks in order and recover the plaintext.

:func:`solve` is the one-call entry point for the common CTF situation where you
have a modulus ``n``, public exponent ``e``, and ciphertext ``c`` and just want
the message. It tries textbook RSA first, then factors ``n`` with Wiener, Fermat,
and Pollard p-1, decrypting with whichever succeeds.
"""

from __future__ import annotations

from typing import Optional, Tuple

from .attacks import (
    AttackError,
    decrypt_with_factors,
    fermat,
    pollard_pm1,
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
) -> Optional[Tuple[int, int, str]]:
    """Try to factor ``n`` with the available methods.

    Returns ``(p, q, method)`` for the first method that succeeds, or ``None``.
    ``method`` is one of ``"wiener"``, ``"fermat"``, ``"pollard_pm1"``. Wiener is
    only attempted when the public exponent ``e`` is provided.
    """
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
    return None


def solve(
    n: int,
    e: int,
    c: int,
    *,
    pollard_bound: int = 10_000,
    fermat_iterations: int = 100_000,
) -> int:
    """Recover the plaintext ``m`` from ``n``, ``e``, ``c``.

    Tries textbook RSA (unreduced message), then factors ``n`` and decrypts.
    Raises :class:`~rsakit.attacks.AttackError` when no attack succeeds.
    """
    m = textbook(c, e)
    if m is not None:
        return m
    result = factor(n, e, pollard_bound=pollard_bound, fermat_iterations=fermat_iterations)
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