"""rsakit: a pure-Python RSA attack toolkit for CTF players.

Quick start::

    from rsakit import solve

    m = solve(n=..., e=..., c=...)
    print(m)

Every individual attack is also exported so you can call the one that matches
your challenge::

    from rsakit import wiener, fermat, pollard_pm1, common_modulus, hastad, batch_gcd
"""

from __future__ import annotations

from .attacks import (
    AttackError,
    batch_gcd,
    common_modulus,
    decrypt_crt,
    decrypt_with_factors,
    fermat,
    hastad,
    pollard_pm1,
    textbook,
    wiener,
)
from .solver import factor, int_to_bytes, int_to_text, solve

__version__ = "0.1.1"

__all__ = [
    "__version__",
    # attacks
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
    # solver + helpers
    "solve",
    "factor",
    "int_to_bytes",
    "int_to_text",
]