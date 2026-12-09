"""rsakit: a pure-Python RSA attack toolkit for CTF players.

Quick start::

    from rsakit import solve

    m = solve(n=..., e=..., c=...)
    print(m)

Every individual attack is also exported so you can call the one that matches
your challenge::

    from rsakit import (
        wiener, fermat, pollard_pm1, pollard_rho, perfect_power,
        common_modulus, hastad, batch_gcd,
        factor_from_phi, factor_from_d, factor_from_dp,
    )
"""

from __future__ import annotations

from .attacks import (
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
from .solver import factor, int_to_bytes, int_to_text, solve

__version__ = "0.1.2"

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
    "perfect_power",
    "pollard_rho",
    "factor_from_phi",
    "factor_from_d",
    "factor_from_dp",
    # solver + helpers
    "solve",
    "factor",
    "int_to_bytes",
    "int_to_text",
]