"""Shared test helpers and fixtures for rsakit.

Provides a Miller-Rabin primality test, prime generation, and factory fixtures
that build RSA keys with the exact weak structure each attack expects. Every
fixture is seeded for reproducibility.
"""

from __future__ import annotations

import random
from math import gcd
from types import SimpleNamespace

import pytest

# ---------------------------------------------------------------------------
# Primality / prime helpers (test-only; not part of the public package)
# ---------------------------------------------------------------------------

_SMALL_PRIMES = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37]


def is_prime(n: int, rng: random.Random, rounds: int = 32) -> bool:
    """Miller-Rabin primality test. Error probability < 4**-rounds for n > 3."""
    if n < 2:
        return False
    for p in _SMALL_PRIMES:
        if n % p == 0:
            return n == p
    d = n - 1
    s = 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(rounds):
        a = rng.randrange(2, n - 1)
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def gen_prime(bits: int, rng: random.Random) -> int:
    """Return a random ``bits``-bit prime."""
    while True:
        p = rng.getrandbits(bits) | 1 | (1 << (bits - 1))  # odd, high bit set
        if is_prime(p, rng):
            return p


def next_prime(n: int, rng: random.Random) -> int:
    """Smallest prime strictly greater than ``n``."""
    c = max(2, n + 1)
    while not is_prime(c, rng):
        c += 1
    return c


def _distinct_primes(count: int, bits: int, rng: random.Random):
    """Generate ``count`` distinct primes of ``bits`` bits."""
    out = []
    seen = set()
    while len(out) < count:
        p = gen_prime(bits, rng)
        if p not in seen:
            seen.add(p)
            out.append(p)
    return out


# ---------------------------------------------------------------------------
# Factory fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def make_normal_key():
    """A standard (strong) RSA keygen result: n=p*q, e, d, phi, message m, c."""

    def _make(bits: int = 512, seed: int = 0, e: int = 65537) -> SimpleNamespace:
        rng = random.Random(seed)
        p, q = _distinct_primes(2, bits // 2, rng)
        n = p * q
        phi = (p - 1) * (q - 1)
        while gcd(e, phi) != 1:
            e += 2
        d = pow(e, -1, phi)
        m = rng.randrange(2, n - 1)
        c = pow(m, e, n)
        return SimpleNamespace(p=p, q=q, n=n, e=e, d=d, phi=phi, m=m, c=c)

    return _make


@pytest.fixture
def make_wiener_key():
    """RSA key with a deliberately small private exponent ``d`` (Wiener-solvable)."""

    def _make(bits: int = 512, seed: int = 0) -> SimpleNamespace:
        rng = random.Random(seed)
        p, q = _distinct_primes(2, bits // 2, rng)
        n = p * q
        phi = (p - 1) * (q - 1)
        # Pick a small d coprime to phi, then e = d^-1 mod phi.
        d = rng.randrange(2, 1 << (bits // 8))  # ~64 bits for a 512-bit modulus
        while gcd(d, phi) != 1:
            d = rng.randrange(2, 1 << (bits // 8))
        e = pow(d, -1, phi)
        m = rng.randrange(2, n - 1)
        c = pow(m, e, n)
        return SimpleNamespace(p=p, q=q, n=n, e=e, d=d, phi=phi, m=m, c=c)

    return _make


@pytest.fixture
def make_fermat_key():
    """RSA key whose two primes are close together (Fermat-solvable)."""

    def _make(bits: int = 512, seed: int = 0, e: int = 65537) -> SimpleNamespace:
        rng = random.Random(seed)
        p = gen_prime(bits // 2, rng)
        q = next_prime(p, rng)  # next prime after p -> very close
        n = p * q
        phi = (p - 1) * (q - 1)
        while gcd(e, phi) != 1:
            e += 2
        d = pow(e, -1, phi)
        m = rng.randrange(2, n - 1)
        c = pow(m, e, n)
        return SimpleNamespace(p=p, q=q, n=n, e=e, d=d, phi=phi, m=m, c=c)

    return _make


@pytest.fixture
def make_pollard_key():
    """RSA key where ``p - 1`` is smooth (Pollard p-1-solvable)."""

    def _make(bits: int = 512, seed: int = 0, smooth_bound: int = 64, e: int = 65537) -> SimpleNamespace:
        rng = random.Random(seed)
        small = [x for x in _SMALL_PRIMES + [41, 43, 47, 53, 59, 61] if x <= smooth_bound]
        # Build p = (product of small primes) + 1 until prime and non-trivial.
        while True:
            m = 1
            for _ in range(rng.randint(4, 10)):
                m *= rng.choice(small)
            p = m + 1
            if p.bit_length() >= 32 and is_prime(p, rng):
                break
        q = gen_prime(bits // 2, rng)
        while q == p:
            q = gen_prime(bits // 2, rng)
        n = p * q
        phi = (p - 1) * (q - 1)
        while gcd(e, phi) != 1:
            e += 2
        d = pow(e, -1, phi)
        m = rng.randrange(2, n - 1)
        c = pow(m, e, n)
        return SimpleNamespace(p=p, q=q, n=n, e=e, d=d, phi=phi, m=m, c=c, smooth_bound=smooth_bound)

    return _make


@pytest.fixture
def make_common_modulus():
    """Same modulus and message encrypted under two coprime exponents."""

    def _make(bits: int = 512, seed: int = 0) -> SimpleNamespace:
        rng = random.Random(seed)
        p, q = _distinct_primes(2, bits // 2, rng)
        n = p * q
        m = rng.randrange(2, n - 1)
        while gcd(m, n) != 1:
            m = rng.randrange(2, n - 1)
        e1, e2 = 65537, 65539
        while gcd(e1, e2) != 1:
            e2 += 2
        c1 = pow(m, e1, n)
        c2 = pow(m, e2, n)
        return SimpleNamespace(p=p, q=q, n=n, m=m, e1=e1, e2=e2, c1=c1, c2=c2)

    return _make


@pytest.fixture
def make_hastad():
    """Same message broadcast under a small exponent across ``e`` coprime moduli."""

    def _make(mod_bits: int = 256, e: int = 3, seed: int = 0) -> SimpleNamespace:
        rng = random.Random(seed)
        # Message small enough that m**e < product of the moduli.
        m = rng.randrange(2, 1 << (mod_bits - 8))
        ns = []
        for _ in range(e):
            p, q = _distinct_primes(2, mod_bits, rng)
            ns.append(p * q)
        cs = [pow(m, e, n) for n in ns]
        return SimpleNamespace(m=m, e=e, ns=ns, cs=cs)

    return _make


@pytest.fixture
def make_shared_gcd():
    """Two moduli that share a common prime factor."""

    def _make(bits: int = 512, seed: int = 0) -> SimpleNamespace:
        rng = random.Random(seed)
        p, q1, q2 = _distinct_primes(3, bits // 2, rng)
        return SimpleNamespace(p=p, q1=q1, q2=q2, n1=p * q1, n2=p * q2)

    return _make


@pytest.fixture
def make_textbook():
    """Textbook RSA: ciphertext is the plain integer power ``m**e`` (no modulus)."""

    def _make(e: int = 3, seed: int = 0) -> SimpleNamespace:
        rng = random.Random(seed)
        m = rng.randrange(2, 1 << 160)
        c = m ** e
        return SimpleNamespace(m=m, e=e, c=c)

    return _make


@pytest.fixture
def make_prime_power():
    """RSA modulus that is a prime power ``n = p**exp`` (perfect-power target)."""

    def _make(exp: int = 2, bits: int = 128, seed: int = 0, e: int = 65537) -> SimpleNamespace:
        rng = random.Random(seed)
        p = gen_prime(bits, rng)
        n = p**exp
        phi = p ** (exp - 1) * (p - 1)
        while gcd(e, phi) != 1:
            e += 2
        d = pow(e, -1, phi)
        m = rng.randrange(2, n - 1)
        c = pow(m, e, n)
        return SimpleNamespace(p=p, exp=exp, n=n, e=e, d=d, phi=phi, m=m, c=c)

    return _make


@pytest.fixture
def make_rho_key():
    """RSA key whose modulus has a small (~32-bit) factor: Pollard-rho food."""

    def _make(bits: int = 512, small_bits: int = 32, seed: int = 0, e: int = 65537) -> SimpleNamespace:
        rng = random.Random(seed)
        p = gen_prime(small_bits, rng)
        q = gen_prime(bits - small_bits, rng)
        n = p * q
        phi = (p - 1) * (q - 1)
        while gcd(e, phi) != 1:
            e += 2
        d = pow(e, -1, phi)
        m = rng.randrange(2, n - 1)
        c = pow(m, e, n)
        return SimpleNamespace(p=p, q=q, n=n, e=e, d=d, phi=phi, m=m, c=c)

    return _make