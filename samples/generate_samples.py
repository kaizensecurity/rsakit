#!/usr/bin/env python3
"""Generate deterministic sample challenges for rsakit — one per attack.

Writes 01_*.json ... 07_*.json next to this script. Output is stable for a
fixed seed, so everyone who runs it gets the same challenge numbers. All big
numbers are stored as decimal strings (paste-friendly; the rsakit CLI also
accepts 0x hex). The "flag" / "shared_prime" field is the answer key.

Usage:  python3 generate_samples.py
"""
from __future__ import annotations

import json
import math
import random
from pathlib import Path

SEED = 1337
HERE = Path(__file__).resolve().parent

# Primes in [53, 101] used to build a smooth p-1 for the Pollard sample.
_MID_PRIMES = [53, 59, 61, 67, 71, 73, 79, 83, 89, 97, 101]
_SMALL = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37]


# ----------------------------------------------------------------- primes
def _is_prime(n: int, rng: random.Random) -> bool:
    if n < 2:
        return False
    for p in _SMALL:
        if n % p == 0:
            return n == p
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(24):
        a = rng.randrange(2, n - 1)
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(s - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def _gen_prime(bits: int, rng: random.Random) -> int:
    while True:
        p = rng.getrandbits(bits) | 1 | (1 << (bits - 1))
        if _is_prime(p, rng):
            return p


def _next_prime(n: int, rng: random.Random) -> int:
    n += 1
    while not _is_prime(n, rng):
        n += 1
    return n


def _distinct_primes(k: int, bits: int, rng: random.Random) -> list[int]:
    seen: set[int] = set()
    while len(seen) < k:
        seen.add(_gen_prime(bits, rng))
    return list(seen)


def _coprime_e(phi: int, e0: int = 65537) -> int:
    e = e0
    while math.gcd(e, phi) != 1:
        e += 2
    return e


def _flag_int(s: str) -> int:
    return int.from_bytes(s.encode(), "big")


# ---------------------------------------------------------------- samples
def sample_textbook(rng: random.Random) -> dict:
    p, q = _distinct_primes(2, 256, rng)
    n = p * q
    e = 3
    flag = "flag{textbook_rsa}"
    m = _flag_int(flag)
    assert m**e < n, "message too long for unreduced e=3 encryption"
    c = m**e  # deliberately NOT reduced mod n — that's the weakness
    return {
        "attack": "textbook",
        "title": "Textbook RSA — encryption without reduction",
        "story": "The server encrypted with e=3 and forgot the modulus: c is the exact integer cube of m.",
        "n": str(n),
        "e": e,
        "c": str(c),
        "flag": flag,
    }


def sample_wiener(rng: random.Random) -> dict:
    p, q = _distinct_primes(2, 256, rng)
    n = p * q
    phi = (p - 1) * (q - 1)
    while True:
        d = rng.randrange(2, 1 << 64)
        if math.gcd(d, phi) == 1:
            break
    e = pow(d, -1, phi)
    flag = "flag{w13n3r_speaks}"
    m = _flag_int(flag)
    c = pow(m, e, n)
    return {
        "attack": "wiener",
        "title": "Wiener — small private exponent",
        "story": "Key generation used a tiny d (< 2^64), so e is enormous. Continued fractions recover d.",
        "n": str(n),
        "e": str(e),
        "c": str(c),
        "flag": flag,
    }


def sample_fermat(rng: random.Random) -> dict:
    p = _gen_prime(256, rng)
    q = _next_prime(p, rng)
    n = p * q
    phi = (p - 1) * (q - 1)
    e = _coprime_e(phi)
    flag = "flag{f3rm4t_c0us1ns}"
    m = _flag_int(flag)
    c = pow(m, e, n)
    return {
        "attack": "fermat",
        "title": "Fermat — primes too close together",
        "story": "p and q were generated adjacently, so n is nearly a perfect square. Fermat factors it in a few steps.",
        "n": str(n),
        "e": str(e),
        "c": str(c),
        "flag": flag,
    }


def sample_pollard(rng: random.Random) -> dict:
    while True:
        # Force one factor of 2 so p = mm + 1 is odd (and can be prime);
        # p - 1 stays 101-smooth because every factor is a small prime.
        k = rng.randint(9, 13)
        mm = 2
        for _ in range(k):
            mm *= rng.choice(_MID_PRIMES)
        p = mm + 1
        if 2**55 <= p < 2**96 and _is_prime(p, rng):
            break
    q = _gen_prime(256, rng)
    n = p * q
    phi = (p - 1) * (q - 1)
    e = _coprime_e(phi)
    flag = "flag{p0ll4rd_sm00th}"
    m = _flag_int(flag)
    c = pow(m, e, n)
    return {
        "attack": "pollard",
        "title": "Pollard p-1 — smooth p-1",
        "story": "One prime was built as (product of small primes) + 1, so p-1 is 101-smooth. Pollard's p-1 splits n.",
        "n": str(n),
        "e": str(e),
        "c": str(c),
        "flag": flag,
    }


def sample_common_modulus(rng: random.Random) -> dict:
    p, q = _distinct_primes(2, 256, rng)
    n = p * q
    phi = (p - 1) * (q - 1)
    e1 = 65537
    e2 = 65539
    while math.gcd(e2, phi) != 1:
        e2 += 2
    assert math.gcd(e1, e2) == 1, "exponents must be coprime"
    flag = "flag{s4m3_n_d1ff_e}"
    m = _flag_int(flag)
    c1 = pow(m, e1, n)
    c2 = pow(m, e2, n)
    return {
        "attack": "common_modulus",
        "title": "Common modulus — same n, two exponents",
        "story": "The same message was sent twice under one modulus with coprime exponents. Bézout recovers m.",
        "n": str(n),
        "e1": e1,
        "e2": e2,
        "c1": str(c1),
        "c2": str(c2),
        "flag": flag,
    }


def sample_hastad(rng: random.Random) -> dict:
    e = 3
    flag = "flag{h4st4d_br0adc4st}"
    m = _flag_int(flag)
    ns: list[str] = []
    cs: list[str] = []
    for _ in range(e):  # need at least e ciphertexts from coprime moduli
        a, b = _distinct_primes(2, 256, rng)
        ni = a * b
        assert m < ni
        ns.append(str(ni))
        cs.append(str(pow(m, e, ni)))
    return {
        "attack": "hastad",
        "title": "Håstad broadcast — same m, small e, many moduli",
        "story": "The flag was broadcast to three recipients with e=3. CRT lifts m^3 over the integers — take the cube root.",
        "e": e,
        "ns": ns,
        "cs": cs,
        "flag": flag,
    }


def sample_batch_gcd(rng: random.Random) -> dict:
    p, q1, q2 = _distinct_primes(3, 256, rng)
    n1 = p * q1
    n2 = p * q2
    return {
        "attack": "batch_gcd",
        "title": "Batch GCD — moduli sharing a prime",
        "story": "A sloppy batch keygen reused one prime across two moduli. A single gcd splits both.",
        "ns": [str(n1), str(n2)],
        "shared_prime": str(p),  # answer key: rsakit gcd prints this factor
    }


BUILDERS = [
    ("01_textbook.json", sample_textbook),
    ("02_wiener.json", sample_wiener),
    ("03_fermat.json", sample_fermat),
    ("04_pollard.json", sample_pollard),
    ("05_common_modulus.json", sample_common_modulus),
    ("06_hastad.json", sample_hastad),
    ("07_batch_gcd.json", sample_batch_gcd),
]


def main() -> None:
    rng = random.Random(SEED)
    for name, build in BUILDERS:
        data = build(rng)
        (HERE / name).write_text(json.dumps(data, indent=2) + "\n")
        print(f"wrote {name}")


if __name__ == "__main__":
    main()
