"""Command-line interface for rsakit.

Accepts integers in decimal or hexadecimal (``0x`` prefix). Ciphertext/modulus
lists for the multi-input attacks are comma-separated.
"""

from __future__ import annotations

import argparse
import sys
from typing import List, Optional, Sequence

from .attacks import (
    AttackError,
    batch_gcd,
    common_modulus,
    decrypt_crt,
    decrypt_with_factors,
    fermat,
    hastad,
    pollard_pm1,
    pollard_rho,
    wiener,
)
from .solver import factor, int_to_bytes, int_to_text, solve


def _parse_int(value: str) -> int:
    """Parse a decimal or 0x-hex integer."""
    try:
        return int(value, 0)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"not an integer: {value!r}") from exc


def _parse_int_list(value: str) -> List[int]:
    """Parse a comma-separated list of decimal/hex integers."""
    parts = [p for p in (chunk.strip() for chunk in value.split(",")) if p]
    if not parts:
        raise argparse.ArgumentTypeError("expected a comma-separated list of integers")
    try:
        return [int(p, 0) for p in parts]
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"not a list of integers: {value!r}") from exc


def _print_message(m: int) -> None:
    """Print a recovered plaintext as int, hex, and (if printable) text."""
    print(f"plaintext (int): {m}")
    print(f"plaintext (hex): {hex(m)}")
    text = int_to_text(m)
    if text is not None:
        print(f"plaintext (text): {text}")


def _cmd_solve(args: argparse.Namespace) -> int:
    try:
        m = solve(
            args.n,
            args.e,
            args.c,
            pollard_bound=args.bound,
            phi=args.phi,
            d=args.d,
            dp=args.dp,
        )
    except AttackError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    _print_message(m)
    return 0


def _cmd_factor(args: argparse.Namespace) -> int:
    if (args.d is not None or args.dp is not None) and args.e is None:
        print("error: -e is required with --d or --dp", file=sys.stderr)
        return 1
    result = factor(
        args.n,
        args.e,
        pollard_bound=args.bound,
        phi=args.phi,
        d=args.d,
        dp=args.dp,
    )
    if result is None:
        print("error: could not factor n with the available methods", file=sys.stderr)
        return 1
    p, q, method = result
    print(f"method: {method}")
    print(f"p: {p}")
    print(f"q: {q}")
    return 0


def _cmd_wiener(args: argparse.Namespace) -> int:
    pq = wiener(args.e, args.n)
    if pq is None:
        print("error: Wiener's attack failed (d not small enough?)", file=sys.stderr)
        return 1
    print(f"p: {pq[0]}")
    print(f"q: {pq[1]}")
    return 0


def _cmd_fermat(args: argparse.Namespace) -> int:
    pq = fermat(args.n, max_iterations=args.iterations)
    if pq is None:
        print("error: Fermat factorization failed (primes not close enough?)", file=sys.stderr)
        return 1
    print(f"p: {pq[0]}")
    print(f"q: {pq[1]}")
    return 0


def _cmd_pollard(args: argparse.Namespace) -> int:
    pq = pollard_pm1(args.n, bound=args.bound)
    if pq is None:
        print("error: Pollard p-1 failed (p-1 not smooth enough?)", file=sys.stderr)
        return 1
    print(f"p: {pq[0]}")
    print(f"q: {pq[1]}")
    return 0


def _cmd_common_modulus(args: argparse.Namespace) -> int:
    m = common_modulus(args.n, args.e1, args.e2, args.c1, args.c2)
    if m is None:
        print("error: exponents are not coprime", file=sys.stderr)
        return 1
    _print_message(m)
    return 0


def _cmd_broadcast(args: argparse.Namespace) -> int:
    if len(args.n) != len(args.c):
        print("error: --n and --c must have the same number of values", file=sys.stderr)
        return 1
    m = hastad(args.c, args.e, args.n)
    if m is None:
        print("error: Håstad broadcast failed (too few ciphertexts or root not exact)", file=sys.stderr)
        return 1
    _print_message(m)
    return 0


def _cmd_gcd(args: argparse.Namespace) -> int:
    g = batch_gcd(args.n)
    if g is None:
        print("error: no shared factor found between the moduli", file=sys.stderr)
        return 1
    print(f"shared factor: {g}")
    return 0


def _cmd_crt_params(args: argparse.Namespace) -> int:
    try:
        m = decrypt_crt(args.c, args.dp, args.dq, args.p, args.q)
    except AttackError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    _print_message(m)
    return 0


def _cmd_rho(args: argparse.Namespace) -> int:
    pq = pollard_rho(args.n, max_iterations=args.iterations)
    if pq is None:
        print("error: Pollard rho found no factor within the iteration budget", file=sys.stderr)
        return 1
    print(f"p: {pq[0]}")
    print(f"q: {pq[1]}")
    return 0


def _cmd_decrypt(args: argparse.Namespace) -> int:
    try:
        m = decrypt_with_factors(args.c, args.e, args.p, args.q)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    _print_message(m)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="rsakit",
        description="RSA attack toolkit for CTF players.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("solve", help="auto-recover the plaintext from n, e, c")
    p.add_argument("-n", "--n", required=True, type=_parse_int, help="modulus")
    p.add_argument("-e", "--e", required=True, type=_parse_int, help="public exponent")
    p.add_argument("-c", "--c", required=True, type=_parse_int, help="ciphertext")
    p.add_argument("-b", "--bound", type=int, default=10_000, help="Pollard p-1 bound")
    p.add_argument("--phi", type=_parse_int, default=None, help="leaked phi(n): decrypt directly")
    p.add_argument("--d", type=_parse_int, default=None, help="leaked private exponent: decrypt directly")
    p.add_argument("--dp", type=_parse_int, default=None, help="leaked dp: factor n, then decrypt")
    p.set_defaults(func=_cmd_solve)

    p = sub.add_parser("factor", help="factor the modulus n")
    p.add_argument("-n", "--n", required=True, type=_parse_int, help="modulus")
    p.add_argument("-e", "--e", type=_parse_int, default=None, help="public exponent (enables Wiener)")
    p.add_argument("-b", "--bound", type=int, default=10_000, help="Pollard p-1 bound")
    p.add_argument("--phi", type=_parse_int, default=None, help="leaked phi(n)")
    p.add_argument("--d", type=_parse_int, default=None, help="leaked private exponent (requires -e)")
    p.add_argument("--dp", type=_parse_int, default=None, help="leaked dp = d mod (p-1) (requires -e)")
    p.set_defaults(func=_cmd_factor)

    p = sub.add_parser("wiener", help="Wiener's attack (small private exponent)")
    p.add_argument("-n", "--n", required=True, type=_parse_int, help="modulus")
    p.add_argument("-e", "--e", required=True, type=_parse_int, help="public exponent")
    p.set_defaults(func=_cmd_wiener)

    p = sub.add_parser("fermat", help="Fermat factorization (close primes)")
    p.add_argument("-n", "--n", required=True, type=_parse_int, help="modulus")
    p.add_argument("-i", "--iterations", type=int, default=100_000, help="max iterations")
    p.set_defaults(func=_cmd_fermat)

    p = sub.add_parser("pollard", help="Pollard p-1 factorization (smooth p-1)")
    p.add_argument("-n", "--n", required=True, type=_parse_int, help="modulus")
    p.add_argument("-b", "--bound", type=int, default=10_000, help="smoothness bound")
    p.set_defaults(func=_cmd_pollard)

    p = sub.add_parser("rho", help="Pollard rho factorization (catch-all)")
    p.add_argument("-n", "--n", required=True, type=_parse_int, help="modulus")
    p.add_argument("-i", "--iterations", type=int, default=1_000_000, help="max iterations")
    p.set_defaults(func=_cmd_rho)

    p = sub.add_parser("common-modulus", help="common-modulus attack (two coprime exponents)")
    p.add_argument("-n", "--n", required=True, type=_parse_int, help="shared modulus")
    p.add_argument("-e1", "--e1", required=True, type=_parse_int, help="first exponent")
    p.add_argument("-e2", "--e2", required=True, type=_parse_int, help="second exponent")
    p.add_argument("-c1", "--c1", required=True, type=_parse_int, help="first ciphertext")
    p.add_argument("-c2", "--c2", required=True, type=_parse_int, help="second ciphertext")
    p.set_defaults(func=_cmd_common_modulus)

    p = sub.add_parser("broadcast", help="Håstad broadcast attack (same m, many moduli)")
    p.add_argument("-e", "--e", required=True, type=_parse_int, help="public exponent")
    p.add_argument("-n", "--n", required=True, type=_parse_int_list, help="comma-separated moduli")
    p.add_argument("-c", "--c", required=True, type=_parse_int_list, help="comma-separated ciphertexts")
    p.set_defaults(func=_cmd_broadcast)

    p = sub.add_parser("gcd", help="find a prime factor shared between moduli")
    p.add_argument("-n", "--n", required=True, type=_parse_int_list, help="comma-separated moduli")
    p.set_defaults(func=_cmd_gcd)

    p = sub.add_parser("crt-params", help="decrypt with leaked CRT parameters (dp, dq)")
    p.add_argument("-c", "--c", required=True, type=_parse_int, help="ciphertext")
    p.add_argument("-p", "--p", required=True, type=_parse_int, help="prime p")
    p.add_argument("-q", "--q", required=True, type=_parse_int, help="prime q")
    p.add_argument("-dp", "--dp", required=True, type=_parse_int, help="d mod (p-1)")
    p.add_argument("-dq", "--dq", required=True, type=_parse_int, help="d mod (q-1)")
    p.set_defaults(func=_cmd_crt_params)

    p = sub.add_parser("decrypt", help="decrypt with known factors p, q")
    p.add_argument("-c", "--c", required=True, type=_parse_int, help="ciphertext")
    p.add_argument("-e", "--e", required=True, type=_parse_int, help="public exponent")
    p.add_argument("-p", "--p", required=True, type=_parse_int, help="prime p")
    p.add_argument("-q", "--q", required=True, type=_parse_int, help="prime q")
    p.set_defaults(func=_cmd_decrypt)

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())