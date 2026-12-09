# rsakit

Pure-Python RSA attack toolkit for CTF players. Zero dependencies — just the standard library.

When a crypto challenge hands you an RSA modulus and asks for the flag, one of these
attacks is almost always the intended solve. `rsakit` implements the classics so you can
spend your time reading the challenge instead of re-deriving continued fractions.

## Install

```bash
pip install rsakit
```

Or as a standalone command, with no Python environment involved:

```bash
uv tool install rsakit
```

## Quick start

Given a modulus `n`, exponent `e`, and ciphertext `c`:

```python
from rsakit import solve, int_to_text

m = solve(n=N, e=E, c=C)   # auto-tries textbook -> Wiener -> Fermat -> Pollard p-1
print(int_to_text(m))      # -> b"flag{...}"
```

```console
$ rsakit solve -n <N> -e <E> -c <C>
plaintext (int): 8922333133093132329644110372387557473476989
plaintext (hex): 0x666c61677b74657874626f6f6b5f7273617d
plaintext (text): flag{textbook_rsa}
```

## Reading a challenge → picking an attack

Some attacks are visible in the challenge data itself. The rest are "try-them"
attacks that `solve` grinds through for you.

| What you're given / notice | Attack | Reach for |
|---|---|---|
| One `(n, e, c)`, nothing obvious | auto-solver | `rsakit solve` |
| `c` is suspiciously small, tiny `e`, "no reduction" hint | Textbook RSA | `rsakit solve` (tries it first) |
| **Two ciphertexts, same `n`, different `e`** | Common modulus | `rsakit common-modulus` |
| **Many ciphertexts, same small `e`, different `n`** | Håstad broadcast | `rsakit broadcast` |
| **Many moduli, "shared generation" theme** | Batch GCD | `rsakit gcd` |
| **Leaked `dp`, `dq` (CRT params), no `e`** | CRT-params decrypt | `rsakit crt-params` |
| Hint of a small private exponent `d` | Wiener | `rsakit wiener` / `solve` |
| Factors of `n` sit close to `sqrt(n)` | Fermat | `rsakit fermat` / `solve` |
| `n` has a small / smooth factor | Pollard p-1 | `rsakit pollard` / `solve` |

The bold rows are pattern matches — you can *see* them in the challenge files.
The bottom rows aren't visible by inspection, so just let `solve` try them.

## Attack catalogue

| Attack | When it works | Function |
|---|---|---|
| Textbook RSA | message never reduced: `m**e < n` | `textbook(c, e)` |
| Wiener | private exponent `d < n**0.25 / 3` | `wiener(e, n)` |
| Fermat | primes `p`, `q` close to `sqrt(n)` | `fermat(n)` |
| Pollard p-1 | `p - 1` is smooth (small prime factors) | `pollard_pm1(n, bound)` |
| Common modulus | same `n`, `m`, coprime `e1`, `e2` | `common_modulus(n, e1, e2, c1, c2)` |
| Håstad broadcast | same `m`, small `e`, >= e coprime moduli | `hastad(cs, e, ns)` |
| Batch GCD | moduli share a prime factor | `batch_gcd(ns)` |
| CRT parameters | `dp`, `dq` leaked; `e` not needed | `decrypt_crt(c, dp, dq, p, q)` |

## CLI

```console
$ rsakit solve -n <N> -e <E> -c <C>                        # auto: textbook -> wiener -> fermat -> pollard
$ rsakit factor -n <N> [-e <E>]                            # factorization only; reports which method worked
$ rsakit wiener -n <N> -e <E>                              # small private exponent
$ rsakit fermat -n <N> [-i <iterations>]                   # close primes
$ rsakit pollard -n <N> [-b <bound>]                       # smooth p-1 (default bound 10000)
$ rsakit common-modulus -n <N> -e1 <E1> -e2 <E2> -c1 <C1> -c2 <C2>
$ rsakit broadcast -e <E> -n <N1,N2,...> -c <C1,C2,...>
$ rsakit gcd -n <N1,N2,...>
$ rsakit crt-params -c <C> -p <P> -q <Q> -dp <DP> -dq <DQ>        # leaked CRT parameters
```

All numbers accept decimal or `0x` hexadecimal. Lists are comma-separated.

## Python API

```python
from rsakit import (solve, factor, textbook, wiener, fermat, pollard_pm1,
                    common_modulus, hastad, batch_gcd, decrypt_with_factors,
                    decrypt_crt, int_to_bytes, int_to_text)

# factorization attacks -> (p, q) or None
p, q = wiener(e, n)
p, q = fermat(n)
p, q = pollard_pm1(n, bound=100_000)
m = decrypt_with_factors(c, e, p, q)     # once you have the factors
m = decrypt_crt(c, dp, dq, p, q)         # leaked CRT params — no e needed

# multi-ciphertext attacks -> plaintext or shared factor, or None
m = common_modulus(n, e1, e2, c1, c2)    # same n, two coprime exponents
m = hastad(cs, e, ns)                    # same m, small e, many moduli
g = batch_gcd([n1, n2, n3])              # shared prime factor

# decoding
int_to_text(m)                           # "flag{...}" if clean UTF-8, else None
int_to_bytes(m)                          # b"flag{...}"
```

## Sample challenges

The repo ships seven ready-made challenges — one per attack — with answer
keys, in [`samples/`](https://github.com/kaizensecurity/rsakit/tree/main/samples):

```bash
git clone https://github.com/kaizensecurity/rsakit.git
cd rsakit/samples
python3 solve_samples.py    # solves + verifies all seven through the CLI
```

Regenerate them (deterministic, seed 1337): `python3 generate_samples.py`.

## Tips & gotchas

- **Raise the bounds before giving up.** `solve` uses conservative defaults.
  If it fails, retry the specific attack with a bigger knob:
  `rsakit pollard -b 1000000`, `rsakit fermat -i 10000000`.
- **Håstad needs at least `e` ciphertexts** from pairwise-coprime moduli
  (distinct prime pools).
- **Common modulus needs `gcd(e1, e2) = 1`** — otherwise it returns `None`.
- **Textbook is instant.** If `c` is smaller than you'd expect or `e` is
  tiny, check `c == m**e` (no modulus) before anything else; `solve` does.
- **Attacks return `None` on failure**, not an exception — so you can chain
  them in a loop safely. Only genuinely invalid input raises `AttackError`.

## Notes

- Pure standard library; arbitrary-precision integers throughout. Works on any
  Python >= 3.9, any OS.
- Built for CTFs and authorized crypto challenges — the math is public and decades old.

## License

MIT
