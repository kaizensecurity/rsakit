# rsakit

Pure-Python RSA attack toolkit for CTF players. No dependencies — just the standard library.

When a crypto challenge hands you an RSA modulus and asks for the flag, one of these
attacks is almost always the intended solve. `rsakit` implements the classics so you can
spend your time reading the challenge instead of re-deriving continued fractions.

## Install

```bash
pip install rsakit
```

## Quick start

```python
from rsakit import solve

m = solve(n=0x9e..., e=3, c=0x5a...)
print(m)
```

`solve()` tries the attacks that fit a single `(n, e, c)` challenge in order —
textbook RSA, Wiener, Fermat, Pollard p-1 — and returns the plaintext integer.

Every attack is also exposed individually:

```python
from rsakit import wiener, fermat, pollard_pm1, common_modulus, hastad, batch_gcd

p, q = wiener(e, n)                      # small private exponent
p, q = fermat(n)                         # primes close together
p, q = pollard_pm1(n, bound=100_000)     # p - 1 is smooth
m = common_modulus(n, e1, e2, c1, c2)    # same n, two coprime exponents
m = hastad(cs, e, ns)                    # same m, small e, many moduli
g = batch_gcd([n1, n2, n3])              # moduli sharing a prime
```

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

## CLI

```console
$ rsakit solve -n 0x9e... -e 3 -c 0x5a...
plaintext (int): 1234567890
plaintext (hex): 0x499602d2
plaintext (text): flag{...}

$ rsakit factor -n 0x9e... -e 65537
method: wiener
p: 1797693134862315907729305190789024733617976978942306572734300811577326758055056206869853794492129829595855013875371640157101398586478337786069255834975410851043007224899167787362017

$ rsakit broadcast -e 3 -n 0x...,0x...,0x... -c 0x...,0x...,0x...

$ rsakit common-modulus -n 0x... -e1 65537 -e2 65539 -c1 0x... -c2 0x...

$ rsakit gcd -n 0x...,0x...
```

All numbers accept decimal or `0x` hexadecimal. Lists are comma-separated.

## Notes

- Pure standard library; arbitrary-precision integers throughout. Works on any
  Python >= 3.9, any OS.
- Attacks return `None` when they don't apply, so `solve()` can chain them safely.
- Built for CTFs and authorized crypto challenges — the math is public and decades old.

## License

MIT