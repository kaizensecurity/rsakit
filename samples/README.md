# rsakit sample challenges

Seven ready-made challenges — one per attack — with the answer key stored
inside each file. All numbers are decimal strings; the CLI also accepts `0x`
hex, so you can paste either form.

| File | Attack | What's weak | Solve with |
|---|---|---|---|
| `01_textbook.json` | Textbook | `c = m**e`, never reduced | `rsakit solve -n $N -e $E -c $C` |
| `02_wiener.json` | Wiener | tiny private exponent `d` | `rsakit solve -n $N -e $E -c $C` |
| `03_fermat.json` | Fermat | `p` and `q` adjacent primes | `rsakit solve -n $N -e $E -c $C` |
| `04_pollard.json` | Pollard p-1 | `p-1` is 101-smooth | `rsakit solve -n $N -e $E -c $C` |
| `05_common_modulus.json` | Common modulus | same `n`, coprime `e1`/`e2` | `rsakit common-modulus -n $N -e1 $E1 -e2 $E2 -c1 $C1 -c2 $C2` |
| `06_hastad.json` | Håstad broadcast | same `m`, `e=3`, three moduli | `rsakit broadcast -e 3 -n $N1,$N2,$N3 -c $C1,$C2,$C3` |
| `07_batch_gcd.json` | Batch GCD | two moduli share a prime | `rsakit gcd -n $N1,$N2` |

## Quick start

```bash
pip install rsakit

# solve + verify all seven samples
python3 solve_samples.py
# or point at a specific install:
RSAKIT=.venv/bin/rsakit python3 solve_samples.py
```

Solve one by hand, e.g. the Wiener sample:

```bash
N=$(python3 -c "import json;print(json.load(open('02_wiener.json'))['n'])")
E=$(python3 -c "import json;print(json.load(open('02_wiener.json'))['e'])")
C=$(python3 -c "import json;print(json.load(open('02_wiener.json'))['c'])")
rsakit solve -n "$N" -e "$E" -c "$C"
```

Or through the Python API:

```python
import json
from rsakit import solve, int_to_text

d = json.load(open("02_wiener.json"))
print(int_to_text(solve(n=int(d["n"]), e=int(d["e"]), c=int(d["c"]))))
# -> flag{w13n3r_speaks}
```

## Regenerating

```bash
python3 generate_samples.py
```

Deterministic (seed `1337`): re-running produces byte-identical challenge
files. The `flag` (and `shared_prime` for the GCD sample) fields are answer
keys — `solve_samples.py` checks your output against them.
