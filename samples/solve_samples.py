#!/usr/bin/env python3
"""Solve every sample challenge in this directory with the rsakit CLI.

Each 0*.json file is a self-contained challenge; the script runs the right
rsakit subcommand for it and checks the recovered flag against the answer
key stored in the file.

Usage:
    python3 solve_samples.py                      # uses `rsakit` on PATH
    RSAKIT=/path/to/rsakit python3 solve_samples.py
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent

RS = os.environ.get("RSAKIT") or shutil.which("rsakit")
if not RS:
    sys.exit("rsakit not found — pip install rsakit, or set RSAKIT=/path/to/rsakit")


def run(args: list[str]) -> tuple[int, str]:
    r = subprocess.run([RS, *args], capture_output=True, text=True)
    return r.returncode, r.stdout + r.stderr


def plaintext_line(out: str) -> str | None:
    for ln in out.splitlines():
        if "plaintext (text)" in ln:
            return ln.split(":", 1)[1].strip()
    return None


def solve_one(d: dict) -> tuple[bool, str]:
    """Run the CLI for one sample; return (ok, detail)."""
    kind = d["attack"]
    if kind == "batch_gcd":
        rc, out = run(["gcd", "-n", ",".join(d["ns"])])
        ok = rc == 0 and d["shared_prime"] in out
        return ok, "shared prime found" if ok else (out.strip()[:120] or f"exit {rc}")
    if kind == "hastad":
        rc, out = run(["broadcast", "-e", str(d["e"]),
                       "-n", ",".join(d["ns"]), "-c", ",".join(d["cs"])])
    elif kind == "common_modulus":
        rc, out = run(["common-modulus", "-n", d["n"], "-e1", str(d["e1"]),
                       "-e2", str(d["e2"]), "-c1", d["c1"], "-c2", d["c2"]])
    else:  # textbook / wiener / fermat / pollard -> auto-solver
        rc, out = run(["solve", "-n", d["n"], "-e", str(d["e"]), "-c", d["c"]])
    got = plaintext_line(out)
    ok = rc == 0 and got == d["flag"]
    return ok, (got or out.strip()[:120] or f"exit {rc}")


def main() -> None:
    print(f"rsakit sample solver — CLI: {RS}\n")
    passed = failed = 0
    for path in sorted(HERE.glob("0*.json")):
        d = json.loads(path.read_text())
        ok, detail = solve_one(d)
        passed += ok
        failed += not ok
        mark = "PASS" if ok else "FAIL"
        print(f"[{mark}] {path.name:<24} {d['attack']:<15} -> {detail}")
    print(f"\n{passed}/{passed + failed} samples solved")
    sys.exit(0 if failed == 0 else 1)


if __name__ == "__main__":
    main()
