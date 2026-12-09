"""Smoke tests for the rsakit command-line interface."""

from __future__ import annotations

from rsakit.cli import main


def test_cli_solve_textbook(make_textbook, capsys):
    d = make_textbook(e=3, seed=1)
    rc = main(["solve", "-n", str(d.c + 1), "-e", str(d.e), "-c", str(d.c)])
    out = capsys.readouterr().out
    assert rc == 0
    assert str(d.m) in out


def test_cli_solve_hex_input(make_textbook, capsys):
    d = make_textbook(e=3, seed=1)
    rc = main(["solve", "-n", hex(d.c + 1), "-e", hex(d.e), "-c", hex(d.c)])
    out = capsys.readouterr().out
    assert rc == 0
    assert str(d.m) in out


def test_cli_factor(make_fermat_key, capsys):
    k = make_fermat_key(seed=1)
    rc = main(["factor", "-n", str(k.n)])
    out = capsys.readouterr().out
    assert rc == 0
    assert "fermat" in out


def test_cli_wiener(make_wiener_key, capsys):
    k = make_wiener_key(seed=1)
    rc = main(["wiener", "-n", str(k.n), "-e", str(k.e)])
    out = capsys.readouterr().out
    assert rc == 0
    assert str(k.p) in out
    assert str(k.q) in out


def test_cli_common_modulus(make_common_modulus, capsys):
    d = make_common_modulus(seed=1)
    rc = main(
        [
            "common-modulus",
            "-n", str(d.n),
            "-e1", str(d.e1),
            "-e2", str(d.e2),
            "-c1", str(d.c1),
            "-c2", str(d.c2),
        ]
    )
    out = capsys.readouterr().out
    assert rc == 0
    assert str(d.m) in out


def test_cli_broadcast(make_hastad, capsys):
    d = make_hastad(e=3, seed=1)
    ns = ",".join(str(x) for x in d.ns)
    cs = ",".join(str(x) for x in d.cs)
    rc = main(["broadcast", "-e", str(d.e), "-n", ns, "-c", cs])
    out = capsys.readouterr().out
    assert rc == 0
    assert str(d.m) in out


def test_cli_gcd(make_shared_gcd, capsys):
    d = make_shared_gcd(seed=1)
    rc = main(["gcd", "-n", f"{d.n1},{d.n2}"])
    out = capsys.readouterr().out
    assert rc == 0
    assert str(d.p) in out


def test_cli_pollard(make_pollard_key, capsys):
    k = make_pollard_key(seed=1)
    rc = main(["pollard", "-n", str(k.n), "-b", "1000"])
    out = capsys.readouterr().out
    assert rc == 0
    assert str(k.p) in out


def test_cli_crt_params(make_normal_key, capsys):
    k = make_normal_key(seed=1)
    rc = main(
        [
            "crt-params",
            "-c", str(k.c),
            "-p", str(k.p),
            "-q", str(k.q),
            "-dp", str(k.d % (k.p - 1)),
            "-dq", str(k.d % (k.q - 1)),
        ]
    )
    out = capsys.readouterr().out
    assert rc == 0
    assert str(k.m) in out


def test_cli_rho(make_rho_key, capsys):
    k = make_rho_key(seed=1)
    rc = main(["rho", "-n", str(k.n)])
    out = capsys.readouterr().out
    assert rc == 0
    assert str(k.p) in out or str(k.q) in out


def test_cli_decrypt(make_normal_key, capsys):
    k = make_normal_key(seed=1)
    rc = main(["decrypt", "-c", str(k.c), "-e", str(k.e), "-p", str(k.p), "-q", str(k.q)])
    out = capsys.readouterr().out
    assert rc == 0
    assert str(k.m) in out


def test_cli_solve_leaked_phi(make_normal_key, capsys):
    k = make_normal_key(seed=1)
    rc = main(["solve", "-n", str(k.n), "-e", str(k.e), "-c", str(k.c), "--phi", str(k.phi)])
    out = capsys.readouterr().out
    assert rc == 0
    assert str(k.m) in out


def test_cli_factor_dp(make_normal_key, capsys):
    k = make_normal_key(seed=1)
    dp = k.d % (k.p - 1)
    rc = main(["factor", "-n", str(k.n), "-e", str(k.e), "--dp", str(dp)])
    out = capsys.readouterr().out
    assert rc == 0
    assert str(k.p) in out and str(k.q) in out


def test_cli_argparse_error_exits():
    import pytest

    with pytest.raises(SystemExit):
        main(["solve", "-n", "notanumber", "-e", "3", "-c", "1"])