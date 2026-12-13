"""Byte-for-byte cross-check of the C library (nmc_kat) against schemes.py.
For random messages and fixed coins it compares the right halves of Pi_RO, Pi_AE
and Pi_G, and checks that the Python decoders recover m from the C output.
Usage: python3 kat_crosscheck.py [path-to-nmc_kat] [trials]"""
import os, subprocess, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import schemes as S  # noqa: E402

NMC = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, '..', 'nmc_kat')
TRIALS = int(sys.argv[2]) if len(sys.argv) > 2 else 60
SIZES = [0, 1, 15, 16, 17, 64, 255, 256, 1000, 4096]


def c_out(*args):
    return bytes.fromhex(subprocess.check_output([NMC, *args]).decode().strip())


ok, lines, checked = True, [], 0
EDGE = [(b"\xff" * 16, 64), (b"\xff" * 15 + b"\xfe", 100), (b"\x00" * 16, 33)]  # CTR wrap-around etc.
for i in range(TRIALS + len(EDGE)):
    edge = i >= TRIALS
    N = EDGE[i - TRIALS][1] if edge else SIZES[i % len(SIZES)]
    m = os.urandom(N)
    row = []
    # Pi_RO
    r = S.RomNMC(N); k = os.urandom(r.K); s = EDGE[i - TRIALS][0] if edge else os.urandom(r.SIG)
    c = bytes(a ^ b for a, b in zip(m, r.G(k, s)))
    Rc = c_out('ro', k.hex(), s.hex(), m.hex())
    row.append(Rc == s + c + r.Hh(k, s, c) and r.dec(k, Rc) == m)
    # Pi_AE
    a = S.RepNMC(N); k = os.urandom(a.K); rho = os.urandom(a.RHO)
    s = EDGE[i - TRIALS][0] if edge else os.urandom(a.SIG)
    if edge and N == 33: k = bytes(a.K)   # all-zero key
    ke, km = a.kdf(k, s); c = S.ctr(ke, s, m)
    Rc = c_out('ae', k.hex(), rho.hex(), s.hex(), m.hex())
    row.append(Rc == s + c + S.cascade_mac(km, s + c) + a.hz(k, rho) and a.dec(k + rho, Rc) == m)
    # Pi_G
    if N > 0:   # Pi_G is defined for non-empty messages only
        g = S.ConfNMC(N); L = os.urandom(g.R + g.SK)
        Rc = c_out('g', L.hex(), m.hex())
        row.append(Rc == g.right_from_left(L, m) and g.dec(L, Rc) == m)
    else:
        row.append(None)   # not applicable: Pi_G skipped for n = 0
    ok &= all(v is not False for v in row)
    checked += sum(v is not None for v in row)
    lines.append(f"trial {i:2d} |m|={N:5d}  " + "  ".join(
        f"{n} {'skipped (n=0)' if v is None else 'match+dec' if v else 'MISMATCH'}"
        for n, v in zip(("Pi_RO", "Pi_AE", "Pi_G"), row)))
print("\n".join(lines))
print(f"{TRIALS} trials + {len(EDGE)} edge cases x 3 codes ({checked} right halves compared): " + ("ALL MATCH" if ok else "MISMATCH FOUND"))
sys.exit(0 if ok else 1)
