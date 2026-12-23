"""Randomness-placement attack (Theorem 3, template version): against Pi_RO with an s-bit IV,
the attack of Proposition 1 with a guessed IV succeeds with probability ~2^-s."""
import hashlib, os, json, sys

KAPPA = 32      # bytes
T = 16          # tag bytes
MLEN = 64

def G(k, sig, n): return hashlib.shake_256(b"G" + k + sig).digest(n)
def H(k, sig, c): return hashlib.sha256(b"H" + k + sig + c).digest()[:T]
def g(R): return hashlib.shake_256(b"g" + R).digest(KAPPA)

def sample_sigma(s_bits):
    v = int.from_bytes(os.urandom(2), "big") % (1 << s_bits)
    return v.to_bytes(2, "big")

def psi(k, m, sig):
    c = bytes(a ^ b for a, b in zip(m, G(k, sig, len(m))))
    return sig + c + H(k, sig, c)

def dec(k, R):
    sig, c, t = R[:2], R[2:-T], R[-T:]
    if H(k, sig, c) != t: return None
    return bytes(a ^ b for a, b in zip(c, G(k, sig, len(c))))

def trial(m, s_bits, m0, mstar):
    k = os.urandom(KAPPA); sig = sample_sigma(s_bits); R = psi(k, m, sig)
    Lp = g(psi(k, m0, sample_sigma(s_bits)))          # f_L guesses the IV
    Rp = psi(g(R), mstar, b"\x00\x00")                 # f_R re-encodes m*
    if (Lp, Rp) == (k, R): return "same"
    y = dec(Lp, Rp)
    return "mstar" if y == mstar else ("bot" if y is None else "other")

def run(s_bits, N):
    m0, m1, ms = b"\x00"*MLEN, b"\xff"*MLEN, b"\x42"*MLEN
    out = {}
    for name, m in (("m0", m0), ("m1", m1)):
        cnt = {}
        for _ in range(N):
            r = trial(m, s_bits, m0, ms); cnt[r] = cnt.get(r, 0) + 1
        out[name] = cnt
    p0 = out["m0"].get("mstar", 0)/N; p1 = out["m1"].get("mstar", 0)/N
    return {"s_bits": s_bits, "N": N, "counts": out, "adv": p0 - p1, "predicted": 2**-s_bits}

if __name__ == "__main__":
    res = [run(s, 20000) for s in (0, 2, 4, 6, 8)]
    json.dump(res, open(sys.argv[1], "w"), indent=1)
    for r in res: print(r["s_bits"], r["adv"], r["predicted"], r["counts"])
