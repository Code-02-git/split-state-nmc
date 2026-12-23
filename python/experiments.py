"""Runs (1) correctness tests, (2) the cross-check tampering attack, (3) a battery of
simple split-state tampering functions, (4) encode/decode timing.
Writes <outdir>/results.json and prints a summary.  Usage:
    python3 experiments.py <outdir> [N_attack]      (the paper uses N_attack = 5000)
"""
import json
import os
import platform
import statistics
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from schemes import SCHEMES, BOT, shake  # noqa: E402

OUT = sys.argv[1]
N = int(sys.argv[2]) if len(sys.argv) > 2 else 2000
os.makedirs(OUT, exist_ok=True)
MLEN = 64


def tamper(S, m, fL, fR):
    L, R = S.enc(m)
    L2, R2 = fL(L), fR(R)
    if (L2, R2) == (L, R):
        return "same*"
    return S.dec(L2, R2)


def classify(out, m, mstar):
    if out == "same*":
        return "same*"
    if out is BOT:
        return "bot"
    if out == mstar:
        return "m*"
    if out == m:
        return "m"
    return "other"


def cpu_name():
    try:   # Linux on x86; other systems have no "model name" line or no /proc
        with open("/proc/cpuinfo") as f:
            return next(l.split(":", 1)[1].strip() for l in f if l.startswith("model name"))
    except (OSError, StopIteration):
        return platform.processor() or platform.machine()


results = {"platform": platform.platform(), "python": platform.python_version(),
           "cpu": cpu_name(),
           "N_attack": N, "mlen_bytes": MLEN}

# ---------------- (1) correctness ----------------
corr = {}
for cls in SCHEMES:
    ok = True
    for mlen in (1, 16, 33, 1000):
        S = cls(mlen)
        for _ in range(50):
            m = os.urandom(mlen)
            L, R = S.enc(m)
            ok &= S.dec(L, R) == m
    corr[cls.name] = ok
results["correctness"] = corr

# ---------------- (2) cross-check attack ----------------
m0 = bytes(MLEN)              # all-zero
m1 = b"\xff" * MLEN           # all-one
mstar = b"\x42" * MLEN
attack = {}
for cls in SCHEMES:
    S = cls(MLEN)
    llen = len(S.enc(m0)[0])

    def g(right, llen=llen):
        return shake(b"g", right, llen)

    def fL(L, S=S, g=g):
        # left tamperer knows L and m0; recomputes "the" right half for m0
        return g(S.right_from_left(L, m0))

    def fR(R, S=S, g=g):
        # right tamperer derives the same left value and re-encodes m*
        return S.right_from_left(g(R), mstar)

    row = {}
    for bname, m in (("m0", m0), ("m1", m1)):
        cnt = {}
        for _ in range(N):
            c = classify(tamper(S, m, fL, fR), m, mstar)
            cnt[c] = cnt.get(c, 0) + 1
        row[bname] = cnt
    p0 = row["m0"].get("m*", 0) / N
    p1 = row["m1"].get("m*", 0) / N
    row["advantage"] = abs(p0 - p1)
    attack[cls.name] = row
results["attack"] = attack

# ---------------- (3) tampering battery ----------------
def flip(x, i):
    b = bytearray(x)
    b[i % len(b)] ^= 1
    return bytes(b)


battery = {}
for cls in SCHEMES:
    S = cls(MLEN)
    L0, _ = S.enc(m0)
    constL = bytes(len(L0))
    constR = S.right_from_left(constL, mstar)
    fams = {
        "identity": (lambda L: L, lambda R: R),
        "flip_left_bit": (lambda L: flip(L, 3), lambda R: R),
        "flip_cipher_bit": (lambda L: L, lambda R: flip(R, 20)),
        "flip_last_bit": (lambda L: L, lambda R: flip(R, -1)),
        "overwrite_both": (lambda L: constL, lambda R: constR),
        "overwrite_left": (lambda L: constL, lambda R: R),
    }
    row = {}
    for fname, (fL, fR) in fams.items():
        row[fname] = {}
        for bname, m in (("m0", m0), ("m1", m1)):
            cnt = {}
            for _ in range(200):
                c = classify(tamper(S, m, fL, fR), m, mstar)
                cnt[c] = cnt.get(c, 0) + 1
            row[fname][bname] = cnt
    battery[cls.name] = row
results["battery"] = battery

# ---------------- (4) timing ----------------
timing = {}
for cls in SCHEMES:
    timing[cls.name] = {}
    for mlen in (16, 256, 4096, 65536):
        S = cls(mlen)
        reps = 300 if mlen <= 4096 else 30
        te, td = [], []
        m = os.urandom(mlen)
        for _ in range(reps):
            t0 = time.perf_counter_ns()
            L, R = S.enc(m)
            t1 = time.perf_counter_ns()
            out = S.dec(L, R)
            t2 = time.perf_counter_ns()
            assert out == m
            te.append(t1 - t0)
            td.append(t2 - t1)
        timing[cls.name][str(mlen)] = {
            "enc_median_us": statistics.median(te) / 1000,
            "dec_median_us": statistics.median(td) / 1000,
            "reps": reps,
            "codeword_bits": 8 * (len(L) + len(R)),
            "overhead_bits": 8 * (len(L) + len(R)) - 8 * mlen,
        }
results["timing"] = timing

with open(os.path.join(OUT, "results.json"), "w") as f:
    json.dump(results, f, indent=1)
print(json.dumps({k: results[k] for k in ("correctness", "attack")}, indent=1))
for n, t in timing.items():
    print(n, {k: (round(v["enc_median_us"], 1), round(v["dec_median_us"], 1), v["overhead_bits"]) for k, v in t.items()})
for n, row in battery.items():
    print(n, row)
