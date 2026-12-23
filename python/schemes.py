"""Reference implementations of the three split-state codes studied in the paper.

  * ConfNMC  -- the InsCrypt 2023 construction, implemented as literally as the
                published text allows (Sec. 3.2 of that paper).
                Only the extractor call inside Dec is dropped, because an
                extractor is a proof artefact and cannot be run by a decoder.
  * RepNMC   -- the repaired standard-model construction (Pi_AE of the
                paper): fresh encryption randomness on the RIGHT half,
                independent encryption / MAC keys, no extractor in Dec.
  * RomNMC   -- the short random-oracle construction (Pi_RO of the
                paper): L = k, R = (sigma, m xor G(k,sigma), H(k,sigma,c)).

Stand-ins: SHA-256 / SHAKE-256 replace the abstract (extractable / random-oracle)
hash functions; AES-128 replaces the PRF F_k.  These are engineering stand-ins
for benchmarking and for running the attack, not security claims.
"""
import hashlib
import hmac
import os

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
try:  # CFB moved to the 'decrepit' namespace in cryptography >= 47
    from cryptography.hazmat.decrepit.ciphers.modes import CFB as _CFB
except ImportError:  # pragma: no cover
    _CFB = modes.CFB

try:  # cryptography < 3.1 (e.g. Ubuntu 20.04's python3-cryptography 2.8) needs a backend
    from cryptography.hazmat.backends import default_backend as _db
    _BE = _db()
except ImportError:  # pragma: no cover
    _BE = None

TAU = 128  # security parameter in bits
B = 16     # AES block size in bytes


def aes_ecb_block(key: bytes, block: bytes) -> bytes:
    enc = Cipher(algorithms.AES(key), modes.ECB(), backend=_BE).encryptor()
    return enc.update(block) + enc.finalize()


def shake(label: bytes, data: bytes, n: int) -> bytes:
    return hashlib.shake_256(label + data).digest(n)


def cascade_mac(key: bytes, msg: bytes) -> bytes:
    """Key-chaining ('cascade') MAC of Ghosal et al. (Inscrypt 2023), Fig. 2:
    sk_1 = F_k(c_1), sk_i = F_{sk_{i-1}}(c_i), tag = F_{sk_{n-1}}(c_n).
    Only secure for fixed-length inputs; all our codes use fixed |m|."""
    if len(msg) % B:
        msg = msg + b"\x00" * (B - len(msg) % B)
    k = key
    for i in range(0, len(msg), B):
        k = aes_ecb_block(k, msg[i:i + B])
    return k  # final chaining value is the tag (tau bits)


def cfb_enc(key, iv, data):
    e = Cipher(algorithms.AES(key), _CFB(iv), backend=_BE).encryptor()
    return e.update(data) + e.finalize()


def cfb_dec(key, iv, data):
    d = Cipher(algorithms.AES(key), _CFB(iv), backend=_BE).decryptor()
    return d.update(data) + d.finalize()


def ctr(key, iv, data):
    e = Cipher(algorithms.AES(key), modes.CTR(iv), backend=_BE).encryptor()
    return e.update(data) + e.finalize()


BOT = None  # decoding failure symbol


# --------------------------------------------------------------------------
# 1. Construction of Ghosal et al. (Inscrypt 2023), Sec. 3.2
# --------------------------------------------------------------------------
class ConfNMC:
    name = "Conf (InsCrypt'23)"
    LOG2TAU_SQ = 49                         # log^2(128) = 7^2
    LAM = 2 * TAU + LOG2TAU_SQ              # lambda = 2 tau + log^2 tau = 305
    SK = (2 * LAM + 7) // 8                 # |sk| = 2 lambda bits -> 77 bytes
    R = TAU // 8                            # |r| = tau
    H = TAU // 8                            # |h1| = tau
    T = TAU // 8                            # |tag| = tau

    def __init__(self, mlen):
        if mlen < 1:   # the cascade on an empty ciphertext would output its key
            raise ValueError("Pi_G needs a non-empty message")
        self.mlen = mlen

    def prg(self, sk):
        out = shake(b"PRG", sk, self.mlen + 16)
        return out[: self.mlen], out[self.mlen:]     # (r1, r2 = k)

    def hz(self, r, sk):
        return hashlib.sha256(b"hz" + r + sk).digest()[: self.H]

    def right_from_left(self, left, m):
        """Right half is a DETERMINISTIC function of (left, m): the root cause
        of the attack in Sec. 4 of the paper."""
        if len(m) != self.mlen:
            raise ValueError("message length differs from mlen")
        r, sk = left[: self.R], left[self.R:]
        r1, k = self.prg(sk)
        c = cfb_enc(k, r, bytes(a ^ b for a, b in zip(m, r1)))   # IV = r
        tag = cascade_mac(k, c)                                   # same key k
        h1 = self.hz(r, sk)
        return c + tag + h1

    def enc(self, m):
        left = os.urandom(self.R) + os.urandom(self.SK)
        return left, self.right_from_left(left, m)

    def dec(self, left, right):
        if len(left) != self.R + self.SK or len(right) != self.mlen + self.T + self.H:
            return BOT
        r, sk = left[: self.R], left[self.R:]
        c = right[: self.mlen]
        tag = right[self.mlen: self.mlen + self.T]
        h1 = right[self.mlen + self.T:]
        if not hmac.compare_digest(self.hz(r, sk), h1):
            return BOT
        r1, k = self.prg(sk)
        if not hmac.compare_digest(cascade_mac(k, c), tag):
            return BOT
        x = cfb_dec(k, r, c)
        return bytes(a ^ b for a, b in zip(x, r1))

    def overhead_bits(self):
        return 8 * (self.R + self.SK + self.T + self.H)


# --------------------------------------------------------------------------
# 2. Repaired standard-model construction Pi_AE
# --------------------------------------------------------------------------
class RepNMC:
    name = "Pi_AE (repaired)"
    # leakage needed by the proof: lambda = l_h + l_u + 1 with l_h = 2 tau, l_u = tau
    K = (4 * TAU + 1 + 7) // 8   # kappa >= lambda + tau = 4 tau + 1 bits -> 65 bytes
    RHO = TAU // 8               # hash randomness
    SIG = TAU // 8               # fresh IV, stored on the RIGHT
    T = TAU // 8
    H = 2 * TAU // 8             # collision-resistant hash output

    def __init__(self, mlen):
        self.mlen = mlen

    def kdf(self, k, sigma):
        # keys depend on the fresh public sigma: a leakage function fixed
        # before sigma is drawn cannot compute them (see Lemma on LR-IND)
        out = shake(b"KDF", k + sigma, 32)
        return out[:16], out[16:]            # independent (k_e, k_m)

    def hz(self, k, rho):
        return hashlib.sha256(b"hz" + rho + k).digest()[: self.H]

    def ae_enc(self, k, m):
        if len(m) != self.mlen:
            raise ValueError("message length differs from mlen")
        sigma = os.urandom(self.SIG)
        ke, km = self.kdf(k, sigma)
        c = ctr(ke, sigma, m)
        t = cascade_mac(km, sigma + c)
        return sigma + c + t

    def ae_dec(self, k, ct):
        if len(ct) != self.SIG + self.mlen + self.T:   # wrong length -> reject
            return BOT
        sigma, c, t = ct[: self.SIG], ct[self.SIG: self.SIG + self.mlen], ct[self.SIG + self.mlen:]
        ke, km = self.kdf(k, sigma)
        if not hmac.compare_digest(cascade_mac(km, sigma + c), t):
            return BOT
        return ctr(ke, sigma, c)

    def right_from_left(self, left, m):   # randomized: needs fresh sigma
        k, rho = left[: self.K], left[self.K:]
        return self.ae_enc(k, m) + self.hz(k, rho)

    def enc(self, m):
        left = os.urandom(self.K) + os.urandom(self.RHO)
        return left, self.right_from_left(left, m)

    def dec(self, left, right):
        if len(left) != self.K + self.RHO or len(right) != self.SIG + self.mlen + self.T + self.H:
            return BOT
        k, rho = left[: self.K], left[self.K:]
        ct, h = right[:-self.H], right[-self.H:]
        if not hmac.compare_digest(self.hz(k, rho), h):
            return BOT
        return self.ae_dec(k, ct)

    def overhead_bits(self):
        return 8 * (self.K + self.RHO + self.SIG + self.T + self.H)


# --------------------------------------------------------------------------
# 3. Random-oracle construction Pi_RO
# --------------------------------------------------------------------------
class RomNMC:
    name = "Pi_RO"
    K = 2 * TAU // 8   # kappa = 2 tau (bound linear in the number of queries); kappa = tau gives |m|+3tau
    SIG = TAU // 8
    T = TAU // 8

    def __init__(self, mlen):
        self.mlen = mlen

    def G(self, k, sigma):
        return shake(b"G", k + sigma, self.mlen)

    def Hh(self, k, sigma, c):
        return hashlib.sha256(b"H" + k + sigma + c).digest()[: self.T]

    def right_from_left(self, left, m):
        if len(m) != self.mlen:   # zip() below would silently truncate
            raise ValueError("message length differs from mlen")
        sigma = os.urandom(self.SIG)
        c = bytes(a ^ b for a, b in zip(m, self.G(left, sigma)))
        return sigma + c + self.Hh(left, sigma, c)

    def enc(self, m):
        left = os.urandom(self.K)
        return left, self.right_from_left(left, m)

    def dec(self, left, right):
        if len(left) != self.K or len(right) != self.SIG + self.mlen + self.T:
            return BOT
        sigma, c, t = right[: self.SIG], right[self.SIG: self.SIG + self.mlen], right[self.SIG + self.mlen:]
        if not hmac.compare_digest(self.Hh(left, sigma, c), t):
            return BOT
        return bytes(a ^ b for a, b in zip(c, self.G(left, sigma)))

    def overhead_bits(self):
        return 8 * (self.K + self.SIG + self.T)


SCHEMES = [ConfNMC, RepNMC, RomNMC]
