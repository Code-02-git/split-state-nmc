"""Monte Carlo: attack A with an explicit GF(2)-affine (pairwise-independent) hash
against a toy Pi_RO (SHA-256 oracles), kappa=16, n=8, l_t=16, s=0..6."""
import hashlib, random, sys
K,N,T=16,8,16
def Hb(tag,*xs,bits):
    h=hashlib.sha256(tag+b'|'+b'|'.join(str(x).encode() for x in xs)).digest()
    return int.from_bytes(h,'big')>>(256-bits)
def enc(k,m,sig,s): c=m^Hb(b'G',k,sig,bits=N); return (sig,c,Hb(b'H',k,sig,c,bits=T))
def dec(k,R):
    sig,c,t=R
    return None if Hb(b'H',k,sig,c,bits=T)!=t else c^Hb(b'G',k,sig,bits=N)
def affine(rng,inb,outb):
    rows=[rng.getrandbits(inb) for _ in range(outb)]; b=rng.getrandbits(outb)
    def u(x):
        y=0
        for r in rows: y=(y<<1)|(bin(r&x).count('1')&1)
        return y^b
    return u
def pack(R,s): sig,c,t=R; return (((sig<<N)|c)<<T)|t
rng=random.Random(int(sys.argv[1])); trials=int(sys.argv[2])
m0,m1,ms=0x00,0xFF,0x42
for s in range(0,7):
    hit=[0,0]
    for b,m in enumerate((m0,m1)):
        for i in range(trials):
            u=affine(rng,s+N+T,K+s)           # fresh u and rtilde per trial = averaging
            k=rng.getrandbits(K); sig=rng.getrandbits(s) if s else 0
            R=enc(k,m,sig,s)
            rt=rng.getrandbits(s) if s else 0
            Rt=enc(k,m0,rt,s)
            co=u(pack(Rt,s)); kL=co>>s
            co2=u(pack(R,s)); k2=co2>>s; sig2=co2&((1<<s)-1)
            Rs=enc(k2,ms,sig2,s)
            y='same' if (kL==k and Rs==R) else dec(kL,Rs)
            hit[b]+=(y==ms)
    adv=(hit[0]-hit[1])/trials
    print(f"s={s}: measured adv={adv:.4f}  predicted ~2^-s={2**-s:.4f}")
