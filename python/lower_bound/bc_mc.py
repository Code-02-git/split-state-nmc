"""Attack A (standard model, affine hash u) against toy FKM18 code (k,E_k(m)) and toy
BFRV22 code (k,E_k(m||rho)); E = 6-round Feistel on 24 bits with SHA-256 rounds, key 16 bits."""
import hashlib, random, sys
KB,BL=16,24; H=BL//2
def F(k,i,x): return int.from_bytes(hashlib.sha256(f"{k}|{i}|{x}".encode()).digest()[:4],'big')&((1<<H)-1)
def E(k,x):
    l,r=x>>H,x&((1<<H)-1)
    for i in range(6): l,r=r,l^F(k,i,r)
    return (l<<H)|r
def D(k,y):
    l,r=y>>H,y&((1<<H)-1)
    for i in reversed(range(6)): l,r=r^F(k,i,l),l
    return (l<<H)|r
def affine(rng,inb,outb):
    rows=[rng.getrandbits(inb) for _ in range(outb)]; b=rng.getrandbits(outb)
    return lambda x: int(''.join(str(bin(r&x).count('1')&1) for r in rows),2)^b
rng=random.Random(int(sys.argv[1])); T=int(sys.argv[2])
for s in (0,1,2,3,4):
    n=BL-s; m0,m1,ms=0,(1<<n)-1,0x2A
    encR=lambda k,m,rho: E(k,(m<<s)|rho)
    dec=lambda k,R: D(k,R)>>s
    hit=[0,0]
    for b,m in enumerate((m0,m1)):
        for _ in range(T):
            u=affine(rng,BL,KB+s); k=rng.getrandbits(KB); rho=rng.getrandbits(s) if s else 0
            R=encR(k,m,rho); rt=rng.getrandbits(s) if s else 0
            Rt=encR(k,m0,rt)
            kL=u(Rt)>>s
            co=u(R); k2=co>>s; r2=co&((1<<s)-1)
            Rs=encR(k2,ms,r2)
            y='same' if (kL==k and Rs==R) else dec(kL,Rs)
            hit[b]+=(y==ms)
    print(f"s={s} ({'FKM18' if s==0 else 'BFRV22-style'}): adv={(hit[0]-hit[1])/T:.4f} vs 2^-s={2**-s:.4f}")
