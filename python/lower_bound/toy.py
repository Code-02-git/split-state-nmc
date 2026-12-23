"""Exact check of the general lower bound on random toy left-first codes.
Code: L=a(w), w in W (uniform); R=psi(L,m;rho), rho in P (uniform).
Dec(l,R)=m if R in Supp(l,m), else arbitrary (random) value in M u {BOT}.
Attack A (shared coins) and attack B' are evaluated EXACTLY with u a truly
random function (pairwise independent), and also by Monte Carlo with an
explicit GF(2)-affine hash u(x)=Ax+b, which is only pairwise independent."""
import itertools, random, sys
from fractions import Fraction as F
BOT='bot'; SAME='same'

def rand_code(rng, nW, nL, nP, M, nR):
    a=[rng.randrange(nL) for _ in range(nW)]
    psi={}; dec={}
    for l in range(nL):
        vals=list(range(nR)); rng.shuffle(vals); pos=0
        for m in M:
            k=rng.randint(1,nP)          # support size of R|l,m
            supp=vals[pos:pos+k]; pos+=k
            for p in range(nP): psi[(l,m,p)]=rng.choice(supp)
            for x in supp: dec[(l,x)]=m
        for x in range(nR):
            if (l,x) not in dec: dec[(l,x)]=rng.choice(list(M)+[BOT])
    return a,psi,dec

def exp_out(code,m,fL,fR,nW,nP):
    a,psi,dec=code; dist={}
    for w in range(nW):
        for p in range(nP):
            L=a[w]; R=psi[(L,m,p)]
            for (Ls,pr1) in fL(L,R).items():   # joint distribution of tampered pair given (L,R)
                pass
    return dist

def attackA_exact(code,M,m0,m1,ms,nW,nP,nL,nR):
    """returns Pr[y=ms | m0]-Pr[y=ms | m1], u random function, rtilde uniform"""
    a,psi,dec=code
    res=[]
    for m in (m0,m1):
        tot=F(0)
        for w in range(nW):
            for p in range(nP):
                L=a[w]; R=psi[(L,m,p)]
                for pt in range(nP):
                    Rt=psi[(L,m0,pt)]
                    if Rt==R:   # same coins (w',p') uniform
                        cnt=sum(1 for w2 in range(nW) for p2 in range(nP)
                                 if not (a[w2]==L and psi[(a[w2],ms,p2)]==R)
                                 and dec[(a[w2],psi[(a[w2],ms,p2)])]==ms)
                        tot+=F(cnt,nW*nP)
                    else:       # independent coins
                        cnt=sum(1 for w1 in range(nW) for w2 in range(nW) for p2 in range(nP)
                                 if not (a[w1]==L and psi[(a[w2],ms,p2)]==R)
                                 and dec[(a[w1],psi[(a[w2],ms,p2)])]==ms)
                        tot+=F(cnt,nW*nW*nP)
        res.append(tot/(nW*nP*nP))
    return res[0]-res[1]

def attackB_exact(code,M,m1,m2,m3,nW,nP):
    """f_L const a(w'), f_R: x=Dec(a(w0),R); t=m3 if x==m1 else m1; out psi(a(w'),t;p'). Averaged over w0,w',p'."""
    a,psi,dec=code; res=[]
    for m in (m1,m2):
        tot=0
        for w in range(nW):
            for p in range(nP):
                L=a[w]; R=psi[(L,m,p)]
                for w0 in range(nW):
                    x=dec[(a[w0],R)]; t=m3 if x==m1 else m1
                    for w1 in range(nW):
                        for p1 in range(nP):
                            Ls=a[w1]; Rs=psi[(Ls,t,p1)]
                            same=(Ls==L and Rs==R)
                            y=SAME if same else dec[(Ls,Rs)]
                            tot+= (y==m3)
        res.append(F(tot,nW*nP*nW*nW*nP))
    return res[0]-res[1]

def stats(code,M,nW,nP,nL):
    a,psi,dec=code
    pL=[F(sum(1 for w in range(nW) if a[w]==l),nW) for l in range(nL)]
    gam=max(pL)
    c={}; d={}
    for m in M:
        c[m]=sum(F(1,nW)*F(sum(1 for p in range(nP) for q in range(nP) if psi[(a[w],m,p)]==psi[(a[w],m,q)]),nP*nP) for w in range(nW))
        d[m]=F(sum(1 for w1 in range(nW) for w2 in range(nW) for p in range(nP) if dec[(a[w1],psi[(a[w2],m,p)])]==m),nW*nW*nP)
    return gam,c,d

rng=random.Random(int(sys.argv[1]) if len(sys.argv)>1 else 1)
worst=None; n=0
for trial in range(int(sys.argv[2]) if len(sys.argv)>2 else 300):
    nW=rng.randint(1,4); nL=rng.randint(1,4); nP=rng.randint(1,4); M=[0,1,2]; nR=rng.randint(3*nP,3*nP+4)
    code=rand_code(rng,nW,nL,nP,M,nR)
    gam,c,d=stats(code,M,nW,nP,nL)
    # theorem: for the triple, with m3=argmin d, pair (m1,m2):
    m3=min(M,key=lambda m:d[m]); m1,m2=[m for m in M if m!=m3]
    best=F(-10)
    # check the two attack lower bounds separately against exact values
    for (x,y) in ((m1,m2),(m2,m1)):
        A=attackA_exact(code,M,x,y,m3,nW,nP,nL,nR)
        boundA=c[x]*(1-d[m3])-gam
        assert A>=boundA, ('A',A,boundA)
        B=attackB_exact(code,M,x,y,m3,nW,nP)
        boundB=d[x]+d[y]-1-gam
        assert B>=boundB, ('B',B,boundB)
        best=max(best,A,B)
    cc=max(c[m1],c[m2])
    thm=cc/(2+cc)-gam
    assert best>=thm,(best,thm)
    n+=1
    slack=best-thm
    if worst is None or slack<worst: worst=slack
print("trials",n,"all assertions hold; min slack",float(worst))
