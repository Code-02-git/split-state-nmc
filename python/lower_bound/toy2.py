"""Checks the two lemmas behind the length bound on random toy codes (exact).
(1) left-entropy lemma: some ordered pair (m1,m2) has Adv(attack C) >= gamma-(1-gamma)/(N-1)
(2) all but one message have c(m) <= beta = 2(eps+gamma)/(1-eps-gamma), where eps = best
    advantage found by attacks A and B' over all triples (a lower bound on the true eps)."""
import random, sys, itertools
from fractions import Fraction as F
import os
src=open(os.path.join(os.path.dirname(os.path.abspath(__file__)),'toy.py')).read().split('rng=random.Random')[0]
ns={}; exec(src,ns)
rand_code,attackA_exact,attackB_exact,stats,SAME=ns['rand_code'],ns['attackA_exact'],ns['attackB_exact'],ns['stats'],ns['SAME']

def attackC_exact(code,m1,m2,m3,lstar,nW,nP):
    a,psi,dec=code; ws=[w for w in range(nW) if a[w]==lstar]; res=[]
    for m in (m1,m2):
        tot=0
        for w in range(nW):
            for p in range(nP):
                L=a[w]; R=psi[(L,m,p)]
                x=dec[(lstar,R)]; t=m3 if x==m1 else m1
                for p1 in range(nP):
                    Rs=psi[(lstar,t,p1)]
                    y=SAME if (L==lstar and Rs==R) else dec[(lstar,Rs)]
                    tot+=(y==m3)
        res.append(F(tot,nW*nP*nP))
    return res[0]-res[1]

rng=random.Random(int(sys.argv[1])); cnt=0
for trial in range(int(sys.argv[2])):
    nW=rng.randint(1,4); nL=rng.randint(1,3); nP=rng.randint(1,3); M=[0,1,2,3]; nR=rng.randint(4*nP,4*nP+3)
    code=rand_code(rng,nW,nL,nP,M,nR); a=code[0]
    gam,c,d=stats(code,M,nW,nP,nL)
    lstar=max(range(nL),key=lambda l:sum(1 for w in range(nW) if a[w]==l))
    N=len(M); bestC=max(attackC_exact(code,x,y,z,lstar,nW,nP) for x,y,z in itertools.permutations(M,3))
    assert bestC>=gam-(1-gam)/(N-1),(bestC,gam)
    eps=F(0)
    for x,y,z in itertools.permutations(M,3):
        eps=max(eps,attackA_exact(code,M,x,y,z,nW,nP,nL,nR),attackB_exact(code,M,x,y,z,nW,nP))
    if eps+gam<1:
        beta=2*(eps+gam)/(1-eps-gam)
        bad=[m for m in M if c[m]>beta]
        assert len(bad)<=1,(bad,c,beta)
    cnt+=1
print("trials",cnt,"lemmas hold")
