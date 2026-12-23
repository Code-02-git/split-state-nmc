from math import log2
worstL=worstR=1e9
for tau in range(3,257):
    for n in range(tau+1,tau+40):
        eps=2.0**-tau; gam=min(1,eps+2.0**-n)
        lL=log2(1/gam); beta=2*(eps+gam)/(1-eps-gam); lR=log2((2**n-1)/beta) if n<1000 else None
        worstL=min(worstL,lL-tau); worstR=min(worstR,lR-(n+tau))
print("min (log(1/gamma)-tau) =",worstL,"  min (log((N-1)/beta)-(n+tau)) =",worstR)
