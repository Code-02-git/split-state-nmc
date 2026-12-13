/* nmc_attack N: the split-state tampering attack of Proposition 1, N trials per message.
 *   f_L(L) = g(psi(L, m0)),  f_R(R) = psi(g(R), m*),  D(y) = [y == m*],  g = SHAKE256("g" || .) */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../src/prim.h"
#include "common.h"

int main(int argc, char **argv) {
    int T = argc > 1 ? atoi(argv[1]) : 5000;
    const size_t n = 64;
    uint8_t m0[64], m1[64], ms[64], y[64];
    int bad = 0;
    if (T <= 0) nmc_die("trial count must be positive");
    memset(m0, 0x00, n); memset(m1, 0xff, n); memset(ms, 0x42, n);
    printf("Attack (Prop. 1), |m| = 64 B, %d trials per message\n", T);
    for (int s = 0; s < 3; s++) {
        const nmc_scheme *S = SCHEMES[s];
        size_t Ll = S->left_len, Rl = S->right_len(n);
        uint8_t *L = nmc_xmalloc(Ll), *R = nmc_xmalloc(Rl), *Lp = nmc_xmalloc(Ll), *Rp = nmc_xmalloc(Rl),
                *Rt = nmc_xmalloc(Rl), *Ls = nmc_xmalloc(Ll);
        int hit[2] = {0, 0}, same[2] = {0, 0};
        for (int b = 0; b < 2; b++)
            for (int i = 0; i < T; i++) {
                S->enc(b ? m1 : m0, n, L, R);
                S->psi(L, m0, n, Rt);                      /* f_L: re-encode m0 under L */
                nmc_shake("g", Rt, Rl, NULL, 0, Lp, Ll);
                nmc_shake("g", R, Rl, NULL, 0, Ls, Ll);    /* f_R: L* = g(R) */
                S->psi(Ls, ms, n, Rp);                     /*      re-encode m* under L* */
                if (!memcmp(Lp, L, Ll) && !memcmp(Rp, R, Rl)) { same[b]++; continue; }
                if (S->dec(Lp, Ll, Rp, Rl, n, y) && !memcmp(y, ms, n)) hit[b]++;
            }
        printf("  %-20s m0 -> m*: %5d   m1 -> m*: %5d   same*: %d/%d   advantage %.3f\n", S->name, hit[0],
               hit[1], same[0], same[1], (hit[0] - hit[1]) / (double)T);
        free(L); free(R); free(Lp); free(Rp); free(Rt); free(Ls);
        /* expected: PI_G broken with advantage 1, PI_AE / PI_RO never hit */
        if (S == &NMC_PI_G ? (hit[0] != T || hit[1] != 0) : (hit[0] || hit[1])) {
            printf("  UNEXPECTED attack outcome for %s\n", S->name); bad = 1;
        }
    }
    return bad;
}
