/* nmc_fuzz [iterations]: robustness checks on adversarial inputs.
 *  message lengths 0..200 bytes (1..200 for PI_G, which needs n >= 1)
 *  - random (L, R) of the correct lengths must decode to bottom (forgery probability 2^-128)
 *  - honest halves cut or extended to random wrong lengths in [0, |X| + 64] must be rejected without crashing
 *  - random one- and two-byte corruptions of honest codewords must be rejected (not merely
 *    decoded to the same message) */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../src/prim.h"
#include "common.h"

int main(int argc, char **argv) {
    long iters = argc > 1 ? atol(argv[1]) : 20000;
    int bad = 0;
    for (int s = 0; s < 3; s++) {
        const nmc_scheme *S = SCHEMES[s];
        long accepted = 0, lenfail = 0, corrupt = 0;
        for (long it = 0; it < iters; it++) {
            uint8_t nb; nmc_rand(&nb, 1);
            size_t n = (S == &NMC_PI_G) ? 1 + nb % 200 : nb % 201, Rl = S->right_len(n), Ll = S->left_len;
            uint8_t *L = nmc_xmalloc(Ll + 64), *R = nmc_xmalloc(Rl + 64), *m = nmc_xmalloc(n), *y = nmc_xmalloc(n);
            nmc_rand(L, Ll + 64); nmc_rand(R, Rl + 64);
            if (S->dec(L, Ll, R, Rl, n, y)) accepted++;                       /* random codeword */
            uint8_t d[4]; nmc_rand(d, 4);                                     /* random lengths */
            size_t wl = (size_t)(d[0] | d[1] << 8) % (Ll + 65), wr = (size_t)(d[2] | d[3] << 8) % (Rl + 65);
            nmc_rand(m, n); S->enc(m, n, L, R);                               /* honest codeword, wrong lengths */
            if ((wl != Ll || wr != Rl) && S->dec(L, wl, R, wr, n, y)) lenfail++;
            uint8_t pos[3]; nmc_rand(pos, 3);
            uint8_t *X = (pos[0] & 1) ? L : R; size_t Xl = (pos[0] & 1) ? Ll : Rl;
            X[pos[1] % Xl] ^= (uint8_t)(pos[2] | 1);
            if (pos[0] & 2) X[(pos[1] * 31u) % Xl] ^= 0x5a;
            if (S->dec(L, Ll, R, Rl, n, y)) corrupt++;                        /* corrupted codeword must be rejected */
            free(L); free(R); free(m); free(y);
        }
        printf("%-20s %ld iterations: random accepted %ld, wrong length accepted %ld, corrupted accepted %ld\n",
               S->name, iters, accepted, lenfail, corrupt);
        bad += accepted || lenfail || corrupt;
    }
    return bad ? 1 : 0;
}
