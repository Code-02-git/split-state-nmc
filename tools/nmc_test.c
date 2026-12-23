/* nmc_test: round-trip, single-bit-flip (L and R) and wrong-length tests */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../src/prim.h"
#include "common.h"

int main(void) {
    const size_t sizes[] = {0, 1, 16, 64, 1000, 4096};
    int total = 0;
    for (int s = 0; s < 3; s++) {
        const nmc_scheme *S = SCHEMES[s];
        int fails = 0;
        for (size_t i = 0; i < sizeof sizes / sizeof *sizes; i++) {
            size_t n = sizes[i], Rl;
            if (n == 0 && S == &NMC_PI_G) continue;   /* PI_G is defined for n >= 1 only */
            Rl = S->right_len(n);
            uint8_t *m = nmc_xmalloc(n), *m2 = nmc_xmalloc(n), *L = nmc_xmalloc(S->left_len + 1), *R = nmc_xmalloc(Rl + 1);
            nmc_rand(m, n);
            L[S->left_len] = R[Rl] = 0;   /* one extra byte for the over-long length test */
            S->enc(m, n, L, R);
            if (!S->dec(L, S->left_len, R, Rl, n, m2) || memcmp(m, m2, n)) { fails++; printf("FAIL round-trip n=%zu\n", n); }
            S->psi(L, m, n, R);   /* a right half re-encoded under the same L must decode as well */
            if (!S->dec(L, S->left_len, R, Rl, n, m2) || memcmp(m, m2, n)) { fails++; printf("FAIL psi round-trip n=%zu\n", n); }
            for (size_t p = 0; p < Rl; p++) {            /* every byte of R */
                R[p] ^= 1;
                if (S->dec(L, S->left_len, R, Rl, n, m2)) { fails++; printf("FAIL flip R[%zu] n=%zu\n", p, n); }
                R[p] ^= 1;
            }
            for (size_t p = 0; p < S->left_len; p++) {   /* every byte of L */
                L[p] ^= 0x80;
                if (S->dec(L, S->left_len, R, Rl, n, m2)) { fails++; printf("FAIL flip L[%zu] n=%zu\n", p, n); }
                L[p] ^= 0x80;
            }
            if (S->dec(L, S->left_len, R, Rl - 1, n, m2) || S->dec(L, S->left_len - 1, R, Rl, n, m2) ||
                S->dec(L, S->left_len, R, Rl + 1, n, m2) || S->dec(L, S->left_len + 1, R, Rl, n, m2)) {
                fails++; printf("FAIL length n=%zu\n", n);
            }
            free(m); free(m2); free(L); free(R);
        }
        printf("%-20s round-trip, bit-flip (every byte of L and R) and length tests: %s\n", S->name,
               fails ? "FAILED" : "passed");
        total += fails;
    }
    return total ? 1 : 0;
}
