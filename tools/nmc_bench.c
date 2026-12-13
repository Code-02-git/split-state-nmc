/* nmc_bench: median encode / decode time (microseconds), 501 repetitions */
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include "../src/prim.h"
#include "common.h"

static double now_us(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (double)t.tv_sec * 1e6 + (double)t.tv_nsec / 1e3; }
static int cmpd(const void *a, const void *b) { double x = *(const double *)a, y = *(const double *)b; return (x > y) - (x < y); }

int main(void) {
    const size_t sizes[] = {16, 256, 4096, 65536}, reps = 501;
    printf("%-20s %8s %18s %18s %18s %18s\n", "code", "ovh-bits", "16 B", "256 B", "4 KiB", "64 KiB");
    for (int s = 0; s < 3; s++) {
        const nmc_scheme *S = SCHEMES[s];
        printf("%-20s %8zu", S->name, 8 * (S->left_len + S->right_len(0)));
        for (size_t i = 0; i < 4; i++) {
            size_t n = sizes[i], Rl = S->right_len(n);
            uint8_t *m = nmc_xmalloc(n), *m2 = nmc_xmalloc(n), *L = nmc_xmalloc(S->left_len), *R = nmc_xmalloc(Rl);
            double *te = nmc_xmalloc(reps * sizeof(double)), *td = nmc_xmalloc(reps * sizeof(double));
            nmc_rand(m, n);
            for (size_t r = 0; r < reps; r++) {
                double t0 = now_us(); S->enc(m, n, L, R);
                double t1 = now_us(); if (!S->dec(L, S->left_len, R, Rl, n, m2)) nmc_die("decode failed");
                double t2 = now_us(); te[r] = t1 - t0; td[r] = t2 - t1;
            }
            qsort(te, reps, sizeof(double), cmpd); qsort(td, reps, sizeof(double), cmpd);
            printf("  %7.2f / %7.2f", te[reps / 2], td[reps / 2]);
            free(m); free(m2); free(L); free(R); free(te); free(td);
        }
        printf("\n");
    }
    return 0;
}
