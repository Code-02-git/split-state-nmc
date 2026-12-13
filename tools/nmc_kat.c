/* nmc_kat: print the right half for fixed coins (hex in, hex out)
 *   nmc_kat ro K SIGMA M      nmc_kat ae K RHO SIGMA M      nmc_kat g LEFT M */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../src/prim.h"
#include "common.h"

static size_t unhex(const char *h, uint8_t *o, size_t cap) {
    size_t len = strlen(h), n = len / 2;
    if (len % 2 || n > cap) nmc_die("hex input has odd length or is too long");
    for (size_t i = 0; i < n; i++) {
        unsigned v = 0;
        if (!strchr("0123456789abcdefABCDEF", h[2 * i]) || !strchr("0123456789abcdefABCDEF", h[2 * i + 1]) ||
            sscanf(h + 2 * i, "%2x", &v) != 1)
            nmc_die("bad hex digit");
        o[i] = (uint8_t)v;
    }
    return n;
}
static void need(size_t got, size_t want, const char *what) {
    if (got != want) { fprintf(stderr, "error: %s must be %zu bytes\n", what, want); exit(2); }
}
static void phex(const uint8_t *p, size_t n) { for (size_t i = 0; i < n; i++) printf("%02x", p[i]); printf("\n"); }

int main(int argc, char **argv) {
    static uint8_t a[NMC_AE_LEFT + NMC_G_LEFT], s[NMC_TAU_BYTES], m[4096], R[4096 + 64];
    if (argc == 5 && !strcmp(argv[1], "ro")) {
        need(unhex(argv[2], a, NMC_RO_KEY), NMC_RO_KEY, "k");
        need(unhex(argv[3], s, sizeof s), NMC_TAU_BYTES, "sigma");
        size_t n = unhex(argv[4], m, sizeof m);
        nmc_ro_right(a, s, m, n, R); phex(R, NMC_PI_RO.right_len(n)); return 0;
    }
    if (argc == 6 && !strcmp(argv[1], "ae")) {
        need(unhex(argv[2], a, NMC_AE_KEY), NMC_AE_KEY, "k");
        need(unhex(argv[3], a + NMC_AE_KEY, NMC_TAU_BYTES), NMC_TAU_BYTES, "rho");
        need(unhex(argv[4], s, sizeof s), NMC_TAU_BYTES, "sigma");
        size_t n = unhex(argv[5], m, sizeof m);
        nmc_ae_right(a, s, m, n, R); phex(R, NMC_PI_AE.right_len(n)); return 0;
    }
    if (argc == 4 && !strcmp(argv[1], "g")) {
        need(unhex(argv[2], a, NMC_G_LEFT), NMC_G_LEFT, "left half");
        size_t n = unhex(argv[3], m, sizeof m);
        nmc_g_right(a, m, n, R); phex(R, NMC_PI_G.right_len(n)); return 0;
    }
    fprintf(stderr, "usage: nmc_kat ro K SIGMA M | ae K RHO SIGMA M | g LEFT M   (hex)\n");
    return 2;
}
