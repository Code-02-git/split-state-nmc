/* pi_g.c -- PI_G (Inscrypt 2023): L = r || k0, R = c || tag || h1, all coins in L.
 *   (r1, k) = SHAKE256("PRG" || k0, n + 16), c = AES-128-CFB_k(r, m ^ r1),
 *   tag = Casc_k(c), h1 = trunc128 SHA256("hz" || r || k0).
 * Right half is deterministic in (L, m): this is what the attack exploits. */
#include "../include/nmc.h"
#include "prim.h"
#include <stdlib.h>
#include <string.h>

static size_t g_rlen(size_t n) { return n + NMC_TAU_BYTES + NMC_TAU_BYTES; }

void nmc_g_right(const uint8_t L[NMC_G_LEFT], const uint8_t *m, size_t n, uint8_t *R) {
    /* the cascade on an empty c would output its key, so PI_G needs n >= 1 */
    if (n == 0 || n > NMC_MAX_MSG) nmc_die("PI_G needs 1 <= n <= NMC_MAX_MSG");
    const uint8_t *r = L, *k0 = L + NMC_TAU_BYTES;
    uint8_t *prg = nmc_xmalloc(n + 16), *x = nmc_xmalloc(n), h[32];
    nmc_shake("PRG", k0, NMC_G_SEED, NULL, 0, prg, n + 16);
    for (size_t i = 0; i < n; i++) x[i] = m[i] ^ prg[i];
    nmc_aes(0, 1, prg + n, r, x, n, R);
    nmc_cascade(prg + n, R, n, R + n);
    nmc_sha256("hz", r, NMC_TAU_BYTES, k0, NMC_G_SEED, NULL, 0, NULL, 0, h);
    memcpy(R + n + NMC_TAU_BYTES, h, NMC_TAU_BYTES);
    nmc_wipe(prg, n + 16);
    nmc_wipe(x, n);
    free(prg);
    free(x);
}
static void g_enc(const uint8_t *m, size_t n, uint8_t *L, uint8_t *R) {
    nmc_rand(L, NMC_G_LEFT);
    nmc_g_right(L, m, n, R);
}
static int g_dec(const uint8_t *L, size_t Ll, const uint8_t *R, size_t Rl, size_t n, uint8_t *m) {
    if (n == 0 || n > NMC_MAX_MSG || Ll != NMC_G_LEFT || Rl != g_rlen(n)) return 0;
    const uint8_t *r = L, *k0 = L + NMC_TAU_BYTES, *c = R, *tag = R + n, *h1 = tag + NMC_TAU_BYTES;
    uint8_t h[32], t[16], *prg = nmc_xmalloc(n + 16);
    int ok = 0;
    nmc_sha256("hz", r, NMC_TAU_BYTES, k0, NMC_G_SEED, NULL, 0, NULL, 0, h);
    if (nmc_ct_eq(h, h1, NMC_TAU_BYTES)) {
        nmc_shake("PRG", k0, NMC_G_SEED, NULL, 0, prg, n + 16);
        nmc_cascade(prg + n, c, n, t);
        if (nmc_ct_eq(t, tag, NMC_TAU_BYTES)) {
            nmc_aes(0, 0, prg + n, r, c, n, m);
            for (size_t i = 0; i < n; i++) m[i] ^= prg[i];
            ok = 1;
        }
    }
    nmc_wipe(prg, n + 16);
    free(prg);
    return ok;
}
const nmc_scheme NMC_PI_G = {"Pi_G (Inscrypt'23)", NMC_G_LEFT, g_rlen, g_enc, g_dec, nmc_g_right};
