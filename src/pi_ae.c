/* pi_ae.c -- PI_AE:  L = k || rho,  R = sigma || e || t || h
 *   (k_e || k_m) = SHAKE256("KDF" || k || sigma, 32 B), e = AES-128-CTR_{k_e}(sigma, m),
 *   t = Casc_{k_m}(sigma || e), h = SHA256("hz" || rho || k) */
#include "../include/nmc.h"
#include "prim.h"
#include <string.h>

static size_t ae_rlen(size_t n) { return NMC_TAU_BYTES + n + NMC_TAU_BYTES + NMC_AE_HASH; }

void nmc_ae_right(const uint8_t L[NMC_AE_LEFT], const uint8_t sigma[NMC_TAU_BYTES],
                  const uint8_t *m, size_t n, uint8_t *R) {
    const uint8_t *k = L, *rho = L + NMC_AE_KEY;
    uint8_t keys[32], *e = R + NMC_TAU_BYTES;
    if (n > NMC_MAX_MSG) nmc_die("message too long");
    memcpy(R, sigma, NMC_TAU_BYTES);
    nmc_shake("KDF", k, NMC_AE_KEY, sigma, NMC_TAU_BYTES, keys, 32);
    nmc_aes(1, 1, keys, sigma, m, n, e);
    nmc_cascade(keys + 16, R, NMC_TAU_BYTES + n, e + n);
    nmc_sha256("hz", rho, NMC_TAU_BYTES, k, NMC_AE_KEY, NULL, 0, NULL, 0, e + n + NMC_TAU_BYTES);
    nmc_wipe(keys, sizeof keys);
}
static void ae_psi(const uint8_t *L, const uint8_t *m, size_t n, uint8_t *R) {
    uint8_t s[NMC_TAU_BYTES];
    nmc_rand(s, sizeof s);
    nmc_ae_right(L, s, m, n, R);
}
static void ae_enc(const uint8_t *m, size_t n, uint8_t *L, uint8_t *R) {
    if (n > NMC_MAX_MSG) nmc_die("message too long");
    nmc_rand(L, NMC_AE_LEFT);
    ae_psi(L, m, n, R);
}
static int ae_dec(const uint8_t *L, size_t Ll, const uint8_t *R, size_t Rl, size_t n, uint8_t *m) {
    uint8_t h[32], keys[32], t[16];
    int ok = 0;
    if (n > NMC_MAX_MSG || Ll != NMC_AE_LEFT || Rl != ae_rlen(n)) return 0;
    const uint8_t *k = L, *rho = L + NMC_AE_KEY, *sig = R, *e = R + NMC_TAU_BYTES, *tag = e + n,
                  *hh = tag + NMC_TAU_BYTES;
    nmc_sha256("hz", rho, NMC_TAU_BYTES, k, NMC_AE_KEY, NULL, 0, NULL, 0, h);
    if (!nmc_ct_eq(h, hh, NMC_AE_HASH)) return 0;
    nmc_shake("KDF", k, NMC_AE_KEY, sig, NMC_TAU_BYTES, keys, 32);
    nmc_cascade(keys + 16, R, NMC_TAU_BYTES + n, t);
    if (nmc_ct_eq(t, tag, NMC_TAU_BYTES)) {
        nmc_aes(1, 1, keys, sig, e, n, m);
        ok = 1;
    }
    nmc_wipe(keys, sizeof keys);
    return ok;
}
const nmc_scheme NMC_PI_AE = {"Pi_AE", NMC_AE_LEFT, ae_rlen, ae_enc, ae_dec, ae_psi};
