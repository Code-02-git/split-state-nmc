/* pi_ro.c -- PI_RO:  L = k,  R = sigma || m ^ G(k,sigma) || H(k,sigma,c)
 *   G = SHAKE256("G" || k || sigma, n),  H = trunc128 SHA256("H" || k || sigma || c) */
#include "../include/nmc.h"
#include "prim.h"
#include <string.h>

static size_t ro_rlen(size_t n) { return NMC_TAU_BYTES + n + NMC_TAU_BYTES; }

void nmc_ro_right(const uint8_t k[NMC_RO_KEY], const uint8_t sigma[NMC_TAU_BYTES],
                  const uint8_t *m, size_t n, uint8_t *R) {
    uint8_t *c = R + NMC_TAU_BYTES, t[32];
    if (n > NMC_MAX_MSG) nmc_die("message too long");
    memcpy(R, sigma, NMC_TAU_BYTES);
    nmc_shake("G", k, NMC_RO_KEY, sigma, NMC_TAU_BYTES, c, n);
    for (size_t i = 0; i < n; i++) c[i] ^= m[i];
    nmc_sha256("H", k, NMC_RO_KEY, sigma, NMC_TAU_BYTES, c, n, NULL, 0, t);
    memcpy(c + n, t, NMC_TAU_BYTES);
}
static void ro_psi(const uint8_t *L, const uint8_t *m, size_t n, uint8_t *R) {
    uint8_t s[NMC_TAU_BYTES];
    nmc_rand(s, sizeof s);
    nmc_ro_right(L, s, m, n, R);
}
static void ro_enc(const uint8_t *m, size_t n, uint8_t *L, uint8_t *R) {
    if (n > NMC_MAX_MSG) nmc_die("message too long");
    nmc_rand(L, NMC_RO_KEY);
    ro_psi(L, m, n, R);
}
static int ro_dec(const uint8_t *L, size_t Ll, const uint8_t *R, size_t Rl, size_t n, uint8_t *m) {
    uint8_t t[32];
    if (n > NMC_MAX_MSG || Ll != NMC_RO_KEY || Rl != ro_rlen(n)) return 0;
    const uint8_t *sig = R, *c = R + NMC_TAU_BYTES, *tag = c + n;
    nmc_sha256("H", L, NMC_RO_KEY, sig, NMC_TAU_BYTES, c, n, NULL, 0, t);
    if (!nmc_ct_eq(t, tag, NMC_TAU_BYTES)) return 0;
    nmc_shake("G", L, NMC_RO_KEY, sig, NMC_TAU_BYTES, m, n);
    for (size_t i = 0; i < n; i++) m[i] ^= c[i];
    return 1;
}
const nmc_scheme NMC_PI_RO = {"Pi_RO", NMC_RO_KEY, ro_rlen, ro_enc, ro_dec, ro_psi};
