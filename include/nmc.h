/*
 * nmc.h -- split-state non-malleable codes (tau = 128):
 *   PI_RO : random-oracle code,   L = k (32 B),        R = sigma || c || t
 *   PI_AE : revised AE-based code, L = k (65 B) || rho, R = sigma || e || t || h
 *   PI_G  : earlier AE-based code (Inscrypt 2023), included only to demonstrate
 *           the tampering attack; it is NOT non-malleable. PI_G needs n >= 1.
 * All functions use OpenSSL 1.1.1 or 3.x (libcrypto). Research code, not side-channel hardened.
 * Buffers must not overlap (in particular the output m of dec must not alias L or R).
 * Encoders abort the process (nmc_die) on internal errors or n > NMC_MAX_MSG;
 * decoders never abort on malformed input: they return 0 (bottom).
 */
#ifndef NMC_H
#define NMC_H
#include <stddef.h>
#include <stdint.h>

#define NMC_TAU_BYTES 16   /* tau = 128 bits */
#define NMC_RO_KEY 32      /* kappa = 256 bits */
#define NMC_AE_KEY 65      /* kappa = 4 tau + 1 = 513 bits, rounded up */
#define NMC_AE_LEFT (NMC_AE_KEY + NMC_TAU_BYTES)
#define NMC_AE_HASH 32     /* l_h = 2 tau */
#define NMC_G_SEED 77      /* |k0| = 2 lambda = 610 bits, rounded up */
#define NMC_G_LEFT (NMC_TAU_BYTES + NMC_G_SEED)
#define NMC_MAX_MSG (1u << 20)   /* longest supported message: 1 MiB */

typedef struct {
    const char *name;
    size_t left_len;                          /* |L| in bytes */
    size_t (*right_len)(size_t n);            /* |R| in bytes for an n-byte message */
    /* encode m (n bytes) into L (left_len bytes) and R (right_len(n) bytes) */
    void (*enc)(const uint8_t *m, size_t n, uint8_t *L, uint8_t *R);
    /* decode; returns 1 and writes n bytes to m, or 0 for bottom */
    int (*dec)(const uint8_t *L, size_t Ll, const uint8_t *R, size_t Rl, size_t n, uint8_t *m);
    /* right half for given L and m, with fresh coins where the code has any */
    void (*psi)(const uint8_t *L, const uint8_t *m, size_t n, uint8_t *R);
} nmc_scheme;

extern const nmc_scheme NMC_PI_RO, NMC_PI_AE, NMC_PI_G;

/* deterministic encoders (fixed coins) for known-answer tests */
void nmc_ro_right(const uint8_t k[NMC_RO_KEY], const uint8_t sigma[NMC_TAU_BYTES],
                  const uint8_t *m, size_t n, uint8_t *R);
void nmc_ae_right(const uint8_t L[NMC_AE_LEFT], const uint8_t sigma[NMC_TAU_BYTES],
                  const uint8_t *m, size_t n, uint8_t *R);
void nmc_g_right(const uint8_t L[NMC_G_LEFT], const uint8_t *m, size_t n, uint8_t *R);

#endif
