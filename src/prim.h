/* prim.h -- internal primitives shared by the three codes */
#ifndef NMC_PRIM_H
#define NMC_PRIM_H
#include <stddef.h>
#include <stdint.h>
_Noreturn void nmc_die(const char *s);
void *nmc_xmalloc(size_t n);
void nmc_rand(uint8_t *p, size_t n);
/* SHA-256(lbl || a || b || c || d) */
void nmc_sha256(const char *lbl, const uint8_t *a, size_t al, const uint8_t *b, size_t bl,
                const uint8_t *c, size_t cl, const uint8_t *d, size_t dl, uint8_t out[32]);
/* SHAKE-256(lbl || a || b, outl) */
void nmc_shake(const char *lbl, const uint8_t *a, size_t al, const uint8_t *b, size_t bl,
               uint8_t *out, size_t outl);
/* AES-128 in CTR (ctr=1) or CFB128 (ctr=0) mode; enc selects direction for CFB */
void nmc_aes(int ctr, int enc, const uint8_t key[16], const uint8_t iv[16],
             const uint8_t *in, size_t n, uint8_t *out);
/* key-chaining cascade s_0 = key, s_i = AES_{s_{i-1}}(x_i), zero-padded; tag = s_last */
void nmc_cascade(const uint8_t key[16], const uint8_t *msg, size_t n, uint8_t tag[16]);
int nmc_ct_eq(const void *a, const void *b, size_t n);   /* constant time, 1 if equal */
void nmc_wipe(void *p, size_t n);
#endif
