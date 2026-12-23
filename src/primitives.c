/* primitives.c -- SHA-256, SHAKE-256, AES-128 (CTR/CFB/ECB) via OpenSSL EVP (1.1.1 or 3.x) */
#include "prim.h"
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../include/nmc.h"

_Noreturn void nmc_die(const char *s) { fprintf(stderr, "nmc error: %s\n", s); exit(1); }
void *nmc_xmalloc(size_t n) { void *p = malloc(n ? n : 1); if (!p) nmc_die("out of memory"); return p; }
void nmc_rand(uint8_t *p, size_t n) { if (n && RAND_bytes(p, (int)n) != 1) nmc_die("RAND_bytes"); }
int nmc_ct_eq(const void *a, const void *b, size_t n) { return CRYPTO_memcmp(a, b, n) == 0; }
void nmc_wipe(void *p, size_t n) { OPENSSL_cleanse(p, n); }

void nmc_sha256(const char *lbl, const uint8_t *a, size_t al, const uint8_t *b, size_t bl,
                const uint8_t *c, size_t cl, const uint8_t *d, size_t dl, uint8_t out[32]) {
    EVP_MD_CTX *x = EVP_MD_CTX_new();
    unsigned int n = 0;
    if (!x || !EVP_DigestInit_ex(x, EVP_sha256(), NULL) || !EVP_DigestUpdate(x, lbl, strlen(lbl)) ||
        (al && !EVP_DigestUpdate(x, a, al)) || (bl && !EVP_DigestUpdate(x, b, bl)) ||
        (cl && !EVP_DigestUpdate(x, c, cl)) || (dl && !EVP_DigestUpdate(x, d, dl)) ||
        !EVP_DigestFinal_ex(x, out, &n) || n != 32)
        nmc_die("sha256");
    EVP_MD_CTX_free(x);
}

void nmc_shake(const char *lbl, const uint8_t *a, size_t al, const uint8_t *b, size_t bl,
               uint8_t *out, size_t outl) {
    EVP_MD_CTX *x = EVP_MD_CTX_new();
    if (!x || !EVP_DigestInit_ex(x, EVP_shake256(), NULL) || !EVP_DigestUpdate(x, lbl, strlen(lbl)) ||
        (al && !EVP_DigestUpdate(x, a, al)) || (bl && !EVP_DigestUpdate(x, b, bl)) ||
        !EVP_DigestFinalXOF(x, out, outl))
        nmc_die("shake256");
    EVP_MD_CTX_free(x);
}

void nmc_aes(int ctr, int enc, const uint8_t key[16], const uint8_t iv[16],
             const uint8_t *in, size_t n, uint8_t *out) {
    EVP_CIPHER_CTX *x = EVP_CIPHER_CTX_new();
    int l1 = 0, l2 = 0;
    if (n > NMC_MAX_MSG + 64) nmc_die("message too long");
    if (!x || !EVP_CipherInit_ex(x, ctr ? EVP_aes_128_ctr() : EVP_aes_128_cfb128(), NULL, key, iv,
                                 ctr ? 1 : enc))
        nmc_die("aes init");
    if (!EVP_CIPHER_CTX_set_padding(x, 0)) nmc_die("aes");
    if ((n && !EVP_CipherUpdate(x, out, &l1, in, (int)n)) || !EVP_CipherFinal_ex(x, out + l1, &l2) ||
        (size_t)(l1 + l2) != n)
        nmc_die("aes");
    EVP_CIPHER_CTX_free(x);
}

void nmc_cascade(const uint8_t key[16], const uint8_t *msg, size_t n, uint8_t tag[16]) {
    uint8_t k[16], blk[16];
    int l;
    EVP_CIPHER_CTX *x = EVP_CIPHER_CTX_new();
    if (!x) nmc_die("cascade");
    memcpy(k, key, 16);
    for (size_t i = 0; i < n; i += 16) {
        size_t r = n - i < 16 ? n - i : 16;
        memset(blk, 0, 16);
        memcpy(blk, msg + i, r);
        if (!EVP_EncryptInit_ex(x, EVP_aes_128_ecb(), NULL, k, NULL) || !EVP_CIPHER_CTX_set_padding(x, 0))
            nmc_die("cascade");
        if (!EVP_EncryptUpdate(x, k, &l, blk, 16) || l != 16) nmc_die("cascade");
    }
    EVP_CIPHER_CTX_free(x);
    memcpy(tag, k, 16);
    nmc_wipe(k, 16);
}
