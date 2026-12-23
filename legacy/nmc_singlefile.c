/*
 * nmc_singlefile.c -- single-file C reference implementation of the split-state codes of
 * "Revisiting AE-based split-state non-malleable codes" (Section 8).
 *
 *   PI_RO : L = k (32 B), R = sigma (16 B) || c (N B) || t (16 B)
 *   PI_AE : L = k (65 B) || rho (16 B), R = sigma || e || t || h (32 B)
 *   PI_G  : the Inscrypt 2023 construction (for the attack demo only)
 *
 * Primitives (OpenSSL 3 EVP): SHA-256, SHAKE-256, AES-128 (CTR, CFB128, ECB).
 * Tags are compared with CRYPTO_memcmp (constant time).
 *
 * Build:  gcc -O2 -Wall -o nmc nmc_singlefile.c -lcrypto
 * Usage:  ./nmc test            round-trip and tamper tests
 *         ./nmc attack N        attack of Prop. 1 against PI_G, PI_AE, PI_RO
 *         ./nmc bench           timing for 16 B .. 64 KiB
 *         ./nmc kat-ro K S M    known-answer: print R for given hex k, sigma, m
 *         ./nmc kat-ae K P S M  known-answer: print R for given k, rho, sigma, m
 *         ./nmc kat-g  L M      known-answer: print R of PI_G for given left half, m
 *
 * Research code: it is not hardened against side channels.  Secret-dependent
 * comparisons use CRYPTO_memcmp, and every OpenSSL return value is checked.
 */
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define TAU_B 16          /* tau = 128 bits */
#define RO_K 32           /* kappa = 256 bits */
#define AE_K 65           /* kappa = 4 tau + 1 = 513 bits, rounded to bytes */
#define AE_H 32           /* l_h = 2 tau */
#define G_LAMBDA_BITS 305 /* lambda = 2 tau + log^2 tau */
#define G_K0 77           /* |k0| = 2 lambda bits = 610 -> 77 bytes */

static void die(const char *s) { fprintf(stderr, "error: %s\n", s); exit(1); }
static void *xmalloc(size_t n) { void *p = malloc(n ? n : 1); if (!p) die("out of memory"); return p; }
#define MAX_MSG (1u << 20)  /* 1 MiB: keeps every length well inside int range */

/* ---------- primitives ---------- */
static void sha256_lbl(const char *lbl, const uint8_t *a, size_t al, const uint8_t *b, size_t bl,
                       const uint8_t *c, size_t cl, const uint8_t *d, size_t dl, uint8_t out[32]) {
    EVP_MD_CTX *x = EVP_MD_CTX_new();
    unsigned int n;
    if (!x || !EVP_DigestInit_ex(x, EVP_sha256(), NULL)) die("sha256");
    if (!EVP_DigestUpdate(x, lbl, strlen(lbl)) || (al && !EVP_DigestUpdate(x, a, al)) ||
        (bl && !EVP_DigestUpdate(x, b, bl)) || (cl && !EVP_DigestUpdate(x, c, cl)) ||
        (dl && !EVP_DigestUpdate(x, d, dl)) || !EVP_DigestFinal_ex(x, out, &n) || n != 32)
        die("sha256");
    EVP_MD_CTX_free(x);
}

static void shake_lbl(const char *lbl, const uint8_t *a, size_t al, const uint8_t *b, size_t bl,
                      uint8_t *out, size_t outl) {
    EVP_MD_CTX *x = EVP_MD_CTX_new();
    if (!x || !EVP_DigestInit_ex(x, EVP_shake256(), NULL)) die("shake");
    if (!EVP_DigestUpdate(x, lbl, strlen(lbl)) || (al && !EVP_DigestUpdate(x, a, al)) ||
        (bl && !EVP_DigestUpdate(x, b, bl)) || !EVP_DigestFinalXOF(x, out, outl))
        die("shake");
    EVP_MD_CTX_free(x);
}

static void aes_mode(const EVP_CIPHER *cph, int enc, const uint8_t key[16], const uint8_t *iv,
                     const uint8_t *in, size_t n, uint8_t *out) {
    EVP_CIPHER_CTX *x = EVP_CIPHER_CTX_new();
    int l1 = 0, l2 = 0;
    if (!x || !EVP_CipherInit_ex(x, cph, NULL, key, iv, enc)) die("aes");
    if (n > MAX_MSG + 64) die("message too long");
    EVP_CIPHER_CTX_set_padding(x, 0);
    if ((n && !EVP_CipherUpdate(x, out, &l1, in, (int)n)) || !EVP_CipherFinal_ex(x, out + l1, &l2) ||
        (size_t)(l1 + l2) != n)
        die("aes");
    EVP_CIPHER_CTX_free(x);
}

/* key-chaining cascade: s_0 = key, s_i = AES_{s_{i-1}}(x_i); tag = s_last.
   Input is zero-padded to a multiple of 16 bytes (fixed length in our use). */
static void cascade(const uint8_t key[16], const uint8_t *msg, size_t n, uint8_t tag[16]) {
    uint8_t k[16], blk[16];
    EVP_CIPHER_CTX *x = EVP_CIPHER_CTX_new();
    int l;
    if (!x) die("cascade");
    memcpy(k, key, 16);
    for (size_t i = 0; i < n; i += 16) {
        size_t r = n - i < 16 ? n - i : 16;
        memset(blk, 0, 16);
        memcpy(blk, msg + i, r);
        if (!EVP_EncryptInit_ex(x, EVP_aes_128_ecb(), NULL, k, NULL)) die("cascade");
        EVP_CIPHER_CTX_set_padding(x, 0);
        if (!EVP_EncryptUpdate(x, k, &l, blk, 16) || l != 16) die("cascade");
    }
    EVP_CIPHER_CTX_free(x);
    memcpy(tag, k, 16);
    OPENSSL_cleanse(k, 16);
}

static void rnd(uint8_t *p, size_t n) { if (RAND_bytes(p, (int)n) != 1) die("rand"); }

/* ---------- PI_RO ---------- */
static size_t ro_rlen(size_t N) { return TAU_B + N + TAU_B; }

static void ro_enc_coins(const uint8_t k[RO_K], const uint8_t sig[TAU_B], const uint8_t *m, size_t N,
                         uint8_t *R) {
    uint8_t *c = R + TAU_B, t[32];
    memcpy(R, sig, TAU_B);
    shake_lbl("G", k, RO_K, sig, TAU_B, c, N);
    for (size_t i = 0; i < N; i++) c[i] ^= m[i];
    sha256_lbl("H", k, RO_K, sig, TAU_B, c, N, NULL, 0, t);
    memcpy(c + N, t, TAU_B);
}
static void ro_enc(const uint8_t *m, size_t N, uint8_t *L, uint8_t *R) {
    uint8_t sig[TAU_B];
    rnd(L, RO_K); rnd(sig, TAU_B);
    ro_enc_coins(L, sig, m, N, R);
}
/* returns 1 and writes m on success, 0 for bot */
static int ro_dec(const uint8_t *L, size_t Ll, const uint8_t *R, size_t Rl, size_t N, uint8_t *m) {
    uint8_t t[32];
    if (Ll != RO_K || Rl != ro_rlen(N)) return 0;
    const uint8_t *sig = R, *c = R + TAU_B, *tag = R + TAU_B + N;
    sha256_lbl("H", L, RO_K, sig, TAU_B, c, N, NULL, 0, t);
    if (CRYPTO_memcmp(t, tag, TAU_B) != 0) return 0;
    shake_lbl("G", L, RO_K, sig, TAU_B, m, N);
    for (size_t i = 0; i < N; i++) m[i] ^= c[i];
    return 1;
}

/* ---------- PI_AE ---------- */
#define AE_L (AE_K + TAU_B)
static size_t ae_rlen(size_t N) { return TAU_B + N + TAU_B + AE_H; }

static void ae_enc_coins(const uint8_t *L, const uint8_t sig[TAU_B], const uint8_t *m, size_t N,
                         uint8_t *R) {
    const uint8_t *k = L, *rho = L + AE_K;
    uint8_t keys[32];
    uint8_t *e = R + TAU_B;
    memcpy(R, sig, TAU_B);
    shake_lbl("KDF", k, AE_K, sig, TAU_B, keys, 32);
    aes_mode(EVP_aes_128_ctr(), 1, keys, sig, m, N, e);
    cascade(keys + 16, R, TAU_B + N, e + N);                      /* t = Casc(sigma||e) */
    sha256_lbl("hz", rho, TAU_B, k, AE_K, NULL, 0, NULL, 0, e + N + TAU_B); /* h */
    OPENSSL_cleanse(keys, sizeof keys);
}
static void ae_enc(const uint8_t *m, size_t N, uint8_t *L, uint8_t *R) {
    uint8_t sig[TAU_B];
    rnd(L, AE_L); rnd(sig, TAU_B);
    ae_enc_coins(L, sig, m, N, R);
}
static int ae_dec(const uint8_t *L, size_t Ll, const uint8_t *R, size_t Rl, size_t N, uint8_t *m) {
    uint8_t h[32], keys[32], t[16];
    int ok = 0;
    if (Ll != AE_L || Rl != ae_rlen(N)) return 0;
    const uint8_t *k = L, *rho = L + AE_K, *sig = R, *e = R + TAU_B, *tag = e + N, *hh = tag + TAU_B;
    sha256_lbl("hz", rho, TAU_B, k, AE_K, NULL, 0, NULL, 0, h);
    if (CRYPTO_memcmp(h, hh, AE_H) != 0) return 0;
    shake_lbl("KDF", k, AE_K, sig, TAU_B, keys, 32);
    cascade(keys + 16, R, TAU_B + N, t);
    if (CRYPTO_memcmp(t, tag, TAU_B) == 0) {
        aes_mode(EVP_aes_128_ctr(), 1, keys, sig, e, N, m);
        ok = 1;
    }
    OPENSSL_cleanse(keys, sizeof keys);
    return ok;
}

/* ---------- PI_G (Inscrypt 2023), right half deterministic in (L, m) ---------- */
#define G_L (TAU_B + G_K0)
static size_t g_rlen(size_t N) { return N + TAU_B + TAU_B; }
static void g_right(const uint8_t *L, const uint8_t *m, size_t N, uint8_t *R) {
    if (N == 0) die("PI_G needs a non-empty message");   /* the cascade on an empty c outputs its key */
    const uint8_t *r = L, *k0 = L + TAU_B;
    uint8_t *prg = xmalloc(N + 16), *x = xmalloc(N), h[32];
    shake_lbl("PRG", k0, G_K0, NULL, 0, prg, N + 16);           /* (r1, k) */
    for (size_t i = 0; i < N; i++) x[i] = m[i] ^ prg[i];
    aes_mode(EVP_aes_128_cfb128(), 1, prg + N, r, x, N, R);      /* c = CFB_k(r, m^r1) */
    cascade(prg + N, R, N, R + N);                               /* tag, same key k */
    sha256_lbl("hz", r, TAU_B, k0, G_K0, NULL, 0, NULL, 0, h);
    memcpy(R + N + TAU_B, h, TAU_B);                             /* h1, tau bits */
    OPENSSL_cleanse(prg, N + 16);
    free(prg); free(x);
}
static void g_enc(const uint8_t *m, size_t N, uint8_t *L, uint8_t *R) { rnd(L, G_L); g_right(L, m, N, R); }
static int g_dec(const uint8_t *L, size_t Ll, const uint8_t *R, size_t Rl, size_t N, uint8_t *m) {
    if (N == 0 || Ll != G_L || Rl != g_rlen(N)) return 0;
    const uint8_t *r = L, *k0 = L + TAU_B, *c = R, *tag = R + N, *h1 = R + N + TAU_B;
    uint8_t h[32], t[16], *prg = xmalloc(N + 16);
    int ok = 0;
    sha256_lbl("hz", r, TAU_B, k0, G_K0, NULL, 0, NULL, 0, h);
    if (CRYPTO_memcmp(h, h1, TAU_B) == 0) {
        shake_lbl("PRG", k0, G_K0, NULL, 0, prg, N + 16);
        cascade(prg + N, c, N, t);
        if (CRYPTO_memcmp(t, tag, TAU_B) == 0) {
            aes_mode(EVP_aes_128_cfb128(), 0, prg + N, r, c, N, m);
            for (size_t i = 0; i < N; i++) m[i] ^= prg[i];
            ok = 1;
        }
    }
    OPENSSL_cleanse(prg, N + 16);
    free(prg);
    return ok;
}

/* ---------- generic scheme table ---------- */
typedef struct {
    const char *name;
    size_t Llen;
    size_t (*rlen)(size_t);
    void (*enc)(const uint8_t *, size_t, uint8_t *, uint8_t *);
    int (*dec)(const uint8_t *, size_t, const uint8_t *, size_t, size_t, uint8_t *);
    /* psi: right half from (L, m) with the scheme's own fresh coins if any */
    void (*psi)(const uint8_t *, const uint8_t *, size_t, uint8_t *);
} scheme;

static void ro_psi(const uint8_t *L, const uint8_t *m, size_t N, uint8_t *R) {
    uint8_t s[TAU_B]; rnd(s, TAU_B); ro_enc_coins(L, s, m, N, R);
}
static void ae_psi(const uint8_t *L, const uint8_t *m, size_t N, uint8_t *R) {
    uint8_t s[TAU_B]; rnd(s, TAU_B); ae_enc_coins(L, s, m, N, R);
}
static const scheme SCH[3] = {
    {"Pi_G (Inscrypt'23)", G_L, g_rlen, g_enc, g_dec, g_right},
    {"Pi_AE", AE_L, ae_rlen, ae_enc, ae_dec, ae_psi},
    {"Pi_RO", RO_K, ro_rlen, ro_enc, ro_dec, ro_psi},
};

/* ---------- tests ---------- */
static int run_tests(void) {
    size_t sizes[] = {1, 16, 64, 1000, 4096};
    int fails = 0;
    for (int s = 0; s < 3; s++) {
        const scheme *S = &SCH[s];
        for (size_t i = 0; i < sizeof sizes / sizeof *sizes; i++) {
            size_t N = sizes[i], Rl = S->rlen(N);
            uint8_t *m = xmalloc(N), *m2 = xmalloc(N), *L = xmalloc(S->Llen), *R = xmalloc(Rl);
            rnd(m, N);
            S->enc(m, N, L, R);
            if (!S->dec(L, S->Llen, R, Rl, N, m2) || memcmp(m, m2, N)) { fails++; printf("FAIL roundtrip %s N=%zu\n", S->name, N); }
            for (size_t pos = 0; pos < Rl; pos += (Rl / 7) + 1) {   /* flip bits across R */
                R[pos] ^= 1;
                if (S->dec(L, S->Llen, R, Rl, N, m2)) { fails++; printf("FAIL tamperR %s N=%zu pos=%zu\n", S->name, N, pos); }
                R[pos] ^= 1;
            }
            for (size_t pos = 0; pos < S->Llen; pos += 7) {
                L[pos] ^= 1;
                if (S->dec(L, S->Llen, R, Rl, N, m2)) { fails++; printf("FAIL tamperL %s N=%zu pos=%zu\n", S->name, N, pos); }
                L[pos] ^= 1;
            }
            if (S->dec(L, S->Llen, R, Rl - 1, N, m2) || S->dec(L, S->Llen - 1, R, Rl, N, m2)) { fails++; printf("FAIL length %s\n", S->name); }
            free(m); free(m2); free(L); free(R);
        }
        printf("%-20s round-trip, bit-flip and length tests: %s\n", S->name, fails ? "see failures" : "passed");
    }
    return fails;
}

/* ---------- attack of Proposition 1 / Theorem 3 ---------- */
static void attack(int T) {
    const size_t N = 64;
    uint8_t m0[64], m1[64], ms[64];
    memset(m0, 0x00, N); memset(m1, 0xff, N); memset(ms, 0x42, N);
    printf("Attack (Prop. 1): f_L(L)=g(psi(L,m0)), f_R(R)=psi(g(R),m*), D(y)=[y=m*]; %d trials/message\n", T);
    for (int s = 0; s < 3; s++) {
        const scheme *S = &SCH[s];
        size_t Rl = S->rlen(N), Ll = S->Llen;
        uint8_t *L = xmalloc(Ll), *R = xmalloc(Rl), *Lp = xmalloc(Ll), *Rp = xmalloc(Rl), *Rt = xmalloc(Rl), *Ls = xmalloc(Ll), y[64];
        int hit[2] = {0, 0};
        for (int b = 0; b < 2; b++) {
            for (int i = 0; i < T; i++) {
                S->enc(b ? m1 : m0, N, L, R);
                S->psi(L, m0, N, Rt);                   /* f_L: recompute R for m0 */
                shake_lbl("g", Rt, Rl, NULL, 0, Lp, Ll);
                shake_lbl("g", R, Rl, NULL, 0, Ls, Ll); /* f_R: L* = g(R) */
                S->psi(Ls, ms, N, Rp);
                if (!memcmp(Lp, L, Ll) && !memcmp(Rp, R, Rl)) continue; /* same* */
                if (S->dec(Lp, Ll, Rp, Rl, N, y) && !memcmp(y, ms, N)) hit[b]++;
            }
        }
        printf("  %-20s m0 -> m*: %5d   m1 -> m*: %5d   advantage %.3f\n", S->name, hit[0], hit[1],
               (hit[0] - hit[1]) / (double)T);
        free(L); free(R); free(Lp); free(Rp); free(Rt); free(Ls);
    }
}

/* ---------- benchmark ---------- */
static double now_us(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1e6 + t.tv_nsec / 1e3; }
static int cmpd(const void *a, const void *b) { double x = *(double *)a, y = *(double *)b; return (x > y) - (x < y); }
static void bench(void) {
    size_t sizes[] = {16, 256, 4096, 65536};
    printf("Median time in microseconds (enc / dec), 501 repetitions\n");
    printf("%-20s %8s %16s %16s %16s %16s\n", "code", "ovh-bits", "16 B", "256 B", "4 KiB", "64 KiB");
    for (int s = 0; s < 3; s++) {
        const scheme *S = &SCH[s];
        printf("%-20s %8zu", S->name, 8 * (S->Llen + S->rlen(0)));
        for (size_t i = 0; i < 4; i++) {
            size_t N = sizes[i], Rl = S->rlen(N), reps = 501;
            uint8_t *m = xmalloc(N), *m2 = xmalloc(N), *L = xmalloc(S->Llen), *R = xmalloc(Rl);
            double *te = xmalloc(reps * sizeof(double)), *td = xmalloc(reps * sizeof(double));
            rnd(m, N);
            for (size_t r = 0; r < reps; r++) {
                double t0 = now_us(); S->enc(m, N, L, R); double t1 = now_us();
                if (!S->dec(L, S->Llen, R, Rl, N, m2)) die("bench dec");
                double t2 = now_us(); te[r] = t1 - t0; td[r] = t2 - t1;
            }
            qsort(te, reps, sizeof(double), cmpd); qsort(td, reps, sizeof(double), cmpd);
            printf(" %7.2f / %6.2f", te[reps / 2], td[reps / 2]);
            free(m); free(m2); free(L); free(R); free(te); free(td);
        }
        printf("\n");
    }
}

/* ---------- known-answer helpers ---------- */
/* parse hex into o (capacity cap); dies on odd length, bad digit or overflow */
static size_t unhex(const char *h, uint8_t *o, size_t cap) {
    size_t L = strlen(h), n = L / 2;
    if (L % 2 || n > cap) die("hex input has odd length or is too long");
    for (size_t i = 0; i < n; i++) {
        unsigned v;
        if (sscanf(h + 2 * i, "%2x", &v) != 1 || !strchr("0123456789abcdefABCDEF", h[2 * i]) ||
            !strchr("0123456789abcdefABCDEF", h[2 * i + 1]))
            die("bad hex digit");
        o[i] = (uint8_t)v;
    }
    return n;
}
static void need(size_t got, size_t want, const char *what) { if (got != want) { fprintf(stderr, "error: %s must be %zu bytes\n", what, want); exit(2); } }
static void phex(const uint8_t *p, size_t n) { for (size_t i = 0; i < n; i++) printf("%02x", p[i]); printf("\n"); }

int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "usage: %s test|attack N|bench|kat-ro|kat-ae|kat-g\n", argv[0]); return 2; }
    if (!strcmp(argv[1], "test")) return run_tests() ? 1 : 0;
    if (!strcmp(argv[1], "attack")) {
        int T = argc > 2 ? atoi(argv[2]) : 5000;
        if (T <= 0) die("trial count must be positive");
        attack(T); return 0;
    }
    if (!strcmp(argv[1], "bench")) { bench(); return 0; }
    if (!strcmp(argv[1], "kat-ro") && argc == 5) {
        static uint8_t k[RO_K], s[TAU_B], m[4096], R[4096 + 32];
        need(unhex(argv[2], k, sizeof k), RO_K, "k"); need(unhex(argv[3], s, sizeof s), TAU_B, "sigma");
        size_t N = unhex(argv[4], m, sizeof m);
        ro_enc_coins(k, s, m, N, R); phex(R, ro_rlen(N)); return 0;
    }
    if (!strcmp(argv[1], "kat-ae") && argc == 6) {
        static uint8_t L[AE_L], s[TAU_B], m[4096], R[4096 + 64];
        need(unhex(argv[2], L, AE_K), AE_K, "k"); need(unhex(argv[3], L + AE_K, TAU_B), TAU_B, "rho");
        need(unhex(argv[4], s, sizeof s), TAU_B, "sigma");
        size_t N = unhex(argv[5], m, sizeof m);
        ae_enc_coins(L, s, m, N, R); phex(R, ae_rlen(N)); return 0;
    }
    if (!strcmp(argv[1], "kat-g") && argc == 4) {
        static uint8_t L[G_L], m[4096], R[4096 + 32];
        need(unhex(argv[2], L, sizeof L), G_L, "left half (r || k0)");
        size_t N = unhex(argv[3], m, sizeof m);
        g_right(L, m, N, R); phex(R, g_rlen(N)); return 0;
    }
    fprintf(stderr, "bad arguments\n");
    return 2;
}
