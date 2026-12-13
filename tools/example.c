/* example: protect a 32-byte secret with PI_RO and recover it */
#include <stdio.h>
#include <string.h>
#include "../include/nmc.h"

int main(void) {
    const uint8_t secret[32] = "an example 32-byte secret key!!";
    uint8_t L[NMC_RO_KEY], R[16 + 32 + 16], out[32];
    NMC_PI_RO.enc(secret, sizeof secret, L, R);           /* store L and R in separate memories */
    int ok = NMC_PI_RO.dec(L, sizeof L, R, sizeof R, sizeof secret, out);
    printf("decode: %s, match: %s\n", ok ? "ok" : "bottom", ok && !memcmp(out, secret, 32) ? "yes" : "no");
    R[20] ^= 1;                                           /* tamper with the right half */
    printf("after tampering: %s\n", NMC_PI_RO.dec(L, sizeof L, R, sizeof R, sizeof secret, out) ? "accepted" : "rejected (bottom)");
    return 0;
}
