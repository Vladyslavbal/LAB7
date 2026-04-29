#include <stdint.h>
#include <stdlib.h>

#include "crypto_kem.h"

int crypto_kem_keypair(uint8_t *pk, uint8_t *sk) {
    for (int i = 0; i < 32; i++) {
        pk[i] = rand() % 256;
        sk[i] = pk[i];
    }
    return 0;
}

int crypto_kem_enc(uint8_t *ct, uint8_t *ss, const uint8_t *pk) {
    for (int i = 0; i < 32; i++) {
        ct[i] = pk[i] ^ 0xAA;
        ss[i] = ct[i];
    }
    return 0;
}

int crypto_kem_dec(uint8_t *ss, const uint8_t *ct, const uint8_t *sk) {
    for (int i = 0; i < 32; i++) {
        ss[i] = ct[i];
    }
    return 0;
}
