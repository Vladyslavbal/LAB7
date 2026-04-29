#include <stdint.h>

#define CRYPTO_PUBLICKEYBYTES 32
#define CRYPTO_SECRETKEYBYTES 32
#define CRYPTO_CIPHERTEXTBYTES 32
#define CRYPTO_BYTES 32

int crypto_kem_keypair(uint8_t*, uint8_t*);
int crypto_kem_enc(uint8_t*, uint8_t*, const uint8_t*);
int crypto_kem_dec(uint8_t*, const uint8_t*, const uint8_t*);
