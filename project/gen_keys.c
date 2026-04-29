#include <stdio.h>
#include <stdint.h>
#include "crypto_kem.h"

extern void save_encrypted_key(const char*, uint8_t*, size_t);

int main() {
    uint8_t pk[CRYPTO_PUBLICKEYBYTES];
    uint8_t sk[CRYPTO_SECRETKEYBYTES];

    crypto_kem_keypair(pk, sk);

    FILE *f = fopen("client_pk.bin", "wb");
    fwrite(pk, 1, CRYPTO_PUBLICKEYBYTES, f);
    fclose(f);

    save_encrypted_key("client_sk.bin", sk, CRYPTO_SECRETKEYBYTES);

    crypto_kem_keypair(pk, sk);

    f = fopen("server_pk.bin", "wb");
    fwrite(pk, 1, CRYPTO_PUBLICKEYBYTES, f);
    fclose(f);

    save_encrypted_key("server_sk.bin", sk, CRYPTO_SECRETKEYBYTES);

    printf("Keys generated!\n");
}
