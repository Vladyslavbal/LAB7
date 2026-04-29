#include <stdio.h>
#include <stdint.h>
#include <string.h>

#ifdef _WIN32
    #include <winsock2.h>
    #include <ws2tcpip.h>
    #pragma comment(lib, "ws2_32.lib")
#else
    #include <arpa/inet.h>
    #include <unistd.h>
#endif

#include "crypto_kem.h"

#define PORT 8080

extern void kupina_hash(const uint8_t*, size_t, uint8_t*);
extern void concat(uint8_t*, const uint8_t*, size_t, const uint8_t*, size_t);
extern void load_encrypted_key(const char*, uint8_t*, size_t);

int main() {
    int sock;
    struct sockaddr_in server_addr;

    uint8_t client_sk[CRYPTO_SECRETKEYBYTES];
    uint8_t server_pk[CRYPTO_PUBLICKEYBYTES];

    uint8_t ct1[CRYPTO_CIPHERTEXTBYTES];
    uint8_t ct2[CRYPTO_CIPHERTEXTBYTES];

    uint8_t ss1[CRYPTO_BYTES];
    uint8_t ss2[CRYPTO_BYTES];

    uint8_t final_input[CRYPTO_BYTES * 2];
    uint8_t final_key[32];

#ifdef _WIN32
    WSADATA wsa;
    WSAStartup(MAKEWORD(2,2), &wsa);
#endif

    // ?? load key
    load_encrypted_key("client_sk.bin", client_sk, CRYPTO_SECRETKEYBYTES);

    FILE *f = fopen("server_pk.bin", "rb");
    if (!f) {
        printf("Error: server_pk.bin not found\n");
        return 1;
    }
    fread(server_pk, 1, CRYPTO_PUBLICKEYBYTES, f);
    fclose(f);

    // socket
    sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) {
        printf("Socket error\n");
        return 1;
    }

    server_addr.sin_family = AF_INET;
    server_addr.sin_port = htons(PORT);

    inet_pton(AF_INET, "127.0.0.1", &server_addr.sin_addr);

    if (connect(sock, (struct sockaddr*)&server_addr, sizeof(server_addr)) < 0) {
        printf("Connection failed\n");
        return 1;
    }

    // STEP 1
    crypto_kem_enc(ct1, ss1, server_pk);
    send(sock, (char*)ct1, CRYPTO_CIPHERTEXTBYTES, 0);

    // STEP 2
    recv(sock, (char*)ct2, CRYPTO_CIPHERTEXTBYTES, 0);

    // STEP 3
    crypto_kem_dec(ss2, ct2, client_sk);

    // FINAL KEY
    concat(final_input, ss1, CRYPTO_BYTES, ss2, CRYPTO_BYTES);
    kupina_hash(final_input, CRYPTO_BYTES * 2, final_key);

    printf("Client key: ");
    for (int i = 0; i < 32; i++)
        printf("%02x", final_key[i]);
    printf("\n");

#ifdef _WIN32
    closesocket(sock);
    WSACleanup();
#else
    close(sock);
#endif

    return 0;
}
