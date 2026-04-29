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
    int server_fd, client_sock;
    struct sockaddr_in addr;
    socklen_t addr_len = sizeof(addr);

    uint8_t server_sk[CRYPTO_SECRETKEYBYTES];
    uint8_t client_pk[CRYPTO_PUBLICKEYBYTES];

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
    load_encrypted_key("server_sk.bin", server_sk, CRYPTO_SECRETKEYBYTES);

    FILE *f = fopen("client_pk.bin", "rb");
    if (!f) {
        printf("Error: client_pk.bin not found\n");
        return 1;
    }
    fread(client_pk, 1, CRYPTO_PUBLICKEYBYTES, f);
    fclose(f);

    // socket
    server_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (server_fd < 0) {
        printf("Socket error\n");
        return 1;
    }

    addr.sin_family = AF_INET;
    addr.sin_port = htons(PORT);
    addr.sin_addr.s_addr = INADDR_ANY;

    if (bind(server_fd, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
        printf("Bind error\n");
        return 1;
    }

    listen(server_fd, 1);

    client_sock = accept(server_fd, (struct sockaddr*)&addr, &addr_len);
    if (client_sock < 0) {
        printf("Accept error\n");
        return 1;
    }

    // STEP 1
    recv(client_sock, (char*)ct1, CRYPTO_CIPHERTEXTBYTES, 0);
    crypto_kem_dec(ss1, ct1, server_sk);

    // STEP 2
    crypto_kem_enc(ct2, ss2, client_pk);
    send(client_sock, (char*)ct2, CRYPTO_CIPHERTEXTBYTES, 0);

    // FINAL KEY
    concat(final_input, ss1, CRYPTO_BYTES, ss2, CRYPTO_BYTES);
    kupina_hash(final_input, CRYPTO_BYTES * 2, final_key);

    printf("Server key: ");
    for (int i = 0; i < 32; i++)
        printf("%02x", final_key[i]);
    printf("\n");

#ifdef _WIN32
    closesocket(client_sock);
    closesocket(server_fd);
    WSACleanup();
#else
    close(client_sock);
    close(server_fd);
#endif

    return 0;
}
