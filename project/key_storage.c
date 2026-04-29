#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>

#define KEY_SIZE 32

void simple_xor(uint8_t *data, size_t len, uint8_t *key) {
    for (size_t i = 0; i < len; i++) {
        data[i] ^= key[i % KEY_SIZE];
    }
}

// Псевдо Kupina (замінити)
void derive_key_from_password(const char *password, uint8_t *key) {
    size_t len = strlen(password);
    for (int i = 0; i < KEY_SIZE; i++) {
        key[i] = (i < len) ? password[i] : 0;
    }
}

// Збереження
void save_encrypted_key(const char *path, uint8_t *sk, size_t len) {
    char password[128];
    uint8_t key[KEY_SIZE];

    printf("Enter password: ");
    scanf("%s", password);

    derive_key_from_password(password, key);

    simple_xor(sk, len, key);

    FILE *f = fopen(path, "wb");
    fwrite(sk, 1, len, f);
    fclose(f);
}

// Завантаження
void load_encrypted_key(const char *path, uint8_t *sk, size_t len) {
    char password[128];
    uint8_t key[KEY_SIZE];

    FILE *f = fopen(path, "rb");
    fread(sk, 1, len, f);
    fclose(f);

    printf("Enter password: ");
    scanf("%s", password);

    derive_key_from_password(password, key);

    simple_xor(sk, len, key);
}
