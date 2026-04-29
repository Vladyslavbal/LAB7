#include <stdint.h>
#include <string.h>
#include <stdio.h>
#include "crypto_kem.h"

// !!! Потрібно підключити реалізацію Купина (ДСТУ 7564)
void kupina_hash(const uint8_t *input, size_t input_len, uint8_t *output) {
    // Псевдо: замінити на реальну реалізацію
    // kupina(input, input_len, output, 32);

    // Тимчасово (для тесту)
    for (int i = 0; i < 32; i++) {
        output[i] = (i < input_len) ? input[i] : 0;
    }
}

// Конкатенація
void concat(uint8_t *out,
            const uint8_t *a, size_t a_len,
            const uint8_t *b, size_t b_len) {
    memcpy(out, a, a_len);
    memcpy(out + a_len, b, b_len);
}
