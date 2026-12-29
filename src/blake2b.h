#ifndef TJS_BLAKE2B_H
#define TJS_BLAKE2B_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint64_t chaining[8];
    uint64_t counter[2];
    uint8_t block[128];
    size_t buffered;
    size_t digest_length;
} TJSBlake2bState;

void tjs_blake2b_init(TJSBlake2bState *state, size_t digest_length, const uint8_t *key, size_t key_length);
void tjs_blake2b_update(TJSBlake2bState *state, const uint8_t *data, size_t length);
void tjs_blake2b_final(TJSBlake2bState *state, uint8_t *digest);

#endif
