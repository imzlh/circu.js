#include "blake2b.h"
#include "../deps/quickjs/cutils.h"

#include <stdbool.h>
#include <string.h>

static const uint64_t blake2b_iv[8] = {
    UINT64_C(0x6a09e667f3bcc908), UINT64_C(0xbb67ae8584caa73b),
    UINT64_C(0x3c6ef372fe94f82b), UINT64_C(0xa54ff53a5f1d36f1),
    UINT64_C(0x510e527fade682d1), UINT64_C(0x9b05688c2b3e6c1f),
    UINT64_C(0x1f83d9abfb41bd6b), UINT64_C(0x5be0cd19137e2179),
};

static const uint8_t blake2b_sigma[12][16] = {
    { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 },
    { 14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3 },
    { 11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4 },
    { 7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8 },
    { 9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13 },
    { 2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9 },
    { 12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11 },
    { 13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10 },
    { 6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5 },
    { 10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0 },
    { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 },
    { 14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3 },
};

static inline uint64_t blake2b_rotate_right(uint64_t value, unsigned int shift) {
    return (value >> shift) | (value << (64 - shift));
}

static inline void blake2b_mix(uint64_t *working, size_t first, size_t second, size_t third, size_t fourth,
                              uint64_t message_first, uint64_t message_second) {
    working[first] += working[second] + message_first;
    working[fourth] = blake2b_rotate_right(working[fourth] ^ working[first], 32);
    working[third] += working[fourth];
    working[second] = blake2b_rotate_right(working[second] ^ working[third], 24);
    working[first] += working[second] + message_second;
    working[fourth] = blake2b_rotate_right(working[fourth] ^ working[first], 16);
    working[third] += working[fourth];
    working[second] = blake2b_rotate_right(working[second] ^ working[third], 63);
}

static void blake2b_compress(TJSBlake2bState *state, const uint8_t *block, bool final) {
    uint64_t working[16];
    uint64_t message[16];
    for (size_t index = 0; index < 16; index++) {
        uint64_t value = get_u64(block + index * 8);
        message[index] = is_be() ? bswap64(value) : value;
    }
    memcpy(working, state->chaining, sizeof(state->chaining));
    memcpy(working + 8, blake2b_iv, sizeof(blake2b_iv));
    working[12] ^= state->counter[0];
    working[13] ^= state->counter[1];
    if (final) {
        working[14] = ~working[14];
    }
    for (size_t round = 0; round < 12; round++) {
        const uint8_t *sigma = blake2b_sigma[round];
        blake2b_mix(working, 0, 4, 8, 12, message[sigma[0]], message[sigma[1]]);
        blake2b_mix(working, 1, 5, 9, 13, message[sigma[2]], message[sigma[3]]);
        blake2b_mix(working, 2, 6, 10, 14, message[sigma[4]], message[sigma[5]]);
        blake2b_mix(working, 3, 7, 11, 15, message[sigma[6]], message[sigma[7]]);
        blake2b_mix(working, 0, 5, 10, 15, message[sigma[8]], message[sigma[9]]);
        blake2b_mix(working, 1, 6, 11, 12, message[sigma[10]], message[sigma[11]]);
        blake2b_mix(working, 2, 7, 8, 13, message[sigma[12]], message[sigma[13]]);
        blake2b_mix(working, 3, 4, 9, 14, message[sigma[14]], message[sigma[15]]);
    }
    for (size_t index = 0; index < 8; index++) {
        state->chaining[index] ^= working[index] ^ working[index + 8];
    }
}

static void blake2b_add_counter(TJSBlake2bState *state, size_t length) {
    state->counter[0] += length;
    if (state->counter[0] < length) {
        state->counter[1]++;
    }
}

void tjs_blake2b_init(TJSBlake2bState *state, size_t digest_length, const uint8_t *key, size_t key_length) {
    memset(state, 0, sizeof(*state));
    memcpy(state->chaining, blake2b_iv, sizeof(blake2b_iv));
    state->chaining[0] ^= UINT64_C(0x01010000) | (key_length << 8) | digest_length;
    state->digest_length = digest_length;
    if (key_length) {
        memcpy(state->block, key, key_length);
        state->buffered = sizeof(state->block);
    }
}

void tjs_blake2b_update(TJSBlake2bState *state, const uint8_t *data, size_t length) {
    if (!length) {
        return;
    }
    if (state->buffered) {
        size_t available = sizeof(state->block) - state->buffered;
        if (length <= available) {
            memcpy(state->block + state->buffered, data, length);
            state->buffered += length;
            return;
        }
        memcpy(state->block + state->buffered, data, available);
        blake2b_add_counter(state, sizeof(state->block));
        blake2b_compress(state, state->block, false);
        state->buffered = 0;
        data += available;
        length -= available;
    }
    while (length > sizeof(state->block)) {
        blake2b_add_counter(state, sizeof(state->block));
        blake2b_compress(state, data, false);
        data += sizeof(state->block);
        length -= sizeof(state->block);
    }
    memcpy(state->block, data, length);
    state->buffered = length;
}

void tjs_blake2b_final(TJSBlake2bState *state, uint8_t *digest) {
    memset(state->block + state->buffered, 0, sizeof(state->block) - state->buffered);
    blake2b_add_counter(state, state->buffered);
    blake2b_compress(state, state->block, true);
    for (size_t index = 0; index < state->digest_length; index++) {
        digest[index] = (uint8_t)(state->chaining[index / 8] >> ((index % 8) * 8));
    }
}
