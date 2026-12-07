/* SPDX-License-Identifier: GPL-3.0-only */
/* Standalone tune target: first offset of 0xE8/0xE9 (Inno CALL/JMP filter scan). */
#include <stddef.h>
#include <stdint.h>

static uint64_t load_u64_le(const uint8_t *p) {
    return (uint64_t)p[0] | ((uint64_t)p[1] << 8) | ((uint64_t)p[2] << 16) |
           ((uint64_t)p[3] << 24) | ((uint64_t)p[4] << 32) | ((uint64_t)p[5] << 40) |
           ((uint64_t)p[6] << 48) | ((uint64_t)p[7] << 56);
}

size_t find_e8e9(const uint8_t *buf, size_t len) {
    size_t i = 0;
    for (; i + 8 <= len; i += 8) {
        uint64_t w = load_u64_le(buf + i);
        uint64_t x = w ^ 0xE8E8E8E8E8E8E8E8ULL;
        uint64_t y = w ^ 0xE9E9E9E9E9E9E9E9ULL;
        uint64_t m = ((x - 0x0101010101010101ULL) & ~x & 0x8080808080808080ULL) |
                     ((y - 0x0101010101010101ULL) & ~y & 0x8080808080808080ULL);
        if (m != 0) {
            size_t b = 0;
            for (; b < 8; b++) {
                uint8_t c = buf[i + b];
                if (c == 0xE8u || c == 0xE9u) return i + b;
            }
        }
    }
    for (; i < len; i++) {
        uint8_t c = buf[i];
        if (c == 0xE8u || c == 0xE9u) return i;
    }
    return len;
}
