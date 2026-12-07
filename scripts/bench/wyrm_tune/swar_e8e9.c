/* SPDX-License-Identifier: GPL-3.0-only */
/* First matching byte index (0..8) of 0xE8/0xE9 in a little-endian u64 word; 8 if none. */
unsigned swar_e8e9(unsigned long long w) {
    unsigned long long x = w ^ 0xE8E8E8E8E8E8E8E8ULL;
    unsigned long long y = w ^ 0xE9E9E9E9E9E9E9E9ULL;
    unsigned long long m = ((x - 0x0101010101010101ULL) & ~x & 0x8080808080808080ULL) |
                           ((y - 0x0101010101010101ULL) & ~y & 0x8080808080808080ULL);
    if (m == 0) return 8;
    unsigned i = 0;
    for (; i < 8; i++) {
        unsigned char c = (unsigned char)((w >> (i * 8)) & 0xFFULL);
        if (c == 0xE8u || c == 0xE9u) return i;
    }
    return 8;
}
