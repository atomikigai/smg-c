/* SPDX-License-Identifier: GPL-3.0-only */
/* Trailing-zero count — scalar loop (wyrm may not lower to tzcnt without tune). */
unsigned ntz64(unsigned long long x) {
    unsigned n = 0;
    if (x == 0) return 64;
    while ((x & 1ULL) == 0ULL) {
        x >>= 1;
        n++;
    }
    return n;
}
