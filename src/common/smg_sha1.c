/* SPDX-License-Identifier: GPL-3.0-only */
/* SHA-1: SHA-NI ASM + portable scalar fallback (Inno 5.3.9..6.3.x checksums). */
#include "common/smg_crypto.h"

#include <string.h>

#if defined(__x86_64__)
extern void smg_sha1_shani_x86_64(uint32_t state[5], const uint8_t *data, size_t blocks);
#endif

static inline uint32_t sha1_rol(uint32_t v, unsigned n) {
    return (v << n) | (v >> (32u - n));
}

static void sha1_blocks_scalar(uint32_t st[5], const uint8_t *p, size_t blocks) {
    while (blocks--) {
        uint32_t w[80];
        for (int i = 0; i < 16; i++) {
            w[i] = ((uint32_t)p[i * 4] << 24) | ((uint32_t)p[i * 4 + 1] << 16) |
                   ((uint32_t)p[i * 4 + 2] << 8) | (uint32_t)p[i * 4 + 3];
        }
        for (int i = 16; i < 80; i++) {
            w[i] = sha1_rol(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
        }
        uint32_t a = st[0], b = st[1], c = st[2], d = st[3], e = st[4];
        for (int i = 0; i < 80; i++) {
            uint32_t f, k;
            if (i < 20) {
                f = (b & c) | (~b & d);
                k = 0x5A827999u;
            } else if (i < 40) {
                f = b ^ c ^ d;
                k = 0x6ED9EBA1u;
            } else if (i < 60) {
                f = (b & c) | (b & d) | (c & d);
                k = 0x8F1BBCDCu;
            } else {
                f = b ^ c ^ d;
                k = 0xCA62C1D6u;
            }
            uint32_t t = sha1_rol(a, 5) + f + e + k + w[i];
            e = d;
            d = c;
            c = sha1_rol(b, 30);
            b = a;
            a = t;
        }
        st[0] += a;
        st[1] += b;
        st[2] += c;
        st[3] += d;
        st[4] += e;
        p += 64;
    }
}

static void sha1_blocks(uint32_t st[5], const uint8_t *p, size_t blocks) {
#if defined(__x86_64__)
    const smg_cpu_caps_t *caps = smg_cpu_caps();
    if (!caps->simd_disabled && caps->sha_ni) {
        smg_sha1_shani_x86_64(st, p, blocks);
        return;
    }
#endif
    sha1_blocks_scalar(st, p, blocks);
}

void smg_sha1_blocks_scalar(uint32_t st[5], const uint8_t *p, size_t blocks) {
    sha1_blocks_scalar(st, p, blocks);
}

void smg_sha1_blocks(uint32_t st[5], const uint8_t *p, size_t blocks) {
    sha1_blocks(st, p, blocks);
}

void smg_sha1_init(smg_sha1_t *ctx) {
    ctx->state[0] = 0x67452301u;
    ctx->state[1] = 0xEFCDAB89u;
    ctx->state[2] = 0x98BADCFEu;
    ctx->state[3] = 0x10325476u;
    ctx->state[4] = 0xC3D2E1F0u;
    ctx->total_len = 0;
    ctx->buf_len = 0;
}

void smg_sha1_update(smg_sha1_t *ctx, const void *data, size_t len) {
    const uint8_t *p = data;
    ctx->total_len += len;
    if (ctx->buf_len > 0) {
        size_t take = 64 - ctx->buf_len;
        if (take > len) take = len;
        memcpy(ctx->buf + ctx->buf_len, p, take);
        ctx->buf_len += take;
        p += take;
        len -= take;
        if (ctx->buf_len == 64) {
            sha1_blocks(ctx->state, ctx->buf, 1);
            ctx->buf_len = 0;
        }
    }
    if (len >= 64) {
        size_t blocks = len / 64;
        sha1_blocks(ctx->state, p, blocks);
        p += blocks * 64;
        len -= blocks * 64;
    }
    if (len > 0) {
        memcpy(ctx->buf, p, len);
        ctx->buf_len = len;
    }
}

void smg_sha1_final(smg_sha1_t *ctx, uint8_t out[20]) {
    uint64_t bits = ctx->total_len * 8ULL;
    uint8_t pad[128];
    size_t plen = (ctx->buf_len < 56) ? (56 - ctx->buf_len) : (120 - ctx->buf_len);
    memset(pad, 0, plen);
    pad[0] = 0x80u;
    for (int i = 0; i < 8; i++) {
        pad[plen + (size_t)i] = (uint8_t)(bits >> (56 - i * 8));
    }
    smg_sha1_update(ctx, pad, plen + 8);
    for (int i = 0; i < 5; i++) {
        out[i * 4]     = (uint8_t)(ctx->state[i] >> 24);
        out[i * 4 + 1] = (uint8_t)(ctx->state[i] >> 16);
        out[i * 4 + 2] = (uint8_t)(ctx->state[i] >> 8);
        out[i * 4 + 3] = (uint8_t)(ctx->state[i]);
    }
}

void smg_sha1_hex(const uint8_t digest[20], char out[41]) {
    static const char hex[] = "0123456789abcdef";
    for (int i = 0; i < 20; i++) {
        out[i * 2]     = hex[digest[i] >> 4];
        out[i * 2 + 1] = hex[digest[i] & 0x0Fu];
    }
    out[40] = '\0';
}
