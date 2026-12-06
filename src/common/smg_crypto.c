/* SPDX-License-Identifier: GPL-3.0-only */
#include "common/smg_crypto.h"
#include "common/smg_fs.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <unistd.h>

/* =========================================================================
 * External x86_64 ASM kernels
 * ========================================================================= */
typedef struct SMG_ALIGN(16) {
    uint64_t k512_lo;
    uint64_t k512_hi;
    uint64_t k128_lo;
    uint64_t k128_hi;
    uint64_t k32;
    uint64_t pad0;
    uint64_t mu;
    uint64_t p33;
    uint64_t k1024_lo;
    uint64_t k1024_hi;
} smg_crc32_k_t;

#if defined(__x86_64__)
extern uint32_t smg_crc32_pclmul_x86_64(uint32_t crc, const uint8_t *buf, size_t len, const smg_crc32_k_t *k);
extern uint32_t smg_crc32_vpclmul_x86_64(uint32_t crc, const uint8_t *buf, size_t len, const smg_crc32_k_t *k);
extern void     smg_sha256_shani_x86_64(uint32_t state[8], const uint8_t *data, size_t blocks);
extern void     smg_md5_blocks_x86_64(uint32_t state[4], const uint8_t *data, size_t blocks);
extern void     smg_md5_x4_avx(uint32_t states[4][4], const uint8_t *const ptrs[4], size_t blocks);
extern void     smg_md5_x8_avx2(uint32_t states[4][8], const uint8_t *const ptrs[8], size_t blocks);
extern const uint8_t *smg_memmem_avx2(const uint8_t *hay, size_t hlen, const uint8_t *needle, size_t nlen);
extern size_t   smg_find_e8e9_avx2(const uint8_t *buf, size_t len);
extern void     smg_copy_overlap_avx2(uint8_t *dst, const uint8_t *src, size_t len);
#endif

static const smg_crc32_k_t g_crc_k[2] = {
    /* IEEE 802.3 (0xEDB88320) */
    {
        .k512_lo  = 0x0000000154442bd4ULL,
        .k512_hi  = 0x00000001c6e41596ULL,
        .k128_lo  = 0x00000001751997d0ULL,
        .k128_hi  = 0x00000000ccaa009eULL,
        .k32      = 0x0000000163cd6124ULL,
        .pad0     = 0,
        .mu       = 0x00000001f7011641ULL,
        .p33      = 0x00000001db710641ULL,
        .k1024_lo = 0x00000001e88ef372ULL,
        .k1024_hi = 0x000000014a7fe880ULL,
    },
    /* FitGirl (0x0895171B) */
    {
        .k512_lo  = 0x000000000448f666ULL,
        .k512_hi  = 0x000000000476d61eULL,
        .k128_lo  = 0x000000000fc4936aULL,
        .k128_hi  = 0x0000000019beccc0ULL,
        .k32      = 0x00000000075dba1eULL,
        .pad0     = 0,
        .mu       = 0x00000000722ac72bULL,
        .p33      = 0x00000000112a2e37ULL,
        .k1024_lo = 0x000000000d2523c6ULL,
        .k1024_hi = 0x0000000006f64bdcULL,
    }
};

static const uint32_t g_crc_poly[2] = { 0xEDB88320u, 0x0895171Bu };
static uint32_t g_crc_tbl[2][8][256];
static uint32_t g_crc_pow[2][64][32];
static pthread_once_t g_crc_base_once = PTHREAD_ONCE_INIT;
static pthread_once_t g_crc_s8_once   = PTHREAD_ONCE_INIT;
static pthread_once_t g_crc_pow_once  = PTHREAD_ONCE_INIT;

static uint32_t gf2_mat_vec(const uint32_t mat[32], uint32_t vec) {
    uint32_t sum = 0;
    for (int i = 0; vec != 0; i++, vec >>= 1) {
        if (vec & 1u) sum ^= mat[i];
    }
    return sum;
}

static void gf2_mat_square(uint32_t dst[32], const uint32_t src[32]) {
    for (int i = 0; i < 32; i++) {
        dst[i] = gf2_mat_vec(src, src[i]);
    }
}

static void init_crc_base(void) {
    for (int k = 0; k < 2; k++) {
        uint32_t poly = g_crc_poly[k];
        for (uint32_t i = 0; i < 256; i++) {
            uint32_t c = i;
            for (int b = 0; b < 8; b++) {
                c = (c >> 1) ^ ((c & 1u) ? poly : 0u);
            }
            g_crc_tbl[k][0][i] = c;
        }
    }
}

static void init_crc_s8(void) {
    pthread_once(&g_crc_base_once, init_crc_base);
    for (int k = 0; k < 2; k++) {
        for (int t = 1; t < 8; t++) {
            for (uint32_t i = 0; i < 256; i++) {
                uint32_t prev = g_crc_tbl[k][t - 1][i];
                g_crc_tbl[k][t][i] = (prev >> 8) ^ g_crc_tbl[k][0][prev & 0xFFu];
            }
        }
    }
}

static void init_crc_pow(void) {
    for (int k = 0; k < 2; k++) {
        uint32_t poly = g_crc_poly[k];
        uint32_t odd[32], even[32];
        odd[0] = poly;
        for (int i = 1; i < 32; i++) odd[i] = 1u << (i - 1);
        gf2_mat_square(even, odd); /* 2 bits */
        gf2_mat_square(odd, even); /* 4 bits */
        gf2_mat_square(g_crc_pow[k][0], odd); /* 8 bits = 1 byte */
        for (int p = 1; p < 64; p++) {
            gf2_mat_square(g_crc_pow[k][p], g_crc_pow[k][p - 1]);
        }
    }
}

static uint32_t crc32_scalar(uint32_t crc, const uint8_t *p, size_t len, int k) {
    if (len >= 64) {
        pthread_once(&g_crc_s8_once, init_crc_s8);
        const uint32_t (*t)[256] = g_crc_tbl[k];
        while (len >= 8) {
            uint32_t lo = smg_rd32_le(p) ^ crc;
            uint32_t hi = smg_rd32_le(p + 4);
            crc = t[7][lo & 0xFFu] ^
                  t[6][(lo >> 8) & 0xFFu] ^
                  t[5][(lo >> 16) & 0xFFu] ^
                  t[4][lo >> 24] ^
                  t[3][hi & 0xFFu] ^
                  t[2][(hi >> 8) & 0xFFu] ^
                  t[1][(hi >> 16) & 0xFFu] ^
                  t[0][hi >> 24];
            p += 8;
            len -= 8;
        }
    }
    const uint32_t *t0 = g_crc_tbl[k][0];
    while (len > 0) {
        crc = (crc >> 8) ^ t0[(crc ^ *p++) & 0xFFu];
        len--;
    }
    return crc;
}

void smg_crc32_init(smg_crc32_t *c, smg_crc_kind_t kind) {
    pthread_once(&g_crc_base_once, init_crc_base);
    c->crc = 0xFFFFFFFFu;
    c->kind = kind;
}

void smg_crc32_update(smg_crc32_t *c, const void *data, size_t len) {
    if (len == 0) return;
    pthread_once(&g_crc_base_once, init_crc_base);
    const uint8_t *p = data;
    uint32_t crc = c->crc;
    int k = (int)c->kind;

#if defined(__x86_64__)
    const smg_cpu_caps_t *caps = smg_cpu_caps();
    if (!caps->simd_disabled && len >= 128 && caps->vpclmulqdq) {
        size_t n = len & ~(size_t)15;
        crc = smg_crc32_vpclmul_x86_64(crc, p, n, &g_crc_k[k]);
        p += n;
        len -= n;
    } else if (!caps->simd_disabled && len >= 64 && caps->pclmulqdq) {
        size_t n = len & ~(size_t)15;
        crc = smg_crc32_pclmul_x86_64(crc, p, n, &g_crc_k[k]);
        p += n;
        len -= n;
    }
#endif
    if (len > 0) {
        crc = crc32_scalar(crc, p, len, k);
    }
    c->crc = crc;
}

uint32_t smg_crc32_final(const smg_crc32_t *c) {
    return c->crc ^ 0xFFFFFFFFu;
}

uint32_t smg_crc32_oneshot(smg_crc_kind_t kind, const void *data, size_t len) {
    smg_crc32_t c;
    smg_crc32_init(&c, kind);
    smg_crc32_update(&c, data, len);
    return smg_crc32_final(&c);
}

uint32_t smg_crc32_combine(smg_crc_kind_t kind, uint32_t crc1, uint32_t crc2, uint64_t len2) {
    if (len2 == 0) return crc1;
    pthread_once(&g_crc_pow_once, init_crc_pow);
    int k = (int)kind;
    uint32_t shifted = crc1;
    for (int bit = 0; len2 != 0 && bit < 64; bit++, len2 >>= 1) {
        if (len2 & 1ULL) {
            shifted = gf2_mat_vec(g_crc_pow[k][bit], shifted);
        }
    }
    return shifted ^ crc2;
}

/* =========================================================================
 * SHA-256 (SHA-NI ASM + portable scalar fallback)
 * ========================================================================= */
static const uint32_t g_sha256_k[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

static inline uint32_t rotr32(uint32_t x, unsigned n) { return (x >> n) | (x << (32u - n)); }
static inline uint64_t rotr64(uint64_t x, unsigned n) { return (x >> n) | (x << (64u - n)); }

static void sha256_blocks_scalar(uint32_t st[8], const uint8_t *p, size_t blocks) {
    while (blocks--) {
        uint32_t w[64];
        for (int i = 0; i < 16; i++) {
            w[i] = ((uint32_t)p[i * 4] << 24) | ((uint32_t)p[i * 4 + 1] << 16) |
                   ((uint32_t)p[i * 4 + 2] << 8) | (uint32_t)p[i * 4 + 3];
        }
        for (int i = 16; i < 64; i++) {
            uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
            uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint32_t a = st[0], b = st[1], c = st[2], d = st[3];
        uint32_t e = st[4], f = st[5], g = st[6], h = st[7];
        for (int i = 0; i < 64; i++) {
            uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
            uint32_t ch = (e & f) ^ (~e & g);
            uint32_t t1 = h + S1 + ch + g_sha256_k[i] + w[i];
            uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t t2 = S0 + maj;
            h = g; g = f; f = e; e = d + t1;
            d = c; c = b; b = a; a = t1 + t2;
        }
        st[0] += a; st[1] += b; st[2] += c; st[3] += d;
        st[4] += e; st[5] += f; st[6] += g; st[7] += h;
        p += 64;
    }
}

static void sha256_blocks(uint32_t st[8], const uint8_t *p, size_t blocks) {
#if defined(__x86_64__)
    const smg_cpu_caps_t *caps = smg_cpu_caps();
    if (!caps->simd_disabled && caps->sha_ni) {
        smg_sha256_shani_x86_64(st, p, blocks);
        return;
    }
#endif
    sha256_blocks_scalar(st, p, blocks);
}

void smg_sha256_init(smg_sha256_t *ctx) {
    ctx->state[0] = 0x6a09e667u; ctx->state[1] = 0xbb67ae85u;
    ctx->state[2] = 0x3c6ef372u; ctx->state[3] = 0xa54ff53au;
    ctx->state[4] = 0x510e527fu; ctx->state[5] = 0x9b05688cu;
    ctx->state[6] = 0x1f83d9abu; ctx->state[7] = 0x5be0cd19u;
    ctx->total_len = 0;
    ctx->buf_len = 0;
}

void smg_sha256_update(smg_sha256_t *ctx, const void *data, size_t len) {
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
            sha256_blocks(ctx->state, ctx->buf, 1);
            ctx->buf_len = 0;
        }
    }
    if (len >= 64) {
        size_t blocks = len / 64;
        sha256_blocks(ctx->state, p, blocks);
        p += blocks * 64;
        len -= blocks * 64;
    }
    if (len > 0) {
        memcpy(ctx->buf, p, len);
        ctx->buf_len = len;
    }
}

void smg_sha256_final(smg_sha256_t *ctx, uint8_t out[32]) {
    uint64_t bits = ctx->total_len * 8ULL;
    uint8_t pad[128];
    size_t pad_len = (ctx->buf_len < 56) ? (56 - ctx->buf_len) : (120 - ctx->buf_len);
    memset(pad, 0, pad_len);
    pad[0] = 0x80u;
    for (int i = 0; i < 8; i++) {
        pad[pad_len + (size_t)i] = (uint8_t)(bits >> (56 - i * 8));
    }
    smg_sha256_update(ctx, pad, pad_len + 8);
    for (int i = 0; i < 8; i++) {
        out[i * 4]     = (uint8_t)(ctx->state[i] >> 24);
        out[i * 4 + 1] = (uint8_t)(ctx->state[i] >> 16);
        out[i * 4 + 2] = (uint8_t)(ctx->state[i] >> 8);
        out[i * 4 + 3] = (uint8_t)(ctx->state[i]);
    }
}

static void bytes_to_hex(const uint8_t *in, size_t n, char *out) {
    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        out[i * 2]     = hex[in[i] >> 4];
        out[i * 2 + 1] = hex[in[i] & 0x0Fu];
    }
    out[n * 2] = '\0';
}

void smg_sha256_hex(const uint8_t digest[32], char out[65]) {
    bytes_to_hex(digest, 32, out);
}

smg_err_t smg_sha256_file(const char *path, char out_hex[65]) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return smg_err_io("abrir", path, errno);
    posix_fadvise(fd, 0, 0, POSIX_FADV_SEQUENTIAL);

    uint8_t *buf = malloc(262144);
    if (!buf) {
        close(fd);
        return smg_err_new(24, "sin memoria");
    }
    smg_sha256_t ctx;
    smg_sha256_init(&ctx);
    for (;;) {
        ssize_t r = read(fd, buf, 262144);
        if (r < 0) {
            if (errno == EINTR) continue;
            int e = errno;
            free(buf);
            close(fd);
            return smg_err_io("leer", path, e);
        }
        if (r == 0) break;
        smg_sha256_update(&ctx, buf, (size_t)r);
    }
    free(buf);
    close(fd);
    uint8_t dig[32];
    smg_sha256_final(&ctx, dig);
    smg_sha256_hex(dig, out_hex);
    return SMG_OK;
}

/* =========================================================================
 * SHA-512 (portable C17)
 * ========================================================================= */
static const uint64_t g_sha512_k[80] = {
    0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL,
    0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL,
    0xd807aa98a3030242ULL, 0x12835b0145706fbeULL, 0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
    0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL, 0xc19bf174cf692694ULL,
    0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
    0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
    0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL,
    0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL, 0x06ca6351e003826fULL, 0x142929670a0e6e70ULL,
    0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
    0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
    0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL,
    0xd192e819d6ef5218ULL, 0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
    0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, 0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL,
    0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL,
    0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL,
    0xca273eceea26619cULL, 0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL,
    0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL, 0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
    0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL, 0x431d67c49c100d4cULL,
    0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL
};

static void sha512_block(uint64_t st[8], const uint8_t *p) {
    uint64_t w[80];
    for (int i = 0; i < 16; i++) {
        w[i] = ((uint64_t)p[i * 8] << 56) | ((uint64_t)p[i * 8 + 1] << 48) |
               ((uint64_t)p[i * 8 + 2] << 40) | ((uint64_t)p[i * 8 + 3] << 32) |
               ((uint64_t)p[i * 8 + 4] << 24) | ((uint64_t)p[i * 8 + 5] << 16) |
               ((uint64_t)p[i * 8 + 6] << 8)  | (uint64_t)p[i * 8 + 7];
    }
    for (int i = 16; i < 80; i++) {
        uint64_t s0 = rotr64(w[i - 15], 1) ^ rotr64(w[i - 15], 8) ^ (w[i - 15] >> 7);
        uint64_t s1 = rotr64(w[i - 2], 19) ^ rotr64(w[i - 2], 61) ^ (w[i - 2] >> 6);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint64_t a = st[0], b = st[1], c = st[2], d = st[3];
    uint64_t e = st[4], f = st[5], g = st[6], h = st[7];
    for (int i = 0; i < 80; i++) {
        uint64_t S1 = rotr64(e, 14) ^ rotr64(e, 18) ^ rotr64(e, 41);
        uint64_t ch = (e & f) ^ (~e & g);
        uint64_t t1 = h + S1 + ch + g_sha512_k[i] + w[i];
        uint64_t S0 = rotr64(a, 28) ^ rotr64(a, 34) ^ rotr64(a, 39);
        uint64_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint64_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    st[0] += a; st[1] += b; st[2] += c; st[3] += d;
    st[4] += e; st[5] += f; st[6] += g; st[7] += h;
}

void smg_sha512_init(smg_sha512_t *ctx) {
    ctx->state[0] = 0x6a09e667f3bcc908ULL; ctx->state[1] = 0xbb67ae8584caa73bULL;
    ctx->state[2] = 0x3c6ef372fe94f82bULL; ctx->state[3] = 0xa54ff53a5f1d36f1ULL;
    ctx->state[4] = 0x510e527fade682d1ULL; ctx->state[5] = 0x9b05688c2b3e6c1fULL;
    ctx->state[6] = 0x1f83d9abfb41bd6bULL; ctx->state[7] = 0x5be0cd19137e2179ULL;
    ctx->total_lo = 0;
    ctx->total_hi = 0;
    ctx->buf_len = 0;
}

void smg_sha512_update(smg_sha512_t *ctx, const void *data, size_t len) {
    const uint8_t *p = data;
    uint64_t prev = ctx->total_lo;
    ctx->total_lo += len;
    if (ctx->total_lo < prev) ctx->total_hi++;

    if (ctx->buf_len > 0) {
        size_t take = 128 - ctx->buf_len;
        if (take > len) take = len;
        memcpy(ctx->buf + ctx->buf_len, p, take);
        ctx->buf_len += take;
        p += take;
        len -= take;
        if (ctx->buf_len == 128) {
            sha512_block(ctx->state, ctx->buf);
            ctx->buf_len = 0;
        }
    }
    while (len >= 128) {
        sha512_block(ctx->state, p);
        p += 128;
        len -= 128;
    }
    if (len > 0) {
        memcpy(ctx->buf, p, len);
        ctx->buf_len = len;
    }
}

void smg_sha512_final(smg_sha512_t *ctx, uint8_t out[64]) {
    uint64_t hi = (ctx->total_hi << 3) | (ctx->total_lo >> 61);
    uint64_t lo = ctx->total_lo << 3;
    uint8_t pad[256];
    size_t pad_len = (ctx->buf_len < 112) ? (112 - ctx->buf_len) : (240 - ctx->buf_len);
    memset(pad, 0, pad_len);
    pad[0] = 0x80u;
    for (int i = 0; i < 8; i++) {
        pad[pad_len + (size_t)i]     = (uint8_t)(hi >> (56 - i * 8));
        pad[pad_len + 8 + (size_t)i] = (uint8_t)(lo >> (56 - i * 8));
    }
    smg_sha512_update(ctx, pad, pad_len + 16);
    for (int i = 0; i < 8; i++) {
        for (int b = 0; b < 8; b++) {
            out[i * 8 + b] = (uint8_t)(ctx->state[i] >> (56 - b * 8));
        }
    }
}

void smg_sha512_hex(const uint8_t digest[64], char out[129]) {
    bytes_to_hex(digest, 64, out);
}

smg_err_t smg_sha512_file(const char *path, char out_hex[129]) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return smg_err_io("abrir", path, errno);
    posix_fadvise(fd, 0, 0, POSIX_FADV_SEQUENTIAL);

    uint8_t *buf = malloc(131072);
    if (!buf) {
        close(fd);
        return smg_err_new(24, "sin memoria");
    }
    smg_sha512_t ctx;
    smg_sha512_init(&ctx);
    for (;;) {
        ssize_t r = read(fd, buf, 131072);
        if (r < 0) {
            if (errno == EINTR) continue;
            int e = errno;
            free(buf);
            close(fd);
            return smg_err_io("leer", path, e);
        }
        if (r == 0) break;
        smg_sha512_update(&ctx, buf, (size_t)r);
    }
    free(buf);
    close(fd);
    uint8_t dig[64];
    smg_sha512_final(&ctx, dig);
    smg_sha512_hex(dig, out_hex);
    return SMG_OK;
}

/* =========================================================================
 * MD5 (unrolled x86_64 ASM + AVX2 8-way multi-buffer + scalar fallback)
 * ========================================================================= */
static const uint32_t g_md5_k[64] = {
    0xd76aa478u, 0xe8c7b756u, 0x242070dbu, 0xc1bdceeeu, 0xf57c0fafu, 0x4787c62au, 0xa8304613u, 0xfd469501u,
    0x698098d8u, 0x8b44f7afu, 0xffff5bb1u, 0x895cd7beu, 0x6b901122u, 0xfd987193u, 0xa679438eu, 0x49b40821u,
    0xf61e2562u, 0xc040b340u, 0x265e5a51u, 0xe9b6c7aau, 0xd62f105du, 0x02441453u, 0xd8a1e681u, 0xe7d3fbc8u,
    0x21e1cde6u, 0xc33707d6u, 0xf4d50d87u, 0x455a14edu, 0xa9e3e905u, 0xfcefa3f8u, 0x676f02d9u, 0x8d2a4c8au,
    0xfffa3942u, 0x8771f681u, 0x6d9d6122u, 0xfde5380cu, 0xa4beea44u, 0x4bdecfa9u, 0xf6bb4b60u, 0xbebfbc70u,
    0x289b7ec6u, 0xeaa127fau, 0xd4ef3085u, 0x04881d05u, 0xd9d4d039u, 0xe6db99e5u, 0x1fa27cf8u, 0xc4ac5665u,
    0xf4292244u, 0x432aff97u, 0xab9423a7u, 0xfc93a039u, 0x655b59c3u, 0x8f0ccc92u, 0xffeff47du, 0x85845dd1u,
    0x6fa87e4fu, 0xfe2ce6e0u, 0xa3014314u, 0x4e0811a1u, 0xf7537e82u, 0xbd3af235u, 0x2ad7d2bbu, 0xeb86d391u
};
static const uint8_t g_md5_s[64] = {
    7,12,17,22, 7,12,17,22, 7,12,17,22, 7,12,17,22,
    5, 9,14,20, 5, 9,14,20, 5, 9,14,20, 5, 9,14,20,
    4,11,16,23, 4,11,16,23, 4,11,16,23, 4,11,16,23,
    6,10,15,21, 6,10,15,21, 6,10,15,21, 6,10,15,21
};

static inline uint32_t rotl32(uint32_t x, unsigned n) { return (x << n) | (x >> (32u - n)); }

static void md5_blocks_scalar(uint32_t st[4], const uint8_t *p, size_t blocks) {
    while (blocks--) {
        uint32_t m[16];
        for (int i = 0; i < 16; i++) m[i] = smg_rd32_le(p + i * 4);
        uint32_t a = st[0], b = st[1], c = st[2], d = st[3];
        for (int i = 0; i < 64; i++) {
            uint32_t f, g;
            if (i < 16)      { f = (b & c) | (~b & d); g = (uint32_t)i; }
            else if (i < 32) { f = (d & b) | (~d & c); g = (uint32_t)((5 * i + 1) & 15); }
            else if (i < 48) { f = b ^ c ^ d;          g = (uint32_t)((3 * i + 5) & 15); }
            else             { f = c ^ (b | ~d);       g = (uint32_t)((7 * i) & 15); }
            uint32_t tmp = d;
            d = c;
            c = b;
            b = b + rotl32(a + f + g_md5_k[i] + m[g], g_md5_s[i]);
            a = tmp;
        }
        st[0] += a; st[1] += b; st[2] += c; st[3] += d;
        p += 64;
    }
}

static void md5_blocks(uint32_t st[4], const uint8_t *p, size_t blocks) {
#if defined(__x86_64__)
    const smg_cpu_caps_t *caps = smg_cpu_caps();
    if (!caps->simd_disabled) {
        smg_md5_blocks_x86_64(st, p, blocks);
        return;
    }
#endif
    md5_blocks_scalar(st, p, blocks);
}

void smg_md5_init(smg_md5_t *ctx) {
    ctx->state[0] = 0x67452301u;
    ctx->state[1] = 0xefcdab89u;
    ctx->state[2] = 0x98badcfeu;
    ctx->state[3] = 0x10325476u;
    ctx->total_len = 0;
    ctx->buf_len = 0;
}

void smg_md5_update(smg_md5_t *ctx, const void *data, size_t len) {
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
            md5_blocks(ctx->state, ctx->buf, 1);
            ctx->buf_len = 0;
        }
    }
    if (len >= 64) {
        size_t blocks = len / 64;
        md5_blocks(ctx->state, p, blocks);
        p += blocks * 64;
        len -= blocks * 64;
    }
    if (len > 0) {
        memcpy(ctx->buf, p, len);
        ctx->buf_len = len;
    }
}

void smg_md5_final(smg_md5_t *ctx, uint8_t out[16]) {
    uint64_t bits = ctx->total_len * 8ULL;
    uint8_t pad[128];
    size_t pad_len = (ctx->buf_len < 56) ? (56 - ctx->buf_len) : (120 - ctx->buf_len);
    memset(pad, 0, pad_len);
    pad[0] = 0x80u;
    smg_wr64_le(pad + pad_len, bits);
    smg_md5_update(ctx, pad, pad_len + 8);
    for (int i = 0; i < 4; i++) {
        smg_wr32_le(out + i * 4, ctx->state[i]);
    }
}

void smg_md5_hex(const uint8_t digest[16], char out[33]) {
    bytes_to_hex(digest, 16, out);
}

smg_err_t smg_md5_file(const char *path, char out_hex[33]) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return smg_err_io("abrir", path, errno);
    posix_fadvise(fd, 0, 0, POSIX_FADV_SEQUENTIAL);

    uint8_t *buf = malloc(262144);
    if (!buf) {
        close(fd);
        return smg_err_new(24, "sin memoria");
    }
    smg_md5_t ctx;
    smg_md5_init(&ctx);
    for (;;) {
        ssize_t r = read(fd, buf, 262144);
        if (r < 0) {
            if (errno == EINTR) continue;
            int e = errno;
            free(buf);
            close(fd);
            return smg_err_io("leer", path, e);
        }
        if (r == 0) break;
        smg_md5_update(&ctx, buf, (size_t)r);
    }
    free(buf);
    close(fd);
    uint8_t dig[16];
    smg_md5_final(&ctx, dig);
    smg_md5_hex(dig, out_hex);
    return SMG_OK;
}

void smg_md5_4way_blocks(uint32_t states[4][4], const uint8_t *const bufs[4], size_t nblocks) {
    if (nblocks == 0) return;
#if defined(__x86_64__)
    const smg_cpu_caps_t *caps = smg_cpu_caps();
    if (!caps->simd_disabled && caps->avx2) {
        smg_md5_x4_avx(states, bufs, nblocks);
        return;
    }
#endif
    for (int lane = 0; lane < 4; lane++) {
        uint32_t st[4] = { states[0][lane], states[1][lane], states[2][lane], states[3][lane] };
        md5_blocks(st, bufs[lane], nblocks);
        states[0][lane] = st[0]; states[1][lane] = st[1];
        states[2][lane] = st[2]; states[3][lane] = st[3];
    }
}

void smg_md5_8way_blocks(uint32_t states[4][8], const uint8_t *const bufs[8], size_t nblocks) {
    if (nblocks == 0) return;
#if defined(__x86_64__)
    const smg_cpu_caps_t *caps = smg_cpu_caps();
    if (!caps->simd_disabled && caps->avx2) {
        smg_md5_x8_avx2(states, bufs, nblocks);
        return;
    }
#endif
    for (int lane = 0; lane < 8; lane++) {
        uint32_t st[4] = { states[0][lane], states[1][lane], states[2][lane], states[3][lane] };
        md5_blocks(st, bufs[lane], nblocks);
        states[0][lane] = st[0]; states[1][lane] = st[1];
        states[2][lane] = st[2]; states[3][lane] = st[3];
    }
}

/* =========================================================================
 * Low-level scan / overlap copy dispatch
 * ========================================================================= */
const uint8_t *smg_memmem(const uint8_t *hay, size_t hlen, const uint8_t *needle, size_t nlen) {
    if (nlen == 0) return hay;
    if (nlen > hlen) return NULL;
#if defined(__x86_64__)
    const smg_cpu_caps_t *caps = smg_cpu_caps();
    if (!caps->simd_disabled && caps->avx2 && caps->bmi2 && hlen >= 64) {
        return smg_memmem_avx2(hay, hlen, needle, nlen);
    }
#endif
    return memmem(hay, hlen, needle, nlen);
}

size_t smg_find_e8e9(const uint8_t *buf, size_t len) {
#if defined(__x86_64__)
    const smg_cpu_caps_t *caps = smg_cpu_caps();
    if (!caps->simd_disabled && caps->avx2 && len >= 32) {
        return smg_find_e8e9_avx2(buf, len);
    }
#endif
    for (size_t i = 0; i < len; i++) {
        if ((buf[i] & 0xFEu) == 0xE8u) return i;
    }
    return len;
}

void smg_copy_overlap(uint8_t *dst, const uint8_t *src, size_t len) {
    if (len == 0) return;
#if defined(__x86_64__)
    const smg_cpu_caps_t *caps = smg_cpu_caps();
    if (!caps->simd_disabled && caps->avx2 && len >= 32) {
        smg_copy_overlap_avx2(dst, src, len);
        return;
    }
#endif
    size_t dist = (size_t)(dst - src);
    if (dist >= len) {
        memcpy(dst, src, len);
        return;
    }
    if (dist == 1) {
        memset(dst, src[0], len);
        return;
    }
    size_t written = 0;
    while (written < len) {
        size_t chunk = dist;
        if (chunk > len - written) chunk = len - written;
        memcpy(dst + written, src, chunk);
        written += chunk;
        dist += chunk;
    }
}

bool smg_is_hex_len(const char *s, size_t expected_len) {
    if (!s) return false;
    size_t i = 0;
    for (; s[i] != '\0'; i++) {
        if (!isxdigit((unsigned char)s[i])) return false;
    }
    return i == expected_len;
}
