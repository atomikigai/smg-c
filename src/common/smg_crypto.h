/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef SMG_CRYPTO_H
#define SMG_CRYPTO_H

#include "common/smg_types.h"

/* CRC-32 (IEEE 802.3 & FitGirl 0x0895171B) */
typedef enum {
    SMG_CRC_IEEE    = 0,
    SMG_CRC_FITGIRL = 1
} smg_crc_kind_t;

typedef struct {
    uint32_t       crc; /* stored un-finalized (~value) */
    smg_crc_kind_t kind;
} smg_crc32_t;

void     smg_crc32_init(smg_crc32_t *c, smg_crc_kind_t kind);
void     smg_crc32_update(smg_crc32_t *c, const void *data, size_t len);
uint32_t smg_crc32_final(const smg_crc32_t *c);
uint32_t smg_crc32_oneshot(smg_crc_kind_t kind, const void *data, size_t len);
uint32_t smg_crc32_combine(smg_crc_kind_t kind, uint32_t crc1, uint32_t crc2, uint64_t len2);

/* SHA-1 (SHA-NI ASM + scalar fallback; Inno 5.3.9..6.3.x) */
typedef struct {
    uint32_t state[5];
    uint64_t total_len;
    uint8_t  buf[64];
    size_t   buf_len;
} smg_sha1_t;

void smg_sha1_init(smg_sha1_t *ctx);
void smg_sha1_update(smg_sha1_t *ctx, const void *data, size_t len);
void smg_sha1_final(smg_sha1_t *ctx, uint8_t out[20]);
void smg_sha1_hex(const uint8_t digest[20], char out[41]);
/* Low-level block APIs for benches / differential tests */
void smg_sha1_blocks(uint32_t st[5], const uint8_t *p, size_t blocks);
void smg_sha1_blocks_scalar(uint32_t st[5], const uint8_t *p, size_t blocks);

/* SHA-256 (SHA-NI ASM + scalar fallback) */
typedef struct {
    uint32_t state[8];
    uint64_t total_len;
    uint8_t  buf[64];
    size_t   buf_len;
} smg_sha256_t;

void      smg_sha256_init(smg_sha256_t *ctx);
void      smg_sha256_update(smg_sha256_t *ctx, const void *data, size_t len);
void      smg_sha256_final(smg_sha256_t *ctx, uint8_t out[32]);
void      smg_sha256_hex(const uint8_t digest[32], char out[65]);
smg_err_t smg_sha256_file(const char *path, char out_hex[65]);

/* SHA-512 */
typedef struct {
    uint64_t state[8];
    uint64_t total_lo;
    uint64_t total_hi;
    uint8_t  buf[128];
    size_t   buf_len;
} smg_sha512_t;

void      smg_sha512_init(smg_sha512_t *ctx);
void      smg_sha512_update(smg_sha512_t *ctx, const void *data, size_t len);
void      smg_sha512_final(smg_sha512_t *ctx, uint8_t out[64]);
void      smg_sha512_hex(const uint8_t digest[64], char out[129]);
smg_err_t smg_sha512_file(const char *path, char out_hex[129]);

/* MD5 (unrolled x86_64 ASM + AVX2 8-way multi-buffer + scalar fallback) */
typedef struct {
    uint32_t state[4];
    uint64_t total_len;
    uint8_t  buf[64];
    size_t   buf_len;
} smg_md5_t;

void      smg_md5_init(smg_md5_t *ctx);
void      smg_md5_update(smg_md5_t *ctx, const void *data, size_t len);
void      smg_md5_final(smg_md5_t *ctx, uint8_t out[16]);
void      smg_md5_hex(const uint8_t digest[16], char out[33]);
smg_err_t smg_md5_file(const char *path, char out_hex[33]);

/* AVX2 4-way & 8-way multi-buffer MD5 helpers (hash 4 or 8 full 64-byte streams in parallel) */
void smg_md5_4way_blocks(uint32_t states[4][4], const uint8_t *const bufs[4], size_t nblocks);
void smg_md5_8way_blocks(uint32_t states[4][8], const uint8_t *const bufs[8], size_t nblocks);

/* Low-level ASM scanning & copy wrappers (with automatic CPUID dispatch) */
const uint8_t *smg_memmem(const uint8_t *hay, size_t hlen, const uint8_t *needle, size_t nlen);
size_t         smg_find_e8e9(const uint8_t *buf, size_t len);
void           smg_copy_overlap(uint8_t *dst, const uint8_t *src, size_t len);

/* Hex helpers */
bool smg_is_hex_len(const char *s, size_t expected_len);

/* Embedded Windows helper binaries */
extern const uint8_t smg_unarc_exe_start[];
extern const uint8_t smg_unarc_exe_end[];
extern const uint8_t smg_xinput_test_exe_start[];
extern const uint8_t smg_xinput_test_exe_end[];
extern const uint8_t smg_xtool_bridge_exe_start[];
extern const uint8_t smg_xtool_bridge_exe_end[];

static inline size_t smg_unarc_exe_size(void) {
    return (size_t)(smg_unarc_exe_end - smg_unarc_exe_start);
}

static inline size_t smg_xinput_test_exe_size(void) {
    return (size_t)(smg_xinput_test_exe_end - smg_xinput_test_exe_start);
}

static inline size_t smg_xtool_bridge_exe_size(void) {
    return (size_t)(smg_xtool_bridge_exe_end - smg_xtool_bridge_exe_start);
}

#endif /* SMG_CRYPTO_H */
