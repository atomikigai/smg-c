/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef SMG_TYPES_H
#define SMG_TYPES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SMG_VERSION "0.1.0"

#if defined(__GNUC__) || defined(__clang__)
#define SMG_LIKELY(x)   __builtin_expect(!!(x), 1)
#define SMG_UNLIKELY(x) __builtin_expect(!!(x), 0)
#define SMG_ALIGN(n)    __attribute__((aligned(n)))
#define SMG_PRINTF(a, b) __attribute__((format(printf, a, b)))
#define SMG_UNUSED      __attribute__((unused))
#else
#define SMG_LIKELY(x)   (x)
#define SMG_UNLIKELY(x) (x)
#define SMG_ALIGN(n)
#define SMG_PRINTF(a, b)
#define SMG_UNUSED
#endif

/* Checked arithmetic helpers (zero UB) */
static inline bool smg_add_u64(uint64_t a, uint64_t b, uint64_t *out) {
#if defined(__GNUC__) || defined(__clang__)
    return !__builtin_add_overflow(a, b, out);
#else
    if (a > UINT64_MAX - b) return false;
    *out = a + b;
    return true;
#endif
}

static inline bool smg_sub_u64(uint64_t a, uint64_t b, uint64_t *out) {
    if (a < b) return false;
    *out = a - b;
    return true;
}

static inline bool smg_mul_u64(uint64_t a, uint64_t b, uint64_t *out) {
#if defined(__GNUC__) || defined(__clang__)
    return !__builtin_mul_overflow(a, b, out);
#else
    if (b != 0 && a > UINT64_MAX / b) return false;
    *out = a * b;
    return true;
#endif
}

static inline bool smg_add_sz(size_t a, size_t b, size_t *out) {
#if defined(__GNUC__) || defined(__clang__)
    return !__builtin_add_overflow(a, b, out);
#else
    if (a > SIZE_MAX - b) return false;
    *out = a + b;
    return true;
#endif
}

static inline bool smg_mul_sz(size_t a, size_t b, size_t *out) {
#if defined(__GNUC__) || defined(__clang__)
    return !__builtin_mul_overflow(a, b, out);
#else
    if (b != 0 && a > SIZE_MAX / b) return false;
    *out = a * b;
    return true;
#endif
}

static inline uint16_t smg_rd16_le(const uint8_t *p) {
    uint16_t v;
    memcpy(&v, p, sizeof(v));
    return v;
}

static inline uint32_t smg_rd32_le(const uint8_t *p) {
    uint32_t v;
    memcpy(&v, p, sizeof(v));
    return v;
}

static inline uint64_t smg_rd64_le(const uint8_t *p) {
    uint64_t v;
    memcpy(&v, p, sizeof(v));
    return v;
}

static inline void smg_wr16_le(uint8_t *p, uint16_t v) {
    memcpy(p, &v, sizeof(v));
}

static inline void smg_wr32_le(uint8_t *p, uint32_t v) {
    memcpy(p, &v, sizeof(v));
}

static inline void smg_wr64_le(uint8_t *p, uint64_t v) {
    memcpy(p, &v, sizeof(v));
}

/* Error type matching Rust runtime::Error */
typedef struct {
    uint8_t code;
    bool    is_epipe;
    char   *msg; /* heap-allocated, NULL if ok */
} smg_err_t;

#define SMG_OK ((smg_err_t){ .code = 0, .is_epipe = false, .msg = NULL })

static inline bool smg_is_ok(smg_err_t e) {
    return e.code == 0 && e.msg == NULL && !e.is_epipe;
}

void      smg_err_free(smg_err_t *e);
smg_err_t smg_err_new(uint8_t code, const char *fmt, ...) SMG_PRINTF(2, 3);
smg_err_t smg_err_io(const char *op, const char *path, int errnum);
smg_err_t smg_err_io_bare(int errnum);
smg_err_t smg_err_epipe(void);
void      smg_err_print(const smg_err_t *e);

/* Owning dynamic byte/string buffer (always NUL-terminated when len > 0 or cap > 0) */
typedef struct {
    uint8_t *data;
    size_t   len;
    size_t   cap;
} smg_buf_t;

void  smg_buf_init(smg_buf_t *b);
void  smg_buf_free(smg_buf_t *b);
void  smg_buf_clear(smg_buf_t *b);
bool  smg_buf_reserve(smg_buf_t *b, size_t extra);
bool  smg_buf_append(smg_buf_t *b, const void *src, size_t n);
bool  smg_buf_append_str(smg_buf_t *b, const char *s);
bool  smg_buf_append_ch(smg_buf_t *b, char c);
bool  smg_buf_appendf(smg_buf_t *b, const char *fmt, ...) SMG_PRINTF(2, 3);
char *smg_buf_detach_cstr(smg_buf_t *b);

/* Owning string vector */
typedef struct {
    char  **items;
    size_t  len;
    size_t  cap;
} smg_strvec_t;

void  smg_strvec_init(smg_strvec_t *v);
void  smg_strvec_free(smg_strvec_t *v);
bool  smg_strvec_push_dup(smg_strvec_t *v, const char *s);
bool  smg_strvec_push_take(smg_strvec_t *v, char *s);
bool  smg_strvec_contains(const smg_strvec_t *v, const char *s);
bool  smg_strvec_contains_ci(const smg_strvec_t *v, const char *s);
void  smg_strvec_sort(smg_strvec_t *v);
void  smg_strvec_sort_dedup(smg_strvec_t *v);

/* Safe string utilities */
char *smg_strdup(const char *s);
char *smg_strndup(const char *s, size_t n);
char *smg_asprintf(const char *fmt, ...) SMG_PRINTF(1, 2);
char *smg_path_join(const char *a, const char *b);
char *smg_path_parent(const char *path);
const char *smg_path_basename(const char *path);
bool  smg_str_eq_ci(const char *a, const char *b);
bool  smg_str_starts(const char *s, const char *pfx);
bool  smg_str_ends(const char *s, const char *sfx);
bool  smg_str_starts_ci(const char *s, const char *pfx);
bool  smg_str_ends_ci(const char *s, const char *sfx);
bool  smg_str_contains_ci(const char *hay, const char *needle);
char *smg_str_lower_dup(const char *s);
char *smg_str_upper_dup(const char *s);
char *smg_str_trim_dup(const char *s);
bool  smg_parse_u64(const char *s, uint64_t *out);
bool  smg_parse_u32(const char *s, uint32_t *out);

/* Monotonic & wall-clock time */
uint64_t smg_now_unix_ms(void);
uint64_t smg_now_mono_ns(void);
uint64_t smg_now_mono_ms(void);

/* Runtime CPU capabilities (populated once via CPUID) */
typedef struct {
    bool sse42;
    bool pclmulqdq;
    bool avx2;
    bool bmi2;
    bool sha_ni;
    bool vpclmulqdq;
    bool simd_disabled;
} smg_cpu_caps_t;

const smg_cpu_caps_t *smg_cpu_caps(void);

#endif /* SMG_TYPES_H */
