/* SPDX-License-Identifier: GPL-3.0-only */
#include "common/smg_types.h"

#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdarg.h>
#include <time.h>

void smg_err_free(smg_err_t *e) {
    if (!e) return;
    free(e->msg);
    e->msg = NULL;
    e->code = 0;
    e->is_epipe = false;
}

smg_err_t smg_err_epipe(void) {
    return (smg_err_t){ .code = 0, .is_epipe = true, .msg = NULL };
}

smg_err_t smg_err_new(uint8_t code, const char *fmt, ...) {
    va_list ap, ap2;
    va_start(ap, fmt);
    va_copy(ap2, ap);
    int n = vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);

    char *buf = NULL;
    if (n >= 0) {
        size_t sz = (size_t)n + 1;
        buf = malloc(sz);
        if (buf) {
            vsnprintf(buf, sz, fmt, ap2);
        }
    }
    va_end(ap2);
    if (!buf) {
        buf = smg_strdup("sin memoria");
    }
    return (smg_err_t){ .code = code, .is_epipe = false, .msg = buf };
}

smg_err_t smg_err_io(const char *op, const char *path, int errnum) {
    if (errnum == EPIPE) {
        return smg_err_epipe();
    }
    uint8_t code = 24;
    const char *action = "revisa la ruta y el sistema de archivos y reintenta";
    if (errnum == ENOENT) {
        code = 25;
        action = "comprueba que la ruta exista";
    } else if (errnum == EACCES || errnum == EPERM) {
        code = 26;
        action = "revisa permisos de lectura/escritura y acceso a los directorios";
    } else if (errnum == ENOSPC) {
        code = 27;
        action = "libera espacio en ese sistema de archivos y reintenta";
    }
    return smg_err_new(code, "%s '%s': %s; %s", op, path ? path : "", strerror(errnum), action);
}

smg_err_t smg_err_io_bare(int errnum) {
    if (errnum == EPIPE) {
        return smg_err_epipe();
    }
    return smg_err_new(24, "E/S: %s; revisa permisos/espacio y reintenta", strerror(errnum));
}

void smg_err_print(const smg_err_t *e) {
    if (!e || e->is_epipe || !e->msg) return;
    fputs("smg: ", stderr);
    for (const char *p = e->msg; *p; p++) {
        char c = (*p == '\n' || *p == '\r') ? ' ' : *p;
        fputc((unsigned char)c, stderr);
    }
    fputc('\n', stderr);
}

void smg_buf_init(smg_buf_t *b) {
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
}

void smg_buf_free(smg_buf_t *b) {
    if (!b) return;
    free(b->data);
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
}

void smg_buf_clear(smg_buf_t *b) {
    b->len = 0;
    if (b->data && b->cap > 0) {
        b->data[0] = '\0';
    }
}

bool smg_buf_reserve(smg_buf_t *b, size_t extra) {
    size_t need = 0;
    if (!smg_add_sz(b->len, extra, &need) || !smg_add_sz(need, 1, &need)) {
        return false;
    }
    if (need <= b->cap) {
        return true;
    }
    size_t new_cap = b->cap ? b->cap : 64;
    while (new_cap < need) {
        if (new_cap > SIZE_MAX / 2) {
            new_cap = need;
            break;
        }
        new_cap *= 2;
    }
    uint8_t *p = realloc(b->data, new_cap);
    if (!p) {
        return false;
    }
    b->data = p;
    b->cap = new_cap;
    return true;
}

bool smg_buf_append(smg_buf_t *b, const void *src, size_t n) {
    if (n == 0) {
        if (!b->data) {
            if (!smg_buf_reserve(b, 0)) return false;
            b->data[0] = '\0';
        }
        return true;
    }
    if (!smg_buf_reserve(b, n)) return false;
    memcpy(b->data + b->len, src, n);
    b->len += n;
    b->data[b->len] = '\0';
    return true;
}

bool smg_buf_append_str(smg_buf_t *b, const char *s) {
    if (!s) return true;
    return smg_buf_append(b, s, strlen(s));
}

bool smg_buf_append_ch(smg_buf_t *b, char c) {
    if (!smg_buf_reserve(b, 1)) return false;
    b->data[b->len++] = (uint8_t)c;
    b->data[b->len] = '\0';
    return true;
}

bool smg_buf_appendf(smg_buf_t *b, const char *fmt, ...) {
    va_list ap, ap2;
    va_start(ap, fmt);
    va_copy(ap2, ap);
    int n = vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);
    if (n < 0) {
        va_end(ap2);
        return false;
    }
    size_t un = (size_t)n;
    if (!smg_buf_reserve(b, un)) {
        va_end(ap2);
        return false;
    }
    vsnprintf((char *)(b->data + b->len), un + 1, fmt, ap2);
    va_end(ap2);
    b->len += un;
    return true;
}

char *smg_buf_detach_cstr(smg_buf_t *b) {
    if (!b->data) {
        return smg_strdup("");
    }
    b->data[b->len] = '\0';
    char *res = (char *)b->data;
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
    return res;
}

void smg_strvec_init(smg_strvec_t *v) {
    v->items = NULL;
    v->len = 0;
    v->cap = 0;
}

void smg_strvec_free(smg_strvec_t *v) {
    if (!v) return;
    for (size_t i = 0; i < v->len; i++) {
        free(v->items[i]);
    }
    free(v->items);
    v->items = NULL;
    v->len = 0;
    v->cap = 0;
}

bool smg_strvec_push_take(smg_strvec_t *v, char *s) {
    if (!s) return false;
    if (v->len == v->cap) {
        size_t ncap = v->cap ? v->cap * 2 : 16;
        size_t bytes = 0;
        if (!smg_mul_sz(ncap, sizeof(char *), &bytes)) return false;
        char **ni = realloc(v->items, bytes);
        if (!ni) return false;
        v->items = ni;
        v->cap = ncap;
    }
    v->items[v->len++] = s;
    return true;
}

bool smg_strvec_push_dup(smg_strvec_t *v, const char *s) {
    char *copy = smg_strdup(s ? s : "");
    if (!copy) return false;
    if (!smg_strvec_push_take(v, copy)) {
        free(copy);
        return false;
    }
    return true;
}

bool smg_strvec_contains(const smg_strvec_t *v, const char *s) {
    for (size_t i = 0; i < v->len; i++) {
        if (strcmp(v->items[i], s) == 0) return true;
    }
    return false;
}

bool smg_strvec_contains_ci(const smg_strvec_t *v, const char *s) {
    for (size_t i = 0; i < v->len; i++) {
        if (smg_str_eq_ci(v->items[i], s)) return true;
    }
    return false;
}

static int cmp_str_ptr(const void *a, const void *b) {
    const char *const *sa = a;
    const char *const *sb = b;
    return strcmp(*sa, *sb);
}

void smg_strvec_sort(smg_strvec_t *v) {
    if (v->len > 1) {
        qsort(v->items, v->len, sizeof(char *), cmp_str_ptr);
    }
}

void smg_strvec_sort_dedup(smg_strvec_t *v) {
    if (v->len <= 1) return;
    smg_strvec_sort(v);
    size_t w = 1;
    for (size_t r = 1; r < v->len; r++) {
        if (strcmp(v->items[r], v->items[w - 1]) == 0) {
            free(v->items[r]);
        } else {
            v->items[w++] = v->items[r];
        }
    }
    v->len = w;
}

char *smg_strdup(const char *s) {
    if (!s) return NULL;
    size_t n = strlen(s);
    char *p = malloc(n + 1);
    if (!p) return NULL;
    memcpy(p, s, n + 1);
    return p;
}

char *smg_strndup(const char *s, size_t n) {
    if (!s) return NULL;
    size_t len = strnlen(s, n);
    char *p = malloc(len + 1);
    if (!p) return NULL;
    memcpy(p, s, len);
    p[len] = '\0';
    return p;
}

char *smg_asprintf(const char *fmt, ...) {
    va_list ap, ap2;
    va_start(ap, fmt);
    va_copy(ap2, ap);
    int n = vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);
    if (n < 0) {
        va_end(ap2);
        return NULL;
    }
    size_t sz = (size_t)n + 1;
    char *p = malloc(sz);
    if (p) {
        vsnprintf(p, sz, fmt, ap2);
    }
    va_end(ap2);
    return p;
}

char *smg_path_join(const char *a, const char *b) {
    if (!a || !*a) return smg_strdup(b ? b : "");
    if (!b || !*b) return smg_strdup(a);
    if (b[0] == '/') return smg_strdup(b);
    size_t la = strlen(a);
    while (la > 1 && a[la - 1] == '/') la--;
    if (la == 1 && a[0] == '/') {
        return smg_asprintf("/%s", b);
    }
    return smg_asprintf("%.*s/%s", (int)la, a, b);
}

char *smg_path_parent(const char *path) {
    if (!path || !*path) return NULL;
    size_t len = strlen(path);
    while (len > 1 && path[len - 1] == '/') len--;
    if (len == 1 && path[0] == '/') return NULL;
    while (len > 0 && path[len - 1] != '/') len--;
    if (len == 0) return smg_strdup(".");
    while (len > 1 && path[len - 1] == '/') len--;
    return smg_strndup(path, len);
}

const char *smg_path_basename(const char *path) {
    if (!path) return "";
    const char *slash = strrchr(path, '/');
    return slash ? slash + 1 : path;
}

bool smg_str_eq_ci(const char *a, const char *b) {
    if (!a || !b) return a == b;
    while (*a && *b) {
        if (tolower((unsigned char)*a) != tolower((unsigned char)*b)) return false;
        a++;
        b++;
    }
    return *a == '\0' && *b == '\0';
}

bool smg_str_starts(const char *s, const char *pfx) {
    if (!s || !pfx) return false;
    return strncmp(s, pfx, strlen(pfx)) == 0;
}

bool smg_str_ends(const char *s, const char *sfx) {
    if (!s || !sfx) return false;
    size_t ls = strlen(s), lf = strlen(sfx);
    if (lf > ls) return false;
    return memcmp(s + ls - lf, sfx, lf) == 0;
}

bool smg_str_starts_ci(const char *s, const char *pfx) {
    if (!s || !pfx) return false;
    while (*pfx) {
        if (!*s || tolower((unsigned char)*s) != tolower((unsigned char)*pfx)) return false;
        s++;
        pfx++;
    }
    return true;
}

bool smg_str_ends_ci(const char *s, const char *sfx) {
    if (!s || !sfx) return false;
    size_t ls = strlen(s), lf = strlen(sfx);
    if (lf > ls) return false;
    const char *p = s + ls - lf;
    for (size_t i = 0; i < lf; i++) {
        if (tolower((unsigned char)p[i]) != tolower((unsigned char)sfx[i])) return false;
    }
    return true;
}

bool smg_str_contains_ci(const char *hay, const char *needle) {
    if (!hay || !needle) return false;
    size_t ln = strlen(needle);
    if (ln == 0) return true;
    size_t lh = strlen(hay);
    if (ln > lh) return false;
    for (size_t i = 0; i + ln <= lh; i++) {
        bool ok = true;
        for (size_t j = 0; j < ln; j++) {
            if (tolower((unsigned char)hay[i + j]) != tolower((unsigned char)needle[j])) {
                ok = false;
                break;
            }
        }
        if (ok) return true;
    }
    return false;
}

char *smg_str_lower_dup(const char *s) {
    if (!s) return NULL;
    size_t n = strlen(s);
    char *p = malloc(n + 1);
    if (!p) return NULL;
    for (size_t i = 0; i < n; i++) {
        p[i] = (char)tolower((unsigned char)s[i]);
    }
    p[n] = '\0';
    return p;
}

char *smg_str_upper_dup(const char *s) {
    if (!s) return NULL;
    size_t n = strlen(s);
    char *p = malloc(n + 1);
    if (!p) return NULL;
    for (size_t i = 0; i < n; i++) {
        p[i] = (char)toupper((unsigned char)s[i]);
    }
    p[n] = '\0';
    return p;
}

char *smg_str_trim_dup(const char *s) {
    if (!s) return smg_strdup("");
    while (*s && isspace((unsigned char)*s)) s++;
    size_t n = strlen(s);
    while (n > 0 && isspace((unsigned char)s[n - 1])) n--;
    return smg_strndup(s, n);
}

bool smg_parse_u64(const char *s, uint64_t *out) {
    if (!s || !*s) return false;
    if (!isdigit((unsigned char)s[0])) return false;
    errno = 0;
    char *end = NULL;
    unsigned long long v = strtoull(s, &end, 10);
    if (errno != 0 || !end || *end != '\0') return false;
    *out = (uint64_t)v;
    return true;
}

bool smg_parse_u32(const char *s, uint32_t *out) {
    uint64_t v = 0;
    if (!smg_parse_u64(s, &v) || v > UINT32_MAX) return false;
    *out = (uint32_t)v;
    return true;
}

uint64_t smg_now_unix_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

uint64_t smg_now_mono_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

uint64_t smg_now_mono_ms(void) {
    return smg_now_mono_ns() / 1000000ULL;
}
