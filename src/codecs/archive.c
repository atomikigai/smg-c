/* SPDX-License-Identifier: GPL-3.0-only */
/* High-performance FreeArc v1 reader, parallel LPT extractor (storing + raw LZMA1 via liblzma),
 * and parallel VPCLMULQDQ/PCLMULQDQ FitGirl & IEEE CRC-32 verifier.
 */
#include "codecs/archive.h"
#include "codecs/magic2.h"
#include "codecs/srep.h"
#include "codecs/xtool.h"
#include "common/smg_crypto.h"
#include "common/smg_fs.h"
#include "common/smg_sys.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <lzma.h>
#include <pthread.h>
#include <stdatomic.h>
#include <sys/stat.h>
#include <unistd.h>

#define ARC_CONTROL_LIMIT    (8ULL << 20)
#define ARC_METADATA_LIMIT   (32ULL << 20)
#define ARC_DICT_LIMIT       (128ULL << 20)
#define ARC_IO_BUF           (1ULL << 20)
#define ARC_CRC_BUF          (512ULL << 10)
#define ARC_STREAM_READ_BUF  (256ULL << 10)
#define ARC_PAR_CRC_MIN      (32ULL << 20)

typedef enum {
    CODEC_STORING = 0,
    CODEC_LZMA    = 1
} arc_codec_kind_t;

typedef struct {
    arc_codec_kind_t kind;
    uint32_t         dict_size;
    uint64_t         ram_bytes;
} arc_codec_t;

typedef struct {
    char    *path;
    uint64_t size;
    uint32_t crc;
    bool     directory;
} arc_member_t;

typedef struct {
    char         *method;
    uint64_t      offset;
    uint64_t      packed;
    arc_member_t *files;
    size_t        file_count;
} arc_block_t;

typedef struct {
    char          *path;
    smg_crc_kind_t crc_kind;
    arc_block_t   *blocks;
    size_t         block_count;
} arc_volume_t;

static void arc_volume_free(arc_volume_t *v) {
    if (!v) return;
    free(v->path);
    for (size_t i = 0; i < v->block_count; i++) {
        free(v->blocks[i].method);
        for (size_t j = 0; j < v->blocks[i].file_count; j++) {
            free(v->blocks[i].files[j].path);
        }
        free(v->blocks[i].files);
    }
    free(v->blocks);
    memset(v, 0, sizeof(*v));
}

/* =========================================================================
 * Codec parser (storing, lzma)
 * ========================================================================= */
static bool parse_lzma_dict(const char *tok, uint32_t *out_dict) {
    const char *p = tok;
    if (*p == 'd' || *p == 'D') p++;
    if (!isdigit((unsigned char)*p)) return false;
    uint64_t val = 0;
    while (isdigit((unsigned char)*p)) {
        val = val * 10 + (uint64_t)(*p - '0');
        if (val > ARC_DICT_LIMIT) return false;
        p++;
    }
    uint64_t mult = 0;
    if (smg_str_eq_ci(p, "b")) mult = 1;
    else if (smg_str_eq_ci(p, "k") || smg_str_eq_ci(p, "kb")) mult = 1024;
    else if (smg_str_eq_ci(p, "m") || smg_str_eq_ci(p, "mb")) mult = 1024ULL * 1024ULL;
    else return false;

    uint64_t res = 0;
    if (!smg_mul_u64(val, mult, &res) || res == 0 || res > ARC_DICT_LIMIT) return false;
    *out_dict = (uint32_t)res;
    return true;
}

static bool codec_parse(const char *method, arc_codec_t *out) {
    if (!method || !*method) return false;
    if (strcmp(method, "storing") == 0) {
        out->kind = CODEC_STORING;
        out->dict_size = 0;
        out->ram_bytes = 2ULL << 20;
        return true;
    }
    if (strcmp(method, "lzma") == 0 || strncmp(method, "lzma:", 5) == 0) {
        uint32_t dict = 64u << 20;
        if (method[4] == ':') {
            const char *p = method + 5;
            while (*p) {
                const char *col = strchr(p, ':');
                size_t len = col ? (size_t)(col - p) : strlen(p);
                char tok[128];
                if (len == 0 || len >= sizeof(tok)) return false;
                memcpy(tok, p, len);
                tok[len] = '\0';

                uint32_t d = 0;
                uint32_t dummy = 0;
                if (parse_lzma_dict(tok, &d)) {
                    dict = d;
                } else if (smg_parse_u32(tok, &dummy)) {
                    /* bare u32 accepted */
                } else {
                    const char *mf = tok;
                    if (smg_str_starts_ci(mf, "mf")) mf += 2;
                    static const char *const valid_mf[] = {
                        "bt2", "bt3", "bt4", "hc4", "ht4", "fastest", "fast", "normal", "max", "ultra"
                    };
                    bool ok = false;
                    for (size_t i = 0; i < sizeof(valid_mf) / sizeof(valid_mf[0]); i++) {
                        if (smg_str_eq_ci(mf, valid_mf[i])) { ok = true; break; }
                    }
                    if (!ok) return false;
                }
                if (!col) break;
                p = col + 1;
            }
        }
        out->kind = CODEC_LZMA;
        out->dict_size = dict;
        out->ram_bytes = (uint64_t)dict + (6ULL << 20);
        return true;
    }
    return false;
}

/* =========================================================================
 * FreeArc binary cursor (varints, NUL strings, raw LZMA1 decoder)
 * ========================================================================= */
typedef struct {
    const uint8_t *p;
    size_t         len;
    size_t         pos;
} arc_cur_t;

static inline size_t cur_rem(const arc_cur_t *c) { return c->len - c->pos; }

static bool cur_u32(arc_cur_t *c, uint32_t *out) {
    if (cur_rem(c) < 4) return false;
    *out = smg_rd32_le(c->p + c->pos);
    c->pos += 4;
    return true;
}

static bool cur_varint(arc_cur_t *c, uint64_t *out) {
    if (cur_rem(c) < 1) return false;
    uint8_t b0 = c->p[c->pos];
    unsigned extra = 0;
    uint8_t inv = (uint8_t)(~b0);
    if (inv == 0) {
        extra = 8;
    } else {
        while ((inv & 1u) == 0) { extra++; inv >>= 1; }
    }
    if (extra == 8) {
        if (cur_rem(c) < 9) return false;
        *out = smg_rd64_le(c->p + c->pos + 1);
        c->pos += 9;
        return true;
    }
    size_t n = (size_t)extra + 1;
    if (cur_rem(c) < n) return false;
    uint8_t tmp[8] = { 0 };
    memcpy(tmp, c->p + c->pos, n);
    c->pos += n;
    *out = smg_rd64_le(tmp) >> n;
    return true;
}

static bool cur_cstr(arc_cur_t *c, char **out, size_t max_len, bool method_ascii) {
    const uint8_t *start = c->p + c->pos;
    size_t rem = cur_rem(c);
    const uint8_t *nul = memchr(start, 0, rem);
    if (!nul) return false;
    size_t slen = (size_t)(nul - start);
    if (max_len > 0 && slen > max_len) return false;
    if (method_ascii) {
        if (slen == 0) return false;
        for (size_t i = 0; i < slen; i++) {
            if (start[i] < 0x21 || start[i] > 0x7E) return false;
        }
    }
    char *s = malloc(slen + 1);
    if (!s) return false;
    memcpy(s, start, slen);
    s[slen] = '\0';
    c->pos += slen + 1;
    *out = s;
    return true;
}

static smg_err_t decompress_control(int fd,
                                    const char *path,
                                    uint64_t offset,
                                    uint64_t packed,
                                    uint64_t unpacked,
                                    const char *method,
                                    uint32_t expected_crc,
                                    smg_crc_kind_t crc_kind,
                                    uint8_t **out_buf) {
    *out_buf = NULL;
    if (unpacked > ARC_CONTROL_LIMIT) {
        return smg_err_new(44, "leer FreeArc '%s': estructura FreeArc inválida o incompleta", path);
    }
    arc_codec_t codec;
    if (!codec_parse(method, &codec)) {
        return smg_err_new(44, "leer FreeArc '%s': método FreeArc sin soporte nativo: %s", path, method);
    }

    uint8_t *in_buf = malloc(packed > 0 ? (size_t)packed : 1);
    uint8_t *out = malloc(unpacked > 0 ? (size_t)unpacked : 1);
    if (!in_buf || !out) {
        free(in_buf);
        free(out);
        return smg_err_new(24, "sin memoria");
    }
    if (packed > 0) {
        smg_err_t err = smg_pread_exact(fd, in_buf, (size_t)packed, offset, "leer FreeArc", path);
        if (!smg_is_ok(err)) {
            free(in_buf);
            free(out);
            return err;
        }
    }

    if (codec.kind == CODEC_STORING) {
        if (packed != unpacked) {
            free(in_buf);
            free(out);
            return smg_err_new(44, "leer FreeArc '%s': estructura FreeArc inválida o incompleta", path);
        }
        if (unpacked > 0) memcpy(out, in_buf, (size_t)unpacked);
    } else {
        lzma_stream strm = LZMA_STREAM_INIT;
        lzma_options_lzma opt;
        lzma_lzma_preset(&opt, 0);
        opt.lc = 3;
        opt.lp = 0;
        opt.pb = 2;
        opt.dict_size = codec.dict_size;
        lzma_filter filters[2] = {
            { .id = LZMA_FILTER_LZMA1, .options = &opt },
            { .id = LZMA_VLI_UNKNOWN, .options = NULL }
        };
        if (lzma_raw_decoder(&strm, filters) != LZMA_OK) {
            free(in_buf);
            free(out);
            return smg_err_new(44, "leer FreeArc '%s': estructura FreeArc inválida o incompleta", path);
        }
        strm.next_in = in_buf;
        strm.avail_in = (size_t)packed;
        strm.next_out = out;
        strm.avail_out = (size_t)unpacked;
        lzma_ret lret = lzma_code(&strm, LZMA_FINISH);
        bool ok = (lret == LZMA_OK || lret == LZMA_STREAM_END) && strm.total_out == unpacked;
        if (ok) {
            /* Check no extra unpacked data */
            uint8_t extra = 0;
            strm.next_out = &extra;
            strm.avail_out = 1;
            lzma_ret r2 = lzma_code(&strm, LZMA_FINISH);
            if (r2 != LZMA_STREAM_END && strm.avail_out == 0) ok = false;
        }
        lzma_end(&strm);
        if (!ok) {
            free(in_buf);
            free(out);
            return smg_err_new(44, "leer FreeArc '%s': estructura FreeArc inválida o incompleta", path);
        }
    }

    free(in_buf);
    uint32_t actual_crc = smg_crc32_oneshot(crc_kind, out, (size_t)unpacked);
    if (actual_crc != expected_crc) {
        free(out);
        return smg_err_new(44, "leer FreeArc '%s': CRC del índice no coincide", path);
    }
    *out_buf = out;
    return SMG_OK;
}

static bool valid_component(const char *s, size_t len) {
    if (len == 0 || len > 255) return false;
    if ((len == 1 && s[0] == '.') || (len == 2 && s[0] == '.' && s[1] == '.')) return false;
    if (s[len - 1] == ' ' || s[len - 1] == '.') return false;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20 || c == 0x7F) return false;
        if (c == ':' || c == '/' || c == '\\' || c == '*' || c == '?' ||
            c == '"' || c == '<' || c == '>' || c == '|') {
            return false;
        }
    }
    return true;
}

static char *build_relative_path(const char *dir, const char *name) {
    smg_buf_t b;
    smg_buf_init(&b);

    if (dir && *dir) {
        const char *p = dir;
        if ((p[0] == '.' && (p[1] == '/' || p[1] == '\\'))) p += 2;
        if (*p && !(p[0] == '.' && p[1] == '\0')) {
            while (*p) {
                const char *sep = p;
                while (*sep && *sep != '/' && *sep != '\\') sep++;
                size_t clen = (size_t)(sep - p);
                if (!valid_component(p, clen)) {
                    smg_buf_free(&b);
                    return NULL;
                }
                if (b.len > 0) smg_buf_append_ch(&b, '/');
                smg_buf_append(&b, p, clen);
                if (!*sep) break;
                p = sep + 1;
            }
        }
    }

    if (!name || !valid_component(name, strlen(name))) {
        smg_buf_free(&b);
        return NULL;
    }
    if (b.len > 0) smg_buf_append_ch(&b, '/');
    smg_buf_append_str(&b, name);
    return smg_buf_detach_cstr(&b);
}

static smg_err_t arc_volume_open(const char *path, arc_volume_t *out) {
    memset(out, 0, sizeof(*out));
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return smg_err_io("leer FreeArc", path, errno);

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        int e = !S_ISREG(st.st_mode) ? EINVAL : errno;
        close(fd);
        if (!S_ISREG(st.st_mode)) {
            return smg_err_new(44, "leer FreeArc '%s': estructura FreeArc inválida o incompleta", path);
        }
        return smg_err_io("leer FreeArc", path, e);
    }
    uint64_t file_size = st.st_size > 0 ? (uint64_t)st.st_size : 0;
    if (file_size < 16) {
        close(fd);
        return smg_err_new(44, "leer FreeArc '%s': estructura FreeArc inválida o incompleta", path);
    }

    uint8_t magic[4];
    smg_err_t err = smg_pread_exact(fd, magic, 4, 0, "leer FreeArc", path);
    if (!smg_is_ok(err)) { close(fd); return err; }
    if (memcmp(magic, "ArC\x01", 4) != 0) {
        close(fd);
        return smg_err_new(44, "leer FreeArc '%s': estructura FreeArc inválida o incompleta", path);
    }

    size_t tail_len = file_size < 4096 ? (size_t)file_size : 4096;
    uint64_t tail_start = file_size - tail_len;
    uint8_t tail[4096];
    err = smg_pread_exact(fd, tail, tail_len, tail_start, "leer FreeArc", path);
    if (!smg_is_ok(err)) { close(fd); return err; }

    /* Find LAST occurrence of "ArC\x01\x08" */
    size_t at = SIZE_MAX;
    for (size_t i = tail_len - 5; ; i--) {
        if (memcmp(tail + i, "ArC\x01\x08", 5) == 0) {
            at = i;
            break;
        }
        if (i == 0) break;
    }
    if (at == SIZE_MAX) {
        close(fd);
        return smg_err_new(44, "leer FreeArc '%s': estructura FreeArc inválida o incompleta", path);
    }

    arc_cur_t dc = { .p = tail + at + 5, .len = tail_len - at - 5, .pos = 0 };
    char *footer_method = NULL;
    uint64_t footer_unpacked = 0, footer_packed = 0;
    uint32_t footer_crc = 0, expected_desc_crc = 0;

    if (!cur_cstr(&dc, &footer_method, 1024, true) ||
        !cur_varint(&dc, &footer_unpacked) ||
        !cur_varint(&dc, &footer_packed) ||
        !cur_u32(&dc, &footer_crc) ||
        !cur_u32(&dc, &expected_desc_crc) ||
        cur_rem(&dc) != 0) {
        free(footer_method);
        close(fd);
        return smg_err_new(44, "leer FreeArc '%s': estructura FreeArc inválida o incompleta", path);
    }

    size_t desc_body_len = (tail_len - at) - 4;
    smg_crc_kind_t crc_kind;
    if (smg_crc32_oneshot(SMG_CRC_IEEE, tail + at, desc_body_len) == expected_desc_crc) {
        crc_kind = SMG_CRC_IEEE;
    } else if (smg_crc32_oneshot(SMG_CRC_FITGIRL, tail + at, desc_body_len) == expected_desc_crc) {
        crc_kind = SMG_CRC_FITGIRL;
    } else {
        free(footer_method);
        close(fd);
        return smg_err_new(44, "leer FreeArc '%s': CRC del descriptor no coincide", path);
    }

    uint64_t desc_off = tail_start + at;
    if (footer_packed > desc_off) {
        free(footer_method);
        close(fd);
        return smg_err_new(44, "leer FreeArc '%s': estructura FreeArc inválida o incompleta", path);
    }
    uint64_t footer_at = desc_off - footer_packed;

    uint8_t *footer_data = NULL;
    err = decompress_control(fd, path, footer_at, footer_packed, footer_unpacked,
                             footer_method, footer_crc, crc_kind, &footer_data);
    free(footer_method);
    if (!smg_is_ok(err)) {
        close(fd);
        return err;
    }

    out->path = smg_strdup(path);
    out->crc_kind = crc_kind;

    arc_cur_t fc = { .p = footer_data, .len = (size_t)footer_unpacked, .pos = 0 };
    uint64_t rec_count = 0;
    if (!cur_varint(&fc, &rec_count) || rec_count > cur_rem(&fc) / 9) {
        free(footer_data);
        close(fd);
        arc_volume_free(out);
        return smg_err_new(44, "leer FreeArc '%s': estructura FreeArc inválida o incompleta", path);
    }

    uint64_t meta_total = footer_unpacked;
    size_t path_bytes_total = 0;

    for (uint64_t r = 0; r < rec_count; r++) {
        uint64_t kind = 0, distance = 0, size = 0, packed = 0;
        uint32_t crc = 0;
        char *method = NULL;
        if (!cur_varint(&fc, &kind) ||
            !cur_cstr(&fc, &method, 1024, true) ||
            !cur_varint(&fc, &distance) ||
            !cur_varint(&fc, &size) ||
            !cur_varint(&fc, &packed) ||
            !cur_u32(&fc, &crc)) {
            free(method);
            free(footer_data);
            close(fd);
            arc_volume_free(out);
            return smg_err_new(44, "leer FreeArc '%s': estructura FreeArc inválida o incompleta", path);
        }
        if (kind != 3) {
            free(method);
            continue;
        }
        if (distance > footer_at || packed > distance ||
            !smg_add_u64(meta_total, size, &meta_total) || meta_total > ARC_METADATA_LIMIT) {
            free(method);
            free(footer_data);
            close(fd);
            arc_volume_free(out);
            return smg_err_new(44, "leer FreeArc '%s': estructura FreeArc inválida o incompleta", path);
        }
        uint64_t dir_off = footer_at - distance;
        uint8_t *dir_data = NULL;
        err = decompress_control(fd, path, dir_off, packed, size, method, crc, crc_kind, &dir_data);
        free(method);
        if (!smg_is_ok(err)) {
            free(footer_data);
            close(fd);
            arc_volume_free(out);
            return err;
        }

        /* Parse directory block */
        arc_cur_t d = { .p = dir_data, .len = (size_t)size, .pos = 0 };
        uint64_t bcount = 0;
        bool ok = cur_varint(&d, &bcount) && bcount <= cur_rem(&d) / 4;
        uint64_t *blens = NULL, *boffs = NULL, *bpack = NULL;
        char **bmethods = NULL;
        char **dirs = NULL;
        uint64_t dcount = 0;
        char **names = NULL;
        uint64_t *dir_ids = NULL, *fsizes = NULL;
        uint8_t *fflags = NULL;
        uint32_t *fcrcs = NULL;
        uint64_t total_files = 0;

        if (ok && bcount > 0) {
            blens = calloc((size_t)bcount, sizeof(uint64_t));
            boffs = calloc((size_t)bcount, sizeof(uint64_t));
            bpack = calloc((size_t)bcount, sizeof(uint64_t));
            bmethods = calloc((size_t)bcount, sizeof(char *));
            if (!blens || !boffs || !bpack || !bmethods) ok = false;
        }
        for (uint64_t i = 0; ok && i < bcount; i++) {
            ok = cur_varint(&d, &blens[i]) && smg_add_u64(total_files, blens[i], &total_files);
        }
        for (uint64_t i = 0; ok && i < bcount; i++) {
            ok = cur_cstr(&d, &bmethods[i], 1024, true);
        }
        for (uint64_t i = 0; ok && i < bcount; i++) {
            uint64_t dist = 0;
            ok = cur_varint(&d, &dist) && dist <= dir_off;
            if (ok) boffs[i] = dir_off - dist;
        }
        for (uint64_t i = 0; ok && i < bcount; i++) {
            ok = cur_varint(&d, &bpack[i]) && bpack[i] <= dir_off - boffs[i];
        }
        if (ok) {
            ok = cur_varint(&d, &dcount) && dcount <= cur_rem(&d);
            if (ok && dcount > 0) {
                dirs = calloc((size_t)dcount, sizeof(char *));
                if (!dirs) ok = false;
            }
            for (uint64_t i = 0; ok && i < dcount; i++) {
                ok = cur_cstr(&d, &dirs[i], 4096, false);
            }
        }
        if (ok && total_files > cur_rem(&d) / 12) ok = false;
        if (ok && total_files > 0) {
            names   = calloc((size_t)total_files, sizeof(char *));
            dir_ids = calloc((size_t)total_files, sizeof(uint64_t));
            fsizes  = calloc((size_t)total_files, sizeof(uint64_t));
            fflags  = calloc((size_t)total_files, sizeof(uint8_t));
            fcrcs   = calloc((size_t)total_files, sizeof(uint32_t));
            if (!names || !dir_ids || !fsizes || !fflags || !fcrcs) ok = false;
        }
        for (uint64_t i = 0; ok && i < total_files; i++) ok = cur_cstr(&d, &names[i], 4096, false);
        for (uint64_t i = 0; ok && i < total_files; i++) {
            ok = cur_varint(&d, &dir_ids[i]) && dir_ids[i] < dcount;
        }
        for (uint64_t i = 0; ok && i < total_files; i++) ok = cur_varint(&d, &fsizes[i]);
        if (ok) {
            if (cur_rem(&d) < total_files * 4) ok = false;
            else d.pos += (size_t)(total_files * 4); /* timestamps ignored */
        }
        if (ok) {
            if (cur_rem(&d) < total_files) ok = false;
            else {
                memcpy(fflags, d.p + d.pos, (size_t)total_files);
                d.pos += (size_t)total_files;
            }
        }
        for (uint64_t i = 0; ok && i < total_files; i++) ok = cur_u32(&d, &fcrcs[i]);

        if (ok && bcount > 0) {
            size_t new_cnt = out->block_count + (size_t)bcount;
            arc_block_t *nb = realloc(out->blocks, new_cnt * sizeof(arc_block_t));
            if (!nb) ok = false;
            else {
                out->blocks = nb;
                size_t fi = 0;
                for (uint64_t bi = 0; ok && bi < bcount; bi++) {
                    arc_block_t *blk = &out->blocks[out->block_count];
                    memset(blk, 0, sizeof(*blk));
                    blk->method = bmethods[bi];
                    bmethods[bi] = NULL;
                    blk->offset = boffs[bi];
                    blk->packed = bpack[bi];
                    blk->file_count = (size_t)blens[bi];
                    if (blk->file_count > 0) {
                        blk->files = calloc(blk->file_count, sizeof(arc_member_t));
                        if (!blk->files) { ok = false; break; }
                    }
                    for (size_t k = 0; k < blk->file_count; k++, fi++) {
                        char *rel = build_relative_path(dirs[dir_ids[fi]], names[fi]);
                        if (!rel) { ok = false; break; }
                        size_t rlen = strlen(rel);
                        if (!smg_add_sz(path_bytes_total, rlen, &path_bytes_total) ||
                            path_bytes_total > ARC_METADATA_LIMIT) {
                            free(rel);
                            ok = false;
                            break;
                        }
                        blk->files[k] = (arc_member_t){
                            .path = rel,
                            .size = fsizes[fi],
                            .crc = fcrcs[fi],
                            .directory = (fflags[fi] != 0)
                        };
                    }
                    out->block_count++;
                }
            }
        }

        for (uint64_t i = 0; i < bcount && bmethods; i++) free(bmethods[i]);
        for (uint64_t i = 0; i < dcount && dirs; i++) free(dirs[i]);
        for (uint64_t i = 0; i < total_files && names; i++) free(names[i]);
        free(blens); free(boffs); free(bpack); free(bmethods);
        free(dirs); free(names); free(dir_ids); free(fsizes); free(fflags); free(fcrcs);
        free(dir_data);

        if (!ok) {
            free(footer_data);
            close(fd);
            arc_volume_free(out);
            return smg_err_new(44, "leer FreeArc '%s': estructura FreeArc inválida o incompleta", path);
        }
    }

    free(footer_data);
    close(fd);
    if (out->block_count == 0) {
        arc_volume_free(out);
        return smg_err_new(44, "leer FreeArc '%s': estructura FreeArc inválida o incompleta", path);
    }
    return SMG_OK;
}

/* =========================================================================
 * Volume validation (unique lowercase paths, codec check, total output size)
 * ========================================================================= */
static smg_err_t validate_volume(const arc_volume_t *v,
                                 arc_codec_t **out_codecs,
                                 size_t *out_count,
                                 uint64_t *out_bytes) {
    *out_codecs = NULL;
    *out_count = 0;
    *out_bytes = 0;

    arc_codec_t *codecs = calloc(v->block_count, sizeof(arc_codec_t));
    if (!codecs) return smg_err_new(24, "sin memoria");

    for (size_t i = 0; i < v->block_count; i++) {
        if (!codec_parse(v->blocks[i].method, &codecs[i])) {
            free(codecs);
            return smg_err_new(44, "validar método '%s': método FreeArc sin soporte nativo: %s",
                               v->path, v->blocks[i].method);
        }
    }

    smg_strvec_t seen;
    smg_strvec_init(&seen);
    size_t count = 0;
    uint64_t total = 0;

    for (size_t i = 0; i < v->block_count; i++) {
        for (size_t j = 0; j < v->blocks[i].file_count; j++) {
            const arc_member_t *m = &v->blocks[i].files[j];
            if (m->directory && m->size != 0) {
                smg_strvec_free(&seen);
                free(codecs);
                return smg_err_new(44, "directorio FreeArc con datos: %s", m->path);
            }
            if (!smg_add_u64(total, m->size, &total)) {
                smg_strvec_free(&seen);
                free(codecs);
                return smg_err_new(44, "tamaño expandido de FreeArc fuera de rango");
            }
            char *low = smg_str_lower_dup(m->path);
            if (!low || !smg_strvec_push_take(&seen, low)) {
                free(low);
                smg_strvec_free(&seen);
                free(codecs);
                return smg_err_new(24, "sin memoria");
            }
            count++;
        }
    }

    smg_strvec_sort(&seen);
    for (size_t i = 1; i < seen.len; i++) {
        if (strcmp(seen.items[i], seen.items[i - 1]) == 0) {
            smg_err_t err = smg_err_new(44, "ruta FreeArc duplicada: %s", seen.items[i]);
            smg_strvec_free(&seen);
            free(codecs);
            return err;
        }
    }
    smg_strvec_free(&seen);

    *out_codecs = codecs;
    *out_count = count;
    *out_bytes = total;
    return SMG_OK;
}

/* =========================================================================
 * Block extraction (storing + raw LZMA1 via liblzma, single & parallel LPT)
 * ========================================================================= */
static smg_err_t extract_one_block(int arc_fd,
                                   const arc_volume_t *vol,
                                   const arc_block_t *blk,
                                   const arc_codec_t *codec,
                                   const char *stage_dir,
                                   uint8_t *in_buf,
                                   uint8_t *out_buf) {
    uint64_t comp_rem = blk->packed;
    uint64_t comp_off = blk->offset;

    lzma_stream strm = LZMA_STREAM_INIT;
    bool lzma_active = false;
    if (codec->kind == CODEC_LZMA) {
        lzma_options_lzma opt;
        lzma_lzma_preset(&opt, 0);
        opt.lc = 3;
        opt.lp = 0;
        opt.pb = 2;
        opt.dict_size = codec->dict_size;
        lzma_filter filters[2] = {
            { .id = LZMA_FILTER_LZMA1, .options = &opt },
            { .id = LZMA_VLI_UNKNOWN, .options = NULL }
        };
        if (lzma_raw_decoder(&strm, filters) != LZMA_OK) {
            return smg_err_new(44, "abrir bloque '%s': estructura FreeArc inválida o incompleta", vol->path);
        }
        lzma_active = true;
    }

    smg_err_t err = SMG_OK;
    for (size_t i = 0; i < blk->file_count; i++) {
        const arc_member_t *m = &blk->files[i];
        char *dst_path = smg_path_join(stage_dir, m->path);
        if (!dst_path) { err = smg_err_new(24, "sin memoria"); break; }

        if (m->directory) {
            err = smg_mkdir_p(dst_path, 0755);
            free(dst_path);
            if (!smg_is_ok(err)) break;
            continue;
        }

        char *parent = smg_path_parent(dst_path);
        if (parent) {
            err = smg_mkdir_p(parent, 0755);
            free(parent);
            if (!smg_is_ok(err)) { free(dst_path); break; }
        }

        int out_fd = open(dst_path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0644);
        if (out_fd < 0) {
            err = smg_err_io("crear archivo", dst_path, errno);
            free(dst_path);
            break;
        }
        if (m->size >= (64ULL << 10)) {
            (void)fallocate(out_fd, FALLOC_FL_KEEP_SIZE, 0, (off_t)m->size);
        }

        smg_crc32_t crc;
        smg_crc32_init(&crc, vol->crc_kind);
        uint64_t left = m->size;

        while (left > 0) {
            size_t want = left < ARC_IO_BUF ? (size_t)left : ARC_IO_BUF;
            size_t produced = 0;

            if (codec->kind == CODEC_STORING) {
                if (want > comp_rem) {
                    err = smg_err_new(44, "leer archivo comprimido '%s': estructura FreeArc inválida o incompleta", vol->path);
                    break;
                }
                err = smg_pread_exact(arc_fd, out_buf, want, comp_off, "leer archivo comprimido", vol->path);
                if (!smg_is_ok(err)) break;
                comp_off += want;
                comp_rem -= want;
                produced = want;
            } else {
                strm.next_out = out_buf;
                strm.avail_out = want;
                while (strm.avail_out > 0) {
                    if (strm.avail_in == 0 && comp_rem > 0) {
                        size_t chunk = comp_rem < ARC_STREAM_READ_BUF ? (size_t)comp_rem : ARC_STREAM_READ_BUF;
                        err = smg_pread_exact(arc_fd, in_buf, chunk, comp_off, "leer archivo comprimido", vol->path);
                        if (!smg_is_ok(err)) break;
                        comp_off += chunk;
                        comp_rem -= chunk;
                        strm.next_in = in_buf;
                        strm.avail_in = chunk;
                    }
                    lzma_action act = (comp_rem == 0) ? LZMA_FINISH : LZMA_RUN;
                    lzma_ret lret = lzma_code(&strm, act);
                    if (lret == LZMA_STREAM_END) break;
                    if (lret != LZMA_OK) {
                        err = smg_err_new(44, "leer archivo comprimido '%s': estructura FreeArc inválida o incompleta", vol->path);
                        break;
                    }
                    if (strm.avail_in == 0 && comp_rem == 0 && strm.avail_out > 0) {
                        err = smg_err_new(44, "leer archivo comprimido '%s': estructura FreeArc inválida o incompleta", vol->path);
                        break;
                    }
                }
                if (!smg_is_ok(err)) break;
                produced = want - strm.avail_out;
                if (produced == 0) {
                    err = smg_err_new(44, "leer archivo comprimido '%s': estructura FreeArc inválida o incompleta", vol->path);
                    break;
                }
            }

            smg_crc32_update(&crc, out_buf, produced);
            smg_err_t werr = smg_write_all_fd(out_fd, out_buf, produced);
            if (!smg_is_ok(werr)) {
                smg_err_free(&werr);
                err = smg_err_io("escribir archivo", dst_path, errno ? errno : EIO);
                break;
            }
            left -= produced;
        }

        if (close(out_fd) != 0 && smg_is_ok(err)) {
            err = smg_err_io("escribir archivo", dst_path, errno);
        }
        free(dst_path);
        if (!smg_is_ok(err)) break;

        if (smg_crc32_final(&crc) != m->crc) {
            err = smg_err_new(44, "CRC no coincide: %s", m->path);
            break;
        }
    }

    /* Verify no trailing uncompressed bytes in block */
    if (smg_is_ok(err)) {
        if (codec->kind == CODEC_STORING) {
            if (comp_rem != 0) {
                err = smg_err_new(44, "el bloque FreeArc contiene más datos que los declarados");
            }
        } else {
            uint8_t extra = 0;
            strm.next_out = &extra;
            strm.avail_out = 1;
            if (strm.avail_in == 0 && comp_rem > 0) {
                size_t chunk = comp_rem < ARC_STREAM_READ_BUF ? (size_t)comp_rem : ARC_STREAM_READ_BUF;
                if (smg_is_ok(smg_pread_exact(arc_fd, in_buf, chunk, comp_off, "cerrar bloque", vol->path))) {
                    comp_off += chunk;
                    comp_rem -= chunk;
                    strm.next_in = in_buf;
                    strm.avail_in = chunk;
                }
            }
            lzma_ret lret = lzma_code(&strm, comp_rem == 0 ? LZMA_FINISH : LZMA_RUN);
            if ((lret == LZMA_OK || lret == LZMA_STREAM_END) && strm.avail_out == 0) {
                err = smg_err_new(44, "el bloque FreeArc contiene más datos que los declarados");
            }
        }
    }

    if (lzma_active) lzma_end(&strm);
    return err;
}

typedef struct {
    const arc_volume_t *vol;
    const arc_codec_t  *codecs;
    const size_t       *order;
    const char         *stage_dir;
    int                 arc_fd;

    pthread_mutex_t mu;
    pthread_cond_t  cv;
    size_t          next_idx;
    uint64_t        ram_budget;
    uint64_t        ram_used;
    _Atomic bool    failed;
    smg_err_t       first_err;
} arc_extract_ctx_t;

static void *arc_extract_worker(void *arg) {
    arc_extract_ctx_t *ctx = arg;
    uint8_t *in_buf = malloc(ARC_STREAM_READ_BUF);
    uint8_t *out_buf = malloc(ARC_IO_BUF);
    if (!in_buf || !out_buf) {
        free(in_buf);
        free(out_buf);
        bool exp = false;
        if (atomic_compare_exchange_strong(&ctx->failed, &exp, true)) {
            pthread_mutex_lock(&ctx->mu);
            ctx->first_err = smg_err_new(24, "sin memoria");
            pthread_cond_broadcast(&ctx->cv);
            pthread_mutex_unlock(&ctx->mu);
        }
        return NULL;
    }

    for (;;) {
        pthread_mutex_lock(&ctx->mu);
        if (atomic_load(&ctx->failed) || ctx->next_idx >= ctx->vol->block_count) {
            pthread_mutex_unlock(&ctx->mu);
            break;
        }
        size_t bi = ctx->order[ctx->next_idx];
        uint64_t need = ctx->codecs[bi].ram_bytes;
        while (!atomic_load(&ctx->failed) && ctx->ram_used > 0 && ctx->ram_used + need > ctx->ram_budget) {
            pthread_cond_wait(&ctx->cv, &ctx->mu);
        }
        if (atomic_load(&ctx->failed) || ctx->next_idx >= ctx->vol->block_count) {
            pthread_mutex_unlock(&ctx->mu);
            break;
        }
        bi = ctx->order[ctx->next_idx++];
        need = ctx->codecs[bi].ram_bytes;
        ctx->ram_used += need;
        pthread_mutex_unlock(&ctx->mu);

        smg_err_t err = extract_one_block(ctx->arc_fd, ctx->vol, &ctx->vol->blocks[bi],
                                          &ctx->codecs[bi], ctx->stage_dir, in_buf, out_buf);

        pthread_mutex_lock(&ctx->mu);
        ctx->ram_used -= need;
        if (!smg_is_ok(err)) {
            bool exp = false;
            if (atomic_compare_exchange_strong(&ctx->failed, &exp, true)) {
                ctx->first_err = err;
            } else {
                smg_err_free(&err);
            }
        }
        pthread_cond_broadcast(&ctx->cv);
        pthread_mutex_unlock(&ctx->mu);
    }

    free(in_buf);
    free(out_buf);
    return NULL;
}

static const arc_volume_t *g_sort_vol;
static int cmp_block_packed_desc(const void *a, const void *b) {
    size_t ia = *(const size_t *)a;
    size_t ib = *(const size_t *)b;
    uint64_t pa = g_sort_vol->blocks[ia].packed;
    uint64_t pb = g_sort_vol->blocks[ib].packed;
    return (pb > pa) - (pb < pa);
}

static smg_err_t extract_blocks(const arc_volume_t *vol,
                                const arc_codec_t *codecs,
                                const char *stage_dir,
                                uint64_t memory_limit) {
    int fd = open(vol->path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return smg_err_io("abrir FreeArc", vol->path, errno);

    /* Pre-create parent dirs so parallel workers never race on mkdir */
    for (size_t i = 0; i < vol->block_count; i++) {
        for (size_t j = 0; j < vol->blocks[i].file_count; j++) {
            const arc_member_t *m = &vol->blocks[i].files[j];
            char *p = smg_path_join(stage_dir, m->path);
            if (!p) { close(fd); return smg_err_new(24, "sin memoria"); }
            smg_err_t err = SMG_OK;
            if (m->directory) {
                err = smg_mkdir_p(p, 0755);
            } else {
                char *par = smg_path_parent(p);
                if (par) { err = smg_mkdir_p(par, 0755); free(par); }
            }
            free(p);
            if (!smg_is_ok(err)) { close(fd); return err; }
        }
    }

    smg_resources_t res = smg_resources_detect();
    size_t workers = smg_workers_for_items(&res, vol->block_count);

    if (workers <= 1) {
        uint8_t *in_buf = malloc(ARC_STREAM_READ_BUF);
        uint8_t *out_buf = malloc(ARC_IO_BUF);
        if (!in_buf || !out_buf) {
            free(in_buf); free(out_buf); close(fd);
            return smg_err_new(24, "sin memoria");
        }
        smg_err_t err = SMG_OK;
        for (size_t i = 0; i < vol->block_count; i++) {
            err = extract_one_block(fd, vol, &vol->blocks[i], &codecs[i], stage_dir, in_buf, out_buf);
            if (!smg_is_ok(err)) break;
        }
        free(in_buf);
        free(out_buf);
        close(fd);
        return err;
    }

    size_t *order = malloc(vol->block_count * sizeof(size_t));
    if (!order) { close(fd); return smg_err_new(24, "sin memoria"); }
    for (size_t i = 0; i < vol->block_count; i++) order[i] = i;
    g_sort_vol = vol;
    qsort(order, vol->block_count, sizeof(size_t), cmp_block_packed_desc);

    uint64_t half_ram = res.available_ram / 2ULL;
    uint64_t budget = (memory_limit > 0 && memory_limit < half_ram) ? memory_limit : half_ram;
    if (budget < (64ULL << 20)) budget = 64ULL << 20;

    arc_extract_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.vol = vol;
    ctx.codecs = codecs;
    ctx.order = order;
    ctx.stage_dir = stage_dir;
    ctx.arc_fd = fd;
    ctx.ram_budget = budget;
    pthread_mutex_init(&ctx.mu, NULL);
    pthread_cond_init(&ctx.cv, NULL);

    pthread_t *threads = calloc(workers, sizeof(pthread_t));
    if (!threads) {
        free(order);
        pthread_mutex_destroy(&ctx.mu);
        pthread_cond_destroy(&ctx.cv);
        close(fd);
        return smg_err_new(24, "sin memoria");
    }
    for (size_t i = 0; i < workers; i++) {
        pthread_create(&threads[i], NULL, arc_extract_worker, &ctx);
    }
    for (size_t i = 0; i < workers; i++) {
        pthread_join(threads[i], NULL);
    }

    smg_err_t err = ctx.first_err;
    free(threads);
    free(order);
    pthread_mutex_destroy(&ctx.mu);
    pthread_cond_destroy(&ctx.cv);
    close(fd);
    return err;
}

static smg_err_t merge_tree(const char *from, const char *to) {
    DIR *d = opendir(from);
    if (!d) return smg_err_io("leer staging", from, errno);
    struct dirent *de;
    smg_err_t err = SMG_OK;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char *src = smg_path_join(from, de->d_name);
        char *dst = smg_path_join(to, de->d_name);
        if (!src || !dst) {
            free(src); free(dst);
            err = smg_err_new(24, "sin memoria");
            break;
        }
        struct stat st;
        if (lstat(src, &st) != 0) {
            err = smg_err_io("examinar staging", src, errno);
            free(src); free(dst);
            break;
        }
        if (S_ISDIR(st.st_mode)) {
            struct stat dst_st;
            if (lstat(dst, &dst_st) == 0) {
                if (!S_ISDIR(dst_st.st_mode)) {
                    err = smg_err_new(44, "destino no es un directorio: %s", dst);
                } else {
                    err = merge_tree(src, dst);
                }
            } else {
                err = smg_mkdir_p(dst, 0755);
                if (smg_is_ok(err)) err = merge_tree(src, dst);
            }
        } else {
            if (rename(src, dst) != 0) {
                err = smg_err_io("publicar archivo extraído", dst, errno);
            }
        }
        free(src);
        free(dst);
        if (!smg_is_ok(err)) break;
    }
    closedir(d);
    return err;
}

/* =========================================================================
 * Parallel CRC-32 verification (VPCLMULQDQ/PCLMULQDQ + GF(2) combine!)
 * ========================================================================= */
typedef struct {
    int            fd;
    const char    *path;
    smg_crc_kind_t kind;
    uint64_t       offset;
    uint64_t       len;
    uint32_t       crc;
    smg_err_t      err;
} crc_span_t;

static void *crc_span_worker(void *arg) {
    crc_span_t *s = arg;
    void *raw = NULL;
    if (posix_memalign(&raw, 64, ARC_CRC_BUF) != 0 || !raw) {
        s->err = smg_err_new(24, "sin memoria");
        return NULL;
    }
    uint8_t *buf = (uint8_t *)raw;
    smg_crc32_t c;
    smg_crc32_init(&c, s->kind);
    uint64_t pos = s->offset;
    uint64_t left = s->len;
    while (left > 0) {
        size_t chunk = left < ARC_CRC_BUF ? (size_t)left : ARC_CRC_BUF;
        s->err = smg_pread_exact(s->fd, buf, chunk, pos, "leer archivo de códecs", s->path);
        if (!smg_is_ok(s->err)) { free(buf); return NULL; }
        smg_crc32_update(&c, buf, chunk);
        pos += chunk;
        left -= chunk;
    }
    s->crc = smg_crc32_final(&c);
    free(buf);
    return NULL;
}

static smg_err_t hash_file_crc(const char *path, uint64_t expected_size, smg_crc_kind_t kind, uint32_t *out_crc) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return smg_err_io("abrir archivo de códecs", path, errno);
    posix_fadvise(fd, 0, 0, POSIX_FADV_SEQUENTIAL | POSIX_FADV_NOREUSE);

    struct stat st;
    if (fstat(fd, &st) != 0 || (uint64_t)st.st_size != expected_size) {
        close(fd);
        return smg_err_new(44, "archivo de códecs incompleto: %s", path);
    }
    if (expected_size == 0) {
        close(fd);
        *out_crc = smg_crc32_oneshot(kind, "", 0);
        return SMG_OK;
    }

    smg_resources_t res = smg_resources_detect();
    size_t spans = (size_t)(expected_size / (16ULL << 20));
    if (spans > 32) spans = 32;
    size_t workers = (expected_size >= ARC_PAR_CRC_MIN && spans > 1)
        ? smg_workers_for_items(&res, spans) : 1;
    if (workers > 32) workers = 32;

    if (workers <= 1) {
        void *raw = NULL;
        if (posix_memalign(&raw, 64, ARC_CRC_BUF) != 0 || !raw) {
            close(fd);
            return smg_err_new(24, "sin memoria");
        }
        uint8_t *buf = (uint8_t *)raw;
        smg_crc32_t c;
        smg_crc32_init(&c, kind);
        uint64_t total = 0;
        for (;;) {
            ssize_t r = read(fd, buf, ARC_CRC_BUF);
            if (r < 0) {
                if (errno == EINTR) continue;
                int e = errno;
                free(buf);
                close(fd);
                return smg_err_io("leer archivo de códecs", path, e);
            }
            if (r == 0) break;
            smg_crc32_update(&c, buf, (size_t)r);
            total += (uint64_t)r;
        }
        free(buf);
        close(fd);
        if (total != expected_size) {
            return smg_err_new(44, "archivo de códecs incompleto: %s", path);
        }
        *out_crc = smg_crc32_final(&c);
        return SMG_OK;
    }

    crc_span_t jobs[32];
    pthread_t threads[32];
    uint64_t chunk = (expected_size + workers - 1) / workers;
    size_t actual = 0;
    for (size_t i = 0; i < workers; i++) {
        uint64_t off = (uint64_t)i * chunk;
        if (off >= expected_size) break;
        uint64_t len = expected_size - off;
        if (len > chunk) len = chunk;
        jobs[actual] = (crc_span_t){
            .fd = fd, .path = path, .kind = kind,
            .offset = off, .len = len, .crc = 0, .err = SMG_OK
        };
        actual++;
    }
    for (size_t i = 1; i < actual; i++) {
        pthread_create(&threads[i], NULL, crc_span_worker, &jobs[i]);
    }
    crc_span_worker(&jobs[0]);
    for (size_t i = 1; i < actual; i++) {
        pthread_join(threads[i], NULL);
    }

    close(fd);

    smg_err_t err = SMG_OK;
    for (size_t i = 0; i < actual; i++) {
        if (!smg_is_ok(jobs[i].err)) {
            if (smg_is_ok(err)) err = jobs[i].err;
            else smg_err_free(&jobs[i].err);
        }
    }
    if (!smg_is_ok(err)) return err;

    uint32_t combined = jobs[0].crc;
    for (size_t i = 1; i < actual; i++) {
        combined = smg_crc32_combine(kind, combined, jobs[i].crc, jobs[i].len);
    }
    *out_crc = combined;
    return SMG_OK;
}

/* =========================================================================
 * Public API & CLI
 * ========================================================================= */
bool smg_archive_supports_all_blocks(const char *archive_path) {
    arc_volume_t vol;
    smg_err_t err = arc_volume_open(archive_path, &vol);
    if (!smg_is_ok(err)) {
        smg_err_free(&err);
        return false;
    }
    bool ok = vol.block_count > 0;
    for (size_t i = 0; ok && i < vol.block_count; i++) {
        arc_codec_t c;
        if (!codec_parse(vol.blocks[i].method, &c)) ok = false;
    }
    arc_volume_free(&vol);
    return ok;
}

bool smg_archive_uses_srep_magic(const char *archive_path) {
    arc_volume_t vol;
    smg_err_t err = arc_volume_open(archive_path, &vol);
    if (!smg_is_ok(err)) {
        smg_err_free(&err);
        return false;
    }
    bool found = false;
    for (size_t i = 0; !found && i < vol.block_count; i++) {
        bool has_srep = false, has_magic = false;
        const char *p = vol.blocks[i].method;
        while (*p) {
            const char *plus = strchr(p, '+');
            size_t len = plus ? (size_t)(plus - p) : strlen(p);
            const char *col = memchr(p, ':', len);
            size_t mlen = col ? (size_t)(col - p) : len;
            char tok[64];
            if (mlen < sizeof(tok)) {
                memcpy(tok, p, mlen);
                tok[mlen] = '\0';
                if (smg_str_eq_ci(tok, "srep")) has_srep = true;
                if (smg_str_eq_ci(tok, "magic") || smg_str_eq_ci(tok, "magicl") ||
                    smg_str_eq_ci(tok, "magic2") || smg_str_eq_ci(tok, "magic2l")) {
                    has_magic = true;
                }
            }
            if (!plus) break;
            p = plus + 1;
        }
        if (has_srep && has_magic) found = true;
    }
    arc_volume_free(&vol);
    return found;
}

smg_err_t smg_archive_extract_into(const char *archive_path, const char *dest, uint64_t memory_limit, size_t *out_count) {
    arc_volume_t vol;
    smg_err_t err = arc_volume_open(archive_path, &vol);
    if (!smg_is_ok(err)) return err;

    arc_codec_t *codecs = NULL;
    size_t count = 0;
    uint64_t output_size = 0;
    err = validate_volume(&vol, &codecs, &count, &output_size);
    if (!smg_is_ok(err)) { arc_volume_free(&vol); return err; }

    err = smg_mkdir_p(dest, 0755);
    if (!smg_is_ok(err)) { free(codecs); arc_volume_free(&vol); return err; }

    uint64_t avail = 0;
    if (!smg_available_space(dest, &avail)) {
        free(codecs); arc_volume_free(&vol);
        return smg_err_io("medir espacio libre", dest, errno);
    }
    if (avail < output_size) {
        free(codecs); arc_volume_free(&vol);
        return smg_err_new(44, "espacio insuficiente para extraer FreeArc");
    }

    char *stage = NULL;
    err = smg_mktemp_dir_in(dest, ".smg-arc-", &stage);
    if (!smg_is_ok(err)) { free(codecs); arc_volume_free(&vol); return err; }

    err = extract_blocks(&vol, codecs, stage, memory_limit);
    if (smg_is_ok(err)) {
        err = merge_tree(stage, dest);
    }
    smg_rm_rf(stage);
    free(stage);
    free(codecs);
    arc_volume_free(&vol);
    if (smg_is_ok(err) && out_count) *out_count = count;
    return err;
}

static smg_err_t archive_extract_new(const char *archive_path, const char *dest, size_t *out_count) {
    arc_volume_t vol;
    smg_err_t err = arc_volume_open(archive_path, &vol);
    if (!smg_is_ok(err)) return err;

    arc_codec_t *codecs = NULL;
    size_t count = 0;
    uint64_t output_size = 0;
    err = validate_volume(&vol, &codecs, &count, &output_size);
    if (!smg_is_ok(err)) { arc_volume_free(&vol); return err; }

    struct stat st;
    if (lstat(dest, &st) == 0) {
        free(codecs); arc_volume_free(&vol);
        return smg_err_new(44, "el destino de extracción ya existe");
    }

    char *parent = smg_path_parent(dest);
    if (!parent) parent = smg_strdup(".");
    err = smg_mkdir_p(parent, 0755);
    if (!smg_is_ok(err)) { free(parent); free(codecs); arc_volume_free(&vol); return err; }

    uint64_t avail = 0;
    if (!smg_available_space(parent, &avail)) {
        smg_err_t io_err = smg_err_io("medir espacio libre", parent, errno);
        free(parent); free(codecs); arc_volume_free(&vol);
        return io_err;
    }
    if (avail < output_size) {
        free(parent); free(codecs); arc_volume_free(&vol);
        return smg_err_new(44, "espacio insuficiente para extraer FreeArc");
    }

    char *stage = NULL;
    err = smg_mktemp_dir_in(parent, ".smg-arc-", &stage);
    free(parent);
    if (!smg_is_ok(err)) { free(codecs); arc_volume_free(&vol); return err; }

    err = extract_blocks(&vol, codecs, stage, 0);
    if (smg_is_ok(err)) {
        if (rename(stage, dest) != 0) {
            err = smg_err_io("publicar extracción FreeArc", dest, errno);
        }
    }
    if (!smg_is_ok(err)) {
        smg_rm_rf(stage);
    }
    free(stage);
    free(codecs);
    arc_volume_free(&vol);
    if (smg_is_ok(err) && out_count) *out_count = count;
    return err;
}

smg_err_t smg_archive_verify_extracted(const char *archive_path, const char *output_dir) {
    arc_volume_t vol;
    smg_err_t err = arc_volume_open(archive_path, &vol);
    if (!smg_is_ok(err)) return err;

    char *root = smg_canonicalize(output_dir);
    if (!root) {
        int e = errno;
        arc_volume_free(&vol);
        return smg_err_io("resolver destino de códecs", output_dir, e);
    }

    for (size_t i = 0; i < vol.block_count && smg_is_ok(err); i++) {
        for (size_t j = 0; j < vol.blocks[i].file_count && smg_is_ok(err); j++) {
            const arc_member_t *m = &vol.blocks[i].files[j];
            char *p = smg_path_join(root, m->path);
            if (!p) { err = smg_err_new(24, "sin memoria"); break; }

            char *resolved = smg_canonicalize(p);
            if (!resolved) {
                err = smg_err_io("resolver archivo de códecs", p, errno);
                free(p);
                break;
            }
            struct stat st;
            if (lstat(p, &st) != 0) {
                err = smg_err_io("examinar archivo de códecs", p, errno);
                free(resolved);
                free(p);
                break;
            }
            if (strcmp(resolved, p) != 0 || (m->directory && !S_ISDIR(st.st_mode)) ||
                (!m->directory && !S_ISREG(st.st_mode))) {
                err = smg_err_new(44, "ruta de códecs inválida: %s", p);
                free(resolved);
                free(p);
                break;
            }
            free(resolved);
            if (m->directory) {
                free(p);
                continue;
            }
            if ((uint64_t)st.st_size != m->size) {
                err = smg_err_new(44, "archivo de códecs incompleto: %s", p);
                free(p);
                break;
            }
            uint32_t actual = 0;
            err = hash_file_crc(p, m->size, vol.crc_kind, &actual);
            free(p);
            if (!smg_is_ok(err)) break;
            if (actual != m->crc) {
                err = smg_err_new(44, "CRC no coincide: %s", m->path);
                break;
            }
        }
    }

    free(root);
    arc_volume_free(&vol);
    return err;
}

smg_err_t smg_archive_layout(const char *archive_path, smg_arc_layout_t *out) {
    memset(out, 0, sizeof(*out));
    arc_volume_t vol;
    smg_err_t err = arc_volume_open(archive_path, &vol);
    if (!smg_is_ok(err)) return err;

    size_t n = 0;
    for (size_t i = 0; i < vol.block_count; i++) n += vol.blocks[i].file_count;
    out->items = n ? calloc(n, sizeof(*out->items)) : NULL;
    if (n && !out->items) {
        arc_volume_free(&vol);
        return smg_err_new(24, "sin memoria");
    }
    for (size_t i = 0; i < vol.block_count; i++) {
        for (size_t j = 0; j < vol.blocks[i].file_count; j++) {
            arc_member_t *m = &vol.blocks[i].files[j];
            if (m->directory) continue;
            smg_arc_entry_t *e = &out->items[out->len++];
            e->path = m->path; /* take ownership */
            m->path = NULL;
            e->before = out->total;
            e->size = m->size;
            out->total += m->size;
        }
    }
    arc_volume_free(&vol);
    return SMG_OK;
}

void smg_archive_layout_free(smg_arc_layout_t *l) {
    if (!l) return;
    for (size_t i = 0; i < l->len; i++) free(l->items[i].path);
    free(l->items);
    memset(l, 0, sizeof(*l));
}

smg_err_t smg_archive_cli(int argc, char **argv) {
    if (argc < 1) {
        return smg_err_new(2, "uso: smg archive <list|extract|verify|decode-srep|decode-xtool|inspect-magic2> ...");
    }
    const char *sub = argv[0];

    if (strcmp(sub, "list") == 0) {
        if (argc != 2) return smg_err_new(2, "uso: smg archive list <ARCHIVO>");
        arc_volume_t vol;
        smg_err_t err = arc_volume_open(argv[1], &vol);
        if (!smg_is_ok(err)) return err;

        smg_strvec_t methods;
        smg_strvec_init(&methods);
        for (size_t i = 0; i < vol.block_count; i++) {
            smg_strvec_push_dup(&methods, vol.blocks[i].method);
        }
        smg_strvec_sort_dedup(&methods);

        printf("CRC de índices válido (%s)\n",
               vol.crc_kind == SMG_CRC_IEEE ? "FreeArc estándar" : "FitGirl");
        for (size_t i = 0; i < methods.len; i++) {
            arc_codec_t c;
            printf("%s: %s\n", methods.items[i],
                   codec_parse(methods.items[i], &c) ? "disponible" : "sin soporte nativo");
        }
        smg_strvec_free(&methods);
        arc_volume_free(&vol);
        return SMG_OK;
    }

    if (strcmp(sub, "extract") == 0) {
        const char *archive = NULL, *dir = NULL;
        for (int i = 1; i < argc; i++) {
            if (strcmp(argv[i], "--dir") == 0 && i + 1 < argc) dir = argv[++i];
            else if (!archive) archive = argv[i];
            else return smg_err_new(2, "argumento inesperado: %s", argv[i]);
        }
        if (!archive || !dir) return smg_err_new(2, "uso: smg archive extract <ARCHIVO> --dir <DIR>");
        size_t count = 0;
        smg_err_t err = archive_extract_new(archive, dir, &count);
        if (!smg_is_ok(err)) return err;
        printf("Extracción FreeArc verificada: %zu entradas en %s\n", count, dir);
        return SMG_OK;
    }

    if (strcmp(sub, "verify") == 0) {
        const char *archive = NULL, *dir = NULL;
        for (int i = 1; i < argc; i++) {
            if (strcmp(argv[i], "--dir") == 0 && i + 1 < argc) dir = argv[++i];
            else if (!archive) archive = argv[i];
            else return smg_err_new(2, "argumento inesperado: %s", argv[i]);
        }
        if (!archive || !dir) return smg_err_new(2, "uso: smg archive verify <ARCHIVO> --dir <DIR>");
        smg_err_t err = smg_archive_verify_extracted(archive, dir);
        if (!smg_is_ok(err)) return err;
        puts("CRC de archivos extraídos válido");
        return SMG_OK;
    }

    if (strcmp(sub, "decode-srep") == 0) {
        const char *input = NULL, *output = NULL;
        bool has_size = false;
        uint64_t size = 0;
        for (int i = 1; i < argc; i++) {
            if (strcmp(argv[i], "--output") == 0 && i + 1 < argc) output = argv[++i];
            else if (strcmp(argv[i], "--size") == 0 && i + 1 < argc) {
                if (!smg_parse_u64(argv[++i], &size)) return smg_err_new(2, "tamaño inválido");
                has_size = true;
            } else if (!input) input = argv[i];
            else return smg_err_new(2, "argumento inesperado: %s", argv[i]);
        }
        if (!input || !output || !has_size) {
            return smg_err_new(2, "uso: smg archive decode-srep <INPUT> --output <OUTPUT> --size <N>");
        }
        smg_err_t err = smg_srep_decode_file(input, output, size);
        if (!smg_is_ok(err)) return err;
        printf("SREP v3 decodificado: %llu bytes\n", (unsigned long long)size);
        return SMG_OK;
    }

    if (strcmp(sub, "decode-xtool") == 0) {
        const char *input = NULL, *output = NULL;
        bool has_size = false;
        uint64_t size = 0;
        size_t jobs = 0;
        for (int i = 1; i < argc; i++) {
            if (strcmp(argv[i], "--output") == 0 && i + 1 < argc) output = argv[++i];
            else if (strcmp(argv[i], "--size") == 0 && i + 1 < argc) {
                if (!smg_parse_u64(argv[++i], &size)) return smg_err_new(2, "tamaño inválido");
                has_size = true;
            } else if (strcmp(argv[i], "--jobs") == 0 && i + 1 < argc) {
                uint64_t j = 0;
                if (!smg_parse_u64(argv[++i], &j) || j < 1 || j > 64) {
                    return smg_err_new(2, "--jobs debe estar entre 1 y 64");
                }
                jobs = (size_t)j;
            } else if (!input) input = argv[i];
            else return smg_err_new(2, "argumento inesperado: %s", argv[i]);
        }
        if (!input || !output || !has_size) {
            return smg_err_new(2, "uso: smg archive decode-xtool <INPUT> --output <OUTPUT> --size <N> [--jobs 1..16]");
        }
        smg_err_t err = smg_xtool_decode_file(input, output, size, jobs);
        if (!smg_is_ok(err)) return err;
        printf("XTool decodificado: %llu bytes\n", (unsigned long long)size);
        return SMG_OK;
    }

    if (strcmp(sub, "inspect-magic2") == 0) {
        const char *input = NULL;
        uint64_t offset = 0, length = 0;
        bool has_length = false;
        for (int i = 1; i < argc; i++) {
            if (strcmp(argv[i], "--offset") == 0 && i + 1 < argc) {
                if (!smg_parse_u64(argv[++i], &offset)) return smg_err_new(2, "offset inválido");
            } else if (strcmp(argv[i], "--length") == 0 && i + 1 < argc) {
                if (!smg_parse_u64(argv[++i], &length)) return smg_err_new(2, "longitud inválida");
                has_length = true;
            } else if (!input) input = argv[i];
            else return smg_err_new(2, "argumento inesperado: %s", argv[i]);
        }
        if (!input) return smg_err_new(2, "uso: smg archive inspect-magic2 <INPUT> [--offset N] [--length N]");
        smg_magic2_info_t info;
        smg_err_t err = smg_magic2_inspect_file(input, offset, has_length, length, &info);
        if (!smg_is_ok(err)) return err;
        printf("Magic2 v22c4b: %llu %s, preámbulo de %u bytes, registro máximo de %u bytes\n",
               (unsigned long long)info.records,
               info.records == 1 ? "registro" : "registros",
               info.prelude_size,
               info.largest_record);
        return SMG_OK;
    }

    return smg_err_new(2, "subcomando archive desconocido: %s", sub);
}
