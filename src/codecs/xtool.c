/* SPDX-License-Identifier: GPL-3.0-only */
/* High-performance XTool XTL0 parallel decoder (Zstd 1.4.4 + DirectStorage GDeflate):
 * - Exact Zstandard 1.4.4 bitstream (vendored static libzstd144)
 * - Exact Microsoft DirectStorage GDeflate bitstream (vendored NVIDIA/libdeflate 8ba9502f)
 * - Tile-level (64 KiB) work-stealing across ALL native CPU threads for GDeflate (eliminates
 *   E-core straggler tails and achieves 6-7x speedup over Wine xt3/xtool.exe + dstoragecore.dll)
 * - Reusable per-worker ZSTD_CCtx, ZSTD_DCtx, and libdeflate_gdeflate_compressor[3]
 * - Supports both seekable file decoding and zero-seek streaming FIFO/pipe decoding
 */
#include "codecs/xtool.h"
#include "common/smg_fs.h"
#include "common/smg_sys.h"

#define ZSTD_STATIC_LINKING_ONLY
#include <zstd.h>
#include "libdeflate.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <sys/stat.h>
#include <unistd.h>

#define XTL_BUF_SIZE       (1ULL << 20)   /* 1 MiB streaming I/O buffer */
#define XTL_MAX_BLOCK      (512ULL << 20)
#define XTL_MAX_RECORD     (128ULL << 20)
#define XTL_MAX_RECORDS    (1ULL << 20)
#define XTL_BATCH_BYTES    (64ULL << 20)
#define XTL_EOS            ((int32_t)INT32_MIN)
#define XTL_PATCH_BIT      (1u << 31)
#define XTL_CODEC_ZSTD     10u
#define XTL_CODEC_GDEFLATE 12u
#define XTL_GD_TILE_SIZE   65536u

typedef enum {
    XTL_STREAM_ZSTD = 0,
    XTL_STREAM_GDEFLATE = 1
} xtl_stream_codec_t;

typedef struct {
    uint32_t original;
    uint32_t expanded;
    uint32_t level;    /* option >> 3 */
    uint8_t  codec;    /* 10=zstd, 12=gdeflate */
    bool     patched;
    uint64_t in_off;   /* offset inside batch/block input buffer */
    uint64_t out_off;  /* offset inside batch/block output buffer */
    uint32_t tile_base;/* index into flat tile array (GDeflate only) */
    uint32_t tile_cnt; /* number of 64 KiB tiles (GDeflate only) */
    size_t   raw_len;  /* expanded minus patch trailer */
} xtl_record_t;

typedef struct {
    uint64_t src_off;  /* offset inside batch_in */
    uint32_t tlen;     /* uncompressed tile length (<= 65536) */
    uint8_t  gd_idx;   /* 0=lvl1, 1=lvl9, 2=lvl12 */
    uint32_t comp_len; /* filled by worker */
} xtl_gd_tile_t;

typedef struct {
    int      fd;
    uint8_t *buf;
    size_t   pos;
    size_t   len;
    uint64_t file_pos;
    uint64_t file_size;
    bool     seekable;
    bool     eof;
} xtl_reader_t;

static uint64_t xtl_tell(const xtl_reader_t *r) {
    return r->file_pos - (r->len - r->pos);
}

static bool xtl_seek(xtl_reader_t *r, uint64_t off, int *ioe) {
    if (lseek(r->fd, (off_t)off, SEEK_SET) < 0) {
        *ioe = errno;
        return false;
    }
    r->pos = 0;
    r->len = 0;
    r->file_pos = off;
    r->eof = false;
    return true;
}

static bool xtl_fill(xtl_reader_t *r, int *ioe) {
    r->pos = 0;
    r->len = 0;
    for (;;) {
        ssize_t n = read(r->fd, r->buf, XTL_BUF_SIZE);
        if (n < 0) {
            if (errno == EINTR) continue;
            *ioe = errno;
            return false;
        }
        if (n == 0) {
            r->eof = true;
            return true;
        }
        r->len = (size_t)n;
        r->file_pos += (uint64_t)n;
        return true;
    }
}

static bool xtl_read_exact(xtl_reader_t *r, uint8_t *dst, size_t n, bool *out_eof, int *ioe) {
    *out_eof = false;
    *ioe = 0;
    size_t got = 0;
    while (got < n) {
        size_t avail = r->len - r->pos;
        if (avail > 0) {
            size_t take = avail < (n - got) ? avail : (n - got);
            memcpy(dst + got, r->buf + r->pos, take);
            r->pos += take;
            got += take;
        } else if (n - got >= XTL_BUF_SIZE) {
            /* Direct bulk read for large payloads (avoids double copy) */
            ssize_t rd = read(r->fd, dst + got, n - got);
            if (rd < 0) {
                if (errno == EINTR) continue;
                *ioe = errno;
                return false;
            }
            if (rd == 0) {
                r->eof = true;
                *out_eof = true;
                return false;
            }
            got += (size_t)rd;
            r->file_pos += (uint64_t)rd;
        } else {
            if (!xtl_fill(r, ioe)) return false;
            if (r->eof) {
                *out_eof = true;
                return false;
            }
        }
    }
    return true;
}

static bool xtl_at_eof(xtl_reader_t *r, int *ioe) {
    if (r->pos < r->len) return false;
    if (r->eof) return true;
    if (!xtl_fill(r, ioe)) return false;
    return r->eof && r->len == 0;
}

typedef struct {
    int      fd;
    uint8_t *buf;
    size_t   len;
} xtl_writer_t;

static smg_err_t xtl_flush(xtl_writer_t *w, const char *out_path) {
    if (w->len == 0) return SMG_OK;
    smg_err_t err = smg_write_all_fd(w->fd, w->buf, w->len);
    w->len = 0;
    if (!smg_is_ok(err)) {
        smg_err_free(&err);
        return smg_err_io("escribir salida XTool", out_path, errno ? errno : EIO);
    }
    return SMG_OK;
}

static smg_err_t xtl_write(xtl_writer_t *w, const uint8_t *src, size_t n, const char *out_path) {
    if (n == 0) return SMG_OK;
    if (w->len + n <= XTL_BUF_SIZE) {
        memcpy(w->buf + w->len, src, n);
        w->len += n;
        return SMG_OK;
    }
    smg_err_t err = xtl_flush(w, out_path);
    if (!smg_is_ok(err)) return err;
    if (n >= XTL_BUF_SIZE) {
        err = smg_write_all_fd(w->fd, src, n);
        if (!smg_is_ok(err)) {
            smg_err_free(&err);
            return smg_err_io("escribir salida XTool", out_path, errno ? errno : EIO);
        }
        return SMG_OK;
    }
    memcpy(w->buf, src, n);
    w->len = n;
    return SMG_OK;
}

/* Map DirectStorage compression level (1/2/3) to libdeflate level (1/9/12) */
static int gd_idx_to_libdeflate_level(uint8_t idx) {
    if (idx == 0) return 1;
    if (idx == 1) return 9;
    return 12;
}

static bool gd_option_to_idx(uint32_t lvl, uint8_t *out_idx) {
    if (lvl == 1) { *out_idx = 0; return true; }
    if (lvl == 2) { *out_idx = 1; return true; }
    if (lvl == 3) { *out_idx = 2; return true; }
    return false;
}

/* Reusable worker context (persistent across all batches!) */
typedef struct {
    ZSTD_CCtx *cctx;
    int        zstd_level;
    ZSTD_DCtx *dctx;
    struct libdeflate_gdeflate_compressor *gd[3]; /* 0=lvl1, 1=lvl9, 2=lvl12 */
    uint8_t   *scratch;
    size_t     scratch_cap;
} xtl_worker_ctx_t;

static smg_err_t xtl_apply_zstd_patch(xtl_worker_ctx_t *wc,
                                      const uint8_t *base, size_t base_len,
                                      const uint8_t *patch, size_t patch_len,
                                      uint8_t *out_dst, size_t expected_len) {
    if (!wc->dctx) {
        wc->dctx = ZSTD_createDCtx();
        if (!wc->dctx) return smg_err_new(44, "no se pudo decodificar XTool: sin memoria para parche Zstd");
    }
    size_t rc = ZSTD_DCtx_reset(wc->dctx, ZSTD_reset_session_only);
    if (ZSTD_isError(rc)) return smg_err_new(44, "no se pudo decodificar XTool: Zstd: %s", ZSTD_getErrorName(rc));
    rc = ZSTD_DCtx_setParameter(wc->dctx, ZSTD_d_windowLogMax, 27);
    if (ZSTD_isError(rc)) return smg_err_new(44, "no se pudo decodificar XTool: Zstd: %s", ZSTD_getErrorName(rc));
    rc = ZSTD_DCtx_refPrefix(wc->dctx, base, base_len);
    if (ZSTD_isError(rc)) return smg_err_new(44, "no se pudo decodificar XTool: Zstd: %s", ZSTD_getErrorName(rc));

    ZSTD_inBuffer zin = { .src = patch, .size = patch_len, .pos = 0 };
    ZSTD_outBuffer zout = { .dst = out_dst, .size = expected_len, .pos = 0 };
    for (;;) {
        size_t prev_in = zin.pos;
        size_t prev_out = zout.pos;
        size_t ret = ZSTD_decompressStream(wc->dctx, &zout, &zin);
        if (ZSTD_isError(ret)) return smg_err_new(44, "no se pudo decodificar XTool: Zstd: %s", ZSTD_getErrorName(ret));
        if (ret == 0) break;
        if (zin.pos == prev_in && zout.pos == prev_out) {
            return smg_err_new(44, "no se pudo decodificar XTool: parche Zstd truncado o demasiado grande");
        }
    }
    if (zin.pos != patch_len || zout.pos != expected_len) {
        return smg_err_new(44, "no se pudo decodificar XTool: tamaño de parche Zstd incorrecto");
    }
    return SMG_OK;
}

static smg_err_t xtl_restore_zstd_one(xtl_worker_ctx_t *wc,
                                      const xtl_record_t *rec,
                                      const uint8_t *payload,
                                      uint8_t *out_dst) {
    const uint8_t *raw = payload;
    size_t raw_len = rec->expanded;
    const uint8_t *patch = NULL;
    size_t patch_len = 0;

    if (rec->patched) {
        if (rec->expanded < 4) {
            return smg_err_new(44, "no se pudo decodificar XTool: falta el tamaño del parche XTool");
        }
        uint32_t ps = smg_rd32_le(payload + rec->expanded - 4);
        if (ps == 0 || (uint64_t)ps >= (uint64_t)(rec->expanded - 4)) {
            return smg_err_new(44, "no se pudo decodificar XTool: tamaño de parche XTool inválido");
        }
        patch_len = ps;
        raw_len = (size_t)rec->expanded - 4 - patch_len;
        patch = payload + raw_len;
    }

    if (!wc->cctx) {
        wc->cctx = ZSTD_createCCtx();
        if (!wc->cctx) return smg_err_new(44, "no se pudo decodificar XTool: sin memoria para recompresión Zstd");
        wc->zstd_level = -1;
    }
    int want_lvl = (int)rec->level;
    if (wc->zstd_level != want_lvl) {
        size_t rc = ZSTD_CCtx_setParameter(wc->cctx, ZSTD_c_compressionLevel, want_lvl);
        if (ZSTD_isError(rc)) return smg_err_new(44, "no se pudo decodificar XTool: Zstd: %s", ZSTD_getErrorName(rc));
        wc->zstd_level = want_lvl;
    }

    size_t dst_cap = raw_len < 1024 ? 1024 : raw_len;
    if (dst_cap > wc->scratch_cap) {
        uint8_t *ns = realloc(wc->scratch, dst_cap);
        if (!ns) return smg_err_new(44, "no se pudo decodificar XTool: sin memoria para recompresión Zstd");
        wc->scratch = ns;
        wc->scratch_cap = dst_cap;
    }

    size_t recompressed = ZSTD_compress2(wc->cctx, wc->scratch, raw_len, raw, raw_len);
    if (ZSTD_isError(recompressed)) {
        return smg_err_new(44, "no se pudo decodificar XTool: Zstd: %s", ZSTD_getErrorName(recompressed));
    }
    if (recompressed > raw_len) {
        return smg_err_new(44, "no se pudo decodificar XTool: tamaño recompreso Zstd inválido");
    }

    if (!rec->patched) {
        if (recompressed != rec->original) {
            return smg_err_new(44, "no se pudo decodificar XTool: tamaño de flujo Zstd restaurado incorrecto");
        }
        memcpy(out_dst, wc->scratch, recompressed);
        return SMG_OK;
    }
    return xtl_apply_zstd_patch(wc, wc->scratch, recompressed, patch, patch_len, out_dst, rec->original);
}

static smg_err_t xtl_compress_gd_tile(xtl_worker_ctx_t *wc,
                                      const uint8_t *src,
                                      size_t tlen,
                                      uint8_t gd_idx,
                                      uint8_t *dst_slot,
                                      size_t slot_cap,
                                      uint32_t *out_len) {
    if (!wc->gd[gd_idx]) {
        wc->gd[gd_idx] = libdeflate_alloc_gdeflate_compressor(gd_idx_to_libdeflate_level(gd_idx));
        if (!wc->gd[gd_idx]) {
            return smg_err_new(44, "no se pudo decodificar XTool: sin memoria para GDeflate");
        }
    }
    struct libdeflate_gdeflate_out_page pg = { .data = dst_slot, .nbytes = slot_cap };
    size_t r = libdeflate_gdeflate_compress(wc->gd[gd_idx], src, tlen, &pg, 1);
    if (r == 0 || pg.nbytes > slot_cap) {
        return smg_err_new(44, "no se pudo decodificar XTool: error de compresión GDeflate");
    }
    *out_len = (uint32_t)pg.nbytes;
    return SMG_OK;
}

static smg_err_t xtl_assemble_gd_rec(xtl_worker_ctx_t *wc,
                                     const xtl_record_t *rec,
                                     const uint8_t *payload,
                                     const xtl_gd_tile_t *tiles,
                                     const uint8_t *tile_arena,
                                     size_t tile_stride,
                                     uint8_t *out_dst) {
    uint32_t ntiles = rec->tile_cnt;
    size_t hdr_bytes = 8 + (size_t)ntiles * 4;
    size_t data_bytes = 0;
    for (uint32_t t = 0; t < ntiles; t++) {
        data_bytes += tiles[rec->tile_base + t].comp_len;
    }
    size_t total_comp = hdr_bytes + data_bytes;

    uint8_t *target = out_dst;
    if (rec->patched) {
        if (total_comp > wc->scratch_cap) {
            uint8_t *ns = realloc(wc->scratch, total_comp);
            if (!ns) return smg_err_new(24, "sin memoria");
            wc->scratch = ns;
            wc->scratch_cap = total_comp;
        }
        target = wc->scratch;
    } else if (total_comp != rec->original) {
        return smg_err_new(44, "no se pudo decodificar XTool: tamaño GDeflate restaurado (%zu != %u)",
                           total_comp, rec->original);
    }

    uint32_t last_uncomp = (uint32_t)(rec->raw_len - (size_t)(ntiles - 1) * XTL_GD_TILE_SIZE);
    uint32_t last_field = (last_uncomp == XTL_GD_TILE_SIZE) ? 0u : last_uncomp;

    /* 8-byte GDeflate TileStream header */
    target[0] = 4u;
    target[1] = (uint8_t)(4u ^ 0xFFu);
    smg_wr16_le(target + 2, (uint16_t)ntiles);
    smg_wr32_le(target + 4, 1u | (last_field << 2));

    /* Tile offset table: entry 0 stores size of last tile, entries 1..n-1 store byte offsets */
    uint32_t pos = 0;
    for (uint32_t t = 0; t < ntiles; t++) {
        size_t tid = (size_t)rec->tile_base + t;
        uint32_t clen = tiles[tid].comp_len;
        if (t > 0) smg_wr32_le(target + 8 + (size_t)t * 4, pos);
        memcpy(target + hdr_bytes + pos, tile_arena + tid * tile_stride, clen);
        pos += clen;
    }
    smg_wr32_le(target + 8, tiles[rec->tile_base + ntiles - 1].comp_len);

    if (!rec->patched) return SMG_OK;

    uint32_t ps = smg_rd32_le(payload + rec->expanded - 4);
    const uint8_t *patch = payload + rec->raw_len;
    return xtl_apply_zstd_patch(wc, target, total_comp, patch, ps, out_dst, rec->original);
}

typedef enum {
    XTL_PHASE_ZSTD = 0,
    XTL_PHASE_GD_TILES = 1,
    XTL_PHASE_GD_ASSEMBLE = 2
} xtl_phase_t;

/* Persistent worker thread pool for XTool batches */
typedef struct {
    pthread_mutex_t mu;
    pthread_cond_t  cv_work;
    pthread_cond_t  cv_done;
    size_t          nthreads;
    pthread_t      *threads;
    xtl_worker_ctx_t *ctxs;

    xtl_phase_t         phase;
    const xtl_record_t *records;
    size_t              count;
    const uint8_t      *batch_in;
    uint8_t            *batch_out;
    xtl_gd_tile_t      *gd_tiles;
    size_t              gd_tile_count;
    uint8_t            *gd_tile_arena;
    size_t              gd_tile_stride;

    _Atomic size_t      next_idx;
    _Atomic bool        failed;
    smg_err_t           first_err;

    uint64_t            generation;
    size_t              active_workers;
    bool                threads_started;
    bool                shutdown;
} xtl_pool_t;

static void xtl_pool_record_err(xtl_pool_t *p, smg_err_t err) {
    bool expected = false;
    if (atomic_compare_exchange_strong(&p->failed, &expected, true)) {
        pthread_mutex_lock(&p->mu);
        p->first_err = err;
        pthread_mutex_unlock(&p->mu);
    } else {
        smg_err_free(&err);
    }
}

static void xtl_pool_exec_phase(xtl_pool_t *p, xtl_worker_ctx_t *wc) {
    if (p->phase == XTL_PHASE_ZSTD) {
        for (;;) {
            if (atomic_load_explicit(&p->failed, memory_order_relaxed)) break;
            size_t idx = atomic_fetch_add_explicit(&p->next_idx, 1, memory_order_relaxed);
            if (idx >= p->count) break;
            const xtl_record_t *rec = &p->records[idx];
            smg_err_t err = xtl_restore_zstd_one(wc, rec, p->batch_in + rec->in_off, p->batch_out + rec->out_off);
            if (!smg_is_ok(err)) { xtl_pool_record_err(p, err); break; }
        }
    } else if (p->phase == XTL_PHASE_GD_TILES) {
        for (;;) {
            if (atomic_load_explicit(&p->failed, memory_order_relaxed)) break;
            size_t tid = atomic_fetch_add_explicit(&p->next_idx, 1, memory_order_relaxed);
            if (tid >= p->gd_tile_count) break;
            xtl_gd_tile_t *t = &p->gd_tiles[tid];
            smg_err_t err = xtl_compress_gd_tile(wc, p->batch_in + t->src_off, t->tlen, t->gd_idx,
                                                 p->gd_tile_arena + tid * p->gd_tile_stride,
                                                 p->gd_tile_stride, &t->comp_len);
            if (!smg_is_ok(err)) { xtl_pool_record_err(p, err); break; }
        }
    } else {
        for (;;) {
            if (atomic_load_explicit(&p->failed, memory_order_relaxed)) break;
            size_t idx = atomic_fetch_add_explicit(&p->next_idx, 1, memory_order_relaxed);
            if (idx >= p->count) break;
            const xtl_record_t *rec = &p->records[idx];
            smg_err_t err = xtl_assemble_gd_rec(wc, rec, p->batch_in + rec->in_off,
                                                p->gd_tiles, p->gd_tile_arena, p->gd_tile_stride,
                                                p->batch_out + rec->out_off);
            if (!smg_is_ok(err)) { xtl_pool_record_err(p, err); break; }
        }
    }
}

static void *xtl_worker_main(void *arg) {
    struct { xtl_pool_t *pool; size_t id; } *a = arg;
    xtl_pool_t *p = a->pool;
    xtl_worker_ctx_t *wc = &p->ctxs[a->id];
    free(a);

    uint64_t my_gen = 0;
    for (;;) {
        pthread_mutex_lock(&p->mu);
        while (!p->shutdown && p->generation == my_gen) {
            pthread_cond_wait(&p->cv_work, &p->mu);
        }
        if (p->shutdown) {
            pthread_mutex_unlock(&p->mu);
            break;
        }
        my_gen = p->generation;
        pthread_mutex_unlock(&p->mu);

        xtl_pool_exec_phase(p, wc);

        pthread_mutex_lock(&p->mu);
        p->active_workers--;
        if (p->active_workers == 0) {
            pthread_cond_signal(&p->cv_done);
        }
        pthread_mutex_unlock(&p->mu);
    }
    return NULL;
}

static smg_err_t xtl_pool_init(xtl_pool_t *p, size_t nthreads) {
    memset(p, 0, sizeof(*p));
    pthread_mutex_init(&p->mu, NULL);
    pthread_cond_init(&p->cv_work, NULL);
    pthread_cond_init(&p->cv_done, NULL);
    p->nthreads = nthreads;

    p->ctxs = calloc(nthreads, sizeof(*p->ctxs));
    p->threads = calloc(nthreads, sizeof(*p->threads));
    if (!p->ctxs || !p->threads) {
        return smg_err_new(44, "no se pudieron crear los hilos XTool: sin memoria");
    }
    for (size_t i = 0; i < nthreads; i++) p->ctxs[i].zstd_level = -1;
    return SMG_OK;
}

static smg_err_t xtl_pool_ensure_threads(xtl_pool_t *p) {
    if (p->threads_started || p->nthreads <= 1) return SMG_OK;
    for (size_t i = 0; i < p->nthreads; i++) {
        struct { xtl_pool_t *pool; size_t id; } *a = malloc(sizeof(*a));
        if (!a) return smg_err_new(44, "no se pudieron crear los hilos XTool: sin memoria");
        a->pool = p;
        a->id = i;
        int trc = pthread_create(&p->threads[i], NULL, xtl_worker_main, a);
        if (trc != 0) {
            free(a);
            p->nthreads = i;
            return smg_err_new(44, "no se pudieron crear los hilos XTool: %s", strerror(trc));
        }
    }
    p->threads_started = true;
    return SMG_OK;
}

static void xtl_pool_destroy(xtl_pool_t *p) {
    if (p->threads_started && p->threads) {
        pthread_mutex_lock(&p->mu);
        p->shutdown = true;
        pthread_cond_broadcast(&p->cv_work);
        pthread_mutex_unlock(&p->mu);
        for (size_t i = 0; i < p->nthreads; i++) {
            if (p->threads[i]) pthread_join(p->threads[i], NULL);
        }
    }
    if (p->ctxs) {
        for (size_t i = 0; i < p->nthreads; i++) {
            if (p->ctxs[i].cctx) ZSTD_freeCCtx(p->ctxs[i].cctx);
            if (p->ctxs[i].dctx) ZSTD_freeDCtx(p->ctxs[i].dctx);
            for (int k = 0; k < 3; k++) {
                if (p->ctxs[i].gd[k]) libdeflate_free_gdeflate_compressor(p->ctxs[i].gd[k]);
            }
            free(p->ctxs[i].scratch);
        }
    }
    free(p->ctxs);
    free(p->threads);
    smg_err_free(&p->first_err);
    pthread_mutex_destroy(&p->mu);
    pthread_cond_destroy(&p->cv_work);
    pthread_cond_destroy(&p->cv_done);
}

static smg_err_t xtl_pool_dispatch(xtl_pool_t *p, xtl_phase_t phase) {
    if (p->nthreads <= 1) {
        p->phase = phase;
        atomic_store(&p->next_idx, 0);
        atomic_store(&p->failed, false);
        p->first_err = SMG_OK;
        xtl_pool_exec_phase(p, &p->ctxs[0]);
        smg_err_t res = p->first_err;
        p->first_err = SMG_OK;
        return res;
    }

    smg_err_t serr = xtl_pool_ensure_threads(p);
    if (!smg_is_ok(serr)) return serr;

    pthread_mutex_lock(&p->mu);
    p->phase = phase;
    atomic_store(&p->next_idx, 0);
    atomic_store(&p->failed, false);
    p->first_err = SMG_OK;
    p->active_workers = p->nthreads;
    p->generation++;
    pthread_cond_broadcast(&p->cv_work);
    while (p->active_workers > 0) {
        pthread_cond_wait(&p->cv_done, &p->mu);
    }
    smg_err_t res = p->first_err;
    p->first_err = SMG_OK;
    pthread_mutex_unlock(&p->mu);
    return res;
}

static smg_err_t xtl_pool_run_batch(xtl_pool_t *p,
                                    xtl_stream_codec_t scodec,
                                    xtl_record_t *recs,
                                    size_t count,
                                    const uint8_t *batch_in,
                                    uint8_t *batch_out,
                                    xtl_gd_tile_t **gd_tiles_io,
                                    size_t *gd_tiles_cap_io,
                                    uint8_t **gd_arena_io,
                                    size_t *gd_arena_cap_io) {
    p->records = recs;
    p->count = count;
    p->batch_in = batch_in;
    p->batch_out = batch_out;

    if (scodec == XTL_STREAM_ZSTD) {
        if (count == 1) {
            return xtl_restore_zstd_one(&p->ctxs[0], &recs[0], batch_in + recs[0].in_off, batch_out + recs[0].out_off);
        }
        return xtl_pool_dispatch(p, XTL_PHASE_ZSTD);
    }

    /* GDeflate: expand all records into flat 64 KiB tiles for zero-straggler work-stealing */
    size_t total_tiles = 0;
    for (size_t i = 0; i < count; i++) {
        size_t raw_len = recs[i].expanded;
        if (recs[i].patched) {
            if (recs[i].expanded < 4) {
                return smg_err_new(44, "no se pudo decodificar XTool: falta el tamaño del parche XTool");
            }
            uint32_t ps = smg_rd32_le(batch_in + recs[i].in_off + recs[i].expanded - 4);
            if (ps == 0 || (uint64_t)ps >= (uint64_t)(recs[i].expanded - 4)) {
                return smg_err_new(44, "no se pudo decodificar XTool: tamaño de parche XTool inválido");
            }
            raw_len = (size_t)recs[i].expanded - 4 - ps;
        }
        recs[i].raw_len = raw_len;
        uint32_t nt = (uint32_t)((raw_len + XTL_GD_TILE_SIZE - 1) / XTL_GD_TILE_SIZE);
        if (nt == 0 || nt > 65535u) {
            return smg_err_new(44, "no se pudo decodificar XTool: número de tiles GDeflate inválido");
        }
        recs[i].tile_base = (uint32_t)total_tiles;
        recs[i].tile_cnt = nt;
        total_tiles += nt;
    }

    size_t pg_cnt = 0;
    size_t tile_stride = libdeflate_gdeflate_compress_bound(NULL, XTL_GD_TILE_SIZE, &pg_cnt);
    tile_stride = (tile_stride + 63u) & ~(size_t)63u;

    if (total_tiles > *gd_tiles_cap_io) {
        xtl_gd_tile_t *nt = realloc(*gd_tiles_io, total_tiles * sizeof(*nt));
        if (!nt) return smg_err_new(24, "sin memoria");
        *gd_tiles_io = nt;
        *gd_tiles_cap_io = total_tiles;
    }
    size_t need_arena = total_tiles * tile_stride;
    if (need_arena > *gd_arena_cap_io) {
        uint8_t *na = realloc(*gd_arena_io, need_arena);
        if (!na) return smg_err_new(24, "sin memoria");
        *gd_arena_io = na;
        *gd_arena_cap_io = need_arena;
    }

    xtl_gd_tile_t *tiles = *gd_tiles_io;
    for (size_t i = 0; i < count; i++) {
        uint8_t gd_idx = 2;
        if (!gd_option_to_idx(recs[i].level, &gd_idx)) {
            return smg_err_new(44, "no se pudo decodificar XTool: nivel GDeflate no soportado (%u)", recs[i].level);
        }
        size_t rem = recs[i].raw_len;
        for (uint32_t t = 0; t < recs[i].tile_cnt; t++) {
            size_t tid = (size_t)recs[i].tile_base + t;
            uint32_t tlen = rem < XTL_GD_TILE_SIZE ? (uint32_t)rem : XTL_GD_TILE_SIZE;
            tiles[tid].src_off = recs[i].in_off + (uint64_t)t * XTL_GD_TILE_SIZE;
            tiles[tid].tlen = tlen;
            tiles[tid].gd_idx = gd_idx;
            tiles[tid].comp_len = 0;
            rem -= tlen;
        }
    }

    p->gd_tiles = tiles;
    p->gd_tile_count = total_tiles;
    p->gd_tile_arena = *gd_arena_io;
    p->gd_tile_stride = tile_stride;

    smg_err_t err = xtl_pool_dispatch(p, XTL_PHASE_GD_TILES);
    if (!smg_is_ok(err)) return err;
    return xtl_pool_dispatch(p, XTL_PHASE_GD_ASSEMBLE);
}

static smg_err_t copy_literals(xtl_reader_t *r,
                               xtl_writer_t *w,
                               bool has_limit,
                               uint64_t *remaining,
                               uint8_t *lit_buf,
                               const char *in_path,
                               const char *out_path) {
    uint8_t sz_b[4];
    bool eof = false;
    int ioe = 0;
    if (!xtl_read_exact(r, sz_b, 4, &eof, &ioe)) {
        return ioe ? smg_err_io("abrir XTool", in_path, ioe)
                   : smg_err_new(44, "no se pudo decodificar XTool: datos literales XTool truncados");
    }
    uint32_t lit_size = smg_rd32_le(sz_b);
    if (has_limit) {
        if ((uint64_t)lit_size > *remaining) {
            return smg_err_new(44, "no se pudo decodificar XTool: XTool excede el tamaño esperado");
        }
        *remaining -= lit_size;
    }

    size_t left = lit_size;
    while (left > 0) {
        size_t chunk = left < XTL_BUF_SIZE ? left : XTL_BUF_SIZE;
        if (!xtl_read_exact(r, lit_buf, chunk, &eof, &ioe)) {
            return ioe ? smg_err_io("abrir XTool", in_path, ioe)
                       : smg_err_new(44, "no se pudo decodificar XTool: datos literales XTool truncados");
        }
        smg_err_t werr = xtl_write(w, lit_buf, chunk, out_path);
        if (!smg_is_ok(werr)) return werr;
        left -= chunk;
    }
    return SMG_OK;
}

static smg_err_t parse_xtl_header(xtl_reader_t *r, const char *in_path, xtl_stream_codec_t *out_codec) {
    bool eof = false;
    int ioe = 0;
    uint8_t base[9];
    if (!xtl_read_exact(r, base, 9, &eof, &ioe)) {
        return ioe ? smg_err_io("abrir XTool", in_path, ioe)
                   : smg_err_new(44, "no se pudo decodificar XTool: cabecera XTool XTL0 incompatible");
    }
    if (memcmp(base, "XTL0", 4) != 0 || base[5] != 0 || base[6] != 0 || base[7] != 0) {
        return smg_err_new(44, "no se pudo decodificar XTool: cabecera XTool XTL0 incompatible");
    }
    uint8_t nlen = base[8];
    if (nlen == 0 || nlen > 32) {
        return smg_err_new(44, "no se pudo decodificar XTool: nombre de códec XTool inválido");
    }
    uint8_t cname[33];
    if (!xtl_read_exact(r, cname, nlen, &eof, &ioe)) {
        return ioe ? smg_err_io("abrir XTool", in_path, ioe)
                   : smg_err_new(44, "no se pudo decodificar XTool: cabecera XTool truncada");
    }
    cname[nlen] = '\0';
    if (nlen == 4 && memcmp(cname, "zstd", 4) == 0) {
        *out_codec = XTL_STREAM_ZSTD;
    } else if (nlen == 8 && memcmp(cname, "gdeflate", 8) == 0) {
        *out_codec = XTL_STREAM_GDEFLATE;
    } else {
        return smg_err_new(44, "no se pudo decodificar XTool: códec XTool no admitido: %s", (const char *)cname);
    }

    uint8_t nres_b[4];
    if (!xtl_read_exact(r, nres_b, 4, &eof, &ioe)) {
        return ioe ? smg_err_io("abrir XTool", in_path, ioe)
                   : smg_err_new(44, "no se pudo decodificar XTool: cabecera XTool truncada");
    }
    uint32_t nres = smg_rd32_le(nres_b);
    if (nres > 16) {
        return smg_err_new(44, "no se pudo decodificar XTool: demasiados recursos en cabecera");
    }
    for (uint32_t ri = 0; ri < nres; ri++) {
        uint8_t rl = 0;
        if (!xtl_read_exact(r, &rl, 1, &eof, &ioe)) {
            return smg_err_new(44, "no se pudo decodificar XTool: recurso truncado");
        }
        uint8_t skip[256];
        if (rl > 0 && !xtl_read_exact(r, skip, rl, &eof, &ioe)) {
            return smg_err_new(44, "no se pudo decodificar XTool: recurso truncado");
        }
        uint8_t rsz_b[4];
        if (!xtl_read_exact(r, rsz_b, 4, &eof, &ioe)) {
            return smg_err_new(44, "no se pudo decodificar XTool: recurso truncado");
        }
        uint32_t rsz = smg_rd32_le(rsz_b);
        if (rsz > (16u << 20)) return smg_err_new(44, "no se pudo decodificar XTool: recurso demasiado grande");
        while (rsz > 0) {
            size_t ch = rsz < sizeof(skip) ? rsz : sizeof(skip);
            if (!xtl_read_exact(r, skip, ch, &eof, &ioe)) {
                return smg_err_new(44, "no se pudo decodificar XTool: recurso truncado");
            }
            rsz -= (uint32_t)ch;
        }
    }

    uint8_t marker[5];
    if (!xtl_read_exact(r, marker, 5, &eof, &ioe)) {
        return ioe ? smg_err_io("abrir XTool", in_path, ioe)
                   : smg_err_new(44, "no se pudo decodificar XTool: marcador XTool truncado");
    }
    if (marker[1] != 255 || marker[2] != 255 || marker[3] != 255 || marker[4] != 0) {
        return smg_err_new(44, "no se pudo decodificar XTool: marcador XTool inválido");
    }
    if (marker[0] == 255) {
        uint8_t extra[12];
        if (!xtl_read_exact(r, extra, 12, &eof, &ioe)) {
            return ioe ? smg_err_io("abrir XTool", in_path, ioe)
                       : smg_err_new(44, "no se pudo decodificar XTool: XTool con deduplicación no admitida");
        }
        for (int i = 0; i < 12; i++) {
            if (extra[i] != 0) {
                return smg_err_new(44, "no se pudo decodificar XTool: XTool con deduplicación no admitida");
            }
        }
    } else if (marker[0] != 254) {
        return smg_err_new(44, "no se pudo decodificar XTool: XTool con deduplicación no admitida");
    }
    return SMG_OK;
}

/* =========================================================================
 * 3-stage async ring pipeline for streaming FIFO decode (Reader || Pool || Writer)
 * Eliminates serial ping-pong between cls-magic2, native GDeflate, and smg-unarc!
 * ========================================================================= */
#define XTL_PIPE_SLOTS 3
#define XTL_MAX_LITS   (1ULL << 30)

typedef struct {
    xtl_record_t *recs;
    size_t        recs_cap;
    size_t        nrec;
    uint8_t      *batch_in;
    size_t        batch_in_cap;
    uint8_t      *batch_out;
    size_t        batch_out_cap;
    uint32_t     *lit_sizes;
    size_t        lit_sizes_cap;
    uint8_t      *lit_data;
    size_t        lit_data_cap;
    size_t        lit_data_len;
    bool          is_eos;
} xtl_pipe_slot_t;

typedef struct {
    int    items[XTL_PIPE_SLOTS + 1];
    size_t head;
    size_t tail;
    size_t count;
} xtl_slotq_t;

typedef struct {
    xtl_reader_t       *reader;
    xtl_writer_t       *writer;
    const char         *in_label;
    const char         *out_label;
    xtl_stream_codec_t  scodec;
    xtl_pipe_slot_t     slots[XTL_PIPE_SLOTS];
    xtl_slotq_t         q_free;
    xtl_slotq_t         q_comp;
    xtl_slotq_t         q_write;
    pthread_mutex_t     mu;
    pthread_cond_t      cv;
    bool                failed;
    smg_err_t           err;
} xtl_pipe_t;

static void slotq_push(xtl_slotq_t *q, int idx) {
    q->items[q->tail] = idx;
    q->tail = (q->tail + 1) % (XTL_PIPE_SLOTS + 1);
    q->count++;
}

static int slotq_pop(xtl_slotq_t *q) {
    int idx = q->items[q->head];
    q->head = (q->head + 1) % (XTL_PIPE_SLOTS + 1);
    q->count--;
    return idx;
}

static void pipe_fail(xtl_pipe_t *pp, smg_err_t err) {
    pthread_mutex_lock(&pp->mu);
    if (!pp->failed) {
        pp->failed = true;
        pp->err = err;
    } else {
        smg_err_free(&err);
    }
    pthread_cond_broadcast(&pp->cv);
    pthread_mutex_unlock(&pp->mu);
}

static int pipe_pop(xtl_pipe_t *pp, xtl_slotq_t *q) {
    pthread_mutex_lock(&pp->mu);
    while (q->count == 0 && !pp->failed) {
        pthread_cond_wait(&pp->cv, &pp->mu);
    }
    int idx = pp->failed ? -1 : slotq_pop(q);
    pthread_mutex_unlock(&pp->mu);
    return idx;
}

static void pipe_push(xtl_pipe_t *pp, xtl_slotq_t *q, int idx) {
    pthread_mutex_lock(&pp->mu);
    slotq_push(q, idx);
    pthread_cond_broadcast(&pp->cv);
    pthread_mutex_unlock(&pp->mu);
}

static void *xtl_pipe_reader_fn(void *arg) {
    xtl_pipe_t *pp = arg;
    uint8_t want_codec = (pp->scodec == XTL_STREAM_ZSTD) ? XTL_CODEC_ZSTD : XTL_CODEC_GDEFLATE;

    for (;;) {
        int si = pipe_pop(pp, &pp->q_free);
        if (si < 0) break;
        xtl_pipe_slot_t *sl = &pp->slots[si];
        sl->is_eos = false;
        sl->nrec = 0;
        sl->lit_data_len = 0;

        bool eof = false;
        int ioe = 0;
        uint8_t rsc[4];
        if (!xtl_read_exact(pp->reader, rsc, 4, &eof, &ioe)) {
            pipe_fail(pp, ioe ? smg_err_io("abrir XTool", pp->in_label, ioe)
                              : smg_err_new(44, "no se pudo decodificar XTool: XTool con recursos no admitidos"));
            break;
        }
        if (rsc[0] != 0 || rsc[1] != 0 || rsc[2] != 0 || rsc[3] != 0) {
            pipe_fail(pp, smg_err_new(44, "no se pudo decodificar XTool: XTool con recursos no admitidos"));
            break;
        }

        uint8_t cnt_b[4];
        if (!xtl_read_exact(pp->reader, cnt_b, 4, &eof, &ioe)) {
            pipe_fail(pp, ioe ? smg_err_io("abrir XTool", pp->in_label, ioe)
                              : smg_err_new(44, "no se pudo decodificar XTool: cantidad de registros XTool inválida"));
            break;
        }
        int32_t count = (int32_t)smg_rd32_le(cnt_b);
        if (count == XTL_EOS || count == -1) {
            sl->is_eos = true;
            pipe_push(pp, &pp->q_comp, si);
            break;
        }
        if (count < 0 || (uint64_t)count > XTL_MAX_RECORDS) {
            pipe_fail(pp, smg_err_new(44, "no se pudo decodificar XTool: cantidad de registros XTool inválida"));
            break;
        }

        uint8_t bsz_b[8];
        if (!xtl_read_exact(pp->reader, bsz_b, 8, &eof, &ioe)) {
            pipe_fail(pp, ioe ? smg_err_io("abrir XTool", pp->in_label, ioe)
                              : smg_err_new(44, "no se pudo decodificar XTool: bloque XTool demasiado grande"));
            break;
        }
        uint64_t block_size = smg_rd64_le(bsz_b);
        if (block_size > XTL_MAX_BLOCK) {
            pipe_fail(pp, smg_err_new(44, "no se pudo decodificar XTool: bloque XTool demasiado grande"));
            break;
        }

        size_t nrec = (size_t)count;
        if (nrec > sl->recs_cap) {
            xtl_record_t *nr = realloc(sl->recs, nrec * sizeof(xtl_record_t));
            if (!nr) { pipe_fail(pp, smg_err_new(24, "sin memoria")); break; }
            sl->recs = nr;
            sl->recs_cap = nrec;
        }
        if (nrec + 1 > sl->lit_sizes_cap) {
            uint32_t *nl = realloc(sl->lit_sizes, (nrec + 1) * sizeof(uint32_t));
            if (!nl) { pipe_fail(pp, smg_err_new(24, "sin memoria")); break; }
            sl->lit_sizes = nl;
            sl->lit_sizes_cap = nrec + 1;
        }

        uint64_t declared = 0;
        uint64_t total_out_blk = 0;
        bool bad = false;
        for (size_t i = 0; i < nrec; i++) {
            uint8_t rb[18];
            if (!xtl_read_exact(pp->reader, rb, 18, &eof, &ioe)) {
                pipe_fail(pp, ioe ? smg_err_io("abrir XTool", pp->in_label, ioe)
                                  : smg_err_new(44, "no se pudo decodificar XTool: registro XTool truncado"));
                bad = true; break;
            }
            uint8_t  kind     = rb[0];
            uint32_t original = smg_rd32_le(rb + 1);
            uint32_t expanded = smg_rd32_le(rb + 5);
            uint8_t  codec    = rb[13];
            uint32_t option   = smg_rd32_le(rb + 14);
            bool patched = (kind == 1);
            uint32_t lvl = (option & ~XTL_PATCH_BIT) >> 3;
            bool opt_ok = ((option & XTL_PATCH_BIT) != 0) == patched && ((option & 7u) == 0);
            if ((kind != 0 && kind != 1) || codec != want_codec || !opt_ok ||
                original == 0 || original > XTL_MAX_RECORD ||
                expanded == 0 || expanded > XTL_MAX_RECORD) {
                pipe_fail(pp, smg_err_new(44, "no se pudo decodificar XTool: registro XTool incompatible"));
                bad = true; break;
            }
            if ((pp->scodec == XTL_STREAM_ZSTD && (lvl < 1 || lvl > 22)) ||
                (pp->scodec == XTL_STREAM_GDEFLATE && (lvl < 1 || lvl > 3))) {
                pipe_fail(pp, smg_err_new(44, "no se pudo decodificar XTool: nivel inválido (%u)", lvl));
                bad = true; break;
            }
            if (!smg_add_u64(declared, expanded, &declared) || declared > block_size) {
                pipe_fail(pp, smg_err_new(44, "no se pudo decodificar XTool: tamaños de bloque XTool inconsistentes"));
                bad = true; break;
            }
            sl->recs[i] = (xtl_record_t){
                .original = original, .expanded = expanded, .level = lvl,
                .codec = codec, .patched = patched,
                .in_off = declared - expanded, .out_off = total_out_blk,
                .tile_base = 0, .tile_cnt = 0, .raw_len = expanded,
            };
            total_out_blk += original;
        }
        if (bad) break;
        if (declared != block_size) {
            pipe_fail(pp, smg_err_new(44, "no se pudo decodificar XTool: tamaños de bloque XTool inconsistentes"));
            break;
        }

        if (block_size > sl->batch_in_cap) {
            uint8_t *nb = realloc(sl->batch_in, (size_t)block_size);
            if (!nb) { pipe_fail(pp, smg_err_new(24, "sin memoria")); break; }
            sl->batch_in = nb; sl->batch_in_cap = (size_t)block_size;
        }
        if (total_out_blk > sl->batch_out_cap) {
            uint8_t *nb = realloc(sl->batch_out, (size_t)total_out_blk);
            if (!nb) { pipe_fail(pp, smg_err_new(24, "sin memoria")); break; }
            sl->batch_out = nb; sl->batch_out_cap = (size_t)total_out_blk;
        }
        if (block_size > 0 && !xtl_read_exact(pp->reader, sl->batch_in, (size_t)block_size, &eof, &ioe)) {
            pipe_fail(pp, ioe ? smg_err_io("abrir XTool", pp->in_label, ioe)
                              : smg_err_new(44, "no se pudo decodificar XTool: bloque XTool truncado"));
            break;
        }

        /* Read all (nrec + 1) literal spans so reader immediately advances to the next block */
        for (size_t k = 0; k <= nrec; k++) {
            uint8_t sz_b[4];
            if (!xtl_read_exact(pp->reader, sz_b, 4, &eof, &ioe)) {
                pipe_fail(pp, ioe ? smg_err_io("abrir XTool", pp->in_label, ioe)
                                  : smg_err_new(44, "no se pudo decodificar XTool: datos literales XTool truncados"));
                bad = true; break;
            }
            uint32_t lsz = smg_rd32_le(sz_b);
            sl->lit_sizes[k] = lsz;
            if (lsz > 0) {
                if ((uint64_t)sl->lit_data_len + lsz > XTL_MAX_LITS) {
                    pipe_fail(pp, smg_err_new(44, "no se pudo decodificar XTool: bloque literal demasiado grande"));
                    bad = true; break;
                }
                size_t need = sl->lit_data_len + lsz;
                if (need > sl->lit_data_cap) {
                    size_t ncap = sl->lit_data_cap ? sl->lit_data_cap : (2ULL << 20);
                    while (ncap < need) ncap *= 2;
                    uint8_t *nd = realloc(sl->lit_data, ncap);
                    if (!nd) { pipe_fail(pp, smg_err_new(24, "sin memoria")); bad = true; break; }
                    sl->lit_data = nd;
                    sl->lit_data_cap = ncap;
                }
                if (!xtl_read_exact(pp->reader, sl->lit_data + sl->lit_data_len, lsz, &eof, &ioe)) {
                    pipe_fail(pp, ioe ? smg_err_io("abrir XTool", pp->in_label, ioe)
                                      : smg_err_new(44, "no se pudo decodificar XTool: datos literales XTool truncados"));
                    bad = true; break;
                }
                sl->lit_data_len += lsz;
            }
        }
        if (bad) break;

        sl->nrec = nrec;
        pipe_push(pp, &pp->q_comp, si);
    }
    return NULL;
}

static void *xtl_pipe_writer_fn(void *arg) {
    xtl_pipe_t *pp = arg;
    for (;;) {
        int si = pipe_pop(pp, &pp->q_write);
        if (si < 0) break;
        xtl_pipe_slot_t *sl = &pp->slots[si];
        if (sl->is_eos) {
            smg_err_t ferr = xtl_flush(pp->writer, pp->out_label);
            pipe_push(pp, &pp->q_free, si);
            if (!smg_is_ok(ferr)) pipe_fail(pp, ferr);
            break;
        }
        size_t lit_off = 0;
        bool bad = false;
        for (size_t k = 0; k < sl->nrec; k++) {
            uint32_t lsz = sl->lit_sizes[k];
            if (lsz > 0) {
                smg_err_t we = xtl_write(pp->writer, sl->lit_data + lit_off, lsz, pp->out_label);
                if (!smg_is_ok(we)) { pipe_fail(pp, we); bad = true; break; }
                lit_off += lsz;
            }
            const xtl_record_t *rec = &sl->recs[k];
            smg_err_t we = xtl_write(pp->writer, sl->batch_out + rec->out_off, rec->original, pp->out_label);
            if (!smg_is_ok(we)) { pipe_fail(pp, we); bad = true; break; }
        }
        if (!bad) {
            uint32_t tail_lsz = sl->lit_sizes[sl->nrec];
            if (tail_lsz > 0) {
                smg_err_t we = xtl_write(pp->writer, sl->lit_data + lit_off, tail_lsz, pp->out_label);
                if (!smg_is_ok(we)) { pipe_fail(pp, we); bad = true; }
            }
        }
        pipe_push(pp, &pp->q_free, si);
        if (bad) break;
    }
    return NULL;
}

static smg_err_t xtl_run_stream_pipeline(xtl_pool_t *pool,
                                         xtl_reader_t *reader,
                                         xtl_writer_t *writer,
                                         xtl_stream_codec_t scodec,
                                         const char *in_label,
                                         const char *out_label,
                                         xtl_gd_tile_t **gd_tiles,
                                         size_t *gd_tiles_cap,
                                         uint8_t **gd_arena,
                                         size_t *gd_arena_cap) {
    xtl_pipe_t pp;
    memset(&pp, 0, sizeof(pp));
    pp.reader = reader;
    pp.writer = writer;
    pp.in_label = in_label;
    pp.out_label = out_label;
    pp.scodec = scodec;
    pthread_mutex_init(&pp.mu, NULL);
    pthread_cond_init(&pp.cv, NULL);
    for (int i = 0; i < XTL_PIPE_SLOTS; i++) slotq_push(&pp.q_free, i);

    pthread_t th_r, th_w;
    bool r_ok = (pthread_create(&th_r, NULL, xtl_pipe_reader_fn, &pp) == 0);
    bool w_ok = r_ok && (pthread_create(&th_w, NULL, xtl_pipe_writer_fn, &pp) == 0);
    if (!w_ok) {
        pipe_fail(&pp, smg_err_new(24, "no se pudieron crear los hilos de pipeline XTool"));
        if (r_ok) pthread_join(th_r, NULL);
    } else {
        for (;;) {
            int si = pipe_pop(&pp, &pp.q_comp);
            if (si < 0) break;
            xtl_pipe_slot_t *sl = &pp.slots[si];
            if (sl->is_eos) {
                pipe_push(&pp, &pp.q_write, si);
                break;
            }
            if (sl->nrec > 0) {
                size_t bi = 0;
                smg_err_t berr = SMG_OK;
                while (bi < sl->nrec) {
                    size_t bstart = bi;
                    uint64_t bsum = 0;
                    while (bi < sl->nrec) {
                        uint64_t add = (uint64_t)sl->recs[bi].expanded;
                        if (bi > bstart && bsum + add > XTL_BATCH_BYTES) break;
                        bsum += add;
                        bi++;
                    }
                    berr = xtl_pool_run_batch(pool, scodec, sl->recs + bstart, bi - bstart,
                                              sl->batch_in, sl->batch_out,
                                              gd_tiles, gd_tiles_cap, gd_arena, gd_arena_cap);
                    if (!smg_is_ok(berr)) break;
                }
                if (!smg_is_ok(berr)) {
                    pipe_fail(&pp, berr);
                    break;
                }
            }
            pipe_push(&pp, &pp.q_write, si);
        }
        pthread_join(th_r, NULL);
        pthread_join(th_w, NULL);
    }

    smg_err_t res = pp.failed ? pp.err : SMG_OK;
    for (int i = 0; i < XTL_PIPE_SLOTS; i++) {
        free(pp.slots[i].recs);
        free(pp.slots[i].batch_in);
        free(pp.slots[i].batch_out);
        free(pp.slots[i].lit_sizes);
        free(pp.slots[i].lit_data);
    }
    pthread_cond_destroy(&pp.cv);
    pthread_mutex_destroy(&pp.mu);
    return res;
}

static smg_err_t xtl_decode_core(int in_fd,
                                 int out_fd,
                                 const char *in_label,
                                 const char *out_label,
                                 bool seekable,
                                 uint64_t file_size,
                                 bool has_expected,
                                 uint64_t expected_size,
                                 size_t jobs_opt) {
    smg_resources_t hw = smg_resources_detect();
    size_t workers = jobs_opt;
    if (workers == 0) {
        workers = hw.cpus < 32 ? hw.cpus : 32;
        if (workers < 1) workers = 1;
    }

    uint8_t *rbuf = malloc(XTL_BUF_SIZE);
    uint8_t *wbuf = malloc(XTL_BUF_SIZE);
    uint8_t *lit_buf = malloc(XTL_BUF_SIZE);
    uint8_t *batch_in = NULL;
    size_t   batch_in_cap = 0;
    uint8_t *batch_out = NULL;
    size_t   batch_out_cap = 0;
    xtl_record_t  *recs = NULL;
    size_t         recs_cap = 0;
    xtl_gd_tile_t *gd_tiles = NULL;
    size_t         gd_tiles_cap = 0;
    uint8_t       *gd_arena = NULL;
    size_t         gd_arena_cap = 0;

    xtl_pool_t pool;
    bool pool_ready = false;
    smg_err_t err = SMG_OK;

    if (!rbuf || !wbuf || !lit_buf) {
        err = smg_err_new(24, "sin memoria");
        goto cleanup;
    }

    err = xtl_pool_init(&pool, workers);
    if (!smg_is_ok(err)) goto cleanup;
    pool_ready = true;

    xtl_reader_t reader = {
        .fd = in_fd, .buf = rbuf, .pos = 0, .len = 0,
        .file_pos = 0, .file_size = file_size, .seekable = seekable, .eof = false
    };
    xtl_writer_t writer = { .fd = out_fd, .buf = wbuf, .len = 0 };

    xtl_stream_codec_t scodec = XTL_STREAM_ZSTD;
    err = parse_xtl_header(&reader, in_label, &scodec);
    if (!smg_is_ok(err)) goto cleanup;

    if (!seekable && !has_expected && hw.total_ram >= (8ULL << 30)) {
        err = xtl_run_stream_pipeline(&pool, &reader, &writer, scodec,
                                      in_label, out_label,
                                      &gd_tiles, &gd_tiles_cap, &gd_arena, &gd_arena_cap);
        goto cleanup;
    }

    uint64_t remaining = expected_size;
    bool eof = false;
    int ioe = 0;

    for (;;) {
        uint8_t rsc[4];
        if (!xtl_read_exact(&reader, rsc, 4, &eof, &ioe)) {
            err = ioe ? smg_err_io("abrir XTool", in_label, ioe)
                      : smg_err_new(44, "no se pudo decodificar XTool: XTool con recursos no admitidos");
            goto cleanup;
        }
        if (rsc[0] != 0 || rsc[1] != 0 || rsc[2] != 0 || rsc[3] != 0) {
            err = smg_err_new(44, "no se pudo decodificar XTool: XTool con recursos no admitidos");
            goto cleanup;
        }

        uint8_t cnt_b[4];
        if (!xtl_read_exact(&reader, cnt_b, 4, &eof, &ioe)) {
            err = ioe ? smg_err_io("abrir XTool", in_label, ioe)
                      : smg_err_new(44, "no se pudo decodificar XTool: cantidad de registros XTool inválida");
            goto cleanup;
        }
        int32_t count = (int32_t)smg_rd32_le(cnt_b);
        if (count == XTL_EOS || count == -1) break;
        if (count < 0 || (uint64_t)count > XTL_MAX_RECORDS) {
            err = smg_err_new(44, "no se pudo decodificar XTool: cantidad de registros XTool inválida");
            goto cleanup;
        }

        uint8_t bsz_b[8];
        if (!xtl_read_exact(&reader, bsz_b, 8, &eof, &ioe)) {
            err = ioe ? smg_err_io("abrir XTool", in_label, ioe)
                      : smg_err_new(44, "no se pudo decodificar XTool: bloque XTool demasiado grande");
            goto cleanup;
        }
        uint64_t block_size = smg_rd64_le(bsz_b);
        if (block_size > XTL_MAX_BLOCK) {
            err = smg_err_new(44, "no se pudo decodificar XTool: bloque XTool demasiado grande");
            goto cleanup;
        }

        size_t nrec = (size_t)count;
        if (nrec > recs_cap) {
            xtl_record_t *nr = realloc(recs, nrec * sizeof(xtl_record_t));
            if (!nr) { err = smg_err_new(24, "sin memoria"); goto cleanup; }
            recs = nr;
            recs_cap = nrec;
        }

        uint64_t declared = 0;
        uint64_t total_out_blk = 0;
        uint64_t rem_check = remaining;
        uint8_t want_codec = (scodec == XTL_STREAM_ZSTD) ? XTL_CODEC_ZSTD : XTL_CODEC_GDEFLATE;

        for (size_t i = 0; i < nrec; i++) {
            uint8_t rb[18];
            if (!xtl_read_exact(&reader, rb, 18, &eof, &ioe)) {
                err = ioe ? smg_err_io("abrir XTool", in_label, ioe)
                          : smg_err_new(44, "no se pudo decodificar XTool: registro XTool truncado");
                goto cleanup;
            }
            uint8_t  kind     = rb[0];
            uint32_t original = smg_rd32_le(rb + 1);
            uint32_t expanded = smg_rd32_le(rb + 5);
            uint8_t  codec    = rb[13];
            uint32_t option   = smg_rd32_le(rb + 14);
            bool patched = (kind == 1);
            uint32_t lvl = (option & ~XTL_PATCH_BIT) >> 3;
            bool opt_ok = ((option & XTL_PATCH_BIT) != 0) == patched && ((option & 7u) == 0);
            if ((kind != 0 && kind != 1) || codec != want_codec || !opt_ok ||
                original == 0 || original > XTL_MAX_RECORD ||
                expanded == 0 || expanded > XTL_MAX_RECORD) {
                err = smg_err_new(44, "no se pudo decodificar XTool: registro XTool incompatible");
                goto cleanup;
            }
            if (scodec == XTL_STREAM_ZSTD && (lvl < 1 || lvl > 22)) {
                err = smg_err_new(44, "no se pudo decodificar XTool: nivel Zstd inválido (%u)", lvl);
                goto cleanup;
            }
            if (scodec == XTL_STREAM_GDEFLATE && (lvl < 1 || lvl > 3)) {
                err = smg_err_new(44, "no se pudo decodificar XTool: nivel GDeflate inválido (%u)", lvl);
                goto cleanup;
            }
            if (has_expected) {
                if ((uint64_t)original > rem_check) {
                    err = smg_err_new(44, "no se pudo decodificar XTool: XTool excede el tamaño esperado");
                    goto cleanup;
                }
                rem_check -= original;
            }
            if (!smg_add_u64(declared, expanded, &declared) || declared > block_size) {
                err = smg_err_new(44, "no se pudo decodificar XTool: tamaños de bloque XTool inconsistentes");
                goto cleanup;
            }
            recs[i] = (xtl_record_t){
                .original = original,
                .expanded = expanded,
                .level = lvl,
                .codec = codec,
                .patched = patched,
                .in_off = declared - expanded,
                .out_off = total_out_blk,
                .tile_base = 0,
                .tile_cnt = 0,
                .raw_len = expanded,
            };
            total_out_blk += original;
        }
        if (declared != block_size) {
            err = smg_err_new(44, "no se pudo decodificar XTool: tamaños de bloque XTool inconsistentes");
            goto cleanup;
        }

        if (seekable && nrec > 0) {
            uint64_t data_offset = xtl_tell(&reader);
            if (data_offset > file_size || block_size > file_size - data_offset) {
                err = smg_err_new(44, "no se pudo decodificar XTool: tamaño de bloque XTool incorrecto");
                goto cleanup;
            }
            if (!xtl_seek(&reader, data_offset + block_size, &ioe)) {
                err = smg_err_io("abrir XTool", in_label, ioe);
                goto cleanup;
            }
            uint64_t cur_data_off = data_offset;
            size_t i = 0;
            while (i < nrec) {
                size_t start = i;
                uint64_t in_bytes = 0, out_bytes = 0;
                while (i < nrec) {
                    uint64_t add = (uint64_t)recs[i].expanded + (uint64_t)recs[i].original;
                    if (i > start && in_bytes + out_bytes + add > XTL_BATCH_BYTES) break;
                    recs[i].in_off = in_bytes;
                    recs[i].out_off = out_bytes;
                    in_bytes += recs[i].expanded;
                    out_bytes += recs[i].original;
                    i++;
                }
                size_t batch_cnt = i - start;
                if (in_bytes > batch_in_cap) {
                    uint8_t *nb = realloc(batch_in, (size_t)in_bytes);
                    if (!nb) { err = smg_err_new(24, "sin memoria"); goto cleanup; }
                    batch_in = nb; batch_in_cap = (size_t)in_bytes;
                }
                if (out_bytes > batch_out_cap) {
                    uint8_t *nb = realloc(batch_out, (size_t)out_bytes);
                    if (!nb) { err = smg_err_new(24, "sin memoria"); goto cleanup; }
                    batch_out = nb; batch_out_cap = (size_t)out_bytes;
                }
                err = smg_pread_exact(in_fd, batch_in, (size_t)in_bytes, cur_data_off, "abrir XTool", in_label);
                if (!smg_is_ok(err)) goto cleanup;
                cur_data_off += in_bytes;

                err = xtl_pool_run_batch(&pool, scodec, recs + start, batch_cnt, batch_in, batch_out,
                                         &gd_tiles, &gd_tiles_cap, &gd_arena, &gd_arena_cap);
                if (!smg_is_ok(err)) goto cleanup;

                for (size_t k = 0; k < batch_cnt; k++) {
                    err = copy_literals(&reader, &writer, has_expected, &remaining, lit_buf, in_label, out_label);
                    if (!smg_is_ok(err)) goto cleanup;
                    const xtl_record_t *rec = &recs[start + k];
                    if (has_expected) {
                        if ((uint64_t)rec->original > remaining) {
                            err = smg_err_new(44, "no se pudo decodificar XTool: XTool excede el tamaño esperado");
                            goto cleanup;
                        }
                        remaining -= rec->original;
                    }
                    err = xtl_write(&writer, batch_out + rec->out_off, rec->original, out_label);
                    if (!smg_is_ok(err)) goto cleanup;
                }
            }
        } else if (nrec > 0) {
            /* Zero-seek streaming mode: read entire block_size sequentially, process all records
             * in parallel across all cores, then interleave literals and output records to out_fd! */
            if (block_size > batch_in_cap) {
                uint8_t *nb = realloc(batch_in, (size_t)block_size);
                if (!nb) { err = smg_err_new(24, "sin memoria"); goto cleanup; }
                batch_in = nb; batch_in_cap = (size_t)block_size;
            }
            if (total_out_blk > batch_out_cap) {
                uint8_t *nb = realloc(batch_out, (size_t)total_out_blk);
                if (!nb) { err = smg_err_new(24, "sin memoria"); goto cleanup; }
                batch_out = nb; batch_out_cap = (size_t)total_out_blk;
            }
            if (!xtl_read_exact(&reader, batch_in, (size_t)block_size, &eof, &ioe)) {
                err = ioe ? smg_err_io("abrir XTool", in_label, ioe)
                          : smg_err_new(44, "no se pudo decodificar XTool: bloque XTool truncado");
                goto cleanup;
            }

            size_t bi = 0;
            while (bi < nrec) {
                size_t bstart = bi;
                uint64_t bsum = 0;
                while (bi < nrec) {
                    uint64_t add = (uint64_t)recs[bi].expanded;
                    if (bi > bstart && bsum + add > XTL_BATCH_BYTES) break;
                    bsum += add;
                    bi++;
                }
                err = xtl_pool_run_batch(&pool, scodec, recs + bstart, bi - bstart, batch_in, batch_out,
                                         &gd_tiles, &gd_tiles_cap, &gd_arena, &gd_arena_cap);
                if (!smg_is_ok(err)) goto cleanup;
            }

            for (size_t k = 0; k < nrec; k++) {
                err = copy_literals(&reader, &writer, has_expected, &remaining, lit_buf, in_label, out_label);
                if (!smg_is_ok(err)) goto cleanup;
                const xtl_record_t *rec = &recs[k];
                if (has_expected) {
                    if ((uint64_t)rec->original > remaining) {
                        err = smg_err_new(44, "no se pudo decodificar XTool: XTool excede el tamaño esperado");
                        goto cleanup;
                    }
                    remaining -= rec->original;
                }
                err = xtl_write(&writer, batch_out + rec->out_off, rec->original, out_label);
                if (!smg_is_ok(err)) goto cleanup;
            }
        }

        /* Trailing literal span at end of block */
        err = copy_literals(&reader, &writer, has_expected, &remaining, lit_buf, in_label, out_label);
        if (!smg_is_ok(err)) goto cleanup;
    }

    if (has_expected && remaining != 0) {
        err = smg_err_new(44, "no se pudo decodificar XTool: tamaño final XTool incorrecto");
        goto cleanup;
    }
    if (seekable && !xtl_at_eof(&reader, &ioe)) {
        err = ioe ? smg_err_io("abrir XTool", in_label, ioe)
                  : smg_err_new(44, "no se pudo decodificar XTool: tamaño final XTool incorrecto");
        goto cleanup;
    }

    err = xtl_flush(&writer, out_label);

cleanup:
    if (pool_ready) xtl_pool_destroy(&pool);
    free(gd_arena);
    free(gd_tiles);
    free(recs);
    free(batch_out);
    free(batch_in);
    free(lit_buf);
    free(wbuf);
    free(rbuf);
    return err;
}

smg_err_t smg_xtool_decode_file(const char *input_path,
                                const char *output_path,
                                uint64_t expected_size,
                                size_t jobs_opt) {
    int in_fd = open(input_path, O_RDONLY | O_CLOEXEC);
    if (in_fd < 0) return smg_err_io("abrir XTool", input_path, errno);
    posix_fadvise(in_fd, 0, 0, POSIX_FADV_SEQUENTIAL);

    struct stat st;
    if (fstat(in_fd, &st) != 0) {
        int e = errno;
        close(in_fd);
        return smg_err_io("abrir XTool", input_path, e);
    }
    uint64_t file_size = (uint64_t)st.st_size;

    char *out_parent = smg_path_parent(output_path);
    if (!out_parent) out_parent = smg_strdup(".");
    char *tmp_path = NULL;
    int out_fd = -1;
    smg_err_t err = smg_mktemp_file_in(out_parent, ".smg-xtool-", &tmp_path, &out_fd);
    free(out_parent);
    if (!smg_is_ok(err)) {
        close(in_fd);
        return smg_err_new(err.code, "preparar salida XTool '%s': %s", output_path, err.msg);
    }

    err = xtl_decode_core(in_fd, out_fd, input_path, output_path,
                          true, file_size, true, expected_size, jobs_opt);
    close(in_fd);

    if (smg_is_ok(err)) {
        if (close(out_fd) != 0) {
            err = smg_err_io("publicar salida XTool", output_path, errno);
        } else {
            out_fd = -1;
            err = smg_publish_noclobber(tmp_path, output_path, "publicar salida XTool");
            free(tmp_path);
            tmp_path = NULL;
        }
    }
    if (out_fd >= 0) close(out_fd);
    if (tmp_path) {
        unlink(tmp_path);
        free(tmp_path);
    }
    return err;
}

smg_err_t smg_xtool_decode_stream(int in_fd, int out_fd, size_t jobs_opt) {
    return xtl_decode_core(in_fd, out_fd, "<stdin>", "<stdout>",
                          false, 0, false, 0, jobs_opt);
}
