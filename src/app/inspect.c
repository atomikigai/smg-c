/* SPDX-License-Identifier: GPL-3.0-only */
/* High-performance PE/Inno/FitGirl inspector:
 * - mmap + AVX2 smg_memmem for 64 MiB PE/Inno marker scanning (zero heap copy!)
 * - AVX2 8-way multi-buffer MD5 + LPT pthreads pool for FitGirl .bin verification!
 */
#include "app/inspect.h"
#include "common/smg_crypto.h"
#include "common/smg_fs.h"
#include "common/smg_json.h"
#include "common/smg_sys.h"
#include "inno/pe.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#define INSPECT_PE_CAP (64ULL << 20)
#define MD5_BUF_SIZE   (256ULL << 10)

void smg_inspect_report_free(smg_inspect_report_t *r) {
    if (!r) return;
    free(r->installer);
    free(r->version);
    free(r->mode);
    smg_strvec_free(&r->arguments);
    for (size_t i = 0; i < r->bin_count; i++) {
        free(r->bins[i].name);
        free(r->bins[i].status);
    }
    free(r->bins);
    memset(r, 0, sizeof(*r));
}

static bool detect_inno_mmap(const char *setup_path, char **out_version, smg_err_t *err) {
    *out_version = NULL;
    int fd = open(setup_path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        *err = smg_err_io("abrir instalador", setup_path, errno);
        return false;
    }
    struct stat st;
    if (fstat(fd, &st) != 0) {
        int e = errno;
        close(fd);
        *err = smg_err_io("medir instalador", setup_path, e);
        return false;
    }
    if (st.st_size < 64) {
        close(fd);
        return false;
    }
    size_t map_len = (uint64_t)st.st_size > INSPECT_PE_CAP ? (size_t)INSPECT_PE_CAP : (size_t)st.st_size;
    void *mapped = mmap(NULL, map_len, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (mapped == MAP_FAILED) {
        *err = smg_err_io("mapear instalador", setup_path, errno);
        return false;
    }

    const uint8_t *buf = mapped;
    bool is_inno = false;
    if (smg_pe_is_valid_header(buf, map_len)) {
        static const uint8_t marker[] = "Inno Setup Setup Data (";
        const size_t mlen = sizeof(marker) - 1;
        const uint8_t *hit = smg_memmem(buf, map_len, marker, mlen);
        if (hit) {
            const uint8_t *vstart = hit + mlen;
            size_t rem = map_len - (size_t)(vstart - buf);
            const uint8_t *nul = memchr(vstart, 0, rem < 64 ? rem : 64);
            size_t slen = nul ? (size_t)(nul - vstart) : (rem < 64 ? rem : 64);
            const uint8_t *rp = memchr(vstart, ')', slen);
            if (rp) {
                size_t num_len = (size_t)(rp - vstart);
                bool digits_ok = num_len > 0;
                for (size_t i = 0; i < num_len; i++) {
                    if (!isdigit(vstart[i]) && vstart[i] != '.') { digits_ok = false; break; }
                }
                size_t sfx_len = slen - (num_len + 1);
                const uint8_t *sfx = rp + 1;
                bool sfx_ok = (sfx_len == 0) || (sfx_len == 4 && memcmp(sfx, " (u)", 4) == 0);
                if (digits_ok && sfx_ok) {
                    is_inno = true;
                    *out_version = smg_asprintf("%.*s%.*s", (int)num_len, (const char *)vstart,
                                                (int)sfx_len, (const char *)sfx);
                }
            }
        }
    }

    munmap(mapped, map_len);
    return is_inno;
}

typedef struct {
    char    *name;
    char    *path;
    char     expected_hex[33];
    uint64_t size;
} md5_task_t;

static int cmp_task_desc(const void *a, const void *b) {
    const md5_task_t *ta = a, *tb = b;
    return (tb->size > ta->size) - (tb->size < ta->size);
}

typedef struct {
    const md5_task_t    *tasks;
    size_t               count;
    _Atomic size_t       next_idx;
    _Atomic bool         failed;
    pthread_mutex_t      mu;
    smg_err_t            first_err;
    smg_byte_progress_t *bp;
} md5_pool_t;

static void record_pool_err(md5_pool_t *p, smg_err_t err) {
    bool exp = false;
    if (atomic_compare_exchange_strong(&p->failed, &exp, true)) {
        pthread_mutex_lock(&p->mu);
        p->first_err = err;
        pthread_mutex_unlock(&p->mu);
    } else {
        smg_err_free(&err);
    }
}

static smg_err_t hash_one_bin(const md5_task_t *t, uint8_t *buf, smg_byte_progress_t *bp, _Atomic bool *failed) {
    int fd = open(t->path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return smg_err_io("abrir bin", t->path, errno);
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return smg_err_new(40, "el bin no es un archivo regular: %s", t->name);
    }
    posix_fadvise(fd, 0, 0, POSIX_FADV_SEQUENTIAL | POSIX_FADV_NOREUSE);

    smg_md5_t ctx;
    smg_md5_init(&ctx);
    uint64_t local_acc = 0;

    for (;;) {
        if (atomic_load_explicit(failed, memory_order_relaxed)) {
            close(fd);
            return SMG_OK;
        }
        ssize_t r = read(fd, buf, MD5_BUF_SIZE);
        if (r < 0) {
            if (errno == EINTR) continue;
            int e = errno;
            close(fd);
            return smg_err_io("leer bin", t->path, e);
        }
        if (r == 0) break;
        smg_md5_update(&ctx, buf, (size_t)r);
        if (bp && bp->enabled) {
            local_acc += (uint64_t)r;
            if (local_acc >= (8ULL << 20)) {
                smg_byte_progress_add(bp, local_acc, false);
                local_acc = 0;
            }
        }
    }
    if (bp && bp->enabled && local_acc > 0) {
        smg_byte_progress_add(bp, local_acc, false);
    }
    close(fd);

    uint8_t dig[16];
    char hex[33];
    smg_md5_final(&ctx, dig);
    smg_md5_hex(dig, hex);
    if (strcasecmp(hex, t->expected_hex) != 0) {
        return smg_err_new(42, "MD5 no coincide: %s; vuelve a obtener el bin", t->name);
    }
    return SMG_OK;
}

static void *md5_worker_fn(void *arg) {
    md5_pool_t *p = arg;
    uint8_t *buf = malloc(MD5_BUF_SIZE);
    if (!buf) {
        record_pool_err(p, smg_err_new(24, "sin memoria"));
        return NULL;
    }
    for (;;) {
        if (atomic_load_explicit(&p->failed, memory_order_relaxed)) break;
        size_t idx = atomic_fetch_add_explicit(&p->next_idx, 1, memory_order_relaxed);
        if (idx >= p->count) break;
        smg_err_t err = hash_one_bin(&p->tasks[idx], buf, p->bp, &p->failed);
        if (!smg_is_ok(err)) {
            record_pool_err(p, err);
            break;
        }
    }
    free(buf);
    return NULL;
}

/* AVX2 multi-buffer MD5 worker: dynamically picks 4-way XMM (2..4 lanes) or 8-way YMM (5..8 lanes) */
static smg_err_t verify_bins_avx2_slice(const md5_task_t *tasks, size_t count, smg_byte_progress_t *bp) {
    const size_t CHUNK_BLOCKS = 4096; /* 256 KiB per lane (4x fewer read() syscalls, L2-friendly) */
    const size_t CHUNK_BYTES = CHUNK_BLOCKS * 64;
    const int MAX_LANES = (count <= 4) ? 4 : 8;

    int fds[8];
    smg_md5_t ctxs[8];
    uint8_t *bufs[8];
    size_t lane_task[8];
    bool lane_active[8];

    for (int l = 0; l < 8; l++) {
        fds[l] = -1;
        bufs[l] = NULL;
        lane_active[l] = false;
    }
    for (int l = 0; l < MAX_LANES; l++) {
        bufs[l] = malloc(CHUNK_BYTES);
        if (!bufs[l]) {
            for (int k = 0; k < l; k++) free(bufs[k]);
            return smg_err_new(24, "sin memoria");
        }
    }

    size_t next_t = 0;
    smg_err_t err = SMG_OK;
    uint64_t bp_acc = 0;

    for (;;) {
        size_t active_cnt = 0;
        int active_lanes[8];
        for (int l = 0; l < MAX_LANES; l++) {
            if (!lane_active[l] && next_t < count) {
                size_t ti = next_t++;
                int fd = open(tasks[ti].path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
                if (fd < 0) { err = smg_err_io("abrir bin", tasks[ti].path, errno); break; }
                struct stat st;
                if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
                    close(fd);
                    err = smg_err_new(40, "el bin no es un archivo regular: %s", tasks[ti].name);
                    break;
                }
                posix_fadvise(fd, 0, 0, POSIX_FADV_SEQUENTIAL | POSIX_FADV_NOREUSE);
                fds[l] = fd;
                smg_md5_init(&ctxs[l]);
                lane_task[l] = ti;
                lane_active[l] = true;
            }
            if (lane_active[l]) {
                active_lanes[active_cnt++] = l;
            }
        }
        if (!smg_is_ok(err) || active_cnt == 0) break;

        size_t got[8] = { 0 };
        size_t min_blocks = CHUNK_BLOCKS;
        for (size_t ai = 0; ai < active_cnt; ai++) {
            int l = active_lanes[ai];
            size_t n = 0;
            while (n < CHUNK_BYTES) {
                ssize_t r = read(fds[l], bufs[l] + n, CHUNK_BYTES - n);
                if (r < 0) {
                    if (errno == EINTR) continue;
                    err = smg_err_io("leer bin", tasks[lane_task[l]].path, errno);
                    break;
                }
                if (r == 0) break;
                n += (size_t)r;
            }
            if (!smg_is_ok(err)) break;
            got[l] = n;
            size_t blks = n / 64;
            if (blks < min_blocks) min_blocks = blks;
        }
        if (!smg_is_ok(err)) break;

        /* Pick 8-way YMM for 5..8 active lanes, 4-way XMM for 2..4 active lanes (zero wasted lanes!) */
        if (active_cnt >= 5 && min_blocks > 0) {
            uint32_t st8[4][8];
            const uint8_t *ptrs[8];
            for (int k = 0; k < 8; k++) {
                int src_l = active_lanes[(size_t)k < active_cnt ? (size_t)k : 0];
                st8[0][k] = ctxs[src_l].state[0]; st8[1][k] = ctxs[src_l].state[1];
                st8[2][k] = ctxs[src_l].state[2]; st8[3][k] = ctxs[src_l].state[3];
                ptrs[k] = bufs[src_l];
            }
            smg_md5_8way_blocks(st8, ptrs, min_blocks);
            size_t adv = min_blocks * 64;
            for (size_t ai = 0; ai < active_cnt; ai++) {
                int l = active_lanes[ai];
                ctxs[l].state[0] = st8[0][ai]; ctxs[l].state[1] = st8[1][ai];
                ctxs[l].state[2] = st8[2][ai]; ctxs[l].state[3] = st8[3][ai];
                ctxs[l].total_len += adv;
                if (got[l] > adv) smg_md5_update(&ctxs[l], bufs[l] + adv, got[l] - adv);
                bp_acc += got[l];
            }
        } else if (active_cnt >= 2 && min_blocks > 0) {
            uint32_t st4[4][4];
            const uint8_t *ptrs[4];
            for (int k = 0; k < 4; k++) {
                int src_l = active_lanes[(size_t)k < active_cnt ? (size_t)k : 0];
                st4[0][k] = ctxs[src_l].state[0]; st4[1][k] = ctxs[src_l].state[1];
                st4[2][k] = ctxs[src_l].state[2]; st4[3][k] = ctxs[src_l].state[3];
                ptrs[k] = bufs[src_l];
            }
            smg_md5_4way_blocks(st4, ptrs, min_blocks);
            size_t adv = min_blocks * 64;
            for (size_t ai = 0; ai < active_cnt; ai++) {
                int l = active_lanes[ai];
                ctxs[l].state[0] = st4[0][ai]; ctxs[l].state[1] = st4[1][ai];
                ctxs[l].state[2] = st4[2][ai]; ctxs[l].state[3] = st4[3][ai];
                ctxs[l].total_len += adv;
                if (got[l] > adv) smg_md5_update(&ctxs[l], bufs[l] + adv, got[l] - adv);
                bp_acc += got[l];
            }
        } else {
            for (size_t ai = 0; ai < active_cnt; ai++) {
                int l = active_lanes[ai];
                if (got[l] > 0) {
                    smg_md5_update(&ctxs[l], bufs[l], got[l]);
                    bp_acc += got[l];
                }
            }
        }

        if (bp && bp->enabled && bp_acc >= (8ULL << 20)) {
            smg_byte_progress_add(bp, bp_acc, false);
            bp_acc = 0;
        }

        for (int l = 0; l < 8; l++) {
            if (lane_active[l] && got[l] < CHUNK_BYTES) {
                close(fds[l]);
                fds[l] = -1;
                lane_active[l] = false;
                uint8_t dig[16];
                char hex[33];
                smg_md5_final(&ctxs[l], dig);
                smg_md5_hex(dig, hex);
                if (strcasecmp(hex, tasks[lane_task[l]].expected_hex) != 0) {
                    err = smg_err_new(42, "MD5 no coincide: %s; vuelve a obtener el bin", tasks[lane_task[l]].name);
                    break;
                }
            }
        }
        if (!smg_is_ok(err)) break;
    }

    if (bp && bp->enabled && bp_acc > 0) {
        smg_byte_progress_add(bp, bp_acc, true);
    }
    for (int l = 0; l < 8; l++) {
        if (fds[l] >= 0) close(fds[l]);
        free(bufs[l]);
    }
    return err;
}

typedef struct {
    const md5_task_t    *tasks;
    size_t               count;
    smg_byte_progress_t *bp;
    smg_err_t            err;
} avx2_md5_thr_t;

static void *avx2_md5_thr_fn(void *arg) {
    avx2_md5_thr_t *t = arg;
    t->err = verify_bins_avx2_slice(t->tasks, t->count, t->bp);
    return NULL;
}

static smg_err_t verify_bins_parallel(md5_task_t *tasks, size_t count, smg_byte_progress_t *bp) {
    if (count == 0) return SMG_OK;
    if (count > 1) qsort(tasks, count, sizeof(*tasks), cmp_task_desc);

    smg_resources_t res = smg_resources_detect();
    const smg_cpu_caps_t *caps = smg_cpu_caps();
    /* Multi-core AVX2 multi-buffer MD5 ONLY when there are more files than CPU cores
     * (e.g. 8 files on 2 cores -> 4 files/core via 4-way XMM). When count <= cpus,
     * giving each file its own core with unrolled scalar ASM maximizes single-stream
     * IPC and avoids starving huge 40+ GiB archives behind wasted SIMD lanes. */
    if (!caps->simd_disabled && caps->avx2 && count > res.cpus && count >= 3) {
        size_t nthr = res.cpus;
        if (nthr < 1) nthr = 1;
        if (nthr > 32) nthr = 32;
        if (nthr == 1) {
            return verify_bins_avx2_slice(tasks, count, bp);
        }
        avx2_md5_thr_t jobs[32];
        pthread_t th[32];
        size_t base = count / nthr;
        size_t extra = count % nthr;
        size_t off = 0;
        for (size_t i = 0; i < nthr; i++) {
            size_t len = base + (i < extra ? 1 : 0);
            jobs[i] = (avx2_md5_thr_t){ .tasks = tasks + off, .count = len, .bp = bp, .err = SMG_OK };
            off += len;
        }
        for (size_t i = 1; i < nthr; i++) pthread_create(&th[i], NULL, avx2_md5_thr_fn, &jobs[i]);
        avx2_md5_thr_fn(&jobs[0]);
        for (size_t i = 1; i < nthr; i++) pthread_join(th[i], NULL);
        smg_err_t err = SMG_OK;
        for (size_t i = 0; i < nthr; i++) {
            if (!smg_is_ok(jobs[i].err)) {
                if (smg_is_ok(err)) err = jobs[i].err;
                else smg_err_free(&jobs[i].err);
            }
        }
        return err;
    }

    size_t workers = smg_workers_for_items(&res, count);
    md5_pool_t pool;
    memset(&pool, 0, sizeof(pool));
    pool.tasks = tasks;
    pool.count = count;
    pool.bp = bp;
    pthread_mutex_init(&pool.mu, NULL);

    if (workers <= 1) {
        md5_worker_fn(&pool);
    } else {
        pthread_t *th = calloc(workers, sizeof(pthread_t));
        if (!th) {
            pthread_mutex_destroy(&pool.mu);
            return smg_err_new(24, "sin memoria");
        }
        for (size_t i = 0; i < workers; i++) pthread_create(&th[i], NULL, md5_worker_fn, &pool);
        for (size_t i = 0; i < workers; i++) pthread_join(th[i], NULL);
        free(th);
    }
    if (bp && bp->enabled) smg_byte_progress_add(bp, 0, true);
    smg_err_t err = pool.first_err;
    pthread_mutex_destroy(&pool.mu);
    return err;
}

smg_err_t smg_inspect_collect(const char *setup_path, bool verify,
                              smg_byte_progress_t *bp_opt,
                              smg_inspect_report_t *out) {
    memset(out, 0, sizeof(*out));
    smg_err_t err = SMG_OK;
    char *version = NULL;
    bool is_inno = detect_inno_mmap(setup_path, &version, &err);
    if (!smg_is_ok(err)) { free(version); return err; }

    char *par = smg_path_parent(setup_path);
    char *root = smg_canonicalize(par ? par : ".");
    free(par);
    if (!root) {
        int e = errno;
        free(version);
        return smg_err_io("resolver carpeta del instalador", setup_path, e);
    }

    /* Collect fg-*.bin on disk (exact case) */
    smg_strvec_t disk_bins;
    smg_strvec_init(&disk_bins);
    DIR *d = opendir(root);
    if (d) {
        struct dirent *de;
        while ((de = readdir(d)) != NULL) {
            if (smg_str_starts(de->d_name, "fg-") && smg_str_ends(de->d_name, ".bin")) {
                smg_strvec_push_dup(&disk_bins, de->d_name);
            }
        }
        closedir(d);
    }
    smg_strvec_sort_dedup(&disk_bins);

    char *md5_path = smg_path_join(root, "MD5/fitgirl-bins.md5");
    bool has_manifest = smg_path_is_file(md5_path);
    bool fitgirl = disk_bins.len > 0 && has_manifest;

    out->verified = verify;
    out->installer = smg_strdup(is_inno ? "inno" : "unknown");
    out->version = version;
    out->fitgirl = fitgirl;
    out->mode = smg_strdup(is_inno ? "silent" : "interactive");
    smg_strvec_init(&out->arguments);
    if (is_inno) {
        smg_strvec_push_dup(&out->arguments, "/VERYSILENT");
        smg_strvec_push_dup(&out->arguments, "/SP-");
        smg_strvec_push_dup(&out->arguments, "/SUPPRESSMSGBOXES");
        smg_strvec_push_dup(&out->arguments, "/NORESTART");
        smg_strvec_push_dup(&out->arguments, "/DIR=<destino>");
        smg_strvec_push_dup(&out->arguments, "/LOG=<archivo>");
    }

    if (verify) {
        if (!has_manifest) {
            free(md5_path); free(root); smg_strvec_free(&disk_bins);
            smg_inspect_report_free(out);
            return smg_err_new(40, "falta MD5/fitgirl-bins.md5; proporciona el manifiesto antes de verificar");
        }
        smg_buf_t mb;
        err = smg_read_file_cap(md5_path, 4ULL << 20, &mb);
        free(md5_path);
        if (!smg_is_ok(err)) {
            free(root); smg_strvec_free(&disk_bins); smg_inspect_report_free(out);
            return err;
        }

        md5_task_t *tasks = NULL;
        size_t task_count = 0;
        uint64_t total_bytes = 0;

        const char *p = (const char *)mb.data;
        if (mb.len >= 3 && mb.data[0] == 0xEF && mb.data[1] == 0xBB && mb.data[2] == 0xBF) p += 3;

        while (*p && smg_is_ok(err)) {
            const char *nl = strchr(p, '\n');
            size_t llen = nl ? (size_t)(nl - p) : strlen(p);
            char *line = smg_strndup(p, llen);
            char *tr = smg_str_trim_dup(line);
            free(line);

            if (tr && tr[0] != '\0' && tr[0] != ';') {
                char *sp = tr;
                while (*sp && !isspace((unsigned char)*sp)) sp++;
                if (!*sp) {
                    err = smg_err_new(40, "manifiesto MD5 inválido; revisa MD5/fitgirl-bins.md5");
                } else {
                    *sp = '\0';
                    const char *hash = tr;
                    const char *rest = sp + 1;
                    while (*rest && isspace((unsigned char)*rest)) rest++;
                    while (*rest == '*') rest++;
                    char *norm = smg_strdup(rest);
                    for (char *c = norm; *c; c++) if (*c == '\\') *c = '/';
                    const char *name_s = smg_str_starts(norm, "../") ? norm + 3 : norm;

                    if (!smg_is_hex_len(hash, 32) ||
                        !smg_str_starts(name_s, "fg-") || !smg_str_ends(name_s, ".bin") ||
                        strchr(name_s, '/') || strchr(name_s, ':')) {
                        err = smg_err_new(40, "manifiesto MD5 inválido; revisa MD5/fitgirl-bins.md5");
                    } else {
                        /* Remove from disk_bins */
                        for (size_t di = 0; di < disk_bins.len; di++) {
                            if (strcmp(disk_bins.items[di], name_s) == 0) {
                                free(disk_bins.items[di]);
                                disk_bins.items[di] = disk_bins.items[--disk_bins.len];
                                break;
                            }
                        }
                        bool opt = smg_str_starts(name_s, "fg-optional-");
                        char *full = smg_path_join(root, name_s);
                        struct stat st;
                        if (stat(full, &st) != 0) {
                            if (errno == ENOENT && opt) {
                                smg_inspect_bin_t *nb = realloc(out->bins, (out->bin_count + 1) * sizeof(*nb));
                                if (nb) {
                                    out->bins = nb;
                                    out->bins[out->bin_count++] = (smg_inspect_bin_t){
                                        .name = smg_strdup(name_s),
                                        .optional = true,
                                        .status = smg_strdup("optional_missing")
                                    };
                                }
                            } else if (errno == ENOENT) {
                                err = smg_err_new(41, "falta %s; restaura el bin obligatorio", name_s);
                            } else {
                                err = smg_err_io("examinar bin", full, errno);
                            }
                        } else {
                            char *canon = smg_canonicalize(full);
                            char *cpar = canon ? smg_path_parent(canon) : NULL;
                            if (!canon || !cpar || strcmp(cpar, root) != 0 || !S_ISREG(st.st_mode)) {
                                err = smg_err_new(40, "el bin no es un archivo regular: %s", name_s);
                            } else {
                                smg_inspect_bin_t *nb = realloc(out->bins, (out->bin_count + 1) * sizeof(*nb));
                                md5_task_t *nt = realloc(tasks, (task_count + 1) * sizeof(*nt));
                                if (nb && nt) {
                                    out->bins = nb;
                                    tasks = nt;
                                    out->bins[out->bin_count++] = (smg_inspect_bin_t){
                                        .name = smg_strdup(name_s),
                                        .optional = opt,
                                        .status = smg_strdup("verified")
                                    };
                                    md5_task_t *t = &tasks[task_count++];
                                    t->name = smg_strdup(name_s);
                                    t->path = smg_strdup(canon);
                                    memcpy(t->expected_hex, hash, 33);
                                    t->size = (uint64_t)st.st_size;
                                    total_bytes += t->size;
                                }
                            }
                            free(cpar);
                            free(canon);
                        }
                        free(full);
                    }
                    free(norm);
                }
            }
            free(tr);
            if (!nl) break;
            p = nl + 1;
        }
        smg_buf_free(&mb);

        if (smg_is_ok(err) && disk_bins.len > 0) {
            smg_strvec_sort(&disk_bins);
            smg_buf_t list;
            smg_buf_init(&list);
            for (size_t i = 0; i < disk_bins.len; i++) {
                if (i > 0) smg_buf_append_str(&list, ", ");
                smg_buf_append_str(&list, disk_bins.items[i]);
            }
            err = smg_err_new(43, "bins sin MD5 en el manifiesto: %s; restaura el manifiesto completo",
                              list.data ? (const char *)list.data : "");
            smg_buf_free(&list);
        }
        if (smg_is_ok(err) && out->bin_count == 0) {
            err = smg_err_new(40, "manifiesto MD5 vacío; restaura fitgirl-bins.md5");
        }
        if (smg_is_ok(err)) {
            if (bp_opt && bp_opt->enabled) bp_opt->total_bytes = total_bytes;
            err = verify_bins_parallel(tasks, task_count, bp_opt);
        }

        for (size_t i = 0; i < task_count; i++) {
            free(tasks[i].name);
            free(tasks[i].path);
        }
        free(tasks);
    } else {
        free(md5_path);
    }

    free(root);
    smg_strvec_free(&disk_bins);
    if (!smg_is_ok(err)) {
        smg_inspect_report_free(out);
    }
    return err;
}

smg_err_t smg_inspect_cli(const char *setup_path, bool json, bool verify) {
    smg_inspect_report_t r;
    smg_err_t err = smg_inspect_collect(setup_path, verify, NULL, &r);
    if (!smg_is_ok(err)) return err;

    if (json) {
        yyjson_mut_doc *doc = yyjson_mut_doc_new(NULL);
        yyjson_mut_val *obj = yyjson_mut_obj(doc);
        yyjson_mut_doc_set_root(doc, obj);
        yyjson_mut_obj_add_uint(doc, obj, "schema_version", 1);
        yyjson_mut_obj_add_bool(doc, obj, "verified", r.verified);
        yyjson_mut_obj_add_str(doc, obj, "installer", r.installer);
        if (r.version) yyjson_mut_obj_add_str(doc, obj, "version", r.version);
        else yyjson_mut_obj_add_null(doc, obj, "version");
        yyjson_mut_obj_add_bool(doc, obj, "fitgirl", r.fitgirl);
        yyjson_mut_obj_add_str(doc, obj, "mode", r.mode);

        yyjson_mut_val *aarr = yyjson_mut_arr(doc);
        for (size_t i = 0; i < r.arguments.len; i++) yyjson_mut_arr_add_str(doc, aarr, r.arguments.items[i]);
        yyjson_mut_obj_add_val(doc, obj, "arguments", aarr);

        yyjson_mut_val *barr = yyjson_mut_arr(doc);
        for (size_t i = 0; i < r.bin_count; i++) {
            yyjson_mut_val *bo = yyjson_mut_obj(doc);
            yyjson_mut_obj_add_str(doc, bo, "name", r.bins[i].name);
            yyjson_mut_obj_add_bool(doc, bo, "optional", r.bins[i].optional);
            yyjson_mut_obj_add_str(doc, bo, "status", r.bins[i].status);
            yyjson_mut_arr_append(barr, bo);
        }
        yyjson_mut_obj_add_val(doc, obj, "bins", barr);

        err = smg_json_print_stdout(doc, true);
        yyjson_mut_doc_free(doc);
    } else {
        printf("%s %s | FitGirl: %s | modo: %s\n",
               r.installer, r.version ? r.version : "",
               r.fitgirl ? "true" : "false", r.mode);
        if (!r.verified) {
            puts("Integridad sin verificar; usa --verify antes de instalar (incluye inventario y MD5)");
        }
        if (r.arguments.len > 0) {
            fputs("Argumentos sugeridos:", stdout);
            for (size_t i = 0; i < r.arguments.len; i++) printf(" %s", r.arguments.items[i]);
            fputc('\n', stdout);
        }
        for (size_t i = 0; i < r.bin_count; i++) {
            printf("%s: %s (opcional: %s)\n", r.bins[i].name, r.bins[i].status,
                   r.bins[i].optional ? "true" : "false");
        }
    }

    smg_inspect_report_free(&r);
    return err;
}
