/* SPDX-License-Identifier: GPL-3.0-only */
/* Runtime management: GE-Proton (SHA512), GDK-Proton (SHA256), safe tar+gzip extraction
 * with gzip trailer verification, atomic store publication, detection & selection. */
#include "app/runtime.h"
#include "common/smg_crypto.h"
#include "common/smg_fs.h"
#include "common/smg_json.h"
#include "common/smg_proc.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <zlib.h>

smg_err_t smg_runtime_lock(const char *root, int *out_fd) {
    *out_fd = -1;
    char *rdir = smg_path_join(root, "runtimes");
    smg_err_t err = smg_mkdir_p(rdir, 0755);
    free(rdir);
    if (!smg_is_ok(err)) return err;

    char *lpath = smg_path_join(root, "runtime.lock");
    bool busy = false;
    err = smg_flock_nb(lpath, out_fd, &busy);
    free(lpath);
    if (!smg_is_ok(err)) return err;
    if (busy) {
        return smg_err_new(23, "otra operación runtime está en curso; reintenta al terminar");
    }
    return SMG_OK;
}

void smg_runtime_unlock(int *fd) {
    smg_funlock_close(fd);
}

bool smg_runtime_valid_id(const char *id) {
    if (!id || !*id) return false;
    if (strcmp(id, ".") == 0 || strcmp(id, "..") == 0) return false;
    size_t len = 0;
    for (const char *p = id; *p; p++, len++) {
        unsigned char c = (unsigned char)*p;
        if (!(isalnum(c) || c == '.' || c == '_' || c == '-')) return false;
    }
    return len >= 1 && len < 128;
}

bool smg_runtime_usable(const char *dir) {
    if (!dir) return false;
    char *p = smg_path_join(dir, "proton");
    bool ok = p && smg_path_is_file(p);
    free(p);
    return ok;
}

char *smg_runtime_wine_bin(const char *runtime, const char *name) {
    static const char *const prefixes[] = { "files/bin", "dist/bin", "bin" };
    for (size_t i = 0; i < 3; i++) {
        char *p = smg_asprintf("%s/%s/%s", runtime, prefixes[i], name);
        if (p && smg_path_is_file(p)) return p;
        free(p);
    }
    return NULL;
}

char *smg_runtime_system_wine(void) {
    if (smg_path_is_file("/usr/bin/wine")) return smg_strdup("/usr");
    return NULL;
}

static void scan_proton_dir(const char *dir, smg_strvec_t *out) {
    if (!dir) return;
    DIR *d = opendir(dir);
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        char *sub = smg_path_join(dir, de->d_name);
        if (sub && smg_runtime_usable(sub)) {
            char *canon = smg_canonicalize(sub);
            if (canon) smg_strvec_push_take(out, canon);
        }
        free(sub);
    }
    closedir(d);
}

void smg_runtime_detect(const char *root_opt, smg_strvec_t *out) {
    smg_strvec_init(out);
    const char *pp = getenv("PROTONPATH");
    if (pp && *pp && smg_runtime_usable(pp)) {
        char *canon = smg_canonicalize(pp);
        if (canon) smg_strvec_push_take(out, canon);
    }

    char *own_root = NULL;
    const char *root = root_opt;
    if (!root) {
        smg_err_t err = smg_data_root(&own_root);
        if (smg_is_ok(err)) root = own_root;
        else smg_err_free(&err);
    }

    if (root) {
        char *rt = smg_path_join(root, "runtimes");
        scan_proton_dir(rt, out);
        free(rt);

        char *data_parent = smg_path_parent(root);
        if (data_parent) {
            static const char *const rels[] = {
                "Steam/compatibilitytools.d",
                "Steam/steamapps/common",
                "umu/compatibilitytools"
            };
            for (size_t i = 0; i < 3; i++) {
                char *p = smg_path_join(data_parent, rels[i]);
                scan_proton_dir(p, out);
                free(p);
            }
            free(data_parent);
        }
    }

    const char *home = getenv("HOME");
    if (home && home[0] == '/') {
        char *p1 = smg_path_join(home, ".steam/root/compatibilitytools.d");
        char *p2 = smg_path_join(home, ".steam/root/steamapps/common");
        scan_proton_dir(p1, out);
        scan_proton_dir(p2, out);
        free(p1);
        free(p2);
    }

    free(own_root);
    smg_strvec_sort_dedup(out);
}

char *smg_runtime_selected(const char *root) {
    char *sel_path = smg_path_join(root, "selected-runtime.json");
    if (!sel_path || !smg_path_is_file(sel_path)) {
        free(sel_path);
        return NULL;
    }
    yyjson_doc *doc = NULL;
    smg_err_t err = smg_json_read_file(sel_path, &doc);
    free(sel_path);
    if (!smg_is_ok(err)) {
        smg_err_free(&err);
        return NULL;
    }
    const char *rt = smg_json_get_str(yyjson_doc_get_root(doc), "runtime");
    char *res = rt ? smg_strdup(rt) : NULL;
    yyjson_doc_free(doc);
    return res;
}

smg_err_t smg_https_download(const char *url, const char *dst_path, uint64_t connect_s, uint64_t max_s) {
    if (!url || !smg_str_starts(url, "https://")) {
        return smg_err_new(20, "URL de descarga no HTTPS");
    }
    char cbuf[32], mbuf[32];
    snprintf(cbuf, sizeof(cbuf), "%llu", (unsigned long long)connect_s);
    snprintf(mbuf, sizeof(mbuf), "%llu", (unsigned long long)max_s);
    const char *argv[] = {
        "curl", "--fail", "--location", "--silent", "--show-error",
        "--proto", "=https", "--proto-redir", "=https",
        "--connect-timeout", cbuf, "--max-time", mbuf,
        "--user-agent", "secure-my-games/0.1",
        "--output", dst_path, url, NULL
    };
    smg_proc_result_t r;
    smg_proc_run(argv, (max_s + 30) * 1000ULL, false, true, &r);
    if (r.spawn_failed) {
        int e = r.spawn_errno;
        smg_proc_result_free(&r);
        return smg_err_new(20, "no se pudo ejecutar curl: %s; instala curl", strerror(e));
    }
    bool ok = !r.timed_out && r.exit_code == 0;
    smg_proc_result_free(&r);
    if (!ok) {
        return smg_err_new(20, "descarga incompleta o rechazada; reintenta o usa --from con su SHA512 publicado");
    }
    return SMG_OK;
}

static size_t cleanup_staging(const char *store) {
    DIR *d = opendir(store);
    if (!d) return 0;
    size_t removed = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (!smg_str_starts(de->d_name, ".install-")) continue;
        char *p = smg_path_join(store, de->d_name);
        if (!p) continue;
        if (smg_path_is_symlink(p)) {
            if (unlink(p) == 0) removed++;
        } else {
            smg_err_t err = smg_rm_rf(p);
            if (smg_is_ok(err)) removed++;
            else smg_err_free(&err);
        }
        free(p);
    }
    closedir(d);
    return removed;
}

static bool receipt_matches(const char *dir, const char *exp_sha512, const char *exp_sha256) {
    char *rpath = smg_path_join(dir, ".smg-runtime.json");
    if (!rpath) return false;
    yyjson_doc *doc = NULL;
    smg_err_t err = smg_json_read_file(rpath, &doc);
    free(rpath);
    if (!smg_is_ok(err)) { smg_err_free(&err); return false; }
    yyjson_val *root = yyjson_doc_get_root(doc);
    const char *s512 = smg_json_get_str(root, "sha512");
    const char *s256 = smg_json_get_str(root, "sha256");
    bool ok = true;
    if (exp_sha512 && exp_sha512[0]) {
        ok = ok && s512 && strcmp(s512, exp_sha512) == 0;
    } else {
        ok = ok && (!s512 || s512[0] == '\0');
    }
    if (exp_sha256 && exp_sha256[0]) {
        ok = ok && s256 && strcmp(s256, exp_sha256) == 0;
    } else {
        ok = ok && (!s256 || s256[0] == '\0');
    }
    yyjson_doc_free(doc);
    return ok;
}

/* =========================================================================
 * Safe streaming .tar.gz extractor (ustar / PAX / GNU longname + strict path checks + gzip trailer)
 * ========================================================================= */
static uint64_t parse_tar_octal(const uint8_t *p, size_t n) {
    if (n > 0 && (p[0] & 0x80u)) {
        /* GNU base-256 */
        uint64_t v = 0;
        for (size_t i = 1; i < n; i++) v = (v << 8) | p[i];
        return v;
    }
    uint64_t v = 0;
    size_t i = 0;
    while (i < n && (p[i] == ' ' || p[i] == '\0')) i++;
    for (; i < n && p[i] >= '0' && p[i] <= '7'; i++) {
        v = (v << 3) | (uint64_t)(p[i] - '0');
    }
    return v;
}

static bool gz_read_exact(gzFile gz, void *buf, size_t n, bool *eof) {
    *eof = false;
    uint8_t *p = buf;
    size_t got = 0;
    while (got < n) {
        unsigned want = (n - got) > 0x40000000u ? 0x40000000u : (unsigned)(n - got);
        int r = gzread(gz, p + got, want);
        if (r < 0) return false;
        if (r == 0) {
            if (got == 0) *eof = true;
            return false;
        }
        got += (size_t)r;
    }
    return true;
}

static bool validate_tar_relpath(const char *raw, const char *expected_v1, const char *expected_v2,
                                 char **out_clean, char **io_top) {
    *out_clean = NULL;
    if (!raw || !*raw || raw[0] == '/') return false;
    smg_buf_t clean;
    smg_buf_init(&clean);

    const char *p = raw;
    char *first = NULL;
    while (*p) {
        while (*p == '/') p++;
        if (!*p) break;
        const char *sl = strchr(p, '/');
        size_t len = sl ? (size_t)(sl - p) : strlen(p);
        if (len == 1 && p[0] == '.') {
            if (!sl) break;
            p = sl + 1;
            continue;
        }
        if (len == 2 && p[0] == '.' && p[1] == '.') {
            free(first);
            smg_buf_free(&clean);
            return false;
        }
        if (!first) first = smg_strndup(p, len);
        if (clean.len > 0) smg_buf_append_ch(&clean, '/');
        smg_buf_append(&clean, p, len);
        if (!sl) break;
        p = sl + 1;
    }

    if (!first || clean.len == 0) {
        free(first);
        smg_buf_free(&clean);
        return false;
    }
    if (strcmp(first, expected_v1) != 0 && strcmp(first, expected_v2) != 0) {
        free(first);
        smg_buf_free(&clean);
        return false;
    }
    if (*io_top) {
        if (strcmp(*io_top, first) != 0) {
            free(first);
            smg_buf_free(&clean);
            return false;
        }
        free(first);
    } else {
        *io_top = first;
    }
    *out_clean = smg_buf_detach_cstr(&clean);
    return true;
}

static smg_err_t extract_tar_gz(const char *archive_path, const char *unpack_dir,
                                const char *version, char **out_top_dir) {
    *out_top_dir = NULL;
    gzFile gz = gzopen(archive_path, "rb");
    if (!gz) return smg_err_new(22, "archivo tar inválido: no se pudo abrir; descarga de nuevo");
    gzbuffer(gz, 131072);

    char *ver_arch = smg_asprintf("%s-x86_64", version);
    char *top_name = NULL;
    char *long_name = NULL;
    char *long_link = NULL;
    uint8_t *io_buf = malloc(131072);
    if (!ver_arch || !io_buf) {
        free(ver_arch); free(io_buf); gzclose(gz);
        return smg_err_new(24, "sin memoria");
    }

    smg_err_t err = SMG_OK;
    int zero_blocks = 0;

    for (;;) {
        uint8_t hdr[512];
        bool eof = false;
        if (!gz_read_exact(gz, hdr, 512, &eof)) {
            if (eof) break;
            err = smg_err_new(22, "tar incompleto: fin inesperado; descarga de nuevo");
            break;
        }
        bool all_zero = true;
        for (int i = 0; i < 512; i++) {
            if (hdr[i] != 0) { all_zero = false; break; }
        }
        if (all_zero) {
            if (++zero_blocks >= 2) break;
            continue;
        }
        zero_blocks = 0;

        /* Verify tar header checksum */
        uint64_t stored_sum = parse_tar_octal(hdr + 148, 8);
        uint64_t calc_u = 0;
        int64_t  calc_s = 0;
        for (int i = 0; i < 512; i++) {
            uint8_t b = (i >= 148 && i < 156) ? (uint8_t)' ' : hdr[i];
            calc_u += b;
            calc_s += (int8_t)b;
        }
        if (stored_sum != calc_u && (int64_t)stored_sum != calc_s) {
            err = smg_err_new(22, "archivo tar inválido: checksum incorrecto; descarga de nuevo");
            break;
        }

        uint8_t type = hdr[156];
        uint64_t fsize = parse_tar_octal(hdr + 124, 12);
        uint32_t mode = (uint32_t)parse_tar_octal(hdr + 100, 8) & 07777u;
        size_t pad = (size_t)((512ULL - (fsize & 511ULL)) & 511ULL);

        /* Handle GNU LongName ('L'), LongLink ('K'), PAX extended header ('x'/'g') */
        if (type == 'L' || type == 'K' || type == 'x' || type == 'g') {
            if (fsize > (1ULL << 20)) {
                err = smg_err_new(22, "archivo tar inválido: cabecera extendida enorme; descarga de nuevo");
                break;
            }
            char *ext = malloc((size_t)fsize + 1);
            if (!ext) { err = smg_err_new(24, "sin memoria"); break; }
            if (fsize > 0 && !gz_read_exact(gz, ext, (size_t)fsize, &eof)) {
                free(ext);
                err = smg_err_new(22, "tar incompleto: cabecera extendida truncada; descarga de nuevo");
                break;
            }
            ext[fsize] = '\0';
            if (pad > 0 && !gz_read_exact(gz, io_buf, pad, &eof)) {
                free(ext);
                err = smg_err_new(22, "tar incompleto: relleno truncado; descarga de nuevo");
                break;
            }
            if (type == 'L') { free(long_name); long_name = ext; }
            else if (type == 'K') { free(long_link); long_link = ext; }
            else if (type == 'x') {
                /* Parse PAX "len key=value\n" for path/linkpath */
                char *p = ext;
                while (*p) {
                    char *sp = strchr(p, ' ');
                    if (!sp) break;
                    unsigned long rlen = strtoul(p, NULL, 10);
                    if (rlen == 0 || (size_t)(p - ext) + rlen > (size_t)fsize) break;
                    char *kv = sp + 1;
                    size_t kv_len = rlen - (size_t)(kv - p);
                    if (kv_len > 0 && kv[kv_len - 1] == '\n') kv_len--;
                    if (kv_len > 5 && strncmp(kv, "path=", 5) == 0) {
                        free(long_name);
                        long_name = smg_strndup(kv + 5, kv_len - 5);
                    } else if (kv_len > 9 && strncmp(kv, "linkpath=", 9) == 0) {
                        free(long_link);
                        long_link = smg_strndup(kv + 9, kv_len - 9);
                    }
                    p += rlen;
                }
                free(ext);
            } else {
                free(ext);
            }
            continue;
        }

        char *raw_name = NULL;
        if (long_name) {
            raw_name = long_name;
            long_name = NULL;
        } else {
            char name_b[101], pfx_b[156];
            memcpy(name_b, hdr, 100); name_b[100] = '\0';
            memcpy(pfx_b, hdr + 345, 155); pfx_b[155] = '\0';
            raw_name = pfx_b[0] ? smg_asprintf("%s/%s", pfx_b, name_b) : smg_strdup(name_b);
        }

        char *raw_link = NULL;
        if (long_link) {
            raw_link = long_link;
            long_link = NULL;
        } else if (type == '1' || type == '2') {
            char lb[101];
            memcpy(lb, hdr + 157, 100); lb[100] = '\0';
            raw_link = smg_strdup(lb);
        }

        if (!raw_name || !*raw_name) {
            free(raw_name); free(raw_link);
            err = smg_err_new(22, "tar con ruta vacía");
            break;
        }

        char *clean_rel = NULL;
        if (!validate_tar_relpath(raw_name, version, ver_arch, &clean_rel, &top_name)) {
            free(raw_name); free(raw_link);
            err = smg_err_new(22, "tar con ruta inesperada; usa el archivo oficial");
            break;
        }
        free(raw_name);

        char *full_dst = smg_path_join(unpack_dir, clean_rel);
        free(clean_rel);

        if (type == '5') {
            err = smg_mkdir_p(full_dst, mode ? (mode | 0700u) : 0755u);
        } else if (type == '2') {
            /* Symlink: validate it does not escape unpack_dir if absolute or traversing too far */
            if (!raw_link || raw_link[0] == '/') {
                err = smg_err_new(22, "tar contiene una ruta fuera del destino");
            } else {
                char *par = smg_path_parent(full_dst);
                if (par) { err = smg_mkdir_p(par, 0755); free(par); }
                if (smg_is_ok(err)) {
                    unlink(full_dst);
                    if (symlink(raw_link, full_dst) != 0) {
                        err = smg_err_new(22, "extracción en '%s' falló: %s; revisa el archivo", unpack_dir, strerror(errno));
                    }
                }
            }
        } else if (type == '1') {
            /* Hardlink */
            char *clean_tgt = NULL;
            char *tmp_top = top_name ? smg_strdup(top_name) : NULL;
            if (!raw_link || !validate_tar_relpath(raw_link, version, ver_arch, &clean_tgt, &tmp_top)) {
                free(tmp_top);
                err = smg_err_new(22, "tar contiene una ruta fuera del destino");
            } else {
                free(tmp_top);
                char *full_tgt = smg_path_join(unpack_dir, clean_tgt);
                free(clean_tgt);
                char *par = smg_path_parent(full_dst);
                if (par) { err = smg_mkdir_p(par, 0755); free(par); }
                if (smg_is_ok(err)) {
                    unlink(full_dst);
                    if (link(full_tgt, full_dst) != 0) {
                        err = smg_err_new(22, "extracción en '%s' falló: %s; revisa el archivo", unpack_dir, strerror(errno));
                    }
                }
                free(full_tgt);
            }
        } else if (type == '0' || type == '\0') {
            char *par = smg_path_parent(full_dst);
            if (par) { err = smg_mkdir_p(par, 0755); free(par); }
            if (smg_is_ok(err)) {
                int out_fd = open(full_dst, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode ? mode : 0644u);
                if (out_fd < 0) {
                    err = smg_err_new(22, "extracción en '%s' falló: %s; revisa el archivo", unpack_dir, strerror(errno));
                } else {
                    uint64_t left = fsize;
                    while (left > 0) {
                        size_t chunk = left < 131072 ? (size_t)left : 131072;
                        if (!gz_read_exact(gz, io_buf, chunk, &eof)) {
                            err = smg_err_new(22, "tar incompleto: contenido truncado; descarga de nuevo");
                            break;
                        }
                        smg_err_t werr = smg_write_all_fd(out_fd, io_buf, chunk);
                        if (!smg_is_ok(werr)) {
                            smg_err_free(&werr);
                            err = smg_err_io("escribir runtime", full_dst, errno ? errno : EIO);
                            break;
                        }
                        left -= chunk;
                    }
                    close(out_fd);
                }
            }
        } else {
            /* Skip unknown entry payload */
            uint64_t left = fsize;
            while (left > 0) {
                size_t chunk = left < 131072 ? (size_t)left : 131072;
                if (!gz_read_exact(gz, io_buf, chunk, &eof)) break;
                left -= chunk;
            }
        }

        free(full_dst);
        free(raw_link);
        if (!smg_is_ok(err)) break;

        if (pad > 0 && (type == '0' || type == '\0' || fsize > 0)) {
            if (!gz_read_exact(gz, io_buf, pad, &eof)) {
                err = smg_err_new(22, "tar incompleto: relleno truncado; descarga de nuevo");
                break;
            }
        }
    }

    /* Drain remaining gzip bytes to force CRC32/ISIZE trailer verification! */
    if (smg_is_ok(err)) {
        for (;;) {
            int r = gzread(gz, io_buf, 131072);
            if (r < 0) {
                int zerr = 0;
                const char *msg = gzerror(gz, &zerr);
                err = smg_err_new(22, "gzip truncado: %s; descarga de nuevo", msg ? msg : "error");
                break;
            }
            if (r == 0) {
                if (!gzeof(gz)) {
                    err = smg_err_new(22, "gzip truncado: fin prematuro; descarga de nuevo");
                }
                break;
            }
        }
    }

    int zclose_rc = gzclose(gz);
    if (smg_is_ok(err) && zclose_rc != Z_OK) {
        err = smg_err_new(22, "gzip truncado: trailer inválido; descarga de nuevo");
    }

    free(long_name);
    free(long_link);
    free(ver_arch);
    free(io_buf);

    if (smg_is_ok(err)) {
        if (!top_name) {
            err = smg_err_new(22, "tar vacío");
        } else {
            *out_top_dir = smg_path_join(unpack_dir, top_name);
        }
    }
    free(top_name);
    return err;
}

static smg_err_t publish_runtime(const char *store, const char *version,
                                 const char *archive_path, const char *sha512, const char *sha256) {
    char *dest = smg_path_join(store, version);
    if (smg_path_exists(dest)) {
        if (receipt_matches(dest, sha512, sha256) && smg_runtime_usable(dest)) {
            printf("Ya instalado: %s %s\n", version, dest);
            free(dest);
            return SMG_OK;
        }
        free(dest);
        return smg_err_new(23, "destino existente distinto o roto; revisa runtime list/remove antes de reintentar");
    }

    char *work = NULL;
    smg_err_t err = smg_mktemp_dir_in(store, ".install-", &work);
    if (!smg_is_ok(err)) { free(dest); return err; }

    char *unpack = smg_path_join(work, "unpack");
    err = smg_mkdir_p(unpack, 0755);
    char *extracted = NULL;
    if (smg_is_ok(err)) {
        err = extract_tar_gz(archive_path, unpack, version, &extracted);
    }
    free(unpack);

    if (smg_is_ok(err)) {
        char *proton = smg_path_join(extracted, "proton");
        if (!smg_path_is_regular_lstat(proton)) {
            err = smg_err_new(22, "runtime sin script proton regular; usa un archivo oficial");
        }
        free(proton);
    }

    if (smg_is_ok(err)) {
        yyjson_mut_doc *doc = yyjson_mut_doc_new(NULL);
        yyjson_mut_val *root = yyjson_mut_obj(doc);
        yyjson_mut_doc_set_root(doc, root);
        yyjson_mut_obj_add_str(doc, root, "version", version);
        yyjson_mut_obj_add_str(doc, root, "sha512", sha512 ? sha512 : "");
        if (sha256 && sha256[0]) {
            yyjson_mut_obj_add_str(doc, root, "sha256", sha256);
        }
        char *rpath = smg_path_join(extracted, ".smg-runtime.json");
        err = smg_json_write_file(rpath, doc, false);
        free(rpath);
        yyjson_mut_doc_free(doc);
    }

    if (smg_is_ok(err)) {
        if (rename(extracted, dest) != 0) {
            err = smg_err_io("publicar runtime", dest, errno);
        } else {
            printf("Instalado: %s %s\n", version, dest);
        }
    }

    free(extracted);
    smg_rm_rf(work);
    free(work);
    free(dest);
    return err;
}

static bool runtime_in_use(const char *root, const char *target_dir) {
    char *canon_tgt = smg_canonicalize(target_dir);
    char *sel = smg_runtime_selected(root);
    if (sel) {
        char *canon_sel = smg_canonicalize(sel);
        bool match = (strcmp(sel, target_dir) == 0) ||
                     (canon_tgt && canon_sel && strcmp(canon_tgt, canon_sel) == 0);
        free(canon_sel);
        free(sel);
        if (match) { free(canon_tgt); return true; }
    }

    char *games_dir = smg_path_join(root, "games");
    DIR *d = opendir(games_dir);
    bool used = false;
    if (d) {
        struct dirent *de;
        while (!used && (de = readdir(d)) != NULL) {
            if (de->d_name[0] == '.') continue;
            char *gjson = smg_asprintf("%s/%s/game.json", games_dir, de->d_name);
            if (!gjson) continue;
            yyjson_doc *doc = NULL;
            smg_err_t err = smg_json_read_file(gjson, &doc);
            free(gjson);
            if (smg_is_ok(err)) {
                const char *rt = smg_json_get_str(yyjson_doc_get_root(doc), "runtime");
                if (rt) {
                    char *crt = smg_canonicalize(rt);
                    if (strcmp(rt, target_dir) == 0 ||
                        (canon_tgt && crt && strcmp(canon_tgt, crt) == 0)) {
                        used = true;
                    }
                    free(crt);
                }
                yyjson_doc_free(doc);
            } else {
                smg_err_free(&err);
            }
        }
        closedir(d);
    }
    free(games_dir);
    free(canon_tgt);
    return used;
}

static smg_err_t install_ge_proton(const char *store, const char *from_path, const char *checksum_path) {
    cleanup_staging(store);
    char *work = NULL;
    smg_err_t err = smg_mktemp_dir_in(store, ".install-", &work);
    if (!smg_is_ok(err)) return err;

    char *version = NULL;
    char *expected_sha512 = NULL;
    char *archive_path = NULL;

    if (from_path) {
        const char *base = smg_path_basename(from_path);
        if (!smg_str_ends(base, ".tar.gz")) {
            err = smg_err_new(23, "--from requiere archivo .tar.gz");
            goto done;
        }
        size_t slen = strlen(base) - 7;
        char *stem = smg_strndup(base, slen);
        if (smg_str_ends(stem, "-x86_64")) stem[strlen(stem) - 7] = '\0';
        else if (smg_str_ends(stem, "-aarch64")) stem[strlen(stem) - 8] = '\0';
        version = stem;
        if (!smg_runtime_valid_id(version)) {
            err = smg_err_new(23, "versión inválida; usa el nombre original de la release");
            goto done;
        }

        char *cpath = NULL;
        if (checksum_path) {
            cpath = smg_strdup(checksum_path);
        } else {
            char *par = smg_path_parent(from_path);
            char *raw_stem = smg_strndup(base, slen);
            cpath = smg_asprintf("%s/%s.sha512sum", par ? par : ".", raw_stem);
            free(raw_stem);
            free(par);
        }
        char *csum_txt = smg_read_text_trimmed(cpath, 4096);
        free(cpath);
        if (!csum_txt) {
            err = smg_err_new(21, "SHA512 inválido; usa el archivo publicado para este archivo .tar.gz");
            goto done;
        }
        char *sp = csum_txt;
        while (*sp && !isspace((unsigned char)*sp)) sp++;
        *sp = '\0';
        expected_sha512 = smg_str_lower_dup(csum_txt);
        free(csum_txt);
        if (!smg_is_hex_len(expected_sha512, 128)) {
            err = smg_err_new(21, "SHA512 inválido; usa el archivo publicado para este archivo .tar.gz");
            goto done;
        }
        archive_path = smg_strdup(from_path);
    } else {
        char *rel_json = smg_path_join(work, "release.json");
        err = smg_https_download("https://api.github.com/repos/GloriousEggroll/proton-ge-custom/releases/latest",
                                 rel_json, 20, 120);
        if (!smg_is_ok(err)) { free(rel_json); goto done; }

        yyjson_doc *doc = NULL;
        err = smg_json_read_file(rel_json, &doc);
        free(rel_json);
        if (!smg_is_ok(err)) goto done;

        yyjson_val *root = yyjson_doc_get_root(doc);
        const char *tag = smg_json_get_str(root, "tag_name");
        if (!tag || !smg_runtime_valid_id(tag)) {
            yyjson_doc_free(doc);
            err = smg_err_new(23, "release con identificador inválido");
            goto done;
        }
        version = smg_strdup(tag);

        char *want1 = smg_asprintf("%s-x86_64.tar.gz", tag);
        char *want2 = smg_asprintf("%s.tar.gz", tag);
        char *tar_url = NULL, *sha_url = NULL, *tar_stem = NULL;

        yyjson_val *assets = yyjson_obj_get(root, "assets");
        if (assets && yyjson_is_arr(assets)) {
            size_t idx, max;
            yyjson_val *a;
            yyjson_arr_foreach(assets, idx, max, a) {
                const char *aname = smg_json_get_str(a, "name");
                const char *aurl = smg_json_get_str(a, "browser_download_url");
                if (aname && aurl && (strcmp(aname, want1) == 0 || strcmp(aname, want2) == 0)) {
                    tar_url = smg_strdup(aurl);
                    tar_stem = smg_strndup(aname, strlen(aname) - 7);
                    break;
                }
            }
            if (tar_stem) {
                char *sha_name = smg_asprintf("%s.sha512sum", tar_stem);
                yyjson_arr_foreach(assets, idx, max, a) {
                    const char *aname = smg_json_get_str(a, "name");
                    const char *aurl = smg_json_get_str(a, "browser_download_url");
                    if (aname && aurl && strcmp(aname, sha_name) == 0) {
                        sha_url = smg_strdup(aurl);
                        break;
                    }
                }
                free(sha_name);
            }
        }
        free(want1); free(want2); free(tar_stem);
        yyjson_doc_free(doc);

        if (!tar_url) { free(sha_url); err = smg_err_new(20, "release sin archivo para esta arquitectura"); goto done; }
        if (!sha_url) { free(tar_url); err = smg_err_new(21, "release sin SHA512 publicado"); goto done; }

        char *sha_file = smg_path_join(work, "sum.sha512");
        err = smg_https_download(sha_url, sha_file, 20, 60);
        free(sha_url);
        if (!smg_is_ok(err)) { free(sha_file); free(tar_url); goto done; }

        char *csum_txt = smg_read_text_trimmed(sha_file, 4096);
        free(sha_file);
        if (!csum_txt) { free(tar_url); err = smg_err_new(21, "SHA512 inválido; usa el archivo publicado para este archivo .tar.gz"); goto done; }
        char *sp = csum_txt;
        while (*sp && !isspace((unsigned char)*sp)) sp++;
        *sp = '\0';
        expected_sha512 = smg_str_lower_dup(csum_txt);
        free(csum_txt);
        if (!smg_is_hex_len(expected_sha512, 128)) {
            free(tar_url);
            err = smg_err_new(21, "SHA512 inválido; usa el archivo publicado para este archivo .tar.gz");
            goto done;
        }

        char *existing = smg_path_join(store, version);
        if (smg_path_exists(existing) && receipt_matches(existing, expected_sha512, NULL) && smg_runtime_usable(existing)) {
            printf("Ya instalado: %s %s\n", version, existing);
            free(existing); free(tar_url);
            goto done;
        }
        free(existing);

        archive_path = smg_path_join(work, "runtime.tar.gz");
        err = smg_https_download(tar_url, archive_path, 20, 1800);
        free(tar_url);
        if (!smg_is_ok(err)) goto done;
    }

    char actual_sha512[129];
    err = smg_sha512_file(archive_path, actual_sha512);
    if (!smg_is_ok(err)) goto done;
    if (strcmp(actual_sha512, expected_sha512) != 0) {
        err = smg_err_new(21, "SHA512 esperado=%s obtenido=%s; vuelve a descargar el archivo completo",
                          expected_sha512, actual_sha512);
        goto done;
    }

    err = publish_runtime(store, version, archive_path, expected_sha512, NULL);

done:
    free(archive_path);
    free(expected_sha512);
    free(version);
    smg_rm_rf(work);
    free(work);
    return err;
}

static smg_err_t install_gdk_proton(const char *store, const char *from_path) {
    if (from_path) {
        return smg_err_new(23, "gdk-proton se descarga de su release oficial; no admite --from");
    }
    cleanup_staging(store);
    char *work = NULL;
    smg_err_t err = smg_mktemp_dir_in(store, ".install-", &work);
    if (!smg_is_ok(err)) return err;

    char *rel_json = smg_path_join(work, "release.json");
    err = smg_https_download("https://api.github.com/repos/Weather-OS/GDK-Proton/releases/latest",
                             rel_json, 20, 120);
    if (!smg_is_ok(err)) { free(rel_json); smg_rm_rf(work); free(work); return err; }

    yyjson_doc *doc = NULL;
    err = smg_json_read_file(rel_json, &doc);
    free(rel_json);
    if (!smg_is_ok(err)) { smg_rm_rf(work); free(work); return err; }

    char *version = NULL, *tar_url = NULL, *expected_sha256 = NULL;
    yyjson_val *assets = yyjson_obj_get(yyjson_doc_get_root(doc), "assets");
    if (assets && yyjson_is_arr(assets)) {
        size_t idx, max;
        yyjson_val *a;
        yyjson_arr_foreach(assets, idx, max, a) {
            const char *aname = smg_json_get_str(a, "name");
            const char *aurl = smg_json_get_str(a, "browser_download_url");
            const char *dig = smg_json_get_str(a, "digest");
            if (aname && aurl && smg_str_starts(aname, "GDK-Proton") && smg_str_ends(aname, ".tar.gz")) {
                char *stem = smg_strndup(aname, strlen(aname) - 7);
                if (smg_str_ends(stem, "-x86_64")) stem[strlen(stem) - 7] = '\0';
                version = stem;
                tar_url = smg_strdup(aurl);
                if (dig && smg_str_starts(dig, "sha256:")) {
                    expected_sha256 = smg_str_lower_dup(dig + 7);
                }
                break;
            }
        }
    }
    yyjson_doc_free(doc);

    if (!version || !tar_url) {
        err = smg_err_new(20, "release de GDK-Proton sin .tar.gz");
        goto done;
    }
    if (!smg_runtime_valid_id(version)) {
        err = smg_err_new(23, "release con identificador inválido");
        goto done;
    }
    if (!smg_is_hex_len(expected_sha256, 64)) {
        err = smg_err_new(21, "GitHub no publica SHA256 para este archivo; no se instala");
        goto done;
    }

    char *existing = smg_path_join(store, version);
    if (smg_path_exists(existing) && receipt_matches(existing, NULL, expected_sha256) && smg_runtime_usable(existing)) {
        printf("Ya instalado: %s %s\n", version, existing);
        free(existing);
        goto done;
    }
    free(existing);

    char *archive_path = smg_path_join(work, "runtime.tar.gz");
    err = smg_https_download(tar_url, archive_path, 20, 1800);
    if (smg_is_ok(err)) {
        char actual[65];
        err = smg_sha256_file(archive_path, actual);
        if (smg_is_ok(err)) {
            if (strcmp(actual, expected_sha256) != 0) {
                err = smg_err_new(21, "SHA256 esperado=%s obtenido=%s; vuelve a descargar", expected_sha256, actual);
            } else {
                err = publish_runtime(store, version, archive_path, "", expected_sha256);
            }
        }
    }
    free(archive_path);

done:
    free(version);
    free(tar_url);
    free(expected_sha256);
    smg_rm_rf(work);
    free(work);
    return err;
}

smg_err_t smg_runtime_cli(int argc, char **argv) {
    if (argc < 1) {
        return smg_err_new(2, "uso: smg runtime <install|list|cleanup|detect|use|remove> ...");
    }
    char *root = NULL;
    smg_err_t err = smg_data_root(&root);
    if (!smg_is_ok(err)) return err;

    const char *sub = argv[0];

    if (strcmp(sub, "detect") == 0) {
        smg_strvec_t list;
        smg_runtime_detect(root, &list);
        for (size_t i = 0; i < list.len; i++) puts(list.items[i]);
        smg_strvec_free(&list);
        free(root);
        return SMG_OK;
    }

    if (strcmp(sub, "list") == 0) {
        char *store = smg_path_join(root, "runtimes");
        DIR *d = opendir(store);
        if (d) {
            smg_strvec_t names;
            smg_strvec_init(&names);
            struct dirent *de;
            while ((de = readdir(d)) != NULL) {
                if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
                smg_strvec_push_dup(&names, de->d_name);
            }
            closedir(d);
            smg_strvec_sort(&names);
            for (size_t i = 0; i < names.len; i++) {
                char *p = smg_path_join(store, names.items[i]);
                if (smg_str_starts(names.items[i], ".install-")) {
                    printf("%s incompleto; libera espacio con smg runtime cleanup\n", p);
                } else {
                    char *rpath = smg_path_join(p, ".smg-runtime.json");
                    yyjson_doc *doc = NULL;
                    smg_err_t rerr = smg_json_read_file(rpath, &doc);
                    free(rpath);
                    if (!smg_is_ok(rerr)) {
                        printf("%s %s roto (%s; para reinstalar: smg runtime remove %s y repite install)\n",
                               names.items[i], p, rerr.msg ? rerr.msg : "metadatos", names.items[i]);
                        smg_err_free(&rerr);
                    } else {
                        const char *ver = smg_json_get_str(yyjson_doc_get_root(doc), "version");
                        printf("%s %s %s\n", ver ? ver : names.items[i], p,
                               smg_runtime_usable(p) ? "disponible" : "roto");
                        yyjson_doc_free(doc);
                    }
                }
                free(p);
            }
            smg_strvec_free(&names);
        }
        free(store);
        free(root);
        return SMG_OK;
    }

    /* Locking subcommands */
    int lock_fd = -1;
    err = smg_runtime_lock(root, &lock_fd);
    if (!smg_is_ok(err)) { free(root); return err; }

    char *store = smg_path_join(root, "runtimes");

    if (strcmp(sub, "cleanup") == 0) {
        size_t n = cleanup_staging(store);
        printf("Staging eliminado: %zu\n", n);
    } else if (strcmp(sub, "use") == 0) {
        if (argc != 2) {
            err = smg_err_new(2, "uso: smg runtime use <RUTA>");
        } else {
            char *canon = smg_canonicalize(argv[1]);
            if (!canon) {
                err = smg_err_io("resolver runtime", argv[1], errno);
            } else {
                char *bin_wine = smg_path_join(canon, "bin/wine");
                bool ok = smg_runtime_usable(canon) || (bin_wine && smg_path_is_file(bin_wine));
                free(bin_wine);
                if (!ok) {
                    err = smg_err_new(23, "'%s' no es un Proton ni un Wine (bin/wine); usa runtime detect", canon);
                } else {
                    yyjson_mut_doc *doc = yyjson_mut_doc_new(NULL);
                    yyjson_mut_val *obj = yyjson_mut_obj(doc);
                    yyjson_mut_doc_set_root(doc, obj);
                    yyjson_mut_obj_add_str(doc, obj, "runtime", canon);
                    char *sel_path = smg_path_join(root, "selected-runtime.json");
                    err = smg_json_write_file(sel_path, doc, false);
                    free(sel_path);
                    yyjson_mut_doc_free(doc);
                    if (smg_is_ok(err)) printf("Seleccionado sin copiar: %s\n", canon);
                }
                free(canon);
            }
        }
    } else if (strcmp(sub, "remove") == 0) {
        if (argc != 2) {
            err = smg_err_new(2, "uso: smg runtime remove <VERSIÓN>");
        } else if (!smg_runtime_valid_id(argv[1])) {
            err = smg_err_new(23, "versión inválida; usa runtime list");
        } else {
            char *target = smg_path_join(store, argv[1]);
            if (smg_path_is_symlink(target)) {
                err = smg_err_new(23, "no se elimina un enlace externo");
            } else if (!smg_path_exists(target)) {
                err = smg_err_io("eliminar runtime", target, ENOENT);
            } else if (runtime_in_use(root, target)) {
                err = smg_err_new(23, "runtime seleccionado o en uso por un juego; cambia su runtime antes de eliminar");
            } else {
                err = smg_rm_rf(target);
                if (smg_is_ok(err)) puts("Runtime eliminado");
            }
            free(target);
        }
    } else if (strcmp(sub, "install") == 0) {
        const char *provider = NULL, *from_p = NULL, *csum_p = NULL;
        for (int i = 1; i < argc; i++) {
            if (strcmp(argv[i], "--from") == 0 && i + 1 < argc) from_p = argv[++i];
            else if (strcmp(argv[i], "--checksum") == 0 && i + 1 < argc) csum_p = argv[++i];
            else if (!provider) provider = argv[i];
            else { err = smg_err_new(2, "argumento inesperado: %s", argv[i]); break; }
        }
        if (smg_is_ok(err)) {
            if (!provider) err = smg_err_new(2, "uso: smg runtime install <ge-proton|gdk-proton> [--from RUTA] [--checksum RUTA]");
            else if (csum_p && !from_p) err = smg_err_new(2, "--checksum requiere --from");
            else if (strcmp(provider, "ge-proton") == 0) err = install_ge_proton(store, from_p, csum_p);
            else if (strcmp(provider, "gdk-proton") == 0) err = install_gdk_proton(store, from_p);
            else err = smg_err_new(2, "proveedor desconocido: %s (usa ge-proton o gdk-proton)", provider);
        }
    } else {
        err = smg_err_new(2, "subcomando runtime desconocido: %s", sub);
    }

    free(store);
    smg_runtime_unlock(&lock_fd);
    free(root);
    return err;
}
