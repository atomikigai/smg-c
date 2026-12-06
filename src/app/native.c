/* SPDX-License-Identifier: GPL-3.0-only */
#include "app/native.h"
#include "app/sandbox.h"
#include "common/smg_crypto.h"
#include "common/smg_fs.h"
#include "common/smg_json.h"
#include "common/smg_proc.h"
#include "inno/inno.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

static char *native_relative_dest(const char *dest) {
    if (!dest) return NULL;
    char *norm = smg_strdup(dest);
    for (char *p = norm; *p; p++) if (*p == '\\') *p = '/';
    if (!smg_str_starts_ci(norm, "{app}/")) {
        free(norm);
        return NULL;
    }
    const char *rel = norm + 6;
    if (!*rel) { free(norm); return NULL; }

    smg_buf_t out;
    smg_buf_init(&out);
    const char *p = rel;
    while (*p) {
        const char *sl = strchr(p, '/');
        size_t len = sl ? (size_t)(sl - p) : strlen(p);
        if (len == 0 || (len == 1 && p[0] == '.') || (len == 2 && p[0] == '.' && p[1] == '.') ||
            p[len - 1] == '.' || p[len - 1] == ' ') {
            smg_buf_free(&out); free(norm); return NULL;
        }
        for (size_t i = 0; i < len; i++) {
            unsigned char c = (unsigned char)p[i];
            if (c < 0x20 || c == 0x7F || strchr(":<>|*\"?{}", (char)c)) {
                smg_buf_free(&out); free(norm); return NULL;
            }
        }
        if (out.len > 0) smg_buf_append_ch(&out, '/');
        smg_buf_append(&out, p, len);
        if (!sl) break;
        p = sl + 1;
    }
    free(norm);
    return smg_buf_detach_cstr(&out);
}

static smg_err_t build_native_plan(const char *setup_path, const smg_scan_report_t *rep, yyjson_mut_doc **out_doc) {
    *out_doc = NULL;
    smg_inno_t inno;
    smg_err_t err = smg_inno_open(setup_path, &inno);
    if (!smg_is_ok(err)) {
        smg_err_t e = smg_err_new(44, "Inno ilegible: %s", err.msg ? err.msg : "");
        smg_err_free(&err);
        return e;
    }

    bool unsupported = inno.compiled_code_len > 0 ||
                       inno.language_count > 1 ||
                       inno.component_count > 0 ||
                       inno.task_count > 0 ||
                       inno.registry_count > 0 ||
                       inno.ini_count > 0 ||
                       inno.delete_count > 0 ||
                       inno.directory_count > 0;
    for (size_t i = 0; !unsupported && i < inno.run_count; i++) {
        if ((inno.run_entries[i].flags & SMG_INNO_RUN_SKIP_IF_SILENT) == 0) unsupported = true;
    }
    if (unsupported) {
        smg_inno_free(&inno);
        return smg_err_new(44, "este Inno requiere funciones de instalación sin soporte nativo");
    }

    for (size_t i = 0; i < rep->finding_count; i++) {
        if (strcmp(rep->findings[i].kind, "extracción") == 0 && rep->findings[i].severity != SMG_SEV_INFO) {
            smg_inno_free(&inno);
            return smg_err_new(44, "la extracción del instalador quedó incompleta");
        }
    }

    yyjson_mut_doc *doc = yyjson_mut_doc_new(NULL);
    yyjson_mut_val *arr = yyjson_mut_arr(doc);
    yyjson_mut_doc_set_root(doc, arr);

    smg_strvec_t seen;
    smg_strvec_init(&seen);
    size_t count = 0;

    const uint32_t bad_flags = SMG_INNO_FILE_DOWNLOAD | SMG_INNO_FILE_DONT_COPY |
                               SMG_INNO_FILE_EXTRACT_ARCHIVE | SMG_INNO_FILE_DELETE_AFTER_INSTALL |
                               SMG_INNO_FILE_REGISTER_SERVER | SMG_INNO_FILE_REGISTER_TYPE_LIB |
                               SMG_INNO_FILE_GAC_INSTALL | SMG_INNO_FILE_ONLY_IF_DEST_FILE_EXISTS;

    for (size_t i = 0; i < inno.file_count; i++) {
        const smg_inno_file_t *f = &inno.files[i];
        if (f->file_type != SMG_INNO_FTYPE_USER_FILE) continue;
        const char *dest = f->destination ? f->destination : "";

        if ((f->flags & bad_flags) != 0 ||
            (f->install_font_name && *f->install_font_name) ||
            f->permission >= 0 ||
            f->location >= inno.location_count) {
            err = smg_err_new(44, "archivo con instalación especial o externa: %s", dest);
            break;
        }
        char *rel = native_relative_dest(dest);
        if (!rel) {
            err = smg_err_new(44, "destino Inno incompatible: %s", dest);
            break;
        }
        if (smg_str_eq_ci(rel, "Installers/GameInputRedist.msi")) {
            free(rel);
            err = smg_err_new(44, "el instalador contiene un redistribuible GameInput que requiere tratamiento específico");
            break;
        }
        char *low = smg_str_lower_dup(rel);
        free(rel);
        if (smg_strvec_contains(&seen, low)) {
            free(low);
            err = smg_err_new(44, "destino Inno duplicado: %s", dest);
            break;
        }
        smg_strvec_push_take(&seen, low);

        yyjson_mut_val *item = yyjson_mut_obj(doc);
        yyjson_mut_obj_add_uint(doc, item, "index", (uint64_t)i);
        yyjson_mut_obj_add_strcpy(doc, item, "destination", dest);
        yyjson_mut_arr_append(arr, item);
        count++;
    }

    smg_strvec_free(&seen);
    smg_inno_free(&inno);
    if (!smg_is_ok(err)) {
        yyjson_mut_doc_free(doc);
        return err;
    }
    if (count == 0) {
        yyjson_mut_doc_free(doc);
        return smg_err_new(44, "el instalador no contiene archivos de juego compatibles");
    }
    *out_doc = doc;
    return SMG_OK;
}

smg_err_t smg_native_worker_cli(void) {
    smg_scan_report_t rep;
    smg_err_t err = smg_scan_collect_in("/input/setup.exe", false, "/output", &rep);
    if (!smg_is_ok(err)) return err;

    if (rep.verdict != SMG_VERDICT_ROJO) {
        yyjson_mut_doc *pdoc = NULL;
        err = build_native_plan("/input/setup.exe", &rep, &pdoc);
        if (!smg_is_ok(err)) { smg_scan_report_free(&rep); return err; }
        err = smg_json_write_file("/output/native-files.json", pdoc, false);
        yyjson_mut_doc_free(pdoc);
        if (!smg_is_ok(err)) { smg_scan_report_free(&rep); return err; }
    }

    yyjson_mut_doc *rdoc = smg_scan_report_to_json(&rep);
    err = smg_json_write_file("/output/native-report.json", rdoc, false);
    yyjson_mut_doc_free(rdoc);
    smg_scan_report_free(&rep);
    return err;
}

smg_err_t smg_native_analyse(const char *setup_path,
                             const char *work_dir,
                             uint64_t timeout_s,
                             uint64_t memory_limit,
                             smg_scan_report_t *out_report) {
    memset(out_report, 0, sizeof(*out_report));
    smg_err_t err = smg_sandbox_available();
    if (!smg_is_ok(err)) return err;

    char *canon = smg_canonicalize(setup_path);
    if (!canon) return smg_err_io("resolver instalador", setup_path, errno);

    char *wparent = smg_path_parent(work_dir);
    if (!wparent) wparent = smg_strdup("/tmp");

    /* Single-pass TOCTOU snapshot + SHA-NI hash */
    char *snap_path = NULL;
    int snap_fd = -1;
    err = smg_mktemp_file_in(wparent, ".smg-snap-", &snap_path, &snap_fd);
    free(wparent);
    if (!smg_is_ok(err)) { free(canon); return err; }

    int in_fd = open(canon, O_RDONLY | O_CLOEXEC);
    if (in_fd < 0) {
        int e = errno;
        close(snap_fd); unlink(snap_path); free(snap_path); free(canon);
        return smg_err_io("abrir instalador", setup_path, e);
    }

    uint8_t *buf = malloc(262144);
    smg_sha256_t sha;
    smg_sha256_init(&sha);
    for (;;) {
        ssize_t r = read(in_fd, buf, 262144);
        if (r < 0) {
            if (errno == EINTR) continue;
            err = smg_err_io("leer instalador", canon, errno);
            break;
        }
        if (r == 0) break;
        smg_sha256_update(&sha, buf, (size_t)r);
        err = smg_write_all_fd(snap_fd, buf, (size_t)r);
        if (!smg_is_ok(err)) break;
    }
    free(buf);
    close(in_fd);
    close(snap_fd);
    if (!smg_is_ok(err)) { unlink(snap_path); free(snap_path); free(canon); return err; }

    uint8_t dig[32];
    char digest[65];
    smg_sha256_final(&sha, dig);
    smg_sha256_hex(dig, digest);

    char *self_exe = smg_resolve_self_exe();
    if (!self_exe) { unlink(snap_path); free(snap_path); free(canon); return smg_err_new(24, "no se pudo resolver el binario smg"); }

    smg_strvec_t argv;
    smg_strvec_init(&argv);
    smg_strvec_push_dup(&argv, "timeout");
    smg_strvec_push_dup(&argv, "--kill-after=3s");
    smg_strvec_push_take(&argv, smg_asprintf("%llus", (unsigned long long)timeout_s));
    smg_strvec_push_dup(&argv, "prlimit");
    smg_strvec_push_take(&argv, smg_asprintf("--as=%llu", (unsigned long long)memory_limit));
    smg_strvec_push_dup(&argv, "--");
    smg_strvec_push_dup(&argv, "bwrap");
    smg_strvec_push_dup(&argv, "--unshare-all");
    smg_strvec_push_dup(&argv, "--die-with-parent");
    smg_strvec_push_dup(&argv, "--new-session");
    smg_strvec_push_dup(&argv, "--clearenv");
    smg_strvec_push_dup(&argv, "--proc"); smg_strvec_push_dup(&argv, "/proc");
    smg_strvec_push_dup(&argv, "--dev"); smg_strvec_push_dup(&argv, "/dev");
    smg_strvec_push_dup(&argv, "--tmpfs"); smg_strvec_push_dup(&argv, "/tmp");
    smg_strvec_push_dup(&argv, "--setenv"); smg_strvec_push_dup(&argv, "PATH"); smg_strvec_push_dup(&argv, "/usr/bin:/bin");
    smg_strvec_push_dup(&argv, "--setenv"); smg_strvec_push_dup(&argv, "XDG_DATA_HOME"); smg_strvec_push_dup(&argv, "/state");
    smg_strvec_push_dup(&argv, "--chdir"); smg_strvec_push_dup(&argv, "/output");
    smg_sandbox_bind_system_libs(&argv);
    smg_strvec_push_dup(&argv, "--ro-bind"); smg_strvec_push_dup(&argv, self_exe); smg_strvec_push_dup(&argv, "/smg");
    smg_strvec_push_dup(&argv, "--ro-bind"); smg_strvec_push_dup(&argv, snap_path); smg_strvec_push_dup(&argv, "/input/setup.exe");
    smg_strvec_push_dup(&argv, "--bind"); smg_strvec_push_dup(&argv, work_dir); smg_strvec_push_dup(&argv, "/output");
    smg_strvec_push_dup(&argv, "--ro-bind-try"); smg_strvec_push_dup(&argv, "/var/lib/clamav"); smg_strvec_push_dup(&argv, "/var/lib/clamav");
    smg_strvec_push_dup(&argv, "--ro-bind-try"); smg_strvec_push_dup(&argv, "/etc/clamav/certs"); smg_strvec_push_dup(&argv, "/etc/clamav/certs");

    char *root = NULL;
    if (smg_is_ok(smg_data_root(&root))) {
        char *yd = smg_path_join(root, "yara");
        if (smg_path_is_dir(yd)) {
            smg_strvec_push_dup(&argv, "--ro-bind");
            smg_strvec_push_dup(&argv, yd);
            smg_strvec_push_dup(&argv, "/state/secure-my-games/yara");
        }
        free(yd);
        free(root);
    }

    smg_strvec_push_dup(&argv, "--");
    smg_strvec_push_dup(&argv, "/smg");
    smg_strvec_push_dup(&argv, "native-scan");

    const char **ptrs = calloc(argv.len + 1, sizeof(char *));
    for (size_t i = 0; i < argv.len; i++) ptrs[i] = argv.items[i];
    smg_proc_result_t r;
    smg_proc_run(ptrs, (timeout_s + 15) * 1000ULL, false, true, &r);
    free(ptrs);
    smg_strvec_free(&argv);
    free(self_exe);
    unlink(snap_path);
    free(snap_path);

    if (r.spawn_failed) {
        int e = r.spawn_errno;
        smg_proc_result_free(&r); free(canon);
        return smg_err_io("iniciar análisis nativo", "bwrap", e);
    }
    if (r.timed_out || r.exit_code != 0) {
        uint8_t code = (r.timed_out || r.exit_code == 124 || r.exit_code == 137) ? 46 : 44;
        char *se = smg_str_trim_dup(r.stderr_buf.data ? (const char *)r.stderr_buf.data : "");
        err = smg_err_new(code, "análisis nativo (%d): %s", r.exit_code, se ? se : "");
        free(se);
        smg_proc_result_free(&r); free(canon);
        return err;
    }
    smg_proc_result_free(&r);

    char *rpath = smg_path_join(work_dir, "native-report.json");
    if (!smg_path_is_regular_lstat(rpath)) {
        err = smg_err_new(44, "la salida aislada no es un archivo regular: %s", rpath);
        free(rpath); free(canon); return err;
    }
    yyjson_doc *doc = NULL;
    err = smg_json_read_file(rpath, &doc);
    free(rpath);
    if (!smg_is_ok(err)) { free(canon); return err; }

    err = smg_scan_report_from_json(yyjson_doc_get_root(doc), out_report);
    yyjson_doc_free(doc);
    if (!smg_is_ok(err)) { free(canon); return err; }

    if (strcmp(out_report->setup_sha256, digest) != 0) {
        smg_scan_report_free(out_report); free(canon);
        return smg_err_new(44, "el informe aislado no corresponde al SHA256 del instalador");
    }

    char *fdir = smg_path_join(work_dir, "files");
    if (!smg_path_is_dir_lstat(fdir)) {
        free(fdir); smg_scan_report_free(out_report); free(canon);
        return smg_err_new(44, "la extracción aislada no es un directorio");
    }
    DIR *d = opendir(fdir);
    if (d) {
        struct dirent *de;
        while ((de = readdir(d)) != NULL) {
            if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
            char *fp = smg_path_join(fdir, de->d_name);
            if (!smg_path_is_regular_lstat(fp)) {
                err = smg_err_new(44, "la salida aislada no es un archivo regular: %s", fp);
                free(fp);
                break;
            }
            free(fp);
        }
        closedir(d);
    }
    if (!smg_is_ok(err)) { free(fdir); smg_scan_report_free(out_report); free(canon); return err; }

    free(out_report->setup);
    out_report->setup = canon;
    free(out_report->extracted_to);
    out_report->extracted_to = fdir;
    return SMG_OK;
}

smg_err_t smg_native_stage(const char *work_dir,
                           const smg_scan_report_t *report,
                           const char *dest_dir,
                           char **out_stage_dir) {
    *out_stage_dir = NULL;
    char *nfiles = smg_path_join(work_dir, "native-files.json");
    if (!smg_path_is_regular_lstat(nfiles)) {
        smg_err_t err = smg_err_new(44, "la salida aislada no es un archivo regular: %s", nfiles);
        free(nfiles);
        return err;
    }
    yyjson_doc *doc = NULL;
    smg_err_t err = smg_json_read_file(nfiles, &doc);
    free(nfiles);
    if (!smg_is_ok(err)) return err;

    char *parent = smg_path_parent(dest_dir);
    if (!parent) { yyjson_doc_free(doc); return smg_err_new(44, "el destino debe tener un directorio padre"); }

    char *stage = NULL;
    err = smg_mktemp_dir_in(parent, ".smg-inno-", &stage);
    free(parent);
    if (!smg_is_ok(err)) { yyjson_doc_free(doc); return err; }

    char *fdir = smg_path_join(work_dir, "files");
    yyjson_val *arr = yyjson_doc_get_root(doc);
    size_t idx, max;
    yyjson_val *v;
    yyjson_arr_foreach(arr, idx, max, v) {
        uint64_t findex = smg_json_get_u64(v, "index", 0);
        const char *dest = smg_json_get_str(v, "destination");
        char *rel = native_relative_dest(dest);
        if (!rel) { err = smg_err_new(44, "destino Inno incompatible: %s", dest ? dest : ""); break; }

        char *sname = smg_scan_safe_name((size_t)findex, dest);
        char *src = smg_path_join(fdir, sname);
        free(sname);
        char *dst = smg_path_join(stage, rel);
        free(rel);

        char *dpar = smg_path_parent(dst);
        if (!dpar) { free(src); free(dst); err = smg_err_new(44, "archivo Inno sin directorio padre"); break; }
        err = smg_mkdir_p(dpar, 0755);
        free(dpar);

        if (smg_is_ok(err)) {
            if (rename(src, dst) != 0) {
                err = smg_copy_file(src, dst, 0644);
            }
        }
        if (smg_is_ok(err)) {
            char got_sha[65];
            err = smg_sha256_file(dst, got_sha);
            if (smg_is_ok(err)) {
                bool matched = false;
                for (size_t e = 0; e < report->embedded_count; e++) {
                    if (strcmp(report->embedded[e].destination, dest) == 0 &&
                        strcmp(report->embedded[e].sha256, got_sha) == 0) {
                        matched = true;
                        break;
                    }
                }
                if (!matched) {
                    err = smg_err_new(44, "archivo distinto al analizado: %s", dest);
                }
            }
        }
        free(src);
        free(dst);
        if (!smg_is_ok(err)) break;
    }

    free(fdir);
    yyjson_doc_free(doc);
    if (!smg_is_ok(err)) {
        smg_rm_rf(stage);
        free(stage);
        return err;
    }
    *out_stage_dir = stage;
    return SMG_OK;
}

static bool same_tree(const char *a, const char *b) {
    DIR *da = opendir(a);
    DIR *db = opendir(b);
    if (!da || !db) {
        if (da) closedir(da);
        if (db) closedir(db);
        return false;
    }
    smg_strvec_t ea, eb;
    smg_strvec_init(&ea); smg_strvec_init(&eb);
    struct dirent *de;
    while ((de = readdir(da)) != NULL) {
        if (strcmp(de->d_name, ".") && strcmp(de->d_name, "..")) smg_strvec_push_dup(&ea, de->d_name);
    }
    while ((de = readdir(db)) != NULL) {
        if (strcmp(de->d_name, ".") && strcmp(de->d_name, "..")) smg_strvec_push_dup(&eb, de->d_name);
    }
    closedir(da); closedir(db);
    smg_strvec_sort(&ea); smg_strvec_sort(&eb);

    bool ok = (ea.len == eb.len);
    for (size_t i = 0; ok && i < ea.len; i++) {
        if (strcmp(ea.items[i], eb.items[i]) != 0) { ok = false; break; }
        char *pa = smg_path_join(a, ea.items[i]);
        char *pb = smg_path_join(b, eb.items[i]);
        struct stat sa, sb;
        if (lstat(pa, &sa) != 0 || lstat(pb, &sb) != 0) ok = false;
        else if (S_ISDIR(sa.st_mode) && S_ISDIR(sb.st_mode)) ok = same_tree(pa, pb);
        else if (S_ISREG(sa.st_mode) && S_ISREG(sb.st_mode)) {
            if (sa.st_size != sb.st_size) ok = false;
            else {
                char ha[65], hb[65];
                smg_err_t e1 = smg_sha256_file(pa, ha);
                smg_err_t e2 = smg_sha256_file(pb, hb);
                ok = smg_is_ok(e1) && smg_is_ok(e2) && strcmp(ha, hb) == 0;
                smg_err_free(&e1); smg_err_free(&e2);
            }
        } else ok = false;
        free(pa); free(pb);
    }
    smg_strvec_free(&ea); smg_strvec_free(&eb);
    return ok;
}

smg_err_t smg_native_publish(const char *stage_dir, const char *dest_dir) {
    bool empty = false;
    smg_err_t err = SMG_OK;
    if (smg_path_exists(dest_dir)) {
        if (!smg_dir_is_empty(dest_dir, &empty, &err)) return err;
        if (empty) {
            rmdir(dest_dir);
            if (rename(stage_dir, dest_dir) != 0) {
                return smg_err_io("publicar instalación nativa", dest_dir, errno);
            }
            return SMG_OK;
        }
        if (same_tree(stage_dir, dest_dir)) {
            smg_rm_rf(stage_dir);
            return SMG_OK;
        }
        return smg_err_new(44, "el destino nativo contiene archivos distintos a los verificados");
    }
    if (rename(stage_dir, dest_dir) != 0) {
        return smg_err_io("publicar instalación nativa", dest_dir, errno);
    }
    return SMG_OK;
}
