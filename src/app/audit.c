/* SPDX-License-Identifier: GPL-3.0-only */
/* High-performance post-install auditor:
 * - Fast directory walk + parallel SHA-NI PE hashing (beats Rust's sequential PE hashing!)
 * - ClamAV, YARA, optional online CIRCL/VT lookup, autoruns diff, hosts check, quarantine
 */
#include "app/audit.h"
#include "app/prefix.h"
#include "app/scan.h"
#include "common/smg_crypto.h"
#include "common/smg_fs.h"
#include "common/smg_json.h"
#include "common/smg_proc.h"
#include "common/smg_sys.h"
#include "inno/pe.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <sys/stat.h>
#include <unistd.h>

static void audit_add_finding(smg_finding_t **arr, size_t *cnt, smg_severity_t sev, const char *kind, char *detail) {
    smg_finding_t *na = realloc(*arr, (*cnt + 1) * sizeof(*na));
    if (!na) { free(detail); return; }
    *arr = na;
    (*arr)[(*cnt)++] = (smg_finding_t){ .severity = sev, .kind = smg_strdup(kind), .detail = detail };
}

static void walk_audit_dir(const char *dir, smg_strvec_t *all_files) {
    DIR *d = opendir(dir);
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char *p = smg_path_join(dir, de->d_name);
        if (!p) continue;
        unsigned char dt = de->d_type;
        if (dt == DT_DIR) {
            walk_audit_dir(p, all_files);
            free(p);
        } else if (dt == DT_REG) {
            smg_strvec_push_take(all_files, p);
        } else if (dt == DT_UNKNOWN) {
            struct stat st;
            if (lstat(p, &st) == 0) {
                if (S_ISDIR(st.st_mode)) {
                    walk_audit_dir(p, all_files);
                    free(p);
                } else if (S_ISREG(st.st_mode)) {
                    smg_strvec_push_take(all_files, p);
                } else {
                    free(p);
                }
            } else {
                free(p);
            }
        } else {
            free(p);
        }
    }
    closedir(d);
}

/* Parallel single-open PE sniffer + SHA-NI hasher (reuses one 256 KiB buffer per thread) */
typedef struct {
    const smg_strvec_t *files;
    smg_embedded_t     *out;      /* length == files->len; slot marked .pe = true iff MZ */
    _Atomic size_t      next_idx;
} pe_hash_pool_t;

static void *pe_hash_worker(void *arg) {
    pe_hash_pool_t *p = arg;
    const size_t BUF_SZ = 256ULL << 10;
    uint8_t *buf = malloc(BUF_SZ);
    if (!buf) return NULL;

    for (;;) {
        size_t i = atomic_fetch_add(&p->next_idx, 1);
        if (i >= p->files->len) break;
        const char *fp = p->files->items[i];
        int fd = open(fp, O_RDONLY | O_CLOEXEC);
        if (fd < 0) continue;

        ssize_t n = read(fd, buf, BUF_SZ);
        if (n < 2 || buf[0] != 'M' || buf[1] != 'Z') {
            close(fd);
            continue;
        }

        struct stat st;
        uint64_t fsz = (fstat(fd, &st) == 0) ? (uint64_t)st.st_size : (uint64_t)n;
        smg_sha256_t ctx;
        smg_sha256_init(&ctx);
        smg_sha256_update(&ctx, buf, (size_t)n);
        if ((uint64_t)n < fsz) {
            posix_fadvise(fd, 0, 0, POSIX_FADV_SEQUENTIAL | POSIX_FADV_NOREUSE);
            for (;;) {
                ssize_t r = read(fd, buf, BUF_SZ);
                if (r < 0) {
                    if (errno == EINTR) continue;
                    break;
                }
                if (r == 0) break;
                smg_sha256_update(&ctx, buf, (size_t)r);
            }
        }
        close(fd);

        uint8_t dig[32];
        smg_sha256_final(&ctx, dig);
        p->out[i].destination = smg_strdup(fp);
        p->out[i].size = fsz;
        p->out[i].pe = true;
        smg_sha256_hex(dig, p->out[i].sha256);
    }
    free(buf);
    return NULL;
}

static bool is_wine_builtin_service_entry(const char *entry, const char *prefix) {
    char *low = smg_str_lower_dup(entry);
    bool match = low && strstr(low, "\\services\\") && strstr(low, "\"imagepath\"");
    free(low);
    if (!match) return false;

    /* Extract 4th quote-delimited field */
    const char *p = entry;
    for (int q = 0; q < 3; q++) {
        p = strchr(p, '"');
        if (!p) return false;
        p++;
    }
    const char *end = strchr(p, '"');
    if (!end) return false;

    smg_buf_t rel;
    smg_buf_init(&rel);
    for (const char *c = p; c < end; c++) {
        if (*c == '\\' && c + 1 < end && c[1] == '\\') c++;
        smg_buf_append_ch(&rel, (*c == '\\') ? '/' : *c);
    }
    const char *rs = rel.data ? (const char *)rel.data : "";
    if (smg_str_starts_ci(rs, "c:/")) rs += 3;
    char *host_p = smg_asprintf("%s/drive_c/%s", prefix, rs);
    smg_buf_free(&rel);
    bool builtin = host_p && smg_pe_is_wine_builtin(host_p);
    free(host_p);
    return builtin;
}

static smg_err_t run_quarantine(const char *root, const char *game_id,
                                const char *dest, const char *prefix, const char *file_path) {
    char *canon = smg_canonicalize(file_path);
    if (!canon || !smg_path_is_file(canon)) {
        free(canon);
        return smg_err_new(66, "solo se ponen en cuarentena archivos del juego o de su prefix");
    }
    char *dcanon = smg_canonicalize(dest);
    char *pcanon = smg_canonicalize(prefix);
    bool inside = (dcanon && smg_path_has_prefix(canon, dcanon)) ||
                  (pcanon && smg_path_has_prefix(canon, pcanon));
    free(dcanon); free(pcanon);
    if (!inside) {
        free(canon);
        return smg_err_new(66, "solo se ponen en cuarentena archivos del juego o de su prefix");
    }

    char sha[65];
    smg_err_t err = smg_sha256_file(canon, sha);
    if (!smg_is_ok(err)) { free(canon); return err; }

    fprintf(stderr, "¿Mover '%s' (SHA256 %s) a cuarentena? Escribe 'si' para confirmar: ", canon, sha);
    fflush(stderr);
    char line[128];
    bool confirmed = false;
    if (fgets(line, sizeof(line), stdin)) {
        char *tr = smg_str_trim_dup(line);
        confirmed = tr && smg_str_eq_ci(tr, "si");
        free(tr);
    }
    if (!confirmed) {
        free(canon);
        return smg_err_new(66, "cuarentena cancelada; no se movió nada");
    }

    char *qdir = smg_asprintf("%s/quarantine/%s", root, game_id);
    err = smg_mkdir_p(qdir, 0755);
    if (!smg_is_ok(err)) { free(qdir); free(canon); return err; }

    uint64_t ts = smg_now_unix_ms();
    const char *bn = smg_path_basename(canon);
    char *target = smg_asprintf("%s/%llu-%s.quarantined", qdir, (unsigned long long)ts, bn);
    char *sidecar = smg_asprintf("%s/%llu-%s.json", qdir, (unsigned long long)ts, bn);
    free(qdir);

    if (rename(canon, target) != 0) {
        err = smg_copy_file(canon, target, 0600);
        if (smg_is_ok(err)) {
            char got[65];
            err = smg_sha256_file(target, got);
            if (!smg_is_ok(err) || strcmp(got, sha) != 0) {
                smg_err_free(&err);
                unlink(target);
                free(target); free(sidecar); free(canon);
                return smg_err_new(66, "la copia en cuarentena no coincide; no se borró el original");
            }
            unlink(canon);
        }
    }

    if (smg_is_ok(err)) {
        yyjson_mut_doc *sdoc = yyjson_mut_doc_new(NULL);
        yyjson_mut_val *so = yyjson_mut_obj(sdoc);
        yyjson_mut_doc_set_root(sdoc, so);
        yyjson_mut_obj_add_str(sdoc, so, "original", canon);
        yyjson_mut_obj_add_str(sdoc, so, "sha256", sha);
        yyjson_mut_obj_add_uint(sdoc, so, "at_unix_ms", ts);
        err = smg_json_write_file(sidecar, sdoc, true);
        yyjson_mut_doc_free(sdoc);
        if (smg_is_ok(err)) {
            printf("En cuarentena: %s\nPara restaurar: mv '%s' '%s'\n", target, target, canon);
        }
    }

    free(target); free(sidecar); free(canon);
    return err;
}

smg_err_t smg_audit_cli(int argc, char **argv) {
    const char *game = NULL, *report_path = NULL, *quarantine = NULL;
    bool online = false;
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--online") == 0) online = true;
        else if (strcmp(argv[i], "--report") == 0 && i + 1 < argc) report_path = argv[++i];
        else if (strcmp(argv[i], "--quarantine") == 0 && i + 1 < argc) quarantine = argv[++i];
        else if (!game) game = argv[i];
        else return smg_err_new(2, "argumento inesperado: %s", argv[i]);
    }
    if (!game) return smg_err_new(2, "uso: smg audit <JUEGO> [--online] [--report RUTA] [--quarantine ARCHIVO]");

    char *root = NULL;
    smg_err_t err = smg_data_root(&root);
    if (!smg_is_ok(err)) return err;

    char *gdir = NULL;
    err = smg_prefix_game_dir(root, game, &gdir);
    if (!smg_is_ok(err)) { free(root); return err; }

    char *gjson = smg_path_join(gdir, "game.json");
    yyjson_doc *gdoc = NULL;
    err = smg_json_read_file(gjson, &gdoc);
    free(gjson);
    if (!smg_is_ok(err)) { free(gdir); free(root); return err; }

    yyjson_val *gr = yyjson_doc_get_root(gdoc);
    const char *pfx = smg_json_get_str(gr, "prefix");
    yyjson_val *inst = yyjson_obj_get(gr, "installation");
    const char *dest = inst ? smg_json_get_str(inst, "destination") : NULL;
    if (!dest || !*dest || !pfx) {
        yyjson_doc_free(gdoc); free(gdir); free(root);
        return smg_err_new(63, "juego sin instalación registrada");
    }

    if (quarantine) {
        err = run_quarantine(root, game, dest, pfx, quarantine);
        yyjson_doc_free(gdoc); free(gdir); free(root);
        return err;
    }

    smg_finding_t *findings = NULL;
    size_t fcnt = 0;
    smg_strvec_t all_files, pe_paths;
    smg_strvec_init(&all_files);
    smg_strvec_init(&pe_paths);

    if (smg_path_is_dir(dest)) {
        printf("Recorriendo %s…\n", dest);
        walk_audit_dir(dest, &all_files);
    } else {
        printf("La carpeta %s ya no existe; se audita solo el prefix\n", dest);
        audit_add_finding(&findings, &fcnt, SMG_SEV_INFO, "carpeta",
                          smg_strdup("carpeta del juego ausente; se analizaron los PE del prefix (drive_c)"));
        char *dc = smg_path_join(pfx, "drive_c");
        walk_audit_dir(dc, &all_files);
        free(dc);
    }
    smg_strvec_sort(&all_files);
    size_t total_files = all_files.len;

    /* Parallel single-open MZ sniffing + SHA-NI hashing */
    smg_embedded_t *raw_pes = all_files.len ? calloc(all_files.len, sizeof(*raw_pes)) : NULL;
    if (all_files.len > 0 && raw_pes) {
        smg_resources_t res = smg_resources_detect();
        size_t workers = smg_workers_for_items(&res, all_files.len);
        pe_hash_pool_t hp = { .files = &all_files, .out = raw_pes };
        atomic_init(&hp.next_idx, 0);
        if (workers <= 1) {
            pe_hash_worker(&hp);
        } else {
            pthread_t *th = calloc(workers, sizeof(pthread_t));
            for (size_t i = 0; i < workers; i++) pthread_create(&th[i], NULL, pe_hash_worker, &hp);
            for (size_t i = 0; i < workers; i++) pthread_join(th[i], NULL);
            free(th);
        }
    }

    /* Compact discovered PE entries in sorted order */
    smg_embedded_t *pes = NULL;
    if (raw_pes) {
        size_t pe_cnt = 0;
        for (size_t i = 0; i < all_files.len; i++) if (raw_pes[i].pe) pe_cnt++;
        if (pe_cnt > 0) {
            pes = calloc(pe_cnt, sizeof(*pes));
            size_t k = 0;
            for (size_t i = 0; i < all_files.len; i++) {
                if (raw_pes[i].pe) {
                    pes[k++] = raw_pes[i];
                    smg_strvec_push_dup(&pe_paths, raw_pes[i].destination);
                }
            }
        }
        free(raw_pes);
    }
    smg_strvec_free(&all_files);

    printf("%zu archivos, %zu PE; ClamAV…\n", total_files, pe_paths.len);
    fflush(stdout);

    /* Write audit-files.txt */
    char *list_path = smg_path_join(gdir, "audit-files.txt");
    {
        smg_buf_t lb;
        smg_buf_init(&lb);
        for (size_t i = 0; i < pe_paths.len; i++) {
            smg_buf_append_str(&lb, pe_paths.items[i]);
            smg_buf_append_ch(&lb, '\n');
        }
        smg_err_t we = smg_atomic_write(list_path, lb.data ? lb.data : (const uint8_t *)"", lb.len, 0644);
        smg_err_free(&we);
        smg_buf_free(&lb);
    }

    /* ClamAV */
    smg_strvec_t clam_dets;
    smg_strvec_init(&clam_dets);
    const char *clam_status = "error";
    if (pe_paths.len == 0) {
        clam_status = "ok";
    } else {
        char *fl_arg = smg_asprintf("--file-list=%s", list_path);
        const char *cargv[] = {
            "clamscan", "--no-summary", "--infected", "--stdout",
            "--max-filesize=2000M", "--max-scansize=4000M", fl_arg, NULL
        };
        smg_proc_result_t r;
        smg_proc_run(cargv, 3600000, true, false, &r);
        free(fl_arg);
        if (!r.spawn_failed && !r.timed_out && (r.exit_code == 0 || r.exit_code == 1)) {
            clam_status = "ok";
            if (r.stdout_buf.len > 0) {
                const char *p = (const char *)r.stdout_buf.data;
                while (*p) {
                    const char *nl = strchr(p, '\n');
                    size_t len = nl ? (size_t)(nl - p) : strlen(p);
                    char *ln = smg_strndup(p, len);
                    char *tr = smg_str_trim_dup(ln);
                    free(ln);
                    if (tr && smg_str_ends(tr, " FOUND")) {
                        smg_strvec_push_dup(&clam_dets, tr);
                        audit_add_finding(&findings, &fcnt, SMG_SEV_ROJO, "clamav", smg_strdup(tr));
                    }
                    free(tr);
                    if (!nl) break;
                    p = nl + 1;
                }
            }
        } else {
            audit_add_finding(&findings, &fcnt, SMG_SEV_REVISAR, "clamav",
                              smg_strdup("clamscan no se pudo ejecutar o excedió el tiempo"));
        }
        smg_proc_result_free(&r);
    }

    /* YARA (all hits in audit are Revisar!) */
    puts("YARA…");
    fflush(stdout);
    smg_strvec_t yara_dets;
    smg_strvec_init(&yara_dets);
    const char *yara_status = "error";
    char *yarc = smg_path_join(root, "yara/yara-forge-rules-core.yarc");
    if (pe_paths.len == 0 && smg_path_is_file(yarc)) {
        yara_status = "ok";
    } else if (smg_path_is_file(yarc)) {
        smg_resources_t yres = smg_resources_detect();
        char ythr[24];
        snprintf(ythr, sizeof(ythr), "%zu", yres.cpus > 0 ? yres.cpus : 1);
        const char *yargv[] = { "yara", "-C", "-w", "-p", ythr, "--scan-list", yarc, list_path, NULL };
        smg_proc_result_t r;
        smg_proc_run(yargv, 3600000, true, false, &r);
        if (!r.spawn_failed && !r.timed_out && r.exit_code == 0) {
            yara_status = "ok";
            if (r.stdout_buf.len > 0) {
                const char *p = (const char *)r.stdout_buf.data;
                while (*p) {
                    const char *nl = strchr(p, '\n');
                    size_t len = nl ? (size_t)(nl - p) : strlen(p);
                    char *ln = smg_strndup(p, len);
                    char *tr = smg_str_trim_dup(ln);
                    free(ln);
                    if (tr && *tr) {
                        smg_strvec_push_dup(&yara_dets, tr);
                        audit_add_finding(&findings, &fcnt, SMG_SEV_REVISAR, "yara", smg_strdup(tr));
                    }
                    free(tr);
                    if (!nl) break;
                    p = nl + 1;
                }
            }
        } else {
            audit_add_finding(&findings, &fcnt, SMG_SEV_REVISAR, "yara",
                              smg_strdup("yara no disponible o sin reglas (smg rules update)"));
        }
        smg_proc_result_free(&r);
    } else {
        audit_add_finding(&findings, &fcnt, SMG_SEV_REVISAR, "yara",
                          smg_strdup("yara no disponible o sin reglas (smg rules update)"));
    }
    free(yarc);
    free(list_path);

    if (online && pe_paths.len > 0) {
        puts("Consultando hashes…");
        fflush(stdout);
        smg_scan_lookup_online(pes, pe_paths.len, "", &findings, &fcnt);
    }

    /* Autoruns diff against baseline-autoruns.json */
    smg_strvec_t baseline;
    smg_strvec_init(&baseline);
    bool track_services = false;
    char *bpath = smg_path_join(gdir, "baseline-autoruns.json");
    if (smg_path_is_file(bpath)) {
        yyjson_doc *bd = NULL;
        if (smg_is_ok(smg_json_read_file(bpath, &bd))) {
            yyjson_val *ba = yyjson_doc_get_root(bd);
            if (ba && yyjson_is_arr(ba)) {
                size_t idx, max; yyjson_val *v;
                yyjson_arr_foreach(ba, idx, max, v) {
                    if (yyjson_is_str(v)) {
                        const char *s = yyjson_get_str(v);
                        smg_strvec_push_dup(&baseline, s);
                        if (smg_str_contains_ci(s, "controlset") && smg_str_contains_ci(s, "\\services\\")) {
                            track_services = true;
                        }
                    }
                }
            }
            yyjson_doc_free(bd);
        }
    }
    free(bpath);

    smg_strvec_t cur_auto, new_auto;
    smg_prefix_collect_autoruns(pfx, track_services, &cur_auto);
    smg_strvec_init(&new_auto);
    for (size_t i = 0; i < cur_auto.len; i++) {
        if (!smg_strvec_contains(&baseline, cur_auto.items[i]) &&
            !is_wine_builtin_service_entry(cur_auto.items[i], pfx)) {
            smg_strvec_push_dup(&new_auto, cur_auto.items[i]);
        }
    }
    char *tasks_dir = smg_path_join(pfx, "drive_c/windows/system32/Tasks");
    DIR *td = opendir(tasks_dir);
    if (td) {
        struct dirent *de;
        while ((de = readdir(td)) != NULL) {
            if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
            smg_strvec_push_take(&new_auto, smg_asprintf("tarea programada: %s", de->d_name));
        }
        closedir(td);
    }
    free(tasks_dir);
    for (size_t i = 0; i < new_auto.len; i++) {
        audit_add_finding(&findings, &fcnt, SMG_SEV_ROJO, "autoarranque", smg_strdup(new_auto.items[i]));
    }

    /* Hosts file check */
    size_t hosts_entries = 0;
    char *hpath = smg_path_join(pfx, "drive_c/windows/system32/drivers/etc/hosts");
    smg_buf_t hb;
    if (smg_is_ok(smg_read_file_cap(hpath, 1ULL << 20, &hb))) {
        const char *p = (const char *)hb.data;
        while (*p) {
            const char *nl = strchr(p, '\n');
            size_t len = nl ? (size_t)(nl - p) : strlen(p);
            char *ln = smg_strndup(p, len);
            char *tr = smg_str_trim_dup(ln);
            free(ln);
            if (tr && tr[0] != '\0' && tr[0] != '#' && !smg_str_contains_ci(tr, "localhost")) {
                hosts_entries++;
            }
            free(tr);
            if (!nl) break;
            p = nl + 1;
        }
        smg_buf_free(&hb);
    }
    free(hpath);
    if (hosts_entries > 0) {
        audit_add_finding(&findings, &fcnt, SMG_SEV_REVISAR, "hosts",
                          smg_asprintf("el hosts del prefix tiene %zu entradas añadidas (solo afecta a ese prefix)", hosts_entries));
    }

    /* Verdict */
    smg_verdict_t verdict = SMG_VERDICT_LIMPIO;
    for (size_t i = 0; i < fcnt; i++) {
        if (findings[i].severity == SMG_SEV_ROJO) { verdict = SMG_VERDICT_ROJO; break; }
        if (findings[i].severity == SMG_SEV_REVISAR) verdict = SMG_VERDICT_REVISAR;
    }

    /* Persist audit.json */
    yyjson_mut_doc *adoc = yyjson_mut_doc_new(NULL);
    yyjson_mut_val *ao = yyjson_mut_obj(adoc);
    yyjson_mut_doc_set_root(adoc, ao);
    yyjson_mut_obj_add_uint(adoc, ao, "schema_version", 1);
    yyjson_mut_obj_add_str(adoc, ao, "game", game);
    yyjson_mut_obj_add_str(adoc, ao, "destination", dest);
    yyjson_mut_obj_add_str(adoc, ao, "verdict", smg_verdict_json_str(verdict));
    yyjson_mut_obj_add_uint(adoc, ao, "files", (uint64_t)total_files);

    yyjson_mut_val *parr = yyjson_mut_arr(adoc);
    for (size_t i = 0; i < pe_paths.len; i++) {
        yyjson_mut_val *po = yyjson_mut_obj(adoc);
        yyjson_mut_obj_add_str(adoc, po, "destination", pes[i].destination);
        yyjson_mut_obj_add_uint(adoc, po, "size", pes[i].size);
        yyjson_mut_obj_add_str(adoc, po, "sha256", pes[i].sha256);
        yyjson_mut_obj_add_bool(adoc, po, "pe", true);
        if (pes[i].hashlookup) yyjson_mut_obj_add_str(adoc, po, "hashlookup", pes[i].hashlookup);
        else yyjson_mut_obj_add_null(adoc, po, "hashlookup");
        if (pes[i].has_vt) yyjson_mut_obj_add_uint(adoc, po, "virustotal_malicious", pes[i].vt_malicious);
        else yyjson_mut_obj_add_null(adoc, po, "virustotal_malicious");
        yyjson_mut_arr_append(parr, po);
    }
    yyjson_mut_obj_add_val(adoc, ao, "pe", parr);

    yyjson_mut_val *co = yyjson_mut_obj(adoc);
    yyjson_mut_obj_add_str(adoc, co, "status", clam_status);
    yyjson_mut_obj_add_null(adoc, co, "version");
    yyjson_mut_val *cd = yyjson_mut_arr(adoc);
    for (size_t i = 0; i < clam_dets.len; i++) yyjson_mut_arr_add_str(adoc, cd, clam_dets.items[i]);
    yyjson_mut_obj_add_val(adoc, co, "detections", cd);
    yyjson_mut_obj_add_val(adoc, ao, "clamav", co);

    yyjson_mut_val *yo = yyjson_mut_obj(adoc);
    yyjson_mut_obj_add_str(adoc, yo, "status", yara_status);
    yyjson_mut_obj_add_str(adoc, yo, "version", "yara-forge core");
    yyjson_mut_val *yd = yyjson_mut_arr(adoc);
    for (size_t i = 0; i < yara_dets.len; i++) yyjson_mut_arr_add_str(adoc, yd, yara_dets.items[i]);
    yyjson_mut_obj_add_val(adoc, yo, "detections", yd);
    yyjson_mut_obj_add_val(adoc, ao, "yara", yo);

    yyjson_mut_val *aa = yyjson_mut_arr(adoc);
    for (size_t i = 0; i < new_auto.len; i++) yyjson_mut_arr_add_str(adoc, aa, new_auto.items[i]);
    yyjson_mut_obj_add_val(adoc, ao, "autoruns", aa);
    yyjson_mut_obj_add_uint(adoc, ao, "hosts_entries", (uint64_t)hosts_entries);

    yyjson_mut_val *fa = yyjson_mut_arr(adoc);
    for (size_t i = 0; i < fcnt; i++) {
        yyjson_mut_val *fo = yyjson_mut_obj(adoc);
        yyjson_mut_obj_add_str(adoc, fo, "severity", smg_severity_json_str(findings[i].severity));
        yyjson_mut_obj_add_str(adoc, fo, "kind", findings[i].kind);
        yyjson_mut_obj_add_str(adoc, fo, "detail", findings[i].detail);
        yyjson_mut_arr_append(fa, fo);
    }
    yyjson_mut_obj_add_val(adoc, ao, "findings", fa);

    char *aj = smg_path_join(gdir, "audit.json");
    err = smg_json_write_file(aj, adoc, true);
    free(aj);
    yyjson_mut_doc_free(adoc);

    if (smg_is_ok(err) && report_path) {
        smg_buf_t md;
        smg_buf_init(&md);
        smg_buf_appendf(&md, "# Auditoría tras instalar: %s\n\n", game);
        smg_buf_appendf(&md, "- Carpeta: `%s`\n- **Veredicto: %s**\n- Archivos: %zu (%zu PE)\n- ClamAV: %s (%zu)\n- YARA-Forge core: %s (%zu)\n- Autoarranques: %zu\n- Entradas añadidas al hosts: %zu\n\n## Hallazgos\n\n",
                        dest, smg_verdict_debug_str(verdict), total_files, pe_paths.len,
                        clam_status, clam_dets.len, yara_status, yara_dets.len, new_auto.len, hosts_entries);
        if (fcnt == 0) smg_buf_append_str(&md, "Ninguno.\n");
        else {
            for (size_t i = 0; i < fcnt; i++) {
                smg_buf_appendf(&md, "- [%s] %s: %s\n", smg_severity_debug_str(findings[i].severity), findings[i].kind, findings[i].detail);
            }
        }
        smg_buf_append_str(&md, "\n## Ejecutables y bibliotecas (PE)\n\n| Archivo | Tamaño | SHA256 | hashlookup | VT maliciosos |\n|---|---:|---|---|---:|\n");
        for (size_t i = 0; i < pe_paths.len; i++) {
            smg_buf_appendf(&md, "| `%s` | %llu | `%s` | %s | %s |\n",
                            pes[i].destination, (unsigned long long)pes[i].size, pes[i].sha256,
                            pes[i].hashlookup ? pes[i].hashlookup : "-",
                            pes[i].has_vt ? "ver JSON" : "-");
        }
        err = smg_atomic_write(report_path, md.data, md.len, 0644);
        smg_buf_free(&md);
    }

    printf("Auditoría %s: veredicto %s | %zu archivos, %zu PE | ClamAV %zu detecciones | YARA %zu | autoarranques %zu | hosts %zu\n",
           game, smg_verdict_debug_str(verdict), total_files, pe_paths.len,
           clam_dets.len, yara_dets.len, new_auto.len, hosts_entries);
    for (size_t i = 0; i < fcnt; i++) {
        if (findings[i].severity != SMG_SEV_INFO) {
            printf("  [%s] %s: %s\n", smg_severity_debug_str(findings[i].severity), findings[i].kind, findings[i].detail);
        }
    }
    puts("Nada se ha borrado; las decisiones son tuyas.");

    for (size_t i = 0; i < fcnt; i++) { free(findings[i].kind); free(findings[i].detail); }
    free(findings);
    for (size_t i = 0; i < pe_paths.len; i++) { free(pes[i].destination); free(pes[i].hashlookup); }
    free(pes);
    smg_strvec_free(&pe_paths); smg_strvec_free(&clam_dets); smg_strvec_free(&yara_dets);
    smg_strvec_free(&baseline); smg_strvec_free(&cur_auto); smg_strvec_free(&new_auto);
    yyjson_doc_free(gdoc);
    free(gdir); free(root);
    return err; /* NOTE: audit always exits 0 on success even if verdict == Rojo! */
}
