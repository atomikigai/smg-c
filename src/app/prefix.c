/* SPDX-License-Identifier: GPL-3.0-only */
#include "app/prefix.h"
#include "app/runtime.h"
#include "app/sandbox.h"
#include "app/shortcut.h"
#include "common/smg_fs.h"
#include "common/smg_json.h"
#include "common/smg_proc.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

smg_err_t smg_prefix_validate_id(const char *id) {
    if (!id) return smg_err_new(23, "id inválido; usa 1–80 letras ASCII, números, guion o guion bajo");
    size_t len = 0;
    for (const char *p = id; *p; p++, len++) {
        unsigned char c = (unsigned char)*p;
        if (!(isalnum(c) || c == '-' || c == '_')) {
            return smg_err_new(23, "id inválido; usa 1–80 letras ASCII, números, guion o guion bajo");
        }
    }
    if (len == 0 || len > 80) {
        return smg_err_new(23, "id inválido; usa 1–80 letras ASCII, números, guion o guion bajo");
    }
    return SMG_OK;
}

smg_err_t smg_prefix_game_dir(const char *root, const char *id, char **out_dir) {
    *out_dir = NULL;
    smg_err_t err = smg_prefix_validate_id(id);
    if (!smg_is_ok(err)) return err;

    char *games = smg_path_join(root, "games");
    if (smg_path_is_symlink(games)) {
        free(games);
        return smg_err_new(23, "games es un enlace simbólico; usa un directorio de store propio");
    }
    char *gdir = smg_path_join(games, id);
    free(games);
    if (smg_path_is_symlink(gdir)) {
        free(gdir);
        return smg_err_new(23, "el juego es un enlace externo; no se modifica");
    }
    *out_dir = gdir;
    return SMG_OK;
}

smg_err_t smg_prefix_operation_lock(const char *game_dir, int *out_fd) {
    *out_fd = -1;
    char *lpath = smg_path_join(game_dir, "operation.lock");
    bool busy = false;
    smg_err_t err = smg_flock_nb(lpath, out_fd, &busy);
    free(lpath);
    if (!smg_is_ok(err)) return err;
    if (busy) {
        return smg_err_new(68, "este juego está abierto o tiene otra operación en curso; ciérralo y reintenta");
    }
    return SMG_OK;
}

bool smg_prefix_ready(const char *prefix) {
    if (!smg_path_is_dir_lstat(prefix)) return false;
    char *dc = smg_path_join(prefix, "drive_c");
    char *sr = smg_path_join(prefix, "system.reg");
    char *ur = smg_path_join(prefix, "user.reg");
    struct stat st1, st2;
    bool ok = smg_path_is_dir(dc) &&
              stat(sr, &st1) == 0 && S_ISREG(st1.st_mode) && st1.st_size > 0 &&
              stat(ur, &st2) == 0 && S_ISREG(st2.st_mode) && st2.st_size > 0;
    free(dc); free(sr); free(ur);
    return ok;
}

static void parse_reg_autoruns(const char *reg_path, bool include_services, smg_strvec_t *out) {
    smg_buf_t b;
    smg_err_t err = smg_read_file_cap(reg_path, 32ULL << 20, &b);
    if (!smg_is_ok(err)) { smg_err_free(&err); return; }

    char *section = NULL;
    const char *p = (const char *)b.data;
    while (*p) {
        const char *nl = strchr(p, '\n');
        size_t len = nl ? (size_t)(nl - p) : strlen(p);
        while (len > 0 && (p[len - 1] == '\r' || p[len - 1] == ' ' || p[len - 1] == '\t')) len--;
        const char *s = p;
        while (len > 0 && (*s == ' ' || *s == '\t')) { s++; len--; }

        if (len > 2 && s[0] == '[') {
            const char *rb = memrchr(s, ']', len);
            if (rb) {
                free(section);
                char *raw_sec = smg_strndup(s, (size_t)(rb - s) + 1);
                section = smg_str_lower_dup(raw_sec);
                free(raw_sec);
            }
        } else if (section && len > 1 && s[0] == '"') {
            char *line = smg_strndup(s, len);
            char *low = smg_str_lower_dup(line);
            bool emit = false;

            if (include_services && smg_str_starts(section, "[system\\") &&
                strstr(section, "controlset") && strstr(section, "\\services\\") &&
                smg_str_starts(low, "\"imagepath\"")) {
                emit = true;
            } else {
                static const char *const watched[] = {
                    "\\currentversion\\run]",
                    "\\currentversion\\runonce]",
                    "\\currentversion\\runservices",
                    "\\currentversion\\winlogon]",
                    "\\image file execution options\\",
                    "\\windows defender",
                    "\\currentversion\\policies\\explorer\\run"
                };
                bool match = false;
                for (size_t i = 0; i < 7; i++) {
                    if (strstr(section, watched[i])) { match = true; break; }
                }
                if (match) {
                    emit = true;
                    if (strstr(section, "\\currentversion\\winlogon]")) {
                        if (!smg_str_starts(low, "\"shell\"") && !smg_str_starts(low, "\"userinit\"")) {
                            emit = false;
                        } else if (strcmp(low, "\"shell\"=\"explorer.exe\"") == 0) {
                            emit = false;
                        }
                    } else if (strstr(section, "\\image file execution options\\")) {
                        if (smg_str_starts(low, "\"globalflag\"")) emit = false;
                    }
                }
            }

            if (emit) {
                char *entry = smg_asprintf("%s %s", section, line);
                if (entry) smg_strvec_push_take(out, entry);
            }
            free(low);
            free(line);
        }

        if (!nl) break;
        p = nl + 1;
    }

    free(section);
    smg_buf_free(&b);
}

void smg_prefix_collect_autoruns(const char *prefix, bool include_services, smg_strvec_t *out) {
    smg_strvec_init(out);
    char *sr = smg_path_join(prefix, "system.reg");
    char *ur = smg_path_join(prefix, "user.reg");
    parse_reg_autoruns(sr, include_services, out);
    parse_reg_autoruns(ur, include_services, out);
    free(sr);
    free(ur);
    smg_strvec_sort_dedup(out);
}

smg_err_t smg_prefix_stop(const char *game_dir, const char *runtime, const char *prefix) {
    char *expected_pfx = smg_path_join(game_dir, "prefix");
    if (strcmp(prefix, expected_pfx) != 0 || smg_path_is_symlink(prefix)) {
        free(expected_pfx);
        return smg_err_new(23, "metadata o ruta prefix externa; no se ejecuta wineserver sobre otro prefix");
    }
    free(expected_pfx);

    if (!smg_path_exists(prefix)) return SMG_OK;

    smg_box_spec_t spec = {
        .game_dir = game_dir,
        .runtime = runtime,
        .prefix = prefix,
        .network = false,
        .gpu = false,
        .audio = false,
        .display = { .kind = SMG_DISP_NONE, .num = 0 },
        .memory_limit = 0,
    };
    const char *prog[] = { "/bin/sh", "-c", "wineserver -k; wineserver -w; exit 0", NULL };
    smg_strvec_t argv;
    smg_err_t err = smg_sandbox_build_argv(&spec, NULL, prog, &argv);
    if (!smg_is_ok(err)) return err;

    const char **ptrs = calloc(argv.len + 1, sizeof(char *));
    for (size_t i = 0; i < argv.len; i++) ptrs[i] = argv.items[i];
    smg_proc_result_t r;
    smg_proc_run(ptrs, 15000, false, false, &r);
    free(ptrs);
    smg_strvec_free(&argv);

    if (r.spawn_failed) {
        int e = r.spawn_errno;
        smg_proc_result_free(&r);
        return smg_err_io("detener wineserver", prefix, e);
    }
    bool ok = !r.timed_out && (r.exit_code == 0 || r.exit_code == 1);
    smg_proc_result_free(&r);
    if (!ok) return smg_err_new(31, "wineserver no terminó en 15 s");
    return SMG_OK;
}

static smg_err_t write_game_meta(const char *game_dir, const char *id, const char *runtime,
                                 const char *prefix, uint64_t created_ms, const char *status) {
    yyjson_mut_doc *doc = yyjson_mut_doc_new(NULL);
    yyjson_mut_val *obj = yyjson_mut_obj(doc);
    yyjson_mut_doc_set_root(doc, obj);
    yyjson_mut_obj_add_uint(doc, obj, "schema_version", 1);
    yyjson_mut_obj_add_str(doc, obj, "id", id);
    yyjson_mut_obj_add_str(doc, obj, "runtime", runtime);
    yyjson_mut_obj_add_str(doc, obj, "prefix", prefix);
    yyjson_mut_obj_add_uint(doc, obj, "created_at_unix_ms", created_ms);
    yyjson_mut_obj_add_uint(doc, obj, "updated_at_unix_ms", smg_now_unix_ms());
    yyjson_mut_obj_add_str(doc, obj, "status", status);
    char *gjson = smg_path_join(game_dir, "game.json");
    smg_err_t err = smg_json_write_file(gjson, doc, false);
    free(gjson);
    yyjson_mut_doc_free(doc);
    return err;
}

static smg_err_t boot_fresh_prefix(const char *game_dir, const char *runtime,
                                   const char *prefix, uint64_t timeout_s) {
    char *log_path = smg_path_join(game_dir, "wineboot.log");
    uint64_t sim_fails = 0;
    const char *sim_env = getenv("SMG_TEST_BOOT_FAILURES");
    if (sim_env) smg_parse_u64(sim_env, &sim_fails);

    smg_err_t last_err = SMG_OK;
    for (unsigned attempt = 1; attempt <= 3; attempt++) {
        smg_err_free(&last_err);

        if (sim_fails > 0 && attempt <= sim_fails) {
            last_err = smg_err_new(30, "wineboot falló");
        } else {
            smg_env_kv_t envs[] = {
                { "WINEDEBUG", "-all" },
                { "WINEDLLOVERRIDES", "mscoree,mshtml,winemenubuilder.exe=" },
            };
            smg_box_spec_t spec = {
                .game_dir = game_dir,
                .runtime = runtime,
                .prefix = prefix,
                .network = false,
                .gpu = false,
                .audio = false,
                .display = { .kind = SMG_DISP_NONE, .num = 0 },
                .memory_limit = 0,
                .env = envs,
                .env_count = 2,
            };
            const char *wargs[] = { "wineboot", "-i", NULL };
            smg_strvec_t argv;
            last_err = smg_sandbox_build_wine_argv(&spec, NULL, "/smg/data", wargs, &argv);
            if (smg_is_ok(last_err)) {
                int log_fd = open(log_path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
                const char **ptrs = calloc(argv.len + 1, sizeof(char *));
                for (size_t i = 0; i < argv.len; i++) ptrs[i] = argv.items[i];
                int spawn_err = 0;
                pid_t pid = smg_proc_spawn_fds(ptrs, -1, -1, log_fd >= 0 ? log_fd : -1, true, &spawn_err);
                if (log_fd >= 0) close(log_fd);
                free(ptrs);
                smg_strvec_free(&argv);

                if (pid < 0) {
                    last_err = smg_err_io("iniciar wineboot", log_path, spawn_err);
                } else {
                    int wst = 0;
                    bool timed_out = false;
                    smg_proc_wait_timeout(pid, timeout_s * 1000ULL, 50, &wst, &timed_out);
                    if (timed_out) {
                        last_err = smg_err_new(31, "Wine excedió %llus; revisa '%s' y reintenta prefix create",
                                               (unsigned long long)timeout_s, log_path);
                    } else if (!WIFEXITED(wst) || WEXITSTATUS(wst) != 0) {
                        last_err = smg_err_new(30, "Wine terminó con %d; revisa '%s' y reintenta prefix create",
                                               WIFEXITED(wst) ? WEXITSTATUS(wst) : -WTERMSIG(wst), log_path);
                    } else if (!smg_prefix_ready(prefix)) {
                        last_err = smg_err_new(32, "wineboot no inicializó registro/drive_c; revisa '%s' y reintenta", log_path);
                    }
                }
            }
        }

        if (smg_is_ok(last_err)) {
            free(log_path);
            return SMG_OK;
        }
        if (attempt < 3) {
            int lfd = open(log_path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
            if (lfd >= 0) {
                char msg[256];
                int n = snprintf(msg, sizeof(msg), "smg: reintentando wineboot (%u/3)...\n", attempt + 1);
                if (n > 0) { ssize_t ig = write(lfd, msg, (size_t)n); (void)ig; }
                close(lfd);
            }
            smg_rm_rf(prefix);
            char *tmpd = smg_path_join(game_dir, "tmp");
            smg_rm_rf(tmpd);
            free(tmpd);
        }
    }

    free(log_path);
    return last_err;
}

smg_err_t smg_prefix_create(const char *root, const char *id, const char *runtime_opt,
                            uint64_t timeout_s, char **out_runtime, char **out_prefix) {
    char *gdir = NULL;
    smg_err_t err = smg_prefix_game_dir(root, id, &gdir);
    if (!smg_is_ok(err)) return err;

    char *prefix = smg_path_join(gdir, "prefix");
    char *gjson = smg_path_join(gdir, "game.json");

    /* Check existing game.json */
    yyjson_doc *prev_doc = NULL;
    uint64_t created_ms = smg_now_unix_ms();
    char *prev_rt = NULL;
    char *prev_status = NULL;

    if (smg_path_exists(gjson)) {
        err = smg_json_read_file(gjson, &prev_doc);
        if (!smg_is_ok(err)) { free(gjson); free(prefix); free(gdir); return err; }
        yyjson_val *pr = yyjson_doc_get_root(prev_doc);
        const char *pid_s = smg_json_get_str(pr, "id");
        const char *ppfx = smg_json_get_str(pr, "prefix");
        const char *prt = smg_json_get_str(pr, "runtime");
        const char *pst = smg_json_get_str(pr, "status");
        if (!pid_s || strcmp(pid_s, id) != 0 || !ppfx || strcmp(ppfx, prefix) != 0) {
            yyjson_doc_free(prev_doc); free(gjson); free(prefix); free(gdir);
            return smg_err_new(23, "metadata de juego o ruta prefix incorrecta; no se ejecuta Wine");
        }
        created_ms = smg_json_get_u64(pr, "created_at_unix_ms", created_ms);
        if (prt) prev_rt = smg_strdup(prt);
        if (pst) prev_status = smg_strdup(pst);
        yyjson_doc_free(prev_doc);
    }

    /* Resolve runtime */
    char *raw_rt = NULL;
    if (runtime_opt && *runtime_opt) {
        raw_rt = smg_strdup(runtime_opt);
    } else {
        raw_rt = smg_runtime_selected(root);
        if (!raw_rt && prev_rt && smg_path_is_dir(prev_rt)) {
            raw_rt = smg_strdup(prev_rt);
        }
        if (!raw_rt) {
            smg_strvec_t det;
            smg_runtime_detect(root, &det);
            if (det.len > 0) {
                raw_rt = smg_strdup(det.items[0]);
                printf("      runtime: %s (sin elegir; cámbialo con 'smg runtime use RUTA')\n", raw_rt);
            }
            smg_strvec_free(&det);
        }
    }
    if (!raw_rt) {
        free(prev_rt); free(prev_status); free(gjson); free(prefix); free(gdir);
        return smg_err_new(23, "no hay runtime elegido ni Proton detectado; instala uno con 'smg runtime install ge-proton' (o elige con 'smg runtime use RUTA')");
    }

    char *rt = smg_canonicalize(raw_rt);
    free(raw_rt);
    if (!rt) {
        int e = errno;
        free(prev_rt); free(prev_status); free(gjson); free(prefix); free(gdir);
        return smg_err_io("resolver runtime", runtime_opt ? runtime_opt : "", e);
    }

    char *wbin = smg_runtime_wine_bin(rt, "wine");
    char *wsbin = smg_runtime_wine_bin(rt, "wineserver");
    if (!wbin || !wsbin) {
        const char *miss = !wbin ? "wine" : "wineserver";
        free(wbin); free(wsbin);
        err = smg_err_new(23, "runtime '%s' sin %s; elige un Proton válido con runtime use", rt, miss);
        free(rt); free(prev_rt); free(prev_status); free(gjson); free(prefix); free(gdir);
        return err;
    }
    free(wbin); free(wsbin);

    /* Existing Ready/Installed/Installing/InstallFailed prefix */
    if (prev_status && (strcmp(prev_status, "ready") == 0 || strcmp(prev_status, "installed") == 0 ||
                        strcmp(prev_status, "installing") == 0 || strcmp(prev_status, "install_failed") == 0)) {
        if (!smg_prefix_ready(prefix)) {
            free(rt); free(prev_rt); free(prev_status); free(gjson); free(prefix); free(gdir);
            return smg_err_new(32, "prefix roto; usa prefix remove y vuelve a crearlo");
        }
        if (prev_rt && strcmp(prev_rt, rt) != 0) {
            free(rt); free(prev_rt); free(prev_status); free(gjson); free(prefix); free(gdir);
            return smg_err_new(23, "juego ya usa otro runtime; no se cambia con create");
        }
        printf("Prefix ya inicializado: %s\n", id);
        if (out_runtime) *out_runtime = rt; else free(rt);
        if (out_prefix) *out_prefix = prefix; else free(prefix);
        free(prev_rt); free(prev_status); free(gjson); free(gdir);
        return SMG_OK;
    }

    /* Initializing or Failed -> wipe & recreate */
    if (prev_status) {
        if (prev_rt) {
            smg_err_t serr = smg_prefix_stop(gdir, prev_rt, prefix);
            smg_err_free(&serr);
        }
        smg_rm_rf(gdir);
    }
    free(prev_rt);
    free(prev_status);

    char *home_dir = smg_path_join(gdir, "home");
    err = smg_mkdir_p(home_dir, 0755);
    free(home_dir);
    if (!smg_is_ok(err)) { free(rt); free(gjson); free(prefix); free(gdir); return err; }

    err = write_game_meta(gdir, id, rt, prefix, created_ms, "initializing");
    if (!smg_is_ok(err)) { free(rt); free(gjson); free(prefix); free(gdir); return err; }

    err = boot_fresh_prefix(gdir, rt, prefix, timeout_s);
    if (smg_is_ok(err)) {
        err = smg_sandbox_prepare_drives(prefix, NULL, NULL, NULL);
    }
    if (smg_is_ok(err)) {
        smg_strvec_t autos;
        smg_prefix_collect_autoruns(prefix, true, &autos);
        yyjson_mut_doc *adoc = yyjson_mut_doc_new(NULL);
        yyjson_mut_val *arr = yyjson_mut_arr(adoc);
        yyjson_mut_doc_set_root(adoc, arr);
        for (size_t i = 0; i < autos.len; i++) yyjson_mut_arr_add_str(adoc, arr, autos.items[i]);
        char *bpath = smg_path_join(gdir, "baseline-autoruns.json");
        err = smg_json_write_file(bpath, adoc, false);
        free(bpath);
        yyjson_mut_doc_free(adoc);
        smg_strvec_free(&autos);
    }
    if (smg_is_ok(err) && !smg_prefix_ready(prefix)) {
        err = smg_err_new(32, "wineboot no completó el prefix");
    }

    if (smg_is_ok(err)) {
        err = write_game_meta(gdir, id, rt, prefix, created_ms, "ready");
        if (smg_is_ok(err)) {
            printf("Prefix creado: %s %s\n", id, prefix);
            if (out_runtime) *out_runtime = rt; else free(rt);
            if (out_prefix) *out_prefix = prefix; else free(prefix);
            free(gjson); free(gdir);
            return SMG_OK;
        }
    } else {
        smg_err_t werr = write_game_meta(gdir, id, rt, prefix, created_ms, "failed");
        smg_err_free(&werr);
        smg_err_t serr = smg_prefix_stop(gdir, rt, prefix);
        smg_err_free(&serr);
    }

    free(rt); free(gjson); free(prefix); free(gdir);
    return err;
}

static const char *status_debug_name(const char *s) {
    if (!s) return "Unknown";
    if (strcmp(s, "initializing") == 0) return "Initializing";
    if (strcmp(s, "ready") == 0) return "Ready";
    if (strcmp(s, "failed") == 0) return "Failed";
    if (strcmp(s, "installing") == 0) return "Installing";
    if (strcmp(s, "installed") == 0) return "Installed";
    if (strcmp(s, "install_failed") == 0) return "InstallFailed";
    return s;
}

smg_err_t smg_info_cli(const char *game_id) {
    char *root = NULL;
    smg_err_t err = smg_data_root(&root);
    if (!smg_is_ok(err)) return err;

    char *gdir = NULL;
    err = smg_prefix_game_dir(root, game_id, &gdir);
    free(root);
    if (!smg_is_ok(err)) return err;

    char *gjson = smg_path_join(gdir, "game.json");
    free(gdir);
    yyjson_doc *doc = NULL;
    err = smg_json_read_file(gjson, &doc);
    free(gjson);
    if (!smg_is_ok(err)) return err;

    yyjson_mut_doc *mdoc = yyjson_doc_mut_copy(doc, NULL);
    yyjson_val *r = yyjson_doc_get_root(doc);
    const char *pfx = smg_json_get_str(r, "prefix");
    bool valid = pfx && smg_prefix_ready(pfx);
    yyjson_mut_obj_add_bool(mdoc, yyjson_mut_doc_get_root(mdoc), "prefix_valid", valid);
    err = smg_json_print_stdout(mdoc, true);
    yyjson_mut_doc_free(mdoc);
    yyjson_doc_free(doc);
    return err;
}

smg_err_t smg_prefix_cli(int argc, char **argv) {
    if (argc < 1) return smg_err_new(2, "uso: smg prefix <create|list|remove> ...");
    char *root = NULL;
    smg_err_t err = smg_data_root(&root);
    if (!smg_is_ok(err)) return err;

    const char *sub = argv[0];

    if (strcmp(sub, "list") == 0) {
        char *games = smg_path_join(root, "games");
        DIR *d = opendir(games);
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
                char *gdir = smg_path_join(games, names.items[i]);
                if (!smg_path_is_dir_lstat(gdir)) {
                    printf("Entrada \"%s\" ignorada: no es un directorio de juego accesible\n", names.items[i]);
                } else {
                    char *gj = smg_path_join(gdir, "game.json");
                    yyjson_doc *doc = NULL;
                    smg_err_t rerr = smg_json_read_file(gj, &doc);
                    free(gj);
                    if (!smg_is_ok(rerr)) {
                        printf("%s roto; usa prefix remove\n", names.items[i]);
                        smg_err_free(&rerr);
                    } else {
                        yyjson_val *r = yyjson_doc_get_root(doc);
                        const char *gid = smg_json_get_str(r, "id");
                        const char *st = smg_json_get_str(r, "status");
                        const char *pfx = smg_json_get_str(r, "prefix");
                        printf("%s %s %s\n", gid ? gid : names.items[i], status_debug_name(st), pfx ? pfx : "");
                        yyjson_doc_free(doc);
                    }
                }
                free(gdir);
            }
            smg_strvec_free(&names);
        }
        free(games);
        free(root);
        return SMG_OK;
    }

    int lock_fd = -1;
    err = smg_runtime_lock(root, &lock_fd);
    if (!smg_is_ok(err)) { free(root); return err; }

    if (strcmp(sub, "create") == 0) {
        const char *game = NULL, *rt = NULL;
        uint64_t timeout_s = 90;
        for (int i = 1; i < argc; i++) {
            if (strcmp(argv[i], "--runtime") == 0 && i + 1 < argc) rt = argv[++i];
            else if (strcmp(argv[i], "--timeout") == 0 && i + 1 < argc) {
                if (!smg_parse_u64(argv[++i], &timeout_s) || timeout_s < 1 || timeout_s > 600) {
                    err = smg_err_new(2, "--timeout debe estar entre 1 y 600");
                    break;
                }
            } else if (!game) game = argv[i];
            else { err = smg_err_new(2, "argumento inesperado: %s", argv[i]); break; }
        }
        if (smg_is_ok(err)) {
            if (!game) err = smg_err_new(2, "uso: smg prefix create <JUEGO> [--runtime RUTA] [--timeout N]");
            else err = smg_prefix_create(root, game, rt, timeout_s, NULL, NULL);
        }
    } else if (strcmp(sub, "remove") == 0) {
        const char *game = NULL;
        bool force = false;
        bool delete_files = false;
        for (int i = 1; i < argc; i++) {
            if (strcmp(argv[i], "--force") == 0) force = true;
            else if (strcmp(argv[i], "--delete-files") == 0) delete_files = true;
            else if (!game) game = argv[i];
            else { err = smg_err_new(2, "argumento inesperado: %s", argv[i]); break; }
        }
        if (smg_is_ok(err) && !game) {
            err = smg_err_new(2, "uso: smg prefix remove <JUEGO> [--force] [--delete-files]");
        }
        if (smg_is_ok(err)) {
            char *gdir = NULL;
            err = smg_prefix_game_dir(root, game, &gdir);
            if (smg_is_ok(err)) {
                if (!smg_path_exists(gdir)) {
                    err = smg_err_new(25, "juego '%s' inexistente; usa prefix list", game);
                } else {
                    bool confirmed = force;
                    if (!force) {
                        fprintf(stderr, "¿Eliminar prefix y datos de '%s'? Escribe %s para confirmar: ", game, game);
                        fflush(stderr);
                        char line[256];
                        if (fgets(line, sizeof(line), stdin)) {
                            char *tr = smg_str_trim_dup(line);
                            confirmed = tr && strcmp(tr, game) == 0;
                            free(tr);
                        }
                        if (!confirmed) puts("Borrado cancelado");
                    }
                    if (confirmed) {
                        char *gj = smg_path_join(gdir, "game.json");
                        char *game_dest = NULL;
                        yyjson_doc *doc = NULL;
                        smg_err_t jerr = smg_json_read_file(gj, &doc);
                        free(gj);
                        if (smg_is_ok(jerr)) {
                            yyjson_val *r = yyjson_doc_get_root(doc);
                            const char *rt = smg_json_get_str(r, "runtime");
                            const char *pfx = smg_json_get_str(r, "prefix");
                            yyjson_val *inst = yyjson_obj_get(r, "installation");
                            const char *dst = (inst && yyjson_is_obj(inst)) ? smg_json_get_str(inst, "destination") : NULL;
                            if (dst && dst[0] == '/') game_dest = smg_strdup(dst);
                            if (rt && pfx) {
                                smg_err_t serr = smg_prefix_stop(gdir, rt, pfx);
                                if (!smg_is_ok(serr)) {
                                    if (!force) {
                                        err = serr;
                                    } else {
                                        fprintf(stderr, "Aviso: no se confirmó la parada de Wine: %s; se elimina solo '%s' (un proceso aún activo podría recrear archivos)\n",
                                                serr.msg ? serr.msg : "", gdir);
                                        smg_err_free(&serr);
                                    }
                                }
                            }
                            yyjson_doc_free(doc);
                        } else {
                            smg_err_free(&jerr);
                        }
                        if (smg_is_ok(err)) {
                            err = smg_rm_rf(gdir);
                            if (smg_is_ok(err)) {
                                smg_err_t sc_err = smg_shortcut_remove_silent(game);
                                smg_err_free(&sc_err);
                                if (delete_files && game_dest && smg_path_is_dir(game_dest)) {
                                    const char *home = getenv("HOME");
                                    bool safe = (strcmp(game_dest, "/") != 0) &&
                                                (!home || strcmp(game_dest, home) != 0) &&
                                                (strlen(game_dest) > 4);
                                    if (safe) {
                                        smg_err_t derr = smg_rm_rf(game_dest);
                                        if (!smg_is_ok(derr)) {
                                            fprintf(stderr, "Aviso: no se pudo eliminar '%s': %s\n",
                                                    game_dest, derr.msg ? derr.msg : "");
                                            smg_err_free(&derr);
                                        }
                                    }
                                }
                                printf("Prefix eliminado: %s\n", game);
                            }
                        }
                        free(game_dest);
                    }
                }
                free(gdir);
            }
        }
    } else {
        err = smg_err_new(2, "subcomando prefix desconocido: %s", sub);
    }

    smg_runtime_unlock(&lock_fd);
    free(root);
    return err;
}
