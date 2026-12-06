/* SPDX-License-Identifier: GPL-3.0-only */
#include "app/prerequisites.h"
#include "app/prefix.h"
#include "app/runtime.h"
#include "app/sandbox.h"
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
#include <sys/wait.h>
#include <unistd.h>

static const smg_pkg_spec_t g_catalog[3] = {
    {
        .id = SMG_PKG_VCREDIST_X64,
        .slug = "vcredist-x64",
        .name = "Visual C++ x64",
        .version = "14.51.36247.0",
        .sha256 = "843068991daaa1f73ad9f6239bce4d0f6a07a51f18c37ea2a867e9beca71295c",
        .url = "https://download.visualstudio.microsoft.com/download/pr/ebdab8e5-1d7b-4d9f-a11b-cbb1720c3b12/843068991DAAA1F73AD9F6239BCE4D0F6A07A51F18C37EA2A867E9BECA71295C/VC_redist.x64.exe"
    },
    {
        .id = SMG_PKG_VCREDIST_X86,
        .slug = "vcredist-x86",
        .name = "Visual C++ x86",
        .version = "14.51.36247.0",
        .sha256 = "f0bab33a302b3cdb2e11113760d016f54fd3d2632c65ba7834fac4f0abd7f1a3",
        .url = "https://download.visualstudio.microsoft.com/download/pr/6ad63323-a427-4c58-8464-9f1f19f62359/F0BAB33A302B3CDB2E11113760D016F54FD3D2632C65BA7834FAC4F0ABD7F1A3/VC_redist.x86.exe"
    },
    {
        .id = SMG_PKG_DIRECTX_LEGACY,
        .slug = "directx-legacy",
        .name = "DirectX (bibliotecas antiguas)",
        .version = "June 2010",
        .sha256 = "053f76dcbb28802e23341b6a787e3b0791c0fa5c8d4d011b1044172dbf89c73b",
        .url = "https://download.microsoft.com/download/8/4/a/84a35bf1-dafe-4ae8-82af-ad2ae20b6b14/directx_Jun2010_redist.exe"
    }
};

const smg_pkg_spec_t *smg_prereq_spec(smg_pkg_id_t id) {
    return &g_catalog[(int)id];
}

bool smg_prereq_parse_id(const char *s, smg_pkg_id_t *out) {
    if (!s) return false;
    for (int i = 0; i < 3; i++) {
        if (strcmp(s, g_catalog[i].slug) == 0) { *out = g_catalog[i].id; return true; }
    }
    return false;
}

static void add_unique_pkg(smg_pkg_id_t arr[3], size_t *cnt, smg_pkg_id_t id) {
    for (size_t i = 0; i < *cnt; i++) if (arr[i] == id) return;
    if (*cnt < 3) arr[(*cnt)++] = id;
}

static void scan_text_for_pkgs(const char *txt, smg_pkg_id_t out[3], size_t *cnt) {
    char *low = smg_str_lower_dup(txt);
    if (!low) return;
    bool has_yr = strstr(low, "2015") || strstr(low, "2017") || strstr(low, "2019") ||
                  strstr(low, "2022") || strstr(low, "2026");
    bool has_vc = strstr(low, "vc_") || strstr(low, "vcredist") || strstr(low, "c++");
    bool modern_vc = strstr(low, "vc_redist") || (has_yr && has_vc);
    if (modern_vc && strstr(low, "x86")) add_unique_pkg(out, cnt, SMG_PKG_VCREDIST_X86);
    if (modern_vc && (strstr(low, "x64") || strstr(low, "amd64"))) add_unique_pkg(out, cnt, SMG_PKG_VCREDIST_X64);
    if (strstr(low, "dxwebsetup") || strstr(low, "directx") || strstr(low, "dxsetup")) {
        add_unique_pkg(out, cnt, SMG_PKG_DIRECTX_LEGACY);
    }
    free(low);
}

size_t smg_prereq_detect_from_report(const smg_scan_report_t *rep, smg_pkg_id_t out[3]) {
    size_t cnt = 0;
    for (size_t i = 0; i < rep->component_count; i++) {
        if (!rep->components[i].redist) continue;
        char *s = smg_asprintf("%s %s", rep->components[i].name, rep->components[i].description);
        if (s) { scan_text_for_pkgs(s, out, &cnt); free(s); }
    }
    for (size_t i = 0; i < rep->run_count; i++) {
        if (strcmp(rep->run_entries[i].phase, "install") != 0) continue;
        char *s = smg_asprintf("%s %s", rep->run_entries[i].program, rep->run_entries[i].parameters);
        if (s) { scan_text_for_pkgs(s, out, &cnt); free(s); }
    }
    return cnt;
}

static bool parse_4ver(const char *s, uint32_t out[4]) {
    if (!s) return false;
    if (*s == 'v' || *s == 'V') s++;
    for (int i = 0; i < 4; i++) out[i] = 0;
    int idx = 0;
    while (*s && idx < 4) {
        if (!isdigit((unsigned char)*s)) return false;
        uint32_t v = 0;
        while (isdigit((unsigned char)*s)) { v = v * 10u + (uint32_t)(*s - '0'); s++; }
        out[idx++] = v;
        if (*s == '.') s++;
        else if (*s != '\0') return false;
    }
    return idx >= 3;
}

static int cmp_4ver(const uint32_t a[4], const uint32_t b[4]) {
    for (int i = 0; i < 4; i++) {
        if (a[i] != b[i]) return (a[i] > b[i]) ? 1 : -1;
    }
    return 0;
}

static char *read_vc_version(const char *prefix, const char *arch) {
    char *sr = smg_path_join(prefix, "system.reg");
    smg_buf_t b;
    smg_err_t err = smg_read_file_cap(sr, 32ULL << 20, &b);
    free(sr);
    if (!smg_is_ok(err)) { smg_err_free(&err); return NULL; }

    char *t1 = smg_asprintf("software\\microsoft\\visualstudio\\14.0\\vc\\runtimes\\%s", arch);
    char *t2 = smg_asprintf("software\\wow6432node\\microsoft\\visualstudio\\14.0\\vc\\runtimes\\%s", arch);

    bool in_sec = false, installed = false;
    char *found_ver = NULL;
    char *cur_ver = NULL;

    const char *p = (const char *)b.data;
    while (*p) {
        const char *nl = strchr(p, '\n');
        size_t len = nl ? (size_t)(nl - p) : strlen(p);
        while (len > 0 && (p[len - 1] == '\r' || p[len - 1] == ' ')) len--;
        if (len > 2 && p[0] == '[') {
            if (in_sec && installed && cur_ver) { free(found_ver); found_ver = cur_ver; cur_ver = NULL; }
            else { free(cur_ver); cur_ver = NULL; }
            installed = false;
            const char *rb = memrchr(p, ']', len);
            if (rb && rb > p + 1) {
                smg_buf_t sec;
                smg_buf_init(&sec);
                for (const char *q = p + 1; q < rb; q++) {
                    if (*q == '\\' && q + 1 < rb && q[1] == '\\') q++;
                    smg_buf_append_ch(&sec, (char)tolower((unsigned char)*q));
                }
                const char *ss = sec.data ? (const char *)sec.data : "";
                in_sec = (strcmp(ss, t1) == 0 || strcmp(ss, t2) == 0);
                smg_buf_free(&sec);
            } else {
                in_sec = false;
            }
        } else if (in_sec) {
            char *ln = smg_strndup(p, len);
            char *low = smg_str_lower_dup(ln);
            if (low && smg_str_starts(low, "\"installed\"=dword:")) {
                unsigned long v = strtoul(low + 18, NULL, 16);
                if (v == 1) installed = true;
            } else if (low && smg_str_starts(low, "\"version\"=\"")) {
                const char *vs = ln + 11;
                const char *ve = strchr(vs, '"');
                if (ve) { free(cur_ver); cur_ver = smg_strndup(vs, (size_t)(ve - vs)); }
            }
            free(low); free(ln);
        }
        if (!nl) break;
        p = nl + 1;
    }
    if (in_sec && installed && cur_ver) { free(found_ver); found_ver = cur_ver; }
    else free(cur_ver);

    free(t1); free(t2);
    smg_buf_free(&b);
    return found_ver;
}

static bool pkg_present(const char *prefix, smg_pkg_id_t id, char **out_ver, bool *out_newer) {
    if (out_ver) *out_ver = NULL;
    if (out_newer) *out_newer = false;
    const smg_pkg_spec_t *sp = smg_prereq_spec(id);

    if (id == SMG_PKG_VCREDIST_X64 || id == SMG_PKG_VCREDIST_X86) {
        const char *arch = (id == SMG_PKG_VCREDIST_X64) ? "x64" : "x86";
        const char *sysd = (id == SMG_PKG_VCREDIST_X64) ? "drive_c/windows/system32" : "drive_c/windows/syswow64";
        char *v = read_vc_version(prefix, arch);
        if (!v) return false;
        uint32_t have[4], want[4];
        bool ver_ok = parse_4ver(v, have) && parse_4ver(sp->version, want);
        int cmp = ver_ok ? cmp_4ver(have, want) : -1;

        char *d1 = smg_asprintf("%s/%s/vcruntime140.dll", prefix, sysd);
        char *d2 = smg_asprintf("%s/%s/msvcp140.dll", prefix, sysd);
        bool dlls = smg_pe_is_native_dll(d1) && smg_pe_is_native_dll(d2);
        free(d1); free(d2);

        if (ver_ok && cmp >= 0 && dlls) {
            if (out_newer) *out_newer = (cmp > 0);
            if (out_ver) *out_ver = v; else free(v);
            return true;
        }
        free(v);
        return false;
    }

    static const char *const dx_dlls[3] = { "d3dx9_43.dll", "d3dcompiler_43.dll", "xinput1_3.dll" };
    static const char *const dirs[2] = { "drive_c/windows/system32", "drive_c/windows/syswow64" };
    for (int d = 0; d < 2; d++) {
        for (int i = 0; i < 3; i++) {
            char *p = smg_asprintf("%s/%s/%s", prefix, dirs[d], dx_dlls[i]);
            bool ok = smg_pe_is_native_dll(p);
            free(p);
            if (!ok) return false;
        }
    }
    if (out_ver) *out_ver = smg_strdup(sp->version);
    return true;
}

static bool game_is_idle(const char *game_dir) {
    DIR *d = opendir("/proc");
    if (!d) return true;
    bool busy = false;
    struct dirent *de;
    while (!busy && (de = readdir(d)) != NULL) {
        if (!isdigit((unsigned char)de->d_name[0])) continue;
        char *cp = smg_asprintf("/proc/%s/cmdline", de->d_name);
        smg_buf_t b;
        smg_err_t err = smg_read_file_cap(cp, 65536, &b);
        free(cp);
        if (!smg_is_ok(err)) { smg_err_free(&err); continue; }
        if (b.len > 0) {
            const char *argv0 = (const char *)b.data;
            if (smg_str_ends(argv0, "bwrap")) {
                /* Scan NUL-separated args for ["--bind", game_dir, "/smg/data"] */
                smg_strvec_t args;
                smg_strvec_init(&args);
                size_t pos = 0;
                while (pos < b.len) {
                    const char *s = (const char *)(b.data + pos);
                    size_t sl = strnlen(s, b.len - pos);
                    smg_strvec_push_dup(&args, s);
                    pos += sl + 1;
                }
                for (size_t i = 0; i + 2 < args.len; i++) {
                    if (strcmp(args.items[i], "--bind") == 0 &&
                        strcmp(args.items[i + 1], game_dir) == 0 &&
                        strcmp(args.items[i + 2], "/smg/data") == 0) {
                        busy = true;
                        break;
                    }
                }
                smg_strvec_free(&args);
            }
        }
        smg_buf_free(&b);
    }
    closedir(d);
    return !busy;
}

static smg_err_t ensure_cached_pkg(const char *root, const smg_pkg_spec_t *sp, char **out_path) {
    *out_path = NULL;
    char *cdir = smg_path_join(root, "prerequisites/cache");
    smg_err_t err = smg_mkdir_p(cdir, 0755);
    if (!smg_is_ok(err)) { free(cdir); return err; }

    char *cpath = smg_asprintf("%s/%s.exe", cdir, sp->sha256);
    if (smg_path_is_file(cpath)) {
        char got[65];
        smg_err_t herr = smg_sha256_file(cpath, got);
        if (smg_is_ok(herr) && strcmp(got, sp->sha256) == 0) {
            free(cdir);
            *out_path = cpath;
            return SMG_OK;
        }
        smg_err_free(&herr);
        unlink(cpath);
    }

    char *tmp_p = NULL;
    int tfd = -1;
    err = smg_mktemp_file_in(cdir, ".dl-", &tmp_p, &tfd);
    free(cdir);
    if (!smg_is_ok(err)) { free(cpath); return smg_err_new(68, "no se pudo guardar el paquete: %s", err.msg); }
    close(tfd);

    const char *argv[] = {
        "curl", "-fLsS", "--proto", "=https", "--proto-redir", "=https",
        "--connect-timeout", "15", "--max-time", "300",
        "-o", tmp_p, sp->url, NULL
    };
    smg_proc_result_t r;
    smg_proc_run(argv, 320000, false, true, &r);
    if (r.spawn_failed) {
        int e = r.spawn_errno;
        smg_proc_result_free(&r);
        unlink(tmp_p); free(tmp_p); free(cpath);
        return smg_err_new(68, "no se pudo descargar %s: %s", sp->name, strerror(e));
    }
    bool ok = !r.timed_out && r.exit_code == 0;
    smg_proc_result_free(&r);
    if (!ok) {
        unlink(tmp_p); free(tmp_p); free(cpath);
        return smg_err_new(68, "no se pudo descargar %s; comprueba la conexión y reintenta", sp->name);
    }

    char got[65];
    err = smg_sha256_file(tmp_p, got);
    if (!smg_is_ok(err) || strcmp(got, sp->sha256) != 0) {
        smg_err_free(&err);
        unlink(tmp_p); free(tmp_p); free(cpath);
        return smg_err_new(68, "SHA256 incorrecto para %s; no se ejecutará el paquete", sp->name);
    }

    if (rename(tmp_p, cpath) != 0) {
        int e = errno;
        unlink(tmp_p); free(tmp_p); free(cpath);
        return smg_err_new(68, "no se pudo guardar el paquete: %s", strerror(e));
    }
    free(tmp_p);
    *out_path = cpath;
    return SMG_OK;
}

static smg_err_t run_prereq_wine(const char *game_dir, const char *runtime, const char *prefix,
                                 smg_display_t disp, const char *cwd_in_box,
                                 const char *log_path, uint64_t timeout_s,
                                 const char *const *wargs) {
    smg_env_kv_t envs[] = {
        { "WINEDEBUG", "-all" },
        { "WINEDLLOVERRIDES", "mscoree,mshtml,winemenubuilder.exe=;lsteamclient=d;winebth.sys=d" },
    };
    smg_box_spec_t spec = {
        .game_dir = game_dir,
        .runtime = runtime,
        .prefix = prefix,
        .network = false,
        .gpu = false,
        .audio = false,
        .display = disp,
        .memory_limit = smg_default_install_limit(),
        .env = envs,
        .env_count = 2,
    };
    smg_err_t derr = smg_sandbox_prepare_drives(prefix, NULL, NULL, NULL);
    if (!smg_is_ok(derr)) return derr;
    smg_strvec_t argv;
    smg_err_t err = smg_sandbox_build_wine_argv(&spec, NULL, cwd_in_box ? cwd_in_box : "/smg/data", wargs, &argv);
    if (!smg_is_ok(err)) return err;

    int lfd = open(log_path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
    const char **ptrs = calloc(argv.len + 1, sizeof(char *));
    for (size_t i = 0; i < argv.len; i++) ptrs[i] = argv.items[i];
    int spawn_err = 0;
    pid_t pid = smg_proc_spawn_fds(ptrs, -1, lfd >= 0 ? lfd : -1, lfd >= 0 ? lfd : -1, true, &spawn_err);
    if (lfd >= 0) close(lfd);
    free(ptrs);
    smg_strvec_free(&argv);
    if (pid < 0) return smg_err_new(68, "el paquete no se pudo iniciar: %s", strerror(spawn_err));

    int wst = 0;
    bool timed_out = false;
    smg_proc_wait_timeout(pid, timeout_s * 1000ULL, 200, &wst, &timed_out);
    if (timed_out) {
        return smg_err_new(68, "el paquete excedió el plazo; revisa '%s'", log_path);
    }
    int code = WIFEXITED(wst) ? WEXITSTATUS(wst) : -WTERMSIG(wst);
    /* 0 or 194 (3010 & 0xFF = ERROR_SUCCESS_REBOOT_REQUIRED) */
    if (code != 0 && code != 194) {
        return smg_err_new(68, "el paquete terminó con %d; revisa '%s'", code, log_path);
    }
    return SMG_OK;
}

void smg_prereq_receipts_free(smg_prereq_receipt_t *r, size_t n) {
    if (!r) return;
    for (size_t i = 0; i < n; i++) { free(r[i].version); free(r[i].source); }
    free(r);
}

yyjson_mut_val *smg_prereq_receipts_to_json(yyjson_mut_doc *doc, const smg_prereq_receipt_t *r, size_t n) {
    yyjson_mut_val *arr = yyjson_mut_arr(doc);
    for (size_t i = 0; i < n; i++) {
        yyjson_mut_val *o = yyjson_mut_obj(doc);
        yyjson_mut_obj_add_str(doc, o, "package", smg_prereq_spec(r[i].id)->slug);
        yyjson_mut_obj_add_str(doc, o, "version", r[i].version ? r[i].version : "");
        yyjson_mut_obj_add_str(doc, o, "source", r[i].source ? r[i].source : "");
        yyjson_mut_obj_add_str(doc, o, "sha256", r[i].sha256);
        yyjson_mut_obj_add_bool(doc, o, "reused", r[i].reused);
        yyjson_mut_arr_append(arr, o);
    }
    return arr;
}

smg_err_t smg_prereq_install_for_game(const char *root,
                                      const char *game_dir,
                                      const char *runtime,
                                      const char *prefix,
                                      const smg_pkg_id_t *pkgs,
                                      size_t pkg_count,
                                      bool force,
                                      uint64_t timeout_s,
                                      smg_progress_t *prog,
                                      smg_prereq_receipt_t **out_receipts,
                                      size_t *out_count) {
    *out_receipts = NULL;
    *out_count = 0;
    if (pkg_count == 0) return SMG_OK;

    int op_lock = -1;
    smg_err_t err = smg_prefix_operation_lock(game_dir, &op_lock);
    if (!smg_is_ok(err)) return err;

    if (!game_is_idle(game_dir)) {
        smg_funlock_close(&op_lock);
        return smg_err_new(68, "cierra el juego antes de instalar o reparar sus paquetes");
    }

    smg_prereq_receipt_t *receipts = calloc(pkg_count, sizeof(*receipts));
    if (!receipts) { smg_funlock_close(&op_lock); return smg_err_new(24, "sin memoria"); }
    size_t rcnt = 0;
    smg_xvfb_t xvfb = { .pid = -1, .display_num = -1 };
    smg_display_t disp = { .kind = SMG_DISP_NONE, .num = 0 };

    for (size_t i = 0; i < pkg_count && smg_is_ok(err); i++) {
        const smg_pkg_spec_t *sp = smg_prereq_spec(pkgs[i]);
        char *pending = smg_asprintf("%s/.%s-pending", game_dir, sp->slug);
        char *inst_ver = NULL;
        bool newer = false;
        bool avail = pkg_present(prefix, sp->id, &inst_ver, &newer);
        bool reused = avail && !smg_path_exists(pending) && (!force || newer);

        if (reused) {
            printf("      %s: ya disponible\n", sp->name);
            receipts[rcnt].id = sp->id;
            receipts[rcnt].version = inst_ver ? inst_ver : smg_strdup(sp->version);
            receipts[rcnt].source = smg_strdup("prefix (DLL nativas verificadas)");
            memcpy(receipts[rcnt].sha256, sp->sha256, 65);
            receipts[rcnt].reused = true;
            rcnt++;
            free(pending);
            continue;
        }
        free(inst_ver);

        if (prog) {
            char *lbl = smg_asprintf("Descargando %s desde Microsoft", sp->name);
            smg_progress_step(prog, 5, 6, lbl);
            free(lbl);
        }
        char *cached = NULL;
        err = ensure_cached_pkg(root, sp, &cached);
        if (!smg_is_ok(err)) { free(pending); break; }

        if (!game_is_idle(game_dir)) {
            free(cached); free(pending);
            err = smg_err_new(68, "cierra el juego antes de instalar o reparar sus paquetes");
            break;
        }

        if (prog) {
            char *lbl = smg_asprintf("Instalando %s en la caja", sp->name);
            smg_progress_step(prog, 5, 6, lbl);
            free(lbl);
        }

        smg_err_t werr = smg_atomic_write(pending, sp->sha256, strlen(sp->sha256), 0644);
        smg_err_free(&werr);

        char *work_host = smg_asprintf("%s/drive_c/smg/prerequisites/%s", prefix, sp->slug);
        smg_rm_rf(work_host);
        err = smg_mkdir_p(work_host, 0755);
        char *pkg_host = smg_path_join(work_host, "package.exe");
        if (smg_is_ok(err)) err = smg_copy_file(cached, pkg_host, 0644);
        free(cached);

        char *log_path = smg_asprintf("%s/%s-install.log", game_dir, sp->slug);
        unlink(log_path);

        if (smg_is_ok(err) && xvfb.pid < 0) {
            err = smg_xvfb_start(&xvfb);
            if (smg_is_ok(err)) {
                disp.kind = SMG_DISP_PRIVATE;
                disp.num = xvfb.display_num;
            }
        }

        if (smg_is_ok(err)) {
            char *cwd_work = smg_sandbox_inside(game_dir, work_host);
            if (sp->id == SMG_PKG_DIRECTX_LEGACY) {
                char *unpacked_host = smg_path_join(work_host, "unpacked");
                err = smg_mkdir_p(unpacked_host, 0755);
                char *cwd_unpacked = smg_sandbox_inside(game_dir, unpacked_host);
                free(unpacked_host);
                if (smg_is_ok(err)) {
                    const char *a1[] = { "C:\\smg\\prerequisites\\directx-legacy\\package.exe",
                                         "/Q", "/T:C:\\smg\\prerequisites\\directx-legacy\\unpacked", NULL };
                    err = run_prereq_wine(game_dir, runtime, prefix, disp, cwd_work, log_path, timeout_s, a1);
                }
                if (smg_is_ok(err)) {
                    const char *a2[] = { "C:\\smg\\prerequisites\\directx-legacy\\unpacked\\DXSETUP.exe",
                                         "/silent", NULL };
                    err = run_prereq_wine(game_dir, runtime, prefix, disp, cwd_unpacked, log_path, timeout_s, a2);
                }
                free(cwd_unpacked);
            } else {
                const char *arch = (sp->id == SMG_PKG_VCREDIST_X64) ? "x64" : "x86";
                char *reg_v = read_vc_version(prefix, arch);
                bool registered = reg_v != NULL;
                free(reg_v);
                char *win_exe = smg_asprintf("C:\\smg\\prerequisites\\%s\\package.exe", sp->slug);
                char *win_log = smg_asprintf("C:\\smg\\prerequisites\\%s\\msi.log", sp->slug);
                const char *args[] = { win_exe, registered ? "/repair" : "/install", "/quiet", "/norestart", "/log", win_log, NULL };
                err = run_prereq_wine(game_dir, runtime, prefix, disp, cwd_work, log_path, timeout_s, args);
                free(win_exe); free(win_log);
            }
            free(cwd_work);
        }

        if (smg_is_ok(err)) {
            char *v_after = NULL;
            if (!pkg_present(prefix, sp->id, &v_after, NULL)) {
                err = smg_err_new(68, "%s no quedó registrado con sus DLL nativas; revisa '%s'", sp->name, log_path);
            } else {
                printf("      %s: instalado\n", sp->name);
                receipts[rcnt].id = sp->id;
                receipts[rcnt].version = v_after ? v_after : smg_strdup(sp->version);
                receipts[rcnt].source = smg_strdup(sp->url);
                memcpy(receipts[rcnt].sha256, sp->sha256, 65);
                receipts[rcnt].reused = false;
                rcnt++;
                unlink(pending);
            }
        }

        smg_rm_rf(work_host);
        free(work_host); free(pkg_host); free(log_path); free(pending);
    }

    smg_xvfb_stop(&xvfb);

    if (rcnt > 0) {
        yyjson_mut_doc *rdoc = yyjson_mut_doc_new(NULL);
        yyjson_mut_doc_set_root(rdoc, smg_prereq_receipts_to_json(rdoc, receipts, rcnt));
        char *pjson = smg_path_join(game_dir, "prerequisites.json");
        smg_err_t werr = smg_json_write_file(pjson, rdoc, true);
        smg_err_free(&werr);
        free(pjson);
        yyjson_mut_doc_free(rdoc);
    }

    smg_funlock_close(&op_lock);
    if (!smg_is_ok(err)) {
        smg_prereq_receipts_free(receipts, rcnt);
        return err;
    }
    *out_receipts = receipts;
    *out_count = rcnt;
    return SMG_OK;
}

smg_err_t smg_prerequisites_cli(int argc, char **argv) {
    const char *game = NULL;
    smg_pkg_id_t explicit_pkgs[3];
    size_t explicit_cnt = 0;
    bool force = false, prog_json = false;
    uint64_t timeout_s = 600;

    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--package") == 0 && i + 1 < argc) {
            smg_pkg_id_t id;
            if (!smg_prereq_parse_id(argv[++i], &id)) {
                return smg_err_new(2, "paquete inválido (usa vcredist-x64, vcredist-x86 o directx-legacy)");
            }
            add_unique_pkg(explicit_pkgs, &explicit_cnt, id);
        } else if (strcmp(argv[i], "--force") == 0) force = true;
        else if (strcmp(argv[i], "--progress-json") == 0) prog_json = true;
        else if (strcmp(argv[i], "--timeout") == 0 && i + 1 < argc) {
            if (!smg_parse_u64(argv[++i], &timeout_s) || timeout_s < 1 || timeout_s > 3600) {
                return smg_err_new(2, "--timeout debe estar entre 1 y 3600");
            }
        } else if (!game) game = argv[i];
        else return smg_err_new(2, "argumento inesperado: %s", argv[i]);
    }
    if (!game) return smg_err_new(2, "uso: smg prerequisites <JUEGO> [--package PKG] [--force] [--timeout N] [--progress-json]");

    char *root = NULL;
    smg_err_t err = smg_data_root(&root);
    if (!smg_is_ok(err)) return err;

    int rt_lock = -1;
    err = smg_runtime_lock(root, &rt_lock);
    if (!smg_is_ok(err)) { free(root); return err; }

    char *gdir = NULL;
    err = smg_prefix_game_dir(root, game, &gdir);
    if (!smg_is_ok(err)) { smg_runtime_unlock(&rt_lock); free(root); return err; }

    char *gjson = smg_path_join(gdir, "game.json");
    yyjson_doc *gdoc = NULL;
    err = smg_json_read_file(gjson, &gdoc);
    if (!smg_is_ok(err)) { free(gjson); free(gdir); smg_runtime_unlock(&rt_lock); free(root); return err; }

    yyjson_val *gr = yyjson_doc_get_root(gdoc);
    const char *rt = smg_json_get_str(gr, "runtime");
    const char *pfx = smg_json_get_str(gr, "prefix");
    const char *status = smg_json_get_str(gr, "status");
    yyjson_val *inst = yyjson_obj_get(gr, "installation");
    if (!rt || !pfx) {
        yyjson_doc_free(gdoc); free(gjson); free(gdir); smg_runtime_unlock(&rt_lock); free(root);
        return smg_err_new(23, "ruta del prefix o metadata incorrecta");
    }
    if (!smg_prefix_ready(pfx)) {
        yyjson_doc_free(gdoc); free(gjson); free(gdir); smg_runtime_unlock(&rt_lock); free(root);
        return smg_err_new(68, "el prefix no está preparado");
    }

    bool files_ready = inst && smg_json_get_bool(inst, "files_ready", false);
    if (status && strcmp(status, "install_failed") == 0) {
        if (!files_ready) {
            yyjson_doc_free(gdoc); free(gjson); free(gdir); smg_runtime_unlock(&rt_lock); free(root);
            return smg_err_new(68, "faltan los archivos del juego; reintenta smg install");
        }
        const char *exe = smg_json_get_str(inst, "executable");
        const char *exp_sha = smg_json_get_str(inst, "executable_sha256");
        char got_sha[65] = {0};
        if (!exe || !exp_sha || !smg_is_ok(smg_sha256_file(exe, got_sha)) || strcmp(got_sha, exp_sha) != 0) {
            yyjson_doc_free(gdoc); free(gjson); free(gdir); smg_runtime_unlock(&rt_lock); free(root);
            return smg_err_new(68, "los archivos del juego no están verificados; reintenta smg install");
        }
    }

    /* Resolve required packages */
    smg_pkg_id_t required[3];
    size_t req_cnt = 0;
    if (inst) {
        yyjson_val *pids = yyjson_obj_get(inst, "prerequisite_ids");
        if (pids && yyjson_is_arr(pids)) {
            size_t idx, max; yyjson_val *v;
            yyjson_arr_foreach(pids, idx, max, v) {
                smg_pkg_id_t id;
                if (yyjson_is_str(v) && smg_prereq_parse_id(yyjson_get_str(v), &id)) {
                    add_unique_pkg(required, &req_cnt, id);
                }
            }
        }
    }

    const smg_pkg_id_t *target_pkgs = explicit_cnt > 0 ? explicit_pkgs : required;
    size_t target_cnt = explicit_cnt > 0 ? explicit_cnt : req_cnt;
    if (target_cnt == 0) {
        yyjson_doc_free(gdoc); free(gjson); free(gdir); smg_runtime_unlock(&rt_lock); free(root);
        return smg_err_new(68, "no hay paquetes registrados; indica --package vcredist-x64, vcredist-x86 o directx-legacy");
    }

    smg_progress_t prog;
    smg_progress_init(&prog, prog_json);

    smg_prereq_receipt_t *receipts = NULL;
    size_t rcnt = 0;
    err = smg_prereq_install_for_game(root, gdir, rt, pfx, target_pkgs, target_cnt, force, timeout_s, &prog, &receipts, &rcnt);
    if (smg_is_ok(err)) {
        size_t reused_n = 0, inst_n = 0;
        for (size_t i = 0; i < rcnt; i++) { if (receipts[i].reused) reused_n++; else inst_n++; }

        if (status && strcmp(status, "install_failed") == 0 && files_ready) {
            bool complete = true;
            for (size_t i = 0; i < req_cnt; i++) {
                char *pend = smg_asprintf("%s/.%s-pending", gdir, smg_prereq_spec(required[i])->slug);
                if (smg_path_exists(pend) || !pkg_present(pfx, required[i], NULL, NULL)) complete = false;
                free(pend);
            }
            if (complete) {
                yyjson_mut_doc *mdoc = yyjson_doc_mut_copy(gdoc, NULL);
                yyjson_mut_val *mr = yyjson_mut_doc_get_root(mdoc);
                yyjson_mut_obj_replace(mr, yyjson_mut_str(mdoc, "status"), yyjson_mut_str(mdoc, "installed"));
                yyjson_mut_obj_replace(mr, yyjson_mut_str(mdoc, "updated_at_unix_ms"), yyjson_mut_uint(mdoc, smg_now_unix_ms()));
                smg_err_t werr = smg_json_write_file(gjson, mdoc, true);
                smg_err_free(&werr);
                yyjson_mut_doc_free(mdoc);
            } else {
                err = smg_err_new(68, "el paquete quedó preparado, pero faltan otros paquetes del juego; ejecuta smg prerequisites sin --package para completar la instalación");
            }
        }

        if (smg_is_ok(err) && prog_json) {
            yyjson_mut_doc *ev = yyjson_mut_doc_new(NULL);
            yyjson_mut_val *eo = yyjson_mut_obj(ev);
            yyjson_mut_doc_set_root(ev, eo);
            yyjson_mut_obj_add_str(ev, eo, "event", "done");
            yyjson_mut_obj_add_str(ev, eo, "id", game);
            const char *dest = inst ? smg_json_get_str(inst, "destination") : "";
            yyjson_mut_obj_add_str(ev, eo, "dest", dest ? dest : "");
            yyjson_mut_obj_add_bool(ev, eo, "already", true);
            char *icon_p = smg_path_join(gdir, "icon.png");
            yyjson_mut_obj_add_strcpy(ev, eo, "icon", icon_p);
            free(icon_p);
            yyjson_mut_obj_add_uint(ev, eo, "packages_reused", (uint64_t)reused_n);
            yyjson_mut_obj_add_uint(ev, eo, "packages_installed", (uint64_t)inst_n);
            smg_progress_emit_doc(&prog, ev);
            yyjson_mut_doc_free(ev);
        }
    } else if (prog_json) {
        smg_progress_error(&prog, err.code, err.msg);
    }

    smg_prereq_receipts_free(receipts, rcnt);
    smg_progress_free(&prog);
    yyjson_doc_free(gdoc);
    free(gjson); free(gdir);
    smg_runtime_unlock(&rt_lock);
    free(root);
    return err;
}
