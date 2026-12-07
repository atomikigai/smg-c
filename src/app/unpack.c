/* SPDX-License-Identifier: GPL-3.0-only */
#include "app/unpack.h"
#include "app/prefix.h"
#include "app/runtime.h"
#include "app/sandbox.h"
#include "app/cancel.h"
#include "codecs/archive.h"
#include "codecs/xtool.h"
#include "common/smg_crypto.h"
#include "common/smg_fs.h"
#include "common/smg_proc.h"
#include "common/smg_sys.h"
#include "inno/inno.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

bool smg_unpack_supported(const smg_scan_report_t *rep) {
    if (smg_unarc_exe_size() == 0) return false;
    if (!rep->code.present || rep->code.archives.len == 0) return false;

    bool has_isarc = false;
    static const char *const blocked[] = {
        "is7zipextract", "israrextract", "issrepextract",
        "isprecompextract", "isxdeltaextract", "showchangediskwindow"
    };
    for (size_t i = 0; i < rep->code.dll_calls.len; i++) {
        const char *call = rep->code.dll_calls.items[i];
        if (smg_str_ends_ci(call, "!isarcextract")) has_isarc = true;
        if (smg_str_starts_ci(call, "isdone.dll!")) {
            for (size_t k = 0; k < 6; k++) {
                if (smg_str_ends_ci(call, blocked[k])) return false;
            }
        }
    }
    if (!has_isarc) return false;

    bool has_unarc = false;
    for (size_t i = 0; i < rep->embedded_count; i++) {
        if (smg_str_ends_ci(rep->embedded[i].destination, "\\unarc.dll")) {
            has_unarc = true;
            break;
        }
    }
    return has_unarc;
}

static const char *archive_basename(const char *s) {
    const char *s1 = strrchr(s, '\\');
    const char *s2 = strrchr(s, '/');
    const char *sep = (s1 && s2) ? (s1 > s2 ? s1 : s2) : (s1 ? s1 : s2);
    return sep ? sep + 1 : s;
}

static bool safe_archive_name(const char *name) {
    if (!name || !*name) return false;
    for (const char *p = name; *p; p++) {
        if ((unsigned char)*p < 0x20 || *p == ':' || *p == '/' || *p == '\\') return false;
    }
    return true;
}

void smg_unpack_select_archives(const smg_scan_report_t *rep,
                                const char *selected_components_opt,
                                smg_strvec_t *out_tool_archives,
                                smg_strvec_t *out_game_archives) {
    smg_strvec_init(out_tool_archives);
    smg_strvec_init(out_game_archives);
    if (!rep->code.present) return;

    for (size_t i = 0; i < rep->code.tool_archives.len; i++) {
        const char *bn = archive_basename(rep->code.tool_archives.items[i]);
        if (safe_archive_name(bn) && !smg_strvec_contains(out_tool_archives, bn)) {
            smg_strvec_push_dup(out_tool_archives, bn);
        }
    }

    for (size_t i = 0; i < rep->code.archives.len; i++) {
        const char *bn = archive_basename(rep->code.archives.items[i]);
        if (!safe_archive_name(bn)) continue;
        if (smg_strvec_contains(out_tool_archives, bn)) continue;
        if (smg_str_contains_ci(bn, "optional")) {
            if (!selected_components_opt || !*selected_components_opt) continue;
            bool match = false;
            const char *p = selected_components_opt;
            while (*p) {
                const char *c = strchr(p, ',');
                char *tok = c ? smg_strndup(p, (size_t)(c - p)) : smg_strdup(p);
                char *tr = smg_str_trim_dup(tok);
                free(tok);
                if (tr && *tr && smg_str_contains_ci(bn, tr)) match = true;
                free(tr);
                if (match || !c) break;
                p = c + 1;
            }
            if (!match) continue;
        }
        if (!smg_strvec_contains(out_game_archives, bn)) {
            smg_strvec_push_dup(out_game_archives, bn);
        }
    }
}

static char *subst_inno_vars(const char *val, const char *folder_name) {
    smg_buf_t b;
    smg_buf_init(&b);
    for (const char *p = val; *p; ) {
        if (smg_str_starts_ci(p, "{app}")) {
            smg_buf_appendf(&b, "D:\\%s", folder_name);
            p += 5;
        } else if (smg_str_starts_ci(p, "{tmp}")) {
            smg_buf_append_str(&b, "T:");
            p += 5;
        } else if (smg_str_starts_ci(p, "{src}")) {
            smg_buf_append_str(&b, "S:");
            p += 5;
        } else {
            smg_buf_append_ch(&b, *p++);
        }
    }
    return smg_buf_detach_cstr(&b);
}

static char *get_ini_key(const char *ini_path, const char *section, const char *key) {
    smg_buf_t orig;
    smg_err_t err = smg_read_file_cap(ini_path, 4ULL << 20, &orig);
    if (!smg_is_ok(err)) {
        smg_err_free(&err);
        return NULL;
    }

    char *sec_hdr = smg_asprintf("[%s]", section);
    char *found = NULL;
    bool in_sec = false;

    const char *p = orig.data ? (const char *)orig.data : "";
    while (*p && !found) {
        const char *nl = strchr(p, '\n');
        size_t len = nl ? (size_t)(nl - p) : strlen(p);
        while (len > 0 && p[len - 1] == '\r') len--;
        char *ln = smg_strndup(p, len);
        char *tr = smg_str_trim_dup(ln);

        if (tr[0] == '[') {
            in_sec = smg_str_eq_ci(tr, sec_hdr);
        } else if (in_sec) {
            const char *eq = strchr(tr, '=');
            if (eq) {
                char *k = smg_strndup(tr, (size_t)(eq - tr));
                char *kt = smg_str_trim_dup(k);
                free(k);
                if (smg_str_eq_ci(kt, key)) {
                    found = smg_str_trim_dup(eq + 1);
                }
                free(kt);
            }
        }
        free(tr);
        free(ln);
        if (!nl) break;
        p = nl + 1;
    }

    free(sec_hdr);
    smg_buf_free(&orig);
    return found;
}

static bool has_inno_var(const char *s) {
    return smg_str_contains_ci(s, "{app}") ||
           smg_str_contains_ci(s, "{tmp}") ||
           smg_str_contains_ci(s, "{src}");
}

/* Preserve codec subdirectory prefix (e.g. "xt3a\\xtool.exe") if a SetIniString
 * override from a repack's low-RAM branch accidentally drops it to "xtool.exe". */
static char *preserve_exe_subdir(const char *existing_cmd, const char *new_cmd) {
    if (!existing_cmd || !new_cmd) return NULL;
    while (*existing_cmd == ' ' || *existing_cmd == '\t') existing_cmd++;
    while (*new_cmd == ' ' || *new_cmd == '\t') new_cmd++;

    const char *e_end = existing_cmd;
    while (*e_end && *e_end != ' ' && *e_end != '\t') e_end++;
    const char *n_end = new_cmd;
    while (*n_end && *n_end != ' ' && *n_end != '\t') n_end++;

    size_t elen = (size_t)(e_end - existing_cmd);
    size_t nlen = (size_t)(n_end - new_cmd);
    if (elen == 0 || nlen == 0) return NULL;

    char *old_exe = smg_strndup(existing_cmd, elen);
    char *new_exe = smg_strndup(new_cmd, nlen);
    char *res = NULL;

    const char *sep_old = strrchr(old_exe, '\\');
    const char *fsep_old = strrchr(old_exe, '/');
    if (fsep_old && (!sep_old || fsep_old > sep_old)) sep_old = fsep_old;

    if (sep_old && !strchr(new_exe, '\\') && !strchr(new_exe, '/')) {
        if (smg_str_eq_ci(sep_old + 1, new_exe)) {
            res = smg_asprintf("%s%s", old_exe, n_end);
        }
    }
    free(old_exe);
    free(new_exe);
    return res;
}

static void set_ini_key(const char *ini_path, const char *section, const char *key,
                        const char *value, bool only_if_section_exists) {
    smg_buf_t orig;
    smg_err_t err = smg_read_file_cap(ini_path, 4ULL << 20, &orig);
    if (!smg_is_ok(err)) {
        smg_err_free(&err);
        if (only_if_section_exists) return;
        smg_buf_init(&orig);
    }

    smg_buf_t out;
    smg_buf_init(&out);
    char *sec_hdr = smg_asprintf("[%s]", section);
    bool in_sec = false, found_sec = false, wrote_key = false;

    const char *p = orig.data ? (const char *)orig.data : "";
    while (*p) {
        const char *nl = strchr(p, '\n');
        size_t len = nl ? (size_t)(nl - p) : strlen(p);
        while (len > 0 && p[len - 1] == '\r') len--;
        char *ln = smg_strndup(p, len);
        char *tr = smg_str_trim_dup(ln);

        if (tr[0] == '[') {
            if (in_sec && !wrote_key) {
                smg_buf_appendf(&out, "%s=%s\r\n", key, value);
                wrote_key = true;
            }
            in_sec = smg_str_eq_ci(tr, sec_hdr);
            if (in_sec) found_sec = true;
            smg_buf_appendf(&out, "%s\r\n", ln);
        } else if (in_sec) {
            const char *eq = strchr(tr, '=');
            if (eq) {
                char *k = smg_strndup(tr, (size_t)(eq - tr));
                char *kt = smg_str_trim_dup(k);
                free(k);
                if (smg_str_eq_ci(kt, key)) {
                    smg_buf_appendf(&out, "%s=%s\r\n", key, value);
                    wrote_key = true;
                } else {
                    smg_buf_appendf(&out, "%s\r\n", ln);
                }
                free(kt);
            } else {
                smg_buf_appendf(&out, "%s\r\n", ln);
            }
        } else {
            smg_buf_appendf(&out, "%s\r\n", ln);
        }
        free(tr);
        free(ln);
        if (!nl) break;
        p = nl + 1;
    }

    if (in_sec && !wrote_key) {
        smg_buf_appendf(&out, "%s=%s\r\n", key, value);
        wrote_key = true;
    }
    if (!found_sec && !only_if_section_exists) {
        smg_buf_appendf(&out, "[%s]\r\n%s=%s\r\n", section, key, value);
    }

    if (found_sec || !only_if_section_exists) {
        smg_err_t werr = smg_atomic_write(ini_path, out.data, out.len, 0644);
        smg_err_free(&werr);
    }
    free(sec_hdr);
    smg_buf_free(&out);
    smg_buf_free(&orig);
}

typedef struct {
    const char *tools_dir;
    const char *dest_dir;
    size_t      placed;
    int         cur_fd;
} prep_ext_t;

static bool safe_rel_subpath(const char *s, bool flat_only, char **out) {
    *out = NULL;
    char *norm = smg_strdup(s);
    for (char *p = norm; *p; p++) if (*p == '\\') *p = '/';
    if (!*norm || norm[0] == '/') { free(norm); return false; }
    if (flat_only && strchr(norm, '/')) { free(norm); return false; }
    if (strstr(norm, "..")) { free(norm); return false; }
    *out = norm;
    return true;
}

static bool prep_on_begin(size_t idx, const smg_inno_file_t *f, uint64_t sz, void *u, smg_err_t *err) {
    (void)idx; (void)sz;
    prep_ext_t *st = u;
    const char *dest = f->destination;
    if (!dest) return false;
    char *target = NULL;
    if (smg_str_starts_ci(dest, "{tmp}\\")) {
        char *rel = NULL;
        if (!safe_rel_subpath(dest + 6, true, &rel)) return false;
        target = smg_path_join(st->tools_dir, rel);
        free(rel);
    } else if (smg_str_starts_ci(dest, "{app}\\")) {
        char *rel = NULL;
        if (!safe_rel_subpath(dest + 6, false, &rel)) return false;
        target = smg_path_join(st->dest_dir, rel);
        free(rel);
        st->placed++;
    } else {
        return false;
    }

    char *par = smg_path_parent(target);
    if (par) { *err = smg_mkdir_p(par, 0755); free(par); }
    if (!smg_is_ok(*err)) { free(target); return false; }
    st->cur_fd = open(target, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (st->cur_fd < 0) {
        *err = smg_err_io("extraer herramienta", target, errno);
        free(target);
        return false;
    }
    free(target);
    return true;
}

static bool prep_on_chunk(const uint8_t *data, size_t len, void *u, smg_err_t *err) {
    prep_ext_t *st = u;
    smg_err_t werr = smg_write_all_fd(st->cur_fd, data, len);
    if (!smg_is_ok(werr)) { *err = werr; return false; }
    return true;
}

static bool prep_on_end(size_t idx, const smg_inno_file_t *f, void *u, smg_err_t *err) {
    (void)idx; (void)f; (void)err;
    prep_ext_t *st = u;
    if (st->cur_fd >= 0) { close(st->cur_fd); st->cur_fd = -1; }
    return true;
}

smg_err_t smg_unpack_prepare(const char *setup_path,
                             const smg_scan_report_t *rep,
                             const char *tools_dir,
                             const char *dest_dir,
                             bool low_ram,
                             size_t *out_placed) {
    smg_err_t err = smg_mkdir_p(tools_dir, 0755);
    if (!smg_is_ok(err)) return err;

    smg_inno_t inno;
    err = smg_inno_open(setup_path, &inno);
    if (!smg_is_ok(err)) {
        smg_err_t e = smg_err_new(44, "no se pudo leer el instalador: %s", err.msg ? err.msg : "");
        smg_err_free(&err);
        return e;
    }

    prep_ext_t st = { .tools_dir = tools_dir, .dest_dir = dest_dir, .placed = 0, .cur_fd = -1 };
    err = smg_inno_extract_all(&inno, prep_on_begin, prep_on_chunk, prep_on_end, &st);
    if (st.cur_fd >= 0) close(st.cur_fd);
    smg_inno_free(&inno);
    if (!smg_is_ok(err)) return err;

    char *unarc_path = smg_path_join(tools_dir, "smg-unarc.exe");
    err = smg_atomic_write(unarc_path, smg_unarc_exe_start, smg_unarc_exe_size(), 0755);
    free(unarc_path);
    if (!smg_is_ok(err)) return err;

    if (smg_xtool_bridge_exe_size() > 0) {
        char *br_path = smg_path_join(tools_dir, "smg-xtool-bridge.exe");
        err = smg_atomic_write(br_path, smg_xtool_bridge_exe_start, smg_xtool_bridge_exe_size(), 0755);
        free(br_path);
        if (!smg_is_ok(err)) return err;
    }

    const char *folder = smg_path_basename(dest_dir);
    if (rep->code.present) {
        for (size_t i = 0; i < rep->code.ini_write_count; i++) {
            const smg_ini_write_t *iw = &rep->code.ini_writes[i];
            if (!smg_str_starts_ci(iw->file, "{tmp}\\")) continue;
            if (!low_ram && smg_str_contains_ci(iw->key, "memory")) continue;
            char *rel = NULL;
            if (!safe_rel_subpath(iw->file + 6, true, &rel)) continue;
            char *ini_p = smg_path_join(tools_dir, rel);
            char *val = subst_inno_vars(iw->value, folder);

            /* FitGirl scripts put low-RAM unpackcmd overrides inside an if-branch
             * that static bytecode extraction collects unconditionally. In normal
             * mode keep the full-RAM unpackcmd already shipped in arc.ini; even in
             * low-RAM mode preserve codec subdirs like "xt3a\\xtool.exe". */
            bool skip = false;
            if (smg_str_eq_ci(rel, "arc.ini") && smg_str_eq_ci(iw->key, "unpackcmd")) {
                char *existing = get_ini_key(ini_p, iw->section, iw->key);
                if (existing && *existing) {
                    if (!low_ram && !has_inno_var(existing)) {
                        skip = true;
                    } else {
                        char *fixed = preserve_exe_subdir(existing, val);
                        if (fixed) {
                            free(val);
                            val = fixed;
                        }
                    }
                }
                free(existing);
            }

            if (!skip) {
                set_ini_key(ini_p, iw->section, iw->key, val, false);
            }
            free(val); free(ini_p); free(rel);
        }
    }

    if (out_placed) *out_placed = st.placed;
    return SMG_OK;
}

static void tune_arc_ini_xtool(const char *tools_dir, size_t fallback_threads,
                               uint64_t worker_ram_bytes, bool enable_bridge) {
    char *arc_ini = smg_path_join(tools_dir, "arc.ini");
    if (!arc_ini || !smg_path_is_file(arc_ini)) { free(arc_ini); return; }

    smg_buf_t orig;
    if (!smg_is_ok(smg_read_file_cap(arc_ini, 4ULL << 20, &orig))) {
        free(arc_ini);
        return;
    }

    smg_buf_t out;
    smg_buf_init(&out);
    size_t eff_thr = fallback_threads > 0 ? fallback_threads : 1;
    char repl[32], thr_num[32];
    snprintf(repl, sizeof(repl), "-t%zu", eff_thr);
    snprintf(thr_num, sizeof(thr_num), "%zu", eff_thr);
    uint64_t max_ext_gb = 0;
    if (worker_ram_bytes > 0) {
        max_ext_gb = (worker_ram_bytes / 3ULL) >> 30;
        if (max_ext_gb < 1) max_ext_gb = 1;
    }
    bool use_bridge = enable_bridge && smg_xtool_bridge_exe_size() > 0;
    bool changed = false;

    const char *p = orig.data ? (const char *)orig.data : "";
    while (*p) {
        const char *nl = strchr(p, '\n');
        size_t len = nl ? (size_t)(nl - p) : strlen(p);
        while (len > 0 && p[len - 1] == '\r') len--;
        char *ln = smg_strndup(p, len);

        /* Tune -t100p, fgrplc thread placeholders, and excessive -m<N>g caps */
        smg_buf_t lbuf;
        smg_buf_init(&lbuf);
        const char *q = ln;
        while (*q) {
            bool at_tok = (q == ln || q[-1] == ' ' || q[-1] == '\t' || q[-1] == '=');
            if (fallback_threads > 0 && strncmp(q, "-t100p", 6) == 0 &&
                (q[6] == '\0' || q[6] == ' ' || q[6] == '\t')) {
                smg_buf_append_str(&lbuf, repl);
                q += 6;
                changed = true;
            } else if (at_tok && fallback_threads > 0 && strncmp(q, "fgrplc", 6) == 0 &&
                       (q[6] == '\0' || q[6] == ' ' || q[6] == '\t')) {
                smg_buf_append_str(&lbuf, thr_num);
                q += 6;
                changed = true;
            } else if (at_tok && max_ext_gb > 0 && q[0] == '-' && (q[1] == 'm' || q[1] == 'M') &&
                       isdigit((unsigned char)q[2])) {
                const char *d = q + 2;
                uint64_t gb = 0;
                while (isdigit((unsigned char)*d)) {
                    if (gb < 1000000u) gb = gb * 10u + (uint64_t)((unsigned char)*d - (unsigned char)'0');
                    d++;
                }
                if ((*d == 'g' || *d == 'G') &&
                    (d[1] == '\0' || d[1] == ' ' || d[1] == '\t') &&
                    gb > max_ext_gb) {
                    smg_buf_appendf(&lbuf, "-m%llug", (unsigned long long)max_ext_gb);
                    q = d + 1;
                    changed = true;
                } else {
                    smg_buf_append_ch(&lbuf, *q++);
                }
            } else {
                smg_buf_append_ch(&lbuf, *q++);
            }
        }
        char *line = smg_buf_detach_cstr(&lbuf);
        free(ln);

        /* Route stdio xtool.exe decode commands (without -dm dedup) through smg-xtool-bridge.exe */
        bool rewrote = false;
        if (use_bridge && smg_str_contains_ci(line, "xtool.exe") &&
            smg_str_contains_ci(line, "decode") &&
            smg_str_contains_ci(line, "<stdin>") &&
            smg_str_contains_ci(line, "<stdout>") &&
            !smg_str_contains_ci(line, "-dm") &&
            !smg_str_contains_ci(line, "smg-xtool-bridge.exe")) {
            const char *eq = strchr(line, '=');
            if (eq) {
                char *lhs = smg_strndup(line, (size_t)(eq - line));
                char *lhs_t = smg_str_trim_dup(lhs);
                if (lhs_t && smg_str_eq_ci(lhs_t, "unpackcmd")) {
                    const char *rhs = eq + 1;
                    while (*rhs == ' ' || *rhs == '\t') rhs++;
                    smg_buf_appendf(&out, "unpackcmd = smg-xtool-bridge.exe %s\r\n", rhs);
                    rewrote = true;
                    changed = true;
                }
                free(lhs_t);
                free(lhs);
            }
        }
        if (!rewrote) {
            smg_buf_appendf(&out, "%s\r\n", line);
        }
        free(line);
        if (!nl) break;
        p = nl + 1;
    }

    if (changed) {
        smg_err_t werr = smg_atomic_write(arc_ini, out.data, out.len, 0644);
        smg_err_free(&werr);
    }
    smg_buf_free(&out);
    smg_buf_free(&orig);
    free(arc_ini);
}

void smg_unpack_tune_cls(const char *tools_dir, uint64_t worker_bytes, const char *win_temp, size_t threads_opt) {
    char *cls = smg_path_join(tools_dir, "CLS.ini");
    if (!smg_path_is_file(cls)) { free(cls); return; }

    if (worker_bytes > 0) {
        uint64_t w_mb = worker_bytes >> 20;
        /* SREP rarely benefits past 2 GiB; reserve 55% of worker RAM for Magic2/LOLZ */
        uint64_t srep_mb = w_mb / 5ULL;
        if (srep_mb < 128) srep_mb = 128;
        if (srep_mb > 2048) srep_mb = 2048;

        uint64_t magic_mb = (w_mb * 55ULL) / 100ULL;
        if (magic_mb < 128) magic_mb = 128;
        if (magic_mb > 12288) magic_mb = 12288;

        char srep_s[32], magic_s[32];
        snprintf(srep_s, sizeof(srep_s), "%llum", (unsigned long long)srep_mb);
        snprintf(magic_s, sizeof(magic_s), "%llum", (unsigned long long)magic_mb);

        set_ini_key(cls, "Srep", "Memory", srep_s, true);
        set_ini_key(cls, "Srep", "Bufsize", "64m", true);
        set_ini_key(cls, "Srep", "transfer_ReadBufSize", "4m", true);
        set_ini_key(cls, "Srep", "transfer_WriteBufSize", "4m", true);

        static const char *const m_secs[] = { "magic", "magicl", "magic2", "magic2l", "lollypop2" };
        for (size_t i = 0; i < 5; i++) {
            set_ini_key(cls, m_secs[i], "MaxMemoryUsage", magic_s, true);
            set_ini_key(cls, m_secs[i], "Bufsize", "4m", true);
            set_ini_key(cls, m_secs[i], "transfer_ReadBufSize", "4m", true);
            set_ini_key(cls, m_secs[i], "transfer_WriteBufSize", "4m", true);
        }
    }
    if (win_temp && *win_temp) {
        set_ini_key(cls, "Srep", "TempPath", win_temp, true);
        set_ini_key(cls, "Precomp", "TempPath", win_temp, true);
        set_ini_key(cls, "mtx", "TmpPath", win_temp, true);
        set_ini_key(cls, "magicl", "ldmfTempPath", win_temp, true);
        set_ini_key(cls, "magic2l", "ldmfTempPath", win_temp, true);
    }
    if (threads_opt > 0) {
        char ts[32];
        snprintf(ts, sizeof(ts), "%zu", threads_opt);
        static const char *const secs[] = { "Srep", "Precomp", "mtx", "lolz", "4x4", "magicl", "magic2l" };
        for (size_t i = 0; i < 7; i++) set_ini_key(cls, secs[i], "Threads", ts, true);
    }
    free(cls);
}

typedef struct {
    const char          *game_dir;
    const char          *runtime;
    const char          *prefix;
    const char          *setup_folder;
    const char          *dest_dir;
    const char          *tools_dir;
    const smg_mem_pool_t *pool;
    uint64_t             memory_limit;
    uint64_t             worker_bytes;
    uint64_t             worker_ram[16];
    size_t               worker_xtl_threads[16];
    size_t               wanted_workers;
    uint64_t             deadline_ms;
    size_t               threads_per_worker;
    const smg_strvec_t  *archives;
    uint64_t             total_arc_bytes;
    uint64_t             worker_read_bytes[16];
    smg_progress_t      *prog;
    _Atomic size_t       next_idx;
    _Atomic size_t       finished;
    _Atomic bool         failed;
    pthread_mutex_t      mu;
    smg_err_t            first_err;
} unpack_pool_t;

typedef struct {
    char        *in_fifo;
    char        *out_fifo;
    char        *ready_file;
    char        *err_file;
    int          stop_pipe[2];
    size_t       xtl_threads;
    size_t       wid;
    _Atomic bool stop;
    pthread_t    th;
    bool         running;
} xtl_bridge_srv_t;

static void bump_pipe_size(int fd) {
#ifdef F_SETPIPE_SZ
    if (fcntl(fd, F_SETPIPE_SZ, 4 << 20) < 0) {
        (void)fcntl(fd, F_SETPIPE_SZ, 1 << 20);
    }
#else
    (void)fd;
#endif
}

static void *xtl_bridge_server_fn(void *arg) {
    xtl_bridge_srv_t *s = arg;
    while (!atomic_load(&s->stop)) {
        int in_fd = open(s->in_fifo, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
        if (in_fd < 0) break;

        struct pollfd pfds[2] = {
            { .fd = in_fd, .events = POLLIN, .revents = 0 },
            { .fd = s->stop_pipe[0], .events = POLLIN, .revents = 0 }
        };
        int pr = -1;
        while ((pr = poll(pfds, 2, -1)) < 0 && errno == EINTR) {}
        if (pr <= 0 || (pfds[1].revents & POLLIN) || atomic_load(&s->stop)) {
            close(in_fd);
            break;
        }
        if (!(pfds[0].revents & POLLIN)) {
            close(in_fd);
            usleep(1000);
            continue;
        }

        int fl = fcntl(in_fd, F_GETFL, 0);
        if (fl >= 0) (void)fcntl(in_fd, F_SETFL, fl & ~O_NONBLOCK);
        bump_pipe_size(in_fd);
        unlink(s->err_file);

        int out_fd = open(s->out_fifo, O_WRONLY | O_CLOEXEC);
        if (out_fd < 0) {
            close(in_fd);
            if (atomic_load(&s->stop)) break;
            continue;
        }
        if (atomic_load(&s->stop)) {
            close(out_fd);
            close(in_fd);
            break;
        }
        bump_pipe_size(out_fd);

        smg_err_t err = smg_xtool_decode_stream(in_fd, out_fd, s->xtl_threads);
        if (!smg_is_ok(err)) {
            int ef = open(s->err_file, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
            if (ef >= 0) close(ef);
            fprintf(stderr, "smg: aviso: puente XTool nativo (w%zu): %s\n",
                    s->wid, err.msg ? err.msg : "error");
            smg_err_free(&err);
        }
        close(out_fd);
        close(in_fd);
    }
    return NULL;
}

static void xtl_bridge_start(xtl_bridge_srv_t *s, const char *wtools, size_t xtl_threads, size_t wid) {
    memset(s, 0, sizeof(*s));
    s->stop_pipe[0] = -1;
    s->stop_pipe[1] = -1;
    if (smg_xtool_bridge_exe_size() == 0) return;

    s->in_fifo    = smg_path_join(wtools, "smg_xtl_in.fifo");
    s->out_fifo   = smg_path_join(wtools, "smg_xtl_out.fifo");
    s->ready_file = smg_path_join(wtools, "smg_xtl_bridge.ready");
    s->err_file   = smg_path_join(wtools, "smg_xtl_err.flag");
    s->xtl_threads = xtl_threads > 0 ? xtl_threads : 1;
    s->wid = wid;

    unlink(s->in_fifo);
    unlink(s->out_fifo);
    unlink(s->err_file);
    if (mkfifo(s->in_fifo, 0600) != 0 || mkfifo(s->out_fifo, 0600) != 0) return;
    if (pipe2(s->stop_pipe, O_NONBLOCK | O_CLOEXEC) != 0) return;

    int rf = open(s->ready_file, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (rf < 0) return;
    close(rf);

    if (pthread_create(&s->th, NULL, xtl_bridge_server_fn, s) == 0) {
        s->running = true;
    }
}

static void xtl_bridge_stop(xtl_bridge_srv_t *s) {
    if (s->ready_file) unlink(s->ready_file);
    if (s->running) {
        atomic_store(&s->stop, true);
        if (s->stop_pipe[1] >= 0) {
            uint8_t b = 1;
            ssize_t r = write(s->stop_pipe[1], &b, 1);
            (void)r;
        }
        /* Unblock server if it was waiting in open(out_fifo, O_WRONLY) after a killed child */
        if (s->out_fifo) {
            int poke = open(s->out_fifo, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
            if (poke >= 0) close(poke);
        }
        pthread_join(s->th, NULL);
        s->running = false;
    }
    if (s->stop_pipe[0] >= 0) close(s->stop_pipe[0]);
    if (s->stop_pipe[1] >= 0) close(s->stop_pipe[1]);
    if (s->in_fifo) unlink(s->in_fifo);
    if (s->out_fifo) unlink(s->out_fifo);
    if (s->err_file) unlink(s->err_file);
    free(s->in_fifo);
    free(s->out_fifo);
    free(s->ready_file);
    free(s->err_file);
}

/* Cancel during extraction (graceful region, see app/cancel.h): stop the boxes and let the
 * normal error path clean temp-fitgirl, tools-N/work-N and mark the game install_failed. */
static bool unpack_should_stop(unpack_pool_t *p) {
    return atomic_load(&p->failed) || smg_cancel_requested();
}

static void unpack_record_err(unpack_pool_t *p, smg_err_t err) {
    bool exp = false;
    if (atomic_compare_exchange_strong(&p->failed, &exp, true)) {
        pthread_mutex_lock(&p->mu);
        p->first_err = err;
        pthread_mutex_unlock(&p->mu);
    } else {
        smg_err_free(&err);
    }
}

static void ensure_worker_box_dirs(const char *wdir) {
    static const char *const subs[] = { "tmp", "home", "cache", "config", "data", "run" };
    smg_mkdir_p(wdir, 0755);
    for (size_t i = 0; i < 6; i++) {
        char *sub = smg_path_join(wdir, subs[i]);
        if (sub) {
            smg_mkdir_p(sub, i == 5 ? 0700 : 0755);
            free(sub);
        }
    }
}

/* Parse latest progress lines (total/read/write/file) from smg-unarc log */
static bool tail_unarc_log(const char *log_path, off_t *pos,
                           uint64_t *total_mb, uint64_t *read_mb, uint64_t *write_mb,
                           char *cur_file, size_t cur_cap) {
    int fd = open(log_path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size <= *pos) {
        close(fd);
        return false;
    }
    size_t to_read = (size_t)(st.st_size - *pos);
    if (to_read > 65536) {
        *pos = st.st_size - 65536;
        to_read = 65536;
    }
    char *buf = malloc(to_read + 1);
    if (!buf) { close(fd); return false; }
    ssize_t n = pread(fd, buf, to_read, *pos);
    close(fd);
    if (n <= 0) { free(buf); return false; }
    *pos += n;
    buf[n] = '\0';

    bool changed = false;
    char *p = buf;
    while (*p) {
        char *nl = strchr(p, '\n');
        if (nl) *nl = '\0';
        size_t len = strlen(p);
        while (len > 0 && p[len - 1] == '\r') p[--len] = '\0';
        if (strncmp(p, "total ", 6) == 0) {
            uint64_t v = strtoull(p + 6, NULL, 10);
            if (v != *total_mb) { *total_mb = v; changed = true; }
        } else if (strncmp(p, "read ", 5) == 0) {
            uint64_t v = strtoull(p + 5, NULL, 10);
            if (v != *read_mb) { *read_mb = v; changed = true; }
        } else if (strncmp(p, "write ", 6) == 0) {
            uint64_t v = strtoull(p + 6, NULL, 10);
            if (v != *write_mb) { *write_mb = v; changed = true; }
        } else if (strncmp(p, "file ", 5) == 0 && p[5] != '\0') {
            if (cur_file && cur_cap > 0) {
                snprintf(cur_file, cur_cap, "%s", p + 5);
                changed = true;
            }
        }
        if (!nl) break;
        p = nl + 1;
    }
    free(buf);
    return changed;
}

/* unarc.dll stops calling back during long external-codec chains (SREP + rpf/ttpf in
 * big repacks): the log froze at ~800 MB while 100+ GB were being written. So progress
 * is also measured from the host, independent of the callback:
 * - offset of the archive fd held by the box processes (/proc/<pid>/fdinfo "pos:")
 * - the destination file currently open for writing (shown as current file). */
#define BOX_PID_CAP 512

static size_t box_descendants(pid_t root, pid_t *out, size_t cap) {
    enum { PROC_CAP = 4096 };
    pid_t pids[PROC_CAP], ppids[PROC_CAP]; /* per call: workers probe concurrently */
    size_t n = 0;
    DIR *d = opendir("/proc");
    if (!d) return 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL && n < PROC_CAP) {
        if (!isdigit((unsigned char)de->d_name[0])) continue;
        int pid = atoi(de->d_name);
        char path[64], buf[512];
        snprintf(path, sizeof(path), "/proc/%d/stat", pid);
        int fd = open(path, O_RDONLY | O_CLOEXEC);
        if (fd < 0) continue;
        ssize_t r = read(fd, buf, sizeof(buf) - 1);
        close(fd);
        if (r <= 0) continue;
        buf[r] = '\0';
        const char *rp = strrchr(buf, ')'); /* comm may contain spaces */
        int ppid = 0;
        if (!rp || sscanf(rp + 1, " %*c %d", &ppid) != 1) continue;
        pids[n] = (pid_t)pid;
        ppids[n] = (pid_t)ppid;
        n++;
    }
    closedir(d);

    size_t cnt = 0;
    if (cap == 0) return 0;
    out[cnt++] = root;
    for (size_t head = 0; head < cnt && cnt < cap; head++) {
        for (size_t i = 0; i < n && cnt < cap; i++) {
            if (ppids[i] == out[head]) out[cnt++] = pids[i];
        }
    }
    return cnt;
}

static bool fdinfo_read(pid_t pid, int fdn, uint64_t *pos, unsigned *flags) {
    char path[96], buf[256];
    snprintf(path, sizeof(path), "/proc/%d/fdinfo/%d", (int)pid, fdn);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    ssize_t r = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (r <= 0) return false;
    buf[r] = '\0';
    unsigned long long p = 0;
    unsigned f = 0;
    if (sscanf(buf, "pos: %llu flags: %o", &p, &f) != 2) return false;
    *pos = p;
    *flags = f;
    return true;
}

typedef struct {
    char     rel[260]; /* path relative to the game folder */
    uint64_t pos;
} box_wfile_t;

/* Scans the box process tree once. *arc_pos = furthest offset of the archive fd (if open);
 * wf = destination files open for writing (temp-fitgirl excluded). */
static void probe_box_io(pid_t root, const struct stat *arc_st, dev_t dest_dev, const char *dest_folder,
                         uint64_t *arc_pos, box_wfile_t *wf, size_t wf_cap, size_t *wf_len) {
    pid_t pids[BOX_PID_CAP];
    size_t np = box_descendants(root, pids, BOX_PID_CAP);
    size_t fl = strlen(dest_folder);
    *arc_pos = 0;
    *wf_len = 0;

    for (size_t i = 0; i < np; i++) {
        char dpath[64];
        snprintf(dpath, sizeof(dpath), "/proc/%d/fd", (int)pids[i]);
        DIR *d = opendir(dpath);
        if (!d) continue;
        struct dirent *de;
        while ((de = readdir(d)) != NULL) {
            if (!isdigit((unsigned char)de->d_name[0])) continue;
            int fdn = atoi(de->d_name);
            char lpath[96];
            snprintf(lpath, sizeof(lpath), "/proc/%d/fd/%d", (int)pids[i], fdn);
            struct stat st;
            if (stat(lpath, &st) != 0 || !S_ISREG(st.st_mode)) continue;
            uint64_t pos = 0;
            unsigned flags = 0;
            bool is_arc = st.st_dev == arc_st->st_dev && st.st_ino == arc_st->st_ino;
            if (!is_arc && (st.st_dev != dest_dev || *wf_len >= wf_cap)) continue;
            if (!fdinfo_read(pids[i], fdn, &pos, &flags)) continue;
            if (is_arc) {
                if (pos > *arc_pos) *arc_pos = pos;
                continue;
            }
            if ((flags & O_ACCMODE) == O_RDONLY) continue;
            char link[PATH_MAX];
            ssize_t ln = readlink(lpath, link, sizeof(link) - 1);
            if (ln <= 0) continue;
            link[ln] = '\0';
            if (strstr(link, "/temp-fitgirl/")) continue;
            /* "/smg/game/<folder>/x/y" -> "x/y" */
            const char *rel = NULL;
            for (const char *s = link; (s = strchr(s, '/')) != NULL; s++) {
                if (strncmp(s + 1, dest_folder, fl) == 0 && s[1 + fl] == '/') {
                    rel = s + 2 + fl;
                    break;
                }
            }
            if (!rel) continue;
            box_wfile_t *w = &wf[(*wf_len)++];
            snprintf(w->rel, sizeof(w->rel), "%s", rel);
            w->pos = pos;
        }
        closedir(d);
    }
}

/* Unpacked bytes done = all files before the furthest one being written + its offset. */
static bool layout_done(const smg_arc_layout_t *l, const box_wfile_t *wf, size_t n,
                        uint64_t *done, const char **name) {
    bool hit = false;
    for (size_t k = 0; k < n; k++) {
        for (size_t i = 0; i < l->len; i++) {
            if (strcmp(l->items[i].path, wf[k].rel) != 0) continue;
            uint64_t pos = wf[k].pos < l->items[i].size ? wf[k].pos : l->items[i].size;
            uint64_t v = l->items[i].before + pos;
            if (!hit || v > *done) {
                *done = v;
                *name = wf[k].rel;
            }
            hit = true;
            break;
        }
    }
    return hit;
}

static void emit_unpack_progress(unpack_pool_t *p, size_t wid, uint64_t read_bytes, const char *cur_file) {
    if (!p || !p->prog || !p->prog->json_enabled) return;
    pthread_mutex_lock(&p->mu);
    if (wid < 16) p->worker_read_bytes[wid] = read_bytes;
    uint64_t sum = 0;
    for (size_t i = 0; i < 16; i++) sum += p->worker_read_bytes[i];
    if (p->total_arc_bytes > 0 && sum > p->total_arc_bytes) sum = p->total_arc_bytes;
    double pct = p->total_arc_bytes > 0 ? ((double)sum * 100.0 / (double)p->total_arc_bytes) : 0.0;
    pthread_mutex_unlock(&p->mu);

    yyjson_mut_doc *doc = yyjson_mut_doc_new(NULL);
    yyjson_mut_val *root = yyjson_mut_obj(doc);
    yyjson_mut_doc_set_root(doc, root);
    yyjson_mut_obj_add_str(doc, root, "event", "progress");
    yyjson_mut_obj_add_real(doc, root, "percent", pct);
    yyjson_mut_obj_add_uint(doc, root, "done_bytes", sum);
    yyjson_mut_obj_add_uint(doc, root, "total_bytes", p->total_arc_bytes);
    if (cur_file && *cur_file) yyjson_mut_obj_add_strcpy(doc, root, "current_file", cur_file);
    smg_progress_emit_doc(p->prog, doc);
    yyjson_mut_doc_free(doc);
}

smg_err_t smg_unpack_extract_tools(const char *game_dir,
                                   const char *runtime,
                                   const char *prefix,
                                   const char *setup_folder,
                                   const char *dest_dir,
                                   const char *tools_dir,
                                   const smg_strvec_t *archives,
                                   uint64_t memory_limit,
                                   uint64_t timeout_s,
                                   smg_progress_t *prog) {
    if (!archives || archives->len == 0) return SMG_OK;
    if (prog) smg_progress_mark(prog, "preparar códecs de los volúmenes");

    const char *folder = smg_path_basename(dest_dir);
    char *win_tmp = smg_asprintf("D:\\%s\\temp-fitgirl\\codecs", folder);
    char *host_tmp = smg_asprintf("%s/temp-fitgirl/codecs", dest_dir);
    smg_mkdir_p(host_tmp, 0755);
    /* Tune ONLY TempPath in CLS.ini (preserve original Srep Memory for tool extraction) */
    smg_unpack_tune_cls(tools_dir, 0, win_tmp, 0);

    /* Use an isolated worker prefix clone so system Wine never mutates the game's Proton prefix */
    char *wdir = smg_path_join(game_dir, "work-codecs");
    char *wpfx = smg_path_join(wdir, "prefix");
    smg_rm_rf(wdir); /* leftovers of an interrupted run would make `cp -a` nest */
    ensure_worker_box_dirs(wdir);
    const char *cp_ref[] = { "cp", "-a", "--reflink=auto", prefix, wpfx, NULL };
    (void)smg_proc_ok(cp_ref, 60000);

    smg_err_t err = smg_sandbox_prepare_drives(wpfx, dest_dir, tools_dir, setup_folder);
    if (!smg_is_ok(err)) {
        smg_rm_rf(wdir);
        free(wdir); free(wpfx); free(win_tmp); free(host_tmp);
        return err;
    }

    char *log_path = smg_path_join(game_dir, "unpack-codecs.log");
    uint64_t deadline = smg_now_mono_ms() + timeout_s * 1000ULL;

    for (size_t i = 0; i < archives->len; i++) {
        const char *arch = archives->items[i];
        printf("      preparando códecs: %s\n", arch);
        fflush(stdout);

        smg_env_kv_t envs[] = {
            { "WINEDEBUG", "-all" },
            { "WINEDLLOVERRIDES", "mscoree,mshtml,winemenubuilder.exe=" },
        };
        smg_box_spec_t spec = {
            .game_dir = wdir,
            .runtime = runtime,
            .prefix = wpfx,
            .setup_folder = setup_folder,
            .game_folder = dest_dir,
            .tools_folder = tools_dir,
            .network = false,
            .gpu = false,
            .audio = false,
            .display = { .kind = SMG_DISP_NONE, .num = 0 },
            .memory_limit = memory_limit,
            .env = envs,
            .env_count = 2,
        };
        char *win_arch = smg_asprintf("S:\\%s", arch);
        const char *wargs[] = { "T:\\smg-unarc.exe", "T:", win_arch, "T:\\", win_tmp, NULL };
        smg_strvec_t argv;
        err = smg_sandbox_build_wine_argv(&spec, NULL, "/smg/tools", wargs, &argv);
        free(win_arch);
        if (!smg_is_ok(err)) break;

        int lfd = open(log_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
        const char **ptrs = calloc(argv.len + 1, sizeof(char *));
        for (size_t k = 0; k < argv.len; k++) ptrs[k] = argv.items[k];
        int sp_err = 0;
        pid_t pid = smg_proc_spawn_fds(ptrs, -1, lfd >= 0 ? lfd : -1, lfd >= 0 ? lfd : -1, true, &sp_err);
        if (lfd >= 0) close(lfd);
        free(ptrs);
        smg_strvec_free(&argv);
        if (pid < 0) {
            err = smg_err_new(45, "el extractor de códecs no pudo iniciarse (%s); revisa '%s'", strerror(sp_err), log_path);
            break;
        }

        uint64_t now = smg_now_mono_ms();
        uint64_t rem = (deadline > now) ? (deadline - now) : 1;
        int wst = 0;
        bool timed_out = false;
        smg_proc_wait_timeout(pid, rem, 150, &wst, &timed_out);
        if (timed_out) {
            err = smg_err_new(46, "la preparación de códecs excedió el plazo; revisa '%s'", log_path);
            break;
        }
        int rc = WIFEXITED(wst) ? WEXITSTATUS(wst) : -WTERMSIG(wst);
        char *arch_host = smg_path_join(setup_folder, arch);
        smg_err_t verr = smg_archive_verify_extracted(arch_host, tools_dir);
        free(arch_host);
        if (rc != 0 && !smg_is_ok(verr)) {
            smg_err_free(&verr);
            err = smg_err_new(45, "el extractor de códecs terminó con %d; revisa '%s'", rc, log_path);
            break;
        }
        smg_err_free(&verr);
    }

    smg_rm_rf(wdir);
    free(wdir);
    free(wpfx);
    free(log_path);
    free(win_tmp);
    free(host_tmp);
    return err;
}

static void *unpack_worker_fn(void *arg) {
    struct { unpack_pool_t *pool; size_t id; } *a = arg;
    unpack_pool_t *p = a->pool;
    size_t wid = a->id;
    free(a);

    char *wdir = smg_asprintf("%s/work-%zu", p->game_dir, wid);
    char *wpfx = smg_path_join(wdir, "prefix");
    char *wtools = smg_asprintf("%s/tools-%zu", p->game_dir, wid);
    char *wlog = smg_asprintf("%s/unpack-%zu.log", p->game_dir, wid);
    const char *folder = smg_path_basename(p->dest_dir);

    /* Create worker sandbox dirs + copy tools per worker & tune CLS.ini + arc.ini.
     * Leftovers of an interrupted run would make `cp -a` nest (tools-0/tools, prefix/prefix)
     * and keep stale codecs/prefix, so start from clean copies. */
    smg_rm_rf(wdir);
    smg_rm_rf(wtools);
    ensure_worker_box_dirs(wdir);
    const char *cp_tools[] = { "cp", "-a", p->tools_dir, wtools, NULL };
    (void)smg_proc_ok(cp_tools, 30000);
    char *win_tmp = smg_asprintf("D:\\%s\\temp-fitgirl\\w%zu", folder, wid);
    char *host_tmp = smg_asprintf("%s/temp-fitgirl/w%zu", p->dest_dir, wid);
    smg_mkdir_p(host_tmp, 0755);
    uint64_t w_ram = (wid < 16 && p->worker_ram[wid] > 0) ? p->worker_ram[wid] : p->worker_bytes;
    size_t w_xtl = (wid < 16 && p->worker_xtl_threads[wid] > 0) ? p->worker_xtl_threads[wid] : p->threads_per_worker;
    smg_unpack_tune_cls(wtools, w_ram, win_tmp, p->threads_per_worker);
    tune_arc_ini_xtool(wtools, p->threads_per_worker, w_ram, true);

    xtl_bridge_srv_t bridge;
    xtl_bridge_start(&bridge, wtools, w_xtl, wid);

    /* Clone prefix (CoW reflink on btrfs/xfs) */
    const char *cp_ref[] = { "cp", "-a", "--reflink=auto", p->prefix, wpfx, NULL };
    (void)smg_proc_ok(cp_ref, 60000);
    smg_sandbox_prepare_drives(wpfx, p->dest_dir, wtools, p->setup_folder);

    uint64_t completed_bytes = 0;
    bool first_iter = true;
    for (;;) {
        if (unpack_should_stop(p)) break;
        size_t idx = first_iter ? wid : atomic_fetch_add(&p->next_idx, 1);
        first_iter = false;
        if (idx >= p->archives->len) break;
        const char *arch = p->archives->items[idx];
        printf("      %s (w%zu)\n", arch, wid);
        fflush(stdout);

        if (p->prog && p->prog->json_enabled) {
            yyjson_mut_doc *doc = yyjson_mut_doc_new(NULL);
            yyjson_mut_val *root = yyjson_mut_obj(doc);
            yyjson_mut_doc_set_root(doc, root);
            yyjson_mut_obj_add_str(doc, root, "event", "archive");
            yyjson_mut_obj_add_strcpy(doc, root, "name", arch);
            smg_progress_emit_doc(p->prog, doc);
            yyjson_mut_doc_free(doc);
        }

        uint64_t arc_size = 0;
        struct stat arc_st = { 0 };
        {
            char *ah = smg_path_join(p->setup_folder, arch);
            if (ah && stat(ah, &arc_st) == 0) arc_size = (uint64_t)arc_st.st_size;
            free(ah);
        }
        struct stat dest_st = { 0 };
        bool can_probe = arc_size > 0 && stat(p->dest_dir, &dest_st) == 0;

        smg_env_kv_t envs[] = {
            { "WINEDEBUG", "-all" },
            { "WINEDLLOVERRIDES", "mscoree,mshtml,winemenubuilder.exe=" },
        };
        smg_box_spec_t spec = {
            .game_dir = wdir,
            .runtime = p->runtime,
            .prefix = wpfx,
            .setup_folder = p->setup_folder,
            .game_folder = p->dest_dir,
            .tools_folder = wtools,
            .network = false,
            .gpu = false,
            .audio = false,
            .display = { .kind = SMG_DISP_NONE, .num = 0 },
            .memory_limit = (p->pool && w_ram > 0) ? w_ram : p->memory_limit,
            .env = envs,
            .env_count = 2,
        };
        char *win_arch = smg_asprintf("S:\\%s", arch);
        char *win_dest = smg_asprintf("D:\\%s", folder);
        const char *wargs[] = { "T:\\smg-unarc.exe", "T:", win_arch, win_dest, win_tmp, NULL };
        smg_strvec_t argv;
        smg_err_t err = smg_sandbox_build_wine_argv(&spec, p->pool, "/smg/tools", wargs, &argv);
        free(win_arch); free(win_dest);
        if (!smg_is_ok(err)) { unpack_record_err(p, err); break; }

        int lfd = open(wlog, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
        const char **ptrs = calloc(argv.len + 1, sizeof(char *));
        for (size_t i = 0; i < argv.len; i++) ptrs[i] = argv.items[i];
        int sp_err = 0;
        pid_t pid = smg_proc_spawn_fds(ptrs, -1, lfd >= 0 ? lfd : -1, lfd >= 0 ? lfd : -1, true, &sp_err);
        if (lfd >= 0) close(lfd);
        free(ptrs);
        smg_strvec_free(&argv);
        if (pid < 0) {
            unpack_record_err(p, smg_err_new(45, "el extractor no pudo iniciarse (%s); revisa '%s'", strerror(sp_err), wlog));
            break;
        }

        /* Wait with live progress tailing (every 500 ms) and abort/deadline checks */
        int wst = 0;
        bool timed_out = false;
        bool aborted = false;
        off_t log_pos = 0;
        uint64_t total_mb = 0, read_mb = 0, write_mb = 0;
        char cur_file[260] = { 0 };
        char last_file[260] = { 0 };
        uint64_t last_emit = 0, last_cur_b = 0;
        smg_arc_layout_t layout = { 0 };
        bool use_layout = false;
        if (can_probe) {
            char *ah = smg_path_join(p->setup_folder, arch);
            smg_err_t lerr = ah ? smg_archive_layout(ah, &layout) : smg_err_new(24, "sin memoria");
            smg_err_free(&lerr); /* optional: falls back to read offsets */
            free(ah);
        }

        for (;;) {
            pid_t r = waitpid(pid, &wst, WNOHANG);
            if (r == pid) break;
            if (r < 0 && errno != EINTR) break;

            uint64_t now = smg_now_mono_ms();
            if (unpack_should_stop(p)) {
                kill(-pid, SIGTERM);
                kill(pid, SIGTERM);
                waitpid(pid, &wst, 0);
                aborted = true;
                break;
            }
            if (now >= p->deadline_ms) {
                kill(-pid, SIGTERM);
                kill(pid, SIGTERM);
                usleep(200000);
                kill(-pid, SIGKILL);
                kill(pid, SIGKILL);
                waitpid(pid, &wst, 0);
                timed_out = true;
                break;
            }
            if (now - last_emit >= 500) {
                bool changed = tail_unarc_log(wlog, &log_pos, &total_mb, &read_mb, &write_mb, cur_file, sizeof(cur_file));
                uint64_t est_mb = read_mb > 0 ? read_mb : write_mb;
                uint64_t cur_b = est_mb << 20;
                if (can_probe) {
                    uint64_t arc_pos = 0, done = 0;
                    box_wfile_t wf[8];
                    size_t wn = 0;
                    const char *wname = NULL;
                    probe_box_io(pid, &arc_st, dest_st.st_dev, folder, &arc_pos, wf, 8, &wn);
                    if (arc_pos > cur_b) cur_b = arc_pos;
                    if (layout.total > 0 && layout_done(&layout, wf, wn, &done, &wname)) {
                        use_layout = true;
                        snprintf(cur_file, sizeof(cur_file), "%s", wname);
                        cur_b = (uint64_t)((double)arc_size * ((double)done / (double)layout.total));
                    } else if (wn > 0) {
                        snprintf(cur_file, sizeof(cur_file), "%s", wf[0].rel);
                    }
                    /* Once unpacked-bytes progress is available, raw read offsets are not comparable */
                    if (use_layout && cur_b < last_cur_b) cur_b = last_cur_b;
                }
                if (arc_size > 0 && cur_b > arc_size) cur_b = arc_size;
                if (changed || cur_b != last_cur_b || strcmp(cur_file, last_file) != 0) {
                    emit_unpack_progress(p, wid, completed_bytes + cur_b, cur_file);
                    last_cur_b = cur_b;
                    snprintf(last_file, sizeof(last_file), "%s", cur_file);
                }
                last_emit = now;
            }
            usleep(100000);
        }
        smg_archive_layout_free(&layout);
        if (aborted) break;
        if (timed_out) {
            unpack_record_err(p, smg_err_new(46, "la extracción excedió el plazo; revisa '%s'", wlog));
            break;
        }
        int rc = WIFEXITED(wst) ? WEXITSTATUS(wst) : -WTERMSIG(wst);
        if (rc != 0) {
            /* Edge case: some decoders exit instead of returning; verify CRC before failing */
            char *arch_host = smg_path_join(p->setup_folder, arch);
            smg_err_t verr = smg_archive_verify_extracted(arch_host, p->dest_dir);
            free(arch_host);
            if (!smg_is_ok(verr)) {
                smg_err_free(&verr);
                unpack_record_err(p, smg_err_new(45, "el extractor terminó con %d; revisa '%s'", rc, wlog));
                break;
            }
        }
        completed_bytes += arc_size;
        emit_unpack_progress(p, wid, completed_bytes, "");
        atomic_fetch_add(&p->finished, 1);
    }

    xtl_bridge_stop(&bridge);
    smg_rm_rf(wdir);
    smg_rm_rf(wtools);
    free(wdir); free(wpfx); free(wtools); free(wlog); free(win_tmp); free(host_tmp);
    return NULL;
}

typedef struct { char *name; uint64_t size; } arc_sort_t;
static int cmp_arc_desc(const void *a, const void *b) {
    const arc_sort_t *aa = a, *bb = b;
    return (bb->size > aa->size) - (bb->size < aa->size);
}

smg_err_t smg_unpack_extract_all(const char *game_dir,
                                 const char *runtime,
                                 const char *prefix,
                                 const char *setup_folder,
                                 const char *dest_dir,
                                 const char *tools_dir,
                                 const smg_strvec_t *archives,
                                 size_t wanted_workers,
                                 size_t threads_per_worker,
                                 uint64_t memory_limit,
                                 uint64_t timeout_s,
                                 smg_progress_t *prog) {
    if (archives->len == 0) return SMG_OK;
    if (wanted_workers < 1) wanted_workers = 1;
    if (wanted_workers > archives->len) wanted_workers = archives->len;
    if (wanted_workers > 16) wanted_workers = 16;

    /* LPT scheduling: sort archives largest-first so huge bins start immediately in parallel */
    arc_sort_t *sorted_arr = calloc(archives->len, sizeof(*sorted_arr));
    uint64_t total_arc_bytes = 0;
    for (size_t i = 0; i < archives->len; i++) {
        sorted_arr[i].name = archives->items[i];
        char *ah = smg_path_join(setup_folder, archives->items[i]);
        struct stat ast;
        sorted_arr[i].size = (ah && stat(ah, &ast) == 0) ? (uint64_t)ast.st_size : 0;
        total_arc_bytes += sorted_arr[i].size;
        free(ah);
    }
    if (archives->len > 1) qsort(sorted_arr, archives->len, sizeof(*sorted_arr), cmp_arc_desc);
    uint64_t top0_sz = archives->len > 0 ? sorted_arr[0].size : 0;
    uint64_t top1_sz = archives->len > 1 ? sorted_arr[1].size : 0;
    smg_strvec_t ordered;
    smg_strvec_init(&ordered);
    for (size_t i = 0; i < archives->len; i++) smg_strvec_push_dup(&ordered, sorted_arr[i].name);
    free(sorted_arr);

    if (prog) {
        char *m = smg_asprintf("descomprimir (%zu en paralelo)", wanted_workers);
        smg_progress_mark(prog, m);
        free(m);
    }

    smg_mem_pool_t pool = { 0 };
    if (wanted_workers > 1 && memory_limit > 0) {
        smg_err_t perr = smg_mem_pool_create(memory_limit, wanted_workers, &pool);
        if (!smg_is_ok(perr)) { smg_strvec_free(&ordered); return perr; }
        if (pool.slice) {
            printf("RAM compartida: %.1f GiB para los trabajadores de códecs\n",
                   (double)memory_limit / (double)(1ULL << 30));
        }
    }

    unpack_pool_t up;
    memset(&up, 0, sizeof(up));
    up.game_dir = game_dir;
    up.runtime = runtime;
    up.prefix = prefix;
    up.setup_folder = setup_folder;
    up.dest_dir = dest_dir;
    up.tools_dir = tools_dir;
    up.pool = pool.slice ? &pool : NULL;
    up.memory_limit = memory_limit;
    up.worker_bytes = memory_limit / wanted_workers;
    up.wanted_workers = wanted_workers;
    up.deadline_ms = smg_now_mono_ms() + timeout_s * 1000ULL;
    up.threads_per_worker = threads_per_worker;
    up.archives = &ordered;
    up.total_arc_bytes = total_arc_bytes;
    up.prog = prog;
    atomic_init(&up.next_idx, wanted_workers);

    smg_resources_t hw = smg_resources_detect();
    size_t total_cpus = hw.cpus > 0 ? hw.cpus : 1;
    if (wanted_workers == 2 && top0_sz > 0 && top1_sz > 0 && top0_sz >= top1_sz * 2ULL) {
        /* Skewed critical-path workload (e.g. fg-01 40 GiB + fg-02 14 GiB):
         * weight Worker 0 (65% RAM, ~75% native XTool threads) so the giant bin flies! */
        up.worker_ram[0] = (memory_limit * 65ULL) / 100ULL;
        up.worker_ram[1] = memory_limit - up.worker_ram[0];
        size_t t0 = (total_cpus * 5) / 7;
        size_t t1 = total_cpus / 3;
        if (t0 < 1) t0 = 1;
        if (t0 > 32) t0 = 32;
        if (t1 < 1) t1 = 1;
        if (t1 > 32) t1 = 32;
        up.worker_xtl_threads[0] = t0;
        up.worker_xtl_threads[1] = t1;
    } else {
        size_t xt = total_cpus / wanted_workers;
        if (wanted_workers == 1 && total_cpus > 4) xt = total_cpus - 2;
        if (xt < 1) xt = 1;
        if (xt > 32) xt = 32;
        for (size_t i = 0; i < wanted_workers && i < 16; i++) {
            up.worker_ram[i] = up.worker_bytes;
            up.worker_xtl_threads[i] = xt;
        }
    }
    pthread_mutex_init(&up.mu, NULL);

    pthread_t *th = calloc(wanted_workers, sizeof(pthread_t));
    smg_cancel_set_graceful(true);

    for (size_t i = 0; i < wanted_workers; i++) {
        struct { unpack_pool_t *pool; size_t id; } *a = malloc(sizeof(*a));
        a->pool = &up;
        a->id = i;
        pthread_create(&th[i], NULL, unpack_worker_fn, a);
    }
    for (size_t i = 0; i < wanted_workers; i++) pthread_join(th[i], NULL);
    free(th);

    smg_cancel_set_graceful(false);
    if (smg_cancel_requested()) {
        smg_err_free(&up.first_err);
        up.first_err = smg_err_new(130, "instalación cancelada");
    }

    /* Remove temporary codec scratch directory inside dest */
    char *tf = smg_path_join(dest_dir, "temp-fitgirl");
    if (tf) { smg_rm_rf(tf); free(tf); }

    smg_mem_pool_destroy(&pool);
    smg_err_t res = up.first_err;
    pthread_mutex_destroy(&up.mu);
    smg_strvec_free(&ordered);
    return res;
}

void smg_unpack_merge_addons(const char *dest_dir, bool installed_optional) {
    if (!installed_optional) return;
    char *rdir = smg_path_join(dest_dir, "_Redist");
    char *md5p = smg_path_join(rdir, "fitgirl.md5");
    if (!smg_path_is_file(md5p)) { free(rdir); free(md5p); return; }

    DIR *d = opendir(rdir);
    if (!d) { free(rdir); free(md5p); return; }
    int out_fd = open(md5p, O_WRONLY | O_APPEND | O_CLOEXEC);
    if (out_fd >= 0) {
        struct dirent *de;
        while ((de = readdir(d)) != NULL) {
            if (!smg_str_ends_ci(de->d_name, ".addon")) continue;
            char *ap = smg_path_join(rdir, de->d_name);
            smg_buf_t b;
            smg_err_t err = smg_read_file_cap(ap, 1ULL << 20, &b);
            if (smg_is_ok(err)) {
                if (b.len > 0) {
                    (void)smg_write_all_fd(out_fd, "\n", 1);
                    (void)smg_write_all_fd(out_fd, b.data, b.len);
                }
                smg_buf_free(&b);
                unlink(ap);
            } else {
                smg_err_free(&err);
            }
            free(ap);
        }
        close(out_fd);
    }
    closedir(d);
    free(rdir);
    free(md5p);
}
