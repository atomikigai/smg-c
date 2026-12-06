/* SPDX-License-Identifier: GPL-3.0-only */
#include "app/shortcut.h"
#include "app/prefix.h"
#include "common/smg_fs.h"
#include "common/smg_json.h"
#include "common/smg_proc.h"
#include "inno/pe.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

static char *escape_desktop_arg(const char *s) {
    smg_buf_t b;
    smg_buf_init(&b);
    for (const char *p = s; *p; p++) {
        if (*p == '\\' || *p == '"') smg_buf_append_ch(&b, '\\');
        smg_buf_append_ch(&b, *p);
    }
    return smg_buf_detach_cstr(&b);
}

static char *applications_dir(void) {
    const char *xdg = getenv("XDG_DATA_HOME");
    if (xdg && xdg[0] == '/') return smg_path_join(xdg, "applications");
    const char *home = getenv("HOME");
    if (home && home[0] == '/') return smg_path_join(home, ".local/share/applications");
    return NULL;
}

static char *desktop_dir(void) {
    const char *argv[] = { "xdg-user-dir", "DESKTOP", NULL };
    smg_proc_result_t r;
    smg_proc_run(argv, 3000, true, false, &r);
    char *dir = NULL;
    if (!r.spawn_failed && !r.timed_out && r.exit_code == 0 && r.stdout_buf.len > 0) {
        char *tr = smg_str_trim_dup((const char *)r.stdout_buf.data);
        const char *home = getenv("HOME");
        if (tr && tr[0] == '/' && smg_path_is_dir(tr) && (!home || strcmp(tr, home) != 0)) {
            dir = tr;
        } else {
            free(tr);
        }
    }
    smg_proc_result_free(&r);
    return dir;
}

char *smg_shortcut_display_name(const char *game_id, const char *app_name_opt, const char *scan_report_opt) {
    char *name = NULL;
    if (app_name_opt && *app_name_opt) {
        name = smg_strdup(app_name_opt);
    } else if (scan_report_opt && smg_path_is_file(scan_report_opt)) {
        yyjson_doc *doc = NULL;
        smg_err_t err = smg_json_read_file(scan_report_opt, &doc);
        if (smg_is_ok(err)) {
            const char *an = smg_json_get_str(yyjson_doc_get_root(doc), "app_name");
            if (an && *an) name = smg_strdup(an);
            yyjson_doc_free(doc);
        } else {
            smg_err_free(&err);
        }
    }
    if (!name) name = smg_strdup(game_id);
    for (char *p = name; *p; p++) {
        if (*p == '\n' || *p == '\r') *p = ' ';
    }
    return name;
}

static void resolve_smg_binary(char **out_smg, bool *out_packaged, const char **out_extract, const char **out_cli) {
    *out_packaged = false;
    *out_extract = "";
    *out_cli = "";

    const char *appimage = getenv("APPIMAGE");
    if (appimage && appimage[0] == '/' && smg_path_is_file(appimage)) {
        *out_smg = smg_strdup(appimage);
        *out_packaged = true;
        if (getenv("APPIMAGE_EXTRACT_AND_RUN")) *out_extract = " --appimage-extract-and-run";
        *out_cli = " --cli";
        return;
    }

    const char *home = getenv("HOME");
    if (home && home[0] == '/') {
        char *p1 = smg_path_join(home, ".local/bin/smg");
        if (p1 && smg_path_is_file(p1)) { *out_smg = p1; return; }
        free(p1);
        char *p2 = smg_path_join(home, ".cargo/bin/smg");
        if (p2 && smg_path_is_file(p2)) { *out_smg = p2; return; }
        free(p2);
    }
    char *self = smg_resolve_self_exe();
    *out_smg = self ? self : smg_strdup("smg");
}

static char *url_encode_query(const char *s) {
    smg_buf_t b;
    smg_buf_init(&b);
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        /* Stop before repack tags like " [FitGirl" or " (Build" */
        if (*p == '[' || *p == '(') break;
        if (isalnum(*p) || *p == '-' || *p == '_' || *p == '.') {
            smg_buf_append_ch(&b, (char)*p);
        } else if (*p == ' ') {
            smg_buf_append_str(&b, "%20");
        } else {
            smg_buf_appendf(&b, "%%%02X", (unsigned)*p);
        }
    }
    while (b.len >= 3 && memcmp(b.data + b.len - 3, "%20", 3) == 0) b.len -= 3;
    if (b.data) b.data[b.len] = '\0';
    return smg_buf_detach_cstr(&b);
}

static bool http_get_bytes(const char *url, uint64_t timeout_ms, size_t max_bytes, smg_buf_t *out) {
    smg_buf_init(out);
    if (!url || !smg_str_starts(url, "https://")) return false;
    char tmax[32];
    snprintf(tmax, sizeof(tmax), "%llu", (unsigned long long)((timeout_ms + 999) / 1000));
    const char *argv[] = {
        "curl", "-fsSL", "--max-time", tmax, "--connect-timeout", "3",
        "-A", "secure-my-games/1.0", url, NULL
    };
    smg_proc_result_t r;
    smg_proc_run(argv, timeout_ms + 1000, true, false, &r);
    bool ok = !r.spawn_failed && !r.timed_out && r.exit_code == 0 &&
              r.stdout_buf.len > 0 && r.stdout_buf.len <= max_bytes;
    if (ok) {
        ok = smg_buf_append(out, r.stdout_buf.data, r.stdout_buf.len);
    }
    smg_proc_result_free(&r);
    if (!ok) smg_buf_free(out);
    return ok;
}

static char *fetch_web_game_icon(const char *game_name, const char *gdir) {
    if (!game_name || !*game_name) return NULL;
    const char *dis = getenv("SMG_NO_WEB_ICON");
    if (dis && strcmp(dis, "1") == 0) return NULL;

    char *q = url_encode_query(game_name);
    if (!q || !*q) { free(q); return NULL; }
    char *surl = smg_asprintf("https://store.steampowered.com/api/storesearch/?term=%s&l=english&cc=US", q);
    free(q);

    smg_buf_t sbody;
    if (!http_get_bytes(surl, 5000, 1ULL << 20, &sbody)) {
        free(surl);
        return NULL;
    }
    free(surl);

    uint64_t appid = 0;
    char *img_url = NULL;
    yyjson_doc *sdoc = yyjson_read((const char *)sbody.data, sbody.len, 0);
    smg_buf_free(&sbody);
    if (sdoc) {
        yyjson_val *items = yyjson_obj_get(yyjson_doc_get_root(sdoc), "items");
        if (items && yyjson_is_arr(items) && yyjson_arr_size(items) > 0) {
            yyjson_val *it = yyjson_arr_get_first(items);
            yyjson_val *idv = yyjson_obj_get(it, "id");
            if (idv && yyjson_is_uint(idv)) appid = yyjson_get_uint(idv);
            const char *tiny = smg_json_get_str(it, "tiny_image");
            if (tiny && smg_str_starts(tiny, "https://")) img_url = smg_strdup(tiny);
        }
        yyjson_doc_free(sdoc);
    }

    /* Prefer higher-res header_image from Steam appdetails when appid was found */
    if (appid > 0) {
        char *durl = smg_asprintf("https://store.steampowered.com/api/appdetails?appids=%llu&filters=basic",
                                  (unsigned long long)appid);
        smg_buf_t dbody;
        if (http_get_bytes(durl, 5000, 1ULL << 20, &dbody)) {
            yyjson_doc *ddoc = yyjson_read((const char *)dbody.data, dbody.len, 0);
            smg_buf_free(&dbody);
            if (ddoc) {
                char key[32];
                snprintf(key, sizeof(key), "%llu", (unsigned long long)appid);
                yyjson_val *app = yyjson_obj_get(yyjson_doc_get_root(ddoc), key);
                yyjson_val *data = app ? yyjson_obj_get(app, "data") : NULL;
                const char *hdr = data ? smg_json_get_str(data, "header_image") : NULL;
                if (hdr && smg_str_starts(hdr, "https://")) {
                    free(img_url);
                    img_url = smg_strdup(hdr);
                }
                yyjson_doc_free(ddoc);
            }
        }
        free(durl);
    }

    if (!img_url) return NULL;
    smg_buf_t img;
    if (!http_get_bytes(img_url, 8000, 4ULL << 20, &img)) {
        free(img_url);
        return NULL;
    }
    free(img_url);

    const char *fname = NULL;
    if (img.len >= 8 && memcmp(img.data, "\x89PNG\r\n\x1a\n", 8) == 0) {
        fname = "icon.png";
    } else if (img.len >= 3 && img.data[0] == 0xFF && img.data[1] == 0xD8 && img.data[2] == 0xFF) {
        fname = "icon.jpg";
    }
    char *saved = NULL;
    if (fname) {
        char *ip = smg_path_join(gdir, fname);
        smg_err_t werr = smg_atomic_write(ip, img.data, img.len, 0644);
        if (smg_is_ok(werr)) saved = ip;
        else { free(ip); smg_err_free(&werr); }
    }
    smg_buf_free(&img);
    return saved;
}

static char *extract_exe_icon(const char *exe, const char *gdir) {
    int fd = open(exe, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return NULL;
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size < 0x40 || (uint64_t)st.st_size > (2ULL << 30)) {
        close(fd);
        return NULL;
    }
    size_t mlen = (size_t)st.st_size;
    void *m = mmap(NULL, mlen, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (m == MAP_FAILED) return NULL;

    char *icon_val = NULL;
    smg_buf_t ico;
    if (smg_pe_extract_ico((const uint8_t *)m, mlen, &ico)) {
        smg_buf_t png;
        if (smg_ico_largest_png(ico.data, ico.len, &png)) {
            char *ip = smg_path_join(gdir, "icon.png");
            smg_err_t werr = smg_atomic_write(ip, png.data, png.len, 0644);
            if (smg_is_ok(werr)) icon_val = ip;
            else { free(ip); smg_err_free(&werr); }
            smg_buf_free(&png);
        }
        if (!icon_val) {
            char *ip = smg_path_join(gdir, "icon.ico");
            smg_err_t werr = smg_atomic_write(ip, ico.data, ico.len, 0644);
            if (smg_is_ok(werr)) icon_val = ip;
            else { free(ip); smg_err_free(&werr); }
        }
        smg_buf_free(&ico);
    }
    munmap(m, mlen);
    return icon_val;
}

smg_err_t smg_shortcut_create(const char *game_id, smg_strvec_t *out_paths) {
    if (out_paths) smg_strvec_init(out_paths);
    char *root = NULL;
    smg_err_t err = smg_data_root(&root);
    if (!smg_is_ok(err)) return err;

    char *gdir = NULL;
    err = smg_prefix_game_dir(root, game_id, &gdir);
    free(root);
    if (!smg_is_ok(err)) return err;

    char *gjson = smg_path_join(gdir, "game.json");
    yyjson_doc *doc = NULL;
    err = smg_json_read_file(gjson, &doc);
    free(gjson);
    if (!smg_is_ok(err)) { free(gdir); return err; }

    yyjson_val *groot = yyjson_doc_get_root(doc);
    yyjson_val *inst = yyjson_obj_get(groot, "installation");
    if (!inst || !yyjson_is_obj(inst)) {
        yyjson_doc_free(doc); free(gdir);
        return smg_err_new(63, "juego sin instalación; usa smg install");
    }
    const char *exe = smg_json_get_str(inst, "executable");
    if (!exe || !*exe) {
        yyjson_doc_free(doc); free(gdir);
        return smg_err_new(47, "receta sin ejecutable");
    }

    char *name = smg_shortcut_display_name(game_id, smg_json_get_str(inst, "app_name"),
                                           smg_json_get_str(inst, "scan_report"));

    /* 3-tier game icon resolution:
     * 1. Embedded PE icon from game executable via mmap (no 64 MiB cap!)
     * 2. Web lookup via Steam Store API if executable has no embedded icon
     * 3. Existing local icon.png/icon.jpg or generic applications-games fallback */
    char *icon_val = extract_exe_icon(exe, gdir);
    if (!icon_val) icon_val = fetch_web_game_icon(name, gdir);
    if (!icon_val) {
        char *p1 = smg_path_join(gdir, "icon.png");
        char *p2 = smg_path_join(gdir, "icon.jpg");
        if (p1 && smg_path_is_file(p1)) { icon_val = p1; free(p2); }
        else if (p2 && smg_path_is_file(p2)) { icon_val = p2; free(p1); }
        else { free(p1); free(p2); icon_val = smg_strdup("applications-games"); }
    }

    char *smg_bin = NULL;
    bool packaged = false;
    const char *extract_flag = "", *cli_flag = "";
    resolve_smg_binary(&smg_bin, &packaged, &extract_flag, &cli_flag);
    if (!packaged && strstr(smg_bin, "/target/")) {
        fprintf(stderr, "smg: aviso: el acceso usa %s; instala smg (cargo install --path . --root ~/.local) para que no se rompa\n", smg_bin);
    }

    char *gui_bin = NULL;
    if (packaged) {
        gui_bin = smg_strdup(smg_bin);
    } else {
        char *par = smg_path_parent(smg_bin);
        if (par) {
            char *cand = smg_path_join(par, "smg-gui");
            if (cand && smg_path_is_file(cand)) gui_bin = cand;
            else free(cand);
            free(par);
        }
    }

    char *esc_smg = escape_desktop_arg(smg_bin);
    smg_buf_t content;
    smg_buf_init(&content);
    smg_buf_appendf(&content,
        "[Desktop Entry]\n"
        "Type=Application\n"
        "Version=1.0\n"
        "Name=%s\n"
        "Comment=Juego Windows en la caja aislada de secure-my-games\n"
        "Exec=\"%s\"%s%s run %s\n"
        "Terminal=false\n"
        "Categories=Game;\n"
        "StartupNotify=true\n"
        "X-SMG-Game=%s\n"
        "Icon=%s\n",
        name, esc_smg, extract_flag, cli_flag, game_id, game_id, icon_val);
    free(esc_smg);

    if (gui_bin) {
        char *esc_gui = escape_desktop_arg(gui_bin);
        smg_buf_appendf(&content,
            "Actions=settings;\n\n"
            "[Desktop Action settings]\n"
            "Name=Ajustes del juego\n"
            "Exec=\"%s\"%s --settings %s\n",
            esc_gui, extract_flag, game_id);
        free(esc_gui);
    }

    char *app_dir = applications_dir();
    char *desk_dir = desktop_dir();
    char *fname = smg_asprintf("smg-%s.desktop", game_id);

    const char *dirs[2] = { app_dir, desk_dir };
    for (int i = 0; i < 2 && smg_is_ok(err); i++) {
        if (!dirs[i]) continue;
        err = smg_mkdir_p(dirs[i], 0755);
        if (!smg_is_ok(err)) break;
        char *fpath = smg_path_join(dirs[i], fname);
        err = smg_atomic_write(fpath, content.data, content.len, 0755);
        if (smg_is_ok(err)) {
            const char *gio_argv[] = { "gio", "set", "-t", "string", fpath, "metadata::trusted", "true", NULL };
            (void)smg_proc_ok(gio_argv, 3000);
            if (out_paths) smg_strvec_push_dup(out_paths, fpath);
        }
        free(fpath);
    }

    if (smg_is_ok(err) && app_dir) {
        const char *upd_argv[] = { "update-desktop-database", app_dir, NULL };
        (void)smg_proc_ok(upd_argv, 5000);
    }

    free(fname); free(app_dir); free(desk_dir);
    smg_buf_free(&content);
    free(gui_bin); free(smg_bin); free(icon_val); free(name);
    yyjson_doc_free(doc);
    free(gdir);
    return err;
}

smg_err_t smg_shortcut_remove_silent(const char *game_id) {
    char *app_dir = applications_dir();
    char *desk_dir = desktop_dir();
    char *fname = smg_asprintf("smg-%s.desktop", game_id);
    if (app_dir) {
        char *p = smg_path_join(app_dir, fname);
        unlink(p);
        free(p);
        const char *upd[] = { "update-desktop-database", app_dir, NULL };
        (void)smg_proc_ok(upd, 5000);
    }
    if (desk_dir) {
        char *p = smg_path_join(desk_dir, fname);
        unlink(p);
        free(p);
    }
    free(fname); free(app_dir); free(desk_dir);
    return SMG_OK;
}

smg_err_t smg_shortcut_cli(const char *game_id, bool remove) {
    smg_err_t err = smg_prefix_validate_id(game_id);
    if (!smg_is_ok(err)) return err;
    if (remove) {
        err = smg_shortcut_remove_silent(game_id);
        if (smg_is_ok(err)) printf("Accesos directos de %s eliminados\n", game_id);
        return err;
    }
    smg_strvec_t paths;
    err = smg_shortcut_create(game_id, &paths);
    if (smg_is_ok(err)) {
        for (size_t i = 0; i < paths.len; i++) printf("Acceso directo: %s\n", paths.items[i]);
    }
    smg_strvec_free(&paths);
    return err;
}
