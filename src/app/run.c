/* SPDX-License-Identifier: GPL-3.0-only */
#include "app/run.h"
#include "app/prefix.h"
#include "app/sandbox.h"
#include "app/shortcut.h"
#include "common/smg_crypto.h"
#include "common/smg_fs.h"
#include "common/smg_json.h"
#include "common/smg_proc.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

typedef struct {
    smg_strvec_t env_keys;
    smg_strvec_t env_vals;
    char        *dll_overrides;
    bool         has_dxvk, dxvk;
    bool         has_network, network;
    bool         has_audio, audio;
    smg_strvec_t args;
    bool         has_fps, has_vsync, vsync;
    uint32_t     fps_limit;
    bool         has_hud, hud;
    bool         has_fsr, fsr;
    bool         has_gamemode, gamemode;
} game_profile_t;

static void profile_free(game_profile_t *p) {
    smg_strvec_free(&p->env_keys);
    smg_strvec_free(&p->env_vals);
    free(p->dll_overrides);
    smg_strvec_free(&p->args);
    memset(p, 0, sizeof(*p));
}

static smg_err_t profile_save(const char *path, const game_profile_t *p) {
    yyjson_mut_doc *doc = yyjson_mut_doc_new(NULL);
    yyjson_mut_val *o = yyjson_mut_obj(doc);
    yyjson_mut_doc_set_root(doc, o);

    yyjson_mut_val *eo = yyjson_mut_obj(doc);
    for (size_t i = 0; i < p->env_keys.len; i++) {
        yyjson_mut_obj_add_str(doc, eo, p->env_keys.items[i], p->env_vals.items[i]);
    }
    yyjson_mut_obj_add_val(doc, o, "env", eo);

    if (p->dll_overrides) yyjson_mut_obj_add_str(doc, o, "dll_overrides", p->dll_overrides);
    else yyjson_mut_obj_add_null(doc, o, "dll_overrides");

    if (p->has_dxvk) yyjson_mut_obj_add_bool(doc, o, "dxvk", p->dxvk); else yyjson_mut_obj_add_null(doc, o, "dxvk");
    if (p->has_network) yyjson_mut_obj_add_bool(doc, o, "network", p->network); else yyjson_mut_obj_add_null(doc, o, "network");
    if (p->has_audio) yyjson_mut_obj_add_bool(doc, o, "audio", p->audio); else yyjson_mut_obj_add_null(doc, o, "audio");

    yyjson_mut_val *aa = yyjson_mut_arr(doc);
    for (size_t i = 0; i < p->args.len; i++) yyjson_mut_arr_add_str(doc, aa, p->args.items[i]);
    yyjson_mut_obj_add_val(doc, o, "args", aa);

    if (p->has_fps && p->fps_limit > 0) yyjson_mut_obj_add_uint(doc, o, "fps_limit", p->fps_limit);
    else yyjson_mut_obj_add_null(doc, o, "fps_limit");

    if (p->has_vsync) yyjson_mut_obj_add_bool(doc, o, "vsync", p->vsync); else yyjson_mut_obj_add_null(doc, o, "vsync");
    if (p->has_hud) yyjson_mut_obj_add_bool(doc, o, "hud", p->hud); else yyjson_mut_obj_add_null(doc, o, "hud");
    if (p->has_fsr) yyjson_mut_obj_add_bool(doc, o, "fsr", p->fsr); else yyjson_mut_obj_add_null(doc, o, "fsr");
    if (p->has_gamemode) yyjson_mut_obj_add_bool(doc, o, "gamemode", p->gamemode); else yyjson_mut_obj_add_null(doc, o, "gamemode");

    smg_err_t err = smg_json_write_file(path, doc, true);
    yyjson_mut_doc_free(doc);
    return err;
}

static bool is_known_profile_key(const char *k) {
    static const char *const keys[] = {
        "env", "dll_overrides", "dxvk", "network", "audio", "args",
        "fps_limit", "vsync", "hud", "fsr", "gamemode"
    };
    for (size_t i = 0; i < 11; i++) if (strcmp(k, keys[i]) == 0) return true;
    return false;
}

static smg_err_t profile_load(const char *game_dir, game_profile_t *out) {
    memset(out, 0, sizeof(*out));
    char *ppath = smg_path_join(game_dir, "profile.json");
    if (!smg_path_exists(ppath)) {
        smg_err_t werr = profile_save(ppath, out);
        free(ppath);
        return werr;
    }

    yyjson_doc *doc = NULL;
    smg_err_t err = smg_json_read_file(ppath, &doc);
    if (!smg_is_ok(err)) { free(ppath); return err; }

    yyjson_val *root = yyjson_doc_get_root(doc);
    if (!root || !yyjson_is_obj(root)) {
        yyjson_doc_free(doc);
        err = smg_err_new(23, "metadatos inválidos en '%s': se esperaba un objeto JSON", ppath);
        free(ppath);
        return err;
    }

    /* Strict deny_unknown_fields check */
    size_t idx, max;
    yyjson_val *k, *v;
    yyjson_obj_foreach(root, idx, max, k, v) {
        const char *ks = yyjson_get_str(k);
        if (!ks || !is_known_profile_key(ks)) {
            err = smg_err_new(23, "metadatos inválidos en '%s': campo desconocido '%s'", ppath, ks ? ks : "");
            yyjson_doc_free(doc); free(ppath);
            return err;
        }
    }

    yyjson_val *env = yyjson_obj_get(root, "env");
    if (env && yyjson_is_obj(env)) {
        yyjson_obj_foreach(env, idx, max, k, v) {
            if (yyjson_is_str(k) && yyjson_is_str(v)) {
                smg_strvec_push_dup(&out->env_keys, yyjson_get_str(k));
                smg_strvec_push_dup(&out->env_vals, yyjson_get_str(v));
            }
        }
    }
    const char *ov = smg_json_get_str(root, "dll_overrides");
    if (ov) out->dll_overrides = smg_strdup(ov);

    bool ok = smg_json_get_opt_bool(root, "dxvk", &out->has_dxvk, &out->dxvk) &&
              smg_json_get_opt_bool(root, "network", &out->has_network, &out->network) &&
              smg_json_get_opt_bool(root, "audio", &out->has_audio, &out->audio) &&
              smg_json_get_opt_bool(root, "vsync", &out->has_vsync, &out->vsync) &&
              smg_json_get_opt_bool(root, "hud", &out->has_hud, &out->hud) &&
              smg_json_get_opt_bool(root, "fsr", &out->has_fsr, &out->fsr) &&
              smg_json_get_opt_bool(root, "gamemode", &out->has_gamemode, &out->gamemode);

    yyjson_val *fps = yyjson_obj_get(root, "fps_limit");
    if (fps && !yyjson_is_null(fps)) {
        if (!yyjson_is_uint(fps) || yyjson_get_uint(fps) > UINT32_MAX) ok = false;
        else { out->has_fps = true; out->fps_limit = (uint32_t)yyjson_get_uint(fps); }
    }

    yyjson_val *args = yyjson_obj_get(root, "args");
    if (args && yyjson_is_arr(args)) {
        yyjson_arr_foreach(args, idx, max, v) {
            if (yyjson_is_str(v)) smg_strvec_push_dup(&out->args, yyjson_get_str(v));
        }
    }

    yyjson_doc_free(doc);
    if (!ok) {
        profile_free(out);
        err = smg_err_new(23, "metadatos inválidos en '%s': tipos incompatibles", ppath);
    }
    free(ppath);
    return err;
}

static bool files_equal(const char *a, const char *b) {
    struct stat sa, sb;
    if (stat(a, &sa) != 0 || stat(b, &sb) != 0 || sa.st_size != sb.st_size) return false;
    int fa = open(a, O_RDONLY | O_CLOEXEC);
    int fb = open(b, O_RDONLY | O_CLOEXEC);
    if (fa < 0 || fb < 0) { if (fa >= 0) close(fa); if (fb >= 0) close(fb); return false; }
    uint8_t ba[65536], bb[65536];
    bool eq = true;
    for (;;) {
        ssize_t ra = read(fa, ba, sizeof(ba));
        ssize_t rb = read(fb, bb, sizeof(bb));
        if (ra != rb || ra < 0) { eq = false; break; }
        if (ra == 0) break;
        if (memcmp(ba, bb, (size_t)ra) != 0) { eq = false; break; }
    }
    close(fa); close(fb);
    return eq;
}

static size_t install_dxvk_layers(const char *runtime, const char *prefix) {
    static const char *const layers[] = { "dxvk", "vkd3d-proton", "nvapi" };
    static const struct { const char *src_arch; const char *dst_dir; } maps[2] = {
        { "x86_64-windows", "drive_c/windows/system32" },
        { "i386-windows",   "drive_c/windows/syswow64" }
    };
    size_t copied = 0;
    for (int l = 0; l < 3; l++) {
        for (int m = 0; m < 2; m++) {
            char *sdir = smg_asprintf("%s/files/lib/wine/%s/%s", runtime, layers[l], maps[m].src_arch);
            char *ddir = smg_asprintf("%s/%s", prefix, maps[m].dst_dir);
            DIR *d = opendir(sdir);
            if (d) {
                smg_mkdir_p(ddir, 0755);
                struct dirent *de;
                while ((de = readdir(d)) != NULL) {
                    if (!smg_str_ends_ci(de->d_name, ".dll")) continue;
                    char *sp = smg_path_join(sdir, de->d_name);
                    char *dp = smg_path_join(ddir, de->d_name);
                    if (smg_path_is_file(sp) && !files_equal(sp, dp)) {
                        smg_err_t cerr = smg_copy_file_unlink_dst(sp, dp);
                        if (smg_is_ok(cerr)) copied++;
                        else smg_err_free(&cerr);
                    }
                    free(sp); free(dp);
                }
                closedir(d);
            }
            free(sdir); free(ddir);
        }
    }
    return copied;
}

smg_err_t smg_settings_cli(int argc, char **argv) {
    const char *game = NULL;
    bool json = false, changed = false;
    bool set_fps = false; uint32_t fps_val = 0;
    bool set_vsync = false, vsync_has = false, vsync_val = false;
    bool set_hud = false, hud_val = false;
    bool set_fsr = false, fsr_val = false;
    bool set_gm = false, gm_val = false;
    bool set_net = false, net_val = false;

    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--json") == 0) json = true;
        else if (strcmp(argv[i], "--fps-limit") == 0 && i + 1 < argc) {
            if (!smg_parse_u32(argv[++i], &fps_val)) return smg_err_new(2, "--fps-limit inválido");
            set_fps = true; changed = true;
        } else if (strcmp(argv[i], "--vsync") == 0 && i + 1 < argc) {
            const char *v = argv[++i];
            if (strcmp(v, "auto") == 0) { vsync_has = false; }
            else if (strcmp(v, "on") == 0) { vsync_has = true; vsync_val = true; }
            else if (strcmp(v, "off") == 0) { vsync_has = true; vsync_val = false; }
            else return smg_err_new(2, "--vsync debe ser auto, on u off");
            set_vsync = true; changed = true;
        } else if (strcmp(argv[i], "--hud") == 0 && i + 1 < argc) {
            const char *v = argv[++i];
            if (strcmp(v, "on") == 0) hud_val = true;
            else if (strcmp(v, "off") == 0) hud_val = false;
            else return smg_err_new(2, "--hud debe ser on u off");
            set_hud = true; changed = true;
        } else if (strcmp(argv[i], "--fsr") == 0 && i + 1 < argc) {
            const char *v = argv[++i];
            if (strcmp(v, "on") == 0) fsr_val = true;
            else if (strcmp(v, "off") == 0) fsr_val = false;
            else return smg_err_new(2, "--fsr debe ser on u off");
            set_fsr = true; changed = true;
        } else if (strcmp(argv[i], "--gamemode") == 0 && i + 1 < argc) {
            const char *v = argv[++i];
            if (strcmp(v, "on") == 0) gm_val = true;
            else if (strcmp(v, "off") == 0) gm_val = false;
            else return smg_err_new(2, "--gamemode debe ser on u off");
            set_gm = true; changed = true;
        } else if (strcmp(argv[i], "--network") == 0 && i + 1 < argc) {
            const char *v = argv[++i];
            if (strcmp(v, "on") == 0) net_val = true;
            else if (strcmp(v, "off") == 0) net_val = false;
            else return smg_err_new(2, "--network debe ser on u off");
            set_net = true; changed = true;
        } else if (!game) game = argv[i];
        else return smg_err_new(2, "argumento inesperado: %s", argv[i]);
    }
    if (!game) return smg_err_new(2, "uso: smg settings <JUEGO> [--fps-limit N] [--vsync auto|on|off] [--hud on|off] [--fsr on|off] [--gamemode on|off] [--network on|off] [--json]");

    char *root = NULL;
    smg_err_t err = smg_data_root(&root);
    if (!smg_is_ok(err)) return err;
    char *gdir = NULL;
    err = smg_prefix_game_dir(root, game, &gdir);
    free(root);
    if (!smg_is_ok(err)) return err;

    char *gjson = smg_path_join(gdir, "game.json");
    if (!smg_path_is_file(gjson)) {
        free(gjson); free(gdir);
        return smg_err_new(63, "juego '%s' no encontrado", game);
    }
    yyjson_doc *gdoc = NULL;
    err = smg_json_read_file(gjson, &gdoc);
    free(gjson);
    if (!smg_is_ok(err)) { free(gdir); return err; }

    yyjson_val *inst = yyjson_obj_get(yyjson_doc_get_root(gdoc), "installation");
    char *name = smg_shortcut_display_name(game,
                                           inst ? smg_json_get_str(inst, "app_name") : NULL,
                                           inst ? smg_json_get_str(inst, "scan_report") : NULL);
    yyjson_doc_free(gdoc);

    game_profile_t prof;
    err = profile_load(gdir, &prof);
    if (!smg_is_ok(err)) { free(name); free(gdir); return err; }

    char *ppath = smg_path_join(gdir, "profile.json");
    if (changed) {
        if (set_fps) { prof.has_fps = fps_val > 0; prof.fps_limit = fps_val; }
        if (set_vsync) { prof.has_vsync = vsync_has; prof.vsync = vsync_val; }
        if (set_hud) { prof.has_hud = true; prof.hud = hud_val; }
        if (set_fsr) { prof.has_fsr = true; prof.fsr = fsr_val; }
        if (set_gm) { prof.has_gamemode = true; prof.gamemode = gm_val; }
        if (set_net) { prof.has_network = true; prof.network = net_val; }
        err = profile_save(ppath, &prof);
        if (!smg_is_ok(err)) { profile_free(&prof); free(ppath); free(name); free(gdir); return err; }
    }

    uint32_t eff_fps = prof.has_fps ? prof.fps_limit : 0;
    const char *eff_vsync = !prof.has_vsync ? "auto" : (prof.vsync ? "on" : "off");
    bool eff_hud = prof.has_hud ? prof.hud : false;
    bool eff_fsr = prof.has_fsr ? prof.fsr : false;
    bool eff_gm  = prof.has_gamemode ? prof.gamemode : true;
    bool eff_net = prof.has_network ? prof.network : false;
    bool ntsync = smg_sandbox_ntsync_usable();

    if (json) {
        yyjson_mut_doc *doc = yyjson_mut_doc_new(NULL);
        yyjson_mut_val *o = yyjson_mut_obj(doc);
        yyjson_mut_doc_set_root(doc, o);
        yyjson_mut_obj_add_str(doc, o, "game", game);
        yyjson_mut_obj_add_str(doc, o, "name", name);
        char *ip = smg_path_join(gdir, "icon.png");
        if (smg_path_is_regular_lstat(ip)) yyjson_mut_obj_add_strcpy(doc, o, "icon", ip);
        else yyjson_mut_obj_add_null(doc, o, "icon");
        free(ip);
        yyjson_mut_obj_add_uint(doc, o, "fps_limit", eff_fps);
        yyjson_mut_obj_add_str(doc, o, "vsync", eff_vsync);
        yyjson_mut_obj_add_bool(doc, o, "hud", eff_hud);
        yyjson_mut_obj_add_bool(doc, o, "fsr", eff_fsr);
        yyjson_mut_obj_add_bool(doc, o, "gamemode", eff_gm);
        yyjson_mut_obj_add_bool(doc, o, "network", eff_net);
        yyjson_mut_obj_add_bool(doc, o, "ntsync", ntsync);
        err = smg_json_print_stdout(doc, false);
        yyjson_mut_doc_free(doc);
    } else {
        if (changed) printf("Ajustes guardados en %s\n", ppath);
        printf("Ajustes de %s:\n", name);
        if (eff_fps > 0) printf("  Límite de FPS   %u FPS\n", eff_fps);
        else             puts("  Límite de FPS   sin límite");
        printf("  V-Sync          %s\n", eff_vsync);
        printf("  MangoHud        %s\n", eff_hud ? "sí" : "no");
        printf("  FSR             %s\n", eff_fsr ? "sí" : "no");
        printf("  GameMode        %s\n", eff_gm ? "sí" : "no");
        printf("  Red aislada     %s\n", eff_net ? "sí" : "no");
        printf("  ntsync          %s\n", ntsync ? "activo" : "no disponible (fsync)");
        puts("Los gráficos del propio juego (resolución, calidad, sombras…) se cambian en su menú: se guardan en su caja.");
    }

    profile_free(&prof);
    free(ppath); free(name); free(gdir);
    return err;
}

static smg_err_t run_game_impl(const char *game_id,
                               bool flag_net,
                               bool flag_hud,
                               const char *fps_log_dir,
                               bool flag_no_gamemode,
                               bool flag_headless,
                               bool has_seconds,
                               uint64_t seconds,
                               const char *exe_override,
                               const smg_strvec_t *extra_args) {
    char *root = NULL;
    smg_err_t err = smg_data_root(&root);
    if (!smg_is_ok(err)) return err;

    char *gdir = NULL;
    err = smg_prefix_game_dir(root, game_id, &gdir);
    free(root);
    if (!smg_is_ok(err)) return err;

    char *gjson = smg_path_join(gdir, "game.json");
    if (!smg_path_is_file(gjson)) {
        free(gjson); free(gdir);
        return smg_err_new(63, "juego '%s' no encontrado; mira smg prefix list", game_id);
    }
    yyjson_doc *gdoc = NULL;
    err = smg_json_read_file(gjson, &gdoc);
    free(gjson);
    if (!smg_is_ok(err)) { free(gdir); return err; }

    yyjson_val *gr = yyjson_doc_get_root(gdoc);
    const char *status = smg_json_get_str(gr, "status");
    const char *rt = smg_json_get_str(gr, "runtime");
    const char *pfx = smg_json_get_str(gr, "prefix");
    yyjson_val *inst = yyjson_obj_get(gr, "installation");

    if (!status || strcmp(status, "installed") != 0) {
        yyjson_doc_free(gdoc); free(gdir);
        return smg_err_new(63, "el juego no está instalado; usa smg install");
    }
    if (!inst || !yyjson_is_obj(inst)) {
        yyjson_doc_free(gdoc); free(gdir);
        return smg_err_new(47, "juego sin receta");
    }
    const char *exe = smg_json_get_str(inst, "executable");
    const char *dest = smg_json_get_str(inst, "destination");
    const char *exe_sha = smg_json_get_str(inst, "executable_sha256");
    if (!exe || !*exe) { yyjson_doc_free(gdoc); free(gdir); return smg_err_new(47, "receta sin ejecutable"); }
    if (!dest || !*dest) { yyjson_doc_free(gdoc); free(gdir); return smg_err_new(47, "receta sin destino"); }
    if (!smg_path_is_file(exe)) {
        err = smg_err_new(47, "falta el ejecutable %s", exe);
        yyjson_doc_free(gdoc); free(gdir);
        return err;
    }

    if (exe_sha && strlen(exe_sha) == 64) {
        char got_sha[65];
        smg_err_t herr = smg_sha256_file(exe, got_sha);
        if (!smg_is_ok(herr) || strcmp(got_sha, exe_sha) != 0) {
            fputs("smg: aviso: el ejecutable cambió desde la instalación (¿actualización o mod?)\n", stderr);
        }
        smg_err_free(&herr);
    }

    int op_lock = -1;
    err = smg_prefix_operation_lock(gdir, &op_lock);
    if (!smg_is_ok(err)) { yyjson_doc_free(gdoc); free(gdir); return err; }

    game_profile_t prof;
    err = profile_load(gdir, &prof);
    if (!smg_is_ok(err)) { smg_funlock_close(&op_lock); yyjson_doc_free(gdoc); free(gdir); return err; }

    bool use_dxvk = prof.has_dxvk ? prof.dxvk : true;
    bool use_net  = flag_net || (prof.has_network && prof.network);
    bool use_audio = prof.has_audio ? prof.audio : true;
    bool use_hud  = flag_hud || (prof.has_hud && prof.hud) || (fps_log_dir != NULL);
    bool use_gm   = !flag_no_gamemode && (!prof.has_gamemode || prof.gamemode);

    if (use_dxvk) {
        size_t copied = install_dxvk_layers(rt, pfx);
        if (copied > 0) printf("DXVK/VKD3D/NVAPI actualizados en el prefix (%zu DLL)\n", copied);
    }

    err = smg_sandbox_prepare_drives(pfx, dest, NULL, NULL);
    if (!smg_is_ok(err)) { profile_free(&prof); smg_funlock_close(&op_lock); yyjson_doc_free(gdoc); free(gdir); return err; }

    char *win_exe = NULL;
    if (exe_override) {
        win_exe = smg_strdup(exe_override);
    } else {
        err = smg_sandbox_windows_game_path(dest, exe, &win_exe);
        if (!smg_is_ok(err)) { profile_free(&prof); smg_funlock_close(&op_lock); yyjson_doc_free(gdoc); free(gdir); return err; }
    }

    /* Build WINEDLLOVERRIDES */
    smg_buf_t ov;
    smg_buf_init(&ov);
    smg_buf_append_str(&ov, "mscoree,mshtml,winemenubuilder.exe=;lsteamclient=d;winebth.sys=d;steam.exe=b;dotnetfx35.exe,dotnetfx35setup.exe=b;beclient,beclient_x64=b,n");
    if (use_dxvk) {
        smg_buf_append_str(&ov, ";d3d8,d3d9,d3d10core,d3d11,dxgi,d3d12,d3d12core,nvapi,nvapi64=n,b");
    }

    static const char *const PROXY_DLLS[] = {
        "winmm", "version", "dinput8", "winhttp", "xgameruntime",
        "xinput1_3", "xinput1_4", "dsound", "dxgi_proxy", "iphlpapi"
    };
    char *exe_dir = smg_path_parent(exe);
    smg_buf_t proxies;
    smg_buf_init(&proxies);
    for (size_t i = 0; exe_dir && i < 10; i++) {
        char *dp = smg_asprintf("%s/%s.dll", exe_dir, PROXY_DLLS[i]);
        if (dp && smg_path_is_file(dp)) {
            if (proxies.len > 0) smg_buf_append_ch(&proxies, ',');
            smg_buf_append_str(&proxies, PROXY_DLLS[i]);
        }
        free(dp);
    }
    if (proxies.len > 0) {
        smg_buf_appendf(&ov, ";%s=n,b", (const char *)proxies.data);
        printf("DLL locales del juego con prioridad: %s\n", (const char *)proxies.data);
    }
    smg_buf_free(&proxies);
    if (prof.dll_overrides && *prof.dll_overrides) {
        smg_buf_appendf(&ov, ";%s", prof.dll_overrides);
    }

    char *pfx_cache = smg_path_join(pfx, "drive_c/smg/cache");
    smg_mkdir_p(pfx_cache, 0755);
    free(pfx_cache);

    char *mh_dir = NULL;
    char *fps_canon = NULL;
    if (fps_log_dir) {
        err = smg_mkdir_p(fps_log_dir, 0755);
        if (smg_is_ok(err)) fps_canon = smg_canonicalize(fps_log_dir);
        mh_dir = smg_path_join(gdir, "cache/mangohud");
        smg_mkdir_p(mh_dir, 0755);
    }

    /* Build environment kv vector */
    smg_strvec_t ek, ev;
    smg_strvec_init(&ek); smg_strvec_init(&ev);
    #define ADD_ENV(k, v) do { smg_strvec_push_dup(&ek, (k)); smg_strvec_push_dup(&ev, (v)); } while (0)
    ADD_ENV("WINEDEBUG", "-all");
    ADD_ENV("WINEDLLOVERRIDES", (const char *)ov.data);
    ADD_ENV("WINEFSYNC", "1");
    ADD_ENV("WINEESYNC", "1");
    ADD_ENV("WINE_LARGE_ADDRESS_AWARE", "1");
    ADD_ENV("SDL_JOYSTICK_DISABLE_UDEV", "1");
    ADD_ENV("DXVK_ENABLE_NVAPI", "1");
    ADD_ENV("DXVK_LOG_LEVEL", "warn");
    ADD_ENV("DXVK_LOG_PATH", "C:\\smg\\cache");
    ADD_ENV("DXVK_STATE_CACHE_PATH", "C:\\smg\\cache");
    ADD_ENV("VKD3D_SHADER_CACHE_PATH", "C:\\smg\\cache");
    ADD_ENV("__GL_SHADER_DISK_CACHE", "1");
    ADD_ENV("__GL_SHADER_DISK_CACHE_PATH", "/smg/data/cache");
    ADD_ENV("__GL_SHADER_DISK_CACHE_SKIP_CLEANUP", "1");
    ADD_ENV("STAGING_SHARED_MEMORY", "1");

    if (use_hud) {
        ADD_ENV("MANGOHUD", "1");
        if (fps_log_dir) {
            ADD_ENV("MANGOHUD_CONFIG", "fps,frametime,gpu_stats,cpu_stats,vram,ram,resolution,output_folder=/smg/data/cache/mangohud,autostart_log=5,log_duration=60,log_interval=0");
        } else {
            ADD_ENV("MANGOHUD_CONFIG", "fps,frametime,gpu_stats,cpu_stats,vram,ram,resolution");
        }
    }

    smg_buf_t dxvk_cfg;
    smg_buf_init(&dxvk_cfg);
    if (prof.has_fps && prof.fps_limit > 0) {
        smg_buf_appendf(&dxvk_cfg, "dxgi.maxFrameRate = %u; d3d9.maxFrameRate = %u", prof.fps_limit, prof.fps_limit);
        char vkd[16];
        snprintf(vkd, sizeof(vkd), "%u", prof.fps_limit);
        ADD_ENV("VKD3D_FRAME_RATE", vkd);
    }
    if (prof.has_vsync) {
        if (dxvk_cfg.len > 0) smg_buf_append_str(&dxvk_cfg, "; ");
        int iv = prof.vsync ? 1 : 0;
        smg_buf_appendf(&dxvk_cfg, "dxgi.syncInterval = %d; d3d9.presentInterval = %d", iv, iv);
    }
    if (dxvk_cfg.len > 0) ADD_ENV("DXVK_CONFIG", (const char *)dxvk_cfg.data);
    smg_buf_free(&dxvk_cfg);

    if (prof.has_fsr && prof.fsr) ADD_ENV("WINE_FULLSCREEN_FSR", "1");

    for (size_t i = 0; i < prof.env_keys.len; i++) {
        ADD_ENV(prof.env_keys.items[i], prof.env_vals.items[i]);
    }
    #undef ADD_ENV

    smg_env_kv_t *env_arr = calloc(ek.len, sizeof(*env_arr));
    for (size_t i = 0; i < ek.len; i++) { env_arr[i].key = ek.items[i]; env_arr[i].val = ev.items[i]; }

    smg_xvfb_t xvfb = { .pid = -1, .display_num = -1 };
    smg_display_t disp = { .kind = SMG_DISP_HOST, .num = 0 };
    if (flag_headless) {
        err = smg_xvfb_start(&xvfb);
        if (smg_is_ok(err)) { disp.kind = SMG_DISP_PRIVATE; disp.num = xvfb.display_num; }
    }

    /* CWD inside sandbox */
    const char *dest_base = smg_path_basename(dest);
    char *cwd = NULL;
    if (exe_dir && smg_path_has_prefix(exe_dir, dest)) {
        size_t ld = strlen(dest);
        while (ld > 1 && dest[ld - 1] == '/') ld--;
        const char *rel = exe_dir + ld;
        while (*rel == '/') rel++;
        cwd = *rel ? smg_asprintf("/smg/game/%s/%s", dest_base, rel) : smg_asprintf("/smg/game/%s", dest_base);
    } else {
        cwd = smg_asprintf("/smg/game/%s", dest_base);
    }

    smg_strvec_t wargs;
    smg_strvec_init(&wargs);
    smg_strvec_push_dup(&wargs, win_exe);
    if (!exe_override) {
        for (size_t i = 0; i < prof.args.len; i++) smg_strvec_push_dup(&wargs, prof.args.items[i]);
    }
    if (extra_args) {
        for (size_t i = 0; i < extra_args->len; i++) smg_strvec_push_dup(&wargs, extra_args->items[i]);
    }
    const char **wptrs = calloc(wargs.len + 1, sizeof(char *));
    for (size_t i = 0; i < wargs.len; i++) wptrs[i] = wargs.items[i];

    smg_box_spec_t spec = {
        .game_dir = gdir,
        .runtime = rt,
        .prefix = pfx,
        .game_folder = dest,
        .network = use_net,
        .gpu = true,
        .audio = use_audio,
        .display = disp,
        .memory_limit = 0,
        .env = env_arr,
        .env_count = ek.len,
    };

    char *log_path = smg_path_join(gdir, "run.log");
    smg_strvec_t bwrap_argv;
    smg_strvec_init(&bwrap_argv);
    if (smg_is_ok(err)) {
        err = smg_sandbox_build_wine_argv(&spec, NULL, cwd, wptrs, &bwrap_argv);
    }
    free(wptrs);
    smg_strvec_free(&wargs);

    if (smg_is_ok(err)) {
        pid_t gm_pid = -1;
        if (use_gm) {
            const char *gm_argv[] = { "gamemoderun", "sleep", "infinity", NULL };
            gm_pid = smg_proc_spawn_fds(gm_argv, -1, -1, -1, true, NULL);
        }

        printf("Jugando %s (%sred, %s%s); log: %s\n",
               game_id, use_net ? "con " : "sin ",
               use_dxvk ? "DXVK/VKD3D" : "wined3d",
               use_gm ? ", GameMode" : "",
               log_path);
        fflush(stdout);

        int lfd = open(log_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
        const char **ptrs = calloc(bwrap_argv.len + 1, sizeof(char *));
        for (size_t i = 0; i < bwrap_argv.len; i++) ptrs[i] = bwrap_argv.items[i];
        int sp_err = 0;
        uint64_t t0 = smg_now_mono_ms();
        pid_t pid = smg_proc_spawn_fds(ptrs, -1, lfd >= 0 ? lfd : -1, lfd >= 0 ? lfd : -1, true, &sp_err);
        if (lfd >= 0) close(lfd);
        free(ptrs);

        if (pid < 0) {
            err = smg_err_io("iniciar juego", log_path, sp_err);
        } else {
            int wst = 0;
            bool timed_out = false;
            smg_proc_wait_timeout(pid, has_seconds ? seconds * 1000ULL : 0, 200, &wst, &timed_out);
            if (timed_out) {
                uint64_t elapsed = (smg_now_mono_ms() - t0) / 1000ULL;
                printf("Detenido tras %llu s\n", (unsigned long long)elapsed);
            } else if (!WIFEXITED(wst) || WEXITSTATUS(wst) != 0) {
                int code = WIFEXITED(wst) ? WEXITSTATUS(wst) : -WTERMSIG(wst);
                err = smg_err_new(64, "el juego terminó con %d; revisa '%s'", code, log_path);
            }
        }

        if (gm_pid > 0) {
            kill(gm_pid, SIGKILL);
            int dummy = 0;
            while (waitpid(gm_pid, &dummy, 0) < 0 && errno == EINTR) {}
        }

        /* Move MangoHud logs out of sandbox if --fps-log */
        if (mh_dir && fps_canon) {
            DIR *md = opendir(mh_dir);
            if (md) {
                struct dirent *de;
                while ((de = readdir(md)) != NULL) {
                    if (de->d_name[0] == '.') continue;
                    char *sp = smg_path_join(mh_dir, de->d_name);
                    char *dp = smg_path_join(fps_canon, de->d_name);
                    if (smg_path_is_file(sp)) {
                        smg_err_t ce = smg_copy_file(sp, dp, 0644);
                        if (smg_is_ok(ce)) unlink(sp);
                        else smg_err_free(&ce);
                    }
                    free(sp); free(dp);
                }
                closedir(md);
            }
        }
    }

    smg_xvfb_stop(&xvfb);
    smg_strvec_free(&bwrap_argv);
    free(log_path); free(cwd); free(env_arr);
    smg_strvec_free(&ek); smg_strvec_free(&ev);
    free(mh_dir); free(fps_canon); free(exe_dir);
    smg_buf_free(&ov); free(win_exe);
    profile_free(&prof);
    smg_funlock_close(&op_lock);
    yyjson_doc_free(gdoc);
    free(gdir);
    return err;
}

smg_err_t smg_run_cli(int argc, char **argv) {
    const char *game = NULL, *fps_log = NULL, *exe_ov = NULL;
    bool net = false, hud = false, no_gm = false, headless = false, has_secs = false;
    uint64_t secs = 0;
    smg_strvec_t extra;
    smg_strvec_init(&extra);

    bool after_dd = false;
    for (int i = 0; i < argc; i++) {
        if (after_dd) { smg_strvec_push_dup(&extra, argv[i]); continue; }
        if (strcmp(argv[i], "--") == 0) { after_dd = true; continue; }
        if (strcmp(argv[i], "--network") == 0) net = true;
        else if (strcmp(argv[i], "--hud") == 0) hud = true;
        else if (strcmp(argv[i], "--no-gamemode") == 0) no_gm = true;
        else if (strcmp(argv[i], "--headless") == 0) headless = true;
        else if (strcmp(argv[i], "--fps-log") == 0 && i + 1 < argc) fps_log = argv[++i];
        else if (strcmp(argv[i], "--exe") == 0 && i + 1 < argc) exe_ov = argv[++i];
        else if (strcmp(argv[i], "--seconds") == 0 && i + 1 < argc) {
            if (!smg_parse_u64(argv[++i], &secs)) { smg_strvec_free(&extra); return smg_err_new(2, "--seconds inválido"); }
            has_secs = true;
        } else if (!game) game = argv[i];
        else { smg_strvec_free(&extra); return smg_err_new(2, "argumento inesperado: %s", argv[i]); }
    }
    if (!game) { smg_strvec_free(&extra); return smg_err_new(2, "uso: smg run <JUEGO> [--network] [--hud] [--fps-log DIR] [--no-gamemode] [--headless] [--seconds N] [--exe EXE] [-- ARGS...]"); }

    smg_err_t err = run_game_impl(game, net, hud, fps_log, no_gm, headless, has_secs, secs, exe_ov, &extra);
    smg_strvec_free(&extra);
    return err;
}

smg_err_t smg_pad_check_cli(const char *game_id) {
    if (smg_xinput_test_exe_size() == 0) {
        return smg_err_new(69, "smg se compiló sin MinGW: no incluye el probador de mandos");
    }
    char *root = NULL;
    smg_err_t err = smg_data_root(&root);
    if (!smg_is_ok(err)) return err;
    char *gdir = NULL;
    err = smg_prefix_game_dir(root, game_id, &gdir);
    free(root);
    if (!smg_is_ok(err)) return err;

    char *gjson = smg_path_join(gdir, "game.json");
    if (!smg_path_is_file(gjson)) {
        free(gjson); free(gdir);
        return smg_err_new(63, "juego '%s' no encontrado", game_id);
    }
    yyjson_doc *gdoc = NULL;
    err = smg_json_read_file(gjson, &gdoc);
    free(gjson);
    if (!smg_is_ok(err)) { free(gdir); return err; }

    const char *pfx = smg_json_get_str(yyjson_doc_get_root(gdoc), "prefix");
    char *probe_host = smg_path_join(pfx, "drive_c/smg/xinput-test.exe");
    yyjson_doc_free(gdoc);

    err = smg_atomic_write(probe_host, smg_xinput_test_exe_start, smg_xinput_test_exe_size(), 0755);
    if (!smg_is_ok(err)) { free(probe_host); free(gdir); return err; }

    smg_err_t run_err = run_game_impl(game_id, false, false, NULL, true, true, true, 30,
                                      "C:\\smg\\xinput-test.exe", NULL);
    unlink(probe_host);
    free(probe_host);

    char *log_path = smg_path_join(gdir, "run.log");
    smg_buf_t lb;
    smg_err_t lerr = smg_read_file_cap(log_path, 1ULL << 20, &lb);
    free(log_path);
    free(gdir);

    bool any_line = false, connected = false;
    if (smg_is_ok(lerr)) {
        const char *p = (const char *)lb.data;
        while (*p) {
            const char *nl = strchr(p, '\n');
            size_t len = nl ? (size_t)(nl - p) : strlen(p);
            char *ln = smg_strndup(p, len);
            char *tr = smg_str_trim_dup(ln);
            free(ln);
            if (tr && (smg_str_starts(tr, "mando ") || smg_str_starts(tr, "xinput"))) {
                puts(tr);
                any_line = true;
                if (strstr(tr, "conectado")) connected = true;
            }
            free(tr);
            if (!nl) break;
            p = nl + 1;
        }
        smg_buf_free(&lb);
    } else {
        smg_err_free(&lerr);
    }

    if (connected) {
        smg_err_free(&run_err);
        return SMG_OK;
    }
    if (!any_line && !smg_is_ok(run_err)) return run_err;
    smg_err_free(&run_err);
    return smg_err_new(69, "el juego no vería ningún mando: conéctalo (USB o Bluetooth) y comprueba que funciona fuera (jstest-gtk); luego repite");
}
