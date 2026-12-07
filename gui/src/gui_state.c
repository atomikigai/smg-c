/* SPDX-License-Identifier: GPL-3.0-only */
#include "gui_state.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <math.h>
#include <setjmp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <jpeglib.h>
#include <png.h>
#include <yyjson.h>

static void copy_str(char *dst, size_t cap, const char *src) {
    if (!dst || cap == 0) return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t len = strlen(src);
    if (len >= cap) len = cap - 1;
    memcpy(dst, src, len);
    dst[len] = '\0';
}

static char *dup_str(const char *s) {
    if (!s) return NULL;
    size_t n = strlen(s);
    char *p = (char *)malloc(n + 1);
    if (!p) return NULL;
    memcpy(p, s, n + 1);
    return p;
}

static const char *json_str(yyjson_val *obj, const char *key) {
    yyjson_val *v = yyjson_obj_get(obj, key);
    return (v && yyjson_is_str(v)) ? yyjson_get_str(v) : NULL;
}

static bool json_bool(yyjson_val *obj, const char *key, bool def) {
    yyjson_val *v = yyjson_obj_get(obj, key);
    return (v && yyjson_is_bool(v)) ? yyjson_get_bool(v) : def;
}

static uint64_t json_u64(yyjson_val *obj, const char *key, uint64_t def) {
    yyjson_val *v = yyjson_obj_get(obj, key);
    if (!v) return def;
    if (yyjson_is_uint(v)) return yyjson_get_uint(v);
    if (yyjson_is_int(v)) {
        int64_t x = yyjson_get_sint(v);
        return x >= 0 ? (uint64_t)x : def;
    }
    return def;
}

static double json_num(yyjson_val *obj, const char *key, double def) {
    yyjson_val *v = yyjson_obj_get(obj, key);
    if (!v) return def;
    if (yyjson_is_num(v)) return yyjson_get_num(v);
    return def;
}

double gui_now_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

void gui_discover_smg_bin(char *out, size_t out_cap) {
    char exe[PATH_MAX];
    ssize_t n = readlink("/proc/self/exe", exe, sizeof(exe) - 1);
    if (n > 0) {
        exe[n] = '\0';
        char *slash = strrchr(exe, '/');
        if (slash) {
            *slash = '\0';
            char cand[PATH_MAX + 16];
            int w = snprintf(cand, sizeof(cand), "%s/smg", exe);
            if (w > 0 && (size_t)w < sizeof(cand) && access(cand, X_OK) == 0) {
                copy_str(out, out_cap, cand);
                return;
            }
        }
    }
    copy_str(out, out_cap, "smg");
}

static bool load_png_composited(gpui_surface_t **slot, const char *path,
                                uint8_t bg_r, uint8_t bg_g, uint8_t bg_b) {
    if (!slot || !path || !*path) return false;
    FILE *fp = fopen(path, "rb");
    if (!fp) return false;
    uint8_t sig[8];
    if (fread(sig, 1, 8, fp) != 8 || png_sig_cmp(sig, 0, 8) != 0) {
        fclose(fp);
        return false;
    }
    png_structp png = png_create_read_struct(PNG_LIBPNG_VER_STRING, NULL, NULL, NULL);
    if (!png) { fclose(fp); return false; }
    png_infop info = png_create_info_struct(png);
    if (!info) {
        png_destroy_read_struct(&png, NULL, NULL);
        fclose(fp);
        return false;
    }
    if (setjmp(png_jmpbuf(png))) {
        png_destroy_read_struct(&png, &info, NULL);
        fclose(fp);
        return false;
    }
    png_init_io(png, fp);
    png_set_sig_bytes(png, 8);
    png_read_info(png, info);

    uint32_t w = png_get_image_width(png, info);
    uint32_t h = png_get_image_height(png, info);
    int ctype = png_get_color_type(png, info);
    int depth = png_get_bit_depth(png, info);
    if (w == 0 || h == 0 || w > 1024u || h > 1024u) {
        png_destroy_read_struct(&png, &info, NULL);
        fclose(fp);
        return false;
    }
    if (depth == 16) png_set_strip_16(png);
    if (ctype == PNG_COLOR_TYPE_PALETTE) png_set_palette_to_rgb(png);
    if (ctype == PNG_COLOR_TYPE_GRAY && depth < 8) png_set_expand_gray_1_2_4_to_8(png);
    if (png_get_valid(png, info, PNG_INFO_tRNS)) png_set_tRNS_to_alpha(png);
    if (ctype == PNG_COLOR_TYPE_RGB || ctype == PNG_COLOR_TYPE_GRAY || ctype == PNG_COLOR_TYPE_PALETTE) {
        png_set_filler(png, 0xFF, PNG_FILLER_AFTER);
    }
    if (ctype == PNG_COLOR_TYPE_GRAY || ctype == PNG_COLOR_TYPE_GRAY_ALPHA) {
        png_set_gray_to_rgb(png);
    }
    png_read_update_info(png, info);

    uint8_t *rgba = (uint8_t *)malloc((size_t)w * (size_t)h * 4u);
    png_bytep *rows = (png_bytep *)malloc((size_t)h * sizeof(png_bytep));
    if (!rgba || !rows) {
        free(rgba);
        free(rows);
        png_destroy_read_struct(&png, &info, NULL);
        fclose(fp);
        return false;
    }
    for (uint32_t y = 0; y < h; y++) rows[y] = rgba + (size_t)y * (size_t)w * 4u;
    png_read_image(png, rows);
    free(rows);
    png_destroy_read_struct(&png, &info, NULL);
    fclose(fp);

    /* Composite alpha cleanly over titlebar background (works in both GL and SW renderers) */
    size_t npx = (size_t)w * (size_t)h;
    for (size_t i = 0; i < npx; i++) {
        uint8_t *p = rgba + i * 4u;
        uint32_t a = p[3];
        uint32_t inv = 255u - a;
        p[0] = (uint8_t)((p[0] * a + bg_r * inv + 127u) / 255u);
        p[1] = (uint8_t)((p[1] * a + bg_g * inv + 127u) / 255u);
        p[2] = (uint8_t)((p[2] * a + bg_b * inv + 127u) / 255u);
        p[3] = 255u;
    }

    if (!*slot) {
        *slot = gpui_surface_create();
        if (!*slot) {
            free(rgba);
            return false;
        }
    }
    bool ok = gpui_surface_upload_rgba(*slot, rgba, (int32_t)w, (int32_t)h,
                                       (int32_t)(w * 4u), 0, 0, 0, 0);
    free(rgba);
    if (!ok) {
        gpui_surface_destroy(*slot);
        *slot = NULL;
    }
    return ok;
}

static void gui_load_brand_logo(gui_app_t *app) {
    if (!app) return;
    /* Titlebar surface color #101012 */
    const uint8_t bg_r = 0x10u, bg_g = 0x10u, bg_b = 0x12u;
    const char *home = getenv("HOME");
    char cand[PATH_MAX];
    if (home && *home) {
        int w = snprintf(cand, sizeof(cand),
                         "%s/.local/share/icons/hicolor/48x48/apps/smg-catalogo.png", home);
        if (w > 0 && (size_t)w < sizeof(cand) &&
            load_png_composited(&app->brand_surf, cand, bg_r, bg_g, bg_b)) {
            app->brand_valid = true;
            return;
        }
        w = snprintf(cand, sizeof(cand),
                     "%s/.local/share/icons/hicolor/256x256/apps/smg-catalogo.png", home);
        if (w > 0 && (size_t)w < sizeof(cand) &&
            load_png_composited(&app->brand_surf, cand, bg_r, bg_g, bg_b)) {
            app->brand_valid = true;
            return;
        }
    }
    char exe[PATH_MAX];
    ssize_t n = readlink("/proc/self/exe", exe, sizeof(exe) - 1);
    if (n > 0) {
        exe[n] = '\0';
        char *slash = strrchr(exe, '/');
        if (slash) {
            *slash = '\0';
            int w = snprintf(cand, sizeof(cand), "%s/../../gui/assets/smg-logo.png", exe);
            if (w > 0 && (size_t)w < sizeof(cand) &&
                load_png_composited(&app->brand_surf, cand, bg_r, bg_g, bg_b)) {
                app->brand_valid = true;
                return;
            }
        }
    }
    if (load_png_composited(&app->brand_surf, "gui/assets/smg-logo.png", bg_r, bg_g, bg_b)) {
        app->brand_valid = true;
    }
}

void gui_app_init(gui_app_t *app, gpui_window_t *win, bool use_current_display) {
    memset(app, 0, sizeof(*app));
    app->win = win;
    app->use_current_display = use_current_display;
    app->screen = SCREEN_CATALOG;
    app->plan.create_shortcut = true;
    app->inst.total = 6;
    app->inst.percent = -1.0f;
    app->child_pid = -1;
    app->catalog.props_idx = -1;
    app->catalog.delete_idx = -1;
    atomic_init(&app->shutting_down, false);
    pthread_mutex_init(&app->mu, NULL);
    gpui_kit_input_init(&app->catalog.search, "", "Buscar en tu biblioteca…");
    gui_discover_smg_bin(app->smg_bin, sizeof(app->smg_bin));
    gui_load_brand_logo(app);
}

static void catalog_free_icons(gui_catalog_state_t *cat) {
    if (!cat) return;
    for (size_t i = 0; i < cat->count && i < SMG_GUI_MAX_CATALOG; i++) {
        if (cat->items[i].icon_surf) {
            gpui_surface_destroy(cat->items[i].icon_surf);
            cat->items[i].icon_surf = NULL;
        }
        cat->items[i].icon_valid = false;
        if (cat->items[i].cover_surf) {
            gpui_surface_destroy(cat->items[i].cover_surf);
            cat->items[i].cover_surf = NULL;
        }
        cat->items[i].cover_valid = false;
    }
}

void gui_app_destroy(gui_app_t *app) {
    if (!app) return;
    atomic_store(&app->shutting_down, true);
    gui_cancel_install(app);

    pthread_mutex_lock(&app->mu);
    for (size_t i = 0; i < app->ev_count; i++) {
        size_t idx = (app->ev_head + i) % SMG_GUI_MAX_EVENTS;
        free(app->events[idx].text);
        app->events[idx].text = NULL;
    }
    app->ev_head = 0;
    app->ev_count = 0;
    pthread_mutex_unlock(&app->mu);
    pthread_mutex_destroy(&app->mu);

    catalog_free_icons(&app->catalog);

    if (app->brand_surf) {
        gpui_surface_destroy(app->brand_surf);
        app->brand_surf = NULL;
    }
    app->brand_valid = false;

    if (app->icon_surf) {
        gpui_surface_destroy(app->icon_surf);
        app->icon_surf = NULL;
    }
}

/* ---------- Transfer sliding window (20 s) ---------- */

void gui_transfer_reset(gui_transfer_t *tr) {
    memset(tr, 0, sizeof(*tr));
}

void gui_transfer_push(gui_transfer_t *tr, double now_sec, uint64_t bytes) {
    if (bytes < tr->last_bytes) {
        gui_transfer_reset(tr);
    }
    tr->last_bytes = bytes;

    if (tr->count == SMG_GUI_TRANSFER_CAP) {
        tr->head = (tr->head + 1) % SMG_GUI_TRANSFER_CAP;
        tr->count--;
    }
    size_t tail = (tr->head + tr->count) % SMG_GUI_TRANSFER_CAP;
    tr->samples[tail].t_sec = now_sec;
    tr->samples[tail].bytes = bytes;
    tr->count++;

    /* Prune entries older than 20s while keeping at least 2 samples if available */
    while (tr->count > 2) {
        double age = now_sec - tr->samples[tr->head].t_sec;
        if (age <= 20.0) break;
        tr->head = (tr->head + 1) % SMG_GUI_TRANSFER_CAP;
        tr->count--;
    }
}

double gui_transfer_speed_bps(const gui_transfer_t *tr, int step, double now_sec) {
    if (!tr || tr->count < 2) return 0.0;
    const gui_transfer_sample_t *first = &tr->samples[tr->head];
    size_t last_idx = (tr->head + tr->count - 1) % SMG_GUI_TRANSFER_CAP;
    const gui_transfer_sample_t *last = &tr->samples[last_idx];
    double dt = last->t_sec - first->t_sec;
    double min_dt = (step == 3) ? 12.0 : 2.0;
    if (dt < min_dt || (now_sec - last->t_sec) > 15.0) return 0.0;
    if (last->bytes <= first->bytes) return 0.0;
    return (double)(last->bytes - first->bytes) / dt;
}

double gui_transfer_eta_sec(const gui_transfer_t *tr, int step, double now_sec,
                            uint64_t done_bytes, uint64_t total_bytes) {
    if (total_bytes == 0 || done_bytes >= total_bytes) return -1.0;
    double bps = gui_transfer_speed_bps(tr, step, now_sec);
    if (bps < 1024.0) return -1.0;
    return (double)(total_bytes - done_bytes) / bps;
}

/* ---------- Formatting & FS helpers ---------- */

void gui_fmt_gb(uint64_t bytes, char *out, size_t cap) {
    double gib = (double)bytes / (1024.0 * 1024.0 * 1024.0);
    if (gib >= 0.1) {
        snprintf(out, cap, "%.1f GB", gib);
    } else {
        double mib = (double)bytes / (1024.0 * 1024.0);
        if (mib >= 1.0) {
            snprintf(out, cap, "%.0f MB", mib);
        } else {
            double kib = (double)bytes / 1024.0;
            snprintf(out, cap, "%.0f KB", kib);
        }
    }
}

void gui_fmt_speed(double bps, char *out, size_t cap) {
    double mbps = bps / (1024.0 * 1024.0);
    if (mbps >= 100.0) {
        snprintf(out, cap, "%.0f MB/s", mbps);
    } else if (mbps >= 1.0) {
        snprintf(out, cap, "%.1f MB/s", mbps);
    } else {
        snprintf(out, cap, "%.0f KB/s", bps / 1024.0);
    }
}

void gui_fmt_duration(uint64_t secs, char *out, size_t cap) {
    uint64_t h = secs / 3600;
    uint64_t m = (secs % 3600) / 60;
    uint64_t s = secs % 60;
    if (h > 0) {
        snprintf(out, cap, "%lluh %llum %llus",
                 (unsigned long long)h, (unsigned long long)m, (unsigned long long)s);
    } else if (m > 0) {
        snprintf(out, cap, "%llum %llus", (unsigned long long)m, (unsigned long long)s);
    } else {
        snprintf(out, cap, "%llus", (unsigned long long)s);
    }
}

void gui_fmt_eta(double secs, char *out, size_t cap) {
    if (secs < 0.0 || !isfinite(secs)) {
        out[0] = '\0';
        return;
    }
    uint64_t s = (uint64_t)(secs + 0.5);
    if (s < 60) {
        snprintf(out, cap, "menos de 1 min");
    } else if (s < 3600) {
        uint64_t m = (s + 30) / 60;
        snprintf(out, cap, "%llu min", (unsigned long long)m);
    } else {
        uint64_t h = s / 3600;
        uint64_t m = ((s % 3600) + 30) / 60;
        if (m == 60) { h++; m = 0; }
        snprintf(out, cap, "%lluh %llum", (unsigned long long)h, (unsigned long long)m);
    }
}

void gui_shorten_path(const char *path, char *out, size_t cap) {
    if (!path || !*path) {
        copy_str(out, cap, "Sin seleccionar");
        return;
    }
    const char *home = getenv("HOME");
    if (home && *home) {
        size_t hlen = strlen(home);
        if (strncmp(path, home, hlen) == 0 && (path[hlen] == '/' || path[hlen] == '\0')) {
            snprintf(out, cap, "~%s", path + hlen);
            return;
        }
    }
    copy_str(out, cap, path);
}

bool gui_free_space_bytes(const char *path, uint64_t *out_bytes) {
    if (!path || !*path || !out_bytes) return false;
    char probe[PATH_MAX];
    copy_str(probe, sizeof(probe), path);
    for (;;) {
        struct statvfs st;
        if (statvfs(probe, &st) == 0) {
            *out_bytes = (uint64_t)st.f_bavail * (uint64_t)st.f_frsize;
            return true;
        }
        char *slash = strrchr(probe, '/');
        if (!slash) break;
        if (slash == probe) {
            probe[1] = '\0';
            struct statvfs st2;
            if (statvfs(probe, &st2) == 0) {
                *out_bytes = (uint64_t)st2.f_bavail * (uint64_t)st2.f_frsize;
                return true;
            }
            break;
        }
        *slash = '\0';
    }
    return false;
}

typedef struct jpg_err_mgr {
    struct jpeg_error_mgr pub;
    jmp_buf jmp;
} jpg_err_mgr_t;

static void jpg_error_exit(j_common_ptr cinfo) {
    jpg_err_mgr_t *err = (jpg_err_mgr_t *)cinfo->err;
    longjmp(err->jmp, 1);
}

static bool load_jpeg_into_surface(gpui_surface_t *surf, const char *path) {
    FILE *fp = fopen(path, "rb");
    if (!fp) return false;

    struct jpeg_decompress_struct cinfo;
    jpg_err_mgr_t jerr;
    uint8_t *rgba = NULL;
    uint8_t *row_buf = NULL;
    bool ok = false;

    cinfo.err = jpeg_std_error(&jerr.pub);
    jerr.pub.error_exit = jpg_error_exit;
    if (setjmp(jerr.jmp) != 0) {
        jpeg_destroy_decompress(&cinfo);
        free(rgba);
        free(row_buf);
        fclose(fp);
        return false;
    }

    jpeg_create_decompress(&cinfo);
    jpeg_stdio_src(&cinfo, fp);
    if (jpeg_read_header(&cinfo, TRUE) == JPEG_HEADER_OK) {
        cinfo.out_color_space = JCS_RGB;
        jpeg_start_decompress(&cinfo);
        uint32_t w = (uint32_t)cinfo.output_width;
        uint32_t h = (uint32_t)cinfo.output_height;
        if (w > 0 && h > 0 && w <= 4096u && h <= 4096u) {
            size_t npx = (size_t)w * (size_t)h;
            rgba = (uint8_t *)malloc(npx * 4u);
            row_buf = (uint8_t *)malloc((size_t)w * 3u);
            if (rgba && row_buf) {
                uint32_t y = 0;
                while (cinfo.output_scanline < cinfo.output_height && y < h) {
                    JSAMPROW ptrs[1] = { row_buf };
                    jpeg_read_scanlines(&cinfo, ptrs, 1);
                    uint8_t *dst = rgba + (size_t)y * (size_t)w * 4u;
                    for (uint32_t x = 0; x < w; x++) {
                        dst[x * 4u + 0u] = row_buf[x * 3u + 0u];
                        dst[x * 4u + 1u] = row_buf[x * 3u + 1u];
                        dst[x * 4u + 2u] = row_buf[x * 3u + 2u];
                        dst[x * 4u + 3u] = 255u;
                    }
                    y++;
                }
                ok = gpui_surface_upload_rgba(surf, rgba, (int32_t)w, (int32_t)h,
                                              (int32_t)(w * 4u), 0, 0, 0, 0);
            }
        }
        jpeg_finish_decompress(&cinfo);
    }
    jpeg_destroy_decompress(&cinfo);
    free(rgba);
    free(row_buf);
    fclose(fp);
    return ok;
}

static bool load_image_into_slot(gpui_surface_t **slot, const char *path) {
    if (!slot || !path || !*path || access(path, R_OK) != 0) return false;
    uint8_t magic[8] = { 0 };
    FILE *fp = fopen(path, "rb");
    if (!fp) return false;
    size_t nr = fread(magic, 1, sizeof(magic), fp);
    fclose(fp);
    if (nr < 4) return false;

    bool is_png = (nr >= 8 && memcmp(magic, "\x89PNG\r\n\x1a\n", 8) == 0);
    bool is_jpg = (magic[0] == 0xFFu && magic[1] == 0xD8u && magic[2] == 0xFFu);
    if (!is_png && !is_jpg) return false;

    if (!*slot) {
        *slot = gpui_surface_create();
        if (!*slot) return false;
    }
    bool ok = is_png ? gpui_surface_upload_png_file(*slot, path)
                     : load_jpeg_into_surface(*slot, path);
    if (!ok) {
        gpui_surface_destroy(*slot);
        *slot = NULL;
    }
    return ok;
}

void gui_refresh_icon(gui_app_t *app, const char *icon_path) {
    if (!app) return;
    if (!icon_path || !*icon_path) {
        app->icon_valid = false;
        app->icon_loaded[0] = '\0';
        return;
    }
    if (strcmp(app->icon_loaded, icon_path) == 0 && app->icon_valid) return;
    copy_str(app->icon_loaded, sizeof(app->icon_loaded), icon_path);
    app->icon_valid = load_image_into_slot(&app->icon_surf, icon_path);
}

/* ---------- Thread-safe event queue ---------- */

void gui_push_event(gui_app_t *app, gui_event_kind_t kind, int code, bool flag, const char *text) {
    if (!app || atomic_load(&app->shutting_down)) return;
    pthread_mutex_lock(&app->mu);
    if (app->ev_count == SMG_GUI_MAX_EVENTS) {
        free(app->events[app->ev_head].text);
        app->events[app->ev_head].text = NULL;
        app->ev_head = (app->ev_head + 1) % SMG_GUI_MAX_EVENTS;
        app->ev_count--;
    }
    size_t tail = (app->ev_head + app->ev_count) % SMG_GUI_MAX_EVENTS;
    app->events[tail].kind = kind;
    app->events[tail].code = code;
    app->events[tail].flag = flag;
    app->events[tail].text = dup_str(text);
    app->ev_count++;
    pthread_mutex_unlock(&app->mu);

    if (app->win) {
        gpui_window_wakeup(app->win);
    }
}

/* ---------- JSON parsers ---------- */

bool gui_parse_catalog_json(gui_app_t *app, const char *json, char *err_buf, size_t err_cap) {
    if (!app || !json) {
        copy_str(err_buf, err_cap, "Respuesta vacía de smg catalog");
        return false;
    }
    yyjson_doc *doc = yyjson_read(json, strlen(json), 0);
    if (!doc) {
        copy_str(err_buf, err_cap, "No se pudo interpretar el JSON del catálogo");
        return false;
    }
    yyjson_val *root = yyjson_doc_get_root(doc);
    if (!root || !yyjson_is_obj(root)) {
        yyjson_doc_free(doc);
        copy_str(err_buf, err_cap, "Formato de catálogo inválido");
        return false;
    }

    catalog_free_icons(&app->catalog);
    app->catalog.count = 0;
    app->catalog.loaded = true;
    app->catalog.loading = false;
    app->catalog.props_idx = -1;
    app->catalog.props_open = false;
    app->catalog.delete_idx = -1;
    app->catalog.delete_open = false;
    copy_str(app->catalog.library, sizeof(app->catalog.library), json_str(root, "library"));
    app->catalog.library_configured = json_bool(root, "library_configured", false);
    yyjson_val *fv = yyjson_obj_get(root, "library_free_bytes");
    if (fv && yyjson_is_uint(fv)) {
        app->catalog.has_free = true;
        app->catalog.free_bytes = yyjson_get_uint(fv);
    } else if (app->catalog.library[0]) {
        app->catalog.has_free = gui_free_space_bytes(app->catalog.library, &app->catalog.free_bytes);
    } else {
        app->catalog.has_free = false;
        app->catalog.free_bytes = 0;
    }

    yyjson_val *games = yyjson_obj_get(root, "games");
    if (games && yyjson_is_arr(games)) {
        size_t idx, max;
        yyjson_val *item;
        yyjson_arr_foreach(games, idx, max, item) {
            if (app->catalog.count >= SMG_GUI_MAX_CATALOG) break;
            if (!yyjson_is_obj(item)) continue;
            gui_catalog_item_t *g = &app->catalog.items[app->catalog.count++];
            memset(g, 0, sizeof(*g));
            copy_str(g->id, sizeof(g->id), json_str(item, "id"));
            const char *nm = json_str(item, "name");
            copy_str(g->name, sizeof(g->name), (nm && *nm) ? nm : g->id);
            const char *st = json_str(item, "status");
            copy_str(g->status, sizeof(g->status), (st && *st) ? st : "created");
            copy_str(g->dest, sizeof(g->dest), json_str(item, "destination"));
            copy_str(g->setup, sizeof(g->setup), json_str(item, "setup"));
            copy_str(g->exe, sizeof(g->exe), json_str(item, "executable"));
            copy_str(g->runtime, sizeof(g->runtime), json_str(item, "runtime"));
            copy_str(g->game_dir, sizeof(g->game_dir), json_str(item, "game_dir"));
            copy_str(g->icon, sizeof(g->icon), json_str(item, "icon"));
            copy_str(g->cover, sizeof(g->cover), json_str(item, "cover"));
            g->updated_at_ms = json_u64(item, "updated_at_unix_ms", 0);
            g->verified_files = json_u64(item, "verified_files", 0);
            g->setup_exists = json_bool(item, "setup_exists", false);
            g->dest_exists = json_bool(item, "dest_exists", false);
            if (g->icon[0]) {
                g->icon_valid = load_image_into_slot(&g->icon_surf, g->icon);
            }
            if (g->cover[0]) {
                g->cover_valid = load_image_into_slot(&g->cover_surf, g->cover);
            }
        }
    }

    yyjson_doc_free(doc);
    return true;
}

bool gui_parse_plan_json(gui_app_t *app, const char *json, char *err_buf, size_t err_cap) {
    if (!app || !json) {
        copy_str(err_buf, err_cap, "Respuesta vacía de smg plan");
        return false;
    }
    yyjson_doc *doc = yyjson_read(json, strlen(json), 0);
    if (!doc) {
        copy_str(err_buf, err_cap, "No se pudo interpretar la respuesta JSON de smg plan");
        return false;
    }
    yyjson_val *root = yyjson_doc_get_root(doc);
    if (!root || !yyjson_is_obj(root)) {
        yyjson_doc_free(doc);
        copy_str(err_buf, err_cap, "Formato de plan inválido");
        return false;
    }

    gui_plan_t plan;
    memset(&plan, 0, sizeof(plan));
    plan.create_shortcut = true;

    copy_str(plan.id, sizeof(plan.id), json_str(root, "id"));
    const char *an = json_str(root, "app_name");
    copy_str(plan.name, sizeof(plan.name), (an && *an) ? an : plan.id);
    copy_str(plan.setup, sizeof(plan.setup), json_str(root, "setup"));
    copy_str(plan.dest, sizeof(plan.dest), json_str(root, "dest"));
    copy_str(plan.library, sizeof(plan.library), json_str(root, "library"));
    copy_str(plan.icon, sizeof(plan.icon), json_str(root, "icon"));
    plan.installed = json_bool(root, "installed", false);
    plan.bins_bytes = json_u64(root, "bins_bytes", 0);

    yyjson_val *fv = yyjson_obj_get(root, "free_bytes");
    if (fv && yyjson_is_uint(fv)) {
        plan.has_free = true;
        plan.free_bytes = yyjson_get_uint(fv);
    } else if (plan.dest[0] != '\0') {
        plan.has_free = gui_free_space_bytes(plan.dest, &plan.free_bytes);
    }

    yyjson_val *comps = yyjson_obj_get(root, "components");
    if (comps && yyjson_is_arr(comps)) {
        size_t idx, max;
        yyjson_val *item;
        yyjson_arr_foreach(comps, idx, max, item) {
            if (plan.component_count >= SMG_GUI_MAX_COMPONENTS) break;
            if (!yyjson_is_obj(item)) continue;
            gui_component_t *c = &plan.components[plan.component_count++];
            copy_str(c->name, sizeof(c->name), json_str(item, "name"));
            const char *desc = json_str(item, "description");
            copy_str(c->description, sizeof(c->description), (desc && *desc) ? desc : c->name);
            c->is_default = json_bool(item, "default", true);
            c->fixed = json_bool(item, "fixed", false);
            c->redist = json_bool(item, "redist", false);
            c->selected = c->fixed ? true : c->is_default;
        }
    }

    yyjson_val *prereqs = yyjson_obj_get(root, "prerequisites");
    if (prereqs && yyjson_is_arr(prereqs)) {
        size_t idx, max;
        yyjson_val *item;
        yyjson_arr_foreach(prereqs, idx, max, item) {
            if (plan.prereq_count >= SMG_GUI_MAX_PREREQS) break;
            if (!yyjson_is_obj(item)) continue;
            gui_prereq_item_t *pr = &plan.prereqs[plan.prereq_count++];
            copy_str(pr->id, sizeof(pr->id), json_str(item, "id"));
            copy_str(pr->name, sizeof(pr->name), json_str(item, "name"));
            copy_str(pr->version, sizeof(pr->version), json_str(item, "version"));
        }
    }

    yyjson_doc_free(doc);
    app->plan = plan;
    gui_refresh_icon(app, app->plan.icon);
    return true;
}

static uint32_t fps_value_to_idx(uint64_t fps) {
    if (fps == 30) return 1;
    if (fps == 60) return 2;
    if (fps == 120) return 3;
    if (fps == 144) return 4;
    return 0;
}

static uint32_t vsync_str_to_idx(const char *s) {
    if (!s) return 0;
    if (strcmp(s, "on") == 0) return 1;
    if (strcmp(s, "off") == 0) return 2;
    return 0;
}

bool gui_parse_settings_json(gui_app_t *app, const char *json, char *err_buf, size_t err_cap) {
    if (!app || !json) {
        copy_str(err_buf, err_cap, "Respuesta vacía de smg settings");
        return false;
    }
    yyjson_doc *doc = yyjson_read(json, strlen(json), 0);
    if (!doc) {
        copy_str(err_buf, err_cap, "No se pudo interpretar el JSON de ajustes");
        return false;
    }
    yyjson_val *root = yyjson_doc_get_root(doc);
    if (!root || !yyjson_is_obj(root)) {
        yyjson_doc_free(doc);
        copy_str(err_buf, err_cap, "Formato de ajustes inválido");
        return false;
    }

    gui_settings_state_t st;
    memset(&st, 0, sizeof(st));
    copy_str(st.id, sizeof(st.id), json_str(root, "game"));
    const char *nm = json_str(root, "name");
    copy_str(st.name, sizeof(st.name), (nm && *nm) ? nm : st.id);
    copy_str(st.icon, sizeof(st.icon), json_str(root, "icon"));
    st.fps_idx = fps_value_to_idx(json_u64(root, "fps_limit", 0));
    st.vsync_idx = vsync_str_to_idx(json_str(root, "vsync"));
    st.hud = json_bool(root, "hud", false);
    st.fsr = json_bool(root, "fsr", false);
    st.gamemode = json_bool(root, "gamemode", true);
    st.offline = !json_bool(root, "network", false);
    st.ntsync = json_bool(root, "ntsync", false);

    yyjson_doc_free(doc);
    app->settings = st;
    gui_refresh_icon(app, app->settings.icon);
    return true;
}

static void parse_scan_event(yyjson_val *root, gui_scan_info_t *out) {
    memset(out, 0, sizeof(*out));
    out->valid = true;
    const char *v = json_str(root, "verdict");
    copy_str(out->verdict, sizeof(out->verdict), v ? v : "clean");

    yyjson_val *clam = yyjson_obj_get(root, "clamav");
    yyjson_val *yara = yyjson_obj_get(root, "yara");
    const char *c_st = (clam && yyjson_is_obj(clam)) ? json_str(clam, "status") : NULL;
    uint64_t c_det = (clam && yyjson_is_obj(clam)) ? json_u64(clam, "detections", 0) : 0;
    const char *y_st = (yara && yyjson_is_obj(yara)) ? json_str(yara, "status") : NULL;
    uint64_t y_det = (yara && yyjson_is_obj(yara)) ? json_u64(yara, "detections", 0) : 0;
    uint64_t emb = json_u64(root, "embedded", 0);

    snprintf(out->summary, sizeof(out->summary),
             "ClamAV: %s (%llu) · YARA: %s (%llu) · %llu embebidos",
             (c_st && *c_st) ? c_st : "ok", (unsigned long long)c_det,
             (y_st && *y_st) ? y_st : "ok", (unsigned long long)y_det,
             (unsigned long long)emb);

    yyjson_val *findings = yyjson_obj_get(root, "findings");
    if (findings && yyjson_is_arr(findings)) {
        size_t idx, max;
        yyjson_val *item;
        yyjson_arr_foreach(findings, idx, max, item) {
            if (out->finding_count >= SMG_GUI_MAX_FINDINGS) break;
            if (!yyjson_is_obj(item)) continue;
            gui_finding_t *f = &out->findings[out->finding_count++];
            copy_str(f->severity, sizeof(f->severity), json_str(item, "severity"));
            copy_str(f->kind, sizeof(f->kind), json_str(item, "kind"));
            copy_str(f->detail, sizeof(f->detail), json_str(item, "detail"));
        }
    }
}

void gui_apply_install_line(gui_app_t *app, const char *line) {
    if (!app || !line || line[0] != '{') return;
    yyjson_doc *doc = yyjson_read(line, strlen(line), 0);
    if (!doc) return;
    yyjson_val *root = yyjson_doc_get_root(doc);
    if (!root || !yyjson_is_obj(root)) {
        yyjson_doc_free(doc);
        return;
    }

    const char *ev = json_str(root, "event");
    if (!ev) {
        yyjson_doc_free(doc);
        return;
    }

    double now = gui_now_sec();
    if (strcmp(ev, "step") == 0) {
        int n = (int)json_u64(root, "n", (uint64_t)app->inst.step);
        int total = (int)json_u64(root, "total", (uint64_t)app->inst.total);
        const char *label = json_str(root, "label");
        if (n != app->inst.step) {
            gui_transfer_reset(&app->inst.transfer);
            app->inst.done_bytes = 0;
            app->inst.total_bytes = 0;
            app->inst.percent = -1.0f;
            app->inst.current_file[0] = '\0';
        }
        app->inst.step = n;
        app->inst.total = total > 0 ? total : 6;
        if (label) copy_str(app->inst.headline, sizeof(app->inst.headline), label);
    } else if (strcmp(ev, "byte_progress") == 0) {
        uint64_t rb = json_u64(root, "read_bytes", 0);
        uint64_t tb = json_u64(root, "total_bytes", 0);
        app->inst.done_bytes = rb;
        app->inst.total_bytes = tb;
        if (tb > 0) {
            float pct = (float)((double)rb * 100.0 / (double)tb);
            if (pct > 100.0f) pct = 100.0f;
            app->inst.percent = pct;
        }
        gui_transfer_push(&app->inst.transfer, now, rb);
    } else if (strcmp(ev, "progress") == 0) {
        double pct = json_num(root, "percent", -1.0);
        if (pct >= 0.0) {
            if (pct > 100.0) pct = 100.0;
            app->inst.percent = (float)pct;
        }
        const char *cur = json_str(root, "current_file");
        if (!cur) cur = json_str(root, "file");
        if (cur) copy_str(app->inst.current_file, sizeof(app->inst.current_file), cur);
        uint64_t db = json_u64(root, "done_bytes", 0);
        uint64_t tb = json_u64(root, "total_bytes", 0);
        if (tb > 0) {
            app->inst.done_bytes = db;
            app->inst.total_bytes = tb;
            gui_transfer_push(&app->inst.transfer, now, db);
        }
    } else if (strcmp(ev, "archive") == 0) {
        const char *name = json_str(root, "name");
        if (name) copy_str(app->inst.current_file, sizeof(app->inst.current_file), name);
    } else if (strcmp(ev, "scan") == 0) {
        parse_scan_event(root, &app->inst.scan);
        app->red_scan = app->inst.scan;
    } else if (strcmp(ev, "verified") == 0) {
        app->inst.has_verified = true;
        app->inst.verified_files = json_u64(root, "files", 0);
    } else if (strcmp(ev, "done") == 0) {
        gui_done_info_t d;
        memset(&d, 0, sizeof(d));
        const char *id = json_str(root, "id");
        const char *dest = json_str(root, "dest");
        const char *icon = json_str(root, "icon");
        copy_str(d.id, sizeof(d.id), (id && *id) ? id : (app->inst.game_id[0] ? app->inst.game_id : app->plan.id));
        copy_str(d.name, sizeof(d.name),
                 app->inst.game_name[0] ? app->inst.game_name
                 : (app->plan.name[0] ? app->plan.name : (app->settings.name[0] ? app->settings.name : d.id)));
        copy_str(d.dest, sizeof(d.dest), (dest && *dest) ? dest : app->plan.dest);
        copy_str(d.icon, sizeof(d.icon), (icon && *icon) ? icon : (app->inst.icon[0] ? app->inst.icon : app->plan.icon));
        d.already_installed = json_bool(root, "already", false);
        d.packages_only = app->inst.packages_only;
        d.has_verified = app->inst.has_verified;
        d.verified_files = app->inst.verified_files;
        uint64_t secs = json_u64(root, "seconds", 0);
        if (secs == 0 && app->inst.start_sec > 0.0) {
            double dt = now - app->inst.start_sec;
            if (dt > 0.0) secs = (uint64_t)dt;
        }
        d.elapsed_sec = secs;

        yyjson_val *sc = yyjson_obj_get(root, "shortcuts");
        if (sc && yyjson_is_arr(sc) && yyjson_arr_size(sc) > 0) {
            d.shortcut_created = true;
        }
        const char *ps = json_str(root, "prerequisites_summary");
        if (ps && *ps) {
            copy_str(d.prereq_summary, sizeof(d.prereq_summary), ps);
        } else if (app->plan.prereq_count > 0) {
            snprintf(d.prereq_summary, sizeof(d.prereq_summary), "%zu paquete(s) comprobado(s)",
                     app->plan.prereq_count);
        }

        app->inst.active = false;
        app->done = d;
        if (app->screen == SCREEN_INSTALLING || !app->catalog_mode) {
            gui_refresh_icon(app, app->done.icon);
            app->screen = SCREEN_DONE;
        } else {
            if (app->win) {
                char msg[320];
                snprintf(msg, sizeof(msg), "%s instalado correctamente",
                         d.name[0] ? d.name : "Juego");
                gpui_kit_toast_push(app->win, msg, GPUI_VARIANT_PRIMARY, 5000);
            }
            if (app->screen == SCREEN_CATALOG) {
                gui_start_catalog_load(app);
            }
        }
    } else if (strcmp(ev, "error") == 0 && app->cancel_requested) {
        /* User cancel: smg reports code 130; GUI_EV_INSTALL_EXIT shows "Instalación cancelada" */
        app->inst.active = false;
    } else if (strcmp(ev, "error") == 0) {
        int code = (int)json_u64(root, "code", 1);
        const char *msg = json_str(root, "message");
        app->inst.active = false;
        app->error_code = code;
        copy_str(app->error_msg, sizeof(app->error_msg), (msg && *msg) ? msg : "Error desconocido");
        if (code == 51) {
            app->screen = SCREEN_RED;
        } else if (app->screen == SCREEN_INSTALLING || !app->catalog_mode) {
            app->screen = SCREEN_FAILED;
        } else {
            if (app->win) {
                char tmsg[560];
                snprintf(tmsg, sizeof(tmsg), "Error en instalación: %s", app->error_msg);
                gpui_kit_toast_push(app->win, tmsg, GPUI_VARIANT_DANGER, 6000);
            }
            if (app->screen == SCREEN_CATALOG) {
                gui_start_catalog_load(app);
            }
        }
    }

    yyjson_doc_free(doc);
}

void gui_drain_events(gui_app_t *app) {
    if (!app) return;
    for (;;) {
        pthread_mutex_lock(&app->mu);
        if (app->ev_count == 0) {
            pthread_mutex_unlock(&app->mu);
            break;
        }
        gui_event_t ev = app->events[app->ev_head];
        app->events[app->ev_head].text = NULL;
        app->ev_head = (app->ev_head + 1) % SMG_GUI_MAX_EVENTS;
        app->ev_count--;
        pthread_mutex_unlock(&app->mu);

        switch (ev.kind) {
            case GUI_EV_CATALOG_OK: {
                char err[256] = { 0 };
                if (!gui_parse_catalog_json(app, ev.text, err, sizeof(err))) {
                    app->catalog.loading = false;
                    if (app->win) gpui_kit_toast_push(app->win, err, GPUI_VARIANT_DANGER, 4000);
                } else {
                    gui_start_cover_fetch(app);
                }
                break;
            }
            case GUI_EV_CATALOG_ERR:
                app->catalog.loading = false;
                app->catalog.loaded = true;
                if (app->win && ev.text && *ev.text) {
                    gpui_kit_toast_push(app->win, ev.text, GPUI_VARIANT_DANGER, 4000);
                }
                break;
            case GUI_EV_COVER_READY:
                if (ev.text && *ev.text) {
                    char *tab = strchr(ev.text, '\t');
                    if (tab) {
                        *tab = '\0';
                        const char *gid = ev.text;
                        const char *cpath = tab + 1;
                        for (size_t i = 0; i < app->catalog.count; i++) {
                            if (strcmp(app->catalog.items[i].id, gid) == 0) {
                                copy_str(app->catalog.items[i].cover, sizeof(app->catalog.items[i].cover), cpath);
                                app->catalog.items[i].cover_valid =
                                    load_image_into_slot(&app->catalog.items[i].cover_surf, cpath);
                                break;
                            }
                        }
                    }
                }
                break;
            case GUI_EV_PICK_COVER:
                if (ev.text && *ev.text) {
                    char *tab = strchr(ev.text, '\t');
                    if (tab) {
                        *tab = '\0';
                        char cerr[256] = { 0 };
                        if (gui_apply_custom_cover(app, ev.text, tab + 1, cerr, sizeof(cerr))) {
                            if (app->win) {
                                gpui_kit_toast_push(app->win, "Carátula actualizada",
                                                    GPUI_VARIANT_PRIMARY, 3000);
                            }
                        } else if (app->win) {
                            gpui_kit_toast_push(app->win,
                                                cerr[0] ? cerr : "No se pudo aplicar la carátula",
                                                GPUI_VARIANT_DANGER, 4000);
                        }
                    }
                }
                break;
            case GUI_EV_GAME_DELETED:
                app->catalog.deleting = false;
                app->catalog.delete_open = false;
                app->catalog.delete_idx = -1;
                if (ev.code == 0) {
                    if (app->win) {
                        gpui_kit_toast_push(app->win, "Juego eliminado del catálogo",
                                            GPUI_VARIANT_PRIMARY, 3500);
                    }
                    gui_start_catalog_load(app);
                } else if (app->win) {
                    gpui_kit_toast_push(app->win,
                                        (ev.text && *ev.text) ? ev.text : "No se pudo eliminar el juego",
                                        GPUI_VARIANT_DANGER, 4500);
                }
                break;
            case GUI_EV_PICK_LIBRARY:
                if (ev.text && *ev.text) {
                    gui_start_library_set(app, ev.text);
                }
                break;
            case GUI_EV_LIBRARY_SAVED:
                app->catalog.saving_library = false;
                if (ev.code == 0) {
                    if (ev.text && *ev.text) {
                        copy_str(app->catalog.library, sizeof(app->catalog.library), ev.text);
                        app->catalog.library_configured = true;
                        app->catalog.has_free = gui_free_space_bytes(app->catalog.library, &app->catalog.free_bytes);
                    }
                    if (app->win) {
                        gpui_kit_toast_push(app->win, "Carpeta de instalación por defecto guardada",
                                            GPUI_VARIANT_PRIMARY, 3500);
                    }
                    gui_start_catalog_load(app);
                } else {
                    if (app->win) {
                        gpui_kit_toast_push(app->win,
                                            (ev.text && *ev.text) ? ev.text : "No se pudo guardar la ruta",
                                            GPUI_VARIANT_DANGER, 4500);
                    }
                }
                break;
            case GUI_EV_PLAN_OK: {
                char err[256] = { 0 };
                app->worker_busy = false;
                if (gui_parse_plan_json(app, ev.text, err, sizeof(err))) {
                    app->scroll.scroll_y = 0.0f;
                    app->screen = SCREEN_PREPARE;
                } else {
                    copy_str(app->error_msg, sizeof(app->error_msg), err);
                    app->error_code = 1;
                    app->screen = SCREEN_FAILED;
                }
                break;
            }
            case GUI_EV_PLAN_ERR:
                app->worker_busy = false;
                app->error_code = ev.code;
                copy_str(app->error_msg, sizeof(app->error_msg),
                         (ev.text && *ev.text) ? ev.text : "No se pudo analizar el instalador");
                app->screen = SCREEN_FAILED;
                break;
            case GUI_EV_SETTINGS_OK: {
                char err[256] = { 0 };
                app->worker_busy = false;
                if (gui_parse_settings_json(app, ev.text, err, sizeof(err))) {
                    app->scroll.scroll_y = 0.0f;
                    app->screen = SCREEN_SETTINGS;
                } else {
                    copy_str(app->error_msg, sizeof(app->error_msg), err);
                    app->error_code = 1;
                    app->screen = SCREEN_FAILED;
                }
                break;
            }
            case GUI_EV_SETTINGS_ERR:
                app->worker_busy = false;
                app->error_code = ev.code;
                copy_str(app->error_msg, sizeof(app->error_msg),
                         (ev.text && *ev.text) ? ev.text : "No se pudieron cargar los ajustes");
                app->screen = SCREEN_FAILED;
                break;
            case GUI_EV_SETTINGS_SAVED:
                app->settings.saving = false;
                if (ev.code == 0) {
                    app->settings.status_is_error = false;
                    copy_str(app->settings.status, sizeof(app->settings.status), "Ajustes guardados");
                    if (ev.flag) {
                        gui_launch_game(app, app->settings.id);
                    }
                } else {
                    app->settings.status_is_error = true;
                    copy_str(app->settings.status, sizeof(app->settings.status),
                             (ev.text && *ev.text) ? ev.text : "Error al guardar los ajustes");
                }
                break;
            case GUI_EV_PICK_SETUP:
                if (ev.text && *ev.text) {
                    gui_start_plan(app, ev.text);
                }
                break;
            case GUI_EV_PICK_FOLDER:
                if (ev.text && *ev.text) {
                    copy_str(app->plan.dest, sizeof(app->plan.dest), ev.text);
                    app->plan.has_free = gui_free_space_bytes(app->plan.dest, &app->plan.free_bytes);
                }
                break;
            case GUI_EV_INSTALL_LINE:
                if (ev.text) {
                    gui_apply_install_line(app, ev.text);
                }
                break;
            case GUI_EV_INSTALL_EXIT: {
                bool was_active = app->inst.active;
                app->inst.active = false;
                app->worker_busy = false;
                if (app->cancel_requested) {
                    app->cancel_requested = false;
                    if (app->screen == SCREEN_CATALOG) {
                        if (app->win) {
                            gpui_kit_toast_push(app->win, "Instalación cancelada",
                                                GPUI_VARIANT_OUTLINE, 3500);
                        }
                        gui_start_catalog_load(app);
                    } else if (app->plan.setup[0] != '\0') {
                        app->screen = SCREEN_PREPARE;
                    } else if (app->settings.id[0] != '\0') {
                        app->screen = SCREEN_SETTINGS;
                    } else if (app->catalog_mode) {
                        app->screen = SCREEN_CATALOG;
                    } else {
                        app->screen = SCREEN_CHOOSE;
                    }
                } else if (app->screen == SCREEN_INSTALLING) {
                    if (ev.code == 0) {
                        app->screen = SCREEN_DONE;
                    } else if (ev.code == 51) {
                        app->error_code = 51;
                        app->screen = SCREEN_RED;
                    } else {
                        app->error_code = ev.code;
                        copy_str(app->error_msg, sizeof(app->error_msg),
                                 (ev.text && *ev.text) ? ev.text : "La instalación terminó con error");
                        app->screen = SCREEN_FAILED;
                    }
                } else if (was_active) {
                    if (ev.code == 0) {
                        if (app->win) {
                            char msg[320];
                            snprintf(msg, sizeof(msg), "%s instalado correctamente",
                                     app->inst.game_name[0] ? app->inst.game_name : "Juego");
                            gpui_kit_toast_push(app->win, msg, GPUI_VARIANT_PRIMARY, 5000);
                        }
                    } else if (ev.code == 51) {
                        app->error_code = 51;
                        app->screen = SCREEN_RED;
                    } else if (app->win) {
                        gpui_kit_toast_push(app->win,
                                            (ev.text && *ev.text) ? ev.text : "La instalación terminó con error",
                                            GPUI_VARIANT_DANGER, 6000);
                    }
                    if (app->screen == SCREEN_CATALOG) {
                        gui_start_catalog_load(app);
                    }
                }
                break;
            }
            default:
                break;
        }
        free(ev.text);
    }
}

/* ---------- Subprocess execution helpers ---------- */

static int run_capture(const char *const *argv, char **out_stdout, char **out_stderr) {
    int out_p[2] = { -1, -1 };
    int err_p[2] = { -1, -1 };
    if (pipe2(out_p, O_CLOEXEC) != 0) return -1;
    if (pipe2(err_p, O_CLOEXEC) != 0) {
        close(out_p[0]); close(out_p[1]);
        return -1;
    }

    pid_t pid = fork();
    if (pid < 0) {
        close(out_p[0]); close(out_p[1]);
        close(err_p[0]); close(err_p[1]);
        return -1;
    }
    if (pid == 0) {
        dup2(out_p[1], STDOUT_FILENO);
        dup2(err_p[1], STDERR_FILENO);
        close(out_p[0]); close(out_p[1]);
        close(err_p[0]); close(err_p[1]);
        execvp(argv[0], (char *const *)argv);
        _exit(127);
    }
    close(out_p[1]);
    close(err_p[1]);

    size_t ocap = 4096, olen = 0;
    char *obuf = (char *)malloc(ocap);
    size_t ecap = 1024, elen = 0;
    char *ebuf = (char *)malloc(ecap);
    if (!obuf || !ebuf) {
        free(obuf); free(ebuf);
        close(out_p[0]); close(err_p[0]);
        int st = 0;
        waitpid(pid, &st, 0);
        return -1;
    }

    char tmp[4096];
    ssize_t n;
    while ((n = read(out_p[0], tmp, sizeof(tmp))) > 0) {
        if (olen + (size_t)n + 1 > ocap) {
            size_t nc = (olen + (size_t)n + 1) * 2;
            char *nb = (char *)realloc(obuf, nc);
            if (!nb) break;
            obuf = nb; ocap = nc;
        }
        memcpy(obuf + olen, tmp, (size_t)n);
        olen += (size_t)n;
    }
    obuf[olen] = '\0';

    while ((n = read(err_p[0], tmp, sizeof(tmp))) > 0) {
        if (elen + (size_t)n + 1 > ecap) {
            size_t nc = (elen + (size_t)n + 1) * 2;
            char *nb = (char *)realloc(ebuf, nc);
            if (!nb) break;
            ebuf = nb; ecap = nc;
        }
        memcpy(ebuf + elen, tmp, (size_t)n);
        elen += (size_t)n;
    }
    ebuf[elen] = '\0';

    close(out_p[0]);
    close(err_p[0]);

    int st = 0;
    waitpid(pid, &st, 0);
    int code = WIFEXITED(st) ? WEXITSTATUS(st) : 128 + (WIFSIGNALED(st) ? WTERMSIG(st) : 0);

    if (out_stdout) *out_stdout = obuf; else free(obuf);
    if (out_stderr) *out_stderr = ebuf; else free(ebuf);
    return code;
}

static void trim_trailing_ws(char *s) {
    if (!s) return;
    size_t len = strlen(s);
    while (len > 0 && (s[len - 1] == '\n' || s[len - 1] == '\r' || s[len - 1] == ' ' || s[len - 1] == '\t')) {
        s[--len] = '\0';
    }
}

static void spawn_detached_thread(void *(*fn)(void *), void *arg) {
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    pthread_t th;
    if (pthread_create(&th, &attr, fn, arg) != 0) {
        free(arg);
    }
    pthread_attr_destroy(&attr);
}

/* ---------- Worker: smg catalog & library ---------- */

typedef struct catalog_job {
    gui_app_t *app;
    char smg_bin[1024];
} catalog_job_t;

static void *catalog_worker(void *arg) {
    catalog_job_t *job = (catalog_job_t *)arg;
    const char *argv[] = { job->smg_bin, "catalog", "--json", NULL };
    char *out = NULL, *err = NULL;
    int code = run_capture(argv, &out, &err);
    if (code == 0 && out && *out) {
        gui_push_event(job->app, GUI_EV_CATALOG_OK, 0, false, out);
    } else {
        trim_trailing_ws(err);
        gui_push_event(job->app, GUI_EV_CATALOG_ERR, code, false,
                       (err && *err) ? err : "No se pudo cargar el catálogo");
    }
    free(out);
    free(err);
    free(job);
    return NULL;
}

void gui_start_catalog_load(gui_app_t *app) {
    if (!app) return;
    app->catalog.loading = true;
    catalog_job_t *job = (catalog_job_t *)calloc(1, sizeof(*job));
    if (!job) {
        app->catalog.loading = false;
        return;
    }
    job->app = app;
    copy_str(job->smg_bin, sizeof(job->smg_bin), app->smg_bin);
    spawn_detached_thread(catalog_worker, job);
}

/* ---------- Worker: Steam vertical DVD cover (600x900) background fetcher ---------- */

typedef struct cover_req {
    char id[128];
    char name[256];
    char game_dir[1024];
} cover_req_t;

typedef struct cover_batch_job {
    gui_app_t *app;
    cover_req_t reqs[SMG_GUI_MAX_CATALOG];
    size_t count;
} cover_batch_job_t;

static void url_encode_simple(const char *s, char *out, size_t cap) {
    static const char hex[] = "0123456789ABCDEF";
    size_t pos = 0;
    for (; s && *s && pos + 4 < cap; s++) {
        unsigned char c = (unsigned char)*s;
        if (isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~') {
            out[pos++] = (char)c;
        } else if (c == ' ') {
            out[pos++] = '+';
        } else {
            out[pos++] = '%';
            out[pos++] = hex[(c >> 4) & 0x0Fu];
            out[pos++] = hex[c & 0x0Fu];
        }
    }
    out[pos] = '\0';
}

static bool curl_download_file(const char *url, const char *dst_path) {
    char tmp_path[PATH_MAX];
    snprintf(tmp_path, sizeof(tmp_path), "%s.tmp", dst_path);
    const char *argv[] = {
        "curl", "-fsSL", "--max-time", "8", "-o", tmp_path, url, NULL
    };
    char *out = NULL, *err = NULL;
    int code = run_capture(argv, &out, &err);
    free(out);
    free(err);
    if (code != 0) {
        unlink(tmp_path);
        return false;
    }
    /* Verify JPEG/PNG header before publishing */
    uint8_t magic[4] = { 0 };
    FILE *fp = fopen(tmp_path, "rb");
    size_t nr = fp ? fread(magic, 1, sizeof(magic), fp) : 0;
    if (fp) fclose(fp);
    bool valid = (nr >= 3 && magic[0] == 0xFFu && magic[1] == 0xD8u && magic[2] == 0xFFu) ||
                 (nr >= 4 && magic[0] == 0x89u && magic[1] == 'P' && magic[2] == 'N' && magic[3] == 'G');
    if (!valid) {
        unlink(tmp_path);
        return false;
    }
    if (rename(tmp_path, dst_path) != 0) {
        unlink(tmp_path);
        return false;
    }
    return true;
}

static size_t split_alnum_tokens(const char *s, char out[][32], size_t max_toks) {
    size_t n = 0;
    const char *p = s;
    while (p && *p && n < max_toks) {
        while (*p && !isalnum((unsigned char)*p)) p++;
        if (!*p) break;
        size_t len = 0;
        while (*p && isalnum((unsigned char)*p)) {
            if (len + 1 < 32) out[n][len++] = (char)tolower((unsigned char)*p);
            p++;
        }
        out[n][len] = '\0';
        if (len > 0) n++;
    }
    return n;
}

static bool token_eq_numeral(const char *a, const char *b) {
    if (strcmp(a, b) == 0) return true;
    static const char *const pairs[][2] = {
        { "1", "i" }, { "2", "ii" }, { "3", "iii" }, { "4", "iv" }, { "5", "v" },
        { "6", "vi" }, { "7", "vii" }, { "8", "viii" }, { "9", "ix" }, { "10", "x" }
    };
    for (size_t i = 0; i < 10; i++) {
        if ((strcmp(a, pairs[i][0]) == 0 && strcmp(b, pairs[i][1]) == 0) ||
            (strcmp(a, pairs[i][1]) == 0 && strcmp(b, pairs[i][0]) == 0)) {
            return true;
        }
    }
    return false;
}

static bool steam_title_matches(const char *wanted, const char *cand) {
    if (!wanted || !*wanted || !cand || !*cand) return false;
    char wt[16][32], ct[24][32];
    size_t wn = split_alnum_tokens(wanted, wt, 16);
    size_t cn = split_alnum_tokens(cand, ct, 24);
    if (wn == 0 || cn == 0) return false;

    /* Reject demos/soundtracks/DLCs unless explicitly requested */
    static const char *const extras[] = { "demo", "soundtrack", "ost", "dlc", "pack", "kit", "costume" };
    for (size_t e = 0; e < 7; e++) {
        bool in_c = false, in_w = false;
        for (size_t i = 0; i < cn; i++) if (strcmp(ct[i], extras[e]) == 0) in_c = true;
        for (size_t i = 0; i < wn; i++) if (strcmp(wt[i], extras[e]) == 0) in_w = true;
        if (in_c && !in_w) return false;
    }

    /* Every whole-word token of wanted must match a whole-word token of cand */
    for (size_t i = 0; i < wn; i++) {
        bool found = false;
        for (size_t j = 0; j < cn; j++) {
            if (token_eq_numeral(wt[i], ct[j])) { found = true; break; }
        }
        if (!found) return false;
    }
    return true;
}

static bool fetch_steam_capsule_url(uint64_t appid, char *out_url, size_t cap) {
    char api[512];
    snprintf(api, sizeof(api),
             "https://api.steampowered.com/IStoreBrowseService/GetItems/v1/"
             "?input_json=%%7B%%22ids%%22:%%5B%%7B%%22appid%%22:%llu%%7D%%5D,"
             "%%22context%%22:%%7B%%22language%%22:%%22english%%22,%%22country_code%%22:%%22US%%22%%7D,"
             "%%22data_request%%22:%%7B%%22include_assets%%22:true%%7D%%7D",
             (unsigned long long)appid);
    const char *argv[] = { "curl", "-fsSL", "--max-time", "6", api, NULL };
    char *body = NULL, *err = NULL;
    int code = run_capture(argv, &body, &err);
    free(err);
    bool ok = false;
    if (code == 0 && body && *body) {
        yyjson_doc *doc = yyjson_read(body, strlen(body), 0);
        if (doc) {
            yyjson_val *resp = yyjson_obj_get(yyjson_doc_get_root(doc), "response");
            yyjson_val *items = resp ? yyjson_obj_get(resp, "store_items") : NULL;
            yyjson_val *first = (items && yyjson_is_arr(items)) ? yyjson_arr_get_first(items) : NULL;
            yyjson_val *assets = first ? yyjson_obj_get(first, "assets") : NULL;
            const char *rel = assets ? json_str(assets, "library_capsule_2x") : NULL;
            if (!rel || !*rel) rel = assets ? json_str(assets, "library_capsule") : NULL;
            if (rel && *rel) {
                int w = snprintf(out_url, cap,
                                 "https://shared.fastly.steamstatic.com/store_item_assets/steam/apps/%llu/%s",
                                 (unsigned long long)appid, rel);
                ok = (w > 0 && (size_t)w < cap);
            }
            yyjson_doc_free(doc);
        }
    }
    free(body);
    return ok;
}

static void *cover_fetch_worker(void *arg) {
    cover_batch_job_t *job = (cover_batch_job_t *)arg;
    for (size_t i = 0; i < job->count; i++) {
        if (atomic_load(&job->app->shutting_down)) break;
        const cover_req_t *r = &job->reqs[i];
        char dst[PATH_MAX];
        int w = snprintf(dst, sizeof(dst), "%s/cover.jpg", r->game_dir);
        if (w <= 0 || (size_t)w >= sizeof(dst)) continue;
        if (access(dst, R_OK) == 0) continue;

        char q[512], surl[768];
        url_encode_simple(r->name, q, sizeof(q));
        snprintf(surl, sizeof(surl),
                 "https://store.steampowered.com/api/storesearch/?term=%s&l=english&cc=US", q);
        const char *argv[] = { "curl", "-fsSL", "--max-time", "6", surl, NULL };
        char *body = NULL, *err = NULL;
        int code = run_capture(argv, &body, &err);
        free(err);
        uint64_t appid = 0;
        if (code == 0 && body && *body) {
            yyjson_doc *doc = yyjson_read(body, strlen(body), 0);
            if (doc) {
                yyjson_val *items = yyjson_obj_get(yyjson_doc_get_root(doc), "items");
                if (items && yyjson_is_arr(items)) {
                    size_t idx, max;
                    yyjson_val *it;
                    yyjson_arr_foreach(items, idx, max, it) {
                        const char *iname = json_str(it, "name");
                        if (steam_title_matches(r->name, iname)) {
                            appid = json_u64(it, "id", 0);
                            if (appid > 0) break;
                        }
                    }
                }
                yyjson_doc_free(doc);
            }
        }
        free(body);
        if (appid == 0) continue;

        char u0[512] = { 0 };
        bool downloaded = false;
        if (fetch_steam_capsule_url(appid, u0, sizeof(u0))) {
            downloaded = curl_download_file(u0, dst);
        }
        if (!downloaded) {
            char u1[256], u2[256];
            snprintf(u1, sizeof(u1),
                     "https://shared.fastly.steamstatic.com/store_item_assets/steam/apps/%llu/library_600x900_2x.jpg",
                     (unsigned long long)appid);
            snprintf(u2, sizeof(u2),
                     "https://shared.fastly.steamstatic.com/store_item_assets/steam/apps/%llu/library_600x900.jpg",
                     (unsigned long long)appid);
            downloaded = curl_download_file(u1, dst) || curl_download_file(u2, dst);
        }
        if (downloaded) {
            char payload[PATH_MAX + 140];
            snprintf(payload, sizeof(payload), "%s\t%s", r->id, dst);
            gui_push_event(job->app, GUI_EV_COVER_READY, 0, false, payload);
        }
    }
    free(job);
    return NULL;
}

bool gui_apply_custom_cover(gui_app_t *app, const char *game_id, const char *src_path,
                            char *err_buf, size_t err_cap) {
    if (!app || !game_id || !*game_id || !src_path || !*src_path) {
        copy_str(err_buf, err_cap, "Ruta de carátula inválida");
        return false;
    }

    gui_catalog_item_t *target = NULL;
    for (size_t i = 0; i < app->catalog.count; i++) {
        if (strcmp(app->catalog.items[i].id, game_id) == 0) {
            target = &app->catalog.items[i];
            break;
        }
    }
    if (!target) {
        copy_str(err_buf, err_cap, "Juego no encontrado en el catálogo");
        return false;
    }

    FILE *sf = fopen(src_path, "rb");
    if (!sf) {
        copy_str(err_buf, err_cap, "No se pudo abrir la imagen seleccionada");
        return false;
    }
    uint8_t magic[8] = { 0 };
    size_t nr = fread(magic, 1, sizeof(magic), sf);
    bool is_png = (nr >= 8 && memcmp(magic, "\x89PNG\r\n\x1a\n", 8) == 0);
    bool is_jpg = (nr >= 3 && magic[0] == 0xFFu && magic[1] == 0xD8u && magic[2] == 0xFFu);
    if (!is_png && !is_jpg) {
        fclose(sf);
        copy_str(err_buf, err_cap, "Usa una imagen PNG o JPG válida");
        return false;
    }

    char dst_path[PATH_MAX];
    char other_path[PATH_MAX];
    if (target->game_dir[0] && access(target->game_dir, W_OK) == 0) {
        snprintf(dst_path, sizeof(dst_path), "%s/%s", target->game_dir, is_png ? "cover.png" : "cover.jpg");
        snprintf(other_path, sizeof(other_path), "%s/%s", target->game_dir, is_png ? "cover.jpg" : "cover.png");

        char tmp_path[PATH_MAX + 16];
        snprintf(tmp_path, sizeof(tmp_path), "%s.tmp", dst_path);
        FILE *df = fopen(tmp_path, "wb");
        if (!df) {
            fclose(sf);
            copy_str(err_buf, err_cap, "No se pudo guardar la carátula en disco");
            return false;
        }
        bool w_ok = (fwrite(magic, 1, nr, df) == nr);
        uint8_t buf[16384];
        size_t chunk;
        while (w_ok && (chunk = fread(buf, 1, sizeof(buf), sf)) > 0) {
            if (fwrite(buf, 1, chunk, df) != chunk) w_ok = false;
        }
        fclose(sf);
        if (fclose(df) != 0) w_ok = false;
        if (!w_ok || rename(tmp_path, dst_path) != 0) {
            unlink(tmp_path);
            copy_str(err_buf, err_cap, "Error escribiendo la carátula");
            return false;
        }
        unlink(other_path);
    } else {
        fclose(sf);
        copy_str(dst_path, sizeof(dst_path), src_path);
    }

    if (!load_image_into_slot(&target->cover_surf, dst_path)) {
        target->cover_valid = false;
        copy_str(err_buf, err_cap, "No se pudo decodificar la imagen seleccionada");
        return false;
    }
    copy_str(target->cover, sizeof(target->cover), dst_path);
    target->cover_valid = true;
    return true;
}

void gui_start_cover_fetch(gui_app_t *app) {
    if (!app) return;
    const char *dis = getenv("SMG_NO_WEB_COVER");
    if (dis && strcmp(dis, "1") == 0) return;

    cover_batch_job_t *job = (cover_batch_job_t *)calloc(1, sizeof(*job));
    if (!job) return;
    job->app = app;
    for (size_t i = 0; i < app->catalog.count && job->count < SMG_GUI_MAX_CATALOG; i++) {
        const gui_catalog_item_t *g = &app->catalog.items[i];
        if (g->cover_valid || g->cover[0] != '\0' || g->game_dir[0] == '\0' || !g->name[0]) continue;
        if (access(g->game_dir, W_OK) != 0) continue;
        copy_str(job->reqs[job->count].id, sizeof(job->reqs[0].id), g->id);
        copy_str(job->reqs[job->count].name, sizeof(job->reqs[0].name), g->name);
        copy_str(job->reqs[job->count].game_dir, sizeof(job->reqs[0].game_dir), g->game_dir);
        job->count++;
    }
    if (job->count == 0) {
        free(job);
        return;
    }
    spawn_detached_thread(cover_fetch_worker, job);
}

/* ---------- Worker: delete game (smg prefix remove) ---------- */

typedef struct delete_job {
    gui_app_t *app;
    char smg_bin[1024];
    char game_id[128];
    bool delete_files;
} delete_job_t;

static void *delete_game_worker(void *arg) {
    delete_job_t *job = (delete_job_t *)arg;
    const char *argv[8];
    int ac = 0;
    argv[ac++] = job->smg_bin;
    argv[ac++] = "prefix";
    argv[ac++] = "remove";
    argv[ac++] = job->game_id;
    argv[ac++] = "--force";
    if (job->delete_files) argv[ac++] = "--delete-files";
    argv[ac] = NULL;

    char *out = NULL, *err = NULL;
    int code = run_capture(argv, &out, &err);
    trim_trailing_ws(err);
    gui_push_event(job->app, GUI_EV_GAME_DELETED, code, job->delete_files,
                   (code == 0) ? NULL : ((err && *err) ? err : "No se pudo eliminar el juego"));
    free(out);
    free(err);
    free(job);
    return NULL;
}

void gui_start_game_delete(gui_app_t *app, const char *game_id, bool delete_files) {
    if (!app || !game_id || !*game_id || app->catalog.deleting) return;
    app->catalog.deleting = true;
    delete_job_t *job = (delete_job_t *)calloc(1, sizeof(*job));
    if (!job) {
        app->catalog.deleting = false;
        return;
    }
    job->app = app;
    copy_str(job->smg_bin, sizeof(job->smg_bin), app->smg_bin);
    copy_str(job->game_id, sizeof(job->game_id), game_id);
    job->delete_files = delete_files;
    spawn_detached_thread(delete_game_worker, job);
}

typedef struct library_set_job {
    gui_app_t *app;
    char smg_bin[1024];
    char dir[1024];
} library_set_job_t;

static void *library_set_worker(void *arg) {
    library_set_job_t *job = (library_set_job_t *)arg;
    const char *argv[] = { job->smg_bin, "library", "set", job->dir, NULL };
    char *out = NULL, *err = NULL;
    int code = run_capture(argv, &out, &err);
    trim_trailing_ws(err);
    gui_push_event(job->app, GUI_EV_LIBRARY_SAVED, code, false,
                   (code == 0) ? job->dir : ((err && *err) ? err : "No se pudo guardar la biblioteca"));
    free(out);
    free(err);
    free(job);
    return NULL;
}

void gui_start_library_set(gui_app_t *app, const char *dir_path) {
    if (!app || !dir_path || !*dir_path) return;
    app->catalog.saving_library = true;
    library_set_job_t *job = (library_set_job_t *)calloc(1, sizeof(*job));
    if (!job) {
        app->catalog.saving_library = false;
        return;
    }
    job->app = app;
    copy_str(job->smg_bin, sizeof(job->smg_bin), app->smg_bin);
    copy_str(job->dir, sizeof(job->dir), dir_path);
    spawn_detached_thread(library_set_worker, job);
}

void gui_return_to_catalog(gui_app_t *app, bool refresh) {
    if (!app) return;
    app->catalog_mode = true;
    app->settings_mode = false;
    app->screen = SCREEN_CATALOG;
    app->catalog.scroll.scroll_y = 0.0f;
    if (refresh || !app->catalog.loaded) {
        gui_start_catalog_load(app);
    }
}

void gui_send_install_to_background(gui_app_t *app) {
    if (!app) return;
    app->catalog_mode = true;
    app->settings_mode = false;
    app->screen = SCREEN_CATALOG;
    if (!app->catalog.loaded && !app->catalog.loading) {
        gui_start_catalog_load(app);
    }
}

void gui_open_active_install(gui_app_t *app) {
    if (!app || !app->inst.active) return;
    app->settings_mode = false;
    gui_refresh_icon(app, app->inst.icon);
    app->scroll.scroll_y = 0.0f;
    app->screen = SCREEN_INSTALLING;
}

static bool str_ends_ci(const char *s, const char *suf) {
    if (!s || !suf) return false;
    size_t sl = strlen(s), fl = strlen(suf);
    if (fl > sl) return false;
    for (size_t i = 0; i < fl; i++) {
        if (tolower((unsigned char)s[sl - fl + i]) != tolower((unsigned char)suf[i])) return false;
    }
    return true;
}

static bool str_contains_ci(const char *hay, const char *needle) {
    if (!hay || !needle || !*needle) return false;
    size_t nl = strlen(needle);
    for (const char *p = hay; *p; p++) {
        size_t i = 0;
        while (i < nl && p[i] &&
               tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i])) {
            i++;
        }
        if (i == nl) return true;
    }
    return false;
}

bool gui_resolve_dropped_setup(const char *path, char *out_setup, size_t cap) {
    if (!path || !*path || !out_setup || cap == 0) return false;
    out_setup[0] = '\0';
    struct stat st;
    if (stat(path, &st) != 0) return false;

    if (S_ISREG(st.st_mode)) {
        if (str_ends_ci(path, ".exe")) {
            copy_str(out_setup, cap, path);
            return true;
        }
        return false;
    }
    if (!S_ISDIR(st.st_mode)) return false;

    DIR *d = opendir(path);
    if (!d) return false;

    char exact_setup[PATH_MAX] = { 0 };
    char hint_exe[PATH_MAX] = { 0 };
    char only_exe[PATH_MAX] = { 0 };
    size_t exe_count = 0;

    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        if (!str_ends_ci(de->d_name, ".exe")) continue;
        char full[PATH_MAX];
        int w = snprintf(full, sizeof(full), "%s/%s", path, de->d_name);
        if (w <= 0 || (size_t)w >= sizeof(full)) continue;
        struct stat fst;
        if (stat(full, &fst) != 0 || !S_ISREG(fst.st_mode)) continue;

        exe_count++;
        if (strcasecmp(de->d_name, "setup.exe") == 0) {
            copy_str(exact_setup, sizeof(exact_setup), full);
            break;
        }
        if (!hint_exe[0] &&
            (str_contains_ci(de->d_name, "setup") || str_contains_ci(de->d_name, "install"))) {
            copy_str(hint_exe, sizeof(hint_exe), full);
        }
        if (exe_count == 1) {
            copy_str(only_exe, sizeof(only_exe), full);
        }
    }
    closedir(d);

    if (exact_setup[0]) {
        copy_str(out_setup, cap, exact_setup);
        return true;
    }
    if (hint_exe[0]) {
        copy_str(out_setup, cap, hint_exe);
        return true;
    }
    if (exe_count == 1 && only_exe[0]) {
        copy_str(out_setup, cap, only_exe);
        return true;
    }
    return false;
}

void gui_on_file_drop(gpui_window_t *win, const char *const *paths, size_t count, void *user_data) {
    gui_app_t *app = (gui_app_t *)user_data;
    if (!app || !paths || count == 0) return;
    if (app->screen == SCREEN_INSTALLING || app->screen == SCREEN_LOADING) return;
    if (app->inst.active) {
        if (win) {
            gpui_kit_toast_push(win, "Ya hay una instalación en curso en segundo plano",
                                GPUI_VARIANT_OUTLINE, 4000);
        }
        return;
    }

    char resolved[1024];
    for (size_t i = 0; i < count; i++) {
        if (gui_resolve_dropped_setup(paths[i], resolved, sizeof(resolved))) {
            app->catalog.drop_error[0] = '\0';
            gui_start_plan(app, resolved);
            return;
        }
    }
    copy_str(app->catalog.drop_error, sizeof(app->catalog.drop_error),
             "Suelta un archivo setup.exe o una carpeta que contenga un instalador.");
    if (win) {
        gpui_kit_toast_push(win, app->catalog.drop_error, GPUI_VARIANT_DANGER, 4500);
    }
}

/* ---------- Worker: smg plan ---------- */

typedef struct plan_job {
    gui_app_t *app;
    char smg_bin[1024];
    char setup[1024];
} plan_job_t;

static void *plan_worker(void *arg) {
    plan_job_t *job = (plan_job_t *)arg;
    const char *argv[] = { job->smg_bin, "plan", job->setup, NULL };
    char *out = NULL, *err = NULL;
    int code = run_capture(argv, &out, &err);
    if (code == 0 && out && *out) {
        gui_push_event(job->app, GUI_EV_PLAN_OK, 0, false, out);
    } else {
        trim_trailing_ws(err);
        gui_push_event(job->app, GUI_EV_PLAN_ERR, code, false,
                       (err && *err) ? err : "Error ejecutando smg plan");
    }
    free(out);
    free(err);
    free(job);
    return NULL;
}

void gui_start_plan(gui_app_t *app, const char *setup_path) {
    if (!app || !setup_path || !*setup_path) return;
    if (app->inst.active) {
        if (app->win) {
            gpui_kit_toast_push(app->win, "Ya hay una instalación en curso en segundo plano",
                                GPUI_VARIANT_OUTLINE, 4000);
        }
        return;
    }
    app->screen = SCREEN_LOADING;
    app->worker_busy = true;
    copy_str(app->plan.setup, sizeof(app->plan.setup), setup_path);

    plan_job_t *job = (plan_job_t *)calloc(1, sizeof(*job));
    if (!job) return;
    job->app = app;
    copy_str(job->smg_bin, sizeof(job->smg_bin), app->smg_bin);
    copy_str(job->setup, sizeof(job->setup), setup_path);
    spawn_detached_thread(plan_worker, job);
}

/* ---------- Worker: smg settings load ---------- */

typedef struct settings_load_job {
    gui_app_t *app;
    char smg_bin[1024];
    char game_id[128];
} settings_load_job_t;

static void *settings_load_worker(void *arg) {
    settings_load_job_t *job = (settings_load_job_t *)arg;
    const char *argv[] = { job->smg_bin, "settings", job->game_id, "--json", NULL };
    char *out = NULL, *err = NULL;
    int code = run_capture(argv, &out, &err);
    if (code == 0 && out && *out) {
        gui_push_event(job->app, GUI_EV_SETTINGS_OK, 0, false, out);
    } else {
        trim_trailing_ws(err);
        gui_push_event(job->app, GUI_EV_SETTINGS_ERR, code, false,
                       (err && *err) ? err : "No se pudieron cargar los ajustes del juego");
    }
    free(out);
    free(err);
    free(job);
    return NULL;
}

void gui_start_settings_load(gui_app_t *app, const char *game_id) {
    if (!app || !game_id || !*game_id) return;
    app->screen = SCREEN_LOADING;
    app->worker_busy = true;
    copy_str(app->settings.id, sizeof(app->settings.id), game_id);

    settings_load_job_t *job = (settings_load_job_t *)calloc(1, sizeof(*job));
    if (!job) return;
    job->app = app;
    copy_str(job->smg_bin, sizeof(job->smg_bin), app->smg_bin);
    copy_str(job->game_id, sizeof(job->game_id), game_id);
    spawn_detached_thread(settings_load_worker, job);
}

/* ---------- Worker: smg settings save ---------- */

typedef struct settings_save_job {
    gui_app_t *app;
    char smg_bin[1024];
    char game_id[128];
    char fps_str[16];
    const char *vsync_str;
    const char *hud_str;
    const char *fsr_str;
    const char *gm_str;
    const char *net_str;
    bool launch_after;
} settings_save_job_t;

static void *settings_save_worker(void *arg) {
    settings_save_job_t *job = (settings_save_job_t *)arg;
    const char *argv[] = {
        job->smg_bin, "settings", job->game_id,
        "--fps-limit", job->fps_str,
        "--vsync", job->vsync_str,
        "--hud", job->hud_str,
        "--fsr", job->fsr_str,
        "--gamemode", job->gm_str,
        "--network", job->net_str,
        "--json",
        NULL
    };
    char *out = NULL, *err = NULL;
    int code = run_capture(argv, &out, &err);
    trim_trailing_ws(err);
    gui_push_event(job->app, GUI_EV_SETTINGS_SAVED, code, job->launch_after,
                   (code == 0) ? NULL : ((err && *err) ? err : "No se pudieron guardar los ajustes"));
    free(out);
    free(err);
    free(job);
    return NULL;
}

void gui_start_settings_save(gui_app_t *app, bool launch_after) {
    if (!app || app->settings.saving || !app->settings.id[0]) return;
    app->settings.saving = true;
    app->settings.launch_after_save = launch_after;
    app->settings.status[0] = '\0';

    static const unsigned k_fps_vals[5] = { 0, 30, 60, 120, 144 };
    static const char *const k_vsync_vals[3] = { "auto", "on", "off" };
    uint32_t fi = app->settings.fps_idx < 5 ? app->settings.fps_idx : 0;
    uint32_t vi = app->settings.vsync_idx < 3 ? app->settings.vsync_idx : 0;

    settings_save_job_t *job = (settings_save_job_t *)calloc(1, sizeof(*job));
    if (!job) {
        app->settings.saving = false;
        return;
    }
    job->app = app;
    copy_str(job->smg_bin, sizeof(job->smg_bin), app->smg_bin);
    copy_str(job->game_id, sizeof(job->game_id), app->settings.id);
    snprintf(job->fps_str, sizeof(job->fps_str), "%u", k_fps_vals[fi]);
    job->vsync_str = k_vsync_vals[vi];
    job->hud_str = app->settings.hud ? "on" : "off";
    job->fsr_str = app->settings.fsr ? "on" : "off";
    job->gm_str = app->settings.gamemode ? "on" : "off";
    job->net_str = app->settings.offline ? "off" : "on";
    job->launch_after = launch_after;
    spawn_detached_thread(settings_save_worker, job);
}

/* ---------- Worker: smg install / prerequisites (streaming NDJSON) ---------- */

typedef struct install_job {
    gui_app_t *app;
    char *argv[24];
    int argc;
} install_job_t;

static void install_job_free(install_job_t *job) {
    if (!job) return;
    for (int i = 0; i < job->argc; i++) free(job->argv[i]);
    free(job);
}

static void *install_worker(void *arg) {
    install_job_t *job = (install_job_t *)arg;
    gui_app_t *app = job->app;

    int out_p[2] = { -1, -1 };
    int err_p[2] = { -1, -1 };
    if (pipe2(out_p, O_CLOEXEC) != 0) {
        gui_push_event(app, GUI_EV_INSTALL_EXIT, 1, false, "No se pudo crear pipe de salida");
        install_job_free(job);
        return NULL;
    }
    if (pipe2(err_p, O_CLOEXEC) != 0) {
        close(out_p[0]); close(out_p[1]);
        gui_push_event(app, GUI_EV_INSTALL_EXIT, 1, false, "No se pudo crear pipe de error");
        install_job_free(job);
        return NULL;
    }

    pid_t pid = fork();
    if (pid < 0) {
        close(out_p[0]); close(out_p[1]);
        close(err_p[0]); close(err_p[1]);
        gui_push_event(app, GUI_EV_INSTALL_EXIT, 1, false, "No se pudo lanzar el proceso smg");
        install_job_free(job);
        return NULL;
    }
    if (pid == 0) {
        setpgid(0, 0);
        dup2(out_p[1], STDOUT_FILENO);
        dup2(err_p[1], STDERR_FILENO);
        close(out_p[0]); close(out_p[1]);
        close(err_p[0]); close(err_p[1]);
        execvp(job->argv[0], job->argv);
        _exit(127);
    }
    close(out_p[1]);
    close(err_p[1]);

    pthread_mutex_lock(&app->mu);
    app->child_pid = pid;
    pthread_mutex_unlock(&app->mu);

    FILE *fp = fdopen(out_p[0], "r");
    if (fp) {
        char *line = NULL;
        size_t cap = 0;
        ssize_t n;
        while ((n = getline(&line, &cap, fp)) > 0) {
            while (n > 0 && (line[n - 1] == '\n' || line[n - 1] == '\r')) line[--n] = '\0';
            if (n > 0 && line[0] == '{') {
                gui_push_event(app, GUI_EV_INSTALL_LINE, 0, false, line);
            }
        }
        free(line);
        fclose(fp);
    } else {
        close(out_p[0]);
    }

    char err_buf[1024];
    size_t elen = 0;
    ssize_t rn;
    while (elen + 1 < sizeof(err_buf) &&
           (rn = read(err_p[0], err_buf + elen, sizeof(err_buf) - 1 - elen)) > 0) {
        elen += (size_t)rn;
    }
    err_buf[elen] = '\0';
    close(err_p[0]);
    trim_trailing_ws(err_buf);

    int st = 0;
    waitpid(pid, &st, 0);
    int code = WIFEXITED(st) ? WEXITSTATUS(st) : 128 + (WIFSIGNALED(st) ? WTERMSIG(st) : 0);

    pthread_mutex_lock(&app->mu);
    if (app->child_pid == pid) app->child_pid = -1;
    pthread_mutex_unlock(&app->mu);

    gui_push_event(app, GUI_EV_INSTALL_EXIT, code, false, err_buf);
    install_job_free(job);
    return NULL;
}

static void job_push_arg(install_job_t *job, const char *s) {
    if (job->argc < 23) {
        job->argv[job->argc++] = dup_str(s);
    }
}

void gui_start_install(gui_app_t *app, bool accept_risk, bool packages_only) {
    if (!app || app->inst.active) return;
    memset(&app->inst, 0, sizeof(app->inst));
    app->inst.active = true;
    app->inst.packages_only = packages_only;
    app->inst.accept_risk = accept_risk;
    const char *gid_src = packages_only
        ? (app->settings.id[0] ? app->settings.id : app->plan.id)
        : app->plan.id;
    const char *gnm_src = packages_only
        ? (app->settings.name[0] ? app->settings.name : app->plan.name)
        : (app->plan.name[0] ? app->plan.name : app->settings.name);
    const char *gico_src = packages_only
        ? (app->settings.icon[0] ? app->settings.icon : app->plan.icon)
        : app->plan.icon;
    copy_str(app->inst.game_id, sizeof(app->inst.game_id), gid_src);
    copy_str(app->inst.game_name, sizeof(app->inst.game_name), (gnm_src && *gnm_src) ? gnm_src : gid_src);
    copy_str(app->inst.icon, sizeof(app->inst.icon), gico_src);
    app->inst.step = packages_only ? 5 : 1;
    app->inst.total = 6;
    app->inst.percent = -1.0f;
    app->inst.start_sec = gui_now_sec();
    copy_str(app->inst.headline, sizeof(app->inst.headline),
             packages_only ? "Comprobando paquetes del juego…" : "Iniciando instalación…");

    app->cancel_requested = false;
    app->worker_busy = true;
    app->scroll.scroll_y = 0.0f;
    app->screen = SCREEN_INSTALLING;

    install_job_t *job = (install_job_t *)calloc(1, sizeof(*job));
    if (!job) return;
    job->app = app;

    job_push_arg(job, app->smg_bin);
    if (packages_only) {
        const char *gid = app->settings.id[0] ? app->settings.id : app->plan.id;
        job_push_arg(job, "prerequisites");
        job_push_arg(job, gid);
        job_push_arg(job, "--progress-json");
    } else {
        job_push_arg(job, "install");
        job_push_arg(job, app->plan.setup);
        if (app->plan.dest[0] != '\0') {
            job_push_arg(job, "--dir");
            job_push_arg(job, app->plan.dest);
        }
        job_push_arg(job, "--progress-json");
        if (!app->plan.create_shortcut) {
            job_push_arg(job, "--no-shortcut");
        }
        if (accept_risk) {
            job_push_arg(job, "--accept-risk");
        }
        if (app->use_current_display) {
            job_push_arg(job, "--use-current-display");
        }
        if (app->plan.component_count > 0) {
            char comp_buf[2048];
            size_t pos = 0;
            comp_buf[0] = '\0';
            for (size_t i = 0; i < app->plan.component_count; i++) {
                if (!app->plan.components[i].selected || app->plan.components[i].redist) continue;
                const char *nm = app->plan.components[i].name;
                size_t nlen = strlen(nm);
                if (pos + nlen + 2 < sizeof(comp_buf)) {
                    if (pos > 0) comp_buf[pos++] = ',';
                    memcpy(comp_buf + pos, nm, nlen);
                    pos += nlen;
                    comp_buf[pos] = '\0';
                }
            }
            if (pos > 0) {
                job_push_arg(job, "--components");
                job_push_arg(job, comp_buf);
            }
        }
    }
    job->argv[job->argc] = NULL;
    spawn_detached_thread(install_worker, job);
}

void gui_cancel_install(gui_app_t *app) {
    if (!app) return;
    pthread_mutex_lock(&app->mu);
    pid_t pid = app->child_pid;
    app->cancel_requested = true;
    pthread_mutex_unlock(&app->mu);
    if (pid > 1) {
        kill(-pid, SIGTERM);
        kill(pid, SIGTERM);
    }
}

/* ---------- File & Folder Pickers (zenity / kdialog fallback) ---------- */

typedef struct pick_job {
    gui_app_t *app;
    bool directory;
    bool image_file;
    gui_event_kind_t event_kind;
    char game_id[128];
    char title[128];
    char initial[1024];
} pick_job_t;

static void *pick_worker(void *arg) {
    pick_job_t *job = (pick_job_t *)arg;
    char *out = NULL, *err = NULL;
    int code = -1;
    char title_arg[160];
    snprintf(title_arg, sizeof(title_arg), "--title=%s",
             job->title[0] ? job->title : (job->directory ? "Elegir carpeta" : "Elegir archivo"));
    if (job->directory) {
        const char *argv[] = {
            "zenity", "--file-selection", "--directory",
            title_arg, NULL
        };
        code = run_capture(argv, &out, &err);
        if (code == 127) {
            free(out); free(err); out = NULL; err = NULL;
            const char *kargv[] = {
                "kdialog", "--getexistingdirectory",
                job->initial[0] ? job->initial : ".", "--title",
                job->title[0] ? job->title : "Elegir carpeta", NULL
            };
            code = run_capture(kargv, &out, &err);
        }
    } else if (job->image_file) {
        const char *argv[] = {
            "zenity", "--file-selection",
            title_arg,
            "--file-filter=Imágenes (*.png *.jpg *.jpeg) | *.png *.PNG *.jpg *.JPG *.jpeg *.JPEG",
            "--file-filter=Todos los archivos | *",
            NULL
        };
        code = run_capture(argv, &out, &err);
        if (code == 127) {
            free(out); free(err); out = NULL; err = NULL;
            const char *kargv[] = {
                "kdialog", "--getopenfilename", ".",
                "*.png *.PNG *.jpg *.JPG *.jpeg *.JPEG | Imágenes (*.png *.jpg)",
                "--title", job->title[0] ? job->title : "Elegir carátula del juego", NULL
            };
            code = run_capture(kargv, &out, &err);
        }
    } else {
        const char *argv[] = {
            "zenity", "--file-selection",
            title_arg,
            "--file-filter=Instaladores (*.exe) | *.exe *.EXE",
            "--file-filter=Todos los archivos | *",
            NULL
        };
        code = run_capture(argv, &out, &err);
        if (code == 127) {
            free(out); free(err); out = NULL; err = NULL;
            const char *kargv[] = {
                "kdialog", "--getopenfilename", ".", "*.exe *.EXE | Instaladores (*.exe)",
                "--title", job->title[0] ? job->title : "Elegir instalador (setup.exe)", NULL
            };
            code = run_capture(kargv, &out, &err);
        }
    }
    if (code == 0 && out) {
        trim_trailing_ws(out);
        if (*out) {
            if (job->event_kind == GUI_EV_PICK_COVER && job->game_id[0]) {
                char payload[PATH_MAX + 140];
                snprintf(payload, sizeof(payload), "%s\t%s", job->game_id, out);
                gui_push_event(job->app, GUI_EV_PICK_COVER, 0, false, payload);
            } else {
                gui_push_event(job->app, job->event_kind, 0, false, out);
            }
        }
    }
    free(out);
    free(err);
    free(job);
    return NULL;
}

void gui_start_pick_cover(gui_app_t *app, const char *game_id) {
    if (!app || !game_id || !*game_id) return;
    pick_job_t *job = (pick_job_t *)calloc(1, sizeof(*job));
    if (!job) return;
    job->app = app;
    job->image_file = true;
    job->event_kind = GUI_EV_PICK_COVER;
    copy_str(job->game_id, sizeof(job->game_id), game_id);
    copy_str(job->title, sizeof(job->title), "Elegir carátula del juego");
    spawn_detached_thread(pick_worker, job);
}

void gui_start_pick_setup(gui_app_t *app) {
    if (!app) return;
    pick_job_t *job = (pick_job_t *)calloc(1, sizeof(*job));
    if (!job) return;
    job->app = app;
    job->directory = false;
    job->event_kind = GUI_EV_PICK_SETUP;
    copy_str(job->title, sizeof(job->title), "Elegir instalador (setup.exe)");
    spawn_detached_thread(pick_worker, job);
}

void gui_start_pick_folder(gui_app_t *app) {
    if (!app) return;
    pick_job_t *job = (pick_job_t *)calloc(1, sizeof(*job));
    if (!job) return;
    job->app = app;
    job->directory = true;
    job->event_kind = GUI_EV_PICK_FOLDER;
    copy_str(job->title, sizeof(job->title), "Elegir carpeta de instalación");
    copy_str(job->initial, sizeof(job->initial), app->plan.dest);
    spawn_detached_thread(pick_worker, job);
}

void gui_start_pick_library(gui_app_t *app) {
    if (!app) return;
    pick_job_t *job = (pick_job_t *)calloc(1, sizeof(*job));
    if (!job) return;
    job->app = app;
    job->directory = true;
    job->event_kind = GUI_EV_PICK_LIBRARY;
    copy_str(job->title, sizeof(job->title), "Elegir carpeta de instalación por defecto");
    copy_str(job->initial, sizeof(job->initial), app->catalog.library);
    spawn_detached_thread(pick_worker, job);
}

/* ---------- Detached game launch & folder open ---------- */

static void spawn_detached_exec(const char *const *argv) {
    pid_t pid = fork();
    if (pid == 0) {
        setsid();
        pid_t pid2 = fork();
        if (pid2 == 0) {
            int null_fd = open("/dev/null", O_RDWR);
            if (null_fd >= 0) {
                dup2(null_fd, STDIN_FILENO);
                dup2(null_fd, STDOUT_FILENO);
                dup2(null_fd, STDERR_FILENO);
                if (null_fd > 2) close(null_fd);
            }
            execvp(argv[0], (char *const *)argv);
            _exit(127);
        }
        _exit(0);
    } else if (pid > 0) {
        int st = 0;
        waitpid(pid, &st, 0);
    }
}

void gui_launch_game(gui_app_t *app, const char *game_id) {
    if (!app || !game_id || !*game_id) return;
    const char *argv[] = { app->smg_bin, "run", game_id, NULL };
    spawn_detached_exec(argv);
    app->close_requested = true;
    if (app->win) gpui_window_close(app->win);
}

void gui_launch_game_keep_open(gui_app_t *app, const char *game_id, const char *game_name) {
    if (!app || !game_id || !*game_id) return;
    const char *argv[] = { app->smg_bin, "run", game_id, NULL };
    spawn_detached_exec(argv);
    if (app->win) {
        char msg[300];
        snprintf(msg, sizeof(msg), "Lanzando %s…", (game_name && *game_name) ? game_name : game_id);
        gpui_kit_toast_push(app->win, msg, GPUI_VARIANT_PRIMARY, 3500);
    }
}

void gui_open_folder(const char *path) {
    if (!path || !*path) return;
    const char *argv[] = { "xdg-open", path, NULL };
    spawn_detached_exec(argv);
}
