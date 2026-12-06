/* SPDX-License-Identifier: GPL-3.0-only */
#include "gui_state.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <math.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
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

void gui_app_init(gui_app_t *app, gpui_window_t *win, bool use_current_display) {
    memset(app, 0, sizeof(*app));
    app->win = win;
    app->use_current_display = use_current_display;
    app->screen = SCREEN_CHOOSE;
    app->plan.create_shortcut = true;
    app->inst.total = 6;
    app->inst.percent = -1.0f;
    app->child_pid = -1;
    atomic_init(&app->shutting_down, false);
    pthread_mutex_init(&app->mu, NULL);
    gui_discover_smg_bin(app->smg_bin, sizeof(app->smg_bin));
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

void gui_refresh_icon(gui_app_t *app, const char *icon_path) {
    if (!app) return;
    if (!icon_path || !*icon_path) {
        app->icon_valid = false;
        app->icon_loaded[0] = '\0';
        return;
    }
    if (strcmp(app->icon_loaded, icon_path) == 0 && app->icon_valid) return;
    copy_str(app->icon_loaded, sizeof(app->icon_loaded), icon_path);
    app->icon_valid = false;
    if (access(icon_path, R_OK) != 0) return;
    if (!app->icon_surf) {
        app->icon_surf = gpui_surface_create();
        if (!app->icon_surf) return;
    }
    if (gpui_surface_upload_png_file(app->icon_surf, icon_path)) {
        app->icon_valid = true;
    }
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
        copy_str(d.id, sizeof(d.id), (id && *id) ? id : app->plan.id);
        copy_str(d.name, sizeof(d.name),
                 app->plan.name[0] ? app->plan.name : (app->settings.name[0] ? app->settings.name : d.id));
        copy_str(d.dest, sizeof(d.dest), (dest && *dest) ? dest : app->plan.dest);
        copy_str(d.icon, sizeof(d.icon), (icon && *icon) ? icon : app->plan.icon);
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

        app->done = d;
        gui_refresh_icon(app, app->done.icon);
        app->screen = SCREEN_DONE;
    } else if (strcmp(ev, "error") == 0) {
        int code = (int)json_u64(root, "code", 1);
        const char *msg = json_str(root, "message");
        app->error_code = code;
        copy_str(app->error_msg, sizeof(app->error_msg), (msg && *msg) ? msg : "Error desconocido");
        if (code == 51) {
            app->screen = SCREEN_RED;
        } else {
            app->screen = SCREEN_FAILED;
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
            case GUI_EV_INSTALL_EXIT:
                app->worker_busy = false;
                if (app->cancel_requested) {
                    app->cancel_requested = false;
                    if (app->plan.setup[0] != '\0') {
                        app->screen = SCREEN_PREPARE;
                    } else if (app->settings.id[0] != '\0') {
                        app->screen = SCREEN_SETTINGS;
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
                }
                break;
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
    if (!app) return;
    memset(&app->inst, 0, sizeof(app->inst));
    app->inst.packages_only = packages_only;
    app->inst.accept_risk = accept_risk;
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

/* ---------- File & Folder Pickers (zenity) ---------- */

typedef struct pick_job {
    gui_app_t *app;
    bool directory;
    char initial[1024];
} pick_job_t;

static void *pick_worker(void *arg) {
    pick_job_t *job = (pick_job_t *)arg;
    char *out = NULL, *err = NULL;
    int code = -1;
    if (job->directory) {
        const char *argv[] = {
            "zenity", "--file-selection", "--directory",
            "--title=Elegir carpeta de instalación", NULL
        };
        code = run_capture(argv, &out, &err);
    } else {
        const char *argv[] = {
            "zenity", "--file-selection",
            "--title=Elegir instalador (setup.exe)",
            "--file-filter=Instaladores (*.exe) | *.exe *.EXE",
            "--file-filter=Todos los archivos | *",
            NULL
        };
        code = run_capture(argv, &out, &err);
    }
    if (code == 0 && out) {
        trim_trailing_ws(out);
        if (*out) {
            gui_push_event(job->app,
                           job->directory ? GUI_EV_PICK_FOLDER : GUI_EV_PICK_SETUP,
                           0, false, out);
        }
    }
    free(out);
    free(err);
    free(job);
    return NULL;
}

void gui_start_pick_setup(gui_app_t *app) {
    if (!app) return;
    pick_job_t *job = (pick_job_t *)calloc(1, sizeof(*job));
    if (!job) return;
    job->app = app;
    job->directory = false;
    spawn_detached_thread(pick_worker, job);
}

void gui_start_pick_folder(gui_app_t *app) {
    if (!app) return;
    pick_job_t *job = (pick_job_t *)calloc(1, sizeof(*job));
    if (!job) return;
    job->app = app;
    job->directory = true;
    copy_str(job->initial, sizeof(job->initial), app->plan.dest);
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

void gui_open_folder(const char *path) {
    if (!path || !*path) return;
    const char *argv[] = { "xdg-open", path, NULL };
    spawn_detached_exec(argv);
}
