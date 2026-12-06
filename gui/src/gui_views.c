/* SPDX-License-Identifier: GPL-3.0-only */
#include "gui_views.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>

/* Exact secure-my-games light palette */
#define SMG_BG            0xFBFBFAu
#define SMG_SURFACE       0xFFFFFFu
#define SMG_BORDER        0xE7E7E5u
#define SMG_BORDER_STRONG 0xD4D4D2u
#define SMG_TEXT          0x1B1B1Au
#define SMG_TEXT_2        0x5C5C59u
#define SMG_TEXT_3        0x8F8F8Bu
#define SMG_INV_BG        0x1B1B1Au
#define SMG_INV_FG        0xFBFBFAu
#define SMG_ACCENT        0x2F6BD0u
#define SMG_OK_BG         0xDFF6E2u
#define SMG_OK_FG         0x337344u
#define SMG_BAD_BG        0xFFE7E4u
#define SMG_BAD_FG        0xA34945u
#define SMG_WARN_BG       0xFFF3DDu
#define SMG_WARN_FG       0x8A5A0Bu

static inline gpui_rgba_t hex_col(uint32_t rgb) {
    return gpui_rgba_from_hex(rgb, 1.0f);
}

static const char *arena_str(gpui_window_t *win, const char *s) {
    if (!s) return "";
    return gpui_arena_strdup(gpui_window_frame_arena(win), s, strlen(s));
}

void gui_apply_theme(void) {
    gpui_kit_theme_t t = gpui_kit_theme_light();
    t.is_dark = false;
    t.background = hex_col(SMG_BG);
    t.surface = hex_col(SMG_SURFACE);
    t.surface_elevated = hex_col(SMG_SURFACE);
    t.surface_hover = gpui_rgba_from_hex(0xF3F3F1u, 1.0f);
    t.border = hex_col(SMG_BORDER);
    t.border_focus = hex_col(SMG_ACCENT);
    t.foreground = hex_col(SMG_TEXT);
    t.muted_foreground = hex_col(SMG_TEXT_2);
    t.primary = hex_col(SMG_INV_BG);
    t.primary_hover = gpui_rgba_from_hex(0x323230u, 1.0f);
    t.primary_fg = hex_col(SMG_INV_FG);
    t.secondary = hex_col(SMG_SURFACE);
    t.secondary_hover = gpui_rgba_from_hex(0xF3F3F1u, 1.0f);
    t.secondary_fg = hex_col(SMG_TEXT);
    t.danger = hex_col(SMG_BAD_FG);
    t.danger_hover = gpui_rgba_from_hex(0x8C3834u, 1.0f);
    t.danger_fg = hex_col(0xFFFFFFu);
    t.success = hex_col(SMG_OK_FG);
    t.warning = hex_col(SMG_WARN_FG);
    t.info = hex_col(SMG_ACCENT);
    t.radius_sm = 6.0f;
    t.radius_md = 10.0f;
    t.radius_lg = 12.0f;
    gpui_kit_set_theme(&t);
}

/* ---------- Reusable visual primitives ---------- */

static void draw_text_styled(gpui_window_t *win, const char *key_id, const char *text,
                             float size, uint8_t weight, bool mono, bool wrap,
                             uint32_t color_hex) {
    const char *s = arena_str(win, text);
    gpui_style_t st = gpui_style_default();
    st.font_size = size;
    st.font_weight = weight;
    st.font_mono = mono ? 1 : 0;
    st.text_wrap = wrap ? 1 : 0;
    st.line_height = 1.4f;
    st.text_color = hex_col(color_hex);
    gpui_node_text(win, gpui_hash_str(key_id), s, strlen(s), &st);
}

static void draw_section_label(gpui_window_t *win, const char *key_id, const char *label) {
    draw_text_styled(win, key_id, label, 11.0f, 2, false, false, SMG_TEXT_3);
}

static void begin_card(gpui_window_t *win, const char *id, uint32_t bg_hex, uint32_t border_hex,
                       float pad_x, float pad_y, float gap_y) {
    gpui_style_t st = gpui_style_default();
    st.display = GPUI_DISPLAY_FLEX;
    st.flex_dir = GPUI_FLEX_COL;
    st.width = gpui_pct(100.0f);
    st.padding = gpui_edges_xy(pad_x, pad_y);
    st.gap_y = gap_y;
    st.background = hex_col(bg_hex);
    st.border_color = hex_col(border_hex);
    st.border_widths = gpui_edges_all(1.0f);
    st.corner_radii = gpui_corners_all(12.0f);
    gpui_node_begin(win, gpui_hash_str(id), &st);
}

static void end_box(gpui_window_t *win) {
    gpui_node_end(win);
}

static void draw_pill(gpui_window_t *win, const char *id, const char *text,
                      uint32_t bg_hex, uint32_t fg_hex) {
    gpui_style_t st = gpui_style_default();
    st.display = GPUI_DISPLAY_FLEX;
    st.flex_dir = GPUI_FLEX_ROW;
    st.align_items = GPUI_ALIGN_CENTER;
    st.padding = gpui_edges_xy(10.0f, 4.0f);
    st.background = hex_col(bg_hex);
    st.corner_radii = gpui_corners_all(999.0f);
    gpui_node_begin(win, gpui_hash_str(id), &st);
    char tid[96];
    snprintf(tid, sizeof(tid), "%s.t", id);
    draw_text_styled(win, tid, text, 12.0f, 2, false, false, fg_hex);
    gpui_node_end(win);
}

static void draw_game_badge(gpui_window_t *win, gui_app_t *app, const char *game_name) {
    gpui_style_t box = gpui_style_default();
    box.display = GPUI_DISPLAY_FLEX;
    box.align_items = GPUI_ALIGN_CENTER;
    box.justify_content = GPUI_JUSTIFY_CENTER;
    box.width = gpui_px(52.0f);
    box.height = gpui_px(52.0f);
    box.flex_shrink = 0.0f;
    box.corner_radii = gpui_corners_all(12.0f);
    box.overflow_x = GPUI_OVERFLOW_HIDDEN;
    box.overflow_y = GPUI_OVERFLOW_HIDDEN;
    if (app->icon_valid && app->icon_surf) {
        box.background = hex_col(SMG_SURFACE);
        box.border_color = hex_col(SMG_BORDER);
        box.border_widths = gpui_edges_all(1.0f);
        gpui_node_begin(win, gpui_hash_str("smg.badge"), &box);
        gpui_style_t img = gpui_style_default();
        img.width = gpui_px(48.0f);
        img.height = gpui_px(48.0f);
        img.corner_radii = gpui_corners_all(10.0f);
        gpui_node_surface(win, gpui_hash_str("smg.badge.img"), app->icon_surf, &img);
        gpui_node_end(win);
    } else {
        box.background = hex_col(SMG_INV_BG);
        gpui_node_begin(win, gpui_hash_str("smg.badge"), &box);
        char initial[2] = { 'G', '\0' };
        if (game_name && *game_name) {
            unsigned char ch = (unsigned char)game_name[0];
            initial[0] = (char)toupper(ch);
        }
        draw_text_styled(win, "smg.badge.ch", initial, 22.0f, 2, false, false, SMG_INV_FG);
        gpui_node_end(win);
    }
}

static void draw_game_header(gpui_window_t *win, gui_app_t *app,
                             const char *title, const char *subtitle) {
    gpui_style_t row = gpui_style_default();
    row.display = GPUI_DISPLAY_FLEX;
    row.flex_dir = GPUI_FLEX_ROW;
    row.align_items = GPUI_ALIGN_CENTER;
    row.width = gpui_pct(100.0f);
    row.gap_x = 14.0f;
    gpui_node_begin(win, gpui_hash_str("smg.hdr"), &row);

    draw_game_badge(win, app, title);

    gpui_style_t col = gpui_style_default();
    col.display = GPUI_DISPLAY_FLEX;
    col.flex_dir = GPUI_FLEX_COL;
    col.flex_grow = 1.0f;
    col.gap_y = 3.0f;
    gpui_node_begin(win, gpui_hash_str("smg.hdr.txt"), &col);
    draw_text_styled(win, "smg.hdr.title", title && *title ? title : "secure-my-games",
                     19.0f, 2, false, true, SMG_TEXT);
    if (subtitle && *subtitle) {
        draw_text_styled(win, "smg.hdr.sub", subtitle, 13.0f, 0, false, true, SMG_TEXT_2);
    }
    gpui_node_end(win);
    gpui_node_end(win);
}

static void draw_kv_row(gpui_window_t *win, const char *id, const char *k, const char *v,
                        bool mono_val, uint32_t val_color) {
    gpui_style_t row = gpui_style_default();
    row.display = GPUI_DISPLAY_FLEX;
    row.flex_dir = GPUI_FLEX_ROW;
    row.justify_content = GPUI_JUSTIFY_BETWEEN;
    row.align_items = GPUI_ALIGN_CENTER;
    row.width = gpui_pct(100.0f);
    row.gap_x = 12.0f;
    gpui_node_begin(win, gpui_hash_str(id), &row);

    char kid[96], vid[96];
    snprintf(kid, sizeof(kid), "%s.k", id);
    snprintf(vid, sizeof(vid), "%s.v", id);
    draw_text_styled(win, kid, k, 13.0f, 0, false, false, SMG_TEXT_2);
    draw_text_styled(win, vid, v, 13.0f, 1, mono_val, false, val_color);
    gpui_node_end(win);
}

static void begin_footer(gpui_window_t *win, const char *id) {
    gpui_style_t bar = gpui_style_default();
    bar.display = GPUI_DISPLAY_FLEX;
    bar.flex_dir = GPUI_FLEX_ROW;
    bar.justify_content = GPUI_JUSTIFY_END;
    bar.align_items = GPUI_ALIGN_CENTER;
    bar.width = gpui_pct(100.0f);
    bar.gap_x = 10.0f;
    bar.padding = gpui_edges(14.0f, 0.0f, 0.0f, 0.0f);
    bar.border_color = hex_col(SMG_BORDER);
    bar.border_widths = gpui_edges(1.0f, 0.0f, 0.0f, 0.0f);
    gpui_node_begin(win, gpui_hash_str(id), &bar);
}

static void draw_scan_card(gpui_window_t *win, const gui_scan_info_t *sc, const char *id_prefix) {
    if (!sc || !sc->valid) return;
    uint32_t pill_bg = SMG_OK_BG, pill_fg = SMG_OK_FG;
    const char *pill_txt = "Limpio";
    if (strcmp(sc->verdict, "red") == 0 || strcmp(sc->verdict, "rojo") == 0) {
        pill_bg = SMG_BAD_BG; pill_fg = SMG_BAD_FG; pill_txt = "Rojo";
    } else if (strcmp(sc->verdict, "review") == 0 || strcmp(sc->verdict, "revisar") == 0) {
        pill_bg = SMG_WARN_BG; pill_fg = SMG_WARN_FG; pill_txt = "Revisar";
    }

    char cid[96];
    snprintf(cid, sizeof(cid), "%s.card", id_prefix);
    begin_card(win, cid, SMG_SURFACE, SMG_BORDER, 16.0f, 14.0f, 8.0f);

    gpui_style_t top = gpui_style_default();
    top.display = GPUI_DISPLAY_FLEX;
    top.flex_dir = GPUI_FLEX_ROW;
    top.justify_content = GPUI_JUSTIFY_BETWEEN;
    top.align_items = GPUI_ALIGN_CENTER;
    top.width = gpui_pct(100.0f);
    char tid[96];
    snprintf(tid, sizeof(tid), "%s.top", id_prefix);
    gpui_node_begin(win, gpui_hash_str(tid), &top);
    draw_section_label(win, "smg.scan.lbl", "ANÁLISIS DE SEGURIDAD");
    char pid[96];
    snprintf(pid, sizeof(pid), "%s.pill", id_prefix);
    draw_pill(win, pid, pill_txt, pill_bg, pill_fg);
    end_box(win);

    if (sc->summary[0]) {
        char sid[96];
        snprintf(sid, sizeof(sid), "%s.sum", id_prefix);
        draw_text_styled(win, sid, sc->summary, 12.5f, 0, false, true, SMG_TEXT_2);
    }

    size_t max_show = sc->finding_count > 3 ? 3 : sc->finding_count;
    for (size_t i = 0; i < max_show; i++) {
        char fid[96], line[384];
        snprintf(fid, sizeof(fid), "%s.f.%zu", id_prefix, i);
        snprintf(line, sizeof(line), "• [%s] %s: %s",
                 sc->findings[i].severity, sc->findings[i].kind, sc->findings[i].detail);
        draw_text_styled(win, fid, line, 12.0f, 0, false, true, SMG_TEXT_2);
    }
    end_box(win);
}

/* ---------- Screen 1: Choose ---------- */

static void render_choose(gpui_window_t *win, gui_app_t *app) {
    gpui_style_t col = gpui_style_default();
    col.display = GPUI_DISPLAY_FLEX;
    col.flex_dir = GPUI_FLEX_COL;
    col.align_items = GPUI_ALIGN_CENTER;
    col.justify_content = GPUI_JUSTIFY_CENTER;
    col.width = gpui_pct(100.0f);
    col.flex_grow = 1.0f;
    col.gap_y = 14.0f;
    gpui_node_begin(win, gpui_hash_str("smg.choose"), &col);

    gpui_node_icon(win, gpui_hash_str("smg.choose.ico"), GPUI_ICON_DOWNLOAD, 36.0f, hex_col(SMG_TEXT));
    draw_text_styled(win, "smg.choose.h1", "Instalar un juego", 20.0f, 2, false, false, SMG_TEXT);
    draw_text_styled(win, "smg.choose.p",
                     "Elige el archivo setup.exe del instalador. Se analizará antes de ejecutarse.",
                     13.5f, 0, false, true, SMG_TEXT_2);

    if (gpui_kit_btn(win, "smg.choose.btn", "Elegir instalador…",
                     GPUI_ICON_FOLDER, GPUI_VARIANT_PRIMARY, GPUI_SIZE_LG, false, false)) {
        gui_start_pick_setup(app);
    }
    end_box(win);
}

/* ---------- Screen 2: Loading ---------- */

static void render_loading(gpui_window_t *win, gui_app_t *app) {
    gpui_window_request_redraw_in(win, 50);

    gpui_style_t col = gpui_style_default();
    col.display = GPUI_DISPLAY_FLEX;
    col.flex_dir = GPUI_FLEX_COL;
    col.align_items = GPUI_ALIGN_CENTER;
    col.justify_content = GPUI_JUSTIFY_CENTER;
    col.width = gpui_pct(100.0f);
    col.flex_grow = 1.0f;
    col.gap_y = 12.0f;
    gpui_node_begin(win, gpui_hash_str("smg.loading"), &col);

    gpui_kit_spinner(win, "smg.loading.spin", 28.0f);
    draw_text_styled(win, "smg.loading.txt",
                     app->settings_mode ? "Cargando ajustes…" : "Cargando…",
                     14.0f, 1, false, false, SMG_TEXT_2);
    end_box(win);
}

/* ---------- Screen 3: Prepare ---------- */

static void render_prepare(gpui_window_t *win, gui_app_t *app) {
    gui_plan_t *p = &app->plan;
    draw_game_header(win, app, p->name[0] ? p->name : p->id,
                     p->installed ? "Juego ya registrado en tu biblioteca"
                                  : "Revisa la carpeta y las opciones antes de instalar");

    gpui_kit_scroll_area_begin(win, "smg.prep.scroll", &app->scroll, 0.0f, 0.0f);

    gpui_style_t body = gpui_style_default();
    body.display = GPUI_DISPLAY_FLEX;
    body.flex_dir = GPUI_FLEX_COL;
    body.width = gpui_pct(100.0f);
    body.gap_y = 14.0f;
    gpui_node_begin(win, gpui_hash_str("smg.prep.body"), &body);

    /* Already installed banner */
    if (p->installed) {
        begin_card(win, "smg.prep.warn", SMG_WARN_BG, SMG_WARN_FG, 16.0f, 12.0f, 4.0f);
        draw_text_styled(win, "smg.prep.warn.t", "Este juego ya está instalado",
                         13.5f, 2, false, true, SMG_WARN_FG);
        draw_text_styled(win, "smg.prep.warn.p",
                         "Puedes comprobar y reparar sus paquetes o reinstalarlo en la carpeta elegida.",
                         12.5f, 0, false, true, SMG_WARN_FG);
        end_box(win);
    }

    /* Destination card */
    begin_card(win, "smg.prep.dest", SMG_SURFACE, SMG_BORDER, 16.0f, 14.0f, 10.0f);
    draw_section_label(win, "smg.prep.dest.lbl", "CARPETA DE INSTALACIÓN");

    gpui_style_t prow = gpui_style_default();
    prow.display = GPUI_DISPLAY_FLEX;
    prow.flex_dir = GPUI_FLEX_ROW;
    prow.align_items = GPUI_ALIGN_CENTER;
    prow.justify_content = GPUI_JUSTIFY_BETWEEN;
    prow.width = gpui_pct(100.0f);
    prow.gap_x = 10.0f;
    gpui_node_begin(win, gpui_hash_str("smg.prep.prow"), &prow);

    char short_path[1024];
    gui_shorten_path(p->dest, short_path, sizeof(short_path));
    gpui_style_t pbox = gpui_style_default();
    pbox.display = GPUI_DISPLAY_FLEX;
    pbox.flex_grow = 1.0f;
    pbox.padding = gpui_edges_xy(10.0f, 7.0f);
    pbox.background = hex_col(SMG_BG);
    pbox.border_color = hex_col(SMG_BORDER);
    pbox.border_widths = gpui_edges_all(1.0f);
    pbox.corner_radii = gpui_corners_all(8.0f);
    gpui_node_begin(win, gpui_hash_str("smg.prep.pbox"), &pbox);
    draw_text_styled(win, "smg.prep.path", short_path, 12.5f, 0, true, true,
                     p->dest[0] ? SMG_TEXT : SMG_TEXT_3);
    end_box(win);

    if (gpui_kit_btn(win, "smg.prep.pickdir",
                     p->dest[0] ? "Cambiar…" : "Elegir carpeta…",
                     GPUI_ICON_FOLDER, GPUI_VARIANT_OUTLINE, GPUI_SIZE_SM, false, false)) {
        gui_start_pick_folder(app);
    }
    end_box(win);

    if (p->bins_bytes > 0) {
        char sz[64];
        gui_fmt_gb(p->bins_bytes, sz, sizeof(sz));
        draw_kv_row(win, "smg.prep.bins", "Descarga a descomprimir", sz, false, SMG_TEXT);
    }
    if (p->has_free) {
        char fsz[64];
        gui_fmt_gb(p->free_bytes, fsz, sizeof(fsz));
        bool low_space = (p->bins_bytes > 0) &&
                         ((double)p->free_bytes < (double)p->bins_bytes * 2.2);
        draw_kv_row(win, "smg.prep.free", "Espacio libre en ese disco", fsz, false,
                    low_space ? SMG_BAD_FG : SMG_OK_FG);
    }
    end_box(win);

    /* Options card */
    begin_card(win, "smg.prep.opts", SMG_SURFACE, SMG_BORDER, 16.0f, 14.0f, 10.0f);
    draw_section_label(win, "smg.prep.opts.lbl", "OPCIONES");
    gpui_kit_checkbox(win, "smg.prep.shortcut",
                      "Crear acceso directo en el menú y el Escritorio",
                      &p->create_shortcut);

    if (p->component_count > 0) {
        gpui_kit_separator(win, "smg.prep.comp.sep");
        draw_section_label(win, "smg.prep.comp.lbl", "COMPONENTES OPCIONALES");
        for (size_t i = 0; i < p->component_count; i++) {
            gui_component_t *c = &p->components[i];
            if (c->redist) continue;
            char cid[64];
            snprintf(cid, sizeof(cid), "smg.prep.c.%zu", i);
            gpui_kit_disabled_begin(win, c->fixed);
            gpui_kit_checkbox(win, cid, c->description[0] ? c->description : c->name, &c->selected);
            gpui_kit_disabled_end(win);
        }
    }

    if (p->prereq_count > 0) {
        char note[256];
        snprintf(note, sizeof(note),
                 "Paquetes del sistema (%zu) se comprobarán e instalarán automáticamente.",
                 p->prereq_count);
        draw_text_styled(win, "smg.prep.prnote", note, 12.0f, 0, false, true, SMG_TEXT_3);
    }
    end_box(win);

    end_box(win); /* body */
    gpui_kit_scroll_area_end(win);

    /* Footer */
    begin_footer(win, "smg.prep.foot");
    if (gpui_kit_btn(win, "smg.prep.cancel", "Cancelar", GPUI_ICON_NONE,
                     GPUI_VARIANT_OUTLINE, GPUI_SIZE_MD, false, false)) {
        app->close_requested = true;
        gpui_window_close(win);
    }
    if (p->installed) {
        if (gpui_kit_btn(win, "smg.prep.checkpkg", "Comprobar paquetes", GPUI_ICON_REFRESH,
                         GPUI_VARIANT_PRIMARY, GPUI_SIZE_MD, false, false)) {
            gui_start_install(app, false, true);
        }
    } else {
        bool can_install = (p->dest[0] != '\0');
        if (gpui_kit_btn(win, "smg.prep.install", "Instalar", GPUI_ICON_DOWNLOAD,
                         GPUI_VARIANT_PRIMARY, GPUI_SIZE_MD, !can_install, false)) {
            gui_start_install(app, false, false);
        }
    }
    end_box(win);
}

/* ---------- Screen 4: Installing ---------- */

static void render_installing(gpui_window_t *win, gui_app_t *app) {
    gpui_window_request_redraw_in(win, 100);
    gui_install_state_t *in = &app->inst;

    const char *title = app->plan.name[0] ? app->plan.name
                        : (app->settings.name[0] ? app->settings.name : "Instalando juego");
    char phase[64];
    snprintf(phase, sizeof(phase), "Fase %d de %d", in->step > 0 ? in->step : 1,
             in->total > 0 ? in->total : 6);
    draw_game_header(win, app, title, phase);

    gpui_kit_scroll_area_begin(win, "smg.inst.scroll", &app->scroll, 0.0f, 0.0f);

    gpui_style_t body = gpui_style_default();
    body.display = GPUI_DISPLAY_FLEX;
    body.flex_dir = GPUI_FLEX_COL;
    body.width = gpui_pct(100.0f);
    body.gap_y = 14.0f;
    gpui_node_begin(win, gpui_hash_str("smg.inst.body"), &body);

    begin_card(win, "smg.inst.card", SMG_SURFACE, SMG_BORDER, 16.0f, 16.0f, 10.0f);

    /* Headline + percent */
    gpui_style_t hrow = gpui_style_default();
    hrow.display = GPUI_DISPLAY_FLEX;
    hrow.flex_dir = GPUI_FLEX_ROW;
    hrow.justify_content = GPUI_JUSTIFY_BETWEEN;
    hrow.align_items = GPUI_ALIGN_CENTER;
    hrow.width = gpui_pct(100.0f);
    gpui_node_begin(win, gpui_hash_str("smg.inst.hrow"), &hrow);

    draw_text_styled(win, "smg.inst.head",
                     in->headline[0] ? in->headline : "Preparando…",
                     14.5f, 2, false, true, SMG_TEXT);
    if (in->percent >= 0.0f) {
        char pbuf[32];
        snprintf(pbuf, sizeof(pbuf), "%.0f%%", (double)in->percent);
        draw_text_styled(win, "smg.inst.pct", pbuf, 14.0f, 2, true, false, SMG_ACCENT);
    }
    end_box(win);

    /* Progress bar */
    float ratio = (in->percent >= 0.0f) ? (in->percent / 100.0f)
                                        : ((float)(in->step > 0 ? in->step : 1) / (float)(in->total > 0 ? in->total : 6));
    if (ratio < 0.02f) ratio = 0.02f;
    if (ratio > 1.0f) ratio = 1.0f;
    gpui_node_id_t pb = gpui_kit_progress(win, "smg.inst.bar", ratio, 8.0f);
    gpui_a11y_set_name(win, pb, "Progreso de instalación");

    /* Stats row: elapsed + bytes + speed */
    double now = gui_now_sec();
    uint64_t elapsed = (in->start_sec > 0.0 && now > in->start_sec)
                           ? (uint64_t)(now - in->start_sec)
                           : 0;
    char el_s[32];
    gui_fmt_duration(elapsed, el_s, sizeof(el_s));

    double bps = gui_transfer_speed_bps(&in->transfer, in->step, now);
    char stats[192];
    if (in->total_bytes > 0) {
        char db[32], tb[32];
        gui_fmt_gb(in->done_bytes, db, sizeof(db));
        gui_fmt_gb(in->total_bytes, tb, sizeof(tb));
        if (bps > 1024.0) {
            char sp[32];
            gui_fmt_speed(bps, sp, sizeof(sp));
            snprintf(stats, sizeof(stats), "Tiempo: %s  ·  %s / %s  ·  %s", el_s, db, tb, sp);
        } else {
            snprintf(stats, sizeof(stats), "Tiempo: %s  ·  %s / %s", el_s, db, tb);
        }
    } else {
        snprintf(stats, sizeof(stats), "Tiempo transcurrido: %s", el_s);
    }
    draw_text_styled(win, "smg.inst.stats", stats, 12.5f, 0, false, true, SMG_TEXT_2);

    /* ETA */
    double eta = gui_transfer_eta_sec(&in->transfer, in->step, now, in->done_bytes, in->total_bytes);
    if (eta >= 0.0) {
        char eb[48], eta_line[128];
        gui_fmt_eta(eta, eb, sizeof(eb));
        snprintf(eta_line, sizeof(eta_line), "Tiempo restante en esta fase · aprox. %s", eb);
        draw_text_styled(win, "smg.inst.eta", eta_line, 12.0f, 0, false, true, SMG_TEXT_3);
    }

    if (in->current_file[0]) {
        draw_text_styled(win, "smg.inst.file", in->current_file, 12.0f, 0, true, true, SMG_TEXT_3);
    }
    end_box(win);

    /* Scan card if available */
    draw_scan_card(win, &in->scan, "smg.inst.scan");

    end_box(win); /* body */
    gpui_kit_scroll_area_end(win);

    begin_footer(win, "smg.inst.foot");
    if (gpui_kit_btn(win, "smg.inst.cancel", "Cancelar", GPUI_ICON_STOP,
                     GPUI_VARIANT_OUTLINE, GPUI_SIZE_MD, app->cancel_requested, app->cancel_requested)) {
        gui_cancel_install(app);
    }
    end_box(win);
}

/* ---------- Screen 5: Red Verdict ---------- */

static void render_red(gpui_window_t *win, gui_app_t *app) {
    draw_game_header(win, app, app->plan.name[0] ? app->plan.name : "Instalador bloqueado",
                     "Instalación detenida por seguridad");

    gpui_kit_scroll_area_begin(win, "smg.red.scroll", &app->scroll, 0.0f, 0.0f);

    gpui_style_t body = gpui_style_default();
    body.display = GPUI_DISPLAY_FLEX;
    body.flex_dir = GPUI_FLEX_COL;
    body.width = gpui_pct(100.0f);
    body.gap_y = 14.0f;
    gpui_node_begin(win, gpui_hash_str("smg.red.body"), &body);

    begin_card(win, "smg.red.card", SMG_BAD_BG, SMG_BAD_FG, 16.0f, 16.0f, 8.0f);
    draw_text_styled(win, "smg.red.h", "El análisis ha dado veredicto ROJO",
                     15.0f, 2, false, true, SMG_BAD_FG);
    draw_text_styled(win, "smg.red.p",
                     "Se han detectado indicadores de alto riesgo en el instalador. "
                     "Recomendamos cancelar y no instalar este paquete salvo que confíes plenamente en su origen.",
                     13.0f, 0, false, true, SMG_BAD_FG);

    if (app->red_scan.valid && app->red_scan.summary[0]) {
        draw_text_styled(win, "smg.red.sum", app->red_scan.summary, 12.0f, 1, false, true, SMG_BAD_FG);
    }
    for (size_t i = 0; i < app->red_scan.finding_count && i < 8; i++) {
        char fid[64], line[384];
        snprintf(fid, sizeof(fid), "smg.red.f.%zu", i);
        snprintf(line, sizeof(line), "• [%s] %s: %s",
                 app->red_scan.findings[i].severity,
                 app->red_scan.findings[i].kind,
                 app->red_scan.findings[i].detail);
        draw_text_styled(win, fid, line, 12.0f, 0, false, true, SMG_BAD_FG);
    }
    end_box(win);

    end_box(win);
    gpui_kit_scroll_area_end(win);

    begin_footer(win, "smg.red.foot");
    if (gpui_kit_btn(win, "smg.red.cancel", "Cancelar", GPUI_ICON_CLOSE,
                     GPUI_VARIANT_PRIMARY, GPUI_SIZE_MD, false, false)) {
        app->close_requested = true;
        gpui_window_close(win);
    }
    if (gpui_kit_btn(win, "smg.red.proceed", "Instalar igualmente", GPUI_ICON_ALERT,
                     GPUI_VARIANT_DANGER, GPUI_SIZE_MD, false, false)) {
        gui_start_install(app, true, false);
    }
    end_box(win);
}

/* ---------- Screen 6: Done ---------- */

static void render_done(gpui_window_t *win, gui_app_t *app) {
    gui_done_info_t *d = &app->done;

    const char *headline = "Instalado correctamente";
    if (d->packages_only) {
        headline = "Paquetes comprobados y preparados";
    } else if (d->already_installed) {
        headline = "Ya estaba instalado y comprobado";
    }

    gpui_style_t top = gpui_style_default();
    top.display = GPUI_DISPLAY_FLEX;
    top.flex_dir = GPUI_FLEX_ROW;
    top.align_items = GPUI_ALIGN_CENTER;
    top.gap_x = 12.0f;
    top.width = gpui_pct(100.0f);
    gpui_node_begin(win, gpui_hash_str("smg.done.top"), &top);
    gpui_node_icon(win, gpui_hash_str("smg.done.ico"), GPUI_ICON_CIRCLE_CHECK, 32.0f, hex_col(SMG_OK_FG));
    gpui_style_t tcol = gpui_style_default();
    tcol.display = GPUI_DISPLAY_FLEX;
    tcol.flex_dir = GPUI_FLEX_COL;
    tcol.gap_y = 2.0f;
    gpui_node_begin(win, gpui_hash_str("smg.done.tcol"), &tcol);
    draw_text_styled(win, "smg.done.h1", headline, 19.0f, 2, false, true, SMG_TEXT);
    if (d->name[0]) {
        draw_text_styled(win, "smg.done.sub", d->name, 13.0f, 0, false, true, SMG_TEXT_2);
    }
    end_box(win);
    end_box(win);

    gpui_kit_scroll_area_begin(win, "smg.done.scroll", &app->scroll, 0.0f, 0.0f);
    gpui_style_t body = gpui_style_default();
    body.display = GPUI_DISPLAY_FLEX;
    body.flex_dir = GPUI_FLEX_COL;
    body.width = gpui_pct(100.0f);
    body.gap_y = 14.0f;
    gpui_node_begin(win, gpui_hash_str("smg.done.body"), &body);

    begin_card(win, "smg.done.card", SMG_SURFACE, SMG_BORDER, 16.0f, 14.0f, 10.0f);
    if (d->dest[0]) {
        char sp[1024];
        gui_shorten_path(d->dest, sp, sizeof(sp));
        draw_kv_row(win, "smg.done.dest", "Carpeta", sp, true, SMG_TEXT);
    }
    if (d->has_verified) {
        char vb[64];
        snprintf(vb, sizeof(vb), "%llu archivos comprobados", (unsigned long long)d->verified_files);
        draw_kv_row(win, "smg.done.ver", "Integridad", vb, false, SMG_OK_FG);
    }
    if (d->prereq_summary[0]) {
        draw_kv_row(win, "smg.done.pkg", "Paquetes", d->prereq_summary, false, SMG_TEXT);
    }
    if (d->elapsed_sec > 0) {
        char tb[32];
        gui_fmt_duration(d->elapsed_sec, tb, sizeof(tb));
        draw_kv_row(win, "smg.done.time", "Duración", tb, false, SMG_TEXT);
    }
    if (d->shortcut_created) {
        draw_kv_row(win, "smg.done.sc", "Acceso directo", "Creado en menú y Escritorio", false, SMG_OK_FG);
    }
    end_box(win);

    end_box(win);
    gpui_kit_scroll_area_end(win);

    begin_footer(win, "smg.done.foot");
    if (d->dest[0]) {
        if (gpui_kit_btn(win, "smg.done.open", "Abrir carpeta", GPUI_ICON_FOLDER,
                         GPUI_VARIANT_OUTLINE, GPUI_SIZE_MD, false, false)) {
            gui_open_folder(d->dest);
        }
    }
    if (gpui_kit_btn(win, "smg.done.close", "Cerrar", GPUI_ICON_NONE,
                     GPUI_VARIANT_OUTLINE, GPUI_SIZE_MD, false, false)) {
        app->close_requested = true;
        gpui_window_close(win);
    }
    if (d->id[0]) {
        if (gpui_kit_btn(win, "smg.done.settings", "Ajustes", GPUI_ICON_SETTINGS,
                         GPUI_VARIANT_OUTLINE, GPUI_SIZE_MD, false, false)) {
            app->settings_mode = true;
            gui_start_settings_load(app, d->id);
        }
        if (gpui_kit_btn(win, "smg.done.play", "Jugar", GPUI_ICON_PLAY,
                         GPUI_VARIANT_PRIMARY, GPUI_SIZE_MD, false, false)) {
            gui_launch_game(app, d->id);
        }
    }
    end_box(win);
}

/* ---------- Screen 7: Settings ---------- */

static void render_settings(gpui_window_t *win, gui_app_t *app) {
    gui_settings_state_t *st = &app->settings;

    draw_game_header(win, app, st->name[0] ? st->name : st->id,
                     "Ajustes de rendimiento y aislamiento del juego");

    gpui_kit_scroll_area_begin(win, "smg.set.scroll", &app->scroll, 0.0f, 0.0f);

    gpui_style_t body = gpui_style_default();
    body.display = GPUI_DISPLAY_FLEX;
    body.flex_dir = GPUI_FLEX_COL;
    body.width = gpui_pct(100.0f);
    body.padding = gpui_edges(0.0f, 8.0f, 4.0f, 0.0f);
    body.gap_y = 14.0f;
    gpui_node_begin(win, gpui_hash_str("smg.set.body"), &body);

    /* IMAGEN card */
    begin_card(win, "smg.set.img", SMG_SURFACE, SMG_BORDER, 16.0f, 14.0f, 12.0f);
    draw_section_label(win, "smg.set.img.lbl", "IMAGEN");

    draw_text_styled(win, "smg.set.fps.lbl", "Límite de FPS", 13.0f, 1, false, false, SMG_TEXT);
    static const char *const k_fps_labels[5] = { "Sin límite", "30", "60", "120", "144" };
    gpui_kit_segmented(win, "smg.set.fps", k_fps_labels, 5, &st->fps_idx);

    draw_text_styled(win, "smg.set.vsync.lbl", "Sincronización vertical (V-Sync)", 13.0f, 1, false, false, SMG_TEXT);
    static const char *const k_vsync_labels[3] = { "Lo decide el juego", "Activado", "Desactivado" };
    gpui_kit_segmented(win, "smg.set.vsync", k_vsync_labels, 3, &st->vsync_idx);

    gpui_kit_separator(win, "smg.set.img.sep");
    gpui_kit_switch(win, "smg.set.fsr", "Escalado FSR", &st->fsr);
    gpui_kit_switch(win, "smg.set.hud", "Mostrar FPS (MangoHud)", &st->hud);
    end_box(win);

    /* SISTEMA card */
    begin_card(win, "smg.set.sys", SMG_SURFACE, SMG_BORDER, 16.0f, 14.0f, 12.0f);
    draw_section_label(win, "smg.set.sys.lbl", "SISTEMA");
    gpui_kit_switch(win, "smg.set.gm", "GameMode (prioridad de CPU/GPU)", &st->gamemode);
    gpui_kit_switch(win, "smg.set.offline", "Red aislada (sin acceso a internet)", &st->offline);

    gpui_kit_separator(win, "smg.set.sys.sep");
    gpui_style_t srow = gpui_style_default();
    srow.display = GPUI_DISPLAY_FLEX;
    srow.flex_dir = GPUI_FLEX_ROW;
    srow.justify_content = GPUI_JUSTIFY_BETWEEN;
    srow.align_items = GPUI_ALIGN_CENTER;
    srow.width = gpui_pct(100.0f);
    gpui_node_begin(win, gpui_hash_str("smg.set.sync"), &srow);
    draw_text_styled(win, "smg.set.sync.k", "Sincronización de Wine", 13.0f, 0, false, false, SMG_TEXT_2);
    draw_pill(win, "smg.set.sync.v",
              st->ntsync ? "ntsync (la más rápida)" : "fsync",
              st->ntsync ? SMG_OK_BG : SMG_BG,
              st->ntsync ? SMG_OK_FG : SMG_TEXT_2);
    end_box(win);
    end_box(win);

    draw_text_styled(win, "smg.set.note",
                     "Los cambios se guardan en el perfil del juego y se aplican al siguiente inicio.",
                     12.0f, 0, false, true, SMG_TEXT_3);

    if (st->status[0]) {
        draw_text_styled(win, "smg.set.status", st->status, 13.0f, 1, false, true,
                         st->status_is_error ? SMG_BAD_FG : SMG_OK_FG);
    }

    end_box(win);
    gpui_kit_scroll_area_end(win);

    begin_footer(win, "smg.set.foot");
    if (gpui_kit_btn(win, "smg.set.close", "Cerrar", GPUI_ICON_NONE,
                     GPUI_VARIANT_OUTLINE, GPUI_SIZE_MD, false, false)) {
        app->close_requested = true;
        gpui_window_close(win);
    }
    if (gpui_kit_btn(win, "smg.set.repair", "Reparar paquetes", GPUI_ICON_REFRESH,
                     GPUI_VARIANT_OUTLINE, GPUI_SIZE_MD, st->saving, false)) {
        gui_start_install(app, false, true);
    }
    if (gpui_kit_btn(win, "smg.set.save", "Guardar", GPUI_ICON_CHECK,
                     GPUI_VARIANT_OUTLINE, GPUI_SIZE_MD, st->saving, st->saving && !st->launch_after_save)) {
        gui_start_settings_save(app, false);
    }
    if (gpui_kit_btn(win, "smg.set.saveplay", "Guardar y jugar", GPUI_ICON_PLAY,
                     GPUI_VARIANT_PRIMARY, GPUI_SIZE_MD, st->saving, st->saving && st->launch_after_save)) {
        gui_start_settings_save(app, true);
    }
    end_box(win);
}

/* ---------- Screen 8: Failed ---------- */

static void render_failed(gpui_window_t *win, gui_app_t *app) {
    draw_game_header(win, app,
                     app->plan.name[0] ? app->plan.name : "No se pudo completar la operación",
                     "Ha ocurrido un problema");

    gpui_style_t body = gpui_style_default();
    body.display = GPUI_DISPLAY_FLEX;
    body.flex_dir = GPUI_FLEX_COL;
    body.width = gpui_pct(100.0f);
    body.flex_grow = 1.0f;
    body.gap_y = 14.0f;
    gpui_node_begin(win, gpui_hash_str("smg.fail.body"), &body);

    begin_card(win, "smg.fail.card", SMG_BAD_BG, SMG_BAD_FG, 16.0f, 16.0f, 8.0f);
    draw_text_styled(win, "smg.fail.h", "Error", 15.0f, 2, false, false, SMG_BAD_FG);
    draw_text_styled(win, "smg.fail.msg",
                     app->error_msg[0] ? app->error_msg : "Error desconocido.",
                     13.0f, 0, false, true, SMG_BAD_FG);
    end_box(win);
    end_box(win);

    begin_footer(win, "smg.fail.foot");
    if (gpui_kit_btn(win, "smg.fail.close", "Cerrar", GPUI_ICON_CLOSE,
                     GPUI_VARIANT_OUTLINE, GPUI_SIZE_MD, false, false)) {
        app->close_requested = true;
        gpui_window_close(win);
    }
    bool can_retry = (app->plan.setup[0] != '\0') || app->inst.packages_only || (app->settings.id[0] != '\0');
    if (can_retry) {
        if (gpui_kit_btn(win, "smg.fail.retry", "Reintentar", GPUI_ICON_REFRESH,
                         GPUI_VARIANT_PRIMARY, GPUI_SIZE_MD, false, false)) {
            if (app->settings_mode && app->settings.id[0] != '\0' && !app->inst.packages_only) {
                gui_start_settings_load(app, app->settings.id);
            } else if (app->inst.packages_only) {
                gui_start_install(app, false, true);
            } else if (app->plan.dest[0] != '\0') {
                gui_start_install(app, app->inst.accept_risk, false);
            } else {
                gui_start_plan(app, app->plan.setup);
            }
        }
    }
    end_box(win);
}

/* ---------- Root Render Callback & Global Keyboard ---------- */

void gui_render(gpui_window_t *win, void *user_data) {
    gui_app_t *app = (gui_app_t *)user_data;
    gui_drain_events(app);

    gpui_style_t root = gpui_style_default();
    root.display = GPUI_DISPLAY_FLEX;
    root.flex_dir = GPUI_FLEX_COL;
    root.width = gpui_pct(100.0f);
    root.height = gpui_pct(100.0f);
    root.padding = gpui_edges(24.0f, 28.0f, 20.0f, 28.0f);
    root.gap_y = 18.0f;
    root.background = hex_col(SMG_BG);
    gpui_node_begin(win, gpui_hash_str("smg.root"), &root);

    switch (app->screen) {
        case SCREEN_CHOOSE:     render_choose(win, app);     break;
        case SCREEN_LOADING:    render_loading(win, app);    break;
        case SCREEN_PREPARE:    render_prepare(win, app);    break;
        case SCREEN_INSTALLING: render_installing(win, app); break;
        case SCREEN_RED:        render_red(win, app);        break;
        case SCREEN_DONE:       render_done(win, app);       break;
        case SCREEN_SETTINGS:   render_settings(win, app);   break;
        case SCREEN_FAILED:     render_failed(win, app);     break;
    }

    gpui_kit_toasts(win);
    gpui_node_end(win);
}

bool gui_on_global_key(gpui_window_t *win, const gpui_event_t *ev, void *user_data) {
    gui_app_t *app = (gui_app_t *)user_data;
    if (!ev || ev->kind != GPUI_EVENT_KEY_DOWN) return false;
    if (ev->key == GPUI_KEY_ESCAPE) {
        if (app->screen == SCREEN_INSTALLING) {
            gui_cancel_install(app);
            return true;
        }
        if (app->screen != SCREEN_LOADING) {
            app->close_requested = true;
            gpui_window_close(win);
            return true;
        }
    }
    return false;
}
