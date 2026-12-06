/* SPDX-License-Identifier: GPL-3.0-only */
#include "gui_views.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>

/* Exact Cortana dark palette */
#define SMG_BG            0x161618u
#define SMG_SIDE          0x101012u
#define SMG_SURFACE       0x1D1D20u
#define SMG_INSET_BG      0x141414u
#define SMG_RAISED_BG     0x242428u
#define SMG_BORDER        0x29292Du
#define SMG_BORDER_STRONG 0x3A3A40u
#define SMG_TEXT          0xECECEEu
#define SMG_TEXT_2        0xA6A6ADu
#define SMG_TEXT_3        0x8C8C94u
#define SMG_INV_BG        0xE4E4E7u
#define SMG_INV_FG        0x111113u
#define SMG_ACCENT        0xE4E4E7u
#define SMG_OK_BG         0x1C3122u
#define SMG_OK_FG         0x82C38Fu
#define SMG_BAD_BG        0x361D1Bu
#define SMG_BAD_FG        0xE88F87u
#define SMG_WARN_BG       0x2B2212u
#define SMG_WARN_FG       0xE3B261u

static inline gpui_rgba_t hex_col(uint32_t rgb) {
    return gpui_rgba_from_hex(rgb, 1.0f);
}

static const char *arena_str(gpui_window_t *win, const char *s) {
    if (!s) return "";
    return gpui_arena_strdup(gpui_window_frame_arena(win), s, strlen(s));
}

void gui_apply_theme(void) {
    gpui_kit_theme_t t = gpui_kit_theme_dark();
    t.is_dark = true;
    t.background = hex_col(SMG_BG);
    t.surface = hex_col(SMG_SURFACE);
    t.surface_elevated = hex_col(SMG_RAISED_BG);
    t.surface_hover = gpui_rgba_from_hex(0x28282Du, 1.0f);
    t.border = hex_col(SMG_BORDER);
    t.border_focus = hex_col(SMG_BORDER_STRONG);
    t.foreground = hex_col(SMG_TEXT);
    t.muted_foreground = hex_col(SMG_TEXT_2);
    t.primary = hex_col(SMG_INV_BG);
    t.primary_hover = hex_col(0xFFFFFFu);
    t.primary_fg = hex_col(SMG_INV_FG);
    t.secondary = hex_col(SMG_BORDER);
    t.secondary_hover = hex_col(SMG_BORDER_STRONG);
    t.secondary_fg = hex_col(SMG_TEXT);
    t.danger = hex_col(0xC9473Fu);
    t.danger_hover = hex_col(0xD9625Au);
    t.danger_fg = hex_col(0xFFFFFFu);
    t.success = hex_col(SMG_OK_FG);
    t.warning = hex_col(SMG_WARN_FG);
    t.info = hex_col(SMG_TEXT_2);
    t.radius_sm = 4.0f;
    t.radius_md = 6.0f;
    t.radius_lg = 8.0f;
    gpui_kit_set_theme(&t);
}

static void draw_text_styled(gpui_window_t *win, const char *key_id, const char *text,
                             float size, uint8_t weight, bool mono, bool wrap,
                             uint32_t color_hex);
static void end_box(gpui_window_t *win);

/* ---------- Integrated CSD Window Controls (Minimize, Maximize/Restore, Close) ---------- */

static void on_titlebar_drag(gpui_window_t *win, gpui_node_id_t node,
                             const gpui_event_t *ev, void *ud) {
    (void)node; (void)ud;
    if (!win || !ev || ev->button != GPUI_MOUSE_LEFT) return;
    if (ev->click_count >= 2u) {
        gpui_window_toggle_maximize(win);
    } else {
        gpui_window_start_move(win);
    }
}

static void on_win_min_click(gpui_window_t *win, gpui_node_id_t node, void *ud) {
    (void)node; (void)ud;
    if (win) gpui_window_minimize(win);
}

static void on_win_max_click(gpui_window_t *win, gpui_node_id_t node, void *ud) {
    (void)node; (void)ud;
    if (win) gpui_window_toggle_maximize(win);
}

static void on_win_close_click(gpui_window_t *win, gpui_node_id_t node, void *ud) {
    (void)node;
    gui_app_t *app = (gui_app_t *)ud;
    if (app) app->close_requested = true;
    if (win) gpui_window_close(win);
}

static void draw_window_controls(gpui_window_t *win, gui_app_t *app) {
    gpui_style_t wrow = gpui_style_default();
    wrow.display = GPUI_DISPLAY_FLEX;
    wrow.flex_dir = GPUI_FLEX_ROW;
    wrow.align_items = GPUI_ALIGN_STRETCH;
    wrow.height = gpui_pct(100.0f);
    wrow.flex_shrink = 0.0f;
    wrow.border_color = hex_col(SMG_BORDER);
    wrow.border_widths = gpui_edges(0.0f, 0.0f, 0.0f, 1.0f);
    gpui_node_begin(win, gpui_hash_str("smg.wc.row"), &wrow);

    gpui_rgba_t hov_bg = gpui_rgba(1.0f, 1.0f, 1.0f, 0.06f);
    gpui_rgba_t transp = gpui_rgba(0.0f, 0.0f, 0.0f, 0.0f);

    /* Minimize */
    uint64_t mink = gpui_hash_str("smg.wc.min");
    gpui_style_t minb = gpui_style_default();
    minb.display = GPUI_DISPLAY_FLEX;
    minb.align_items = GPUI_ALIGN_CENTER;
    minb.justify_content = GPUI_JUSTIFY_CENTER;
    minb.width = gpui_px(42.0f);
    minb.height = gpui_pct(100.0f);
    minb.flex_shrink = 0.0f;
    minb.cursor = GPUI_CURSOR_POINTER;
    minb.background = gpui_key_is_hovered(win, mink) ? hov_bg : transp;
    gpui_node_id_t min_nid = gpui_node_begin(win, mink, &minb);
    gpui_node_set_interactive(win, min_nid, true);
    gpui_node_stop_propagation(win, min_nid);
    gpui_node_on_click(win, min_nid, on_win_min_click, app);
    gpui_a11y_set(win, min_nid, GPUI_ROLE_BUTTON, "Minimizar ventana", 0);
    gpui_node_icon(win, gpui_hash_str("smg.wc.min.i"), GPUI_ICON_WIN_MINIMIZE, 15.0f, hex_col(SMG_TEXT_2));
    end_box(win);

    /* Maximize / Restore */
    uint64_t maxk = gpui_hash_str("smg.wc.max");
    gpui_style_t maxb = minb;
    maxb.background = gpui_key_is_hovered(win, maxk) ? hov_bg : transp;
    gpui_node_id_t max_nid = gpui_node_begin(win, maxk, &maxb);
    gpui_node_set_interactive(win, max_nid, true);
    gpui_node_stop_propagation(win, max_nid);
    gpui_node_on_click(win, max_nid, on_win_max_click, app);
    bool is_max = gpui_window_is_maximized(win);
    gpui_a11y_set(win, max_nid, GPUI_ROLE_BUTTON,
                  is_max ? "Restaurar ventana" : "Maximizar ventana", 0);
    gpui_node_icon(win, gpui_hash_str("smg.wc.max.i"),
                   is_max ? GPUI_ICON_WIN_RESTORE : GPUI_ICON_WIN_MAXIMIZE,
                   15.0f, hex_col(SMG_TEXT_2));
    end_box(win);

    /* Close */
    uint64_t clsk = gpui_hash_str("smg.wc.close");
    bool cls_hov = gpui_key_is_hovered(win, clsk);
    gpui_style_t clsb = minb;
    clsb.background = cls_hov ? hex_col(0xC42B1Cu) : transp;
    gpui_node_id_t cls_nid = gpui_node_begin(win, clsk, &clsb);
    gpui_node_set_interactive(win, cls_nid, true);
    gpui_node_stop_propagation(win, cls_nid);
    gpui_node_on_click(win, cls_nid, on_win_close_click, app);
    gpui_a11y_set(win, cls_nid, GPUI_ROLE_BUTTON, "Cerrar ventana", 0);
    gpui_node_icon(win, gpui_hash_str("smg.wc.close.i"), GPUI_ICON_WIN_CLOSE, 15.0f,
                   cls_hov ? hex_col(0xFFFFFFu) : hex_col(SMG_TEXT_2));
    end_box(win);

    end_box(win); /* wrow */
}

static void draw_brand_logo(gpui_window_t *win, gui_app_t *app, const char *key_id, float size) {
    if (app && app->brand_valid && app->brand_surf) {
        gpui_style_t img = gpui_style_default();
        img.width = gpui_px(size);
        img.height = gpui_px(size);
        img.corner_radii = gpui_corners_all(5.0f);
        img.flex_shrink = 0.0f;
        gpui_node_surface(win, gpui_hash_str(key_id), app->brand_surf, &img);
    } else {
        gpui_node_icon(win, gpui_hash_str(key_id), GPUI_ICON_SHIELD_CHECK, size * 0.8f, hex_col(SMG_TEXT));
    }
}

static void render_subscreen_titlebar(gpui_window_t *win, gui_app_t *app) {
    gpui_style_t bar = gpui_style_default();
    bar.display = GPUI_DISPLAY_FLEX;
    bar.flex_dir = GPUI_FLEX_ROW;
    bar.align_items = GPUI_ALIGN_STRETCH;
    bar.justify_content = GPUI_JUSTIFY_BETWEEN;
    bar.width = gpui_pct(100.0f);
    bar.height = gpui_px(36.0f);
    bar.flex_shrink = 0.0f;
    bar.background = hex_col(SMG_SIDE);
    bar.border_color = hex_col(SMG_BORDER);
    bar.border_widths = gpui_edges(0.0f, 0.0f, 1.0f, 0.0f);
    gpui_node_begin(win, gpui_hash_str("smg.sub.tb"), &bar);

    gpui_style_t drag = gpui_style_default();
    drag.display = GPUI_DISPLAY_FLEX;
    drag.flex_dir = GPUI_FLEX_ROW;
    drag.align_items = GPUI_ALIGN_CENTER;
    drag.flex_grow = 1.0f;
    drag.height = gpui_pct(100.0f);
    drag.padding = gpui_edges(0.0f, 12.0f, 0.0f, 14.0f);
    drag.gap_x = 8.0f;
    gpui_node_id_t dn = gpui_node_begin(win, gpui_hash_str("smg.sub.drag"), &drag);
    gpui_node_set_interactive(win, dn, false);
    gpui_node_on_mouse_down(win, dn, on_titlebar_drag, NULL);
    draw_brand_logo(win, app, "smg.sub.ico", 18.0f);
    const char *lbl = app->settings_mode ? "SMG — Ajustes" : "SMG";
    draw_text_styled(win, "smg.sub.ttl", lbl, 12.0f, 2, false, false, SMG_TEXT_2);
    end_box(win);

    draw_window_controls(win, app);
    end_box(win); /* bar */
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
    st.corner_radii = gpui_corners_all(8.0f);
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
    st.padding = gpui_edges_xy(7.0f, 2.0f);
    st.background = hex_col(bg_hex);
    st.corner_radii = gpui_corners_all(4.0f);
    gpui_node_begin(win, gpui_hash_str(id), &st);
    char tid[96];
    snprintf(tid, sizeof(tid), "%s.t", id);
    draw_text_styled(win, tid, text, 11.0f, 1, false, false, fg_hex);
    gpui_node_end(win);
}

static void draw_game_badge(gpui_window_t *win, gui_app_t *app, const char *game_name) {
    gpui_style_t box = gpui_style_default();
    box.display = GPUI_DISPLAY_FLEX;
    box.align_items = GPUI_ALIGN_CENTER;
    box.justify_content = GPUI_JUSTIFY_CENTER;
    box.width = gpui_px(40.0f);
    box.height = gpui_px(40.0f);
    box.flex_shrink = 0.0f;
    box.corner_radii = gpui_corners_all(8.0f);
    box.overflow_x = GPUI_OVERFLOW_HIDDEN;
    box.overflow_y = GPUI_OVERFLOW_HIDDEN;
    if (app->icon_valid && app->icon_surf) {
        box.background = hex_col(SMG_SURFACE);
        box.border_color = hex_col(SMG_BORDER);
        box.border_widths = gpui_edges_all(1.0f);
        gpui_node_begin(win, gpui_hash_str("smg.badge"), &box);
        gpui_style_t img = gpui_style_default();
        img.width = gpui_px(36.0f);
        img.height = gpui_px(36.0f);
        img.corner_radii = gpui_corners_all(6.0f);
        gpui_node_surface(win, gpui_hash_str("smg.badge.img"), app->icon_surf, &img);
        gpui_node_end(win);
    } else {
        box.background = hex_col(SMG_RAISED_BG);
        box.border_color = hex_col(SMG_BORDER_STRONG);
        box.border_widths = gpui_edges_all(1.0f);
        gpui_node_begin(win, gpui_hash_str("smg.badge"), &box);
        char initial[2] = { 'G', '\0' };
        if (game_name && *game_name) {
            unsigned char ch = (unsigned char)game_name[0];
            initial[0] = (char)toupper(ch);
        }
        draw_text_styled(win, "smg.badge.ch", initial, 17.0f, 2, false, false, SMG_TEXT);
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
    row.gap_x = 12.0f;
    gpui_node_begin(win, gpui_hash_str("smg.hdr"), &row);

    draw_game_badge(win, app, title);

    gpui_style_t col = gpui_style_default();
    col.display = GPUI_DISPLAY_FLEX;
    col.flex_dir = GPUI_FLEX_COL;
    col.flex_grow = 1.0f;
    col.gap_y = 2.0f;
    gpui_node_begin(win, gpui_hash_str("smg.hdr.txt"), &col);
    draw_text_styled(win, "smg.hdr.title", title && *title ? title : "secure-my-games",
                     16.5f, 2, false, true, SMG_TEXT);
    if (subtitle && *subtitle) {
        draw_text_styled(win, "smg.hdr.sub", subtitle, 12.0f, 0, false, true, SMG_TEXT_2);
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

static bool text_contains_ci(const char *hay, const char *needle) {
    if (!needle || !*needle) return true;
    if (!hay || !*hay) return false;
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

static void draw_item_badge(gpui_window_t *win, const char *id_prefix,
                            gpui_surface_t *surf, bool surf_valid,
                            const char *game_name, float sz) {
    gpui_style_t box = gpui_style_default();
    box.display = GPUI_DISPLAY_FLEX;
    box.align_items = GPUI_ALIGN_CENTER;
    box.justify_content = GPUI_JUSTIFY_CENTER;
    box.width = gpui_px(sz);
    box.height = gpui_px(sz);
    box.flex_shrink = 0.0f;
    box.corner_radii = gpui_corners_all(6.0f);
    box.overflow_x = GPUI_OVERFLOW_HIDDEN;
    box.overflow_y = GPUI_OVERFLOW_HIDDEN;
    char bid[128], inner_id[128];
    snprintf(bid, sizeof(bid), "%s.b", id_prefix);
    if (surf_valid && surf) {
        box.background = hex_col(SMG_SURFACE);
        box.border_color = hex_col(SMG_BORDER);
        box.border_widths = gpui_edges_all(1.0f);
        gpui_node_begin(win, gpui_hash_str(bid), &box);
        gpui_style_t img = gpui_style_default();
        img.width = gpui_px(sz - 4.0f);
        img.height = gpui_px(sz - 4.0f);
        img.corner_radii = gpui_corners_all(5.0f);
        snprintf(inner_id, sizeof(inner_id), "%s.img", id_prefix);
        gpui_node_surface(win, gpui_hash_str(inner_id), surf, &img);
        gpui_node_end(win);
    } else {
        box.background = hex_col(SMG_RAISED_BG);
        box.border_color = hex_col(SMG_BORDER_STRONG);
        box.border_widths = gpui_edges_all(1.0f);
        gpui_node_begin(win, gpui_hash_str(bid), &box);
        char initial[2] = { 'G', '\0' };
        if (game_name && *game_name) {
            unsigned char ch = (unsigned char)game_name[0];
            initial[0] = (char)toupper(ch);
        }
        snprintf(inner_id, sizeof(inner_id), "%s.ch", id_prefix);
        draw_text_styled(win, inner_id, initial, sz * 0.42f, 2, false, false, SMG_TEXT);
        gpui_node_end(win);
    }
}

/* ---------- Screen 0: Catalog (Cortana minimal DVD-case shelf) ---------- */

typedef struct dvd_cb_ctx {
    gui_app_t *app;
    size_t idx;
} dvd_cb_ctx_t;

static dvd_cb_ctx_t g_dvd_ctx[SMG_GUI_MAX_CATALOG];

static void on_dvd_cover_click(gpui_window_t *win, gpui_node_id_t node, void *ud) {
    (void)win; (void)node;
    dvd_cb_ctx_t *c = (dvd_cb_ctx_t *)ud;
    if (!c || !c->app || c->idx >= c->app->catalog.count) return;
    gui_app_t *app = c->app;
    const gui_catalog_item_t *g = &app->catalog.items[c->idx];
    if (app->inst.active && app->inst.game_id[0] && strcmp(app->inst.game_id, g->id) == 0) {
        gui_open_active_install(app);
    } else if (strcmp(g->status, "installed") == 0) {
        gui_launch_game_keep_open(app, g->id, g->name);
    } else if (g->setup_exists && g->setup[0]) {
        app->catalog_mode = true;
        gui_start_plan(app, g->setup);
    } else {
        app->catalog.props_idx = (int)c->idx;
        app->catalog.props_open = true;
    }
}

static void on_dvd_menu_click(gpui_window_t *win, gpui_node_id_t node, void *ud) {
    (void)node;
    dvd_cb_ctx_t *c = (dvd_cb_ctx_t *)ud;
    if (!c || !c->app || c->idx >= c->app->catalog.count) return;
    gui_catalog_state_t *cat = &c->app->catalog;
    bool was_open = cat->items[c->idx].menu_open;
    for (size_t i = 0; i < cat->count; i++) cat->items[i].menu_open = false;
    cat->items[c->idx].menu_open = !was_open;
    if (win) gpui_window_request_redraw(win);
}

static const char *path_base_name(const char *p) {
    if (!p || !*p) return "";
    const char *s = strrchr(p, '/');
    return (s && s[1]) ? s + 1 : p;
}

static void render_dvd_case(gpui_window_t *win, gui_app_t *app,
                            gui_catalog_item_t *g, size_t idx, float case_w, float case_h) {
    char id[96];
    bool is_installing_this = app->inst.active && app->inst.game_id[0] &&
                              strcmp(app->inst.game_id, g->id) == 0;
    bool is_installed = !is_installing_this && (strcmp(g->status, "installed") == 0);
    bool is_failed = !is_installing_this && (strcmp(g->status, "install_failed") == 0);

    g_dvd_ctx[idx].app = app;
    g_dvd_ctx[idx].idx = idx;

    /* Outer column: DVD box + slim caption underneath */
    gpui_style_t col = gpui_style_default();
    col.display = GPUI_DISPLAY_FLEX;
    col.flex_dir = GPUI_FLEX_COL;
    col.width = gpui_px(case_w);
    col.gap_y = 7.0f;
    snprintf(id, sizeof(id), "smg.dvd.col.%zu", idx);
    gpui_node_begin(win, gpui_hash_str(id), &col);

    /* Classic physical PC DVD case frame */
    snprintf(id, sizeof(id), "smg.dvd.box.%zu", idx);
    uint64_t box_key = gpui_hash_str(id);
    bool box_hov = gpui_key_is_hovered(win, box_key);

    gpui_style_t box = gpui_style_default();
    box.display = GPUI_DISPLAY_FLEX;
    box.flex_dir = GPUI_FLEX_COL;
    box.position = GPUI_POS_RELATIVE;
    box.width = gpui_px(case_w);
    box.height = gpui_px(case_h);
    box.corner_radii = gpui_corners_all(6.0f);
    box.overflow_x = GPUI_OVERFLOW_HIDDEN;
    box.overflow_y = GPUI_OVERFLOW_HIDDEN;
    box.background = hex_col(0x1E1E24u);
    box.background_end = hex_col(0x121215u);
    box.gradient_angle = 165.0f;
    box.border_color = hex_col(box_hov ? 0x52525Cu : SMG_BORDER_STRONG);
    box.border_widths = gpui_edges_all(1.0f);
    box.cursor = GPUI_CURSOR_POINTER;
    box.has_shadow = 1;
    box.shadow.offset_x = 0.0f;
    box.shadow.offset_y = 6.0f;
    box.shadow.blur_radius = 14.0f;
    box.shadow.spread_radius = 0.0f;
    box.shadow.color = gpui_rgba(0.0f, 0.0f, 0.0f, 0.48f);

    gpui_node_id_t box_nid = gpui_node_begin(win, box_key, &box);
    gpui_node_set_interactive(win, box_nid, true);
    gpui_node_on_click(win, box_nid, on_dvd_cover_click, &g_dvd_ctx[idx]);
    char box_a11y[300];
    snprintf(box_a11y, sizeof(box_a11y), "%s %s",
             is_installed ? "Jugar" : "Abrir", g->name[0] ? g->name : g->id);
    gpui_a11y_set(win, box_nid, GPUI_ROLE_BUTTON, box_a11y, 0);

    if (g->cover_valid && g->cover_surf) {
        /* Full-bleed vertical DVD cover artwork (Steam 600x900 or local cover.jpg/png) */
        gpui_style_t img = gpui_style_default();
        img.width = gpui_pct(100.0f);
        img.height = gpui_pct(100.0f);
        snprintf(id, sizeof(id), "smg.dvd.cov.%zu", idx);
        gpui_node_surface(win, gpui_hash_str(id), g->cover_surf, &img);
    } else {
        /* Classic PC DVD case fallback when cover art isn't fetched yet */
        gpui_style_t hdr_band = gpui_style_default();
        hdr_band.display = GPUI_DISPLAY_FLEX;
        hdr_band.flex_dir = GPUI_FLEX_ROW;
        hdr_band.align_items = GPUI_ALIGN_CENTER;
        hdr_band.width = gpui_pct(100.0f);
        hdr_band.height = gpui_px(24.0f);
        hdr_band.padding = gpui_edges(0.0f, 38.0f, 0.0f, 12.0f);
        hdr_band.background = hex_col(0x0E0E10u);
        hdr_band.border_color = hex_col(SMG_BORDER);
        hdr_band.border_widths = gpui_edges(0.0f, 0.0f, 1.0f, 0.0f);
        snprintf(id, sizeof(id), "smg.dvd.band.%zu", idx);
        gpui_node_begin(win, gpui_hash_str(id), &hdr_band);
        snprintf(id, sizeof(id), "smg.dvd.pc.%zu", idx);
        draw_text_styled(win, id, "PC DVD", 9.5f, 2, true, false, SMG_TEXT_3);
        end_box(win);

        gpui_style_t art = gpui_style_default();
        art.display = GPUI_DISPLAY_FLEX;
        art.flex_dir = GPUI_FLEX_COL;
        art.align_items = GPUI_ALIGN_CENTER;
        art.justify_content = GPUI_JUSTIFY_CENTER;
        art.width = gpui_pct(100.0f);
        art.flex_grow = 1.0f;
        art.padding = gpui_edges(12.0f, 14.0f, 16.0f, 16.0f);
        art.gap_y = 14.0f;
        snprintf(id, sizeof(id), "smg.dvd.art.%zu", idx);
        gpui_node_begin(win, gpui_hash_str(id), &art);

        snprintf(id, sizeof(id), "smg.dvd.emb.%zu", idx);
        draw_item_badge(win, id, g->icon_surf, g->icon_valid, g->name, 68.0f);

        gpui_style_t ctitle = gpui_style_default();
        ctitle.font_size = 12.5f;
        ctitle.font_weight = 2;
        ctitle.text_wrap = 1;
        ctitle.text_align = 1; /* center */
        ctitle.line_height = 1.3f;
        ctitle.text_color = hex_col(SMG_TEXT);
        const char *tn = arena_str(win, g->name[0] ? g->name : g->id);
        snprintf(id, sizeof(id), "smg.dvd.ct.%zu", idx);
        gpui_node_text(win, gpui_hash_str(id), tn, strlen(tn), &ctitle);
        end_box(win); /* art */
    }

    /* Subtle left DVD case spine groove */
    gpui_style_t spine = gpui_style_default();
    spine.position = GPUI_POS_ABSOLUTE;
    spine.inset = gpui_edges(0.0f, 0.0f, 0.0f, 0.0f);
    spine.width = gpui_px(5.0f);
    spine.height = gpui_pct(100.0f);
    spine.background = gpui_rgba(1.0f, 1.0f, 1.0f, 0.07f);
    spine.border_color = gpui_rgba(0.0f, 0.0f, 0.0f, 0.45f);
    spine.border_widths = gpui_edges(0.0f, 1.0f, 0.0f, 0.0f);
    snprintf(id, sizeof(id), "smg.dvd.spine.%zu", idx);
    gpui_node_id_t sp_nid = gpui_node_begin(win, gpui_hash_str(id), &spine);
    gpui_node_set_pass_through(win, sp_nid);
    end_box(win);

    /* Subtle bottom hover play hint bar inside cover */
    if (box_hov) {
        gpui_style_t scrim = gpui_style_default();
        scrim.position = GPUI_POS_ABSOLUTE;
        scrim.inset = gpui_edges(0.0f, 0.0f, 0.0f, 0.0f);
        scrim.inset.top = case_h - 34.0f;
        scrim.width = gpui_pct(100.0f);
        scrim.height = gpui_px(34.0f);
        scrim.display = GPUI_DISPLAY_FLEX;
        scrim.flex_dir = GPUI_FLEX_ROW;
        scrim.align_items = GPUI_ALIGN_CENTER;
        scrim.justify_content = GPUI_JUSTIFY_CENTER;
        scrim.gap_x = 6.0f;
        scrim.background = gpui_rgba(0.063f, 0.063f, 0.071f, 0.86f);
        scrim.border_color = hex_col(SMG_BORDER);
        scrim.border_widths = gpui_edges(1.0f, 0.0f, 0.0f, 0.0f);
        snprintf(id, sizeof(id), "smg.dvd.hov.%zu", idx);
        gpui_node_id_t h_nid = gpui_node_begin(win, gpui_hash_str(id), &scrim);
        gpui_node_set_pass_through(win, h_nid);
        snprintf(id, sizeof(id), "smg.dvd.hico.%zu", idx);
        gpui_node_icon(win, gpui_hash_str(id),
                       is_installing_this ? GPUI_ICON_EXPAND
                       : (is_installed ? GPUI_ICON_PLAY : GPUI_ICON_REFRESH),
                       12.0f, hex_col(SMG_TEXT));
        snprintf(id, sizeof(id), "smg.dvd.htxt.%zu", idx);
        draw_text_styled(win, id,
                         is_installing_this ? "Ver progreso"
                         : (is_installed ? "Jugar" : "Reintentar"),
                         11.5f, 2, false, false, SMG_TEXT);
        end_box(win);
    }

    /* Top-right 3-dot menu button (⋯) with clean 8px padding from corner */
    snprintf(id, sizeof(id), "smg.dvd.more.%zu", idx);
    uint64_t more_key = gpui_hash_str(id);
    bool more_hov = gpui_key_is_hovered(win, more_key) || g->menu_open;

    gpui_style_t more = gpui_style_default();
    more.position = GPUI_POS_ABSOLUTE;
    more.inset = gpui_edges(8.0f, 8.0f, 0.0f, 0.0f);
    more.width = gpui_px(26.0f);
    more.height = gpui_px(26.0f);
    more.display = GPUI_DISPLAY_FLEX;
    more.align_items = GPUI_ALIGN_CENTER;
    more.justify_content = GPUI_JUSTIFY_CENTER;
    more.corner_radii = gpui_corners_all(5.0f);
    more.background = more_hov ? gpui_rgba(0.18f, 0.18f, 0.21f, 0.96f)
                               : gpui_rgba(0.07f, 0.07f, 0.08f, 0.78f);
    more.border_color = hex_col(more_hov ? 0x52525Cu : SMG_BORDER_STRONG);
    more.border_widths = gpui_edges_all(1.0f);
    more.cursor = GPUI_CURSOR_POINTER;
    more.z_index = 4;

    gpui_node_id_t more_nid = gpui_node_begin(win, more_key, &more);
    gpui_node_set_interactive(win, more_nid, true);
    gpui_node_stop_propagation(win, more_nid);
    gpui_node_on_click(win, more_nid, on_dvd_menu_click, &g_dvd_ctx[idx]);
    char more_a11y[300];
    snprintf(more_a11y, sizeof(more_a11y), "Opciones de %s", g->name[0] ? g->name : g->id);
    gpui_a11y_set(win, more_nid, GPUI_ROLE_BUTTON, more_a11y, 0);
    snprintf(id, sizeof(id), "smg.dvd.mico.%zu", idx);
    gpui_node_icon(win, gpui_hash_str(id), GPUI_ICON_MORE, 14.0f, hex_col(SMG_TEXT));
    end_box(win);

    end_box(win); /* box */

    /* Dropdown menu anchored to the 3-dot button */
    snprintf(id, sizeof(id), "smg.dvd.dd.%zu", idx);
    if (gpui_kit_dropdown_begin(win, id, more_key, 196.0f, &g->menu_open)) {
        if (is_installing_this) {
            snprintf(id, sizeof(id), "smg.dd.prog.%zu", idx);
            if (gpui_kit_dropdown_item(win, id, &g->menu_open, GPUI_ICON_EXPAND, "Ver progreso", NULL, false)) {
                gui_open_active_install(app);
            }
        } else if (is_installed) {
            snprintf(id, sizeof(id), "smg.dd.play.%zu", idx);
            if (gpui_kit_dropdown_item(win, id, &g->menu_open, GPUI_ICON_PLAY, "Jugar", NULL, false)) {
                gui_launch_game_keep_open(app, g->id, g->name);
            }
        } else if (g->setup_exists && g->setup[0]) {
            snprintf(id, sizeof(id), "smg.dd.retry.%zu", idx);
            if (gpui_kit_dropdown_item(win, id, &g->menu_open, GPUI_ICON_REFRESH, "Reintentar instalación", NULL, false)) {
                app->catalog_mode = true;
                gui_start_plan(app, g->setup);
            }
        }
        snprintf(id, sizeof(id), "smg.dd.props.%zu", idx);
        if (gpui_kit_dropdown_item(win, id, &g->menu_open, GPUI_ICON_INFO, "Propiedades", NULL, false)) {
            app->catalog.props_idx = (int)idx;
            app->catalog.props_open = true;
        }
        snprintf(id, sizeof(id), "smg.dd.cov.%zu", idx);
        if (gpui_kit_dropdown_item(win, id, &g->menu_open, GPUI_ICON_IMAGE, "Cambiar carátula…", NULL, false)) {
            gui_start_pick_cover(app, g->id);
        }
        if (is_installed) {
            snprintf(id, sizeof(id), "smg.dd.set.%zu", idx);
            if (gpui_kit_dropdown_item(win, id, &g->menu_open, GPUI_ICON_SETTINGS, "Ajustes", NULL, false)) {
                app->catalog_mode = true;
                app->settings_mode = true;
                gui_start_settings_load(app, g->id);
            }
        }
        if (g->dest_exists && g->dest[0]) {
            snprintf(id, sizeof(id), "smg.dd.dir.%zu", idx);
            if (gpui_kit_dropdown_item(win, id, &g->menu_open, GPUI_ICON_FOLDER, "Abrir carpeta", NULL, false)) {
                gui_open_folder(g->dest);
            }
        }
        if (!is_installing_this) {
            snprintf(id, sizeof(id), "smg.dd.sep.%zu", idx);
            gpui_kit_dropdown_separator(win, id);
            snprintf(id, sizeof(id), "smg.dd.del.%zu", idx);
            if (gpui_kit_dropdown_item(win, id, &g->menu_open, GPUI_ICON_TRASH, "Eliminar juego…", NULL, true)) {
                app->catalog.delete_idx = (int)idx;
                app->catalog.delete_files = false;
                app->catalog.delete_open = true;
            }
        }
        gpui_kit_dropdown_end(win);
    }

    /* Compact caption below DVD case: 1-line title + subtle status */
    gpui_style_t cap = gpui_style_default();
    cap.display = GPUI_DISPLAY_FLEX;
    cap.flex_dir = GPUI_FLEX_COL;
    cap.width = gpui_pct(100.0f);
    cap.gap_y = 2.0f;
    snprintf(id, sizeof(id), "smg.dvd.cap.%zu", idx);
    gpui_node_begin(win, gpui_hash_str(id), &cap);

    gpui_style_t t_st = gpui_style_default();
    t_st.font_size = 12.5f;
    t_st.font_weight = 2;
    t_st.text_ellipsis = 1;
    t_st.width = gpui_pct(100.0f);
    t_st.text_color = hex_col(SMG_TEXT);
    const char *nm = arena_str(win, g->name[0] ? g->name : g->id);
    snprintf(id, sizeof(id), "smg.dvd.nm.%zu", idx);
    gpui_node_text(win, gpui_hash_str(id), nm, strlen(nm), &t_st);

    char st_buf[64];
    const char *st_label;
    uint32_t st_col;
    if (is_installing_this) {
        if (app->inst.percent >= 0.0f) {
            snprintf(st_buf, sizeof(st_buf), "Instalando · %.0f%%", (double)app->inst.percent);
        } else {
            snprintf(st_buf, sizeof(st_buf), "Instalando…");
        }
        st_label = st_buf;
        st_col = SMG_TEXT_2;
    } else {
        st_label = is_installed ? "Instalado"
                 : (is_failed ? "Instalación incompleta" : "Pendiente");
        st_col = is_installed ? SMG_OK_FG : (is_failed ? SMG_WARN_FG : SMG_TEXT_3);
    }
    snprintf(id, sizeof(id), "smg.dvd.st.%zu", idx);
    draw_text_styled(win, id, st_label, 11.0f, 0, false, false, st_col);
    end_box(win); /* cap */

    end_box(win); /* col */
}

static void render_catalog_modals(gpui_window_t *win, gui_app_t *app) {
    gui_catalog_state_t *cat = &app->catalog;

    /* 1. Properties modal */
    if (cat->props_open && cat->props_idx >= 0 && (size_t)cat->props_idx < cat->count) {
        const gui_catalog_item_t *g = &cat->items[cat->props_idx];
        bool is_installed = (strcmp(g->status, "installed") == 0);
        bool is_failed = (strcmp(g->status, "install_failed") == 0);

        if (gpui_kit_dialog_begin(win, "smg.cat.props", "Propiedades del juego", &cat->props_open)) {
            gpui_style_t body = gpui_style_default();
            body.display = GPUI_DISPLAY_FLEX;
            body.flex_dir = GPUI_FLEX_COL;
            body.width = gpui_pct(100.0f);
            body.gap_y = 12.0f;
            gpui_node_begin(win, gpui_hash_str("smg.pr.body"), &body);

            gpui_style_t top = gpui_style_default();
            top.display = GPUI_DISPLAY_FLEX;
            top.flex_dir = GPUI_FLEX_ROW;
            top.align_items = GPUI_ALIGN_CENTER;
            top.gap_x = 12.0f;
            gpui_node_begin(win, gpui_hash_str("smg.pr.top"), &top);
            draw_item_badge(win, "smg.pr.ico",
                            g->cover_valid ? g->cover_surf : g->icon_surf,
                            g->cover_valid || g->icon_valid, g->name, 44.0f);
            gpui_style_t tcol = gpui_style_default();
            tcol.display = GPUI_DISPLAY_FLEX;
            tcol.flex_dir = GPUI_FLEX_COL;
            tcol.align_items = GPUI_ALIGN_START;
            tcol.gap_y = 4.0f;
            gpui_node_begin(win, gpui_hash_str("smg.pr.tcol"), &tcol);
            draw_text_styled(win, "smg.pr.nm", g->name[0] ? g->name : g->id, 15.0f, 2, false, true, SMG_TEXT);
            draw_pill(win, "smg.pr.st",
                      is_installed ? "Instalado" : (is_failed ? "Instalación incompleta" : "Pendiente"),
                      is_installed ? SMG_OK_BG : (is_failed ? SMG_WARN_BG : SMG_RAISED_BG),
                      is_installed ? SMG_OK_FG : (is_failed ? SMG_WARN_FG : SMG_TEXT_2));
            end_box(win);
            end_box(win);

            begin_card(win, "smg.pr.kv", SMG_INSET_BG, SMG_BORDER, 12.0f, 10.0f, 7.0f);
            draw_kv_row(win, "smg.pr.id", "ID", g->id, true, SMG_TEXT_2);
            if (g->dest[0]) {
                char sp[1024];
                gui_shorten_path(g->dest, sp, sizeof(sp));
                draw_kv_row(win, "smg.pr.dest", "Carpeta", sp, true, SMG_TEXT);
            }
            if (g->exe[0]) {
                draw_kv_row(win, "smg.pr.exe", "Ejecutable", path_base_name(g->exe), true, SMG_TEXT);
            }
            if (g->runtime[0]) {
                draw_kv_row(win, "smg.pr.rt", "Runtime", path_base_name(g->runtime), false, SMG_TEXT_2);
            }
            if (g->verified_files > 0) {
                char vb[64];
                snprintf(vb, sizeof(vb), "%llu archivos verificados", (unsigned long long)g->verified_files);
                draw_kv_row(win, "smg.pr.ver", "Integridad", vb, false, SMG_OK_FG);
            }
            end_box(win);

            gpui_style_t foot = gpui_style_default();
            foot.display = GPUI_DISPLAY_FLEX;
            foot.flex_dir = GPUI_FLEX_ROW;
            foot.justify_content = GPUI_JUSTIFY_END;
            foot.width = gpui_pct(100.0f);
            foot.gap_x = 8.0f;
            gpui_node_begin(win, gpui_hash_str("smg.pr.foot"), &foot);
            if (gpui_kit_btn(win, "smg.pr.cov", "Cambiar carátula…", GPUI_ICON_IMAGE,
                             GPUI_VARIANT_OUTLINE, GPUI_SIZE_SM, false, false)) {
                gui_start_pick_cover(app, g->id);
            }
            if (g->dest_exists && g->dest[0]) {
                if (gpui_kit_btn(win, "smg.pr.dir", "Abrir carpeta", GPUI_ICON_FOLDER,
                                 GPUI_VARIANT_OUTLINE, GPUI_SIZE_SM, false, false)) {
                    gui_open_folder(g->dest);
                }
            }
            if (is_installed) {
                if (gpui_kit_btn(win, "smg.pr.set", "Ajustes", GPUI_ICON_SETTINGS,
                                 GPUI_VARIANT_OUTLINE, GPUI_SIZE_SM, false, false)) {
                    cat->props_open = false;
                    app->catalog_mode = true;
                    app->settings_mode = true;
                    gui_start_settings_load(app, g->id);
                }
            }
            if (gpui_kit_btn(win, "smg.pr.ok", "Cerrar", GPUI_ICON_NONE,
                             GPUI_VARIANT_PRIMARY, GPUI_SIZE_SM, false, false)) {
                cat->props_open = false;
            }
            end_box(win);
            end_box(win);
            gpui_kit_dialog_end(win);
        }
    }

    /* 2. Delete confirmation modal */
    if (cat->delete_open && cat->delete_idx >= 0 && (size_t)cat->delete_idx < cat->count) {
        const gui_catalog_item_t *g = &cat->items[cat->delete_idx];
        if (gpui_kit_dialog_begin(win, "smg.cat.del", "Eliminar juego", &cat->delete_open)) {
            gpui_style_t body = gpui_style_default();
            body.display = GPUI_DISPLAY_FLEX;
            body.flex_dir = GPUI_FLEX_COL;
            body.width = gpui_pct(100.0f);
            body.gap_y = 12.0f;
            gpui_node_begin(win, gpui_hash_str("smg.del.body"), &body);

            char msg[512];
            snprintf(msg, sizeof(msg),
                     "¿Seguro que quieres eliminar «%s»? Se borrará su prefix de Wine/Proton y su acceso directo.",
                     g->name[0] ? g->name : g->id);
            draw_text_styled(win, "smg.del.msg", msg, 13.0f, 0, false, true, SMG_TEXT_2);

            if (gpui_kit_btn(win, "smg.pr.cov", "Cambiar carátula…", GPUI_ICON_IMAGE,
                             GPUI_VARIANT_OUTLINE, GPUI_SIZE_SM, false, false)) {
                gui_start_pick_cover(app, g->id);
            }
            if (g->dest_exists && g->dest[0]) {
                begin_card(win, "smg.del.fcard", SMG_INSET_BG, SMG_BORDER, 12.0f, 10.0f, 6.0f);
                gpui_kit_checkbox(win, "smg.del.files",
                                  "Eliminar también los archivos del juego en disco",
                                  &cat->delete_files);
                char sp[1024];
                gui_shorten_path(g->dest, sp, sizeof(sp));
                draw_text_styled(win, "smg.del.fpath", sp, 11.5f, 0, true, true, SMG_TEXT_3);
                end_box(win);
            }

            gpui_style_t foot = gpui_style_default();
            foot.display = GPUI_DISPLAY_FLEX;
            foot.flex_dir = GPUI_FLEX_ROW;
            foot.justify_content = GPUI_JUSTIFY_END;
            foot.width = gpui_pct(100.0f);
            foot.gap_x = 8.0f;
            gpui_node_begin(win, gpui_hash_str("smg.del.foot"), &foot);
            if (gpui_kit_btn(win, "smg.del.cancel", "Cancelar", GPUI_ICON_NONE,
                             GPUI_VARIANT_OUTLINE, GPUI_SIZE_SM, cat->deleting, false)) {
                cat->delete_open = false;
            }
            if (gpui_kit_btn(win, "smg.del.confirm", "Eliminar", GPUI_ICON_TRASH,
                             GPUI_VARIANT_DANGER, GPUI_SIZE_SM, cat->deleting, cat->deleting)) {
                gui_start_game_delete(app, g->id, g->dest_exists && cat->delete_files);
            }
            end_box(win);
            end_box(win);
            gpui_kit_dialog_end(win);
        }
    }
}

static void render_catalog(gpui_window_t *win, gui_app_t *app) {
    gui_catalog_state_t *cat = &app->catalog;

    /* 1. Slim Cortana top bar with integrated CSD window controls (#101012, 44px) */
    gpui_style_t top = gpui_style_default();
    top.display = GPUI_DISPLAY_FLEX;
    top.flex_dir = GPUI_FLEX_ROW;
    top.justify_content = GPUI_JUSTIFY_BETWEEN;
    top.align_items = GPUI_ALIGN_STRETCH;
    top.width = gpui_pct(100.0f);
    top.height = gpui_px(44.0f);
    top.flex_shrink = 0.0f;
    top.background = hex_col(SMG_SIDE);
    top.border_color = hex_col(SMG_BORDER);
    top.border_widths = gpui_edges(0.0f, 0.0f, 1.0f, 0.0f);
    gpui_node_begin(win, gpui_hash_str("smg.cat.top"), &top);

    /* Draggable title region (drag to move, double-click to maximize/restore) */
    gpui_style_t brand = gpui_style_default();
    brand.display = GPUI_DISPLAY_FLEX;
    brand.flex_dir = GPUI_FLEX_ROW;
    brand.align_items = GPUI_ALIGN_CENTER;
    brand.flex_grow = 1.0f;
    brand.height = gpui_pct(100.0f);
    brand.padding = gpui_edges(0.0f, 12.0f, 0.0f, 16.0f);
    brand.gap_x = 9.0f;
    gpui_node_id_t drag_nid = gpui_node_begin(win, gpui_hash_str("smg.cat.brand"), &brand);
    gpui_node_set_interactive(win, drag_nid, false);
    gpui_node_on_mouse_down(win, drag_nid, on_titlebar_drag, NULL);
    draw_brand_logo(win, app, "smg.cat.logo.ico", 22.0f);
    draw_text_styled(win, "smg.cat.title", "SMG", 14.0f, 2, false, false, SMG_TEXT);
    if (cat->loaded) {
        char cnt[24];
        snprintf(cnt, sizeof(cnt), "%zu", cat->count);
        draw_pill(win, "smg.cat.cnt", cnt, SMG_RAISED_BG, SMG_TEXT_2);
    }
    end_box(win);

    gpui_style_t hacts = gpui_style_default();
    hacts.display = GPUI_DISPLAY_FLEX;
    hacts.flex_dir = GPUI_FLEX_ROW;
    hacts.align_items = GPUI_ALIGN_CENTER;
    hacts.flex_shrink = 0.0f;
    hacts.padding = gpui_edges(0.0f, 10.0f, 0.0f, 0.0f);
    hacts.gap_x = 8.0f;
    gpui_node_begin(win, gpui_hash_str("smg.cat.hacts"), &hacts);
    if (cat->count > 0) {
        gpui_node_id_t sinp = gpui_kit_text_input(win, "smg.cat.search", &cat->search, 184.0f);
        gpui_a11y_set_name(win, sinp, "Buscar en tu biblioteca");
    }
    if (gpui_kit_btn(win, "smg.cat.refresh", "Actualizar", GPUI_ICON_REFRESH,
                     GPUI_VARIANT_GHOST, GPUI_SIZE_SM, cat->loading, cat->loading)) {
        gui_start_catalog_load(app);
    }
    if (gpui_kit_btn(win, "smg.cat.add", "Instalar juego", GPUI_ICON_PLUS,
                     GPUI_VARIANT_PRIMARY, GPUI_SIZE_SM, app->inst.active, false)) {
        gui_start_pick_setup(app);
    }
    end_box(win);

    draw_window_controls(win, app);
    end_box(win); /* top */

    /* 2. Main DVD shelf workspace (#161618) */
    gpui_style_t main_area = gpui_style_default();
    main_area.display = GPUI_DISPLAY_FLEX;
    main_area.flex_dir = GPUI_FLEX_COL;
    main_area.width = gpui_pct(100.0f);
    main_area.flex_grow = 1.0f;
    main_area.padding = gpui_edges(14.0f, 18.0f, 12.0f, 18.0f);
    main_area.gap_y = 12.0f;
    gpui_node_begin(win, gpui_hash_str("smg.cat.main"), &main_area);

    /* Subtle section header + passive drag-and-drop hint */
    gpui_style_t shdr = gpui_style_default();
    shdr.display = GPUI_DISPLAY_FLEX;
    shdr.flex_dir = GPUI_FLEX_ROW;
    shdr.justify_content = GPUI_JUSTIFY_BETWEEN;
    shdr.align_items = GPUI_ALIGN_CENTER;
    shdr.width = gpui_pct(100.0f);
    gpui_node_begin(win, gpui_hash_str("smg.cat.shdr"), &shdr);
    draw_section_label(win, "smg.cat.sec", "BIBLIOTECA");
    gpui_style_t hint = gpui_style_default();
    hint.display = GPUI_DISPLAY_FLEX;
    hint.flex_dir = GPUI_FLEX_ROW;
    hint.align_items = GPUI_ALIGN_CENTER;
    hint.gap_x = 5.0f;
    gpui_node_begin(win, gpui_hash_str("smg.cat.hint"), &hint);
    gpui_node_icon(win, gpui_hash_str("smg.cat.hint.ico"), GPUI_ICON_UPLOAD, 12.0f, hex_col(SMG_TEXT_3));
    draw_text_styled(win, "smg.cat.hint.t",
                     "Arrastra un setup.exe o carpeta aquí para instalar",
                     11.5f, 0, false, false, SMG_TEXT_3);
    end_box(win);
    end_box(win); /* shdr */

    gpui_kit_scroll_area_begin(win, "smg.cat.scroll", &cat->scroll, 0.0f, 0.0f);

    if (cat->count == 0) {
        begin_card(win, "smg.cat.empty", SMG_SURFACE, SMG_BORDER, 24.0f, 34.0f, 10.0f);
        gpui_style_t ec = gpui_style_default();
        ec.display = GPUI_DISPLAY_FLEX;
        ec.flex_dir = GPUI_FLEX_COL;
        ec.align_items = GPUI_ALIGN_CENTER;
        ec.justify_content = GPUI_JUSTIFY_CENTER;
        ec.width = gpui_pct(100.0f);
        ec.gap_y = 8.0f;
        gpui_node_begin(win, gpui_hash_str("smg.cat.empty.c"), &ec);
        gpui_node_icon(win, gpui_hash_str("smg.cat.empty.ico"), GPUI_ICON_DOWNLOAD, 26.0f, hex_col(SMG_TEXT_3));
        draw_text_styled(win, "smg.cat.empty.h", "Sin juegos instalados", 15.0f, 2, false, false, SMG_TEXT);
        draw_text_styled(win, "smg.cat.empty.p",
                         "Arrastra un setup.exe o carpeta de instalador sobre la ventana, o selecciónalo manualmente.",
                         12.5f, 0, false, true, SMG_TEXT_2);
        if (gpui_kit_btn(win, "smg.cat.empty.btn", "Elegir instalador…",
                         GPUI_ICON_FOLDER, GPUI_VARIANT_PRIMARY, GPUI_SIZE_SM, false, false)) {
            gui_start_pick_setup(app);
        }
        end_box(win);
        end_box(win);
    } else {
        const char *q = cat->search.buf;
        gpui_size_t wsz = gpui_window_size(win);
        float avail = wsz.width - 36.0f;
        int cols = (int)((avail + 16.0f) / 184.0f);
        if (cols < 2) cols = 2;
        if (cols > 6) cols = 6;
        float case_w = (float)(int)((avail - 16.0f * (float)(cols - 1)) / (float)cols);
        if (case_w > 192.0f) case_w = 192.0f;
        if (case_w < 140.0f) case_w = 140.0f;
        float case_h = (float)(int)(case_w * 1.44f); /* Classic 135x190mm PC DVD box ratio */

        gpui_style_t shelf = gpui_style_default();
        shelf.display = GPUI_DISPLAY_FLEX;
        shelf.flex_dir = GPUI_FLEX_ROW;
        shelf.flex_wrap = 1;
        shelf.align_items = GPUI_ALIGN_START;
        shelf.width = gpui_pct(100.0f);
        shelf.gap_x = 16.0f;
        shelf.gap_y = 20.0f;
        shelf.padding = gpui_edges(2.0f, 0.0f, 16.0f, 0.0f);
        gpui_node_begin(win, gpui_hash_str("smg.cat.shelf"), &shelf);

        size_t shown = 0;
        for (size_t i = 0; i < cat->count; i++) {
            gui_catalog_item_t *g = &cat->items[i];
            if (q && *q && !text_contains_ci(g->name, q) && !text_contains_ci(g->id, q)) {
                continue;
            }
            render_dvd_case(win, app, g, i, case_w, case_h);
            shown++;
        }
        if (shown == 0) {
            begin_card(win, "smg.cat.nomatch", SMG_SURFACE, SMG_BORDER, 16.0f, 20.0f, 4.0f);
            draw_text_styled(win, "smg.cat.nomatch.t",
                             "Ningún juego coincide con tu búsqueda.",
                             12.5f, 0, false, false, SMG_TEXT_2);
            end_box(win);
        }
        end_box(win); /* shelf */
    }

    gpui_kit_scroll_area_end(win);
    end_box(win); /* main_area */

    /* 2.5 Live background installation dock strip (when an install is running in background) */
    if (app->inst.active) {
        gpui_window_request_redraw_in(win, 150);
        gui_install_state_t *in = &app->inst;

        gpui_style_t dock = gpui_style_default();
        dock.display = GPUI_DISPLAY_FLEX;
        dock.flex_dir = GPUI_FLEX_COL;
        dock.width = gpui_pct(100.0f);
        dock.padding = gpui_edges_xy(18.0f, 9.0f);
        dock.gap_y = 6.0f;
        dock.flex_shrink = 0.0f;
        dock.background = hex_col(SMG_SURFACE);
        dock.border_color = hex_col(SMG_BORDER);
        dock.border_widths = gpui_edges(1.0f, 0.0f, 0.0f, 0.0f);
        gpui_node_begin(win, gpui_hash_str("smg.cat.bgdock"), &dock);

        gpui_style_t drow = gpui_style_default();
        drow.display = GPUI_DISPLAY_FLEX;
        drow.flex_dir = GPUI_FLEX_ROW;
        drow.align_items = GPUI_ALIGN_CENTER;
        drow.justify_content = GPUI_JUSTIFY_BETWEEN;
        drow.width = gpui_pct(100.0f);
        drow.gap_x = 10.0f;
        gpui_node_begin(win, gpui_hash_str("smg.bg.row"), &drow);

        gpui_style_t dleft = gpui_style_default();
        dleft.display = GPUI_DISPLAY_FLEX;
        dleft.flex_dir = GPUI_FLEX_ROW;
        dleft.align_items = GPUI_ALIGN_CENTER;
        dleft.flex_grow = 1.0f;
        dleft.gap_x = 8.0f;
        gpui_node_begin(win, gpui_hash_str("smg.bg.left"), &dleft);
        gpui_kit_spinner(win, "smg.bg.spin", 14.0f);
        draw_text_styled(win, "smg.bg.nm",
                         in->game_name[0] ? in->game_name : "Instalando juego",
                         12.5f, 2, false, false, SMG_TEXT);
        char info[320];
        double now = gui_now_sec();
        double bps = gui_transfer_speed_bps(&in->transfer, in->step, now);
        if (in->percent >= 0.0f && bps > 1024.0) {
            char sp[32];
            gui_fmt_speed(bps, sp, sizeof(sp));
            snprintf(info, sizeof(info), "·  Fase %d/%d · %.0f%% · %s",
                     in->step > 0 ? in->step : 1, in->total > 0 ? in->total : 6,
                     (double)in->percent, sp);
        } else if (in->percent >= 0.0f) {
            snprintf(info, sizeof(info), "·  Fase %d/%d · %.0f%% · %s",
                     in->step > 0 ? in->step : 1, in->total > 0 ? in->total : 6,
                     (double)in->percent, in->headline[0] ? in->headline : "En curso…");
        } else {
            snprintf(info, sizeof(info), "·  Fase %d/%d · %s",
                     in->step > 0 ? in->step : 1, in->total > 0 ? in->total : 6,
                     in->headline[0] ? in->headline : "Preparando…");
        }
        draw_text_styled(win, "smg.bg.info", info, 11.5f, 0, false, false, SMG_TEXT_2);
        end_box(win);

        gpui_style_t dacts = gpui_style_default();
        dacts.display = GPUI_DISPLAY_FLEX;
        dacts.flex_dir = GPUI_FLEX_ROW;
        dacts.align_items = GPUI_ALIGN_CENTER;
        dacts.flex_shrink = 0.0f;
        dacts.gap_x = 6.0f;
        gpui_node_begin(win, gpui_hash_str("smg.bg.acts"), &dacts);
        if (gpui_kit_btn(win, "smg.bg.view", "Ver progreso", GPUI_ICON_EXPAND,
                         GPUI_VARIANT_OUTLINE, GPUI_SIZE_SM, false, false)) {
            gui_open_active_install(app);
        }
        if (gpui_kit_btn(win, "smg.bg.cancel", "Cancelar", GPUI_ICON_STOP,
                         GPUI_VARIANT_GHOST, GPUI_SIZE_SM, app->cancel_requested, app->cancel_requested)) {
            gui_cancel_install(app);
        }
        end_box(win);
        end_box(win); /* drow */

        float ratio = (in->percent >= 0.0f) ? (in->percent / 100.0f)
                                            : ((float)(in->step > 0 ? in->step : 1) / (float)(in->total > 0 ? in->total : 6));
        if (ratio < 0.02f) ratio = 0.02f;
        if (ratio > 1.0f) ratio = 1.0f;
        gpui_node_id_t pb = gpui_kit_progress(win, "smg.bg.bar", ratio, 5.0f);
        gpui_a11y_set_name(win, pb, "Progreso de instalación en segundo plano");
        end_box(win); /* dock */
    }

    /* 3. Slim Cortana bottom bar: default install folder + free space (#101012) */
    gpui_style_t foot = gpui_style_default();
    foot.display = GPUI_DISPLAY_FLEX;
    foot.flex_dir = GPUI_FLEX_ROW;
    foot.justify_content = GPUI_JUSTIFY_BETWEEN;
    foot.align_items = GPUI_ALIGN_CENTER;
    foot.width = gpui_pct(100.0f);
    foot.padding = gpui_edges_xy(18.0f, 8.0f);
    foot.gap_x = 12.0f;
    foot.background = hex_col(SMG_SIDE);
    foot.border_color = hex_col(SMG_BORDER);
    foot.border_widths = gpui_edges(1.0f, 0.0f, 0.0f, 0.0f);
    gpui_node_begin(win, gpui_hash_str("smg.cat.foot"), &foot);

    gpui_style_t fleft = gpui_style_default();
    fleft.display = GPUI_DISPLAY_FLEX;
    fleft.flex_dir = GPUI_FLEX_ROW;
    fleft.align_items = GPUI_ALIGN_CENTER;
    fleft.flex_grow = 1.0f;
    fleft.gap_x = 8.0f;
    gpui_node_begin(win, gpui_hash_str("smg.cat.fleft"), &fleft);

    gpui_node_icon(win, gpui_hash_str("smg.cat.lico"), GPUI_ICON_FOLDER, 13.0f, hex_col(SMG_TEXT_3));
    draw_text_styled(win, "smg.cat.llbl", "Destino:", 11.5f, 1, false, false, SMG_TEXT_3);

    char short_lib[1024];
    gui_shorten_path(cat->library, short_lib, sizeof(short_lib));
    draw_text_styled(win, "smg.cat.lpath", short_lib, 11.5f, 0, true, false,
                     cat->library[0] ? SMG_TEXT : SMG_TEXT_3);

    if (cat->has_free) {
        char fbuf[64], flbl[96];
        gui_fmt_gb(cat->free_bytes, fbuf, sizeof(fbuf));
        snprintf(flbl, sizeof(flbl), "·  %s libres", fbuf);
        draw_text_styled(win, "smg.cat.lfree", flbl, 11.5f, 0, false, false, SMG_TEXT_3);
    }
    if (!cat->library_configured) {
        draw_pill(win, "smg.cat.lcfg", "Por defecto", SMG_RAISED_BG, SMG_TEXT_3);
    }
    end_box(win);

    if (gpui_kit_btn(win, "smg.cat.picklib", "Cambiar ruta…", GPUI_ICON_NONE,
                     GPUI_VARIANT_OUTLINE, GPUI_SIZE_SM, cat->saving_library, cat->saving_library)) {
        gui_start_pick_library(app);
    }
    end_box(win); /* foot */

    render_catalog_modals(win, app);
}

static void render_drag_overlay(gpui_window_t *win, gui_app_t *app) {
    if (!gpui_window_is_dragging_files(win)) return;
    if (app->inst.active || app->screen == SCREEN_INSTALLING || app->screen == SCREEN_LOADING) return;

    gpui_style_t bd = gpui_style_default();
    bd.display = GPUI_DISPLAY_FLEX;
    bd.align_items = GPUI_ALIGN_CENTER;
    bd.justify_content = GPUI_JUSTIFY_CENTER;
    bd.width = gpui_pct(100.0f);
    bd.height = gpui_pct(100.0f);
    bd.padding = gpui_edges_all(24.0f);
    bd.background = gpui_rgba(0.063f, 0.063f, 0.071f, 0.88f);
    gpui_portal_begin(win, gpui_hash_str("smg.dnd.portal"), 400u, &bd);

    gpui_style_t box = gpui_style_default();
    box.display = GPUI_DISPLAY_FLEX;
    box.flex_dir = GPUI_FLEX_COL;
    box.align_items = GPUI_ALIGN_CENTER;
    box.justify_content = GPUI_JUSTIFY_CENTER;
    box.width = gpui_pct(100.0f);
    box.height = gpui_pct(100.0f);
    box.gap_y = 10.0f;
    box.background = hex_col(SMG_SURFACE);
    box.border_color = hex_col(SMG_INV_BG);
    box.border_widths = gpui_edges_all(1.5f);
    box.corner_radii = gpui_corners_all(10.0f);
    gpui_node_begin(win, gpui_hash_str("smg.dnd.box"), &box);

    gpui_node_icon(win, gpui_hash_str("smg.dnd.ico"), GPUI_ICON_UPLOAD, 32.0f, hex_col(SMG_TEXT));
    draw_text_styled(win, "smg.dnd.h", "Suelta el instalador aquí", 17.0f, 2, false, false, SMG_TEXT);
    draw_text_styled(win, "smg.dnd.p",
                     "Acepta archivos setup.exe o carpetas de juego.",
                     12.5f, 0, false, true, SMG_TEXT_2);
    end_box(win);
    gpui_portal_end(win);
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
    pbox.background = hex_col(SMG_INSET_BG);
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
    if (gpui_kit_btn(win, "smg.prep.cancel",
                     app->catalog_mode ? "Volver al catálogo" : "Cancelar",
                     app->catalog_mode ? GPUI_ICON_ARROW_LEFT : GPUI_ICON_NONE,
                     GPUI_VARIANT_OUTLINE, GPUI_SIZE_MD, false, false)) {
        if (app->catalog_mode) {
            gui_return_to_catalog(app, false);
        } else {
            app->close_requested = true;
            gpui_window_close(win);
        }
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

    const char *title = in->game_name[0] ? in->game_name
                        : (app->plan.name[0] ? app->plan.name
                        : (app->settings.name[0] ? app->settings.name : "Instalando juego"));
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
    if (gpui_kit_btn(win, "smg.inst.bg", "Segundo plano", GPUI_ICON_LAYOUT_GRID,
                     GPUI_VARIANT_OUTLINE, GPUI_SIZE_MD, false, false)) {
        gui_send_install_to_background(app);
    }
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
    if (gpui_kit_btn(win, "smg.red.cancel",
                     app->catalog_mode ? "Volver al catálogo" : "Cancelar",
                     app->catalog_mode ? GPUI_ICON_ARROW_LEFT : GPUI_ICON_CLOSE,
                     GPUI_VARIANT_PRIMARY, GPUI_SIZE_MD, false, false)) {
        if (app->catalog_mode) {
            gui_return_to_catalog(app, false);
        } else {
            app->close_requested = true;
            gpui_window_close(win);
        }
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
    if (gpui_kit_btn(win, "smg.done.close",
                     app->catalog_mode ? "Volver al catálogo" : "Cerrar",
                     app->catalog_mode ? GPUI_ICON_ARROW_LEFT : GPUI_ICON_NONE,
                     GPUI_VARIANT_OUTLINE, GPUI_SIZE_MD, false, false)) {
        if (app->catalog_mode) {
            gui_return_to_catalog(app, true);
        } else {
            app->close_requested = true;
            gpui_window_close(win);
        }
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
    if (gpui_kit_btn(win, "smg.set.close",
                     app->catalog_mode ? "Catálogo" : "Cerrar",
                     app->catalog_mode ? GPUI_ICON_ARROW_LEFT : GPUI_ICON_NONE,
                     GPUI_VARIANT_OUTLINE, GPUI_SIZE_MD, false, false)) {
        if (app->catalog_mode) {
            gui_return_to_catalog(app, true);
        } else {
            app->close_requested = true;
            gpui_window_close(win);
        }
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
    if (gpui_kit_btn(win, "smg.fail.close",
                     app->catalog_mode ? "Volver al catálogo" : "Cerrar",
                     app->catalog_mode ? GPUI_ICON_ARROW_LEFT : GPUI_ICON_CLOSE,
                     GPUI_VARIANT_OUTLINE, GPUI_SIZE_MD, false, false)) {
        if (app->catalog_mode) {
            gui_return_to_catalog(app, true);
        } else {
            app->close_requested = true;
            gpui_window_close(win);
        }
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
    root.padding = gpui_edges_all(0.0f);
    root.gap_y = 0.0f;
    root.background = hex_col(SMG_BG);
    gpui_node_begin(win, gpui_hash_str("smg.root"), &root);

    if (app->screen == SCREEN_CATALOG) {
        render_catalog(win, app);
    } else {
        render_subscreen_titlebar(win, app);

        gpui_style_t content = gpui_style_default();
        content.display = GPUI_DISPLAY_FLEX;
        content.flex_dir = GPUI_FLEX_COL;
        content.width = gpui_pct(100.0f);
        content.flex_grow = 1.0f;
        content.padding = gpui_edges(16.0f, 22.0f, 16.0f, 22.0f);
        content.gap_y = 14.0f;
        gpui_node_begin(win, gpui_hash_str("smg.sub.content"), &content);

        switch (app->screen) {
            case SCREEN_CHOOSE:     render_choose(win, app);     break;
            case SCREEN_LOADING:    render_loading(win, app);    break;
            case SCREEN_PREPARE:    render_prepare(win, app);    break;
            case SCREEN_INSTALLING: render_installing(win, app); break;
            case SCREEN_RED:        render_red(win, app);        break;
            case SCREEN_DONE:       render_done(win, app);       break;
            case SCREEN_SETTINGS:   render_settings(win, app);   break;
            case SCREEN_FAILED:     render_failed(win, app);     break;
            default:                break;
        }
        end_box(win); /* content */
    }

    render_drag_overlay(win, app);
    gpui_kit_toasts(win);

    /* Subtle gray 1px outer frame when windowed (hidden when maximized or fullscreen) */
    if (!gpui_window_is_maximized(win) && !gpui_window_is_fullscreen(win)) {
        gpui_style_t frame = gpui_style_default();
        frame.position = GPUI_POS_ABSOLUTE;
        frame.inset = gpui_edges_all(0.0f);
        frame.width = gpui_pct(100.0f);
        frame.height = gpui_pct(100.0f);
        frame.background = gpui_rgba(0.0f, 0.0f, 0.0f, 0.0f);
        frame.border_color = hex_col(0x3E3E46u);
        frame.border_widths = gpui_edges_all(1.0f);
        frame.z_index = 500u;
        gpui_node_id_t fn = gpui_node_begin(win, gpui_hash_str("smg.win.frame"), &frame);
        gpui_node_set_pass_through(win, fn);
        end_box(win);
    }

    gpui_node_end(win);
}

bool gui_on_global_key(gpui_window_t *win, const gpui_event_t *ev, void *user_data) {
    gui_app_t *app = (gui_app_t *)user_data;
    if (!ev || ev->kind != GPUI_EVENT_KEY_DOWN) return false;
    if (ev->key == GPUI_KEY_ESCAPE) {
        if (app->screen == SCREEN_CATALOG) {
            if (app->catalog.props_open) { app->catalog.props_open = false; return true; }
            if (app->catalog.delete_open) { app->catalog.delete_open = false; return true; }
            for (size_t i = 0; i < app->catalog.count; i++) {
                if (app->catalog.items[i].menu_open) {
                    app->catalog.items[i].menu_open = false;
                    return true;
                }
            }
        }
        if (app->screen == SCREEN_INSTALLING) {
            if (app->inst.active) {
                gui_send_install_to_background(app);
            } else {
                gui_cancel_install(app);
            }
            return true;
        }
        if (app->catalog_mode && app->screen != SCREEN_CATALOG && app->screen != SCREEN_LOADING) {
            gui_return_to_catalog(app, true);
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
