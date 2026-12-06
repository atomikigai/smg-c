/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef SMG_GUI_STATE_H
#define SMG_GUI_STATE_H

#include "gpui/gpui.h"
#include "gpui/kit.h"
#include "gpui/surface.h"

#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#define SMG_GUI_MAX_COMPONENTS 64
#define SMG_GUI_MAX_PREREQS    16
#define SMG_GUI_MAX_FINDINGS   64
#define SMG_GUI_MAX_EVENTS     256
#define SMG_GUI_TRANSFER_CAP   64
#define SMG_GUI_MAX_CATALOG    64

typedef enum gui_screen {
    SCREEN_CATALOG = 0,
    SCREEN_CHOOSE,
    SCREEN_LOADING,
    SCREEN_PREPARE,
    SCREEN_INSTALLING,
    SCREEN_RED,
    SCREEN_DONE,
    SCREEN_SETTINGS,
    SCREEN_FAILED
} gui_screen_t;

typedef struct gui_catalog_item {
    char id[128];
    char name[256];
    char status[32]; /* "installed", "install_failed", "created" */
    char dest[1024];
    char setup[1024];
    char exe[1024];
    char runtime[256];
    char game_dir[1024];
    char icon[1024];
    char cover[1024];
    uint64_t updated_at_ms;
    uint64_t verified_files;
    bool setup_exists;
    bool dest_exists;
    gpui_surface_t *icon_surf;
    bool icon_valid;
    gpui_surface_t *cover_surf;
    bool cover_valid;
    bool menu_open;
} gui_catalog_item_t;

typedef struct gui_catalog_state {
    bool loaded;
    bool loading;
    char library[1024];
    bool library_configured;
    bool has_free;
    uint64_t free_bytes;
    bool saving_library;
    gui_catalog_item_t items[SMG_GUI_MAX_CATALOG];
    size_t count;
    gpui_kit_input_state_t search;
    gpui_kit_scroll_state_t scroll;
    char drop_error[256];
    /* Modals triggered from 3-dot DVD cover menu */
    int props_idx;
    bool props_open;
    int delete_idx;
    bool delete_open;
    bool delete_files;
    bool deleting;
} gui_catalog_state_t;

typedef struct gui_component {
    char name[128];
    char description[256];
    bool is_default;
    bool fixed;
    bool redist;
    bool selected;
} gui_component_t;

typedef struct gui_prereq_item {
    char id[64];
    char name[128];
    char version[64];
} gui_prereq_item_t;

typedef struct gui_plan {
    char id[128];
    char name[256];
    char setup[1024];
    char dest[1024];
    char library[1024];
    char icon[1024];
    bool installed;
    bool has_free;
    uint64_t bins_bytes;
    uint64_t free_bytes;
    bool create_shortcut;
    gui_component_t components[SMG_GUI_MAX_COMPONENTS];
    size_t component_count;
    gui_prereq_item_t prereqs[SMG_GUI_MAX_PREREQS];
    size_t prereq_count;
} gui_plan_t;

typedef struct gui_finding {
    char severity[32];
    char kind[64];
    char detail[256];
} gui_finding_t;

typedef struct gui_scan_info {
    bool valid;
    char verdict[32];
    char summary[256];
    gui_finding_t findings[SMG_GUI_MAX_FINDINGS];
    size_t finding_count;
} gui_scan_info_t;

typedef struct gui_transfer_sample {
    double t_sec;
    uint64_t bytes;
} gui_transfer_sample_t;

typedef struct gui_transfer {
    gui_transfer_sample_t samples[SMG_GUI_TRANSFER_CAP];
    size_t head;
    size_t count;
    uint64_t last_bytes;
} gui_transfer_t;

typedef struct gui_install_state {
    bool active;
    bool packages_only;
    bool accept_risk;
    char game_id[128];
    char game_name[256];
    char icon[1024];
    int step;
    int total;
    char headline[256];
    float percent; /* 0..100, <0 means indeterminate */
    char current_file[256];
    uint64_t done_bytes;
    uint64_t total_bytes;
    double start_sec;
    gui_transfer_t transfer;
    gui_scan_info_t scan;
    uint64_t verified_files;
    bool has_verified;
} gui_install_state_t;

typedef struct gui_done_info {
    char id[128];
    char name[256];
    char dest[1024];
    char icon[1024];
    bool already_installed;
    bool packages_only;
    bool has_verified;
    uint64_t verified_files;
    char prereq_summary[256];
    bool shortcut_created;
    uint64_t elapsed_sec;
} gui_done_info_t;

typedef struct gui_settings_state {
    char id[128];
    char name[256];
    char icon[1024];
    uint32_t fps_idx;   /* 0=Sin límite, 1=30, 2=60, 3=120, 4=144 */
    uint32_t vsync_idx; /* 0=auto, 1=on, 2=off */
    bool fsr;
    bool hud;
    bool gamemode;
    bool offline; /* !network */
    bool ntsync;
    bool saving;
    bool launch_after_save;
    char status[256];
    bool status_is_error;
} gui_settings_state_t;

typedef enum gui_event_kind {
    GUI_EV_NONE = 0,
    GUI_EV_CATALOG_OK,
    GUI_EV_CATALOG_ERR,
    GUI_EV_COVER_READY,
    GUI_EV_PICK_COVER,
    GUI_EV_GAME_DELETED,
    GUI_EV_PICK_LIBRARY,
    GUI_EV_LIBRARY_SAVED,
    GUI_EV_PLAN_OK,
    GUI_EV_PLAN_ERR,
    GUI_EV_SETTINGS_OK,
    GUI_EV_SETTINGS_ERR,
    GUI_EV_SETTINGS_SAVED,
    GUI_EV_PICK_SETUP,
    GUI_EV_PICK_FOLDER,
    GUI_EV_INSTALL_LINE,
    GUI_EV_INSTALL_EXIT
} gui_event_kind_t;

typedef struct gui_event {
    gui_event_kind_t kind;
    int code;
    bool flag;
    char *text; /* heap-owned, freed on drain */
} gui_event_t;

typedef struct gui_app {
    gpui_window_t *win;
    char smg_bin[1024];
    bool use_current_display;
    bool settings_mode;
    bool catalog_mode;

    gui_screen_t screen;
    gui_catalog_state_t catalog;
    gui_plan_t plan;
    gui_install_state_t inst;
    gui_done_info_t done;
    gui_settings_state_t settings;
    gui_scan_info_t red_scan;

    char error_msg[512];
    int error_code;

    /* App brand logo PNG surface */
    gpui_surface_t *brand_surf;
    bool brand_valid;

    /* Game icon PNG surface */
    gpui_surface_t *icon_surf;
    char icon_loaded[1024];
    bool icon_valid;

    /* Scroll state per view */
    gpui_kit_scroll_state_t scroll;

    /* Active background subprocess + event queue */
    pthread_mutex_t mu;
    gui_event_t events[SMG_GUI_MAX_EVENTS];
    size_t ev_head;
    size_t ev_count;

    pid_t child_pid;
    bool cancel_requested;
    bool worker_busy;
    bool close_requested;
    atomic_bool shutting_down;
} gui_app_t;

void gui_app_init(gui_app_t *app, gpui_window_t *win, bool use_current_display);
void gui_app_destroy(gui_app_t *app);

void gui_discover_smg_bin(char *out, size_t out_cap);
double gui_now_sec(void);

/* Transfer speed/ETA sliding window */
void gui_transfer_reset(gui_transfer_t *tr);
void gui_transfer_push(gui_transfer_t *tr, double now_sec, uint64_t bytes);
double gui_transfer_speed_bps(const gui_transfer_t *tr, int step, double now_sec);
double gui_transfer_eta_sec(const gui_transfer_t *tr, int step, double now_sec,
                            uint64_t done_bytes, uint64_t total_bytes);

/* Formatting & filesystem helpers */
void gui_fmt_gb(uint64_t bytes, char *out, size_t cap);
void gui_fmt_speed(double bps, char *out, size_t cap);
void gui_fmt_duration(uint64_t secs, char *out, size_t cap);
void gui_fmt_eta(double secs, char *out, size_t cap);
void gui_shorten_path(const char *path, char *out, size_t cap);
bool gui_free_space_bytes(const char *path, uint64_t *out_bytes);
void gui_refresh_icon(gui_app_t *app, const char *icon_path);

/* Event queue + JSON parsers (exposed for headless tests) */
void gui_push_event(gui_app_t *app, gui_event_kind_t kind, int code, bool flag, const char *text);
void gui_drain_events(gui_app_t *app);
bool gui_parse_catalog_json(gui_app_t *app, const char *json, char *err_buf, size_t err_cap);
bool gui_parse_plan_json(gui_app_t *app, const char *json, char *err_buf, size_t err_cap);
bool gui_parse_settings_json(gui_app_t *app, const char *json, char *err_buf, size_t err_cap);
void gui_apply_install_line(gui_app_t *app, const char *line);

/* Asynchronous actions & catalog helpers */
void gui_start_catalog_load(gui_app_t *app);
void gui_start_cover_fetch(gui_app_t *app);
void gui_start_pick_cover(gui_app_t *app, const char *game_id);
bool gui_apply_custom_cover(gui_app_t *app, const char *game_id, const char *src_path,
                            char *err_buf, size_t err_cap);
void gui_start_game_delete(gui_app_t *app, const char *game_id, bool delete_files);
void gui_start_pick_library(gui_app_t *app);
void gui_start_library_set(gui_app_t *app, const char *dir_path);
void gui_return_to_catalog(gui_app_t *app, bool refresh);
void gui_send_install_to_background(gui_app_t *app);
void gui_open_active_install(gui_app_t *app);
bool gui_resolve_dropped_setup(const char *path, char *out_setup, size_t cap);
void gui_on_file_drop(gpui_window_t *win, const char *const *paths, size_t count, void *user_data);
void gui_start_plan(gui_app_t *app, const char *setup_path);
void gui_start_settings_load(gui_app_t *app, const char *game_id);
void gui_start_settings_save(gui_app_t *app, bool launch_after);
void gui_start_install(gui_app_t *app, bool accept_risk, bool packages_only);
void gui_start_pick_setup(gui_app_t *app);
void gui_start_pick_folder(gui_app_t *app);
void gui_cancel_install(gui_app_t *app);
void gui_launch_game(gui_app_t *app, const char *game_id);
void gui_launch_game_keep_open(gui_app_t *app, const char *game_id, const char *game_name);
void gui_open_folder(const char *path);

#endif /* SMG_GUI_STATE_H */
