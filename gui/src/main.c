/* SPDX-License-Identifier: GPL-3.0-only */
#include "gui_state.h"
#include "gui_views.h"

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void print_usage(void) {
    puts("Uso:\n"
         "  smg-gui [--use-current-display] [setup.exe]\n"
         "  smg-gui --settings <game-id>\n"
         "\n"
         "Opciones:\n"
         "  --settings <id>        Abre los ajustes del juego instalado\n"
         "  --use-current-display  Usa la pantalla actual para instaladores no nativos\n"
         "  -h, --help             Muestra esta ayuda");
}

int main(int argc, char **argv) {
    signal(SIGPIPE, SIG_IGN);

    const char *setup_path = NULL;
    const char *settings_id = NULL;
    bool use_current_display = false;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            print_usage();
            return 0;
        } else if (strcmp(argv[i], "--use-current-display") == 0) {
            use_current_display = true;
        } else if (strcmp(argv[i], "--settings") == 0 && i + 1 < argc) {
            settings_id = argv[++i];
        } else if (argv[i][0] == '-') {
            fprintf(stderr, "smg-gui: opción desconocida: %s\n", argv[i]);
            return 2;
        } else if (!setup_path) {
            setup_path = argv[i];
        }
    }

    bool is_settings = (settings_id != NULL && settings_id[0] != '\0');
    bool is_setup = (setup_path != NULL && setup_path[0] != '\0');
    bool is_catalog = !is_settings && !is_setup;

    gpui_window_options_t opts = gpui_window_options_default();
    opts.app_id = "smg-catalogo";
    if (is_settings) {
        opts.title = "SMG — Ajustes";
        opts.width = 640;
        opts.height = 780;
    } else if (is_setup) {
        opts.title = "SMG — Instalar";
        opts.width = 640;
        opts.height = 640;
    } else {
        opts.title = "SMG";
        opts.width = 820;
        opts.height = 560;
    }
    opts.resizable = true;
    opts.vsync = true;
    opts.client_decorations = true;

    gpui_window_t *win = gpui_window_create(&opts);
    if (!win) {
        fprintf(stderr, "smg-gui: no se pudo crear la ventana GPUI-C\n");
        return 1;
    }

    gui_apply_theme();

    gui_app_t app;
    gui_app_init(&app, win, use_current_display);
    app.settings_mode = is_settings;
    app.catalog_mode = is_catalog;

    gpui_window_set_render_cb(win, gui_render, &app);
    gpui_window_set_key_cb(win, gui_on_global_key, &app);
    gpui_window_set_file_drop_cb(win, gui_on_file_drop, &app);

    if (is_settings) {
        gui_start_settings_load(&app, settings_id);
    } else if (is_setup) {
        gui_start_plan(&app, setup_path);
    } else {
        gui_start_catalog_load(&app);
    }

    int rc = gpui_window_run(win);

    gui_app_destroy(&app);
    gpui_window_destroy(win);
    return rc;
}
