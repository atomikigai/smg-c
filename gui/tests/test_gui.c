/* SPDX-License-Identifier: GPL-3.0-only */
#include "gpui/test.h"
#include "gui_state.h"
#include "gui_views.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void maybe_dump(gpui_test_t *t, const char *name) {
    const char *dir = getenv("SMG_GUI_DUMP_DIR");
    if (!dir || !*dir) return;
    char path[512];
    snprintf(path, sizeof(path), "%s/%s.png", dir, name);
    gpui_window_save_png(gpui_test_window(t), path);
}

int main(void) {
    gui_apply_theme();

    gui_app_t app;
    gui_app_init(&app, NULL, false);

    gpui_test_options_t opts = { .width = 820, .height = 560, .name = "smg-gui" };
    gpui_test_t *t = gpui_test_begin(&opts, gui_render, &app);
    if (!t) {
        fprintf(stderr, "gpui_test_begin failed\n");
        return 1;
    }
    app.win = gpui_test_window(t);
    gpui_window_set_file_drop_cb(app.win, gui_on_file_drop, &app);

    /* 0. Catalog screen: empty state, populated state, search, drag overlay, drop resolution */
    gpui_test_frames(t, 2);
    gpui_test_expect(t, app.screen == SCREEN_CATALOG, "expected SCREEN_CATALOG default");
    gpui_test_expect_exists(t, GPUI_ROLE_BUTTON, "Elegir instalador…");
    gpui_test_expect_exists(t, GPUI_ROLE_BUTTON, "Cambiar ruta…");
    gpui_test_expect_exists(t, GPUI_ROLE_BUTTON, "Instalar juego");
    gpui_test_expect_exists(t, GPUI_ROLE_BUTTON, "Minimizar ventana");
    gpui_test_expect_exists(t, GPUI_ROLE_BUTTON, "Maximizar ventana");
    gpui_test_expect_exists(t, GPUI_ROLE_BUTTON, "Cerrar ventana");
    gpui_test_expect_audit_clean(t);
    maybe_dump(t, "catalog-empty");

    const char *cat_json =
        "{"
        "\"library\":\"/tmp/mis-juegos\","
        "\"library_configured\":true,"
        "\"library_free_bytes\":652835028992,"
        "\"games\":["
        "  {\"id\":\"resident-evil-requiem\",\"name\":\"Resident Evil Requiem\",\"status\":\"installed\","
        "   \"destination\":\"/tmp/mis-juegos/resident-evil-requiem\",\"setup\":\"/tmp/re/setup.exe\","
        "   \"executable\":\"/tmp/mis-juegos/resident-evil-requiem/re9.exe\","
        "   \"runtime\":\"/opt/Proton - Experimental\",\"game_dir\":\"\","
        "   \"icon\":null,\"cover\":null,\"verified_files\":57,"
        "   \"updated_at_unix_ms\":1796577656103,\"setup_exists\":true,\"dest_exists\":true},"
        "  {\"id\":\"grand-theft-auto-vi\",\"name\":\"Grand Theft Auto VI\",\"status\":\"install_failed\","
        "   \"destination\":\"/tmp/mis-juegos/GTA VI\",\"setup\":\"/tmp/gta6/setup.exe\","
        "   \"executable\":null,\"runtime\":\"/opt/Proton - Experimental\",\"game_dir\":\"\","
        "   \"icon\":null,\"cover\":null,\"verified_files\":0,"
        "   \"updated_at_unix_ms\":1796588340506,\"setup_exists\":true,\"dest_exists\":true}"
        "]"
        "}";
    gui_push_event(&app, GUI_EV_CATALOG_OK, 0, false, cat_json);
    gpui_test_frames(t, 3);
    gpui_test_expect(t, app.catalog.count == 2, "expected 2 catalog games");
    gpui_test_expect(t, app.catalog.library_configured == true, "expected library_configured=true");
    gpui_test_expect_exists(t, GPUI_ROLE_BUTTON, "Jugar Resident Evil Requiem");
    gpui_test_expect_exists(t, GPUI_ROLE_BUTTON, "Opciones de Resident Evil Requiem");
    gpui_test_expect_exists(t, GPUI_ROLE_BUTTON, "Opciones de Grand Theft Auto VI");
    gpui_test_expect_audit_clean(t);
    maybe_dump(t, "catalog");

    /* Open 3-dot dropdown menu on first DVD cover */
    gpui_test_click(t, GPUI_ROLE_BUTTON, "Opciones de Resident Evil Requiem");
    gpui_test_frames(t, 2);
    gpui_test_expect(t, app.catalog.items[0].menu_open == true, "expected 3-dot menu open");
    gpui_test_expect_exists(t, GPUI_ROLE_MENU_ITEM, "Propiedades");
    gpui_test_expect_exists(t, GPUI_ROLE_MENU_ITEM, "Cambiar carátula…");
    gpui_test_expect_exists(t, GPUI_ROLE_MENU_ITEM, "Eliminar juego…");
    gpui_test_expect_audit_clean(t);
    maybe_dump(t, "catalog-menu");

    /* Open Properties modal from menu */
    gpui_test_click(t, GPUI_ROLE_MENU_ITEM, "Propiedades");
    gpui_test_frames(t, 2);
    gpui_test_expect(t, app.catalog.props_open == true && app.catalog.props_idx == 0,
                     "expected properties modal open");
    gpui_test_expect_exists(t, GPUI_ROLE_BUTTON, "Cambiar carátula…");
    gpui_test_expect_exists(t, GPUI_ROLE_BUTTON, "Cerrar");
    gpui_test_expect_audit_clean(t);
    maybe_dump(t, "catalog-props");
    gpui_test_click(t, GPUI_ROLE_BUTTON, "Cerrar");
    gpui_test_frames(t, 2);
    gpui_test_expect(t, app.catalog.props_open == false, "expected properties modal closed");

    /* Open Delete confirmation modal from 3-dot menu */
    gpui_test_click(t, GPUI_ROLE_BUTTON, "Opciones de Grand Theft Auto VI");
    gpui_test_frames(t, 2);
    gpui_test_click(t, GPUI_ROLE_MENU_ITEM, "Eliminar juego…");
    gpui_test_frames(t, 2);
    gpui_test_expect(t, app.catalog.delete_open == true && app.catalog.delete_idx == 1,
                     "expected delete modal open");
    gpui_test_expect_exists(t, GPUI_ROLE_CHECKBOX, "Eliminar también los archivos del juego en disco");
    gpui_test_expect_exists(t, GPUI_ROLE_BUTTON, "Eliminar");
    gpui_test_expect_audit_clean(t);
    maybe_dump(t, "catalog-delete");
    gpui_test_click(t, GPUI_ROLE_BUTTON, "Cancelar");
    gpui_test_frames(t, 2);
    gpui_test_expect(t, app.catalog.delete_open == false, "expected delete modal closed");

    /* Drag-and-drop overlay visual state */
    gpui_window_set_dragging_files(app.win, true);
    gpui_test_frames(t, 2);
    gpui_test_expect(t, gpui_window_is_dragging_files(app.win) == true, "expected dragging_files=true");
    gpui_test_expect_audit_clean(t);
    maybe_dump(t, "catalog-dnd");
    gpui_window_set_dragging_files(app.win, false);
    gpui_test_frames(t, 2);

    /* Drop invalid path shows drop_error without leaving catalog */
    const char *bad_drop[1] = { "/tmp/nonexistent-readme.txt" };
    gpui_window_dispatch_file_drop(app.win, bad_drop, 1);
    gpui_test_frames(t, 2);
    gpui_test_expect(t, app.screen == SCREEN_CATALOG, "invalid drop stays in catalog");
    gpui_test_expect(t, app.catalog.drop_error[0] != '\0', "expected drop_error message");

    /* Library saved event updates default folder cleanly */
    gui_push_event(&app, GUI_EV_LIBRARY_SAVED, 0, false, "/tmp/nueva-biblioteca");
    gpui_test_frames(t, 2);
    gpui_test_expect(t, strcmp(app.catalog.library, "/tmp/nueva-biblioteca") == 0, "expected updated library path");

    /* 1. Choose screen (legacy standalone screen) */
    app.screen = SCREEN_CHOOSE;
    gpui_test_frames(t, 2);
    gpui_test_expect_exists(t, GPUI_ROLE_BUTTON, "Elegir instalador…");
    gpui_test_expect_audit_clean(t);

    /* 2. Loading screen */
    app.screen = SCREEN_LOADING;
    gpui_test_frames(t, 2);
    gpui_test_expect_audit_clean(t);

    /* 3. Prepare screen via real smg plan JSON */
    const char *plan_json =
        "{"
        "\"setup\":\"/tmp/test/setup.exe\","
        "\"installer\":\"inno\","
        "\"app_name\":\"Hades II\","
        "\"id\":\"hades-ii\","
        "\"library\":\"/tmp/games\","
        "\"dest\":\"/tmp/games/hades-ii\","
        "\"bins_bytes\":5368709120,"
        "\"free_bytes\":53687091200,"
        "\"installed\":false,"
        "\"components\":["
        "  {\"name\":\"main\",\"description\":\"Juego principal\",\"default\":true,\"fixed\":true,\"redist\":false},"
        "  {\"name\":\"voices_es\",\"description\":\"Voces en español\",\"default\":false,\"fixed\":false,\"redist\":false}"
        "],"
        "\"prerequisites\":["
        "  {\"id\":\"vcredist-2022\",\"name\":\"Visual C++ 2022\",\"version\":\"14.40\"}"
        "]"
        "}";
    gui_push_event(&app, GUI_EV_PLAN_OK, 0, false, plan_json);
    gpui_test_frames(t, 3);
    gpui_test_expect(t, app.screen == SCREEN_PREPARE, "expected SCREEN_PREPARE");
    gpui_test_expect_exists(t, GPUI_ROLE_BUTTON, "Instalar");
    gpui_test_expect_exists(t, GPUI_ROLE_BUTTON, "Cambiar…");
    gpui_test_expect_exists(t, GPUI_ROLE_CHECKBOX, "Crear acceso directo en el menú y el Escritorio");
    gpui_test_expect_exists(t, GPUI_ROLE_CHECKBOX, "Voces en español");
    gpui_test_expect_audit_clean(t);
    maybe_dump(t, "prepare");
    gpui_test_click(t, GPUI_ROLE_CHECKBOX, "Voces en español");
    gpui_test_expect(t, app.plan.components[1].selected == true, "expected component toggled on");
    gpui_test_click(t, GPUI_ROLE_CHECKBOX, "Crear acceso directo en el menú y el Escritorio");
    gpui_test_expect(t, app.plan.create_shortcut == false, "expected shortcut toggled off");

    /* 4. Installing screen driven by real NDJSON events + background mode in catalog */
    app.screen = SCREEN_INSTALLING;
    app.inst.active = true;
    snprintf(app.inst.game_id, sizeof(app.inst.game_id), "grand-theft-auto-vi");
    snprintf(app.inst.game_name, sizeof(app.inst.game_name), "Grand Theft Auto VI");
    app.inst.start_sec = gui_now_sec() - 25.0;
    gui_push_event(&app, GUI_EV_INSTALL_LINE, 0, false,
                   "{\"event\":\"step\",\"n\":2,\"total\":6,\"label\":\"Analizando el instalador sin ejecutarlo\"}");
    gui_push_event(&app, GUI_EV_INSTALL_LINE, 0, false,
                   "{\"event\":\"scan\",\"app\":\"Hades II\",\"verdict\":\"clean\",\"findings\":[],"
                   "\"clamav\":{\"status\":\"clean\",\"detections\":0},"
                   "\"yara\":{\"status\":\"clean\",\"detections\":0},\"embedded\":2}");
    gui_push_event(&app, GUI_EV_INSTALL_LINE, 0, false,
                   "{\"event\":\"step\",\"n\":3,\"total\":6,\"label\":\"Extrayendo archivos del juego\"}");
    gui_push_event(&app, GUI_EV_INSTALL_LINE, 0, false,
                   "{\"event\":\"byte_progress\",\"n\":3,\"read_bytes\":2684354560,\"total_bytes\":5368709120}");
    gui_push_event(&app, GUI_EV_INSTALL_LINE, 0, false,
                   "{\"event\":\"archive\",\"name\":\"fg-01.bin\"}");
    gpui_test_frames(t, 3);
    gpui_test_expect(t, app.inst.step == 3, "expected step 3");
    gpui_test_expect(t, app.inst.percent >= 49.0f && app.inst.percent <= 51.0f,
                     "expected ~50%% progress, got %.1f", (double)app.inst.percent);
    gpui_test_expect_exists(t, GPUI_ROLE_BUTTON, "Segundo plano");
    gpui_test_expect_exists(t, GPUI_ROLE_BUTTON, "Cancelar");
    gpui_test_expect_exists(t, GPUI_ROLE_PROGRESSBAR, "Progreso de instalación");
    gpui_test_expect_audit_clean(t);
    maybe_dump(t, "installing");

    /* Send install to background -> live dock in catalog + return via Ver progreso */
    gpui_test_click(t, GPUI_ROLE_BUTTON, "Segundo plano");
    gpui_test_frames(t, 2);
    gpui_test_expect(t, app.screen == SCREEN_CATALOG && app.inst.active == true,
                     "expected SCREEN_CATALOG with active background install");
    gpui_test_expect_exists(t, GPUI_ROLE_BUTTON, "Ver progreso");
    gpui_test_expect_exists(t, GPUI_ROLE_PROGRESSBAR, "Progreso de instalación en segundo plano");
    gpui_test_expect_audit_clean(t);
    maybe_dump(t, "catalog-bg-install");
    gpui_test_click(t, GPUI_ROLE_BUTTON, "Ver progreso");
    gpui_test_frames(t, 2);
    gpui_test_expect(t, app.screen == SCREEN_INSTALLING, "expected return to SCREEN_INSTALLING");
    app.catalog_mode = false;

    /* 5. Red verdict screen via error code 51 */
    gui_push_event(&app, GUI_EV_INSTALL_LINE, 0, false,
                   "{\"event\":\"scan\",\"app\":\"Hades II\",\"verdict\":\"red\","
                   "\"findings\":[{\"severity\":\"high\",\"kind\":\"yara\",\"detail\":\"SuspiciousLoader\"}],"
                   "\"clamav\":{\"status\":\"clean\",\"detections\":0},"
                   "\"yara\":{\"status\":\"match\",\"detections\":1},\"embedded\":1}");
    gui_push_event(&app, GUI_EV_INSTALL_LINE, 0, false,
                   "{\"event\":\"error\",\"code\":51,\"message\":\"veredicto rojo\"}");
    gpui_test_frames(t, 3);
    gpui_test_expect(t, app.screen == SCREEN_RED, "expected SCREEN_RED");
    gpui_test_expect_exists(t, GPUI_ROLE_BUTTON, "Cancelar");
    gpui_test_expect_exists(t, GPUI_ROLE_BUTTON, "Instalar igualmente");
    gpui_test_expect_audit_clean(t);

    /* 6. Done screen */
    gui_push_event(&app, GUI_EV_INSTALL_LINE, 0, false, "{\"event\":\"verified\",\"files\":142}");
    gui_push_event(&app, GUI_EV_INSTALL_LINE, 0, false,
                   "{\"event\":\"done\",\"id\":\"hades-ii\",\"dest\":\"/tmp/games/hades-ii\","
                   "\"shortcuts\":[\"/tmp/hades.desktop\"],\"seconds\":42}");
    gpui_test_frames(t, 3);
    gpui_test_expect(t, app.screen == SCREEN_DONE, "expected SCREEN_DONE");
    gpui_test_expect(t, app.done.verified_files == 142, "expected 142 verified files");
    gpui_test_expect(t, app.done.shortcut_created == true, "expected shortcut_created");
    gpui_test_expect_exists(t, GPUI_ROLE_BUTTON, "Abrir carpeta");
    gpui_test_expect_exists(t, GPUI_ROLE_BUTTON, "Ajustes");
    gpui_test_expect_exists(t, GPUI_ROLE_BUTTON, "Jugar");
    gpui_test_expect_audit_clean(t);
    maybe_dump(t, "done");

    /* 7. Settings screen via real smg settings JSON */
    const char *settings_json =
        "{"
        "\"game\":\"hades-ii\","
        "\"name\":\"Hades II\","
        "\"icon\":null,"
        "\"fps_limit\":60,"
        "\"vsync\":\"auto\","
        "\"hud\":false,"
        "\"fsr\":true,"
        "\"gamemode\":true,"
        "\"network\":false,"
        "\"ntsync\":true"
        "}";
    gui_push_event(&app, GUI_EV_SETTINGS_OK, 0, false, settings_json);
    gpui_test_frames(t, 3);
    gpui_test_expect(t, app.screen == SCREEN_SETTINGS, "expected SCREEN_SETTINGS");
    gpui_test_expect(t, app.settings.fps_idx == 2, "expected fps_idx=2 (60)");
    gpui_test_expect(t, app.settings.fsr == true && app.settings.offline == true, "expected fsr & offline");
    gpui_test_expect_exists(t, GPUI_ROLE_BUTTON, "Guardar");
    gpui_test_expect_exists(t, GPUI_ROLE_BUTTON, "Guardar y jugar");
    gpui_test_expect_exists(t, GPUI_ROLE_BUTTON, "Reparar paquetes");
    gpui_test_expect_audit_clean(t);
    maybe_dump(t, "settings");

    /* Toggle MangoHud switch */
    gpui_test_click(t, GPUI_ROLE_SWITCH, "Mostrar FPS (MangoHud)");
    gpui_test_expect(t, app.settings.hud == true, "expected hud toggled on");

    /* 8. Failed screen */
    gui_push_event(&app, GUI_EV_INSTALL_LINE, 0, false,
                   "{\"event\":\"error\",\"code\":40,\"message\":\"espacio insuficiente en disco\"}");
    gpui_test_frames(t, 3);
    gpui_test_expect(t, app.screen == SCREEN_FAILED, "expected SCREEN_FAILED");
    gpui_test_expect_exists(t, GPUI_ROLE_BUTTON, "Cerrar");
    gpui_test_expect_exists(t, GPUI_ROLE_BUTTON, "Reintentar");
    gpui_test_expect_audit_clean(t);

    int rc = gpui_test_end(t);
    app.win = NULL;
    gui_app_destroy(&app);
    return rc;
}
