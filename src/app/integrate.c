/* SPDX-License-Identifier: GPL-3.0-only */
#include "app/integrate.h"
#include "app/install.h"
#include "common/smg_fs.h"
#include "common/smg_proc.h"

#include <unistd.h>

static char *escape_nemo_spaces(const char *s) {
    smg_buf_t b;
    smg_buf_init(&b);
    for (const char *p = s; *p; p++) {
        if (*p == ' ') smg_buf_append_str(&b, "\\s");
        else smg_buf_append_ch(&b, *p);
    }
    return smg_buf_detach_cstr(&b);
}

static char *xdg_data_home_or_err(smg_err_t *err) {
    const char *xdg = getenv("XDG_DATA_HOME");
    if (xdg && xdg[0] == '/') return smg_strdup(xdg);
    const char *home = getenv("HOME");
    if (home && home[0] == '/') return smg_path_join(home, ".local/share");
    *err = smg_err_new(23, "define HOME");
    return NULL;
}

static void notify_desktop(const char *summary, const char *body, const char *icon) {
    const char *argv[] = { "notify-send", "-a", "secure-my-games", "-i", icon, summary, body, NULL };
    (void)smg_proc_ok(argv, 3000);
}

smg_err_t smg_integrate_cli(bool remove) {
    smg_err_t err = SMG_OK;
    char *data = xdg_data_home_or_err(&err);
    if (!data) return err;

    char *nemo_p = smg_path_join(data, "nemo/actions/smg-instalar.nemo_action");
    char *app_p  = smg_path_join(data, "applications/smg-catalogo.desktop");
    char *old_p  = smg_path_join(data, "applications/smg-instalador.desktop");
    char *kde_p  = smg_path_join(data, "kio/servicemenus/smg-instalar.desktop");
    char *app_d  = smg_path_join(data, "applications");

    if (remove) {
        unlink(nemo_p);
        unlink(app_p);
        unlink(old_p);
        unlink(kde_p);
        const char *upd[] = { "update-desktop-database", app_d, NULL };
        (void)smg_proc_ok(upd, 5000);
        const char *kbc[] = { "kbuildsycoca6", "--noincremental", NULL };
        (void)smg_proc_ok(kbc, 5000);
        puts("Integración retirada del menú contextual");
        free(nemo_p); free(app_p); free(old_p); free(kde_p); free(app_d); free(data);
        return SMG_OK;
    }

    char *smg_path = NULL;
    const char *home = getenv("HOME");
    if (home && home[0] == '/') {
        char *cand = smg_path_join(home, ".local/bin/smg");
        if (cand && smg_path_is_file(cand)) smg_path = cand;
        else free(cand);
    }
    if (!smg_path) {
        char *self = smg_resolve_self_exe();
        smg_path = self ? self : smg_strdup("smg");
    }

    char *program = NULL;
    const char *args = "";
    const char *label = "";
    bool packaged = false;

    const char *appimage = getenv("APPIMAGE");
    if (appimage && appimage[0] == '/' && smg_path_is_file(appimage)) {
        program = smg_strdup(appimage);
        args = getenv("APPIMAGE_EXTRACT_AND_RUN") ? " --appimage-extract-and-run" : "";
        label = "ventana gráfica (AppImage)";
        packaged = true;
    } else {
        char *par = smg_path_parent(smg_path);
        char *gui = par ? smg_path_join(par, "smg-gui") : NULL;
        free(par);
        if (gui && smg_path_is_file(gui)) {
            program = gui;
            args = "";
            label = "ventana gráfica (smg-gui)";
        } else {
            free(gui);
            program = smg_strdup(smg_path);
            args = " install-ui";
            label = "terminal (instala smg-gui para la ventana gráfica)";
        }
    }

    if (!packaged && strstr(smg_path, "/build/")) {
        fprintf(stderr, "smg: aviso: se usará %s; ejecuta 'make install' para instalar en ~/.local/bin\n", smg_path);
    }

    char *nemo_exec = escape_nemo_spaces(program);
    char *nemo_txt = smg_asprintf(
        "[Nemo Action]\n"
        "Name=Instalar con SMG\n"
        "Comment=Analiza el instalador y lo instala aislado (sin red, sin acceso a tu HOME)\n"
        "Exec=%s%s %%F\n"
        "Icon-Name=smg-catalogo\n"
        "Selection=s\n"
        "Extensions=exe;\n"
        "Quote=double\n", nemo_exec, args);
    free(nemo_exec);

    char *app_txt = smg_asprintf(
        "[Desktop Entry]\n"
        "Type=Application\n"
        "Version=1.0\n"
        "Name=SMG\n"
        "GenericName=Secure My Games\n"
        "Comment=Catálogo e instalador aislado de juegos Windows en Linux\n"
        "Exec=\"%s\"%s %%f\n"
        "Icon=smg-catalogo\n"
        "Terminal=false\n"
        "StartupWMClass=smg-catalogo\n"
        "MimeType=application/vnd.microsoft.portable-executable;application/x-ms-dos-executable;application/x-msdownload;application/x-dosexec;\n"
        "Categories=Game;Utility;\n", program, args);

    char *kde_txt = smg_asprintf(
        "[Desktop Entry]\n"
        "Type=Service\n"
        "MimeType=application/vnd.microsoft.portable-executable;application/x-ms-dos-executable;application/x-msdownload;application/x-dosexec;\n"
        "Actions=smgInstall;\n"
        "X-KDE-Priority=TopLevel\n\n"
        "[Desktop Action smgInstall]\n"
        "Name=Instalar con SMG\n"
        "Icon=smg-catalogo\n"
        "Exec=\"%s\"%s %%f\n", program, args);

    /* Remove legacy duplicate desktop entry if present */
    unlink(old_p);

    err = smg_atomic_write(nemo_p, nemo_txt, strlen(nemo_txt), 0644);
    if (smg_is_ok(err)) err = smg_atomic_write(app_p, app_txt, strlen(app_txt), 0644);
    if (smg_is_ok(err)) err = smg_atomic_write(kde_p, kde_txt, strlen(kde_txt), 0755);

    if (smg_is_ok(err)) {
        const char *upd[] = { "update-desktop-database", app_d, NULL };
        (void)smg_proc_ok(upd, 5000);
        const char *kbc[] = { "kbuildsycoca6", "--noincremental", NULL };
        (void)smg_proc_ok(kbc, 5000);
        printf("Se abrirá en: %s\n", label);
        puts("Clic derecho en un .exe → «Instalar con SMG» (y en «Abrir con»)");
        printf("  %s\n  %s\n  %s\n", nemo_p, app_p, kde_p);
    }

    free(nemo_txt); free(app_txt); free(kde_txt);
    free(program); free(smg_path);
    free(nemo_p); free(app_p); free(old_p); free(kde_p); free(app_d); free(data);
    return err;
}

smg_err_t smg_install_ui_cli(const char *setup_path) {
    if (!isatty(STDIN_FILENO)) {
        const char *gt_chk[] = { "gnome-terminal", "--version", NULL };
        bool has_gt = smg_proc_ok(gt_chk, 3000);
        smg_strvec_t argv;
        smg_strvec_init(&argv);
        smg_strvec_push_dup(&argv, "setsid");
        smg_strvec_push_dup(&argv, "-f");
        if (has_gt) {
            smg_strvec_push_dup(&argv, "gnome-terminal");
            smg_strvec_push_dup(&argv, "--title=secure-my-games");
            smg_strvec_push_dup(&argv, "--");
        } else {
            smg_strvec_push_dup(&argv, "x-terminal-emulator");
            smg_strvec_push_dup(&argv, "-e");
        }
        const char *appimage = getenv("APPIMAGE");
        if (appimage && appimage[0] == '/' && smg_path_is_file(appimage)) {
            smg_strvec_push_dup(&argv, appimage);
            if (getenv("APPIMAGE_EXTRACT_AND_RUN")) smg_strvec_push_dup(&argv, "--appimage-extract-and-run");
            smg_strvec_push_dup(&argv, "--cli");
        } else {
            char *self = smg_resolve_self_exe();
            smg_strvec_push_take(&argv, self ? self : smg_strdup("smg"));
        }
        smg_strvec_push_dup(&argv, "install-ui");
        smg_strvec_push_dup(&argv, setup_path);

        const char **ptrs = calloc(argv.len + 1, sizeof(char *));
        for (size_t i = 0; i < argv.len; i++) ptrs[i] = argv.items[i];
        int sp_err = 0;
        pid_t pid = smg_proc_spawn_fds(ptrs, -1, -1, -1, false, &sp_err);
        free(ptrs);
        smg_strvec_free(&argv);
        if (pid < 0) {
            notify_desktop("secure-my-games", "No hay terminal (x-terminal-emulator); ejecuta smg install a mano", "dialog-error");
            return smg_err_new(68, "no se encontró x-terminal-emulator");
        }
        return SMG_OK;
    }

    char *par = smg_path_parent(setup_path);
    const char *name = (par && strcmp(par, ".") != 0) ? smg_path_basename(par) : smg_path_basename(setup_path);
    printf("secure-my-games — instalando: %s\n\n", name);
    fflush(stdout);

    smg_install_opts_t opts;
    memset(&opts, 0, sizeof(opts));
    opts.setup = setup_path;
    opts.timeout_s = 7200;

    smg_err_t err = smg_install_execute(&opts);
    if (!smg_is_ok(err) && err.code == 51) {
        puts("\nEl análisis ha dado veredicto ROJO (arriba tienes los motivos).");
        fputs("¿Instalar igualmente dentro de la caja? Escribe 'si' para continuar: ", stdout);
        fflush(stdout);
        char line[128];
        if (fgets(line, sizeof(line), stdin)) {
            char *tr = smg_str_trim_dup(line);
            if (tr && smg_str_eq_ci(tr, "si")) {
                smg_err_free(&err);
                opts.accept_risk = true;
                err = smg_install_execute(&opts);
            }
            free(tr);
        }
    }

    if (smg_is_ok(err)) {
        char *body = smg_asprintf("%s: tienes el acceso en el menú y el Escritorio", name);
        notify_desktop("Juego instalado", body, "applications-games");
        free(body);
        puts("\nListo. Ábrelo desde el acceso directo del Escritorio o del menú.");
    } else {
        char *body = smg_asprintf("%s: %s", name, err.msg ? err.msg : "");
        notify_desktop("No se pudo instalar", body, "dialog-error");
        free(body);
        printf("\nsmg: %s\n", err.msg ? err.msg : "");
    }

    fputs("\nPulsa Enter para cerrar esta ventana…", stdout);
    fflush(stdout);
    char dummy[16];
    if (!fgets(dummy, sizeof(dummy), stdin)) { /* ignore EOF */ }
    free(par);
    return err;
}
