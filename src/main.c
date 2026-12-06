/* SPDX-License-Identifier: GPL-3.0-only */
/* smg — High-Performance Low-Latency C17 + x86_64 ASM rewrite of secure-my-games */
#include "app/audit.h"
#include "app/doctor.h"
#include "app/inspect.h"
#include "app/install.h"
#include "app/integrate.h"
#include "app/native.h"
#include "app/prefix.h"
#include "app/prerequisites.h"
#include "app/run.h"
#include "app/runtime.h"
#include "app/sandbox.h"
#include "app/scan.h"
#include "app/shortcut.h"
#include "codecs/archive.h"
#include "common/smg_types.h"

#include <signal.h>

static void print_help(void) {
    puts("smg " SMG_VERSION " — Juegos Windows en Linux (C17 + x86_64 ASM)\n"
         "\nUso: smg <COMANDO> [OPCIONES]\n"
         "\nComandos:\n"
         "  install        Instala un juego: verifica, analiza y desempaqueta dentro de la caja\n"
         "  archive        Inspecciona o extrae archivos FreeArc, SREP v3, XTool y Magic2\n"
         "  run            Juega: lanza el juego en su caja con DXVK/VKD3D, fsync y GameMode\n"
         "  prerequisites  Instala o repara paquetes oficiales dentro del prefix del juego\n"
         "  settings       Muestra o cambia los ajustes de un juego (FPS, V-Sync, HUD, FSR, red…)\n"
         "  audit          Analiza un juego ya instalado (PE, ClamAV, YARA, autoarranques)\n"
         "  integrate      Añade al clic derecho de los .exe «Instalar con secure-my-games»\n"
         "  plan           Información rápida de un instalador para mostrar antes de instalar (JSON)\n"
         "  install-ui     Instala mostrando el progreso en una ventana\n"
         "  shortcut       Crea (o con --remove borra) el acceso directo de un juego instalado\n"
         "  pad-check      Comprueba qué mandos vería un juego dentro de su caja (XInput)\n"
         "  box-check      Comprueba desde dentro qué puede ver la caja de un juego\n"
         "  library        Carpeta donde se instalan los juegos (set / show)\n"
         "  catalog        Lista los juegos registrados y la biblioteca por defecto [--json]\n"
         "  scan           Analiza un instalador sin ejecutarlo: descompila Inno, ClamAV y YARA\n"
         "  rules          Gestiona las reglas YARA usadas por scan (update / status)\n"
         "  inspect        Inspecciona un instalador sin ejecutarlo\n"
         "  prefix         Crea, lista o elimina prefixes aislados\n"
         "  info           Inspecciona el estado persistido de un juego\n"
         "  runtime        Gestiona runtimes Proton sin requerir Steam\n"
         "  doctor         Examina el equipo sin instalar ni modificar nada");
}

int main(int argc, char **argv) {
    signal(SIGPIPE, SIG_IGN);

    if (argc < 2 || strcmp(argv[1], "-h") == 0 || strcmp(argv[1], "--help") == 0 || strcmp(argv[1], "help") == 0) {
        print_help();
        return 0;
    }
    if (strcmp(argv[1], "-V") == 0 || strcmp(argv[1], "--version") == 0) {
        puts("smg " SMG_VERSION);
        return 0;
    }

    const char *cmd = argv[1];
    int sub_argc = argc - 2;
    char **sub_argv = argv + 2;
    smg_err_t err = SMG_OK;

    if (strcmp(cmd, "install") == 0) {
        err = smg_install_cli(sub_argc, sub_argv);
    } else if (strcmp(cmd, "archive") == 0) {
        err = smg_archive_cli(sub_argc, sub_argv);
    } else if (strcmp(cmd, "native-scan") == 0) {
        err = smg_native_worker_cli();
    } else if (strcmp(cmd, "run") == 0) {
        err = smg_run_cli(sub_argc, sub_argv);
    } else if (strcmp(cmd, "prerequisites") == 0) {
        err = smg_prerequisites_cli(sub_argc, sub_argv);
    } else if (strcmp(cmd, "settings") == 0) {
        err = smg_settings_cli(sub_argc, sub_argv);
    } else if (strcmp(cmd, "audit") == 0) {
        err = smg_audit_cli(sub_argc, sub_argv);
    } else if (strcmp(cmd, "integrate") == 0) {
        bool rem = false;
        for (int i = 0; i < sub_argc; i++) {
            if (strcmp(sub_argv[i], "--remove") == 0) rem = true;
            else { err = smg_err_new(2, "argumento inesperado: %s", sub_argv[i]); break; }
        }
        if (smg_is_ok(err)) err = smg_integrate_cli(rem);
    } else if (strcmp(cmd, "plan") == 0) {
        if (sub_argc != 1) err = smg_err_new(2, "uso: smg plan <SETUP>");
        else err = smg_plan_cli(sub_argv[0]);
    } else if (strcmp(cmd, "install-ui") == 0) {
        if (sub_argc != 1) err = smg_err_new(2, "uso: smg install-ui <SETUP>");
        else err = smg_install_ui_cli(sub_argv[0]);
    } else if (strcmp(cmd, "shortcut") == 0) {
        const char *game = NULL;
        bool rem = false;
        for (int i = 0; i < sub_argc; i++) {
            if (strcmp(sub_argv[i], "--remove") == 0) rem = true;
            else if (!game) game = sub_argv[i];
            else { err = smg_err_new(2, "argumento inesperado: %s", sub_argv[i]); break; }
        }
        if (smg_is_ok(err)) {
            if (!game) err = smg_err_new(2, "uso: smg shortcut <JUEGO> [--remove]");
            else err = smg_shortcut_cli(game, rem);
        }
    } else if (strcmp(cmd, "pad-check") == 0) {
        if (sub_argc != 1) err = smg_err_new(2, "uso: smg pad-check <JUEGO>");
        else err = smg_pad_check_cli(sub_argv[0]);
    } else if (strcmp(cmd, "box-check") == 0) {
        const char *game = NULL;
        bool net = false;
        for (int i = 0; i < sub_argc; i++) {
            if (strcmp(sub_argv[i], "--network") == 0) net = true;
            else if (!game) game = sub_argv[i];
            else { err = smg_err_new(2, "argumento inesperado: %s", sub_argv[i]); break; }
        }
        if (smg_is_ok(err)) {
            if (!game) err = smg_err_new(2, "uso: smg box-check <JUEGO> [--network]");
            else err = smg_box_check_cli(game, net);
        }
    } else if (strcmp(cmd, "library") == 0) {
        err = smg_library_cli(sub_argc, sub_argv);
    } else if (strcmp(cmd, "catalog") == 0) {
        err = smg_catalog_cli(sub_argc, sub_argv);
    } else if (strcmp(cmd, "scan") == 0) {
        err = smg_scan_cli(sub_argc, sub_argv);
    } else if (strcmp(cmd, "rules") == 0) {
        err = smg_rules_cli(sub_argc, sub_argv);
    } else if (strcmp(cmd, "inspect") == 0) {
        const char *setup = NULL;
        bool json = false, verify = false;
        for (int i = 0; i < sub_argc; i++) {
            if (strcmp(sub_argv[i], "--json") == 0) json = true;
            else if (strcmp(sub_argv[i], "--verify") == 0) verify = true;
            else if (!setup) setup = sub_argv[i];
            else { err = smg_err_new(2, "argumento inesperado: %s", sub_argv[i]); break; }
        }
        if (smg_is_ok(err)) {
            if (!setup) err = smg_err_new(2, "uso: smg inspect <SETUP> [--json] [--verify]");
            else err = smg_inspect_cli(setup, json, verify);
        }
    } else if (strcmp(cmd, "prefix") == 0) {
        err = smg_prefix_cli(sub_argc, sub_argv);
    } else if (strcmp(cmd, "info") == 0) {
        if (sub_argc != 1) err = smg_err_new(2, "uso: smg info <JUEGO>");
        else err = smg_info_cli(sub_argv[0]);
    } else if (strcmp(cmd, "runtime") == 0) {
        err = smg_runtime_cli(sub_argc, sub_argv);
    } else if (strcmp(cmd, "doctor") == 0) {
        bool json = false;
        for (int i = 0; i < sub_argc; i++) {
            if (strcmp(sub_argv[i], "--json") == 0) json = true;
            else { err = smg_err_new(2, "argumento inesperado: %s", sub_argv[i]); break; }
        }
        if (smg_is_ok(err)) err = smg_doctor_cli(json);
    } else {
        err = smg_err_new(2, "subcomando desconocido: %s (usa 'smg --help')", cmd);
    }

    if (smg_is_ok(err) || err.is_epipe) {
        smg_err_free(&err);
        return 0;
    }
    smg_err_print(&err);
    uint8_t code = err.code;
    smg_err_free(&err);
    return (int)code;
}
