// SPDX-License-Identifier: GPL-3.0-only
// smg-unarc: smg's own replacement for a FitGirl setup.exe. It runs inside the
// smg box and extracts one FreeArc archive (fg-*.bin) by calling the public
// FreeArcExtract API of the repack's own unarc.dll, which loads the external
// codecs (CLS-*.dll, arc.ini) from the same tools directory. No installer UI,
// no Pascal script, no post-install programs.
//
// Usage:
//   Single archive: smg-unarc.exe <tools-dir> <archive> <dest-dir> <work-dir>
//   Queue worker:   smg-unarc.exe --queue <tools-dir> <dest-dir> <work-dir>
//                   (reads one archive path per line on stdin; emits "ready"
//                    after loading unarc.dll, then progress + "done <code>"
//                    for each archive until EOF.)
// Output lines on stdout: "ready", "total <MB>", "read <MB>", "write <MB>",
// "file <name>", "error <code> <text>", "done <code>".
#include <stdio.h>
#include <string.h>
#include <windows.h>

typedef int (__stdcall *callback_t)(char *what, int int1, int int2, char *str);
typedef int (__cdecl *extract_t)(callback_t cb, ...);

/* Progress goes through Wine's console and a pipe: printing every FreeArc
   event (one per file and per MB) slowed extraction measurably, so state is
   kept here and one summary line is written at most every 250 ms. */
static int total_mb, read_mb, write_mb;
static char current[260];
static DWORD last_tick;

static void report(int force) {
    DWORD now = GetTickCount();
    if (!force && now - last_tick < 250) return;
    last_tick = now;
    printf("total %d\nread %d\nwrite %d\nfile %s\n", total_mb, read_mb, write_mb, current);
    fflush(stdout);
}

static int __stdcall progress(char *what, int int1, int int2, char *str) {
    (void)int2;
    if (!what) return 0;
    if (!strcmp(what, "total")) total_mb = int1;
    else if (!strcmp(what, "read")) read_mb = int1;
    else if (!strcmp(what, "write")) write_mb = int1;
    else if (!strcmp(what, "filename")) { if (str) { strncpy(current, str, sizeof current - 1); current[sizeof current - 1] = 0; } }
    else if (!strcmp(what, "error")) { report(1); printf("error %d %s\n", int1, str ? str : ""); fflush(stdout); return 0; }
    else if (!strcmp(what, "password")) return -1; /* repacks without password */
    report(0);
    return 0; /* keep going */
}

static void reset_progress(void) {
    total_mb = 0;
    read_mb = 0;
    write_mb = 0;
    current[0] = 0;
    last_tick = 0;
}

int main(int argc, char **argv) {
    int queue_mode = (argc == 5 && strcmp(argv[1], "--queue") == 0);
    if (argc != 5) {
        fprintf(stderr, "uso: smg-unarc <tools> <archivo> <destino> <temporal>\n");
        return 2;
    }
    const char *tools = queue_mode ? argv[2] : argv[1];
    const char *single_archive = queue_mode ? NULL : argv[2];
    const char *dest = argv[3];
    const char *work = argv[4];

    char dll[MAX_PATH], dp[MAX_PATH + 4], wp[MAX_PATH + 4], cfg[MAX_PATH + 8];
    snprintf(dll, sizeof dll, "%s\\unarc.dll", tools);
    snprintf(dp, sizeof dp, "-dp%s", dest);
    snprintf(wp, sizeof wp, "-w%s", work);
    /* Same switch ISDone uses: the arc.ini with the external codecs. */
    snprintf(cfg, sizeof cfg, "-cfg%s\\arc.ini", tools);
    /* unarc.dll reads arc.ini and loads codec DLLs/exes from the tools dir. */
    SetCurrentDirectoryA(tools);
    SetDllDirectoryA(tools);
    CreateDirectoryA(dest, NULL);
    /* The work dir is nested (temp-fitgirl\\w<n>): create its parent first. */
    {
        char parent[MAX_PATH];
        strncpy(parent, work, sizeof parent - 1);
        parent[sizeof parent - 1] = 0;
        char *cut = strrchr(parent, '\\');
        if (cut) { *cut = 0; CreateDirectoryA(parent, NULL); }
    }
    CreateDirectoryA(work, NULL);
    /* The repack's script publishes the object-name prefix that the CLS codec
       DLLs and their x64 helpers use to find each other's shared memory:
       CreateFileMapping("Init_MapFile_", 256) and lstrcpy(view, "Global\\").
       Without it each side looks for a different name and the DLL fails with
       "Can't open read file mapping!". */
    HANDLE init = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 256, "Init_MapFile_");
    if (init) {
        char *view = (char *)MapViewOfFile(init, FILE_MAP_ALL_ACCESS, 0, 0, 256);
        if (view) lstrcpyA(view, "Global\\");
    }
    HMODULE lib = LoadLibraryA(dll);
    if (!lib) {
        printf("error -1 no se pudo cargar %s (%lu)\n", dll, GetLastError());
        fflush(stdout);
        return 3;
    }
    extract_t extract = (extract_t)GetProcAddress(lib, "FreeArcExtract");
    if (!extract) {
        printf("error -1 unarc.dll sin FreeArcExtract\n");
        fflush(stdout);
        return 3;
    }

    int exit_code = 0;
    if (!queue_mode) {
        /* FreeArc command line: extract with paths, overwrite all; "" ends it. */
        int rc = extract(progress, "x", "-o+", cfg, dp, wp, "--", single_archive, "", "", "");
        report(1);
        printf("done %d\n", rc);
        fflush(stdout);
        exit_code = (rc == 0) ? 0 : 4;
    } else {
        printf("ready\n");
        fflush(stdout);
        char line[MAX_PATH * 2];
        while (fgets(line, sizeof line, stdin)) {
            size_t len = strlen(line);
            if (len == sizeof line - 1 && line[len - 1] != '\n') {
                printf("error -1 ruta de archivo demasiado larga\n");
                fflush(stdout);
                exit_code = 4;
                break;
            }
            while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r')) {
                line[--len] = 0;
            }
            if (len == 0) break;
            reset_progress();
            int rc = extract(progress, "x", "-o+", cfg, dp, wp, "--", line, "", "", "");
            report(1);
            printf("done %d\n", rc);
            fflush(stdout);
            if (rc != 0) {
                exit_code = 4;
                break;
            }
        }
    }

    FARPROC unload = GetProcAddress(lib, "UnloadDLL");
    if (unload) ((void (__cdecl *)(void))unload)();
    return exit_code;
}
