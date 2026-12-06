/* SPDX-License-Identifier: GPL-3.0-only */
/* Tiny Windows helper spawned by FreeArc unarc.dll in place of xt3/xt4 xtool.exe.
 * Inspects the first bytes of stdin:
 * - If it is an XTool XTL0 stream using gdeflate or zstd AND the native Linux
 *   FIFO pair (smg_xtl_in.fifo / smg_xtl_out.fifo) exists beside this .exe,
 *   streams stdin -> in.fifo and out.fifo -> stdout via two 1 MiB I/O threads
 *   so native Linux smg decodes across all host CPU cores (~6-7x faster).
 * - Otherwise transparently falls back to spawning the original xtool.exe
 *   passed in argv[1..] with stdin replayed (peeked bytes + remainder).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define BRIDGE_BUF_SIZE (1024 * 1024)
#define PEEK_CAP        64

typedef struct {
    HANDLE  src;
    HANDLE  dst;
    uint8_t peek[PEEK_CAP];
    DWORD   peek_len;
    int     failed;
} pump_ctx_t;

static int write_all(HANDLE h, const uint8_t *buf, DWORD len) {
    DWORD off = 0;
    while (off < len) {
        DWORD w = 0;
        if (!WriteFile(h, buf + off, len - off, &w, NULL) || w == 0) {
            return 0;
        }
        off += w;
    }
    return 1;
}

static DWORD WINAPI pump_thread(LPVOID arg) {
    pump_ctx_t *ctx = (pump_ctx_t *)arg;
    uint8_t *buf = (uint8_t *)VirtualAlloc(NULL, BRIDGE_BUF_SIZE, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!buf) {
        ctx->failed = 1;
        CloseHandle(ctx->dst);
        return 1;
    }
    if (ctx->peek_len > 0 && !write_all(ctx->dst, ctx->peek, ctx->peek_len)) {
        ctx->failed = 1;
        VirtualFree(buf, 0, MEM_RELEASE);
        CloseHandle(ctx->dst);
        return 1;
    }
    for (;;) {
        DWORD n = 0;
        BOOL ok = ReadFile(ctx->src, buf, BRIDGE_BUF_SIZE, &n, NULL);
        if (!ok || n == 0) {
            DWORD err = ok ? ERROR_SUCCESS : GetLastError();
            if (!ok && err != ERROR_BROKEN_PIPE && err != ERROR_HANDLE_EOF) {
                ctx->failed = 1;
            }
            break;
        }
        if (!write_all(ctx->dst, buf, n)) {
            ctx->failed = 1;
            break;
        }
    }
    VirtualFree(buf, 0, MEM_RELEASE);
    /* Closing dst signals EOF on the FIFO/pipe to the reader */
    CloseHandle(ctx->dst);
    return ctx->failed ? 1 : 0;
}

static int is_native_supported_xtl(const uint8_t *buf, DWORD len) {
    if (len < 13) return 0;
    if (memcmp(buf, "XTL0", 4) != 0) return 0;
    if (buf[5] != 0 || buf[6] != 0 || buf[7] != 0) return 0;
    if (buf[4] != 1 && buf[4] != 2) return 0;
    uint8_t nlen = buf[8];
    if (nlen == 4 && len >= 13 && memcmp(buf + 9, "zstd", 4) == 0) return 1;
    if (nlen == 8 && len >= 17 && memcmp(buf + 9, "gdeflate", 8) == 0) return 1;
    return 0;
}

static int build_sibling_path(const char *name, char *out, size_t out_cap) {
    DWORD n = GetModuleFileNameA(NULL, out, (DWORD)out_cap);
    if (n == 0 || n >= out_cap) return 0;
    char *slash = strrchr(out, '\\');
    char *fslash = strrchr(out, '/');
    if (fslash && (!slash || fslash > slash)) slash = fslash;
    if (!slash) return 0;
    size_t dir_len = (size_t)(slash - out) + 1;
    size_t name_len = strlen(name);
    if (dir_len + name_len + 1 > out_cap) return 0;
    memcpy(out + dir_len, name, name_len + 1);
    return 1;
}

static int run_fallback(int argc, char **argv, HANDLE h_in, HANDLE h_out, HANDLE h_err,
                        const uint8_t *peek, DWORD peek_len) {
    if (argc < 2) return 2;

    SECURITY_ATTRIBUTES sa;
    memset(&sa, 0, sizeof(sa));
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;

    HANDLE pipe_r = INVALID_HANDLE_VALUE;
    HANDLE pipe_w = INVALID_HANDLE_VALUE;
    if (!CreatePipe(&pipe_r, &pipe_w, &sa, BRIDGE_BUF_SIZE)) return 3;
    SetHandleInformation(pipe_w, HANDLE_FLAG_INHERIT, 0);

    char cmd[8192];
    size_t pos = 0;
    for (int i = 1; i < argc; i++) {
        if (i > 1 && pos + 1 < sizeof(cmd)) cmd[pos++] = ' ';
        const char *a = argv[i];
        int need_q = (strchr(a, ' ') != NULL || strchr(a, '\t') != NULL || a[0] == '\0');
        if (need_q && pos + 1 < sizeof(cmd)) cmd[pos++] = '"';
        while (*a && pos + 2 < sizeof(cmd)) cmd[pos++] = *a++;
        if (need_q && pos + 1 < sizeof(cmd)) cmd[pos++] = '"';
    }
    cmd[pos] = '\0';

    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = pipe_r;
    si.hStdOutput = h_out;
    si.hStdError = h_err;

    if (!CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) {
        CloseHandle(pipe_r);
        CloseHandle(pipe_w);
        return 4;
    }
    CloseHandle(pipe_r);

    pump_ctx_t pctx;
    memset(&pctx, 0, sizeof(pctx));
    pctx.src = h_in;
    pctx.dst = pipe_w;
    pctx.peek_len = peek_len;
    if (peek_len > 0) memcpy(pctx.peek, peek, peek_len);
    pump_thread(&pctx);

    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD code = 1;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return (int)code;
}

int main(int argc, char **argv) {
    HANDLE h_in  = GetStdHandle(STD_INPUT_HANDLE);
    HANDLE h_out = GetStdHandle(STD_OUTPUT_HANDLE);
    HANDLE h_err = GetStdHandle(STD_ERROR_HANDLE);
    if (h_in == INVALID_HANDLE_VALUE || h_out == INVALID_HANDLE_VALUE) return 1;

    uint8_t peek[PEEK_CAP];
    DWORD peek_len = 0;
    while (peek_len < 17) {
        DWORD n = 0;
        if (!ReadFile(h_in, peek + peek_len, 17 - peek_len, &n, NULL) || n == 0) break;
        peek_len += n;
    }

    char ready_file[MAX_PATH];
    char err_file[MAX_PATH];
    char in_fifo[MAX_PATH];
    char out_fifo[MAX_PATH];
    int can_native = is_native_supported_xtl(peek, peek_len) &&
                     build_sibling_path("smg_xtl_bridge.ready", ready_file, sizeof(ready_file)) &&
                     build_sibling_path("smg_xtl_err.flag", err_file, sizeof(err_file)) &&
                     build_sibling_path("smg_xtl_in.fifo", in_fifo, sizeof(in_fifo)) &&
                     build_sibling_path("smg_xtl_out.fifo", out_fifo, sizeof(out_fifo)) &&
                     GetFileAttributesA(ready_file) != INVALID_FILE_ATTRIBUTES;

    if (!can_native) {
        return run_fallback(argc, argv, h_in, h_out, h_err, peek, peek_len);
    }

    /* Deadlock-free handshake with Linux server:
     * 1. Server already has in_fifo open (O_RDONLY|O_NONBLOCK) and is polling it.
     * 2. Bridge opens in_fifo (GENERIC_WRITE) and writes the <=64B peek header
     *    immediately (never blocks since pipe buffer >= 64 KiB) to wake server.
     * 3. Server wakes on POLLIN, clears O_NONBLOCK, and opens out_fifo (O_WRONLY).
     * 4. Bridge opens out_fifo (GENERIC_READ) and pumps both directions concurrently. */
    HANDLE h_fifo_in = CreateFileA(in_fifo, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                   NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h_fifo_in == INVALID_HANDLE_VALUE) {
        return run_fallback(argc, argv, h_in, h_out, h_err, peek, peek_len);
    }
    if (!write_all(h_fifo_in, peek, peek_len)) {
        CloseHandle(h_fifo_in);
        return run_fallback(argc, argv, h_in, h_out, h_err, peek, peek_len);
    }
    HANDLE h_fifo_out = CreateFileA(out_fifo, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                    NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h_fifo_out == INVALID_HANDLE_VALUE) {
        CloseHandle(h_fifo_in);
        return run_fallback(argc, argv, h_in, h_out, h_err, peek, peek_len);
    }

    pump_ctx_t up;
    memset(&up, 0, sizeof(up));
    up.src = h_in;
    up.dst = h_fifo_in;
    up.peek_len = 0; /* already written above */

    HANDLE th = CreateThread(NULL, 0, pump_thread, &up, 0, NULL);
    if (!th) {
        CloseHandle(h_fifo_in);
        CloseHandle(h_fifo_out);
        return 5;
    }

    uint8_t *buf = (uint8_t *)VirtualAlloc(NULL, BRIDGE_BUF_SIZE, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    int down_failed = 0;
    if (!buf) {
        down_failed = 1;
    } else {
        for (;;) {
            DWORD n = 0;
            BOOL ok = ReadFile(h_fifo_out, buf, BRIDGE_BUF_SIZE, &n, NULL);
            if (!ok || n == 0) {
                DWORD err = ok ? ERROR_SUCCESS : GetLastError();
                if (!ok && err != ERROR_BROKEN_PIPE && err != ERROR_HANDLE_EOF) {
                    down_failed = 1;
                }
                break;
            }
            if (!write_all(h_out, buf, n)) {
                down_failed = 1;
                break;
            }
        }
        VirtualFree(buf, 0, MEM_RELEASE);
    }
    CloseHandle(h_fifo_out);

    WaitForSingleObject(th, INFINITE);
    CloseHandle(th);

    int srv_failed = (GetFileAttributesA(err_file) != INVALID_FILE_ATTRIBUTES);
    return (up.failed || down_failed || srv_failed) ? 1 : 0;
}
