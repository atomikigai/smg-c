/* SPDX-License-Identifier: GPL-3.0-only */
#include "app/sandbox.h"
#include "app/runtime.h"
#include "common/smg_fs.h"
#include "common/smg_json.h"
#include "common/smg_proc.h"
#include "common/smg_sys.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static const char *NET_RULES =
    "table inet smg {\n"
    "  chain out {\n"
    "    type filter hook output priority 0; policy accept;\n"
    "    oifname \"lo\" accept\n"
    "    ip daddr 169.254.1.53 meta l4proto { tcp, udp } th dport 53 accept\n"
    "    ip daddr { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.0.0.0/24, 192.168.0.0/16, 198.18.0.0/15, 224.0.0.0/3 } reject\n"
    "    ip6 daddr { ::1/128, fc00::/7, fe80::/10, ff00::/8 } reject\n"
    "  }\n"
    "}\n";

smg_err_t smg_sandbox_available(void) {
    const char *argv[] = { "bwrap", "--version", NULL };
    if (!smg_proc_ok(argv, 5000)) {
        return smg_err_new(60, "bubblewrap (bwrap) no está disponible; instálalo (apt install bubblewrap)");
    }
    return SMG_OK;
}

bool smg_sandbox_ntsync_usable(void) {
    int fd = open("/dev/ntsync", O_RDWR | O_CLOEXEC);
    if (fd >= 0) {
        close(fd);
        return true;
    }
    return false;
}

bool smg_sandbox_has_user_cgroups(void) {
    const char *argv[] = { "systemd-run", "--user", "--scope", "-q", "--", "true", NULL };
    return smg_proc_ok(argv, 5000);
}

static bool parse_display_num(const char *disp, int *out_num) {
    if (!disp || disp[0] != ':') return false;
    const char *p = disp + 1;
    if (!isdigit((unsigned char)*p)) return false;
    int v = 0;
    while (isdigit((unsigned char)*p)) {
        v = v * 10 + (*p - '0');
        if (v > 65535) return false;
        p++;
    }
    if (*p != '\0' && *p != '.') return false;
    *out_num = v;
    return true;
}

smg_err_t smg_sandbox_current_x11(smg_display_t *out) {
    const char *disp = getenv("DISPLAY");
    int num = 0;
    if (!parse_display_num(disp, &num)) {
        return smg_err_new(62, "la pantalla X11 local indicada por DISPLAY no está disponible");
    }
    char sock[64];
    snprintf(sock, sizeof(sock), "/tmp/.X11-unix/X%d", num);
    struct stat st;
    if (stat(sock, &st) != 0 || !S_ISSOCK(st.st_mode)) {
        return smg_err_new(62, "la pantalla X11 local indicada por DISPLAY no está disponible");
    }
    out->kind = SMG_DISP_HOST;
    out->num = num;
    return SMG_OK;
}

smg_err_t smg_xvfb_start(smg_xvfb_t *out) {
    out->pid = -1;
    out->display_num = -1;
    uid_t my_uid = getuid();

    int chosen = -1;
    for (int n = 90; n < 190; n++) {
        char lock_p[64], sock_p[64];
        snprintf(lock_p, sizeof(lock_p), "/tmp/.X%d-lock", n);
        snprintf(sock_p, sizeof(sock_p), "/tmp/.X11-unix/X%d", n);

        struct stat st;
        if (lstat(lock_p, &st) == 0 && st.st_uid == my_uid) {
            char *pid_s = smg_read_text_trimmed(lock_p, 64);
            if (pid_s) {
                uint64_t p = 0;
                if (smg_parse_u64(pid_s, &p) && p > 0) {
                    if (kill((pid_t)p, 0) != 0 && errno != EPERM) {
                        unlink(lock_p);
                        unlink(sock_p);
                    }
                }
                free(pid_s);
            }
        }
        if (!smg_path_exists(lock_p) && !smg_path_exists(sock_p)) {
            chosen = n;
            break;
        }
    }
    if (chosen < 0) {
        return smg_err_new(62, "no hay número de display libre para Xvfb");
    }

    char disp_s[16];
    snprintf(disp_s, sizeof(disp_s), ":%d", chosen);
    const char *argv[] = {
        "Xvfb", disp_s, "-screen", "0", "1280x720x24",
        "-nolisten", "tcp", "-nolisten", "local", NULL
    };
    int spawn_err = 0;
    pid_t pid = smg_proc_spawn_fds(argv, -1, -1, -1, true, &spawn_err);
    if (pid < 0) {
        return smg_err_new(62, "no se pudo iniciar Xvfb; instálalo (apt install xvfb)");
    }

    char sock_p[64];
    snprintf(sock_p, sizeof(sock_p), "/tmp/.X11-unix/X%d", chosen);
    uint64_t deadline = smg_now_mono_ms() + 10000;
    while (smg_now_mono_ms() < deadline) {
        struct stat st;
        if (stat(sock_p, &st) == 0 && S_ISSOCK(st.st_mode)) {
            out->pid = pid;
            out->display_num = chosen;
            return SMG_OK;
        }
        int wst = 0;
        if (waitpid(pid, &wst, WNOHANG) == pid) {
            return smg_err_new(62, "no se pudo iniciar Xvfb; instálalo (apt install xvfb)");
        }
        usleep(50000);
    }

    kill(pid, SIGKILL);
    int wst = 0;
    while (waitpid(pid, &wst, 0) < 0 && errno == EINTR) {}
    return smg_err_new(62, "Xvfb no creó su socket en 10 s");
}

void smg_xvfb_stop(smg_xvfb_t *x) {
    if (!x || x->pid <= 0) return;
    kill(x->pid, SIGTERM);
    uint64_t deadline = smg_now_mono_ms() + 2000;
    int wst = 0;
    bool reaped = false;
    while (smg_now_mono_ms() < deadline) {
        if (waitpid(x->pid, &wst, WNOHANG) == x->pid) { reaped = true; break; }
        usleep(20000);
    }
    if (!reaped) {
        kill(x->pid, SIGKILL);
        while (waitpid(x->pid, &wst, 0) < 0 && errno == EINTR) {}
    }
    if (x->display_num >= 0) {
        char lock_p[64], sock_p[64];
        snprintf(lock_p, sizeof(lock_p), "/tmp/.X%d-lock", x->display_num);
        snprintf(sock_p, sizeof(sock_p), "/tmp/.X11-unix/X%d", x->display_num);
        unlink(lock_p);
        unlink(sock_p);
    }
    x->pid = -1;
    x->display_num = -1;
}

smg_err_t smg_mem_pool_create(uint64_t limit, size_t workers, smg_mem_pool_t *out) {
    out->slice = NULL;
    if (!smg_sandbox_has_user_cgroups()) return SMG_OK;

    char *slice = smg_asprintf("app-smgpool%dx%llu.slice", (int)getpid(), (unsigned long long)smg_now_unix_ms());
    (void)workers;
    uint64_t weight = 100ULL;

    char lim_s[32], w_s[32];
    snprintf(lim_s, sizeof(lim_s), "%llu", (unsigned long long)limit);
    snprintf(w_s, sizeof(w_s), "%llu", (unsigned long long)weight);

    const char *argv[] = {
        "busctl", "--user", "call",
        "org.freedesktop.systemd1", "/org/freedesktop/systemd1",
        "org.freedesktop.systemd1.Manager", "StartTransientUnit",
        "ssa(sv)a(sa(sv))",
        slice, "fail", "5",
        "MemoryMax", "t", lim_s,
        "MemorySwapMax", "t", "0",
        "MemoryAccounting", "b", "true",
        "CPUWeight", "t", w_s,
        "IOWeight", "t", w_s,
        "0", NULL
    };
    smg_proc_result_t r;
    smg_proc_run(argv, 10000, false, true, &r);
    if (r.spawn_failed) {
        int e = r.spawn_errno;
        smg_proc_result_free(&r);
        free(slice);
        return smg_err_new(61, "no se pudo crear el presupuesto compartido: %s", strerror(e));
    }
    if (r.timed_out || r.exit_code != 0) {
        char *msg = smg_str_trim_dup(r.stderr_buf.data ? (const char *)r.stderr_buf.data : "timeout");
        smg_proc_result_free(&r);
        free(slice);
        smg_err_t err = smg_err_new(61, "no se pudo limitar la RAM compartida: %s", msg ? msg : "");
        free(msg);
        return err;
    }
    smg_proc_result_free(&r);
    out->slice = slice;
    return SMG_OK;
}

void smg_mem_pool_destroy(smg_mem_pool_t *pool) {
    if (!pool || !pool->slice) return;
    const char *argv[] = { "systemctl", "--user", "stop", pool->slice, NULL };
    (void)smg_proc_ok(argv, 5000);
    free(pool->slice);
    pool->slice = NULL;
}

smg_err_t smg_sandbox_prepare_drives(const char *prefix,
                                     const char *game_folder,
                                     const char *tools_folder,
                                     const char *setup_folder) {
    char *dd = smg_path_join(prefix, "dosdevices");
    smg_err_t err = smg_mkdir_p(dd, 0755);
    if (!smg_is_ok(err)) { free(dd); return err; }

    DIR *d = opendir(dd);
    if (d) {
        struct dirent *de;
        while ((de = readdir(d)) != NULL) {
            if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
            char *low = smg_str_lower_dup(de->d_name);
            size_t len = strlen(low);
            bool del = (len >= 2 && low[len - 1] == ':' && strcmp(low, "c:") != 0) ||
                       (len >= 2 && low[len - 1] == ':' && low[len - 2] == ':');
            free(low);
            if (del) {
                char *p = smg_path_join(dd, de->d_name);
                unlink(p);
                free(p);
            }
        }
        closedir(d);
    }

    char *c_drive = smg_path_join(dd, "c:");
    struct stat st;
    if (lstat(c_drive, &st) != 0) {
        if (symlink("../drive_c", c_drive) != 0) {
            int e = errno;
            free(c_drive); free(dd);
            return smg_err_io("crear unidad C:", prefix, e);
        }
    }
    free(c_drive);

    if (game_folder) {
        char *d_drive = smg_path_join(dd, "d:");
        unlink(d_drive);
        if (symlink("/smg/game", d_drive) != 0) {
            int e = errno; free(d_drive); free(dd);
            return smg_err_io("crear unidad D:", prefix, e);
        }
        free(d_drive);
    }
    if (tools_folder) {
        char *t_drive = smg_path_join(dd, "t:");
        unlink(t_drive);
        if (symlink("/smg/tools", t_drive) != 0) {
            int e = errno; free(t_drive); free(dd);
            return smg_err_io("crear unidad T:", prefix, e);
        }
        free(t_drive);
    }
    if (setup_folder) {
        char *s_drive = smg_path_join(dd, "s:");
        unlink(s_drive);
        if (symlink("/smg/setup", s_drive) != 0) {
            int e = errno; free(s_drive); free(dd);
            return smg_err_io("crear unidad S:", prefix, e);
        }
        free(s_drive);
    }
    free(dd);
    return SMG_OK;
}

char *smg_sandbox_inside(const char *game_dir, const char *host_path) {
    if (smg_path_has_prefix(host_path, game_dir)) {
        size_t lg = strlen(game_dir);
        while (lg > 1 && game_dir[lg - 1] == '/') lg--;
        const char *rel = host_path + lg;
        while (*rel == '/') rel++;
        return *rel ? smg_asprintf("/smg/data/%s", rel) : smg_strdup("/smg/data");
    }
    return smg_strdup(host_path);
}

smg_err_t smg_sandbox_windows_game_path(const char *game_folder, const char *file_path, char **out) {
    *out = NULL;
    if (!smg_path_has_prefix(file_path, game_folder)) {
        return smg_err_new(47, "ejecutable fuera de la carpeta del juego");
    }
    const char *base = smg_path_basename(game_folder);
    size_t lg = strlen(game_folder);
    while (lg > 1 && game_folder[lg - 1] == '/') lg--;
    const char *rel = file_path + lg;
    while (*rel == '/') rel++;

    smg_buf_t b;
    smg_buf_init(&b);
    smg_buf_appendf(&b, "D:\\%s", base);
    if (*rel) {
        smg_buf_append_ch(&b, '\\');
        for (const char *p = rel; *p; p++) {
            smg_buf_append_ch(&b, (*p == '/') ? '\\' : *p);
        }
    }
    *out = smg_buf_detach_cstr(&b);
    return SMG_OK;
}

void smg_sandbox_bind_system_libs(smg_strvec_t *argv) {
    smg_strvec_push_dup(argv, "--ro-bind");
    smg_strvec_push_dup(argv, "/usr");
    smg_strvec_push_dup(argv, "/usr");

    static const char *const links[] = { "/bin", "/sbin", "/lib", "/lib64", "/lib32" };
    for (size_t i = 0; i < 5; i++) {
        struct stat st;
        if (lstat(links[i], &st) != 0) continue;
        if (S_ISLNK(st.st_mode)) {
            char tgt[PATH_MAX];
            ssize_t n = readlink(links[i], tgt, sizeof(tgt) - 1);
            if (n > 0) {
                tgt[n] = '\0';
                smg_strvec_push_dup(argv, "--symlink");
                smg_strvec_push_dup(argv, tgt);
                smg_strvec_push_dup(argv, links[i]);
            }
        } else if (S_ISDIR(st.st_mode)) {
            smg_strvec_push_dup(argv, "--ro-bind");
            smg_strvec_push_dup(argv, links[i]);
            smg_strvec_push_dup(argv, links[i]);
        }
    }
}

static smg_err_t write_fake_meminfo(const char *game_dir, uint64_t limit, char **out_path) {
    uint64_t kb = limit / 1024ULL;
    uint64_t avail_kb = (kb / 10ULL) * 9ULL;
    smg_buf_t orig;
    smg_err_t err = smg_read_file_cap("/proc/meminfo", 65536, &orig);
    if (!smg_is_ok(err)) return err;

    smg_buf_t out;
    smg_buf_init(&out);
    const char *p = (const char *)orig.data;
    while (*p) {
        const char *nl = strchr(p, '\n');
        size_t len = nl ? (size_t)(nl - p) : strlen(p);
        if (strncmp(p, "MemTotal:", 9) == 0) {
            smg_buf_appendf(&out, "MemTotal:%16llu kB\n", (unsigned long long)kb);
        } else if (strncmp(p, "MemFree:", 8) == 0) {
            smg_buf_appendf(&out, "MemFree:%16llu kB\n", (unsigned long long)avail_kb);
        } else if (strncmp(p, "MemAvailable:", 13) == 0) {
            smg_buf_appendf(&out, "MemAvailable:%16llu kB\n", (unsigned long long)avail_kb);
        } else if (strncmp(p, "Buffers:", 8) == 0) {
            smg_buf_appendf(&out, "Buffers:%16llu kB\n", 0ULL);
        } else if (strncmp(p, "Cached:", 7) == 0) {
            smg_buf_appendf(&out, "Cached:%16llu kB\n", 0ULL);
        } else if (strncmp(p, "SwapCached:", 11) == 0) {
            smg_buf_appendf(&out, "SwapCached:%16llu kB\n", 0ULL);
        } else if (strncmp(p, "SReclaimable:", 13) == 0) {
            smg_buf_appendf(&out, "SReclaimable:%16llu kB\n", 0ULL);
        } else if (strncmp(p, "SwapTotal:", 10) == 0) {
            smg_buf_appendf(&out, "SwapTotal:%16llu kB\n", 0ULL);
        } else if (strncmp(p, "SwapFree:", 9) == 0) {
            smg_buf_appendf(&out, "SwapFree:%16llu kB\n", 0ULL);
        } else {
            smg_buf_append(&out, p, len);
            smg_buf_append_ch(&out, '\n');
        }
        if (!nl) break;
        p = nl + 1;
    }
    smg_buf_free(&orig);

    char *dst = smg_path_join(game_dir, "meminfo");
    err = smg_atomic_write(dst, out.data, out.len, 0644);
    smg_buf_free(&out);
    if (!smg_is_ok(err)) { free(dst); return err; }
    *out_path = dst;
    return SMG_OK;
}

static void bind_joystick_hidraw(smg_strvec_t *argv) {
    DIR *d = opendir("/sys/class/hidraw");
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        char *inp_dir = smg_asprintf("/sys/class/hidraw/%s/device/input", de->d_name);
        DIR *id = inp_dir ? opendir(inp_dir) : NULL;
        bool is_joy = false;
        if (id) {
            struct dirent *ide;
            while (!is_joy && (ide = readdir(id)) != NULL) {
                if (ide->d_name[0] == '.') continue;
                char *sub = smg_asprintf("%s/%s", inp_dir, ide->d_name);
                DIR *sd = sub ? opendir(sub) : NULL;
                if (sd) {
                    struct dirent *sde;
                    while (!is_joy && (sde = readdir(sd)) != NULL) {
                        if (sde->d_name[0] == '.') continue;
                        char *dev_p = smg_asprintf("%s/%s/dev", sub, sde->d_name);
                        char *dev_s = dev_p ? smg_read_text_trimmed(dev_p, 64) : NULL;
                        free(dev_p);
                        if (dev_s && *dev_s) {
                            char *udev_p = smg_asprintf("/run/udev/data/c%s", dev_s);
                            smg_buf_t ub;
                            smg_err_t uerr = smg_read_file_cap(udev_p, 65536, &ub);
                            free(udev_p);
                            if (smg_is_ok(uerr)) {
                                if (strstr((const char *)ub.data, "E:ID_INPUT_JOYSTICK=1\n") != NULL) {
                                    is_joy = true;
                                }
                                smg_buf_free(&ub);
                            } else {
                                smg_err_free(&uerr);
                            }
                        }
                        free(dev_s);
                    }
                    closedir(sd);
                }
                free(sub);
            }
            closedir(id);
        }
        free(inp_dir);

        if (is_joy) {
            char *dev_node = smg_asprintf("/dev/%s", de->d_name);
            int fd = open(dev_node, O_RDONLY | O_CLOEXEC);
            if (fd >= 0) {
                close(fd);
                smg_strvec_push_dup(argv, "--dev-bind");
                smg_strvec_push_dup(argv, dev_node);
                smg_strvec_push_dup(argv, dev_node);
            }
            free(dev_node);
        }
    }
    closedir(d);
}

static char *resolve_resolv_target(void) {
    char *canon = smg_canonicalize("/etc/resolv.conf");
    if (canon) return canon;
    return smg_strdup("/etc/resolv.conf");
}

smg_err_t smg_sandbox_build_argv(const smg_box_spec_t *spec,
                                 const smg_mem_pool_t *pool,
                                 const char *const *prog_argv,
                                 smg_strvec_t *out_argv) {
    smg_strvec_init(out_argv);
    smg_err_t err = smg_sandbox_available();
    if (!smg_is_ok(err)) return err;

    /* Create standard sandbox subdirs */
    static const char *const subdirs[] = { "home", "tmp", "cache", "config", "data", "run" };
    for (size_t i = 0; i < 6; i++) {
        char *p = smg_path_join(spec->game_dir, subdirs[i]);
        err = smg_mkdir_p(p, strcmp(subdirs[i], "run") == 0 ? 0700 : 0755);
        if (smg_is_ok(err) && strcmp(subdirs[i], "run") == 0) chmod(p, 0700);
        free(p);
        if (!smg_is_ok(err)) return err;
    }

    /* 1. Outer cgroups wrapper (RAM limit enforced, normal CPU/IO priority) */
    if (spec->memory_limit > 0) {
        if (smg_sandbox_has_user_cgroups()) {
            smg_strvec_push_dup(out_argv, "systemd-run");
            smg_strvec_push_dup(out_argv, "--user");
            smg_strvec_push_dup(out_argv, "--scope");
            smg_strvec_push_dup(out_argv, "-q");
            if (pool && pool->slice) {
                smg_strvec_push_take(out_argv, smg_asprintf("--slice=%s", pool->slice));
            } else {
                smg_strvec_push_take(out_argv, smg_asprintf("-pMemoryMax=%llu", (unsigned long long)spec->memory_limit));
            }
            smg_strvec_push_dup(out_argv, "-pMemorySwapMax=0");
            smg_strvec_push_dup(out_argv, "-pCPUWeight=100");
            smg_strvec_push_dup(out_argv, "-pIOWeight=100");
            smg_strvec_push_dup(out_argv, "--");
        } else {
            fputs("smg: aviso: sin cgroups de usuario; la RAM no se limita\n", stderr);
        }
    }

    /* 2. Optional pasta + nft isolated network wrapper */
    char *resolv_path = NULL;
    char *resolv_tgt = NULL;
    if (spec->network) {
        const char *p_chk[] = { "pasta", "--version", NULL };
        if (!smg_proc_ok(p_chk, 5000)) {
            smg_strvec_free(out_argv);
            return smg_err_new(67, "falta 'pasta' para la red aislada; instala passt y nftables");
        }
        const char *n_chk[] = { "nft", "--version", NULL };
        if (!smg_proc_ok(n_chk, 5000)) {
            smg_strvec_free(out_argv);
            return smg_err_new(67, "falta 'nft' para la red aislada; instala passt y nftables");
        }
        resolv_path = smg_path_join(spec->game_dir, "resolv.conf");
        err = smg_atomic_write(resolv_path, "nameserver 169.254.1.53\n", 24, 0644);
        if (!smg_is_ok(err)) { free(resolv_path); smg_strvec_free(out_argv); return err; }
        resolv_tgt = resolve_resolv_target();

        char *nft_path = smg_path_join(spec->game_dir, "net-rules.nft");
        err = smg_atomic_write(nft_path, NET_RULES, strlen(NET_RULES), 0644);
        if (!smg_is_ok(err)) {
            free(nft_path); free(resolv_path); free(resolv_tgt);
            smg_strvec_free(out_argv);
            return err;
        }

        const char *pasta_args[] = {
            "pasta", "--config-net", "--no-map-gw", "-q",
            "-t", "none", "-u", "none", "-T", "none", "-U", "none",
            "--dns-forward", "169.254.1.53", "--",
            "/bin/sh", "-c", "nft -f \"$1\" || exit 72; shift; exec \"$@\"",
            "smg-red", nft_path, NULL
        };
        for (size_t i = 0; pasta_args[i]; i++) smg_strvec_push_dup(out_argv, pasta_args[i]);
        free(nft_path);
    }

    /* 3. bwrap base:
     * When sharing the host X11/XWayland server (SMG_DISP_HOST), keep host IPC
     * namespace (same rule as Flatpak --socket=x11) so Wine's XShmAttach shmid
     * never collides with an unrelated host shmid=0 and crashes X_ShmPutImage! */
    smg_strvec_push_dup(out_argv, "bwrap");
    smg_strvec_push_dup(out_argv, "--die-with-parent");
    smg_strvec_push_dup(out_argv, "--new-session");
    if (spec->display.kind == SMG_DISP_HOST) {
        smg_strvec_push_dup(out_argv, "--unshare-user");
        smg_strvec_push_dup(out_argv, "--unshare-pid");
        smg_strvec_push_dup(out_argv, "--unshare-uts");
        smg_strvec_push_dup(out_argv, "--unshare-cgroup-try");
        if (!spec->network) smg_strvec_push_dup(out_argv, "--unshare-net");
    } else {
        smg_strvec_push_dup(out_argv, "--unshare-all");
        if (spec->network) smg_strvec_push_dup(out_argv, "--share-net");
    }
    smg_strvec_push_dup(out_argv, "--hostname");
    smg_strvec_push_dup(out_argv, "smg");
    smg_strvec_push_dup(out_argv, "--clearenv");

    if (spec->network) {
        smg_strvec_push_dup(out_argv, "--uid");
        smg_strvec_push_take(out_argv, smg_asprintf("%u", (unsigned)getuid()));
        smg_strvec_push_dup(out_argv, "--gid");
        smg_strvec_push_take(out_argv, smg_asprintf("%u", (unsigned)getgid()));
    }

    smg_sandbox_bind_system_libs(out_argv);
    smg_strvec_push_dup(out_argv, "--ro-bind");
    smg_strvec_push_dup(out_argv, "/etc");
    smg_strvec_push_dup(out_argv, "/etc");

    if (spec->network && resolv_path && resolv_tgt) {
        smg_strvec_push_dup(out_argv, "--ro-bind");
        smg_strvec_push_dup(out_argv, resolv_path);
        smg_strvec_push_dup(out_argv, resolv_tgt);
    }
    free(resolv_path);
    free(resolv_tgt);

    smg_strvec_push_dup(out_argv, "--proc"); smg_strvec_push_dup(out_argv, "/proc");
    smg_strvec_push_dup(out_argv, "--dev");  smg_strvec_push_dup(out_argv, "/dev");

    if (spec->memory_limit > 0) {
        char *mi_path = NULL;
        err = write_fake_meminfo(spec->game_dir, spec->memory_limit, &mi_path);
        if (!smg_is_ok(err)) { smg_strvec_free(out_argv); return err; }
        smg_strvec_push_dup(out_argv, "--ro-bind");
        smg_strvec_push_take(out_argv, mi_path);
        smg_strvec_push_dup(out_argv, "/proc/meminfo");
    }

    smg_strvec_push_dup(out_argv, "--ro-bind"); smg_strvec_push_dup(out_argv, "/sys"); smg_strvec_push_dup(out_argv, "/sys");

    bool ntsync = smg_sandbox_ntsync_usable();
    if (ntsync) {
        smg_strvec_push_dup(out_argv, "--dev-bind");
        smg_strvec_push_dup(out_argv, "/dev/ntsync");
        smg_strvec_push_dup(out_argv, "/dev/ntsync");
    }

    if (spec->gpu) {
        if (smg_path_exists("/dev/dri")) {
            smg_strvec_push_dup(out_argv, "--dev-bind");
            smg_strvec_push_dup(out_argv, "/dev/dri");
            smg_strvec_push_dup(out_argv, "/dev/dri");
        }
        DIR *devd = opendir("/dev");
        if (devd) {
            struct dirent *de;
            while ((de = readdir(devd)) != NULL) {
                if (smg_str_starts(de->d_name, "nvidia")) {
                    char *np = smg_asprintf("/dev/%s", de->d_name);
                    smg_strvec_push_dup(out_argv, "--dev-bind");
                    smg_strvec_push_dup(out_argv, np);
                    smg_strvec_push_take(out_argv, np);
                }
            }
            closedir(devd);
        }
        if (smg_path_is_dir("/dev/input")) {
            smg_strvec_push_dup(out_argv, "--dev-bind");
            smg_strvec_push_dup(out_argv, "/dev/input");
            smg_strvec_push_dup(out_argv, "/dev/input");
        }
        if (smg_path_is_dir("/run/udev/data")) {
            smg_strvec_push_dup(out_argv, "--ro-bind");
            smg_strvec_push_dup(out_argv, "/run/udev");
            smg_strvec_push_dup(out_argv, "/run/udev");
        }
        bind_joystick_hidraw(out_argv);
    }

    /* Mounts */
    char *tmp_dir = smg_path_join(spec->game_dir, "tmp");
    smg_strvec_push_dup(out_argv, "--bind"); smg_strvec_push_take(out_argv, tmp_dir); smg_strvec_push_dup(out_argv, "/tmp");
    smg_strvec_push_dup(out_argv, "--ro-bind"); smg_strvec_push_dup(out_argv, spec->runtime); smg_strvec_push_dup(out_argv, "/smg/runtime");
    smg_strvec_push_dup(out_argv, "--bind"); smg_strvec_push_dup(out_argv, spec->game_dir); smg_strvec_push_dup(out_argv, "/smg/data");

    if (spec->game_folder) {
        const char *gbase = smg_path_basename(spec->game_folder);
        smg_strvec_push_dup(out_argv, "--bind");
        smg_strvec_push_dup(out_argv, spec->game_folder);
        smg_strvec_push_take(out_argv, smg_asprintf("/smg/game/%s", gbase));
    }
    if (spec->tools_folder) {
        smg_strvec_push_dup(out_argv, "--bind");
        smg_strvec_push_dup(out_argv, spec->tools_folder);
        smg_strvec_push_dup(out_argv, "/smg/tools");
    }
    if (spec->setup_folder) {
        smg_strvec_push_dup(out_argv, "--ro-bind");
        smg_strvec_push_dup(out_argv, spec->setup_folder);
        smg_strvec_push_dup(out_argv, "/smg/setup");
    }

    /* Display & Audio mounts */
    char *disp_env = NULL;
    bool bind_xauth = false;
    if (spec->display.kind == SMG_DISP_PRIVATE) {
        char *hsock = smg_asprintf("/tmp/.X11-unix/X%d", spec->display.num);
        smg_strvec_push_dup(out_argv, "--ro-bind");
        smg_strvec_push_take(out_argv, hsock);
        smg_strvec_push_dup(out_argv, "/tmp/.X11-unix/X0");
        disp_env = smg_strdup(":0");
    } else if (spec->display.kind == SMG_DISP_HOST) {
        int num = 0;
        const char *env_d = getenv("DISPLAY");
        if (!parse_display_num(env_d, &num)) num = spec->display.num;
        char *hsock = smg_asprintf("/tmp/.X11-unix/X%d", num);
        if (!smg_path_exists(hsock)) {
            free(hsock);
            smg_strvec_free(out_argv);
            return smg_err_new(61, "no hay socket X11 local; ejecuta smg run dentro de tu sesión gráfica");
        }
        smg_strvec_push_dup(out_argv, "--ro-bind");
        smg_strvec_push_dup(out_argv, hsock);
        smg_strvec_push_take(out_argv, hsock);
        disp_env = smg_asprintf(":%d", num);
        const char *xauth = getenv("XAUTHORITY");
        if (xauth && smg_path_is_file(xauth)) {
            smg_strvec_push_dup(out_argv, "--ro-bind");
            smg_strvec_push_dup(out_argv, xauth);
            smg_strvec_push_dup(out_argv, "/smg/Xauthority");
            bind_xauth = true;
        }
    }

    bool bind_pulse = false;
    if (spec->audio) {
        const char *xrd = getenv("XDG_RUNTIME_DIR");
        if (xrd && *xrd) {
            char *pulse = smg_path_join(xrd, "pulse/native");
            if (smg_path_exists(pulse)) {
                smg_strvec_push_dup(out_argv, "--ro-bind");
                smg_strvec_push_take(out_argv, pulse);
                smg_strvec_push_dup(out_argv, "/smg/pulse");
                bind_pulse = true;
            } else {
                free(pulse);
            }
        }
    }

    /* Base environment variables */
    #define SETENV(k, v) do { \
        smg_strvec_push_dup(out_argv, "--setenv"); \
        smg_strvec_push_dup(out_argv, (k)); \
        smg_strvec_push_dup(out_argv, (v)); \
    } while (0)

    SETENV("HOME", "/smg/data/home");
    SETENV("USER", "player");
    SETENV("XDG_CACHE_HOME", "/smg/data/cache");
    SETENV("XDG_CONFIG_HOME", "/smg/data/config");
    SETENV("XDG_DATA_HOME", "/smg/data/data");
    SETENV("TMPDIR", "/tmp");
    SETENV("XDG_RUNTIME_DIR", "/smg/data/run");

    char *in_prefix = smg_sandbox_inside(spec->game_dir, spec->prefix);
    SETENV("WINEPREFIX", in_prefix);
    free(in_prefix);

    const char *lang = getenv("LANG");
    SETENV("LANG", (lang && *lang) ? lang : "C.UTF-8");

    /* Locate wine bindir relative to runtime */
    char *wb = smg_runtime_wine_bin(spec->runtime, "wine");
    const char *rel_bin = "files/bin";
    if (wb) {
        if (strstr(wb, "/dist/bin/wine")) rel_bin = "dist/bin";
        else if (!strstr(wb, "/files/bin/wine")) rel_bin = "bin";
        free(wb);
    }
    char *box_path = smg_asprintf("/smg/runtime/%s:/usr/bin:/bin", rel_bin);
    SETENV("PATH", box_path);
    free(box_path);

    char *w64 = smg_asprintf("%s/%s/wine64", spec->runtime, rel_bin);
    SETENV("SMG_WINE", (w64 && smg_path_is_file(w64)) ? "wine64" : "wine");
    free(w64);

    if (ntsync) SETENV("WINENTSYNC", "1");

    /* Proton mediaconv fallback files (prevent NULL deref in winegstreamer video_conv_change_state) */
    {
        char *bmkv = smg_path_join(spec->runtime, "files/share/media/blank.mkv");
        char *bptn = smg_path_join(spec->runtime, "files/share/media/blank.ptna");
        if (bmkv && smg_path_is_file(bmkv)) SETENV("MEDIACONV_BLANK_VIDEO_FILE", "/smg/runtime/files/share/media/blank.mkv");
        if (bptn && smg_path_is_file(bptn)) SETENV("MEDIACONV_BLANK_AUDIO_FILE", "/smg/runtime/files/share/media/blank.ptna");
        free(bmkv);
        free(bptn);
    }

    /* Prefer host GStreamer + FFmpeg (matching host GLib/GObject ABI) over Proton's
     * Debian-ABI GStreamer 1.22, and rank Proton's blank-video converter to NONE so
     * real game cutscenes decode natively via host libgstlibav without crashing. */
    const char *host_gst = NULL;
    if (smg_path_is_file("/usr/lib/gstreamer-1.0/libgstlibav.so")) {
        host_gst = "/usr/lib/gstreamer-1.0";
    } else if (smg_path_is_file("/usr/lib64/gstreamer-1.0/libgstlibav.so")) {
        host_gst = "/usr/lib64/gstreamer-1.0";
    } else if (smg_path_is_file("/usr/lib/x86_64-linux-gnu/gstreamer-1.0/libgstlibav.so")) {
        host_gst = "/usr/lib/x86_64-linux-gnu/gstreamer-1.0";
    }
    if (host_gst) {
        SETENV("LD_LIBRARY_PATH",
               "/usr/lib:/usr/lib64:/usr/lib32:/usr/lib/x86_64-linux-gnu:/usr/lib/i386-linux-gnu:"
               "/smg/runtime/files/lib/x86_64-linux-gnu:/smg/runtime/files/lib/i386-linux-gnu:"
               "/smg/runtime/files/lib64:/smg/runtime/files/lib");
        char *gst_path = smg_asprintf("%s:/smg/runtime/files/lib/x86_64-linux-gnu/gstreamer-1.0", host_gst);
        SETENV("GST_PLUGIN_SYSTEM_PATH_1_0", gst_path);
        free(gst_path);
        SETENV("GST_PLUGIN_FEATURE_RANK",
               "protonvideoconverter:NONE,protonaudioconverter:NONE,protonaudioconverterbin:NONE,protondemuxer:NONE,"
               "nvh264dec:NONE,nvh265dec:NONE,nvvp8dec:NONE,nvvp9dec:NONE,nvav1dec:NONE,"
               "nvmpeg2videodec:NONE,nvmpeg4videodec:NONE,nvmpegvideodec:NONE,nvjpegdec:NONE,"
               "vah264dec:NONE,vah265dec:NONE,vavp8dec:NONE,vavp9dec:NONE,vaav1dec:NONE,vampeg2dec:NONE,vaapidecodebin:NONE,"
               "vulkanh264dec:NONE,vulkanh265dec:NONE,vulkanvp9dec:NONE,vulkanav1dec:NONE");
    } else {
        SETENV("LD_LIBRARY_PATH",
               "/smg/runtime/files/lib/x86_64-linux-gnu:/smg/runtime/files/lib/i386-linux-gnu:"
               "/smg/runtime/files/lib64:/smg/runtime/files/lib");
    }

    if (disp_env) { SETENV("DISPLAY", disp_env); free(disp_env); }
    if (bind_xauth) SETENV("XAUTHORITY", "/smg/Xauthority");
    if (bind_pulse) SETENV("PULSE_SERVER", "unix:/smg/pulse");

    for (size_t i = 0; i < spec->env_count; i++) {
        SETENV(spec->env[i].key, spec->env[i].val);
    }
    #undef SETENV

    smg_strvec_push_dup(out_argv, "--");
    for (size_t i = 0; prog_argv[i]; i++) {
        smg_strvec_push_dup(out_argv, prog_argv[i]);
    }

    if (getenv("SMG_BOX_DEBUG")) {
        fputs("smg: caja:", stderr);
        for (size_t i = 0; i < out_argv->len; i++) {
            fprintf(stderr, " %s", out_argv->items[i]);
        }
        fputc('\n', stderr);
    }
    return SMG_OK;
}

smg_err_t smg_sandbox_build_wine_argv(const smg_box_spec_t *spec,
                                      const smg_mem_pool_t *pool,
                                      const char *cwd_in_box,
                                      const char *const *wine_args,
                                      smg_strvec_t *out_argv) {
    smg_strvec_t prog;
    smg_strvec_init(&prog);
    smg_strvec_push_dup(&prog, "/bin/bash");
    smg_strvec_push_dup(&prog, "-c");
    smg_strvec_push_dup(&prog, "set -o pipefail; cd \"$1\" || exit 70; shift; \"$SMG_WINE\" \"$@\" 2>&1 | cat >&2; rc=$?; wineserver -w; exit \"$rc\"");
    smg_strvec_push_dup(&prog, "smg");
    smg_strvec_push_dup(&prog, cwd_in_box ? cwd_in_box : "/smg/data");
    for (size_t i = 0; wine_args && wine_args[i]; i++) {
        smg_strvec_push_dup(&prog, wine_args[i]);
    }
    smg_strvec_push_take(&prog, NULL); /* sentinel not added by push_take! build null-terminated ptr array */
    const char **ptrs = calloc(prog.len + 1, sizeof(char *));
    for (size_t i = 0; i < prog.len; i++) ptrs[i] = prog.items[i];
    smg_err_t err = smg_sandbox_build_argv(spec, pool, ptrs, out_argv);
    free(ptrs);
    smg_strvec_free(&prog);
    return err;
}

smg_err_t smg_sandbox_build_install_argv(const smg_box_spec_t *spec,
                                         const char *cwd_in_box,
                                         const char *inside_log,
                                         const char *done_marker,
                                         const char *const *wine_args,
                                         smg_strvec_t *out_argv) {
    static const char *INSTALL_SH =
        "set -o pipefail; cd \"$1\" || exit 70; log=\"$2\"; done=\"$3\"; shift 3; "
        "(\"$SMG_WINE\" \"$@\" 2>&1 | cat >&2) & pid=$!; "
        "while kill -0 \"$pid\" 2>/dev/null; do "
        "  if [ -f \"$log\" ] && sed -n \"/$done/,\\$p\" \"$log\" | grep -q -- \"-- Run entry --\"; then "
        "    wineserver -k; break; "
        "  fi; "
        "  sleep 1; "
        "done; "
        "wait \"$pid\"; rc=$?; wineserver -w; "
        "if [ -f \"$log\" ] && grep -q \"$done\" \"$log\"; then exit 0; fi; "
        "exit \"$rc\"";

    smg_strvec_t prog;
    smg_strvec_init(&prog);
    smg_strvec_push_dup(&prog, "/bin/bash");
    smg_strvec_push_dup(&prog, "-c");
    smg_strvec_push_dup(&prog, INSTALL_SH);
    smg_strvec_push_dup(&prog, "smg");
    smg_strvec_push_dup(&prog, cwd_in_box ? cwd_in_box : "/smg/data");
    smg_strvec_push_dup(&prog, inside_log);
    smg_strvec_push_dup(&prog, done_marker);
    for (size_t i = 0; wine_args && wine_args[i]; i++) {
        smg_strvec_push_dup(&prog, wine_args[i]);
    }
    const char **ptrs = calloc(prog.len + 1, sizeof(char *));
    for (size_t i = 0; i < prog.len; i++) ptrs[i] = prog.items[i];
    smg_err_t err = smg_sandbox_build_argv(spec, NULL, ptrs, out_argv);
    free(ptrs);
    smg_strvec_free(&prog);
    return err;
}

static char *default_gateway_ip(void) {
    smg_buf_t b;
    smg_err_t err = smg_read_file_cap("/proc/net/route", 32768, &b);
    if (!smg_is_ok(err)) { smg_err_free(&err); return smg_strdup("192.168.1.1"); }
    const char *p = (const char *)b.data;
    char *gw_ip = NULL;
    while (*p) {
        const char *nl = strchr(p, '\n');
        char iface[64];
        unsigned int dest = 1, gw = 0;
        if (sscanf(p, "%63s %x %x", iface, &dest, &gw) == 3 && dest == 0 && gw != 0) {
            gw_ip = smg_asprintf("%u.%u.%u.%u", gw & 0xFFu, (gw >> 8) & 0xFFu, (gw >> 16) & 0xFFu, (gw >> 24) & 0xFFu);
            break;
        }
        if (!nl) break;
        p = nl + 1;
    }
    smg_buf_free(&b);
    return gw_ip ? gw_ip : smg_strdup("192.168.1.1");
}

smg_err_t smg_box_check_cli(const char *game_id, bool network) {
    char *root = NULL;
    smg_err_t err = smg_data_root(&root);
    if (!smg_is_ok(err)) return err;

    char *game_dir = smg_asprintf("%s/games/%s", root, game_id);
    char *gjson = smg_path_join(game_dir, "game.json");
    yyjson_doc *doc = NULL;
    err = smg_json_read_file(gjson, &doc);
    free(gjson);
    if (!smg_is_ok(err)) { free(game_dir); free(root); return err; }

    yyjson_val *groot = yyjson_doc_get_root(doc);
    const char *rt = smg_json_get_str(groot, "runtime");
    const char *pfx = smg_json_get_str(groot, "prefix");
    yyjson_val *inst = yyjson_obj_get(groot, "installation");
    const char *dest = inst ? smg_json_get_str(inst, "destination") : NULL;
    if (!rt || !pfx) {
        yyjson_doc_free(doc); free(game_dir); free(root);
        return smg_err_new(23, "metadata de juego incompleta");
    }

    err = smg_sandbox_prepare_drives(pfx, dest, NULL, NULL);
    if (!smg_is_ok(err)) { yyjson_doc_free(doc); free(game_dir); free(root); return err; }

    char *gw = default_gateway_ip();
    const char *home = getenv("HOME");
    smg_env_kv_t envs[] = {
        { "REAL_HOME", home ? home : "/root" },
        { "WANT_NET", network ? "1" : "0" },
        { "SMG_GW", gw },
        { "WINEDEBUG", "-all" },
    };

    smg_box_spec_t spec = {
        .game_dir = game_dir,
        .runtime = rt,
        .prefix = pfx,
        .setup_folder = NULL,
        .game_folder = dest,
        .tools_folder = NULL,
        .network = network,
        .gpu = true,
        .audio = false,
        .display = { .kind = SMG_DISP_NONE, .num = 0 },
        .memory_limit = smg_default_install_limit(),
        .env = envs,
        .env_count = 4,
    };

    static const char *BOX_CHECK_SH =
        "pass=0; fail=0\n"
        "ok()   { pass=$((pass+1)); echo \"OK    $1\"; }\n"
        "bad()  { fail=$((fail+1)); echo \"FALLO $1\"; }\n"
        "if [ -d \"$REAL_HOME\" ] && [ \"$REAL_HOME\" != \"/smg/data/home\" ]; then\n"
        "  bad \"HOME real visible: $REAL_HOME\"\n"
        "else\n"
        "  ok \"HOME real oculto\"\n"
        "fi\n"
        "if [ -d /media/jostick/Juegos/descargas ]; then bad \"descargas visibles\"; else ok \"descargas ocultas\"; fi\n"
        "if [ -n \"${DBUS_SESSION_BUS_ADDRESS:-}\" ] || [ -d /run/user ]; then bad \"DBus o /run/user visible\"; else ok \"sin DBus ni /run/user\"; fi\n"
        "if [ -e \"$WINEPREFIX/dosdevices/z:\" ]; then bad \"existe dosdevices/z:\"; else ok \"sin unidad Z:\"; fi\n"
        "if touch /usr/smg-test 2>/dev/null; then rm -f /usr/smg-test; bad \"/usr escribible\"; else ok \"/usr solo lectura\"; fi\n"
        "if python3 -I -c \"import socket; s=socket.create_connection(('1.1.1.1',443),2); s.close()\" 2>/dev/null; then\n"
        "  if [ \"$WANT_NET\" = 1 ]; then ok \"internet accesible con --network\"; else bad \"internet accesible sin --network\"; fi\n"
        "else\n"
        "  if [ \"$WANT_NET\" = 1 ]; then bad \"sin internet con --network\"; else ok \"sin red\"; fi\n"
        "fi\n"
        "if [ \"$WANT_NET\" = 1 ]; then\n"
        "  for target in \"$SMG_GW:80\" \"$SMG_GW:53\" \"172.17.0.1:80\" \"10.0.0.1:80\" \"127.0.0.1:631\"; do\n"
        "    h=${target%:*}; p=${target#*:}\n"
        "    if python3 -I -c \"import socket; s=socket.create_connection(('$h',$p),1); s.close()\" 2>/dev/null; then\n"
        "      bad \"red local alcanzable: $target\"\n"
        "    else\n"
        "      ok \"red local bloqueada: $target\"\n"
        "    fi\n"
        "  done\n"
        "  if getent hosts example.com >/dev/null 2>&1; then ok \"DNS externo funciona\"; else bad \"DNS externo falló\"; fi\n"
        "  if nft flush ruleset 2>/dev/null; then bad \"nft modificable desde dentro\"; else ok \"nft bloqueado desde dentro\"; fi\n"
        "fi\n"
        "zout=$($SMG_WINE cmd /c 'if exist Z:\\ (echo Z_SI) else (echo Z_NO)' 2>/dev/null | tr -d '\\r')\n"
        "if echo \"$zout\" | grep -q Z_NO; then ok \"Windows no ve Z:\"; else bad \"Windows ve Z: ($zout)\"; fi\n"
        "wineserver -w 2>/dev/null || true\n"
        "echo \"      RAM visible: $(grep MemTotal /proc/meminfo | head -1)\"\n"
        "echo \"resultado: $pass OK, $fail fallos\"\n"
        "exit $((fail != 0))\n";

    const char *prog[] = { "/bin/sh", "-c", BOX_CHECK_SH, NULL };
    smg_strvec_t bwrap_argv;
    err = smg_sandbox_build_argv(&spec, NULL, prog, &bwrap_argv);
    free(gw);
    yyjson_doc_free(doc);
    free(game_dir);
    free(root);
    if (!smg_is_ok(err)) return err;

    const char **ptrs = calloc(bwrap_argv.len + 1, sizeof(char *));
    for (size_t i = 0; i < bwrap_argv.len; i++) ptrs[i] = bwrap_argv.items[i];
    int spawn_err = 0;
    pid_t pid = smg_proc_spawn_fds(ptrs, -1, -2, -2, true, &spawn_err);
    free(ptrs);
    smg_strvec_free(&bwrap_argv);
    if (pid < 0) return smg_err_io("ejecutar box-check", "bwrap", spawn_err);

    int wst = 0;
    while (waitpid(pid, &wst, 0) < 0 && errno == EINTR) {}
    if (!WIFEXITED(wst) || WEXITSTATUS(wst) != 0) {
        return smg_err_new(65, "la caja no cumple el aislamiento esperado");
    }
    return SMG_OK;
}
