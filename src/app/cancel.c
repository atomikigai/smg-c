/* SPDX-License-Identifier: GPL-3.0-only */
#include "app/cancel.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int g_pipe[2] = { -1, -1 };
static volatile sig_atomic_t g_requested;
static atomic_bool g_graceful;
static smg_cancel_abort_fn g_on_abort;

static void on_signal(int sig) {
    (void)sig;
    int saved = errno;
    g_requested = 1;
    char b = 1;
    ssize_t r = write(g_pipe[1], &b, 1); /* async-signal-safe wake-up */
    (void)r;
    errno = saved;
}

/* Children run in their own process groups (boxes, ClamAV…): signal each group. */
static void terminate_children(void) {
    pid_t self = getpid();
    DIR *d = opendir("/proc");
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (!isdigit((unsigned char)de->d_name[0])) continue;
        int pid = atoi(de->d_name);
        char path[64], buf[512];
        snprintf(path, sizeof(path), "/proc/%d/stat", pid);
        int fd = open(path, O_RDONLY | O_CLOEXEC);
        if (fd < 0) continue;
        ssize_t r = read(fd, buf, sizeof(buf) - 1);
        close(fd);
        if (r <= 0) continue;
        buf[r] = '\0';
        const char *rp = strrchr(buf, ')');
        int ppid = 0;
        if (!rp || sscanf(rp + 1, " %*c %d", &ppid) != 1 || ppid != (int)self) continue;
        kill(-(pid_t)pid, SIGTERM);
        kill((pid_t)pid, SIGTERM);
    }
    closedir(d);
}

static void *watcher_fn(void *arg) {
    (void)arg;
    unsigned seen = 0;
    for (;;) {
        char b;
        ssize_t r = read(g_pipe[0], &b, 1);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) return NULL;
        seen++;
        if (seen == 1 && atomic_load(&g_graceful)) continue; /* polling code unwinds itself */
        if (g_on_abort) g_on_abort();
        terminate_children();
        fputs("smg: instalación cancelada\n", stderr);
        _exit(130);
    }
}

void smg_cancel_init(smg_cancel_abort_fn on_abort) {
    if (g_pipe[0] >= 0) return;
    if (pipe2(g_pipe, O_CLOEXEC) != 0) return;
    int fl = fcntl(g_pipe[1], F_GETFL, 0);
    if (fl >= 0) (void)fcntl(g_pipe[1], F_SETFL, fl | O_NONBLOCK);
    g_on_abort = on_abort;

    pthread_t th;
    if (pthread_create(&th, NULL, watcher_fn, NULL) != 0) return; /* keep default: die on signal */
    pthread_detach(th);

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_signal;
    sa.sa_flags = SA_RESTART;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);
}

void smg_cancel_set_graceful(bool on) {
    atomic_store(&g_graceful, on);
}

bool smg_cancel_requested(void) {
    return g_requested != 0;
}
