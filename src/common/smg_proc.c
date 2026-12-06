/* SPDX-License-Identifier: GPL-3.0-only */
#include "common/smg_proc.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>

void smg_proc_result_free(smg_proc_result_t *r) {
    if (!r) return;
    smg_buf_free(&r->stdout_buf);
    smg_buf_free(&r->stderr_buf);
    memset(r, 0, sizeof(*r));
}

pid_t smg_proc_spawn_fds(const char *const *argv,
                         int stdin_fd,
                         int stdout_fd,
                         int stderr_fd,
                         bool pdeathsig_term,
                         int *out_errno) {
    if (out_errno) *out_errno = 0;
    int err_pipe[2] = { -1, -1 };
    if (pipe2(err_pipe, O_CLOEXEC) != 0) {
        if (out_errno) *out_errno = errno;
        return -1;
    }

    pid_t pid = fork();
    if (pid < 0) {
        int e = errno;
        close(err_pipe[0]);
        close(err_pipe[1]);
        if (out_errno) *out_errno = e;
        return -1;
    }
    if (pid == 0) {
        close(err_pipe[0]);
        if (pdeathsig_term) {
            prctl(PR_SET_PDEATHSIG, SIGTERM);
        }
        int devnull = -1;
        if (stdin_fd == -1 || stdout_fd == -1 || stderr_fd == -1) {
            devnull = open("/dev/null", O_RDWR);
        }
        if (stdin_fd == -1 && devnull >= 0) dup2(devnull, STDIN_FILENO);
        else if (stdin_fd >= 0) dup2(stdin_fd, STDIN_FILENO);

        if (stdout_fd == -1 && devnull >= 0) dup2(devnull, STDOUT_FILENO);
        else if (stdout_fd >= 0) dup2(stdout_fd, STDOUT_FILENO);

        if (stderr_fd == -1 && devnull >= 0) dup2(devnull, STDERR_FILENO);
        else if (stderr_fd >= 0) dup2(stderr_fd, STDERR_FILENO);

        if (devnull >= 0 && devnull > 2) close(devnull);

        /* POSIX execvp expects char *const * */
        execvp(argv[0], (char *const *)(uintptr_t)argv);
        int e = errno;
        ssize_t ignored = write(err_pipe[1], &e, sizeof(e));
        (void)ignored;
        _exit(127);
    }

    close(err_pipe[1]);
    int child_err = 0;
    ssize_t n = 0;
    do {
        n = read(err_pipe[0], &child_err, sizeof(child_err));
    } while (n < 0 && errno == EINTR);
    close(err_pipe[0]);

    if (n == (ssize_t)sizeof(child_err)) {
        int st = 0;
        while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
        if (out_errno) *out_errno = child_err;
        return -1;
    }
    return pid;
}

static void drain_fd_nb(int fd, smg_buf_t *buf, bool *eof_flag) {
    uint8_t tmp[16384];
    for (;;) {
        ssize_t r = read(fd, tmp, sizeof(tmp));
        if (r > 0) {
            smg_buf_append(buf, tmp, (size_t)r);
        } else if (r == 0) {
            *eof_flag = true;
            return;
        } else {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) return;
            *eof_flag = true;
            return;
        }
    }
}

void smg_proc_run(const char *const *argv,
                  uint64_t timeout_ms,
                  bool capture_stdout,
                  bool capture_stderr,
                  smg_proc_result_t *out) {
    memset(out, 0, sizeof(*out));
    out->exit_code = -1;
    smg_buf_init(&out->stdout_buf);
    smg_buf_init(&out->stderr_buf);

    int out_p[2] = { -1, -1 };
    int err_p[2] = { -1, -1 };
    if (capture_stdout && pipe2(out_p, O_CLOEXEC | O_NONBLOCK) != 0) {
        out->spawn_failed = true;
        out->spawn_errno = errno;
        return;
    }
    if (capture_stderr && pipe2(err_p, O_CLOEXEC | O_NONBLOCK) != 0) {
        out->spawn_failed = true;
        out->spawn_errno = errno;
        if (out_p[0] >= 0) { close(out_p[0]); close(out_p[1]); }
        return;
    }

    int spawn_err = 0;
    pid_t pid = smg_proc_spawn_fds(argv, -1,
                                   capture_stdout ? out_p[1] : -1,
                                   capture_stderr ? err_p[1] : -1,
                                   true, &spawn_err);
    if (out_p[1] >= 0) close(out_p[1]);
    if (err_p[1] >= 0) close(err_p[1]);

    if (pid < 0) {
        if (out_p[0] >= 0) close(out_p[0]);
        if (err_p[0] >= 0) close(err_p[0]);
        out->spawn_failed = true;
        out->spawn_errno = spawn_err;
        return;
    }

    bool out_eof = !capture_stdout;
    bool err_eof = !capture_stderr;
    bool reaped = false;
    int wstatus = 0;
    uint64_t deadline = timeout_ms > 0 ? smg_now_mono_ms() + timeout_ms : 0;

    while (!reaped || !out_eof || !err_eof) {
        if (!reaped) {
            pid_t w = waitpid(pid, &wstatus, WNOHANG);
            if (w == pid) {
                reaped = true;
            }
        }
        if (deadline > 0 && smg_now_mono_ms() >= deadline) {
            out->timed_out = true;
            if (!reaped) {
                kill(pid, SIGKILL);
                while (waitpid(pid, &wstatus, 0) < 0 && errno == EINTR) {}
                reaped = true;
            }
            break;
        }

        struct pollfd pfds[2];
        nfds_t nfds = 0;
        if (!out_eof) { pfds[nfds].fd = out_p[0]; pfds[nfds].events = POLLIN; nfds++; }
        if (!err_eof) { pfds[nfds].fd = err_p[0]; pfds[nfds].events = POLLIN; nfds++; }

        if (nfds > 0) {
            int wait_ms = 25;
            if (deadline > 0) {
                uint64_t now = smg_now_mono_ms();
                if (now >= deadline) wait_ms = 0;
                else if (deadline - now < 25) wait_ms = (int)(deadline - now);
            }
            int pr = poll(pfds, nfds, wait_ms);
            if (pr > 0) {
                nfds_t idx = 0;
                if (!out_eof) {
                    if (pfds[idx].revents & (POLLIN | POLLHUP | POLLERR)) {
                        drain_fd_nb(out_p[0], &out->stdout_buf, &out_eof);
                    }
                    idx++;
                }
                if (!err_eof) {
                    if (pfds[idx].revents & (POLLIN | POLLHUP | POLLERR)) {
                        drain_fd_nb(err_p[0], &out->stderr_buf, &err_eof);
                    }
                }
            }
        } else if (!reaped) {
            usleep(10000);
        }
    }

    if (out_p[0] >= 0) close(out_p[0]);
    if (err_p[0] >= 0) close(err_p[0]);

    if (!out->timed_out && reaped) {
        if (WIFEXITED(wstatus)) {
            out->exit_code = WEXITSTATUS(wstatus);
        } else if (WIFSIGNALED(wstatus)) {
            out->signal_no = WTERMSIG(wstatus);
        }
    }
}

bool smg_proc_ok(const char *const *argv, uint64_t timeout_ms) {
    smg_proc_result_t r;
    smg_proc_run(argv, timeout_ms, false, false, &r);
    bool ok = !r.spawn_failed && !r.timed_out && r.exit_code == 0;
    smg_proc_result_free(&r);
    return ok;
}

bool smg_proc_wait_timeout(pid_t pid, uint64_t timeout_ms, uint64_t poll_ms, int *out_wstatus, bool *out_timed_out) {
    if (out_timed_out) *out_timed_out = false;
    uint64_t deadline = timeout_ms > 0 ? smg_now_mono_ms() + timeout_ms : 0;
    for (;;) {
        int st = 0;
        pid_t w = waitpid(pid, &st, WNOHANG);
        if (w == pid) {
            if (out_wstatus) *out_wstatus = st;
            return true;
        }
        if (w < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (deadline > 0 && smg_now_mono_ms() >= deadline) {
            kill(pid, SIGKILL);
            while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
            if (out_wstatus) *out_wstatus = st;
            if (out_timed_out) *out_timed_out = true;
            return true;
        }
        usleep((useconds_t)(poll_ms * 1000ULL));
    }
}
