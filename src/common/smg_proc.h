/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef SMG_PROC_H
#define SMG_PROC_H

#include "common/smg_types.h"
#include <sys/types.h>

typedef struct {
    int  exit_code; /* 0..255 if exited, -1 if signaled/timeout/spawn_err */
    int  signal_no;
    bool timed_out;
    bool spawn_failed;
    int  spawn_errno;
    smg_buf_t stdout_buf;
    smg_buf_t stderr_buf;
} smg_proc_result_t;

void smg_proc_result_free(smg_proc_result_t *r);

/* Run argv with optional timeout (ms, 0 = no timeout), capturing stdout and/or stderr */
void smg_proc_run(const char *const *argv,
                  uint64_t timeout_ms,
                  bool capture_stdout,
                  bool capture_stderr,
                  smg_proc_result_t *out);

/* Quick helper: check if command exits 0 (stdio -> /dev/null) */
bool smg_proc_ok(const char *const *argv, uint64_t timeout_ms);

/* Spawn child with custom stdio fds (-1 = /dev/null, -2 = inherit) and optional pdeathsig */
pid_t smg_proc_spawn_fds(const char *const *argv,
                         int stdin_fd,
                         int stdout_fd,
                         int stderr_fd,
                         bool pdeathsig_term,
                         int *out_errno);

/* Wait with timeout (ms), poll interval poll_ms; kills with SIGKILL on timeout */
bool smg_proc_wait_timeout(pid_t pid, uint64_t timeout_ms, uint64_t poll_ms, int *out_wstatus, bool *out_timed_out);

#endif /* SMG_PROC_H */
