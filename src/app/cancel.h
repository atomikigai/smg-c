/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef SMG_CANCEL_H
#define SMG_CANCEL_H

#include <stdbool.h>

/* Cancellation of long commands (GUI "Cancelar" sends SIGTERM, Ctrl+C sends SIGINT).
 *
 * The signal handler only flags the request and wakes a watcher thread (self-pipe):
 * - inside a graceful region (code that polls smg_cancel_requested(), e.g. extraction)
 *   the first signal just sets the flag and that code unwinds through its normal
 *   error path (cleanup + install_failed);
 * - anywhere else, or on a second signal, the watcher calls on_abort (persist state),
 *   terminates our child processes and exits with 130.
 * Children start with default dispositions after exec, so they stay killable. */
typedef void (*smg_cancel_abort_fn)(void);

void smg_cancel_init(smg_cancel_abort_fn on_abort);
void smg_cancel_set_graceful(bool on);
bool smg_cancel_requested(void);

#endif /* SMG_CANCEL_H */
