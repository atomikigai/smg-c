/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef SMG_PREFIX_H
#define SMG_PREFIX_H

#include "common/smg_types.h"
#include <yyjson.h>

/* Game ID validation & safe path resolution (rejects symlinks) */
smg_err_t smg_prefix_validate_id(const char *id);
smg_err_t smg_prefix_game_dir(const char *root, const char *id, char **out_dir);

/* Per-game operation lock (<game_dir>/operation.lock) */
smg_err_t smg_prefix_operation_lock(const char *game_dir, int *out_fd);

/* Prefix readiness check */
bool smg_prefix_ready(const char *prefix);

/* Collect Wine registry persistence autoruns from system.reg + user.reg */
void smg_prefix_collect_autoruns(const char *prefix, bool include_services, smg_strvec_t *out);

/* Create or reuse prefix (3-attempt wineboot, baseline autoruns) */
smg_err_t smg_prefix_create(const char *root, const char *id, const char *runtime_opt,
                            uint64_t timeout_s, char **out_runtime, char **out_prefix);

/* Stop wineserver inside sandbox */
smg_err_t smg_prefix_stop(const char *game_dir, const char *runtime, const char *prefix);

/* CLI entry points for `smg prefix ...` and `smg info <game>` */
smg_err_t smg_prefix_cli(int argc, char **argv);
smg_err_t smg_info_cli(const char *game_id);

#endif /* SMG_PREFIX_H */
