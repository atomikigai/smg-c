/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef SMG_SHORTCUT_H
#define SMG_SHORTCUT_H

#include "common/smg_types.h"

/* Create shortcuts (returns written .desktop paths in out_paths if non-NULL) */
smg_err_t smg_shortcut_create(const char *game_id, smg_strvec_t *out_paths);

/* Remove shortcuts silently (used by prefix remove) */
smg_err_t smg_shortcut_remove_silent(const char *game_id);

/* Helper: display name from game.json / scan_report / id */
char *smg_shortcut_display_name(const char *game_id, const char *app_name_opt, const char *scan_report_opt);

/* CLI entry point for `smg shortcut <game> [--remove]` */
smg_err_t smg_shortcut_cli(const char *game_id, bool remove);

#endif /* SMG_SHORTCUT_H */
