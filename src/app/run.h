/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef SMG_RUN_H
#define SMG_RUN_H

#include "common/smg_types.h"

smg_err_t smg_run_cli(int argc, char **argv);
smg_err_t smg_settings_cli(int argc, char **argv);
smg_err_t smg_pad_check_cli(const char *game_id);

#endif /* SMG_RUN_H */
